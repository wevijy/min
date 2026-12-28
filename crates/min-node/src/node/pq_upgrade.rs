// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-UPGRADE`: the node glue of the
//! post-quantum upgrade inside an established Link. The checks are
//! `min_ratchet::link_upgrade`; the engine state (stage crypto, pending
//! requests, budgets) is [`crate::link::pq`]. This module moves a Link through
//! the stages of §3.5:
//!
//! - I: [`open_pq_link`] (the command) → [`on_link_proof`] → `ACK` → M2 → M4;
//! - R: `ANNOUNCE` admitted (§3.2 item 2) → M1 → M3;
//! - both: the quarantine ([`intercept`] for Link packets, the Resource half
//!   in [`on_resource_outcome`]), the switch (§5.3), resends and deadlines
//!   ([`on_tick`]), and failure with `LINKCLOSE` (§6.2).

use super::*;
use crate::link::pq::{
    admission, budget_of, done_resend_period, resend_period, AdmissionFacts, Budget, Flight,
    LinkPqCounter, LinkPqFailure, PendingPqLink, PqLeg, Stage,
};
use crate::link::state::{LinkSecurity, UpgradeStage};
use min_ratchet::link_upgrade as lu;
use tracing::error;
mod messages;
use messages::*;

const CTX: u8 = lu::CONTEXT_LINK_PQ_UPGRADE;

/// Starts of an upgrade message's Resource. A start fails only on a
/// resource-hash collision, which fresh randomness resolves (the advice at
/// `ResourceLinkState::start_send`).
const UPGRADE_SEND_ATTEMPTS: usize = 3;

/// Where a Link stands in the upgrade, as the registry holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// No session: the normal path counts it.
    Gone,
    Classical,
    Upgrading(UpgradeStage),
    Upgraded,
}

impl Phase {
    pub(super) fn of(state: &NodeLoopState, link_id: &[u8; 16]) -> Self {
        match state.link_registry.security(link_id) {
            None => Self::Gone,
            Some(LinkSecurity::Classical) => Self::Classical,
            Some(LinkSecurity::Upgrading(stage)) => Self::Upgrading(*stage),
            Some(LinkSecurity::Upgraded(_)) => Self::Upgraded,
        }
    }
}

fn note(events_tx: &Option<EventSink>, counter: LinkPqCounter) {
    if let Some(sink) = events_tx.as_ref() {
        sink.note_link_pq(counter);
    }
}

/// A failed or impossible upgrade: its counter, and the event of the side
/// that learns of it (§9). `dest` is `Some` exactly for this node's own
/// attempts (I); R's failures carry only the Link.
pub(super) fn report_failure(
    events_tx: &Option<EventSink>,
    dest: Option<[u8; ADDRESS_LEN]>,
    link_id: Option<[u8; 16]>,
    reason: LinkPqFailure,
) {
    note(events_tx, LinkPqCounter::Failed(reason));
    info!(
        dest = ?dest.map(hex::encode),
        link_id = ?link_id.map(hex::encode),
        ?reason,
        "LINK-PQ-UPGRADE: failed"
    );
    match (dest, link_id) {
        (Some(dest_hash), link_id) => emit(
            events_tx,
            NodeEvent::LinkPqUpgradeFailed {
                dest_hash,
                link_id,
                reason,
            },
        ),
        (None, Some(link_id)) => emit(
            events_tx,
            NodeEvent::LinkPqInboundUpgradeFailed { link_id, reason },
        ),
        (None, None) => {}
    }
}

// ─────────────────────────────── I: the entry ────────────────────────────────

/// What [`open_pq_link`] has to know about R before it sends anything: which
/// key of R it will check M2 against, and how long to wait for the
/// `LinkProof`.
pub(super) struct ResponderFacts {
    key: lu::ResponderKey,
    lp_wait: std::time::Duration,
}

impl ResponderFacts {
    /// The key alone, for a caller whose LR phase keeps its own wait for the
    /// `LinkProof` (the chat's `PendingRatchetLink`, §16.5).
    pub(super) fn into_key(self) -> lu::ResponderKey {
        self.key
    }
}

/// The two answers of [`ResponderFacts`], read out of the caller's own path
/// table and store.
///
/// **Why the caller reads them.** The store a leg must be judged against is
/// not always the one in [`NodeLoopState`]: the delivery tick moves the real
/// store out of the loop state for the length of its pass
/// (`std::mem::take`, `ticks.rs`), and what is left in the field is an empty
/// one. A key looked up there would answer `Unknown` for a node this client
/// has known for days, and the leg would refuse itself. So the caller, which
/// knows which store is the real one, hands the answer in.
///
/// Refusals that need no Link, so a refused attempt sends nothing: no key of
/// R (`peer_unknown`, §4.1), and a PQ-bound key whose recomputed address is
/// not `dest_hash` (N16a). `leg` names the aspect the address is recomputed
/// with (§16.2 D3).
pub(super) fn responder_facts(
    dest_hash: &[u8; ADDRESS_LEN],
    leg: PqLeg,
    path_table: &min_path::PathTable,
    store: &min_store::Store,
) -> Result<ResponderFacts, LinkPqFailure> {
    let key = match crate::pq_bundle_session::pq_readiness(dest_hash, path_table, store) {
        crate::pq_bundle_session::PqReadiness::Bound(identity) => {
            let target = Destination::single_input(
                &identity,
                crate::propagation::peer::LXMF_APP_NAME,
                &[leg.responder_aspect()],
            );
            match target {
                Ok(target) if target.hash == *dest_hash => lu::ResponderKey::Bound {
                    identity,
                    name_hash: target.name_hash,
                },
                _ => return Err(LinkPqFailure::ResponderAddrMismatch),
            }
        }
        crate::pq_bundle_session::PqReadiness::NeedsBundle(core) => {
            lu::ResponderKey::NeedsBundle { core }
        }
        crate::pq_bundle_session::PqReadiness::Unknown => return Err(LinkPqFailure::PeerUnknown),
    };
    Ok(ResponderFacts {
        key,
        lp_wait: crate::link::budget::link_proof_wait(
            RESOURCE_LINK_TTL_BASE,
            crate::link::budget::hops_to(dest_hash, Some(path_table), Some(store)),
        ),
    })
}

/// I0: open a Link to `dest_hash` that is upgraded before it carries anything.
/// `facts` is [`responder_facts`] for `dest_hash`, refusal and all: the
/// refusal is reported here so that every way of refusing an attempt is
/// counted and named in one place.
///
/// `via` is the one connection the LinkRequest goes to; `None`, or one that
/// cannot be reached, asks every neighbour.
///
/// The outcome is returned as well as reported: `PROP-PEER-PQ-CHANNEL` is
/// asked for a session and has to answer with a name, and the events go
/// outside the loop.
#[allow(clippy::too_many_arguments)]
pub(super) async fn open_pq_link<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    leg: PqLeg,
    via: Option<min_transport::TransportAddr>,
    facts: Result<ResponderFacts, LinkPqFailure>,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    mask: Option<Arc<PrivateIdentity>>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Result<[u8; 16], LinkPqFailure> {
    let refuse = |reason| {
        report_failure(events_tx, Some(dest_hash), None, reason);
        reason
    };
    if state
        .link_pq
        .settings
        .accepted
        .intersect(lu::LINK_PQ_KNOWN_VERSIONS)
        == lu::VersionSet::EMPTY
    {
        return Err(refuse(LinkPqFailure::NoCommonVersion));
    }
    let (my_dest, claim) = match leg {
        PqLeg::Peer => match my_propagation_dest {
            Some(dest) => (dest.clone(), true),
            None => {
                error!("LINK-PQ-UPGRADE: the peer leg needs this node's lxmf.propagation");
                return Err(refuse(LinkPqFailure::Codec));
            }
        },
        PqLeg::Client | PqLeg::Delivery => match &mask {
            // TASK-594: the Link is upgraded as the throwaway identity.
            Some(mask) => match Destination::single_input(&mask.public(), "lxmf", &["delivery"]) {
                Ok(dest) => (dest, false),
                Err(e) => {
                    error!(error = %e, "TASK-594: no address for the throwaway identity");
                    return Err(refuse(LinkPqFailure::Codec));
                }
            },
            None => (my_lxmf_dest.clone(), false),
        },
    };
    let ResponderFacts { key, lp_wait } = match facts {
        Ok(facts) => facts,
        Err(reason) => return Err(refuse(reason)),
    };
    let core = match &key {
        lu::ResponderKey::Bound { identity, .. } => identity.to_bytes(),
        lu::ResponderKey::NeedsBundle { core } => core.to_bytes(),
    };
    // TASK-592: a leg to a contact (a file pull from its sender) goes to the
    // pair's rendezvous address, as the chat Link does; a node that does not
    // answer on its permanent address would never prove it. A storage node
    // has no pair secret and is asked on its own address; a masked Link names
    // nobody and is asked there too.
    let built = match mask {
        None => {
            super::secure_establish::link_request_to_contact(
                transport,
                &mut state.rendezvous,
                dest_hash,
                core,
            )
            .await
        }
        Some(_) => crate::link::initiator::build_direct_link_request(dest_hash, core),
    };
    let pair = built
        .pending
        .pair_psk
        .as_ref()
        .and_then(|_| state.rendezvous.dial(&dest_hash))
        .and_then(|dial| state.rendezvous.pair_at(&dest_hash, &dial.addr));
    let link_id = built.pending.expected_link_id;
    let lr = built.lr.to_bytes();
    // TASK-911: asked over every connection, the Link is bound where the
    // request comes first, and that may be the slow one the pull is leaving.
    let asked = match via {
        Some(addr) => transport.try_send_to(addr, lr.clone()).await.is_ok(),
        None => false,
    };
    if !asked {
        transport.broadcast(lr).await;
    }
    if let Some(mask) = mask {
        // A mask outlives its upgrade by nothing: the ones whose Link is
        // neither asked nor in flight are dropped here.
        let engine = &mut state.link_pq;
        let (pending, flights) = (&engine.pending, &engine.flights);
        engine
            .masks
            .retain(|id, _| pending.contains_key(id) || flights.contains_key(id));
        engine.masks.insert(link_id, mask);
    }
    state.link_pq.pending.insert(
        link_id,
        PendingPqLink {
            link: built.pending,
            key,
            my_dest,
            claim,
            sent_at: clock.now(),
            lp_wait,
            pair,
        },
    );
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        ?leg,
        "LINK-PQ-UPGRADE: Link requested"
    );
    Ok(link_id)
}

/// I0 after a verified `LinkProof`: the session is in quarantine from here
/// (§3.6 I2), M1 is built, `ANNOUNCE` goes out. `LinkEstablished` waits for
/// `Upgraded` (§9).
pub(super) async fn on_link_proof<T: Transport>(
    pending: PendingPqLink,
    lp: &min_packet::LinkProof,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let link_id = pending.link.expected_link_id;
    let Some(dk) = crate::link::initiator::complete_initiated_link(&pending.link, lp) else {
        // The gate before this arm verified the proof; nothing to undo.
        warn!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: LP did not verify");
        state.link_pq.pending.insert(link_id, pending);
        return;
    };
    let PendingPqLink {
        link,
        key,
        my_dest,
        claim,
        sent_at,
        pair,
        ..
    } = pending;
    let rtt = clock.now().saturating_duration_since(sent_at).as_secs_f64();
    start_on_proved_link(
        &link, lp, dk, key, my_dest, claim, pair, rtt, clock, me, transport, events_tx, state,
    )
    .await;
}

/// I0 on a Link whose `LinkProof` has verified into `dk`. Both LP handlers
/// end here: the upgrade's own Link above, and the chat's, whose LR phase —
/// retransmits, the resend on an announce, restore's fallback — stays in
/// `PendingRatchetLink` (§16.5 D5). `rtt` is measured by the caller, from
/// the LR its phase sent last. `pair` names the contact pair when the Link
/// was opened on its rendezvous address (TASK-599): M2 must then come sealed
/// under the pair's secret, and the lane ticket shown is the Link's own.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_on_proved_link<T: Transport>(
    link: &crate::link::initiator::PendingLink,
    lp: &min_packet::LinkProof,
    dk: [u8; 64],
    key: lu::ResponderKey,
    my_dest: Destination,
    claim: bool,
    pair: Option<crate::link::state::PairLink>,
    rtt: f64,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let dest = link.dest_hash;
    let link_id = link.expected_link_id;
    let ephemeral = link.ephemeral.public();
    let lr_ed25519 = ephemeral.sign_pub_bytes();
    let tb = lu::Tb::new(
        &link_id,
        &dest,
        &ephemeral.encryption_pub_bytes(),
        &lr_ed25519,
        &lp.responder_x25519_pub,
    );
    let now = clock.now();
    let _ = state.link_registry.insert(crate::link::state::LinkSession {
        established_hops: Some(lp.hops),
        link_id,
        derived_key: Zeroizing::new(dk),
        role: crate::link::state::LinkRole::Initiator,
        target_kind: crate::link::state::LinkTargetKind::Delivery,
        state: crate::link::state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: crate::link::state::LinkPq {
            security: LinkSecurity::Upgrading(UpgradeStage::AwaitAck),
            tb: Some(tb.clone()),
            pair: pair.clone(),
            ..Default::default()
        },
        mtu: crate::link::initiator::settled_mtu(lp),
    });
    note_and_send_link_rtt(transport, link_id, rtt, state).await;
    let mut rctx = ResourceLinkContext::new(
        dk,
        link_id,
        crate::link::state::LinkRole::Initiator,
        state.link_registry.mtu(&link_id),
    );
    // `AwaitAck` expects no advertisement.
    rctx.set_upgrade_gate(Vec::new());
    state.resources.resource_links.insert(link_id, rctx);

    let needs_bundle = matches!(key, lu::ResponderKey::NeedsBundle { .. });
    let supported = state.link_pq.settings.accepted;
    // §17.2: a leg without a claim shows the ticket this responder issued on
    // an earlier upgrade, if one is alive.
    //
    // A pair Link shows a ticket of its own instead, derived from the pair's
    // secret and this Link's id: the day-long one would tie the pair's
    // Links together for whoever reads the classical layer.
    let pair_secret = pair.map(|pair| pair.secret);
    let ticket = match &pair_secret {
        Some(secret) => Some(lu::pair_lane_ticket(secret, &link_id)),
        None if claim => None,
        // TASK-594: a ticket this node earned under its own name would name
        // it on a Link opened under a throwaway one.
        None if state.link_pq.masks.contains_key(&link_id) => None,
        None => state.link_pq.held.get(&dest, now).copied(),
    };
    let me = match state.link_pq.masks.get(&link_id) {
        Some(mask) => Arc::clone(mask),
        None => Arc::clone(me),
    };
    let started = crate::blocking::spawn(move || {
        let resp = match ticket {
            Some(ticket) => {
                lu::initiator_start_with_ticket(tb, supported, key, &me, &my_dest, ticket)
            }
            None => lu::initiator_start(tb, supported, key, &me, &my_dest, claim),
        }?;
        Ok(match pair_secret {
            Some(secret) => resp.on_pair_link(secret),
            None => resp,
        })
    })
    .await;
    let resp = match started {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            finish_failure(
                link_id,
                Some(dest),
                None,
                LinkPqFailure::of(&e),
                transport,
                events_tx,
                state,
            )
            .await;
            return;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M1 task failed");
            finish_failure(
                link_id,
                Some(dest),
                None,
                LinkPqFailure::Codec,
                transport,
                events_tx,
                state,
            )
            .await;
            return;
        }
    };
    if needs_bundle {
        note(events_tx, LinkPqCounter::ResponderKeyInline);
    }
    note(events_tx, LinkPqCounter::UpgradeStarted);
    let m1_len = resp.m1_len();
    send_0x13(transport, link_id, &lu::encode_announce(m1_len), state).await;
    let now = clock.now();
    state.link_pq.flights.insert(
        link_id,
        Flight {
            started: now,
            last_progress: now,
            m1_len,
            dest: Some(dest),
            needs_bundle,
            neighbour: None,
            stage: Stage::AwaitAck {
                resp,
                last_announce: now,
            },
        },
    );
}

// ─────────────────────────────── the quarantine ──────────────────────────────

/// A Link packet before any other dispatch. `true` when the upgrade consumed
/// it; `false` hands it to the normal path.
///
/// - `Classical`: only `0x13` is taken — R's admission (§3.2 item 2).
/// - `Upgrading` (§3.6 I2): keepalive, `LRRTT`, `LINKCLOSE` and the Resource
///   contexts go on (the Resource half of the quarantine is in the
///   context); `0x13` is the stage's; anything else is dropped and, if the
///   Link key opens it, counted.
/// - `Upgraded`: what `base'` does not open is `unopened_after_switch`
///   (§5.3 item 4); `0x13` never reaches the normal path.
pub(super) async fn intercept<T: Transport>(
    data: &DataPacket,
    link_id: [u8; 16],
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let LoopEnv {
        clock,
        my_propagation_dest,
        events_tx,
        ..
    } = *env;
    match Phase::of(state, &link_id) {
        Phase::Gone => false,
        Phase::Classical => {
            if data.context != CTX {
                return false;
            }
            on_announce(
                data,
                link_id,
                clock,
                transport,
                events_tx,
                my_propagation_dest,
                state,
            )
            .await;
            true
        }
        Phase::Upgrading(stage) => match data.context {
            min_packet::CONTEXT_KEEPALIVE
            | min_packet::CONTEXT_LINKCLOSE
            | min_packet::LRRTT_CONTEXT => false,
            c if is_resource_context(c)
                && state.resources.resource_links.contains_key(&link_id) =>
            {
                false
            }
            CTX => {
                on_upgrading_0x13(data, link_id, stage, clock, transport, events_tx, state).await;
                true
            }
            _ => {
                quarantine(data, link_id, events_tx, state);
                true
            }
        },
        Phase::Upgraded => {
            if is_resource_context(data.context) {
                return false;
            }
            let (consumed, first, message) =
                on_upgraded_packet(data, link_id, clock, events_tx, state);
            if first {
                reack_after_switch(link_id, clock, transport, events_tx, state).await;
            }
            match message {
                Some(PairMessage::Rekey(message)) => {
                    on_pair_rekey(message, link_id, clock, transport, state).await;
                }
                Some(PairMessage::Clock(unix_secs)) => {
                    on_pair_clock(unix_secs, link_id, clock, transport, events_tx, state).await;
                }
                None => {}
            }
            consumed
        }
    }
}

/// The replay check before the packet is opened, as on the normal path
/// (`handle_incoming_link_data`): a byte copy is a replay. A resend is sealed
/// afresh, so it passes (N23). The nonce is spent only by a packet that
/// opened — [`record_nonce`] (TASK-197).
fn fresh_nonce(data: &DataPacket, clock: Clock, state: &NodeLoopState) -> bool {
    let Some(nonce_id) = nonce_id_of(data) else {
        return false;
    };
    if !state
        .nonce_tracker
        .is_replay(&nonce_id, clock.unix_ms_i64())
    {
        return true;
    }
    debug!("LINK-PQ-UPGRADE: replayed upgrade packet dropped");
    false
}

/// TASK-197: spend the nonce of an upgrade packet that opened.
fn record_nonce(data: &DataPacket, clock: Clock, state: &mut NodeLoopState) {
    if let Some(nonce_id) = nonce_id_of(data) {
        state.nonce_tracker.record(nonce_id, clock.unix_ms_i64());
    }
}

fn nonce_id_of(data: &DataPacket) -> Option<[u8; 32]> {
    let nonce24 = min_crypto::link_nonce_of(&data.encrypted_token)?;
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    Some(nonce_id)
}

/// The Link's key, our receiving direction and our role.
fn link_keys(
    state: &NodeLoopState,
    link_id: &[u8; 16],
) -> Option<(Zeroizing<[u8; 64]>, u8, crate::link::state::LinkRole)> {
    state
        .link_registry
        .get(link_id)
        .map(|s| (Zeroizing::new(*s.derived_key), s.role.rx_dir(), s.role))
}

fn open(key: &[u8; 64], link_id: &[u8; 16], rx_dir: u8, data: &DataPacket) -> Option<Vec<u8>> {
    min_crypto::open_link(key, link_id, rx_dir, data.context, &data.encrypted_token)
        .ok()
        .map(|(_, plain)| plain)
}

/// §3.6 I2: a packet outside the allow-list of an upgrading Link.
fn quarantine(
    data: &DataPacket,
    link_id: [u8; 16],
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) {
    let Some((key, rx_dir, _)) = link_keys(state, &link_id) else {
        return;
    };
    // TASK-304 pq N-1: I in `AwaitDone` also tries the pending `base'` — R
    // may have switched before its M4 arrived, and that loss is counted too.
    let pending_base = match state.link_pq.flights.get(&link_id).map(|f| &f.stage) {
        Some(Stage::AwaitDone { done }) => Some(Zeroizing::new(*done.pending_base())),
        _ => None,
    };
    let opened = open(&key, &link_id, rx_dir, data).is_some()
        || pending_base.is_some_and(|base| open(&base, &link_id, rx_dir, data).is_some());
    if opened {
        note(events_tx, LinkPqCounter::QuarantineDrop);
        debug!(
            link_id = %hex::encode(link_id),
            context = data.context,
            "LINK-PQ-UPGRADE: quarantine drop"
        );
    }
}

/// Is `plain` an M4 (header only, type `0x04`)?
fn is_m4(plain: &[u8]) -> bool {
    plain.len() == lu::HEADER_LEN
        && plain[0] == lu::LINK_PQ_UPGRADE_MAGIC
        && plain[2] == lu::MSG_UPG_DONE
}

/// After the switch (§5.3 item 4, §3.2 item 6): whether the packet is
/// consumed, whether it was I's first under `base'` at R, and the message of
/// the pair it carried (TASK-595, TASK-871).
fn on_upgraded_packet(
    data: &DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> (bool, bool, Option<PairMessage>) {
    let Some((key, rx_dir, role)) = link_keys(state, &link_id) else {
        return (false, false, None);
    };
    if data.context == CTX {
        if !fresh_nonce(data, clock, state) {
            return (true, false, None);
        }
        let Some(plain) = open(&key, &link_id, rx_dir, data) else {
            note(events_tx, LinkPqCounter::UnopenedAfterSwitch);
            return (true, false, None);
        };
        record_nonce(data, clock, state);
        state.link_registry.note_inbound(&link_id, clock.now());
        let first = note_peer_packet(&link_id, state);
        // I: R's M4 resend that came after the switch. R: the only `0x13`
        // I sends after `Upgraded` are the offer of a pair secret and its
        // clock.
        if role == crate::link::state::LinkRole::Initiator && is_m4(&plain) {
            note(events_tx, LinkPqCounter::StaleDuplicate);
        }
        // An offer goes I→R and its answer R→I; either the other way round
        // is nobody's message.
        let rekey = lu::parse_pair_rekey(&plain).filter(|message| {
            let offered_to_r = role == crate::link::state::LinkRole::Responder;
            (*message == lu::PairRekey::Offer) == offered_to_r
        });
        let message = rekey
            .map(PairMessage::Rekey)
            .or_else(|| lu::parse_pair_clock(&plain).map(PairMessage::Clock));
        return (true, first, message);
    }
    if open(&key, &link_id, rx_dir, data).is_some() {
        return (false, note_peer_packet(&link_id, state), None);
    }
    note(events_tx, LinkPqCounter::UnopenedAfterSwitch);
    (true, false, None)
}

/// What the ends of an upgraded pair Link say to each other in a `0x13`
/// packet.
enum PairMessage {
    /// TASK-595: the pair moves to a secret of its own.
    Rekey(lu::PairRekey),
    /// TASK-871: the sender's clock, Unix seconds.
    Clock(u64),
}

/// TASK-871: this node's clock to the proved contact of a pair Link.
async fn tell_clock<T: Transport>(
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if pair_of_upgraded_link(&link_id, state).is_none() {
        return;
    }
    let told = lu::encode_pair_clock(lu::LINK_PQ_UPGRADE_V1, clock.unix_secs());
    send_0x13(transport, link_id, &told, state).await;
}

/// TASK-871: the contact's clock, told on a Link of the pair. I tells first,
/// after the switch; R answers with its own.
async fn on_pair_clock<T: Transport>(
    unix_secs: u64,
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some((peer, ..)) = pair_of_upgraded_link(&link_id, state) else {
        return;
    };
    super::peer_clock::heard(peer, unix_secs, events_tx, state);
    let is_r = state
        .link_registry
        .get(&link_id)
        .is_some_and(|session| session.role == crate::link::state::LinkRole::Responder);
    if is_r {
        tell_clock(link_id, clock, transport, state).await;
    }
}

/// The proved contact of the pair Link `link_id`, the secret the Link was
/// opened with and the Link's key; `None` on a Link that is no pair's or
/// not upgraded.
fn pair_of_upgraded_link(
    link_id: &[u8; 16],
    state: &NodeLoopState,
) -> Option<(
    [u8; ADDRESS_LEN],
    min_crypto::rendezvous::RendezvousSecret,
    Zeroizing<[u8; 64]>,
)> {
    let peer = state.link_registry.verified_peer(link_id)?.address;
    let session = state.link_registry.get(link_id)?;
    let pair = session.pq.pair.as_ref()?;
    (pair.peer == Some(peer)).then(|| {
        (
            peer,
            pair.secret.clone(),
            Zeroizing::new(*session.derived_key),
        )
    })
}

/// TASK-595, I after the switch: a pair still living on the secret of a
/// contact card moves to a secret of its own. Everyone who saw the card
/// knows the card's secret; the Link's upgraded key only its two proved
/// ends, and the new secret is derived from both, so it never travels. It
/// is listened on from now; the pair moves when R answers
/// ([`on_pair_rekey`]) or comes on one of its addresses (`pair_admits`).
async fn offer_pair_rekey<T: Transport>(
    link_id: [u8; 16],
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some((peer, secret, key)) = pair_of_upgraded_link(&link_id, state) else {
        return;
    };
    // The upgrade proved the pair's contact at the other end. A `LinkProof`
    // alone does not: on a card's secret anyone who saw the card signs one.
    state.rendezvous.answered(&peer);
    // A Link on the secret kept beside the current one: the contact was
    // found there and nowhere else — it holds no later secret (restored
    // from a backup taken before the pair moved), and the pair moves anew.
    let to_move = matches!(
        state.store.rendezvous_get(&peer),
        Ok(Some(held)) if (held.card_born && *held.current == *secret)
            || held.candidate.as_ref().is_some_and(|kept| **kept == *secret)
    );
    if !to_move {
        return;
    }
    let me = state.rendezvous.me();
    let next = min_crypto::rendezvous::rendezvous_rekey(&secret, &key[..], &me, &peer);
    match state.store.rendezvous_rekey_offer(&peer, &next) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "TASK-595: the offered pair secret not stored");
            return;
        }
    }
    state.rendezvous.load(&state.store);
    state
        .link_pq
        .rekeys
        .insert(peer, crate::link::pq::PairRekeyOffer { link_id, next });
    let offer = lu::encode_pair_rekey(lu::LINK_PQ_UPGRADE_V1, lu::PairRekey::Offer);
    send_0x13(transport, link_id, &offer, state).await;
    debug!(peer = %hex::encode(peer), "TASK-595: a pair secret of its own offered");
}

/// TASK-595: a pair-rekey message on an upgraded pair Link.
///
/// R on an offer moves the pair at once — I listens on the new secret
/// already — and answers. Two offers that cross (each end dialled the
/// other) would leave the ends on different secrets: the end with the
/// lower address keeps its own offer and ignores the other's, the end with
/// the higher address accepts and drops its own.
///
/// I on the answer moves too. A lost answer costs nothing: R reaches I on
/// the new secret, which I listens on, and I moves then.
async fn on_pair_rekey<T: Transport>(
    message: lu::PairRekey,
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some((peer, secret, key)) = pair_of_upgraded_link(&link_id, state) else {
        return;
    };
    let me = state.rendezvous.me();
    let now_ms = clock.unix_ms_i64();
    let moved = match message {
        lu::PairRekey::Offer => {
            if state.link_pq.rekeys.contains_key(&peer) && me < peer {
                debug!(peer = %hex::encode(peer), "TASK-595: crossed offers, the own one stands");
                return;
            }
            let next = min_crypto::rendezvous::rendezvous_rekey(&secret, &key[..], &peer, &me);
            state
                .store
                .rendezvous_rekey_accept(&peer, &secret, &next, now_ms)
        }
        lu::PairRekey::Ack => {
            let Some(offer) = state.link_pq.rekeys.get(&peer) else {
                return;
            };
            if offer.link_id != link_id {
                return;
            }
            state
                .store
                .rendezvous_rekey_done(&peer, &offer.next, now_ms)
        }
    };
    match moved {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "TASK-595: the pair's new secret not stored");
            return;
        }
    }
    state.link_pq.rekeys.remove(&peer);
    state.rendezvous.load(&state.store);
    info!(
        peer = %hex::encode(peer),
        "TASK-595: the pair moved off the secret of its card"
    );
    if message == lu::PairRekey::Offer {
        let ack = lu::encode_pair_rekey(lu::LINK_PQ_UPGRADE_V1, lu::PairRekey::Ack);
        send_0x13(transport, link_id, &ack, state).await;
    }
}

/// R: I's first packet under `base'` ends the M4 resends (§6.2). `true`
/// when this was that packet.
fn note_peer_packet(link_id: &[u8; 16], state: &mut NodeLoopState) -> bool {
    let first = state
        .link_pq
        .flights
        .get(link_id)
        .is_some_and(Flight::is_done);
    if first {
        state.link_pq.flights.remove(link_id);
    }
    first
}

/// R, TASK-170 §7.3: the acks of I's pairs go once I is known to have
/// switched — its first packet under `base'` — or, when none came, after
/// the last M4 resend. Sent with M4 they would reach an I still in
/// `AwaitDone`, which drops them whenever that M4 is the one lost.
async fn reack_after_switch<T: Transport>(
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(peer) = state
        .link_registry
        .verified_peer(&link_id)
        .map(|peer| peer.address)
    else {
        return;
    };
    super::recv_pair::reack_on_link(link_id, peer, clock, transport, events_tx, state).await;
}

// ─────────────────────────────── `0x13` packets ──────────────────────────────

/// A `0x13` packet on a classical Link: at R an `ANNOUNCE` to admit or refuse
/// (§3.2 item 2); at I, whose classical Links do not upgrade, a drop.
async fn on_announce<T: Transport>(
    data: &DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    my_propagation_dest: &Option<Destination>,
    state: &mut NodeLoopState,
) {
    let Some((key, rx_dir, role)) = link_keys(state, &link_id) else {
        return;
    };
    if !fresh_nonce(data, clock, state) {
        return;
    }
    let Some(plain) = open(&key, &link_id, rx_dir, data) else {
        debug!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: 0x13 did not open");
        return;
    };
    record_nonce(data, clock, state);
    state.link_registry.note_inbound(&link_id, clock.now());
    if role == crate::link::state::LinkRole::Initiator {
        debug!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: 0x13 on a classical Link we opened");
        return;
    }
    let Ok(m1_len) = lu::parse_announce(&plain) else {
        note(events_tx, LinkPqCounter::AnnounceNotAdmitted);
        return;
    };
    let Some(session) = state.link_registry.get(&link_id) else {
        return;
    };
    let facts = AdmissionFacts {
        responder: session.role == crate::link::state::LinkRole::Responder,
        // §16.2 D1: every node answers on its `lxmf.delivery`; only a PN
        // has an `lxmf.propagation` to answer on.
        upgrade_destination: match session.target_kind {
            crate::link::state::LinkTargetKind::Propagation => my_propagation_dest.is_some(),
            crate::link::state::LinkTargetKind::Delivery => true,
            // `CHANNEL-S1`: a card fetch carries only public, hybrid-signed
            // bytes, and the address is plain in the LR — an upgrade would
            // hide nothing, so the channel key has no M2 to sign.
            crate::link::state::LinkTargetKind::Channel { .. } => false,
            // TASK-657: no M2 under the node's own identity on the
            // temporary address.
            crate::link::state::LinkTargetKind::Visible { .. } => false,
        },
        enabled: state.link_pq.enabled(),
        has_tb: session.pq.tb.is_some(),
        classical: session.pq.security == LinkSecurity::Classical,
        carried_payload: session.pq.carried_payload,
        identified: session.verified_identity.is_some(),
        resources_in_flight: state
            .resources
            .resource_links
            .get(&link_id)
            .is_some_and(|c| c.incoming_count() > 0 || c.has_outgoing()),
        m1_len,
    };
    let neighbour = session.source;
    if let Err(why) = admission(&facts) {
        debug!(link_id = %hex::encode(link_id), ?why, "LINK-PQ-UPGRADE: ANNOUNCE not admitted");
        note(events_tx, LinkPqCounter::AnnounceNotAdmitted);
        return;
    }
    state
        .link_registry
        .set_upgrading(&link_id, UpgradeStage::AwaitInit);
    state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(
                *key,
                link_id,
                crate::link::state::LinkRole::Responder,
                state.link_registry.mtu(&link_id),
            )
        })
        .set_upgrade_gate(vec![usize::from(m1_len)]);
    let now = clock.now();
    state.link_pq.flights.insert(
        link_id,
        Flight {
            started: now,
            last_progress: now,
            m1_len,
            dest: None,
            needs_bundle: false,
            neighbour,
            stage: Stage::AwaitInit,
        },
    );
    note(events_tx, LinkPqCounter::UpgradeStarted);
    send_0x13(transport, link_id, &lu::encode_announce_ack(m1_len), state).await;
}

/// A `0x13` packet in quarantine: the stage's own message, a late copy of a
/// passed stage (`stale_duplicate`), another `m1_len` (`m1_len_conflict`), or
/// neither (`quarantine_drops`) — §3.2 item 2.
async fn on_upgrading_0x13<T: Transport>(
    data: &DataPacket,
    link_id: [u8; 16],
    stage: UpgradeStage,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some((key, rx_dir, _)) = link_keys(state, &link_id) else {
        return;
    };
    let Some(m1_len) = state.link_pq.flights.get(&link_id).map(|f| f.m1_len) else {
        return;
    };
    if !fresh_nonce(data, clock, state) {
        return;
    }
    if stage == UpgradeStage::AwaitDone {
        on_await_done(
            data, link_id, &key, rx_dir, m1_len, clock, transport, events_tx, state,
        )
        .await;
        return;
    }
    let Some(plain) = open(&key, &link_id, rx_dir, data) else {
        debug!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: 0x13 did not open");
        return;
    };
    record_nonce(data, clock, state);
    state.link_registry.note_inbound(&link_id, clock.now());
    let passed = |parsed: Result<u16, lu::CodecError>| match parsed {
        Ok(len) if len == m1_len => LinkPqCounter::StaleDuplicate,
        Ok(_) => LinkPqCounter::M1LenConflict,
        Err(_) => LinkPqCounter::QuarantineDrop,
    };
    match stage {
        UpgradeStage::AwaitInit => match lu::parse_announce(&plain) {
            // A duplicate: ACK again, sealed afresh (§3.2 item 6).
            Ok(len) if len == m1_len => {
                send_0x13(transport, link_id, &lu::encode_announce_ack(m1_len), state).await;
            }
            Ok(_) => note(events_tx, LinkPqCounter::M1LenConflict),
            Err(_) => note(events_tx, LinkPqCounter::QuarantineDrop),
        },
        UpgradeStage::AwaitFin => note(events_tx, passed(lu::parse_announce(&plain))),
        UpgradeStage::AwaitResp => note(events_tx, passed(lu::parse_announce_ack(&plain))),
        UpgradeStage::AwaitAck => match lu::check_announce_ack(&plain, m1_len) {
            Ok(()) => on_ack(link_id, clock, transport, events_tx, state).await,
            Err(lu::UpgradeError::AckMismatch { .. }) => {
                fail(
                    link_id,
                    LinkPqFailure::AckMismatch,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            Err(_) => note(events_tx, LinkPqCounter::QuarantineDrop),
        },
        UpgradeStage::AwaitDone => unreachable!("handled above"),
    }
}

/// I0 → I1: the `ACK` echoed our `m1_len`; M1 goes out uncompressed.
async fn on_ack<T: Transport>(
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let resp = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitAck { resp, .. } => resp,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            return;
        }
    };
    if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
        rctx.set_upgrade_gate(resp.expected_m2_lens());
    }
    state
        .link_registry
        .set_upgrading(&link_id, UpgradeStage::AwaitResp);
    let sent = send_upgrade_message(transport, link_id, resp.m1(), state).await;
    flight.stage = Stage::AwaitResp { resp };
    flight.note_progress(clock.now());
    state.link_pq.flights.insert(link_id, flight);
    if !sent {
        fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
    }
}

/// I2: a `0x13` packet in `AwaitDone`. Under the pending `base'` it is M4 or
/// a rewritten context (§3.2 item 5); under `base_classic` it is a late
/// `ACK`.
#[allow(clippy::too_many_arguments)]
async fn on_await_done<T: Transport>(
    data: &DataPacket,
    link_id: [u8; 16],
    base_classic: &[u8; 64],
    rx_dir: u8,
    m1_len: u16,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let done = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitDone { done } => done,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            return;
        }
    };
    let pending_base = Zeroizing::new(*done.pending_base());
    if let Some(plain) = open(&pending_base, &link_id, rx_dir, data) {
        record_nonce(data, clock, state);
        state.link_registry.note_inbound(&link_id, clock.now());
        match lu::initiator_on_m4(done, &plain) {
            Ok(lu::DoneStep::Upgraded(outcome)) => {
                let peer = outcome.peer.address;
                if !switch(link_id, &outcome.base, outcome.peer, clock.now(), state) {
                    return;
                }
                note(events_tx, LinkPqCounter::UpgradeOk);
                state.profile_push.link_up(peer);
                info!(
                    link_id = %hex::encode(link_id),
                    peer = %hex::encode(peer),
                    "LINK-PQ-UPGRADE: Link upgraded (I)"
                );
                emit(
                    events_tx,
                    NodeEvent::LinkEstablished {
                        link_id,
                        role: crate::link::state::LinkRole::Initiator,
                    },
                );
                emit(events_tx, NodeEvent::LinkPqUpgraded { link_id, peer });
                // `PROP-PEER-PQ-CHANNEL`: the deferred action of §5.3 item 1.
                // It is the only payload of this Link before the caller's
                // next move, and it goes under the key the switch installed.
                super::peer_channel::on_upgraded(peer, link_id, transport, state).await;
                // `LINK-PQ-ALL-LEGS`: the same item, for a client leg. Only
                // one of the two boundaries holds anything for a given Link
                // — they are raised by different callers and keyed apart —
                // so both are asked and at most one answers.
                super::client_channel::on_upgraded(link_id, clock, transport, events_tx, state)
                    .await;
                // TASK-170 §7.3: R switched at M3, so the acks of its pairs
                // open there now.
                super::recv_pair::reack_on_link(link_id, peer, clock, transport, events_tx, state)
                    .await;
                offer_pair_rekey(link_id, transport, state).await;
                tell_clock(link_id, clock, transport, state).await;
            }
            Ok(lu::DoneStep::NotM4(done)) => {
                flight.stage = Stage::AwaitDone { done };
                state.link_pq.flights.insert(link_id, flight);
                note(events_tx, LinkPqCounter::QuarantineDrop);
            }
            Ok(lu::DoneStep::Refused(reason)) => {
                on_refused(link_id, reason, clock, events_tx, state);
                finish_failure(
                    link_id,
                    flight.dest,
                    Some(pending_base),
                    LinkPqFailure::LinkClosed,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            Err(e) => {
                finish_failure(
                    link_id,
                    flight.dest,
                    Some(pending_base),
                    LinkPqFailure::of(&e),
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
        }
        return;
    }
    flight.stage = Stage::AwaitDone { done };
    state.link_pq.flights.insert(link_id, flight);
    let Some(plain) = open(base_classic, &link_id, rx_dir, data) else {
        debug!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: 0x13 opened under neither key");
        return;
    };
    record_nonce(data, clock, state);
    state.link_registry.note_inbound(&link_id, clock.now());
    let counter = match lu::parse_announce_ack(&plain) {
        Ok(len) if len == m1_len => LinkPqCounter::StaleDuplicate,
        Ok(_) => LinkPqCounter::M1LenConflict,
        Err(_) => LinkPqCounter::QuarantineDrop,
    };
    note(events_tx, counter);
}

// ─────────────────────────────── Resource messages ───────────────────────────

/// What the Resource context reported about one packet, for the upgrade.
pub(super) struct ResourceUpgrade {
    pub(super) opened: bool,
    pub(super) quarantine_drops: u64,
    pub(super) message: Option<Vec<u8>>,
    pub(super) rx_failed: bool,
    /// TASK-375: the packet moved an upgrade transfer forward.
    pub(super) progressed: bool,
}

/// The Resource half: `before` is where the Link stood when the packet came.
/// M1, M2 and M3 are dispatched by stage; the sends of the context (the PRF
/// of M3 among them) already went out, so R's switch follows its PRF (§5.3
/// item 3).
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_resource_outcome<T: Transport>(
    link_id: [u8; 16],
    before: Phase,
    out: ResourceUpgrade,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_propagation_dest: &Option<Destination>,
    eager_prekey: bool,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let stage = match before {
        Phase::Upgraded => {
            if out.opened {
                if note_peer_packet(&link_id, state) {
                    reack_after_switch(link_id, clock, transport, events_tx, state).await;
                }
            } else {
                note(events_tx, LinkPqCounter::UnopenedAfterSwitch);
            }
            return;
        }
        Phase::Upgrading(stage) => stage,
        Phase::Gone | Phase::Classical => return,
    };
    if let Some(sink) = events_tx.as_ref() {
        sink.note_link_pq_n(LinkPqCounter::QuarantineDrop, out.quarantine_drops);
    }
    if out.progressed {
        if let Some(flight) = state.link_pq.flights.get_mut(&link_id) {
            flight.note_progress(clock.now());
        }
    }
    if out.rx_failed {
        fail(
            link_id,
            LinkPqFailure::ResourceRx,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    let Some(message) = out.message else {
        return;
    };
    let role = state.link_registry.get(&link_id).map(|s| s.role);
    match (role, stage) {
        (Some(crate::link::state::LinkRole::Responder), UpgradeStage::AwaitInit) => {
            on_m1(
                link_id,
                message,
                clock,
                me,
                my_propagation_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        (Some(crate::link::state::LinkRole::Initiator), UpgradeStage::AwaitResp) => {
            on_m2(link_id, message, clock, me, transport, events_tx, state).await;
        }
        (Some(crate::link::state::LinkRole::Responder), UpgradeStage::AwaitFin) => {
            on_m3(
                link_id,
                message,
                clock,
                me,
                eager_prekey,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        _ => note(events_tx, LinkPqCounter::QuarantineDrop),
    }
}

// ──────────────────────────── switch and failure ─────────────────────────────

/// §5.3 item 2, one step: `base'` into the registry with the proved peer, a
/// new Resource context under `base'`, and the old context's declared bytes
/// back to the global budget (item 6). Outgoing transfers of the old context
/// are not failed: they were the upgrade's own.
fn switch(
    link_id: [u8; 16],
    base: &[u8; 64],
    peer: lu::VerifiedPeer,
    now: std::time::Instant,
    state: &mut NodeLoopState,
) -> bool {
    let Some(role) = state.link_registry.get(&link_id).map(|s| s.role) else {
        return false;
    };
    let peer_addr = peer.address;
    let peer_node = crate::propagation::peer::propagation_dest_of(&peer.identity);
    if !state.link_registry.upgrade(&link_id, base, peer) {
        return false;
    }
    // TASK-497: the one place both ends bind a Link to a proved peer; the
    // pair bug report pairs only the Links named on this target.
    tracing::info!(
        target: crate::DIAG_PAIR_LINK_TARGET,
        link_id = %hex::encode(link_id),
        peer = %hex::encode(peer_addr),
        "Link bound to the peer its upgrade proved"
    );
    // A pair Link needs no ticket kept: its next Link derives one anew.
    let on_pair_link = state
        .link_registry
        .get(&link_id)
        .is_some_and(|s| s.pq.pair.is_some());
    // TASK-594: nor does a Link opened under a throwaway identity: its
    // ticket, shown later under this node's own name, would tie the two.
    let masked = state.link_pq.masks.remove(&link_id).is_some();
    if !on_pair_link
        && !masked
        && (role == crate::link::state::LinkRole::Initiator
            || related(&peer_addr, peer_node, state))
    {
        state.link_pq.note_lane_ticket(role, base, peer_addr, now);
    }
    let mut rctx =
        ResourceLinkContext::new(*base, link_id, role, state.link_registry.mtu(&link_id));
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    if let Some(old) = state.resources.resource_links.insert(link_id, rctx) {
        state
            .resources
            .resource_budget
            .release(old.incoming_declared_bytes());
    }
    true
}

/// R issues a lane ticket only to an initiator it has a relation
/// with — a propagation peer from the operator's list, the client's own
/// propagation node, or an address the node itself wrote to. An upgrade
/// alone costs one anonymous M1, so tickets for it would let N identities
/// fill the known lanes' ceiling. A store error counts as no relation.
///
/// The node lists are matched by `peer_node`, the `lxmf.propagation` address
/// of the proved identity: a propagation node delivering to its client acts
/// from its `lxmf.delivery`, while the client's config names the other one.
fn related(
    peer: &[u8; ADDRESS_LEN],
    peer_node: Option<[u8; ADDRESS_LEN]>,
    state: &NodeLoopState,
) -> bool {
    let listed = |addr: &[u8; ADDRESS_LEN]| {
        state.propagation.peer_table.contains(addr)
            || state.link_pq.settings.own_node.as_ref() == Some(addr)
    };
    if listed(peer) || peer_node.as_ref().is_some_and(listed) {
        return true;
    }
    state.store.outbox_has_any_to(peer).unwrap_or_else(|e| {
        warn!(error = %e, "LINK-PQ-UPGRADE: relation unknown, no lane ticket");
        false
    })
}

/// Fail the upgrade of `link_id` with its flight's destination and keys.
async fn fail<T: Transport>(
    link_id: [u8; 16],
    reason: LinkPqFailure,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let flight = state.link_pq.flights.remove(&link_id);
    let dest = flight.as_ref().and_then(|f| f.dest);
    let pending_base = flight.and_then(|f| match f.stage {
        Stage::AwaitDone { done } => Some(Zeroizing::new(*done.pending_base())),
        _ => None,
    });
    finish_failure(
        link_id,
        dest,
        pending_base,
        reason,
        transport,
        events_tx,
        state,
    )
    .await;
}

/// TASK-595: R proved itself and refused the Link. `REFUSAL_CARD_TAKEN` on
/// a pair's Link means the pair's secret came from a card somebody else
/// used: the pair is marked, so that the owner's next card replaces the
/// secret, and the app hears of it once. On any other Link the word means
/// nothing and only the Link closes.
fn on_refused(
    link_id: [u8; 16],
    reason: u8,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if reason != lu::REFUSAL_CARD_TAKEN {
        return;
    }
    let Some((peer, secret)) = state
        .link_registry
        .get(&link_id)
        .and_then(|s| s.pq.pair.as_ref())
        .and_then(|pair| Some((pair.peer?, pair.secret.clone())))
    else {
        return;
    };
    // The secret this Link was dialled with: the pair may hold another by
    // now, and the refusal says nothing about that one.
    match state
        .store
        .rendezvous_mark_taken(&peer, &secret, clock.unix_ms_i64())
    {
        Ok(true) => {
            info!(
                peer = %hex::encode(peer),
                "TASK-595: the contact's card was used by somebody else"
            );
            emit(events_tx, NodeEvent::ContactCardTaken { peer });
        }
        Ok(false) => {}
        Err(e) => warn!(error = %e, "TASK-595: the refused pair not marked"),
    }
}

/// §6.2: report, close the Link and clear its satellites. `LINKCLOSE` goes
/// under the Link's key, and I in `AwaitDone` also under the pending `base'`
/// — R may have switched already, and would otherwise hold the Link 725 s.
async fn finish_failure<T: Transport>(
    link_id: [u8; 16],
    dest: Option<[u8; ADDRESS_LEN]>,
    pending_base: Option<Zeroizing<[u8; 64]>>,
    reason: LinkPqFailure,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    report_failure(events_tx, dest, Some(link_id), reason);
    super::peer_channel::note_failure(state, dest, reason);
    super::client_channel::note_failure(link_id, reason, events_tx, state);
    close_link(
        link_id,
        pending_base,
        transport,
        events_tx,
        state,
        "link pq upgrade failed",
    )
    .await;
}

/// `LINKCLOSE` under the Link's key (and under `pending_base`, the key the
/// peer may already have switched to), then the Link and its satellites go.
pub(super) async fn close_link<T: Transport>(
    link_id: [u8; 16],
    pending_base: Option<Zeroizing<[u8; 64]>>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    why: &'static str,
) {
    if let Some(session) = state.link_registry.close(&link_id) {
        let dir = session.role.tx_dir();
        let keys = std::iter::once(&*session.derived_key).chain(pending_base.as_deref());
        for key in keys {
            let pkt = crate::link::state::build_linkclose_packet(link_id, key, dir);
            transport.broadcast(pkt.to_bytes()).await;
        }
    }
    forget_link_satellites(
        &link_id,
        &mut state.resources.resource_links,
        &mut state.resources.resource_budget,
        &mut state.bundles.bundle_served,
        &mut state.propagation.sync_links,
        &mut state.resources.tracked_uploads,
        &mut state.ratchet_registry,
        &mut state.link_pq,
        &state.store,
        events_tx,
        why,
    );
}

// ─────────────────────────────── sending ─────────────────────────────────────

/// A `0x13` packet under the Link's current key, sealed afresh every time
/// (§3.2 item 6).
async fn send_0x13<T: Transport>(
    transport: &T,
    link_id: [u8; 16],
    plain: &[u8],
    state: &mut NodeLoopState,
) {
    // `&mut`: a shared borrow of the state held across the send would need
    // it to be `Sync`, and the store is not.
    let Some(session) = state.link_registry.get(&link_id) else {
        return;
    };
    let sealed = min_crypto::seal_link(
        &session.derived_key,
        &link_id,
        session.role.tx_dir(),
        CTX,
        0,
        plain,
    );
    let pkt = DataPacket::new_for_link(link_id, sealed, CTX);
    transport.broadcast(pkt.to_bytes()).await;
}

/// A `0x13` packet under `key` instead of the Link's own: R's word under
/// `base'` on a Link it does not switch (TASK-595, `UPG_REFUSED`).
async fn send_0x13_under<T: Transport>(
    transport: &T,
    link_id: [u8; 16],
    key: &[u8; 64],
    plain: &[u8],
    state: &mut NodeLoopState,
) {
    let Some(session) = state.link_registry.get(&link_id) else {
        return;
    };
    let sealed = min_crypto::seal_link(key, &link_id, session.role.tx_dir(), CTX, 0, plain);
    let pkt = DataPacket::new_for_link(link_id, sealed, CTX);
    transport.broadcast(pkt.to_bytes()).await;
}

/// M1–M3: a Resource without compression (§3.2 item 3).
async fn send_upgrade_message<T: Transport>(
    transport: &T,
    link_id: [u8; 16],
    message: &[u8],
    state: &mut NodeLoopState,
) -> bool {
    let Some(rctx) = state.resources.resource_links.get_mut(&link_id) else {
        return false;
    };
    for _ in 0..UPGRADE_SEND_ATTEMPTS {
        match rctx.start_send_upgrade(message, &random4(), &random4()) {
            Ok((ctx, payload)) => {
                let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                transport.broadcast(pkt.to_bytes()).await;
                return true;
            }
            Err(e) => debug!(error = %e, "LINK-PQ-UPGRADE: upgrade message start refused"),
        }
    }
    error!(link_id = %hex::encode(link_id), "LINK-PQ-UPGRADE: upgrade message not sent");
    false
}

// ─────────────────────────────── the tick ────────────────────────────────────

/// TASK-894: the connection that `links` went through is gone. A chat Link of
/// this node's own among them that was still being upgraded is given up now
/// and the contact sought anew: the far end may have died with it, its Min
/// restarted mid-handshake, and the message waited the flight's whole
/// deadline, 58 s (Redmi Note 8 Pro and Pixel 6a, 2026-12-27). The neighbour
/// still being on another connection says nothing: that one leads to the
/// restarted Min, or is as dead and about to drop, and the Link is bound to
/// neither (59 and 61 s, the same phones). A far end that lives costs one
/// more handshake. An established session is not touched
/// ([`super::ratchet_link::relink_stranded_sessions`]).
pub(super) async fn give_up_on_lost_neighbour<T: Transport>(
    links: &[[u8; min_packet::LINK_ID_LEN]],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for link_id in links {
        let upgrading = state
            .link_pq
            .flights
            .get(link_id)
            .is_some_and(|f| !f.is_done());
        let Some(peer) = state.client_legs.chat_peer(link_id).filter(|_| upgrading) else {
            continue;
        };
        info!(
            peer = %hex::encode(peer),
            link_id = %hex::encode(link_id),
            "TASK-894: the connection went in the middle of the handshake, sought anew"
        );
        fail(
            *link_id,
            LinkPqFailure::LinkClosed,
            transport,
            events_tx,
            state,
        )
        .await;
        super::command::request_secure_session(peer, me, transport, events_tx, state).await;
    }
}

/// On `resource_watchdog_tick` (1 s): failed receptions, LRs without LP,
/// deadlines, `ANNOUNCE` and M4 resends (§6.2). `resource_failed` are the
/// Links whose context gave up on the expected upgrade message, or on its
/// own unanswered one (TASK-378), this tick, with the reason.
pub(super) async fn on_tick<T: Transport>(
    resource_failed: Vec<([u8; 16], LinkPqFailure)>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for (link_id, reason) in resource_failed {
        if state
            .link_pq
            .flights
            .get(&link_id)
            .is_some_and(|f| !f.is_done())
        {
            fail(link_id, reason, transport, events_tx, state).await;
        }
    }
    let now = clock.now();
    let unproved: Vec<[u8; 16]> = state
        .link_pq
        .pending
        .iter()
        .filter(|(_, p)| now.saturating_duration_since(p.sent_at) >= p.lp_wait)
        .map(|(id, _)| *id)
        .collect();
    for id in unproved {
        if let Some(p) = state.link_pq.pending.remove(&id) {
            state.rendezvous.unproved(&p.link.dest_hash);
            report_failure(
                events_tx,
                Some(p.link.dest_hash),
                None,
                LinkPqFailure::Timeout,
            );
            super::peer_channel::note_failure(
                state,
                Some(p.link.dest_hash),
                LinkPqFailure::Timeout,
            );
            super::client_channel::note_failure(id, LinkPqFailure::Timeout, events_tx, state);
        }
    }
    // `LINK-PQ-ALL-LEGS`: a leg whose attempt vanished without naming a
    // reason — the Link died under it. The same rule `PeerChannels::look_up`
    // applies to the peer legs: an entry there is a promise, the engine and
    // the registry are the fact. Without this sweep a dropped Link would
    // leave an upload holding its outbox row for ever, and the delivery
    // tick's gate would never try again.
    let orphaned: Vec<[u8; 16]> = state
        .client_legs
        .link_ids()
        .into_iter()
        .filter(|id| {
            !state.link_pq.pending.contains_key(id)
                && !state.link_pq.flights.contains_key(id)
                && state.link_registry.verified_peer(id).is_none()
        })
        .collect();
    for id in orphaned {
        super::client_channel::note_failure(id, LinkPqFailure::LinkClosed, events_tx, state);
    }
    let links: Vec<[u8; 16]> = state.link_pq.flights.keys().copied().collect();
    for link_id in links {
        let Some(flight) = state.link_pq.flights.get(&link_id) else {
            continue;
        };
        if let Some(reason) = flight.expired(now) {
            fail(link_id, reason, transport, events_tx, state).await;
            continue;
        }
        let rtt = state.link_registry.rtt(&link_id);
        match flight.stage {
            Stage::AwaitAck { last_announce, .. }
                if now.saturating_duration_since(last_announce)
                    >= resend_period(rtt, lu::LINK_PQ_ANNOUNCE_RESEND_FLOOR) =>
            {
                let m1_len = flight.m1_len;
                send_0x13(transport, link_id, &lu::encode_announce(m1_len), state).await;
                if let Some(Flight {
                    stage: Stage::AwaitAck { last_announce, .. },
                    ..
                }) = state.link_pq.flights.get_mut(&link_id)
                {
                    *last_announce = now;
                }
                note(events_tx, LinkPqCounter::AnnounceResent);
            }
            Stage::Done {
                version,
                resends_left,
                last_sent,
            } if now.saturating_duration_since(last_sent)
                >= done_resend_period(rtt, resends_left) =>
            {
                if resends_left == 0 {
                    state.link_pq.flights.remove(&link_id);
                    reack_after_switch(link_id, clock, transport, events_tx, state).await;
                    continue;
                }
                send_0x13(transport, link_id, &lu::encode_m4(version), state).await;
                if let Some(Flight {
                    stage:
                        Stage::Done {
                            resends_left,
                            last_sent,
                            ..
                        },
                    ..
                }) = state.link_pq.flights.get_mut(&link_id)
                {
                    *resends_left -= 1;
                    *last_sent = now;
                }
            }
            _ => {}
        }
    }
}
