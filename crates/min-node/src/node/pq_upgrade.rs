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
    admission, budget_of, resend_period, AdmissionFacts, Budget, Flight, LinkPqCounter,
    LinkPqFailure, PendingPqLink, PqLeg, Stage,
};
use crate::link::state::{LinkSecurity, UpgradeStage};
use min_ratchet::link_upgrade as lu;
use tracing::error;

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
/// The outcome is returned as well as reported: `PROP-PEER-PQ-CHANNEL` is
/// asked for a session and has to answer with a name, and the events go
/// outside the loop.
#[allow(clippy::too_many_arguments)]
pub(super) async fn open_pq_link<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    leg: PqLeg,
    facts: Result<ResponderFacts, LinkPqFailure>,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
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
        PqLeg::Client | PqLeg::Delivery => (my_lxmf_dest.clone(), false),
    };
    let ResponderFacts { key, lp_wait } = match facts {
        Ok(facts) => facts,
        Err(reason) => return Err(refuse(reason)),
    };
    let core = match &key {
        lu::ResponderKey::Bound { identity, .. } => identity.to_bytes(),
        lu::ResponderKey::NeedsBundle { core } => core.to_bytes(),
    };
    let built = crate::link::initiator::build_direct_link_request(dest_hash, core);
    let link_id = built.pending.expected_link_id;
    transport.broadcast(built.lr.to_bytes()).await;
    state.link_pq.pending.insert(
        link_id,
        PendingPqLink {
            link: built.pending,
            key,
            my_dest,
            claim,
            sent_at: clock.now(),
            lp_wait,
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
        ..
    } = pending;
    let rtt = clock.now().saturating_duration_since(sent_at).as_secs_f64();
    start_on_proved_link(
        &link, lp, dk, key, my_dest, claim, rtt, clock, me, transport, events_tx, state,
    )
    .await;
}

/// I0 on a Link whose `LinkProof` has verified into `dk`. Both LP handlers
/// end here: the upgrade's own Link above, and the chat's, whose LR phase —
/// retransmits, the resend on an announce, restore's fallback — stays in
/// `PendingRatchetLink` (§16.5 D5). `rtt` is measured by the caller, from
/// the LR its phase sent last.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_on_proved_link<T: Transport>(
    link: &crate::link::initiator::PendingLink,
    lp: &min_packet::LinkProof,
    dk: [u8; 64],
    key: lu::ResponderKey,
    my_dest: Destination,
    claim: bool,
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
            ..Default::default()
        },
    });
    note_and_send_link_rtt(transport, link_id, rtt, state).await;
    let mut rctx = ResourceLinkContext::new(dk, link_id, crate::link::state::LinkRole::Initiator);
    // `AwaitAck` expects no advertisement.
    rctx.set_upgrade_gate(Vec::new());
    state.resources.resource_links.insert(link_id, rctx);

    let needs_bundle = matches!(key, lu::ResponderKey::NeedsBundle { .. });
    let supported = state.link_pq.settings.accepted;
    // §17.2: a leg without a claim shows the ticket this responder issued on
    // an earlier upgrade, if one is alive.
    let ticket = if claim {
        None
    } else {
        state.link_pq.held.get(&dest, now).copied()
    };
    let me = Arc::clone(me);
    let started = tokio::task::spawn_blocking(move || match ticket {
        Some(ticket) => lu::initiator_start_with_ticket(tb, supported, key, &me, &my_dest, ticket),
        None => lu::initiator_start(tb, supported, key, &me, &my_dest, claim),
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
            let (consumed, first) = on_upgraded_packet(data, link_id, clock, events_tx, state);
            if first {
                reack_after_switch(link_id, clock, transport, events_tx, state).await;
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
    min_crypto::open_link(key, link_id, rx_dir, &data.encrypted_token)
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
/// consumed, and whether it was I's first under `base'` at R.
fn on_upgraded_packet(
    data: &DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> (bool, bool) {
    let Some((key, rx_dir, role)) = link_keys(state, &link_id) else {
        return (false, false);
    };
    if data.context == CTX {
        if !fresh_nonce(data, clock, state) {
            return (true, false);
        }
        let Some(plain) = open(&key, &link_id, rx_dir, data) else {
            note(events_tx, LinkPqCounter::UnopenedAfterSwitch);
            return (true, false);
        };
        record_nonce(data, clock, state);
        state.link_registry.note_inbound(&link_id, clock.now());
        let first = note_peer_packet(&link_id, state);
        // I: R's M4 resend that came after the switch. R: silent — I sends
        // no `0x13` after `Upgraded` (I1).
        if role == crate::link::state::LinkRole::Initiator && is_m4(&plain) {
            note(events_tx, LinkPqCounter::StaleDuplicate);
        }
        return (true, first);
    }
    if open(&key, &link_id, rx_dir, data).is_some() {
        return (false, note_peer_packet(&link_id, state));
    }
    note(events_tx, LinkPqCounter::UnopenedAfterSwitch);
    (true, false)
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
            ResourceLinkContext::new(*key, link_id, crate::link::state::LinkRole::Responder)
        })
        .set_upgrade_gate(vec![usize::from(m1_len)]);
    state.link_pq.flights.insert(
        link_id,
        Flight {
            started: clock.now(),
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
            Ok(()) => on_ack(link_id, transport, events_tx, state).await,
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
            }
            Ok(lu::DoneStep::NotM4(done)) => {
                flight.stage = Stage::AwaitDone { done };
                state.link_pq.flights.insert(link_id, flight);
                note(events_tx, LinkPqCounter::QuarantineDrop);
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

/// R1: the claim decides the budget, then the PQ work (§3.5, §6.4).
#[allow(clippy::too_many_arguments)]
async fn on_m1<T: Transport>(
    link_id: [u8; 16],
    m1: Vec<u8>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let tb = state
        .link_registry
        .get(&link_id)
        .and_then(|s| s.pq.tb.clone());
    let neighbour = state.link_pq.flights.get(&link_id).map(|f| f.neighbour);
    let (Some(tb), Some(neighbour)) = (tb, neighbour) else {
        return;
    };
    let parsed = match lu::parse_m1(&m1) {
        Ok(parsed) => parsed,
        Err(e) => {
            debug!(%e, "LINK-PQ-UPGRADE: M1 did not parse");
            fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            return;
        }
    };
    // §6.4 item 1: the proved identity, read where item 6 writes it.
    let claim = parsed.claim().map(|c| {
        let proved = crate::pq_bundle_session::bound_identity(
            &c.addr,
            &state.paths.path_table,
            Some(&state.store),
        );
        (lu::verify_peer_claim(&tb, c, proved.as_ref()), c.addr)
    });
    match claim {
        Some((lu::ClaimVerdict::Unverifiable, _)) => {
            note(events_tx, LinkPqCounter::ClaimUnverifiable)
        }
        Some((lu::ClaimVerdict::Bad, _)) => note(events_tx, LinkPqCounter::ClaimBad),
        _ => {}
    }
    let now = clock.now();
    // §17.2: a ticket this node issued names a known initiator; any other is
    // counted and falls to the anonymous budget, like a missing one.
    let known = parsed.ticket().and_then(|ticket| {
        let addr = state.link_pq.issued.get(ticket, now).copied();
        note(
            events_tx,
            match addr {
                Some(_) => LinkPqCounter::TicketKnown,
                None => LinkPqCounter::TicketUnknown,
            },
        );
        addr
    });
    let budget = match known {
        Some(addr) => Budget::Known(addr),
        None => budget_of(claim, state.link_pq.settings.separate_peer_budget),
    };
    if let Err(reason) = state.link_pq.take_budget(budget, neighbour, now) {
        fail(link_id, reason, transport, events_tx, state).await;
        return;
    }
    // §16.2 D2: M2 is signed as the destination the LR named. The delivery
    // one is recomputed from `me`, as the node built `my_lxmf_dest`; a wrong
    // choice is refused by `responder_respond` (`WrongLocalDestination`)
    // before any work.
    let target = state.link_registry.get(&link_id).map(|s| s.target_kind);
    let my_dest = match target {
        Some(crate::link::state::LinkTargetKind::Propagation) => my_propagation_dest.clone(),
        Some(crate::link::state::LinkTargetKind::Delivery) => Destination::single_input(
            &me.public(),
            crate::propagation::peer::LXMF_APP_NAME,
            &[crate::propagation::peer::DELIVERY_ASPECT],
        )
        .ok(),
        Some(crate::link::state::LinkTargetKind::Channel { .. }) | None => None,
    };
    let Some(my_dest) = my_dest else {
        error!("LINK-PQ-UPGRADE: an admitted upgrade without the destination the LR named");
        fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
        return;
    };
    let accepted = state.link_pq.settings.accepted;
    let me = Arc::clone(me);
    let responded = tokio::task::spawn_blocking(move || {
        lu::responder_respond(&tb, &parsed, accepted, &me, &my_dest)
    })
    .await;
    match responded {
        Ok(Ok((fin, m2))) => {
            if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
                rctx.set_upgrade_gate(vec![fin.expected_m3_len()]);
            }
            state
                .link_registry
                .set_upgrading(&link_id, UpgradeStage::AwaitFin);
            let sent = send_upgrade_message(transport, link_id, &m2, state).await;
            if let Some(flight) = state.link_pq.flights.get_mut(&link_id) {
                flight.stage = Stage::AwaitFin { fin: Box::new(fin) };
            }
            if !sent {
                fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            }
        }
        Ok(Err(e)) => {
            fail(link_id, LinkPqFailure::of(&e), transport, events_tx, state).await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M2 task failed");
            fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
        }
    }
}

/// I1: check M2, build M3. A core-only key of R is replaced by the identity
/// M2 proved (I1.7); a part A that does not prove `dest_R` forgets the
/// unverified card (N16b).
async fn on_m2<T: Transport>(
    link_id: [u8; 16],
    m2: Vec<u8>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let resp = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitResp { resp } => resp,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::QuarantineDrop);
            return;
        }
    };
    let Some(base_classic) = state
        .link_registry
        .derived_key(&link_id)
        .map(Zeroizing::new)
    else {
        return;
    };
    let me = Arc::clone(me);
    let finished =
        tokio::task::spawn_blocking(move || lu::initiator_on_m2(resp, &m2, &me, &base_classic))
            .await;
    let dest = flight.dest;
    match finished {
        Ok(Ok((done, m3))) => {
            if let (true, Some(dest)) = (flight.needs_bundle, dest) {
                if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
                    dest,
                    &done.peer().identity,
                    &mut state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                ) {
                    warn!(error = %e, "LINK-PQ-UPGRADE: R's identity from M2 not kept");
                }
            }
            if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
                rctx.set_upgrade_gate(Vec::new());
            }
            state
                .link_registry
                .set_upgrading(&link_id, UpgradeStage::AwaitDone);
            let sent = send_upgrade_message(transport, link_id, &m3, state).await;
            flight.stage = Stage::AwaitDone { done };
            state.link_pq.flights.insert(link_id, flight);
            if !sent {
                fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            }
        }
        Ok(Err(e)) => {
            if matches!(e, lu::UpgradeError::ResponderAddrMismatch) && flight.needs_bundle {
                if let Some(dest) = dest {
                    forget_unverified_card(dest, state);
                }
            }
            finish_failure(
                link_id,
                dest,
                None,
                LinkPqFailure::of(&e),
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M3 task failed");
            finish_failure(
                link_id,
                dest,
                None,
                LinkPqFailure::Codec,
                transport,
                events_tx,
                state,
            )
            .await;
        }
    }
}

/// N16b: the core-only card of `dest` led to an R whose part A does not
/// prove `dest`. The unverified row and a core-only RAM entry go; a proved
/// identity stays.
fn forget_unverified_card(dest: [u8; ADDRESS_LEN], state: &mut NodeLoopState) {
    if let Err(e) = state.store.known_dest_forget_unverified(dest) {
        warn!(error = %e, "LINK-PQ-UPGRADE: unverified card not forgotten");
    }
    if state
        .paths
        .path_table
        .get(&dest)
        .is_some_and(|e| !e.public_identity.is_pq_bound())
    {
        state.paths.path_table.remove(&dest);
    }
}

/// R2: check M3, switch, M4 (§5.3 item 3), keep a claimed peer's identity
/// (§6.4 item 6).
async fn on_m3<T: Transport>(
    link_id: [u8; 16],
    m3: Vec<u8>,
    clock: Clock,
    eager_prekey: bool,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let fin = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitFin { fin } => fin,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::QuarantineDrop);
            return;
        }
    };
    let claim_addr = fin.claim_addr();
    let version = fin.version();
    let Some(base_classic) = state
        .link_registry
        .derived_key(&link_id)
        .map(Zeroizing::new)
    else {
        return;
    };
    let finished =
        tokio::task::spawn_blocking(move || lu::responder_on_m3(*fin, &m3, &base_classic)).await;
    match finished {
        Ok(Ok((outcome, m4))) => {
            let peer = outcome.peer.address;
            let identity = outcome.peer.identity.clone();
            if !switch(link_id, &outcome.base, outcome.peer, clock.now(), state) {
                return;
            }
            send_0x13(transport, link_id, &m4, state).await;
            flight.stage = Stage::Done {
                version,
                resends_left: lu::LINK_PQ_DONE_RESENDS,
                last_sent: clock.now(),
            };
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::UpgradeOk);
            info!(
                link_id = %hex::encode(link_id),
                peer = %hex::encode(peer),
                "LINK-PQ-UPGRADE: Link upgraded (R)"
            );
            emit(events_tx, NodeEvent::LinkPqUpgraded { link_id, peer });
            // A peer known only by its card's core is kept too. Its
            // A4 check would otherwise pull the part A that M3 just proved.
            // A stranger with no card gets no row: that is §6.4 item 6's
            // PeerTable case alone.
            let claimed_prop_peer =
                claim_addr == Some(peer) && state.propagation.peer_table.contains(&peer);
            let known_unproved = matches!(
                crate::pq_bundle_session::pq_readiness(
                    &peer,
                    &state.paths.path_table,
                    &state.store
                ),
                crate::pq_bundle_session::PqReadiness::NeedsBundle(_)
            );
            if claimed_prop_peer || known_unproved {
                if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
                    peer,
                    &identity,
                    &mut state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                ) {
                    warn!(error = %e, "LINK-PQ-UPGRADE: the peer's identity not kept");
                } else if known_unproved
                    && state
                        .store
                        .known_dest_prekey(peer)
                        .inspect_err(|e| warn!(error = %e, "LINK-PQ-UPGRADE: prekey unreadable, pulling part B"))
                        .ok()
                        .flatten()
                        .is_none()
                    && prekey_wanted_after_part_a(&peer, &identity, eager_prekey, &state.store)
                {
                    // Part B used to ride the part-A pull this bind replaces;
                    // without it a responder that means to write back would
                    // have no offline prekey until its own send tops it up.
                    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                    initiate_bundle_pull(
                        peer,
                        identity.clone(),
                        PqBundleWant::Prekey,
                        noted,
                        transport,
                        &state.bundles.bundle_relay,
                        &mut state.bundles.bundle_pulls,
                        events_tx,
                    )
                    .await;
                }
            }
            // §16.6 D6: a restore marker waited for this upgrade. The marker
            // is not authenticated, so the session is resumed only for the
            // peer the upgrade proved.
            if let Some(named) = state
                .link_registry
                .get(&link_id)
                .and_then(|s| s.pq.restore_peer)
            {
                if named == peer {
                    super::recv_link::resume_restored_session(
                        named, link_id, clock, events_tx, state,
                    );
                } else {
                    note(events_tx, LinkPqCounter::RestorePeerMismatch);
                    warn!(
                        link_id = %hex::encode(link_id),
                        named = %hex::encode(named),
                        proved = %hex::encode(peer),
                        "LINK-PQ-DELIVERY-LEGS: restore marker names another peer — Link closed"
                    );
                    close_link(
                        link_id,
                        None,
                        transport,
                        events_tx,
                        state,
                        "restore peer mismatch",
                    )
                    .await;
                }
            }
        }
        Ok(Err(e)) => {
            finish_failure(
                link_id,
                None,
                None,
                LinkPqFailure::of(&e),
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M4 task failed");
            finish_failure(
                link_id,
                None,
                None,
                LinkPqFailure::Codec,
                transport,
                events_tx,
                state,
            )
            .await;
        }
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
    if role == crate::link::state::LinkRole::Initiator || related(&peer_addr, peer_node, state) {
        state.link_pq.note_lane_ticket(role, base, peer_addr, now);
    }
    let mut rctx = ResourceLinkContext::new(*base, link_id, role);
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
async fn close_link<T: Transport>(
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
        0,
        plain,
    );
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

/// On `resource_watchdog_tick` (1 s): failed receptions, LRs without LP,
/// deadlines, `ANNOUNCE` and M4 resends (§6.2). `rx_failed` are the Links
/// whose context gave up on the expected upgrade message this tick.
pub(super) async fn on_tick<T: Transport>(
    rx_failed: Vec<[u8; 16]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for link_id in rx_failed {
        if state
            .link_pq
            .flights
            .get(&link_id)
            .is_some_and(|f| !f.is_done())
        {
            fail(
                link_id,
                LinkPqFailure::ResourceRx,
                transport,
                events_tx,
                state,
            )
            .await;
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
                >= resend_period(rtt, lu::LINK_PQ_DONE_RESEND_FLOOR) =>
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
