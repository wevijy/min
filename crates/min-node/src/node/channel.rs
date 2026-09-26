// SPDX-License-Identifier: Apache-2.0
//! `CHANNEL-S1` (TASK-156), network half: hosting a channel and fetching its
//! card (`plans/channel-discovery.md` §2.1–2.2).
//!
//! The host announces the channel's `min.channel` address under the channel
//! key with a `0x04` pointer, answers a Link to it with the same key and
//! serves the card as a Resource on the request [`CARD_PATH`]. A reader opens
//! a Link to the address with the core key the announce carried, asks for the
//! card and accepts it only through [`crate::channel_card::accept_fetched`]:
//! the announce proves neither the address nor the card, the card does.
//!
//! The Link stays classical: it carries only public, hybrid-signed bytes, and
//! the address it goes to is plain in the LR already.

use super::*;
use crate::channel_card::{self, FetchExpectation};

/// How long a fetch may take, from the LR to the last byte of the card.
pub(super) const CARD_FETCH_TTL: Duration = Duration::from_secs(30);
/// Channels one node hosts at most.
pub(super) const MAX_HOSTED_CHANNELS: usize = 16;
/// Card fetches in flight at most.
pub(super) const MAX_CARD_FETCHES: usize = 16;
/// Request path of the card.
pub const CARD_PATH: &[u8] = b"/card";

fn card_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(CARD_PATH)
}

struct HostedChannel {
    key: Arc<PrivateIdentity>,
    dest: Destination,
    card: Vec<u8>,
    pointer: Vec<u8>,
}

enum FetchPhase {
    AwaitingLinkProof(Box<crate::link_initiator::PendingLink>),
    AwaitingCard {
        req_wire: Vec<u8>,
        last_req_sent: tokio::time::Instant,
        attempts: u32,
    },
}

struct CardFetch {
    expect: FetchExpectation,
    created_at: tokio::time::Instant,
    phase: FetchPhase,
    lr_wire: Vec<u8>,
    last_lr_sent: tokio::time::Instant,
    lr_attempts: u32,
}

/// Hosted channels and card fetches of one node.
#[derive(Default)]
pub(super) struct Channels {
    hosted: HashMap<[u8; ADDRESS_LEN], HostedChannel>,
    fetches: HashMap<[u8; min_packet::LINK_ID_LEN], CardFetch>,
    /// Links whose card went out: one card per Link, so a repeated request
    /// costs a packet, not another Resource.
    served: HashSet<[u8; min_packet::LINK_ID_LEN]>,
}

impl Channels {
    pub(super) fn hosts(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.hosted.contains_key(dest)
    }

    pub(super) fn key_for(&self, dest: &[u8; ADDRESS_LEN]) -> Option<&PrivateIdentity> {
        self.hosted.get(dest).map(|h| h.key.as_ref())
    }

    /// `Some(verifies)` when `lp` answers a fetch of ours.
    pub(super) fn lp_matches(&self, lp: &min_packet::link::LinkProof) -> Option<bool> {
        self.fetches.get(&lp.link_id).map(|f| match &f.phase {
            FetchPhase::AwaitingLinkProof(pending) => {
                crate::link_initiator::complete_initiated_link(pending, lp).is_some()
            }
            // A duplicate LP: the pending half is spent, the arm keeps the fetch.
            FetchPhase::AwaitingCard { .. } => true,
        })
    }

    pub(super) fn awaits_card(&self, link_id: &[u8; min_packet::LINK_ID_LEN]) -> bool {
        self.fetches.contains_key(link_id)
    }
}

/// `NodeCommand::HostChannel`: host `card` under `key` and announce it.
pub(super) async fn host<T: Transport>(
    key: Arc<PrivateIdentity>,
    card: Vec<u8>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let refuse = |reason: String| {
        warn!(%reason, "CHANNEL-S1: channel not hosted");
        emit(events_tx, NodeEvent::ChannelHostRefused { reason });
    };
    let parsed = match channel_card::verify_card(&card) {
        Ok(parsed) => parsed,
        Err(e) => return refuse(e.to_string()),
    };
    if parsed.channel.hash() != key.hash() {
        return refuse("the card is of another channel key".into());
    }
    let dest = parsed.destination();
    if !state.channels.hosts(&dest.hash) && state.channels.hosted.len() >= MAX_HOSTED_CHANNELS {
        return refuse(format!("{MAX_HOSTED_CHANNELS} channels are hosted already"));
    }
    let pointer = channel_card::encode_pointer(&parsed, &card);
    info!(
        channel = %hex::encode(dest.hash),
        card_bytes = card.len(),
        "CHANNEL-S1: channel hosted"
    );
    let dest_hash = dest.hash;
    state.channels.hosted.insert(
        dest_hash,
        HostedChannel {
            key,
            dest,
            card,
            pointer,
        },
    );
    emit(
        events_tx,
        NodeEvent::ChannelHosted {
            destination_hash: dest_hash,
        },
    );
    announce(Some(dest_hash), clock, transport, events_tx, state).await;
}

/// Announce hosted channels: `only` one of them, or all on the announce tick.
/// Under the node's one announce limiter.
pub(super) async fn announce<T: Transport>(
    only: Option<[u8; ADDRESS_LEN]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let wires: Vec<Vec<u8>> = state
        .channels
        .hosted
        .values()
        .filter(|h| only.is_none_or(|d| d == h.dest.hash))
        .map(|h| {
            crate::handlers::announce_wire_observed(
                &build_self_announce(&h.key, &h.pointer, &h.dest),
                "channel",
            )
        })
        .collect();
    for raw in wires {
        let bytes = raw.len() as u64;
        let now = clock.now();
        if !state.announce_limiter.can_send(now, bytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            warn!("announce rate-cap hit, skipping channel announce");
            continue;
        }
        if transport.broadcast(raw).await > 0 {
            state.announce_limiter.record_sent(now, bytes);
        }
    }
}

/// `NodeCommand::FetchChannelCard`: open a Link to `channel` and ask for the
/// card the pointer named by `card_hash`.
pub(super) async fn fetch<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    card_hash: [u8; 32],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let fail = |reason: &str| {
        emit(
            events_tx,
            NodeEvent::ChannelCardFailed {
                destination_hash: channel,
                reason: reason.to_string(),
            },
        );
    };
    if state
        .channels
        .fetches
        .values()
        .any(|f| f.expect.channel_hash == channel)
    {
        debug!(channel = %hex::encode(channel), "CHANNEL-S1: fetch already in flight");
        return;
    }
    if state.channels.fetches.len() >= MAX_CARD_FETCHES {
        return fail("too many card fetches in flight");
    }
    let Some(link_key) = state
        .path_table
        .get(&channel)
        .map(|e| e.public_identity.to_bytes())
    else {
        return fail("no announce of this channel");
    };
    let built = crate::link_initiator::build_direct_link_request(channel, link_key);
    let link_id = built.pending.expected_link_id;
    let lr_wire = built.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let now = tokio::time::Instant::now();
    state.channels.fetches.insert(
        link_id,
        CardFetch {
            expect: FetchExpectation {
                channel_hash: channel,
                link_key,
                card_hash,
            },
            created_at: now,
            phase: FetchPhase::AwaitingLinkProof(Box::new(built.pending)),
            lr_wire,
            last_lr_sent: now,
            lr_attempts: 0,
        },
    );
    info!(
        channel = %hex::encode(channel),
        link_id = %hex::encode(link_id),
        "CHANNEL-S1: card fetch → Link initiated"
    );
}

/// The LP of a fetch Link (checked by [`Channels::lp_matches`]): the Link is
/// up, ask for the card.
pub(super) async fn on_link_proof<T: Transport>(
    lp: &min_packet::link::LinkProof,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut fetch) = state.channels.fetches.remove(&lp.link_id) else {
        return;
    };
    let FetchPhase::AwaitingLinkProof(pending) = &fetch.phase else {
        // Duplicate LP: the request is out already.
        state.channels.fetches.insert(lp.link_id, fetch);
        return;
    };
    let Some(dk) = crate::link_initiator::complete_initiated_link(pending, lp) else {
        return;
    };
    let link_id = pending.expected_link_id;
    let now = clock.now();
    let _ = state.link_registry.insert(link_state::LinkSession {
        link_id,
        derived_key: Zeroizing::new(dk),
        role: link_state::LinkRole::Initiator,
        target_kind: link_state::LinkTargetKind::Channel {
            dest: fetch.expect.channel_hash,
        },
        state: link_state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
    });
    note_and_send_link_rtt(
        transport,
        link_id,
        handshake_rtt_secs(fetch.last_lr_sent),
        state,
    )
    .await;
    emit(
        events_tx,
        NodeEvent::LinkEstablished {
            link_id,
            role: crate::events::LinkRole::Initiator,
        },
    );
    // The card comes as a Resource: the context exists before the request.
    state.resource_links.entry(link_id).or_insert_with(|| {
        ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator)
    });
    let (pkt, _) = link_state::build_request_packet(
        link_id,
        &dk,
        crate::events::LinkRole::Initiator.tx_dir(),
        clock.unix_secs_f64(),
        card_path_hash(),
        None,
    );
    let req_wire = pkt.to_bytes();
    transport.broadcast(req_wire.clone()).await;
    fetch.phase = FetchPhase::AwaitingCard {
        req_wire,
        last_req_sent: tokio::time::Instant::now(),
        attempts: 0,
    };
    state.channels.fetches.insert(link_id, fetch);
    info!(link_id = %hex::encode(link_id), "CHANNEL-S1: Link up → card requested");
}

/// A REQUEST on a Link. `true`: it was a card request on a channel Link, and
/// handled here.
pub(super) async fn on_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let Some(link_state::LinkTargetKind::Channel { dest }) =
        state.link_registry.get(&link_id).map(|s| s.target_kind)
    else {
        return false;
    };
    if req.path_hash != card_path_hash() {
        return false;
    }
    let Some(hosted) = state.channels.hosted.get(&dest) else {
        debug!(channel = %hex::encode(dest), "CHANNEL-S1: card of a channel no longer hosted");
        return true;
    };
    if !state.channels.served.insert(link_id) {
        debug!(link_id = %hex::encode(link_id), "CHANNEL-S1: card already served on this Link");
        return true;
    }
    let Some(rctx) = state.resource_links.get_mut(&link_id) else {
        return true;
    };
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    match rctx.start_send_untracked(&hosted.card, &random4(), &random4()) {
        Ok(Some((ctx, payload))) => {
            let pkt = DataPacket::new_for_link(link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
            info!(
                channel = %hex::encode(dest),
                link_id = %hex::encode(link_id),
                bytes = hosted.card.len(),
                "CHANNEL-S1: card served"
            );
        }
        // Queued behind another transfer on this Link.
        Ok(None) => {}
        Err(e) => {
            state.channels.served.remove(&link_id);
            warn!(error = %e, "CHANNEL-S1: card start_send failed");
        }
    }
    true
}

/// A Resource completed on a Link. Returns it back unless it belongs to a
/// channel Link: the card we fetch, or anything a reader pushes to a hosted
/// channel, which is dropped.
pub(super) async fn on_resource<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: Vec<u8>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let Some(fetch) = state.channels.fetches.remove(&link_id) else {
        let on_channel_link = matches!(
            state.link_registry.get(&link_id).map(|s| s.target_kind),
            Some(link_state::LinkTargetKind::Channel { .. })
        );
        if on_channel_link {
            debug!(link_id = %hex::encode(link_id), "CHANNEL-S1: Resource pushed to a channel — drop");
            return None;
        }
        return Some(raw);
    };
    let channel = fetch.expect.channel_hash;
    match channel_card::accept_fetched(&raw, &fetch.expect) {
        Ok(card) => {
            info!(
                channel = %hex::encode(channel),
                name = %card.name,
                "CHANNEL-S1: card verified"
            );
            emit(
                events_tx,
                NodeEvent::ChannelCardFetched {
                    destination_hash: channel,
                    card: raw,
                },
            );
        }
        Err(e) => {
            warn!(channel = %hex::encode(channel), error = %e, "CHANNEL-S1: card refused");
            emit(
                events_tx,
                NodeEvent::ChannelCardFailed {
                    destination_hash: channel,
                    reason: e.to_string(),
                },
            );
        }
    }
    close(link_id, transport, events_tx, state).await;
    None
}

/// Retransmits and expiry of fetches; forgets served marks of gone Links.
pub(super) async fn on_tick<T: Transport>(
    now: tokio::time::Instant,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let expired: Vec<_> = state
        .channels
        .fetches
        .iter()
        .filter(|(_, f)| now.saturating_duration_since(f.created_at) >= CARD_FETCH_TTL)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired {
        if let Some(fetch) = state.channels.fetches.remove(&link_id) {
            emit(
                events_tx,
                NodeEvent::ChannelCardFailed {
                    destination_hash: fetch.expect.channel_hash,
                    reason: "timeout".into(),
                },
            );
            close(link_id, transport, events_tx, state).await;
        }
    }
    for (link_id, fetch) in state.channels.fetches.iter_mut() {
        match &mut fetch.phase {
            FetchPhase::AwaitingLinkProof(_) => {
                if lr_retransmit_due(now, fetch.last_lr_sent, fetch.lr_attempts) {
                    transport.broadcast(fetch.lr_wire.clone()).await;
                    fetch.lr_attempts += 1;
                    fetch.last_lr_sent = now;
                }
            }
            FetchPhase::AwaitingCard {
                req_wire,
                last_req_sent,
                attempts,
            } => {
                // Once the advertisement is in, the Resource's ARQ heals holes.
                let adv_arrived = state
                    .resource_links
                    .get(link_id)
                    .is_some_and(|r| r.incoming_parts().1 > 0);
                if !adv_arrived && lr_retransmit_due(now, *last_req_sent, *attempts) {
                    transport.broadcast(req_wire.clone()).await;
                    *attempts += 1;
                    *last_req_sent = now;
                }
            }
        }
    }
    let registry = &state.link_registry;
    state
        .channels
        .served
        .retain(|link_id| registry.get(link_id).is_some());
}

async fn close<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if let Some(session) = state.link_registry.close(&link_id) {
        if let Ok(pkt) =
            link_state::build_linkclose_packet(link_id, &session.derived_key, session.role.tx_dir())
        {
            transport.broadcast(pkt.to_bytes()).await;
        }
    }
    forget_link_satellites(
        &link_id,
        &mut state.resource_links,
        &mut state.resource_budget,
        &mut state.bundle_served,
        &mut state.sync_links,
        &mut state.tracked_uploads,
        &mut state.ratchet_registry,
        &mut state.link_pq,
        &state.store,
        events_tx,
        "channel card fetch done",
    );
}
