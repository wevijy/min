// SPDX-License-Identifier: Apache-2.0
//! What each Resource that completes on a channel Link does, once
//! `on_resource` has routed it: the reader counts, a join and its grant,
//! an archive upload and its verdict, a catalog and a card, and pulled
//! posts opened and emitted. Moved out of `node/channel.rs` verbatim
//! (TASK-322).

use super::*;

/// The count over this node's sketch and the archives' sketches of `week`;
/// a sketch of another week is left out.
pub(super) fn readers_counted(
    channel: [u8; ADDRESS_LEN],
    week: u32,
    channels: &Channels,
) -> NodeEvent {
    let mut union = Sketch::new(week);
    let remote = channels
        .remote_readers
        .get(&channel)
        .into_iter()
        .flat_map(|m| m.values());
    for sketch in channels.readers.get(&channel).into_iter().chain(remote) {
        if sketch.week() == week {
            union.merge(sketch);
        }
    }
    NodeEvent::ChannelReadersCounted {
        destination_hash: channel,
        week,
        estimate: union.estimate(),
    }
}

/// Owner side of a sketch fetch: keep it in place of the node's last one
/// and report the count.
pub(super) fn readers_arrived(
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    now_s: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(sketch) = Sketch::decode(raw) else {
        return emit(
            events_tx,
            NodeEvent::ChannelReadersFailed {
                destination_hash: channel,
                reason: "the archive's sketch does not parse".into(),
            },
        );
    };
    state
        .channels
        .remote_readers
        .entry(channel)
        .or_default()
        .insert(node, sketch);
    let week = crate::channel::readers::week_of(now_s);
    let event = readers_counted(channel, week, &state.channels);
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S8: readers counted");
    emit(events_tx, event);
}

/// Host side of a join: admit, or hand a member the keys again, or refuse.
pub(super) async fn join_upload<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    channel: [u8; ADDRESS_LEN],
    raw: &[u8],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(hosted) = state.channels.hosted.get_mut(&channel) else {
        debug!(channel = %hex::encode(channel), "CHANNEL-S5: join to a channel no longer hosted");
        return;
    };
    let Some(membership) = hosted.membership.as_mut() else {
        debug!(channel = %hex::encode(channel), "CHANNEL-S5: join to a public channel — drop");
        return;
    };
    let answer = membership.answer(raw, &hosted.parsed, clock.unix_secs());
    info!(
        channel = %hex::encode(channel),
        members = membership.member_count(),
        "CHANNEL-S5: join answered"
    );
    store_state(&channel, state);
    send_resource(link_id, &answer, transport, state).await;
}

/// Reader side of a join: keep the keys, or report why there are none.
/// Keys or a refusal for a join; `true` when keys came. A refusal of a
/// pull's asking again (`refreshing`) is that pull's to report, not a join's.
pub(super) fn grant_arrived(
    channel: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    refreshing: bool,
    raw: &[u8],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let event = match crate::channel::member::open_grant(me, &channel, raw) {
        Ok(keys) => {
            let count = keys.len();
            state
                .channels
                .member_keys
                .insert(channel, Zeroizing::new(keys));
            store_joined(&channel, state);
            NodeEvent::ChannelJoined {
                destination_hash: channel,
                keys: count,
            }
        }
        Err(e) => NodeEvent::ChannelJoinFailed {
            destination_hash: channel,
            reason: e.to_string(),
        },
    };
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S5: join outcome");
    let granted = matches!(event, NodeEvent::ChannelJoined { .. });
    if granted || !refreshing {
        emit(events_tx, event);
    }
    granted
}

/// Node side of an upload: check, archive, answer with a verdict.
pub(super) async fn archive_upload<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: &[u8],
    config: &Config,
    propagation_gate: &crate::propagation::PropagationGate,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let (policy, _) = propagation_gate.for_link_uploader(
        state.link_registry.verified_identity(&link_id),
        state.link_registry.classic_peer_core(&link_id),
    );
    let verdict = crate::channel::archive::ingest_upload(
        &state.store,
        raw,
        clock.unix_ms_i64(),
        policy,
        config.propagation.archive_limits(),
        config.channels.card_stamp_cost,
        &mut propagation_gate.stamp_work(),
    );
    info!(link_id = %hex::encode(link_id), ?verdict, "CHANNEL-S3: archive upload");
    send_resource(
        link_id,
        &crate::channel::archive::encode_verdict(verdict),
        transport,
        state,
    )
    .await;
}

pub(super) fn verdict_arrived(
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    events_tx: &Option<EventSink>,
) {
    let event = match crate::channel::archive::decode_verdict(raw) {
        Some(Verdict::Accepted | Verdict::Duplicate) => NodeEvent::ChannelPostArchived {
            destination_hash: channel,
            node,
        },
        Some(Verdict::Refused(why)) => NodeEvent::ChannelArchiveFailed {
            destination_hash: channel,
            node,
            reason: why.to_string(),
        },
        None => NodeEvent::ChannelArchiveFailed {
            destination_hash: channel,
            node,
            reason: "not a verdict".into(),
        },
    };
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S3: archive verdict");
    emit(events_tx, event);
}

/// Record a verified card as found (`CHANNEL-S4`), unless its stamp does
/// not pay `stamp_cost` (`CHANNEL-S7`); `false` then.
fn record_found(
    card: &ChannelCard,
    raw: &[u8],
    stamp_cost: u32,
    now_ms: i64,
    state: &NodeLoopState,
) -> bool {
    let channel = card.destination().hash;
    if !crate::channel::card::card_stamp_valid(&channel, &card.stamp, stamp_cost) {
        info!(channel = %hex::encode(channel), "CHANNEL-S7: card stamp short of the cost — not found");
        return false;
    }
    let card_hash = crate::channel::card::card_hash(raw);
    let owner_lxmf = card.owner.as_ref().and_then(|owner| {
        Destination::single_input(owner, "lxmf", &["delivery"])
            .ok()
            .map(|d| d.hash)
    });
    let entry = min_store::channel_discovered::VerifiedCard {
        channel: &channel,
        kind: card.kind.to_byte(),
        card_hash: &card_hash,
        name: &card.name,
        card: raw,
        owner_lxmf: owner_lxmf.as_ref(),
        issued_at: card.issued_at,
    };
    if let Err(e) = state.store.channel_discovered_card(&entry, now_ms) {
        warn!(channel = %hex::encode(channel), error = %e, "CHANNEL-S4: found card not recorded");
    }
    true
}

/// A catalog from the propagation node `node`: each card is checked here,
/// the node is trusted with nothing but availability.
pub(super) fn catalog_arrived(
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    stamp_cost: u32,
    now_ms: i64,
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) {
    let Some((cards, _more)) = crate::channel::post::decode_bundle(raw) else {
        emit(
            events_tx,
            NodeEvent::ChannelCatalogFailed {
                node,
                reason: "not a card bundle".into(),
            },
        );
        return;
    };
    let mut channels = Vec::new();
    let mut rejected = 0;
    for raw_card in &cards {
        match crate::channel::card::verify_card(raw_card) {
            Ok(card) if record_found(&card, raw_card, stamp_cost, now_ms, state) => {
                channels.push(card.destination().hash);
            }
            _ => rejected += 1,
        }
    }
    info!(
        node = %hex::encode(node),
        accepted = channels.len(),
        rejected,
        "CHANNEL-S4: catalog fetched"
    );
    emit(
        events_tx,
        NodeEvent::ChannelCatalogFetched {
            node,
            channels,
            rejected,
        },
    );
}

pub(super) fn card_arrived(
    channel: [u8; ADDRESS_LEN],
    raw: Vec<u8>,
    expect: &FetchExpectation,
    stamp_cost: u32,
    now_ms: i64,
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) {
    match crate::channel::card::accept_fetched(&raw, expect) {
        Ok(card) => {
            info!(
                channel = %hex::encode(channel),
                name = %card.name,
                "CHANNEL-S1: card verified"
            );
            // Asked for by address, so delivered even without the stamp;
            // only the found list is guarded.
            record_found(&card, &raw, stamp_cost, now_ms, state);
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
}

/// Posts of a bundle opened against the reader's own card.
pub(super) struct Bundle {
    posts: Vec<crate::events::PulledPost>,
    rejected: Vec<String>,
    more: bool,
    /// A post that verified but opened under none of our keys (TASK-246).
    pub(super) lacks_key: bool,
}

/// Each post is checked against the reader's own card: the host is trusted
/// with nothing but availability. A private channel's posts open with the
/// keys a join granted (`keys`); without them every post is rejected.
/// `None`: not a post bundle.
pub(super) fn open_bundle(
    raw: &[u8],
    card: &ChannelCard,
    keys: Option<&[ContentKey]>,
) -> Option<Bundle> {
    let (envelopes, more) = crate::channel::post::decode_bundle(raw)?;
    let mut bundle = Bundle {
        posts: Vec::new(),
        rejected: Vec::new(),
        more,
        lacks_key: false,
    };
    for envelope in envelopes {
        let opened = match card.kind {
            ChannelKind::Private => {
                crate::channel::post::open_post_with_keys(&envelope, card, keys.unwrap_or_default())
            }
            ChannelKind::Public => crate::channel::post::open_post(&envelope, card),
        };
        match opened {
            Ok(post) => bundle
                .posts
                .push(crate::events::PulledPost { post, envelope }),
            Err(e) => {
                bundle.lacks_key |= matches!(e, crate::channel::post::PostError::Decrypt);
                bundle.rejected.push(e.to_string());
            }
        }
    }
    Some(bundle)
}

/// The outcome of a pull: its posts, or that the answer was no bundle.
pub(super) fn emit_posts(
    channel: [u8; ADDRESS_LEN],
    bundle: Option<Bundle>,
    events_tx: &Option<EventSink>,
) {
    let Some(bundle) = bundle else {
        warn!(channel = %hex::encode(channel), "CHANNEL-S2: not a post bundle");
        emit(
            events_tx,
            NodeEvent::ChannelPullFailed {
                destination_hash: channel,
                reason: "not a post bundle".into(),
            },
        );
        return;
    };
    info!(
        channel = %hex::encode(channel),
        accepted = bundle.posts.len(),
        rejected = bundle.rejected.len(),
        more = bundle.more,
        "CHANNEL-S2: posts pulled"
    );
    emit(
        events_tx,
        NodeEvent::ChannelPostsPulled {
            destination_hash: channel,
            posts: bundle.posts,
            rejected: bundle.rejected,
            more: bundle.more,
        },
    );
}
