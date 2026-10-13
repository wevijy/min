// SPDX-License-Identifier: Apache-2.0
//! What a host or an archive answers to a request on a channel Link, once
//! `on_request` has routed it: the reader count, the card, or the posts
//! after the reader's cursor, sent back as a Resource. Moved out of
//! `node/channel.rs` verbatim (TASK-322).

use super::*;

/// Count the week token of a posts request for `channel`, if it carries one,
/// and write the sketch through when it changed.
pub(super) fn count_reader(
    channel: [u8; ADDRESS_LEN],
    req: &min_packet::request::Request,
    week: u32,
    state: &mut NodeLoopState,
) {
    if req.path_hash != posts_path_hash() {
        return;
    }
    let Some(request) = req
        .data
        .as_deref()
        .and_then(crate::channel::post::decode_posts_request)
    else {
        return;
    };
    let (Some(token), true) = (request.token, request.channel == channel) else {
        return;
    };
    let sketch = state
        .channels
        .readers
        .entry(channel)
        .or_insert_with(|| Sketch::new(week));
    if sketch.week() < week {
        *sketch = Sketch::new(week);
    }
    if !sketch.insert(&token) {
        return;
    }
    if let Err(e) = state.store.channel_readers_save(&channel, &sketch.encode()) {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: reader sketch not stored");
    }
}

/// A hosted channel's answer: its card, or its posts past the cursor. A
/// channel has no catalog, and its owner reads its own sketch locally.
pub(super) fn host_answer(
    hosted: &HostedChannel,
    req: &min_packet::request::Request,
) -> Option<Vec<u8>> {
    if req.path_hash == card_path_hash() {
        return Some(hosted.card.clone());
    }
    if req.path_hash == catalog_path_hash() || req.path_hash == readers_path_hash() {
        return None;
    }
    let request = req
        .data
        .as_deref()
        .and_then(crate::channel::post::decode_posts_request)?;
    (request.channel == hosted.dest.hash)
        .then(|| bundle_after(hosted.posts.iter(), &request.cursor))
}

/// The archive's answer: the catalog, the stored card, or the stored posts
/// past the cursor. The card and posts requests name the channel.
pub(super) fn archive_answer(
    store: &min_store::Store,
    readers: &HashMap<[u8; ADDRESS_LEN], Sketch>,
    week: u32,
    req: &min_packet::request::Request,
) -> Option<Vec<u8>> {
    if req.path_hash == catalog_path_hash() {
        let cards = store
            .channel_archive_cards(MAX_CATALOG_CARDS)
            .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
            .ok()?;
        return Some(crate::channel::post::encode_bundle(
            cards.iter().map(Vec::as_slice),
        ));
    }
    let data = req.data.as_deref()?;
    if req.path_hash == card_path_hash() {
        let channel: [u8; ADDRESS_LEN] = data.try_into().ok()?;
        return store
            .channel_archive_card(&channel)
            .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
            .ok()
            .flatten();
    }
    if req.path_hash == readers_path_hash() {
        let channel: [u8; ADDRESS_LEN] = data.try_into().ok()?;
        // No pull this week: an empty sketch of the week, not silence.
        let sketch = readers
            .get(&channel)
            .filter(|s| s.week() == week)
            .cloned()
            .unwrap_or_else(|| Sketch::new(week));
        return Some(sketch.encode());
    }
    let request = crate::channel::post::decode_posts_request(data)?;
    let posts = store
        .channel_archive_posts(&request.channel)
        .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
        .ok()?;
    Some(bundle_after(posts.iter(), &request.cursor))
}

fn bundle_after<'a>(posts: impl Iterator<Item = &'a Vec<u8>>, cursor: &Cursor) -> Vec<u8> {
    crate::channel::post::encode_bundle(
        posts
            .filter(|post| {
                crate::channel::post::post_position(post)
                    .is_some_and(|(p, seq)| !crate::channel::post::cursor_covers(cursor, &p, seq))
            })
            .map(Vec::as_slice),
    )
}

/// Start `bytes` as a Resource on `link_id`. `false` when it could not start.
pub(super) async fn send_resource<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    bytes: &[u8],
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let Some(rctx) = state.resources.resource_links.get_mut(&link_id) else {
        return false;
    };
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    match rctx.start_send_untracked(bytes, &random4(), &random4()) {
        Ok(Some((ctx, payload))) => {
            let pkt = DataPacket::new_for_link(link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
            info!(
                link_id = %hex::encode(link_id),
                bytes = bytes.len(),
                "CHANNEL-S1: answer served"
            );
            true
        }
        // Queued behind another transfer on this Link.
        Ok(None) => true,
        Err(e) => {
            warn!(error = %e, "CHANNEL-S1: answer start_send failed");
            false
        }
    }
}
