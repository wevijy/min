// SPDX-License-Identifier: Apache-2.0
//! TASK-336: the sender's side of an upload onto a propagation node. The
//! codec and the in-flight bookkeeping live in [`crate::file_put`]; here the
//! store, the disk and the Link. The node's side is `super::pn_files`.
//!
//! The tick ([`start_uploads`]) raises a client Link to the node for each
//! pending upload (`ClientLeg::FilePut`); [`ask`] asks the node where the
//! upload stands; [`on_response`] sends the segment the node wants, or
//! settles the row; the segment's proof asks again ([`on_proved`]); and
//! [`drive`] ends uploads whose Link died or stalled, which the next tick
//! resumes from wherever the node says.

use std::io::{Read, Seek, SeekFrom};

use super::*;
use crate::file_pull as fp;
use crate::file_put::{PutAnswer, PutRequest};
use min_crypto::file_seal::FILE_ID_LEN;
use min_store::files::{sealed_file_path, UploadState};

type FileId = [u8; FILE_ID_LEN];

/// The tick: each pending upload without a Link in flight gets one.
pub(super) async fn start_uploads<T: Transport>(
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let pending = match state.store.file_uploads_pending() {
        Ok(pending) => pending,
        Err(e) => {
            tracing::debug!(error = %e, "TASK-336: uploads not listed");
            return;
        }
    };
    for up in pending {
        if !state.file_uploads.may_start(&up.file_id, now) {
            continue;
        }
        let facts = super::pq_upgrade::responder_facts(
            &up.node,
            crate::link::pq::PqLeg::Client,
            &state.paths.path_table,
            &state.store,
        );
        let leg = crate::client_channel::ClientLeg::FilePut {
            node: up.node,
            file_id: up.file_id,
        };
        match super::client_channel::open(
            up.node,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await
        {
            Ok(link_id) => {
                state
                    .file_uploads
                    .note_opened(link_id, up.file_id, up.node, now);
                info!(
                    file_id = %hex::encode(up.file_id),
                    node = %hex::encode(up.node),
                    "TASK-336: upload starts"
                );
            }
            Err(_) => state.file_uploads.note_failed(up.file_id, now),
        }
    }
}

/// The upload on `link_id` asks the node where it stands.
pub(super) async fn ask<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let Some(file_id) = state.file_uploads.get(&link_id).map(|u| u.file_id) else {
        return;
    };
    let row = match state.store.file_upload(&file_id) {
        Ok(Some(row)) if row.state == UploadState::Pending => row,
        _ => {
            state.file_uploads.end(&link_id, None);
            return;
        }
    };
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        state.file_uploads.end(&link_id, Some(now));
        return;
    };
    let request = PutRequest {
        file_id,
        recipient: row.recipient,
        size: row.size,
        chunk_len: row.chunk_len,
    };
    let (pkt, _) = crate::link::state::build_request_packet(
        link_id,
        &key,
        role.tx_dir(),
        clock.unix_secs_f64(),
        crate::file_put::file_put_path_hash(),
        Some(request.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    state.file_uploads.note_asked(&link_id, now);
}

/// The node's answer on `link_id`, which carries an upload.
pub(super) async fn on_response<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    body: Option<&[u8]>,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(file_id) = state.file_uploads.get(&link_id).map(|u| u.file_id) else {
        return;
    };
    let settled = match body.and_then(PutAnswer::decode) {
        Some(PutAnswer::Upload { next_segment }) => {
            send_segment(link_id, file_id, next_segment, transport, state).await;
            return;
        }
        Some(PutAnswer::Complete) => {
            info!(file_id = %hex::encode(file_id), "TASK-336: the node holds the file");
            UploadState::OnNode
        }
        Some(PutAnswer::Refused(refusal)) => {
            warn!(
                file_id = %hex::encode(file_id),
                ?refusal,
                "TASK-336: the node will not hold the file"
            );
            UploadState::Refused
        }
        None => {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "TASK-336: a response that is no upload answer — dropped"
            );
            return;
        }
    };
    if let Err(e) = state
        .store
        .file_upload_set(&file_id, settled, clock.unix_ms_i64())
    {
        warn!(error = %e, "TASK-336: upload state not recorded");
    }
    state.file_uploads.end(&link_id, None);
}

/// Read `segment` of `file_id` off the disk and start it as a Resource on
/// `link_id`, watched under the Link's id so its proof asks again.
async fn send_segment<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    file_id: FileId,
    segment: u32,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let (Ok(Some(info)), Ok(dir)) = (state.store.file_info(&file_id), state.store.files_dir())
    else {
        state.file_uploads.end(&link_id, Some(now));
        return;
    };
    let Some(range) = fp::segment_bytes(info.size, info.chunk_len, segment.into()) else {
        warn!(
            file_id = %hex::encode(file_id),
            segment,
            "TASK-336: the node asked a segment past the file — refused"
        );
        state.file_uploads.end(&link_id, Some(now));
        return;
    };
    let path = sealed_file_path(&dir, &file_id);
    let read = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let len = (range.end - range.start) as usize;
        let mut answer = fp::encode_segment(&file_id, segment, &[]);
        answer.resize(fp::SEGMENT_HEADER_LEN + len, 0);
        let mut file = std::fs::File::open(&path)?;
        file.seek(SeekFrom::Start(range.start))?;
        file.read_exact(&mut answer[fp::SEGMENT_HEADER_LEN..])?;
        Ok::<_, std::io::Error>(answer)
    }))
    .await;
    let raw = match read {
        Ok(raw) => raw,
        Err(e) => {
            warn!(error = %e, "TASK-336: sealed file unreadable — upload waits");
            state.file_uploads.end(&link_id, Some(now));
            return;
        }
    };
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        state.file_uploads.end(&link_id, Some(now));
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| ResourceLinkContext::new(key, link_id, role));
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    // A start fails only on a resource-hash collision, which fresh
    // randomness resolves.
    for _ in 0..3 {
        match rctx.start_send_raw_watched(&raw, &random4(), &random4(), link_id) {
            Ok(Some((ctx, payload))) => {
                let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                transport.broadcast(pkt.to_bytes()).await;
                state.file_uploads.note_sent(&link_id, segment, now);
                info!(
                    file_id = %hex::encode(file_id),
                    segment,
                    bytes = raw.len(),
                    "TASK-336: segment uploading"
                );
                return;
            }
            Ok(None) => {
                state.file_uploads.note_sent(&link_id, segment, now);
                return;
            }
            Err(e) => warn!(error = %e, "TASK-336: segment start_send failed"),
        }
    }
    state.file_uploads.end(&link_id, Some(now));
}

/// The node proved the segment sent on `link_id`: ask for the next one.
pub(super) async fn on_proved<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if state
        .file_uploads
        .get(&link_id)
        .is_some_and(|u| u.sent.is_some())
    {
        ask(link_id, clock, transport, state).await;
    }
}

/// The 1 s tick: uploads whose Link died or stalled end and resume at a
/// later [`start_uploads`]; a segment that left the Link without its proof
/// (failed) asks again.
pub(super) async fn drive<T: Transport>(clock: Clock, transport: &T, state: &mut NodeLoopState) {
    let now = tokio::time::Instant::now();
    for up in state.file_uploads.take_stalled(now) {
        info!(
            file_id = %hex::encode(up.file_id),
            "TASK-336: upload stalled — resumes later"
        );
    }
    let dead: Vec<_> = state
        .file_uploads
        .link_ids()
        .into_iter()
        .filter(|link| {
            !state.client_legs.is_waiting(link) && state.link_registry.derived_key(link).is_none()
        })
        .collect();
    for link in dead {
        if let Some(up) = state.file_uploads.end(&link, Some(now)) {
            info!(
                file_id = %hex::encode(up.file_id),
                "TASK-336: upload's Link gone — resumes later"
            );
        }
    }
    let resources = &state.resources.resource_links;
    let due = state
        .file_uploads
        .due_again(|link| resources.get(link).is_none_or(|r| !r.has_outgoing()));
    for link in due {
        ask(link, clock, transport, state).await;
    }
    // The node's side: an expectation dies with its Link.
    let registry = &state.link_registry;
    state
        .pn_uploads
        .retain_live(|link| registry.derived_key(link).is_some());
}
