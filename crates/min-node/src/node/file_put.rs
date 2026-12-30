// SPDX-License-Identifier: Apache-2.0
//! TASK-336: the sender's side of an upload onto a propagation node. The
//! codec and the in-flight bookkeeping live in [`crate::file_put`]; here the
//! store, the disk and the Link. The node's side is `super::pn_files`.
//!
//! A file sent by reference names its holder ([`holder_for`]): the node
//! mail to the recipient goes through, when it holds files that large and
//! the user uploads at all. The upload waits until the message is on the
//! node ([`on_message_stored`]) or the user taps upload ([`start`]); the
//! user can stop it ([`cancel`]), and a recipient that pulls from this
//! device directly stops it too ([`on_direct_pull`]).
//!
//! The tick ([`start_uploads`]) raises a client Link to the node for each
//! pending upload (`ClientLeg::FilePut`) while the upload mode lets it run;
//! [`ask`] asks the node where the upload stands; [`on_response`] sends the
//! segment the node wants, or settles the row; the segment's proof asks
//! again ([`on_proved`]); and [`drive`] ends uploads whose Link died or
//! stalled, which the next tick resumes from wherever the node says.
//!
//! TASK-935: the node is told neither who sends nor who the file is for. A
//! new claim pays for its place with a stamp the node prices; the work goes
//! off the loop ([`pay`]) and its end asks again ([`on_stamp`]).

use std::io::{Read, Seek, SeekFrom};

use super::*;
use crate::events::FileUploadStatus;
use crate::file_policy::UploadMode;
use crate::file_pull as fp;
use crate::file_put::{PutAnswer, PutRequest, PutStamp};
use min_crypto::file_hold;
use min_crypto::file_seal::FILE_ID_LEN;
use min_store::files::{sealed_file_path, FileUpload, UploadClaim, UploadState};

type FileId = [u8; FILE_ID_LEN];

/// The holder the reference to `file`, sent to `recipient`, was recorded
/// with; `None` when it names none. TASK-935: the pull key comes from the
/// claim's put key, so only this recipient's message carries it.
pub(super) fn recorded_holder(
    file: &min_lxmf::FileRef,
    recipient: &[u8; ADDRESS_LEN],
    store: &min_store::Store,
) -> min_store::Result<Option<min_lxmf::FileHolder>> {
    let row = store.file_upload(file.file_id())?;
    Ok(row
        .filter(|row| row.recipient == *recipient)
        .and_then(|row| Some(holder_with(file, row.node, &row.claim?.put_key))))
}

/// `node` as the holder of `file`, uploaded under `put_key`.
fn holder_with(
    file: &min_lxmf::FileRef,
    node: [u8; ADDRESS_LEN],
    put_key: &[u8; file_hold::HOLD_KEY_LEN],
) -> min_lxmf::FileHolder {
    min_lxmf::FileHolder {
        node,
        pull_key: file_hold::pull_key(file.file_key(), file.file_id(), put_key),
    }
}

/// The propagation node a reference to `file`, sent to `recipient`, names
/// as its holder, recorded so that a queued copy names the same one and
/// keeps its bytes. One already named for this recipient stays. Otherwise:
/// the node mail to `recipient` goes through, when its card says it holds
/// files this large and the user uploads at all. The keys of the claim are
/// made here, where the file key is at hand (TASK-935).
pub(super) fn holder_for(
    file: &min_lxmf::FileRef,
    recipient: &[u8; ADDRESS_LEN],
    propagation_cfg: &crate::config::PropagationConfig,
    clock: Clock,
    state: &NodeLoopState,
) -> Option<min_lxmf::FileHolder> {
    let file_id = file.file_id();
    if let Ok(Some(holder)) = recorded_holder(file, recipient, &state.store) {
        return Some(holder);
    }
    if state.device.file_limits.upload == UploadMode::Never {
        return None;
    }
    let (node, _) =
        super::propagation::propagation_node(*recipient, &state.paths.path_table, propagation_cfg)
            .ok()?;
    let card = state
        .paths
        .path_table
        .get(&node)
        .and_then(|entry| crate::pn_announce::decode(&entry.app_data))?;
    if card.max_file_bytes == 0 || file.size() > card.max_file_bytes {
        return None;
    }
    let put_key = rand::random();
    let holder = holder_with(file, node, &put_key);
    let claim = UploadClaim {
        put_key,
        pull_commit: file_hold::pull_commit(&holder.pull_key),
    };
    match state
        .store
        .file_upload_add(file_id, recipient, &node, &claim, clock.unix_ms_i64())
    {
        Ok(true) => Some(holder),
        // Named for another recipient: the node holds it only for that one.
        Ok(false) => None,
        Err(e) => {
            warn!(error = %e, "TASK-336: holder not recorded — the reference names none");
            None
        }
    }
}

/// The queue row `outbox_id` is on the node. Its file, if it names a
/// holder, goes up now unless the user uploads by hand.
pub(super) fn on_message_stored(
    outbox_id: i64,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if !matches!(
        state.device.file_limits.upload,
        UploadMode::Auto | UploadMode::NotOverBle
    ) {
        return;
    }
    let Ok(Some(row)) = state.store.outbox_get(outbox_id) else {
        return;
    };
    let Some(file_id) = row.file_id else {
        return;
    };
    if let Ok(Some(_)) = state.store.file_upload_holder(&file_id, &row.dest_hash) {
        start(file_id, clock, events_tx, state);
    }
}

/// Start the waiting upload of `file_id`; the next outbox tick raises its
/// Link.
pub(super) fn start(
    file_id: FileId,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    match state.store.file_upload_start(&file_id, clock.unix_ms_i64()) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "TASK-336: upload not started");
            return;
        }
    }
    info!(file_id = %hex::encode(file_id), "TASK-336: upload waits for the tick");
    if let Ok(Some(up)) = state.store.file_upload(&file_id) {
        emit(
            events_tx,
            NodeEvent::FileUpload {
                file_id,
                status: FileUploadStatus::Uploading {
                    sent: 0,
                    size: up.size,
                },
            },
        );
    }
}

/// Stop the upload of `file_id` if it has not ended; a segment already in
/// flight still lands, and the node drops the partial file in time.
pub(super) fn cancel(
    file_id: FileId,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    match state
        .store
        .file_upload_cancel(&file_id, clock.unix_ms_i64())
    {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "TASK-336: upload not cancelled");
            return;
        }
    }
    if let Some(link) = state.file_uploads.link_of(&file_id) {
        state.file_uploads.end(&link, None);
    }
    state.file_uploads.forget_payment(&file_id);
    info!(file_id = %hex::encode(file_id), "TASK-336: upload cancelled");
    emit(
        events_tx,
        NodeEvent::FileUpload {
            file_id,
            status: FileUploadStatus::Cancelled,
        },
    );
}

/// `peer` pulls `file_id` from this device directly: its upload for that
/// peer is no longer wanted.
pub(super) fn on_direct_pull(
    file_id: FileId,
    peer: [u8; ADDRESS_LEN],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if let Ok(Some(_)) = state.store.file_upload_holder(&file_id, &peer) {
        cancel(file_id, clock, events_tx, state);
    }
}

/// The tick: each pending upload without a Link in flight gets one.
pub(super) async fn start_uploads<T: Transport>(
    propagation_cfg: &crate::config::PropagationConfig,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if !state.file_uploads.may_run(state.device.file_limits.upload) {
        return;
    }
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
            unnamed: propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp,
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
    let Some(request) = request_of(&row, state.file_uploads.stamp_of(&file_id)) else {
        // The migration refused such rows; one left has nothing to show.
        state.file_uploads.end(&link_id, None);
        return;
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

/// The question `row`'s upload asks, paid with `stamp`; `None` for an upload
/// without the keys of its claim.
fn request_of(row: &FileUpload, stamp: Option<PutStamp>) -> Option<PutRequest> {
    let claim = row.claim?;
    Some(PutRequest {
        file_id: row.file_id,
        pull_commit: claim.pull_commit,
        put_key: claim.put_key,
        size: row.size,
        chunk_len: row.chunk_len,
        stamp,
    })
}

/// TASK-935: the claim of `file_id` whose stamp is worked, and the hour.
pub(super) struct StampedClaim {
    file_id: FileId,
    epoch: u64,
}

/// TASK-935: the node asks a stamp of `cost` over the claim of `file_id`:
/// the work goes off the loop, and [`on_stamp`] ends it. `false`: it will
/// not be paid — over what this node pays, or [`crate::file_put::MAX_CLAIM_STAMPS`]
/// were refused.
fn pay(file_id: FileId, cost: u32, epoch: u64, state: &mut NodeLoopState) -> bool {
    if cost > crate::config::MAX_ACCEPTED_STAMP_COST {
        warn!(
            cost,
            max = crate::config::MAX_ACCEPTED_STAMP_COST,
            "TASK-935: the node's price of a file is over the ceiling"
        );
        return false;
    }
    // The answer came twice: the stamp is being worked already.
    if state.file_uploads.is_paying(&file_id) {
        return true;
    }
    let Some(row) = state.store.file_upload(&file_id).ok().flatten() else {
        return false;
    };
    let Some(request) = request_of(&row, None) else {
        return false;
    };
    if !state.file_uploads.start_paying(file_id) {
        return false;
    }
    info!(file_id = %hex::encode(file_id), cost, "TASK-935: the place on the node is being paid for");
    state.propagation.stamps.spawn(
        vec![request.stamp_material(&row.node, epoch)],
        cost,
        super::stamp_work::FollowUp::FilePut(StampedClaim { file_id, epoch }),
    );
    true
}

/// TASK-935: the work for a claim ended. Its Link, if it still carries the
/// upload, asks again with the stamp; otherwise the next tick raises one,
/// and the stamp goes out there.
pub(super) async fn on_stamp<T: Transport>(
    claim: StampedClaim,
    stamps: Result<Vec<[u8; crate::stamp::STAMP_SIZE]>, String>,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let StampedClaim { file_id, epoch } = claim;
    let now = tokio::time::Instant::now();
    let stamp = match stamps.as_deref() {
        Ok([stamp]) => Some(PutStamp {
            epoch,
            stamp: *stamp,
        }),
        other => {
            warn!(outcome = ?other.err(), "TASK-935: stamp work failed — the upload waits");
            None
        }
    };
    let link = state.file_uploads.note_paid(&file_id, stamp, now);
    let wanted = matches!(
        state.store.file_upload(&file_id),
        Ok(Some(row)) if row.state == UploadState::Pending
    );
    if !wanted {
        state.file_uploads.forget_payment(&file_id);
    }
    match link {
        Some(link) if stamp.is_some() => ask(link, clock, transport, state).await,
        Some(link) => {
            state.file_uploads.end(&link, Some(now));
        }
        None => {}
    }
}

/// The node's answer on `link_id`, which carries an upload.
pub(super) async fn on_response<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    body: Option<&[u8]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(file_id) = state.file_uploads.get(&link_id).map(|u| u.file_id) else {
        return;
    };
    let settled = match body.and_then(PutAnswer::decode) {
        Some(PutAnswer::Upload { next_segment }) => {
            let info = state.store.file_info(&file_id).ok().flatten();
            // A segment past the file is not one the node could want.
            let wanted = info.as_ref().and_then(|info| {
                fp::segment_bytes(info.size, info.chunk_len, next_segment.into())
                    .map(|_| next_segment)
            });
            state.file_uploads.note_taken(&file_id, wanted);
            if let Some(info) = info {
                emit(
                    events_tx,
                    NodeEvent::FileUpload {
                        file_id,
                        status: FileUploadStatus::Uploading {
                            sent: fp::bytes_before(info.size, info.chunk_len, next_segment.into()),
                            size: info.size,
                        },
                    },
                );
            }
            send_segment(link_id, file_id, next_segment, transport, state).await;
            return;
        }
        Some(PutAnswer::Complete) => {
            // TASK-464: the size, the segments this Link sent and how long
            // it ran; segments sent before a resume are not in the count.
            let bytes = state
                .store
                .file_info(&file_id)
                .ok()
                .flatten()
                .map_or(0, |info| info.size);
            let (segments_sent, elapsed_ms) =
                state.file_uploads.get(&link_id).map_or((0, 0), |u| {
                    let ms = tokio::time::Instant::now()
                        .saturating_duration_since(u.opened_at)
                        .as_millis() as u64;
                    (u.segments_sent, ms)
                });
            info!(
                file_id = %hex::encode(file_id),
                bytes,
                segments_sent,
                elapsed_ms,
                "TASK-336: the node holds the file"
            );
            UploadState::OnNode
        }
        Some(PutAnswer::Pay { cost, epoch }) => {
            if pay(file_id, cost, epoch, state) {
                return;
            }
            UploadState::Refused
        }
        Some(PutAnswer::Later) => {
            info!(
                file_id = %hex::encode(file_id),
                "TASK-935: the node checks no more stamps now — the upload waits"
            );
            state
                .file_uploads
                .end(&link_id, Some(tokio::time::Instant::now()));
            return;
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
    match state
        .store
        .file_upload_set(&file_id, settled, clock.unix_ms_i64())
    {
        Ok(true) => emit(
            events_tx,
            NodeEvent::FileUpload {
                file_id,
                status: if settled == UploadState::OnNode {
                    FileUploadStatus::OnNode
                } else {
                    FileUploadStatus::Refused
                },
            },
        ),
        Ok(false) => {}
        Err(e) => warn!(error = %e, "TASK-336: upload state not recorded"),
    }
    state.file_uploads.end(&link_id, None);
    state.file_uploads.forget_payment(&file_id);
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
    let read = crate::blocking::join(crate::blocking::spawn(move || {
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
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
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

#[cfg(test)]
mod tests;
