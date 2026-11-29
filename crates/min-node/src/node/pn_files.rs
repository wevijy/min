// SPDX-License-Identifier: Apache-2.0
//! TASK-336: a propagation node's side of the files it holds for recipients.
//! The codec lives in [`crate::file_put`], the holding rules in
//! [`crate::pn_files`], the record in `min_store::pn_files`; here the Link
//! and the disk.
//!
//! - **Upload** ([`on_put`]): a `min:file-put` request on a post-quantum
//!   client Link to this node's `lxmf.propagation`, from a sender this node
//!   admits (the allow-list and the throttle of its mail). A new file passes
//!   the per-file limit, the disk guard and the quota, and nothing held is
//!   evicted for it. The answer names the segment wanted next, and the
//!   Resource that follows on the Link is taken only as that segment
//!   ([`on_segment`]).
//! - **Serving**: a `min:file` request on the same kind of Link is served
//!   from here only to the recipient the sender named, and only once the
//!   upload is whole (`super::file_pull::serve`).

use std::io::{Seek, SeekFrom, Write};

use super::*;
use crate::file_pull as fp;
use crate::file_put::{PutAnswer, PutRefusal, PutRequest};
use min_crypto::file_seal::{sealed_len, FILE_CHUNK_LEN};
use min_store::pn_files::{
    pn_file_path, uploading_file_path, PnFile, PnFileRequest, PnReservation,
};

/// The answer to a `min:file-put` request on `link_id`. The caller has
/// checked that this node propagates and the Link came to its propagation
/// destination.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_put<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    data: Option<&[u8]>,
    config: &crate::config::PropagationConfig,
    gate: &crate::propagation::PropagationGate,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let answer = put_answer(link_id, data, config, gate, clock, state);
    match answer {
        PutAnswer::Upload { next_segment } => info!(
            link_id = %hex::encode(link_id),
            next_segment,
            "TASK-336: upload asked for its next segment"
        ),
        other => info!(
            link_id = %hex::encode(link_id),
            answer = ?other,
            "TASK-336: upload answered"
        ),
    }
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        return;
    };
    let pkt = crate::link::state::build_response_packet(
        link_id,
        &key,
        role.tx_dir(),
        request_id,
        Some(answer.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
}

/// The rights to the request and where the upload stands, in the order that
/// tells an asker nothing before it is admitted.
fn put_answer(
    link_id: [u8; min_packet::LINK_ID_LEN],
    data: Option<&[u8]>,
    config: &crate::config::PropagationConfig,
    gate: &crate::propagation::PropagationGate,
    clock: Clock,
    state: &mut NodeLoopState,
) -> PutAnswer {
    let off = PutAnswer::Refused(PutRefusal::Off);
    let vi = state.link_registry.verified_identity(&link_id);
    let Some(uploader) = state
        .link_registry
        .verified_peer(&link_id)
        .map(|p| p.address)
    else {
        return off;
    };
    if !gate.admits_sync(vi)
        || state
            .propagation
            .propagation_throttle
            .is_throttled(vi, clock.unix_secs_f64())
    {
        return off;
    }
    // One chunk length exists; the segment arithmetic of a pull rests on it.
    let Some(req) = data
        .and_then(PutRequest::decode)
        .filter(|r| r.chunk_len == FILE_CHUNK_LEN)
    else {
        return off;
    };
    let sealed = sealed_len(req.size, req.chunk_len);
    let held = state.store.pn_file(&req.file_id).ok().flatten();
    if held.is_none() {
        let free = state
            .store
            .pn_files_dir()
            .ok()
            .and_then(|dir| crate::pn_files::free_disk_bytes(&dir));
        if let Err(refusal) = crate::pn_files::admit(config, req.size, sealed, free) {
            return PutAnswer::Refused(match refusal {
                crate::pn_files::PnFileRefusal::Off => PutRefusal::Off,
                crate::pn_files::PnFileRefusal::TooBig => PutRefusal::TooBig,
                crate::pn_files::PnFileRefusal::Full => PutRefusal::Full,
            });
        }
    }
    let request = PnFileRequest {
        file_id: req.file_id,
        recipient: req.recipient,
        uploader,
        size: req.size,
        chunk_len: req.chunk_len,
        sealed_len: sealed,
    };
    let reservation = state.store.pn_file_reserve(
        &request,
        config.file_quota_bytes,
        crate::pn_files::uploader_claims_bytes(config),
        clock.unix_ms_i64(),
    );
    match reservation {
        Ok(PnReservation::Upload { next_segment }) => match u32::try_from(next_segment) {
            Ok(segment) => {
                state.pn_uploads.expect(link_id, req.file_id, segment);
                PutAnswer::Upload {
                    next_segment: segment,
                }
            }
            Err(_) => off,
        },
        Ok(PnReservation::Complete) => PutAnswer::Complete,
        Ok(PnReservation::Taken) => PutAnswer::Refused(PutRefusal::Taken),
        Ok(PnReservation::Full) => PutAnswer::Refused(PutRefusal::Full),
        Err(e) => {
            warn!(error = %e, "TASK-336: upload not reserved");
            off
        }
    }
}

/// How writing an uploaded segment ended.
enum Written {
    /// Written and synced; `last` when the file is now whole.
    Segment { last: bool },
    /// The partial file is shorter than the recorded progress.
    Gap,
    /// The segment has the wrong length.
    Wrong,
}

/// Write `segment` of `held` into its partial file at its place, cutting
/// off anything past it. The last one renames the partial file to the held
/// one. The node cannot open a chunk; it checks only the length.
fn write_segment(
    dir: &std::path::Path,
    held: &PnFile,
    segment: u64,
    sealed: &[u8],
) -> std::io::Result<Written> {
    let Some(range) = fp::segment_bytes(held.size, held.chunk_len, segment) else {
        return Ok(Written::Wrong);
    };
    if sealed.len() as u64 != range.end - range.start {
        return Ok(Written::Wrong);
    }
    std::fs::create_dir_all(dir)?;
    let partial = uploading_file_path(dir, &held.file_id);
    let last = segment + 1 == fp::segment_count(held.size, held.chunk_len);
    // TASK-638 item 7: the last segment renamed the partial file and the node
    // went down before the row moved on. The held file is whole (synced
    // before the rename); opening a new partial file would read as a gap and
    // restart the upload from nothing.
    if last && !partial.exists() && pn_file_path(dir, &held.file_id).exists() {
        return Ok(Written::Segment { last });
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&partial)?;
    if file.metadata()?.len() < range.start {
        return Ok(Written::Gap);
    }
    file.set_len(range.start)?;
    file.seek(SeekFrom::Start(range.start))?;
    file.write_all(sealed)?;
    file.sync_data()?;
    if last {
        std::fs::rename(&partial, pn_file_path(dir, &held.file_id))?;
    }
    Ok(Written::Segment { last })
}

/// A Resource completed on `link_id`, which was told to send a segment.
/// The sender asks again after the proof, and the answer tells it how this
/// went.
pub(super) async fn on_segment(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: Vec<u8>,
    clock: Clock,
    state: &mut NodeLoopState,
) {
    let Some((file_id, segment, _)) = state.pn_uploads.take(&link_id, &raw) else {
        warn!(
            link_id = %hex::encode(link_id),
            bytes = raw.len(),
            "TASK-336: a Resource that is not the segment asked — refused"
        );
        return;
    };
    let segment = u64::from(segment);
    let (Ok(Some(held)), Ok(dir)) = (state.store.pn_file(&file_id), state.store.pn_files_dir())
    else {
        return;
    };
    if held.complete || held.next_segment != segment {
        return;
    }
    let row = held.clone();
    let written = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let sealed = &raw[fp::SEGMENT_HEADER_LEN..];
        write_segment(&dir, &row, segment, sealed)
    }))
    .await;
    let result = match written {
        Ok(Written::Segment { last }) => {
            let advanced = state
                .store
                .pn_file_advance(&file_id, segment + 1, clock.unix_ms_i64());
            let completed = if last {
                info!(file_id = %hex::encode(file_id), "TASK-336: upload whole — served from now");
                state.store.pn_file_complete(&file_id, clock.unix_ms_i64())
            } else {
                Ok(())
            };
            advanced.and(completed)
        }
        Ok(Written::Gap) => {
            warn!(
                file_id = %hex::encode(file_id),
                "TASK-336: partial upload shorter than its progress — starts over"
            );
            state
                .store
                .pn_file_advance(&file_id, 0, clock.unix_ms_i64())
        }
        Ok(Written::Wrong) => {
            warn!(
                file_id = %hex::encode(file_id),
                segment,
                "TASK-336: an uploaded segment of the wrong length — dropped"
            );
            Ok(())
        }
        Err(e) => {
            warn!(error = %e, "TASK-336: uploaded segment not written");
            Ok(())
        }
    };
    if let Err(e) = result {
        warn!(error = %e, "TASK-336: upload progress not recorded");
    }
}

#[cfg(test)]
mod write_segment_tests {
    use super::*;

    /// TASK-638 item 7: the node went down between the rename of the last
    /// segment and the row's advance; the upload asks for the last segment
    /// again, and it must not read as a gap.
    #[test]
    fn a_last_segment_written_again_after_the_rename_is_no_gap() {
        let dir = std::env::temp_dir().join(format!(
            "min-pn-write-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let chunk_len = 16u32;
        let size = u64::from(chunk_len) * (fp::SEGMENT_CHUNKS + 1);
        let held = PnFile {
            file_id: [0x63; min_crypto::file_seal::FILE_ID_LEN],
            recipient: [1; min_identity::ADDRESS_LEN],
            uploader: [2; min_identity::ADDRESS_LEN],
            size,
            chunk_len,
            sealed_len: sealed_len(size, chunk_len),
            next_segment: 0,
            complete: false,
            served_at_ms: None,
        };
        assert_eq!(
            fp::segment_count(size, chunk_len),
            2,
            "control: two segments"
        );
        let bytes = |segment| {
            let r = fp::segment_bytes(size, chunk_len, segment).unwrap();
            vec![0x5Au8; (r.end - r.start) as usize]
        };
        assert!(matches!(
            write_segment(&dir, &held, 0, &bytes(0)).unwrap(),
            Written::Segment { last: false }
        ));
        assert!(matches!(
            write_segment(&dir, &held, 1, &bytes(1)).unwrap(),
            Written::Segment { last: true }
        ));
        let again = write_segment(&dir, &held, 1, &bytes(1)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(again, Written::Segment { last: true }),
            "the last segment again after the rename: not a whole file"
        );
    }
}
