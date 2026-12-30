// SPDX-License-Identifier: Apache-2.0
//! TASK-333: the node's side of a file pull. The rules and the codec live
//! in [`crate::file_pull`]; here the store, the disk and the Link.
//!
//! - **Sender** ([`serve`]): a request on `min:file` is served only on a
//!   post-quantum Link to this node's `lxmf.delivery`, to the address the
//!   upgrade proved, and only for a file this node sent that address in a
//!   message not deleted. Anything else gets the one answer `NotServed`.
//!   TASK-336: a propagation node serves, on a Link to its propagation
//!   destination, a file it holds whole, to who shows the file's pull key;
//!   it is told no address (TASK-935).
//! - **Source** (TASK-336): a pull whose sender named a holder node asks
//!   the holder first (TASK-799) and turns to the other source after each
//!   failure or refusal; a refusal from both ends it.
//! - **Receiver**: the tick ([`start_pulls`]) runs the download policy over
//!   the offered pulls and raises a Link for each one downloading
//!   (`ClientLeg::FilePull`); [`ask_next`] asks for the next segment;
//!   [`on_answer`] writes a segment only after every chunk in it opened, then
//!   asks the policy again with the measured rate; [`drive`] ends pulls
//!   whose Link died or stalled, and the next tick resumes them.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use super::*;
use crate::events::{FileRefusal, FileTransferStatus};
use crate::file_policy::{file_policy, FileDecision, FileQuery};
use crate::file_pull::{self as fp, Answer, Refusal};
use crate::resource_session::SegmentAsk;
use min_crypto::file_hold;
use min_crypto::file_seal::{sealed_chunk_offset, FileOpener, FILE_ID_LEN};
use min_store::files::{pulling_file_path, sealed_file_path, FileTransfer, TransferState};

type FileId = [u8; FILE_ID_LEN];

/// What the sender reads off its disk to answer a request.
struct ServeJob {
    path: PathBuf,
    range: std::ops::Range<u64>,
    file_id: FileId,
    segment: u32,
    asker: [u8; min_identity::ADDRESS_LEN],
    /// Plaintext the asker holds: the segments before this one.
    asker_holds: u64,
    size: u64,
    chunk_len: u32,
    /// TASK-336: served from what this node holds for a recipient; the
    /// last segment marks it served.
    held_last: Option<bool>,
}

/// The sender's answer to a `min:file` request on `link_id`.
pub(super) async fn serve<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    data: Option<&[u8]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let mut served_whole = None;
    let mut served = None;
    let (answer, peer_progress) = match serve_job(link_id, data, state) {
        Ok(Some(job)) => {
            let of = fp::SegmentOf {
                file_id: job.file_id,
                segment: job.segment,
            };
            let progress = match job.held_last {
                // TASK-336: the recipient's progress is its sender's to see,
                // not this node's.
                Some(last) => {
                    served_whole = last.then_some(job.file_id);
                    None
                }
                None => {
                    // TASK-669: its requests tell the recipient's progress
                    // while the segment crosses.
                    served = Some(fp::Served {
                        file_id: job.file_id,
                        peer: job.asker,
                        segment: job.segment,
                        size: job.size,
                        chunk_len: job.chunk_len,
                    });
                    Some(NodeEvent::FilePeerProgress {
                        file_id: job.file_id,
                        peer: job.asker,
                        received: job.asker_holds,
                        size: job.size,
                    })
                }
            };
            (read_segment(job).await.map(|a| (a, of)), progress)
        }
        Ok(None) => {
            info!(
                link_id = %hex::encode(link_id),
                "TASK-822: file request asked again — its answer is going out"
            );
            return;
        }
        Err(refusal) => (Err(refusal), None),
    };
    let refusal = match answer {
        Ok((answer, of)) if start_segment(link_id, &answer, of, served, transport, state).await => {
            info!(
                link_id = %hex::encode(link_id),
                bytes = answer.len(),
                "TASK-333: file segment served"
            );
            // TASK-334: the request is the receiver's progress; told once
            // per segment served, nothing sent for it.
            if let Some(progress) = peer_progress {
                // TASK-336: pulled directly, the file need not go up.
                if let NodeEvent::FilePeerProgress { file_id, peer, .. } = progress {
                    super::file_put::on_direct_pull(file_id, peer, clock, events_tx, state);
                }
                emit(events_tx, progress);
            }
            if let Some(file_id) = served_whole {
                let now_ms = clock.unix_ms_i64();
                if let Err(e) = state.store.pn_file_mark_served(&file_id, now_ms) {
                    warn!(error = %e, "TASK-336: held file not marked served");
                }
            }
            return;
        }
        Ok(_) => Refusal::Busy,
        Err(refusal) => refusal,
    };
    info!(
        link_id = %hex::encode(link_id),
        ?refusal,
        "TASK-333: file request not served"
    );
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
        Some(refusal.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
}

/// The rights to the request, in the order that tells an asker nothing
/// before it is proved: the Link, the asker, the file sent to it. `None`:
/// the request was asked again and its answer is going out (TASK-822).
fn serve_job(
    link_id: [u8; min_packet::LINK_ID_LEN],
    data: Option<&[u8]>,
    state: &mut NodeLoopState,
) -> Result<Option<ServeJob>, Refusal> {
    use crate::link::state::LinkTargetKind;
    let kind = state.link_registry.get(&link_id).map(|s| s.target_kind);
    let asker = state
        .link_registry
        .verified_peer(&link_id)
        .map(|peer| peer.address)
        .filter(|_| {
            matches!(
                kind,
                Some(LinkTargetKind::Delivery | LinkTargetKind::Propagation)
            )
        })
        .ok_or(Refusal::NotServed)?;
    let (file_id, segment, pull_key) = data
        .and_then(fp::decode_request)
        .ok_or(Refusal::NotServed)?;
    // TASK-638 item 1: one answer at a time on a Link, for the holder too;
    // before this a recipient could keep a holder starting Resources.
    // TASK-822: a request asked again while its answer goes out (the first
    // copy or the answer's advertisement was late or lost) gets no "busy":
    // that would end the asker's wait for the answer on its way.
    let ask = fp::SegmentOf { file_id, segment };
    match state
        .resources
        .resource_links
        .get_mut(&link_id)
        .map_or(SegmentAsk::Free, |r| r.segment_ask(ask))
    {
        SegmentAsk::Free => {}
        SegmentAsk::Answering => return Ok(None),
        SegmentAsk::Busy => return Err(Refusal::Busy),
    }
    if kind == Some(LinkTargetKind::Propagation) {
        return held_job(file_id, segment, pull_key, asker, state).map(Some);
    }
    // TASK-582: a store error is no answer about the file — `Busy`, which
    // the asker retries, not `NotServed`, which ends its pull. And nothing
    // here needs the key: a locked sender serves on.
    if !state
        .store
        .file_sent_to(&file_id, &asker)
        .map_err(|_| Refusal::Busy)?
    {
        return Err(Refusal::NotServed);
    }
    let (size, chunk_len) = state
        .store
        .file_shape(&file_id)
        .map_err(|_| Refusal::Busy)?
        .ok_or(Refusal::NotServed)?;
    let range = fp::segment_bytes(size, chunk_len, segment.into()).ok_or(Refusal::NotServed)?;
    let dir = state.store.files_dir().map_err(|_| Refusal::NotServed)?;
    Ok(Some(ServeJob {
        path: sealed_file_path(&dir, &file_id),
        range,
        file_id,
        segment,
        asker,
        asker_holds: fp::bytes_before(size, chunk_len, segment.into()),
        size,
        chunk_len,
        held_last: None,
    }))
}

/// TASK-336: a request on a Link to this node's propagation destination,
/// for a file it holds whole. TASK-935: `pull_key` is the right to it, and
/// `asker` only the throwaway name of this Link.
fn held_job(
    file_id: FileId,
    segment: u32,
    pull_key: Option<[u8; file_hold::HOLD_KEY_LEN]>,
    asker: [u8; min_identity::ADDRESS_LEN],
    state: &NodeLoopState,
) -> Result<ServeJob, Refusal> {
    let shown = file_hold::pull_commit(&pull_key.ok_or(Refusal::NotServed)?);
    let held = state
        .store
        .pn_file(&file_id)
        .map_err(|_| Refusal::Busy)?
        .filter(|h| h.complete && min_crypto::ct_eq(&h.pull_commit, &shown))
        .ok_or(Refusal::NotServed)?;
    let range =
        fp::segment_bytes(held.size, held.chunk_len, segment.into()).ok_or(Refusal::NotServed)?;
    let dir = state.store.pn_files_dir().map_err(|_| Refusal::NotServed)?;
    Ok(ServeJob {
        path: min_store::pn_files::pn_file_path(&dir, &file_id),
        range,
        file_id,
        segment,
        asker,
        asker_holds: fp::bytes_before(held.size, held.chunk_len, segment.into()),
        size: held.size,
        chunk_len: held.chunk_len,
        held_last: Some(u64::from(segment) + 1 == fp::segment_count(held.size, held.chunk_len)),
    })
}

/// The answer to `job`, read off the loop.
async fn read_segment(job: ServeJob) -> Result<Vec<u8>, Refusal> {
    crate::blocking::join(crate::blocking::spawn(move || {
        let len = (job.range.end - job.range.start) as usize;
        let mut answer = fp::encode_segment(&job.file_id, job.segment, &[]);
        answer.resize(fp::SEGMENT_HEADER_LEN + len, 0);
        let mut file = std::fs::File::open(&job.path)?;
        file.seek(SeekFrom::Start(job.range.start))?;
        file.read_exact(&mut answer[fp::SEGMENT_HEADER_LEN..])?;
        Ok::<_, std::io::Error>(answer)
    }))
    .await
    .map_err(read_refusal)
}

/// TASK-582: what a failed read of the sealed file answers. A file gone
/// from the disk is not served; any other error may pass, and the asker
/// retries a `Busy`.
fn read_refusal(e: std::io::Error) -> Refusal {
    if e.kind() == std::io::ErrorKind::NotFound {
        warn!(error = %e, "TASK-333: sealed file gone — not served");
        Refusal::NotServed
    } else {
        warn!(error = %e, "TASK-582: sealed file unreadable now — busy");
        Refusal::Busy
    }
}

/// Start `answer`, segment `of`, as a Resource on `link_id`; `false` when it
/// did not start. TASK-669: a segment `served` to its file's recipient is
/// followed, so its requests tell the recipient's progress.
async fn start_segment<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    answer: &[u8],
    of: fp::SegmentOf,
    served: Option<fp::Served>,
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        return false;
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
        let started = rctx.start_send_segment(answer, &random4(), &random4(), of, served);
        match started {
            Ok(Some((ctx, payload))) => {
                let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                transport.broadcast(pkt.to_bytes()).await;
                return true;
            }
            Ok(None) => return true,
            Err(e) => warn!(error = %e, "TASK-333: segment start_send failed"),
        }
    }
    false
}

/// Plaintext bytes covered by the segments before `next_segment`.
fn received_of(t: &FileTransfer, next_segment: u64) -> u64 {
    fp::bytes_before(t.size, t.chunk_len, next_segment)
}

fn note(events_tx: &Option<EventSink>, file_id: FileId, status: FileTransferStatus) {
    emit(events_tx, NodeEvent::FileTransfer { file_id, status });
}

/// TASK-420: a try of `file_id` failed and the next waits [`fp::PULL_RETRY`];
/// the bubble is told, or it reads "connecting" while nothing is under way.
fn note_waiting(events_tx: &Option<EventSink>, file_id: FileId) {
    let status = FileTransferStatus::Waiting {
        retry_in_secs: fp::PULL_RETRY.as_secs(),
    };
    note(events_tx, file_id, status);
}

/// The pull on `link_id` failed: it ends, its file waits [`fp::PULL_RETRY`],
/// and the bubble is told so.
pub(super) fn end_for_retry(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    now: tokio::time::Instant,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<fp::Pull> {
    let pull = state.file_pulls.end(link_id, Some(now))?;
    note_waiting(events_tx, pull.file_id);
    Some(pull)
}

/// TASK-706: the Link of a pull came up without a post-quantum session:
/// its LinkRequest or its upgrade failed. The pull ends and its source
/// pauses with the TASK-701 backoff ([`fp::FilePulls::end_failed`]): a
/// sender that accepts each LinkRequest and breaks the upgrade cost a full
/// handshake every ~30 s for as long as it did. Progress resets the count.
///
/// TASK-795: the first failure in a row has no pause and tells nothing, as a
/// stale end ([`end_on_stale`]): the pull is raised again on the next tick,
/// and the bubble keeps the `Connecting` the next try is.
pub(super) fn end_on_failed_link(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let Some((pull, pause)) = state.file_pulls.end_failed(link_id, now) else {
        return;
    };
    if pause.is_zero() {
        info!(
            file_id = %hex::encode(pull.file_id),
            "TASK-795: pull's Link came up without a PQ session — resumes on a new Link"
        );
        return;
    }
    info!(
        file_id = %hex::encode(pull.file_id),
        pause_secs = pause.as_secs(),
        "TASK-706: pull's Link came up without a PQ session — resumes after a pause"
    );
    let status = FileTransferStatus::Waiting {
        retry_in_secs: pause.as_secs(),
    };
    note(events_tx, pull.file_id, status);
}

/// TASK-701: the Link of a pull went stale and is torn down: the peer did
/// not answer the probes [`drive`] asks for while the pull waits. The first
/// time in a row without a segment written, the path under the Link is
/// taken to be gone, not the sender's will to serve: the pull ends without
/// the failure pause and the next tick raises a new Link, whose
/// LinkRequest finds the path there is now (a peer that is gone fails that
/// LinkRequest, and `client_channel::note_failure` pauses it). Again
/// without progress, the peer upgrades Links and answers nothing; the pull
/// waits a doubling pause ([`fp::stale_pause`]), or each Link would cost a
/// full PQ handshake every ~20 s.
pub(super) fn end_on_stale(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let Some((pull, pause)) = state.file_pulls.end_stale(link_id, now) else {
        return;
    };
    match pause {
        None => info!(
            file_id = %hex::encode(pull.file_id),
            "TASK-701: pull's Link stopped answering — resumes on a new Link"
        ),
        Some(pause) => {
            info!(
                file_id = %hex::encode(pull.file_id),
                pause_secs = pause.as_secs(),
                "TASK-701: pull's Link stopped answering again without progress — resumes after a pause"
            );
            let status = FileTransferStatus::Waiting {
                retry_in_secs: pause.as_secs(),
            };
            note(events_tx, pull.file_id, status);
        }
    }
}

/// The download policy over a pull that is about to run. `true` when it
/// may download now; otherwise the row and the UI are told why not.
fn may_download(
    t: &FileTransfer,
    rate: Option<u64>,
    now_ms: i64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let received = received_of(t, t.next_segment);
    let tapped = t.state != TransferState::Offered;
    let query = FileQuery::Download {
        size: t.size,
        remaining: t.size - received,
        rate_bytes_per_sec: rate,
        tapped,
        slow_accepted: t.slow_accepted,
    };
    let decision = match file_policy(query, &state.device.file_limits) {
        // TASK-581: a request not accepted yet downloads nothing by itself,
        // whatever the size; a store that cannot say holds it too.
        FileDecision::Allow if !tapped && may_be_request(t, state) => FileDecision::AskToDownload,
        decision => decision,
    };
    let (next, status) = match decision {
        FileDecision::Allow => {
            if t.state == TransferState::Offered {
                let _ = set_state(state, &t.file_id, TransferState::Downloading, now_ms);
            }
            return true;
        }
        FileDecision::AskToDownload => (
            TransferState::AskToDownload,
            FileTransferStatus::AskToDownload,
        ),
        FileDecision::AskSlow { eta_secs } => (
            TransferState::AskSlow,
            FileTransferStatus::AskSlow { eta_secs },
        ),
        FileDecision::Refuse => (
            TransferState::Refused,
            FileTransferStatus::Refused {
                reason: FileRefusal::OverLimit,
            },
        ),
    };
    if let Err(e) = set_state(state, &t.file_id, next, now_ms) {
        warn!(error = %e, "TASK-333: pull state not recorded");
    }
    info!(
        file_id = %hex::encode(t.file_id),
        ?status,
        "TASK-333: download waits or stops"
    );
    note(events_tx, t.file_id, status);
    false
}

/// The tick: the policy decides the offered pulls, and each pull that
/// downloads without a Link in flight gets one.
pub(super) async fn start_pulls<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-484: a copy no pull may use goes on every tick, not only on the
    // transitions that erase it — one a failed erase left stays no longer.
    if !state.store.is_locked() || !state.device.background_delivery {
        erase_key_copies(state, "tick");
    }
    // TASK-483: a locked store cannot open a file key, so a segment pulled
    // now would be dropped and asked for again; the pulls wait for unlock.
    // TASK-484: unless "background delivery" is on and the lock left a key
    // copy ([`may_run`]).
    if state.store.is_locked() && !state.device.background_delivery {
        return;
    }
    // TASK-770: and the references that arrived under the lock, which wait
    // in the spool sealed to this node.
    if state.store.is_locked() {
        read_locked_refs(me, state);
    }
    let now = tokio::time::Instant::now();
    let now_ms = clock.unix_ms_i64();
    let mut pending = match state.store.file_transfers_pending() {
        Ok(pending) => pending,
        Err(e) => {
            tracing::debug!(error = %e, "TASK-333: pulls not listed");
            return;
        }
    };
    pending.extend(state.file_pulls.locked.pending());
    for t in pending {
        if !may_run(&t.file_id, state) {
            continue;
        }
        let from_holder = state.file_pulls.from_holder(&t.file_id, t.holder.is_some());
        let held = received_of(&t, t.next_segment);
        match state.file_pulls.start_gate(&t.file_id, from_holder, now) {
            fp::StartGate::Go => {}
            // TASK-420: a pull that may download but has no slot is in the
            // queue, and its bubble is told so once — not "connecting".
            fp::StartGate::Full => {
                if may_download(&t, None, now_ms, events_tx, state)
                    && state.file_pulls.note_queued(t.file_id)
                {
                    let status = FileTransferStatus::Queued {
                        received: held,
                        size: t.size,
                    };
                    note(events_tx, t.file_id, status);
                }
                continue;
            }
            fp::StartGate::Running | fp::StartGate::Paused => continue,
        }
        if !may_download(&t, None, now_ms, events_tx, state) {
            continue;
        }
        let source = t.holder.filter(|_| from_holder).unwrap_or(t.peer);
        // TASK-935: read before the Link: without it there is nothing to ask
        // the holder with, and the next try goes to the sender.
        let hold_key = match from_holder.then(|| pull_key(me, &t.file_id, state)) {
            None => None,
            Some(Ok(key)) => Some(fp::PullKey(file_hold::pull_key(&key, &t.file_id))),
            Some(Err(error)) => {
                warn!(%error, "TASK-935: no key to show the holder");
                state.file_pulls.note_failed(t.file_id, true, now);
                note_waiting(events_tx, t.file_id);
                continue;
            }
        };
        let leg = crate::client_channel::ClientLeg::FilePull {
            peer: source,
            file_id: t.file_id,
            from_holder,
            via: state.file_pulls.take_move(&t.file_id),
        };
        let facts = super::pq_upgrade::responder_facts(
            &source,
            leg.pq_leg(),
            &state.paths.path_table,
            &state.store,
        );
        match super::client_channel::open(
            source,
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
                let shape = fp::FileShape {
                    size: t.size,
                    chunk_len: t.chunk_len,
                };
                state
                    .file_pulls
                    .note_opened(link_id, t.file_id, shape, source, from_holder, now);
                if let Some(key) = hold_key {
                    state.file_pulls.note_pull_key(&link_id, key);
                }
                // TASK-420: every try is told — the tap's, the automatic
                // download's, the retry after `Waiting` — or the bubble
                // stands on its last word through the Link and the first
                // part.
                let status = FileTransferStatus::Connecting {
                    received: held,
                    size: t.size,
                };
                note(events_tx, t.file_id, status);
                info!(
                    file_id = %hex::encode(t.file_id),
                    peer = %hex::encode(source),
                    from_holder,
                    from_segment = t.next_segment,
                    "TASK-333: pull starts"
                );
            }
            Err(_) => {
                state.file_pulls.note_failed(t.file_id, from_holder, now);
                note_waiting(events_tx, t.file_id);
            }
        }
    }
}

/// TASK-484: whether the pull of `file_id` may run now. Unlocked, always;
/// locked, only with "background delivery" on and the key copy the lock
/// left for it ([`seal_key_copies`]). Otherwise it waits for the unlock.
fn may_run(file_id: &FileId, state: &NodeLoopState) -> bool {
    if !state.store.is_locked() {
        return true;
    }
    // TASK-770: a reference read out of the spool carries its key.
    state.device.background_delivery
        && (state.file_pulls.locked.contains(file_id)
            || matches!(state.store.file_transfer_key_copy(file_id), Ok(Some(_))))
}

/// TASK-581: whether the sender of `t` may be a contact request not
/// accepted yet, so its file waits for a tap. TASK-770: for a reference read
/// out of the spool under the lock, the request mark is read in the clear,
/// and a sender whose card was adopted under the lock counts as one.
fn may_be_request(t: &FileTransfer, state: &NodeLoopState) -> bool {
    if state.file_pulls.locked.contains(&t.file_id) {
        return state.file_pulls.locked.is_request(&t.peer)
            || !matches!(state.store.is_contact_request_in_clear(&t.peer), Ok(false));
    }
    !matches!(state.store.is_contact_request(&t.peer), Ok(false))
}

/// TASK-770: read the spool rows written since the last read and hold the
/// pull of each file reference in them that the store has no row for. The
/// rows stay sealed on the disk; what is read lives in memory only.
fn read_locked_refs(me: &PrivateIdentity, state: &mut NodeLoopState) {
    let rows = match state
        .store
        .spool_list_after(state.file_pulls.locked.scanned_to())
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::debug!(error = %e, "TASK-770: spool not read for file references");
            return;
        }
    };
    for (id, sealed) in rows {
        state.file_pulls.locked.note_scanned(id);
        match crate::spool::unseal(me, &sealed) {
            Ok(crate::spool::SpoolEntry::CardAdopt(card)) => {
                state.file_pulls.locked.note_request(card.peer);
            }
            Ok(crate::spool::SpoolEntry::Lxmf(rec)) => {
                if let Some(reference) = rec.file_ref.as_deref() {
                    hold_locked_ref(rec.source_hash, reference, state);
                }
            }
            _ => {}
        }
    }
}

/// TASK-770: hold the pull of `reference`, sent by `peer`, unless the store
/// knows the file (its own pull goes on by TASK-484's key copy) or it is
/// whole on the disk already. A partial file left by an earlier run under
/// the lock gives where the pull resumes.
fn hold_locked_ref(
    peer: [u8; min_identity::ADDRESS_LEN],
    reference: &min_lxmf::FileRef,
    state: &mut NodeLoopState,
) {
    let file_id = *reference.file_id();
    if state.file_pulls.locked.contains(&file_id)
        || !matches!(state.store.file_shape(&file_id), Ok(None))
    {
        return;
    }
    let Ok(dir) = state.store.files_dir() else {
        return;
    };
    if sealed_file_path(&dir, &file_id).exists() {
        return;
    }
    let (size, chunk_len) = (reference.size(), reference.chunk_len());
    let partial = pulling_file_path(&dir, &file_id);
    let held = std::fs::metadata(&partial).map_or(0, |m| m.len());
    let mut next_segment = fp::segments_held(size, chunk_len, held);
    // A partial file of another reference under the same id (the id is the
    // sender's choice) is not built on: it goes, and the pull starts over.
    let chunks = next_segment
        .checked_sub(1)
        .and_then(|last| fp::segment_chunks(size, chunk_len, last))
        .map_or(0, |c| c.end);
    if chunks > 0 && !crate::handlers::held_chunks_open(&partial, reference, chunks) {
        warn!(
            file_id = %hex::encode(file_id),
            "TASK-770: a partial file that does not open under this reference — removed"
        );
        let _ = std::fs::remove_file(&partial);
        next_segment = 0;
    }
    let transfer = FileTransfer {
        file_id,
        peer,
        state: TransferState::Offered,
        next_segment,
        slow_accepted: false,
        size,
        chunk_len,
        holder: reference.holder().copied(),
    };
    info!(
        file_id = %hex::encode(file_id),
        from_segment = transfer.next_segment,
        "TASK-770: a file reference that came under the lock is pulled from its sealed copy"
    );
    state.file_pulls.locked.insert(fp::LockedPull {
        transfer,
        key: zeroize::Zeroizing::new(*reference.file_key()),
    });
}

/// TASK-770: the pull of `file_id`: the store's row, or the one held for a
/// reference read out of the spool under the lock.
fn transfer_of(state: &NodeLoopState, file_id: &FileId) -> Option<FileTransfer> {
    state
        .file_pulls
        .locked
        .transfer(file_id)
        .or_else(|| state.store.file_transfer(file_id).ok().flatten())
}

/// TASK-770: [`min_store::Store::file_transfer_set`], for a held pull too.
fn set_state(
    state: &mut NodeLoopState,
    file_id: &FileId,
    to: TransferState,
    now_ms: i64,
) -> min_store::Result<bool> {
    if state.file_pulls.locked.set_state(file_id, to) {
        return Ok(true);
    }
    state.store.file_transfer_set(file_id, to, now_ms)
}

/// TASK-484 (decision 2026-10-27): the store is about to lock. With
/// "background delivery" on, each pull with work left keeps its file key
/// sealed to this node's own identity, as the inbound spool seals a
/// message, so its segments are verified and written under the lock. No
/// plaintext reaches the disk: the segments stay sealed under the file key.
/// The unlock clears the copies; a pull that ends clears its own.
pub(super) fn seal_key_copies(me: &PrivateIdentity, state: &NodeLoopState) {
    if !state.device.background_delivery || state.store.is_locked() {
        return;
    }
    let pending = match state.store.file_transfers_pending() {
        Ok(pending) => pending,
        Err(e) => {
            warn!(error = %e, "TASK-484: pulls not listed — they wait for unlock");
            return;
        }
    };
    for t in pending {
        let sealed = match state.store.file_key(&t.file_id) {
            Ok(Some(key)) => {
                crate::spool::seal_file_key_to_self(me, &t.file_id, &key).map_err(|e| e.to_string())
            }
            found => Err(format!("file key: {:?}", found.err())),
        };
        let kept = sealed.and_then(|sealed| {
            state
                .store
                .file_transfer_key_copy_set(&t.file_id, &sealed)
                .map_err(|e| e.to_string())
        });
        if let Err(error) = kept {
            warn!(
                file_id = %hex::encode(t.file_id),
                error = %error,
                "TASK-484: no key copy — the pull waits for unlock"
            );
        }
    }
}

/// TASK-484: erase every file key copy, if one is held (a read otherwise).
/// Copies are minted only at the lock ([`seal_key_copies`]), so they stop
/// being needed wherever the store is unlocked — the DEK opens the keys —
/// and when "background delivery" is off, which means no download under
/// the lock. The callers are those places: the node's start, the unlock,
/// the toggle turned off, and the tick as the catch-all. Never while the
/// store is locked with the toggle on: a running download needs its copy.
pub(super) fn erase_key_copies(state: &NodeLoopState, why: &'static str) {
    let erased = state
        .store
        .file_transfer_key_copies_held()
        .and_then(|held| match held {
            true => state.store.file_transfer_key_copies_clear(),
            false => Ok(0),
        });
    match erased {
        Ok(0) => {}
        Ok(n) => info!(n, why, "TASK-484: file key copies erased"),
        Err(e) => warn!(
            error = %e,
            why,
            "TASK-484: file key copies not erased — the next tick tries again"
        ),
    }
}

/// The key of the file a pull writes: under the DEK, or, while the store is
/// locked, from the copy sealed to `me` (TASK-484).
fn pull_key(
    me: &PrivateIdentity,
    file_id: &FileId,
    state: &NodeLoopState,
) -> Result<zeroize::Zeroizing<[u8; min_crypto::file_seal::FILE_KEY_LEN]>, String> {
    if !state.store.is_locked() {
        return match state.store.file_key(file_id) {
            Ok(Some(key)) => Ok(key),
            Ok(None) => Err("no file row".into()),
            Err(e) => Err(e.to_string()),
        };
    }
    // TASK-770: a reference read out of the spool carries its key.
    if let Some(key) = state.file_pulls.locked.key(file_id) {
        return Ok(key);
    }
    let sealed = state
        .store
        .file_transfer_key_copy(file_id)
        .map_err(|e| e.to_string())?
        .ok_or("store locked and no key copy")?;
    crate::spool::unseal_file_key(me, file_id, &sealed).map_err(|e| e.to_string())
}

/// The pull on `link_id` asks for its next segment.
pub(super) async fn ask_next<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    if let Some(segment) = send_request(link_id, clock, transport, state).await {
        state.file_pulls.note_asked(&link_id, segment, now);
    }
}

/// The request for the pull's next segment on `link_id`; the segment asked,
/// or `None` when the pull ended instead.
async fn send_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) -> Option<u32> {
    let now = tokio::time::Instant::now();
    let (file_id, hold_key) = state
        .file_pulls
        .get(&link_id)
        .map(|p| (p.file_id, p.pull_key))?;
    if !may_run(&file_id, state) {
        info!(
            file_id = %hex::encode(file_id),
            "TASK-483: store locked — the pull waits for unlock"
        );
        state.file_pulls.end(&link_id, None);
        return None;
    }
    let row = match transfer_of(state, &file_id) {
        Some(row) if row.state == TransferState::Downloading => row,
        _ => {
            state.file_pulls.end(&link_id, None);
            return None;
        }
    };
    let (Ok(segment), Some(role), Some(key)) = (
        u32::try_from(row.next_segment),
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        state.file_pulls.end(&link_id, Some(now));
        return None;
    };
    // The answer comes as a Resource: the context exists before the request.
    state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(
                key.clone(),
                link_id,
                role,
                state.link_registry.mtu(&link_id),
            )
        });
    let (pkt, _) = crate::link::state::build_request_packet(
        link_id,
        &key,
        role.tx_dir(),
        clock.unix_secs_f64(),
        fp::file_path_hash(),
        Some(fp::encode_request(
            &file_id,
            segment,
            hold_key.as_ref().map(|key| &key.0),
        )),
    );
    transport.broadcast(pkt.to_bytes()).await;
    Some(segment)
}

/// How writing a segment ended.
enum Written {
    /// Written and synced; `last` when the file is now whole.
    Segment { last: bool, bytes: u64 },
    /// The partial file is shorter than the verified progress.
    Gap,
    /// A chunk did not open, or the segment has the wrong length.
    Corrupt,
}

/// Verify every chunk of `segment`, then write it into the partial file at
/// its place, cutting off anything past it. The last one renames the
/// partial file to the sealed one.
fn write_segment(
    dir: &std::path::Path,
    t: &FileTransfer,
    key: &[u8; min_crypto::file_seal::FILE_KEY_LEN],
    segment: u64,
    raw: &[u8],
) -> std::io::Result<Written> {
    let done = sealed_file_path(dir, &t.file_id);
    let last_segment = fp::segment_count(t.size, t.chunk_len) - 1;
    if segment == last_segment && done.exists() {
        // Renamed before the row said done: a crash in between.
        return Ok(Written::Segment {
            last: true,
            bytes: 0,
        });
    }
    let (Some(range), Some(chunks), Some((_, _, sealed))) = (
        fp::segment_bytes(t.size, t.chunk_len, segment),
        fp::segment_chunks(t.size, t.chunk_len, segment),
        fp::decode_segment(raw),
    ) else {
        return Ok(Written::Corrupt);
    };
    if sealed.len() as u64 != range.end - range.start {
        return Ok(Written::Corrupt);
    }
    let Ok(opener) = FileOpener::new(key, &t.file_id, t.chunk_len, t.size) else {
        return Ok(Written::Corrupt);
    };
    for index in chunks.clone() {
        let start = sealed_chunk_offset(index, t.chunk_len) - range.start;
        let end = if index + 1 == chunks.end {
            sealed.len() as u64
        } else {
            sealed_chunk_offset(index + 1, t.chunk_len) - range.start
        };
        if opener
            .open_chunk(index, &sealed[start as usize..end as usize])
            .is_err()
        {
            return Ok(Written::Corrupt);
        }
    }
    std::fs::create_dir_all(dir)?;
    let partial = pulling_file_path(dir, &t.file_id);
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
    let last = segment == last_segment;
    if last {
        std::fs::rename(&partial, &done)?;
    }
    Ok(Written::Segment {
        last,
        bytes: sealed.len() as u64,
    })
}

/// A Resource completed on `link_id`, which carries a pull: the segment
/// asked, or refused.
pub(super) async fn on_answer<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: Vec<u8>,
    me: &PrivateIdentity,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let now_ms = clock.unix_ms_i64();
    let (file_id, segment) = match state.file_pulls.take_answer(&link_id, &raw) {
        Answer::Segment {
            file_id, segment, ..
        } => (file_id, u64::from(segment)),
        Answer::Unasked => {
            warn!(
                link_id = %hex::encode(link_id),
                bytes = raw.len(),
                "TASK-333: a Resource that answers no request — refused"
            );
            return;
        }
    };
    let (Some(row), Ok(dir)) = (transfer_of(state, &file_id), state.store.files_dir()) else {
        state.file_pulls.end(&link_id, None);
        return;
    };
    // TASK-483: the key is sealed under the DEK; the segment it cannot open
    // was dropped silently, so a locked store's spinning went unseen.
    let key = match pull_key(me, &file_id, state) {
        Ok(key) => key,
        Err(error) => {
            warn!(
                file_id = %hex::encode(file_id),
                segment,
                error = %error,
                "TASK-483: segment dropped — its file key does not open"
            );
            state.file_pulls.end(&link_id, None);
            return;
        }
    };
    if row.state != TransferState::Downloading || row.next_segment != segment {
        state.file_pulls.end(&link_id, None);
        return;
    }
    let t = row.clone();
    let written = crate::blocking::join(crate::blocking::spawn(move || {
        write_segment(&dir, &t, &key, segment, &raw)
    }))
    .await;
    match written {
        Ok(Written::Segment { last, bytes }) => {
            if !state.file_pulls.locked.advance(&file_id, segment + 1) {
                let _ = state
                    .store
                    .file_transfer_advance(&file_id, segment + 1, now_ms);
            }
            state.file_pulls.note_written(&link_id, bytes, now);
            if last {
                let _ = set_state(state, &file_id, TransferState::Done, now_ms);
                // TASK-464: what this Link carried and how long it took; a
                // pull resumed from an earlier Link counts only its own part.
                let pull = state.file_pulls.get(&link_id);
                let from_holder = pull.is_some_and(|p| p.from_holder);
                let (link_ms, link_bytes) = pull
                    .and_then(|p| p.rate_from)
                    .map(|(from, bytes)| {
                        let ms = now.saturating_duration_since(from).as_millis() as u64;
                        (ms, bytes)
                    })
                    .unwrap_or_default();
                state.file_pulls.end(&link_id, None);
                state.file_pulls.note_finished(&file_id);
                info!(
                    file_id = %hex::encode(file_id),
                    bytes = row.size,
                    segments = fp::segment_count(row.size, row.chunk_len),
                    elapsed_ms = link_ms,
                    link_bytes,
                    from_holder,
                    "TASK-333: file pulled whole"
                );
                note(events_tx, file_id, FileTransferStatus::Done);
                send_file_got(me, clock, transport, events_tx, state, row.peer, file_id).await;
                return;
            }
            let rate = state.file_pulls.get(&link_id).and_then(|p| p.rate(now));
            let mut next = row;
            next.next_segment = segment + 1;
            if !may_download(&next, rate, now_ms, events_tx, state) {
                state.file_pulls.end(&link_id, None);
                return;
            }
            let received = received_of(&next, next.next_segment);
            let remaining = next.size - received;
            note(
                events_tx,
                file_id,
                FileTransferStatus::Progress {
                    received,
                    size: next.size,
                    eta_secs: rate.map(|r| remaining.div_ceil(r.max(1))),
                },
            );
            ask_next(link_id, clock, transport, state).await;
        }
        Ok(Written::Gap) => {
            warn!(
                file_id = %hex::encode(file_id),
                "TASK-333: partial file shorter than its progress — the pull starts over"
            );
            if !state.file_pulls.locked.restart(&file_id) {
                let _ = state.store.file_transfer_restart(&file_id, now_ms);
            }
            end_for_retry(&link_id, now, events_tx, state);
        }
        Ok(Written::Corrupt) => {
            warn!(
                file_id = %hex::encode(file_id),
                segment,
                "TASK-333: a served segment did not open — the pull stops"
            );
            let _ = set_state(state, &file_id, TransferState::Refused, now_ms);
            state.file_pulls.end(&link_id, None);
            note(
                events_tx,
                file_id,
                FileTransferStatus::Refused {
                    reason: FileRefusal::Corrupt,
                },
            );
        }
        Err(e) => {
            warn!(error = %e, "TASK-333: segment not written — resumes later");
            end_for_retry(&link_id, now, events_tx, state);
        }
    }
}

/// TASK-338: tell the sender of `file_id` this node has it whole, so it
/// stops holding its copy for us. A signed meta LXMF sealed to the sender
/// alone, as a read receipt is. TASK-836: owed until proved, so a mark
/// that found no path (the pull went over a Link the path table never
/// learnt) still goes.
async fn send_file_got<T: Transport>(
    me: &PrivateIdentity,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: [u8; min_identity::ADDRESS_LEN],
    file_id: FileId,
) {
    super::owed::owe(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer,
        super::owed::Service::Downloaded(file_id),
    )
    .await;
}

/// A link response on `link_id`, which carries a pull: the sender's
/// refusal.
pub(super) fn on_response(
    link_id: [u8; min_packet::LINK_ID_LEN],
    body: Option<&[u8]>,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    match body.and_then(Refusal::decode) {
        Some(Refusal::Busy) => state.file_pulls.note_busy(&link_id, now),
        Some(Refusal::NotServed) => {
            let Some(pull) = state.file_pulls.end(&link_id, None) else {
                return;
            };
            warn!(
                file_id = %hex::encode(pull.file_id),
                peer = %hex::encode(pull.peer),
                from_holder = pull.from_holder,
                "TASK-333: the sender does not serve this file"
            );
            // TASK-336: with a holder, one refusal turns to the other
            // source; the holder may not have the whole file yet, or the
            // sender may have dropped its copy.
            let has_holder = transfer_of(state, &pull.file_id).is_some_and(|t| t.holder.is_some());
            if has_holder
                && !state
                    .file_pulls
                    .note_refused(pull.file_id, pull.from_holder)
            {
                return;
            }
            let _ = set_state(
                state,
                &pull.file_id,
                TransferState::Refused,
                clock.unix_ms_i64(),
            );
            note(
                events_tx,
                pull.file_id,
                FileTransferStatus::Refused {
                    reason: FileRefusal::NotServed,
                },
            );
        }
        None => tracing::debug!(
            link_id = %hex::encode(link_id),
            "TASK-333: a response that is no refusal — dropped"
        ),
    }
}

/// The 1 s tick: pulls whose Link died or stalled end and resume at a later
/// [`start_pulls`]; a busy answer is asked again.
pub(super) async fn drive<T: Transport>(
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    for pull in state.file_pulls.take_stalled(now) {
        info!(
            file_id = %hex::encode(pull.file_id),
            "TASK-333: pull stalled — resumes later"
        );
        note_waiting(events_tx, pull.file_id);
    }
    let dead: Vec<_> = state
        .file_pulls
        .link_ids()
        .into_iter()
        .filter(|link| {
            !state.client_legs.is_waiting(link) && state.link_registry.derived_key(link).is_none()
        })
        .collect();
    for link in dead {
        if let Some(pull) = end_for_retry(&link, now, events_tx, state) {
            info!(
                file_id = %hex::encode(pull.file_id),
                "TASK-333: pull's Link gone — resumes later"
            );
        }
    }
    // TASK-701: a pull waits on its Link for as long as it runs, so the Link
    // probes on the scale of its RTT whenever it goes quiet (TASK-233). A
    // live peer answers the probe; a Link whose path died under it is torn
    // down in seconds and the pull raises a new one, instead of asking
    // again on it until the idle watchdog (725 s) ends it.
    let clock_now = clock.now();
    for link in state.file_pulls.link_ids() {
        state.link_registry.note_awaiting_reply(&link, clock_now);
    }
    for (link, _) in state.file_pulls.due_again(now) {
        ask_next(link, clock, transport, state).await;
    }
    // TASK-437: a request nothing answered, while no answer is coming in on
    // its Link, went missing: ask again rather than wait out the stall.
    let unanswered: Vec<_> = state
        .file_pulls
        .unanswered(now, |link| fp::reask_after(state.link_registry.rtt(link)))
        .into_iter()
        .filter(|link| {
            !state
                .resources
                .resource_links
                .get(link)
                .is_some_and(|r| r.is_receiving())
        })
        .collect();
    for link in unanswered {
        info!(
            link_id = %hex::encode(link),
            "TASK-437: pull request unanswered — asked again"
        );
        if send_request(link, clock, transport, state).await.is_some() {
            state.file_pulls.note_reasked(&link, now);
        }
    }
}

/// TASK-856 (decision 2026-12-20): a pull whose Link runs over
/// Bluetooth while its peer is next to this node over Wi-Fi too moves
/// there. Its Link closes with `LINKCLOSE`, and the segment it was on is
/// asked again from its start on a new Link: the pull resumes from the
/// store as after any ended Link, without a failure's pause. The new
/// LinkRequest goes to the peer's Wi-Fi address alone (TASK-911: sent to
/// every neighbour, it came over Bluetooth first on the phones, and the new
/// Link was bound there); without an answer the next one goes to every
/// neighbour (measured: `transfer_wifi_midway_sim`). The same Link is not moved (the same
/// `link_id` would then show on both connections and tie them together).
/// TASK-911: a new Link that came up on Bluetooth again, because Wi-Fi was
/// deaf just then, moves once more after a growing pause
/// ([`crate::file_pull::move_pause`]).
/// `true` when a pull moved: the caller starts it again at once.
pub(super) async fn move_to_faster<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let mut moved = false;
    let now = tokio::time::Instant::now();
    for link in state.file_pulls.link_ids() {
        if state.client_legs.is_waiting(&link)
            || !matches!(
                state.link_registry.routes().get(&link),
                Some(min_transport::TransportAddr::Ble(_))
            )
        {
            continue;
        }
        let Some(peer) = state.file_pulls.get(&link).map(|p| p.peer) else {
            continue;
        };
        let Some(wifi) = state.nearby.wifi_addr_of(&peer) else {
            continue;
        };
        let Some(pull) = state.file_pulls.end_to_move(&link, wifi, now) else {
            continue;
        };
        info!(
            file_id = %hex::encode(pull.file_id),
            link_id = %hex::encode(link),
            "TASK-856: the pull's peer is next to this node over Wi-Fi — the pull moves to a new Link"
        );
        super::pq_upgrade::close_link(link, None, transport, events_tx, state, "TASK-856").await;
        moved = true;
    }
    moved
}

/// The user asked for `file_id`: a tap, or "continue" when `accept_slow`.
///
/// TASK-420: the tap is answered at once. The caller runs [`start_pulls`]
/// next, which tells the try it starts ([`FileTransferStatus::Connecting`]),
/// the slot it waits for (`Queued`) or the try that failed on the spot
/// (`Waiting`); the tap lifts the retry pause, so it never reads
/// "connecting" while no try is under way. A pull still running (paused,
/// then tapped before it noticed) goes on and is told here.
pub(super) fn accept(
    file_id: FileId,
    accept_slow: bool,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    match state
        .store
        .file_transfer_accept(&file_id, accept_slow, clock.unix_ms_i64())
    {
        Ok(true) => {
            if state.file_pulls.note_tapped(&file_id) {
                if let Ok(Some(t)) = state.store.file_transfer(&file_id) {
                    let status = FileTransferStatus::Connecting {
                        received: received_of(&t, t.next_segment),
                        size: t.size,
                    };
                    note(events_tx, file_id, status);
                }
            }
            true
        }
        Ok(false) => false,
        Err(e) => {
            warn!(error = %e, "TASK-333: download not accepted");
            false
        }
    }
}

/// TASK-334: the user paused `file_id`. The pull waits for the tap again,
/// its progress kept; the Link and a segment in flight are left to end on
/// their own ([`ask_next`] and [`on_answer`] stop on the row's state).
pub(super) fn pause(
    file_id: FileId,
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    match state
        .store
        .file_transfer_pause(&file_id, clock.unix_ms_i64())
    {
        Ok(true) => {
            info!(file_id = %hex::encode(file_id), "TASK-334: download paused");
            state.file_pulls.note_paused(&file_id);
            note(events_tx, file_id, FileTransferStatus::AskToDownload);
        }
        Ok(false) => {}
        Err(e) => warn!(error = %e, "TASK-334: download not paused"),
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;

    const DEK: [u8; 32] = [7; 32];
    const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
    const CARD: [u8; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN] = [0x51; 32];

    fn offered(peer: [u8; ADDRESS_LEN]) -> FileTransfer {
        FileTransfer {
            file_id: [0x0F; FILE_ID_LEN],
            peer,
            state: TransferState::Offered,
            next_segment: 0,
            slow_accepted: false,
            size: 1024,
            chunk_len: 1024,
            holder: None,
        }
    }

    /// TASK-581: a small file from somebody who took this node's card and
    /// is not accepted yet waits for a tap; once accepted, the same file
    /// downloads by itself. The control is the file under the threshold
    /// downloading at once from the accepted pair.
    #[test]
    fn a_request_downloads_no_file_until_accepted() {
        let mut state = crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state(
            [0xAA; ADDRESS_LEN],
        );
        state.store.unlock(DEK);
        state.store.card_secret_add(&CARD, 1).unwrap();
        assert!(state.store.card_secret_adopt(&CARD, &PEER, 2).unwrap());
        let file = offered(PEER);
        assert!(
            file.size <= state.device.file_limits.auto_download_bytes,
            "scene: under the auto-download threshold"
        );

        assert!(
            !may_download(&file, None, 3, &None, &mut state),
            "a request downloaded"
        );
        assert!(state.store.contact_request_accept(&PEER).unwrap());
        assert!(
            may_download(&file, None, 4, &None, &mut state),
            "control: accepted, it downloads"
        );

        let tapped = FileTransfer {
            state: TransferState::Downloading,
            ..offered([0x22; ADDRESS_LEN])
        };
        assert!(
            may_download(&tapped, None, 5, &None, &mut state),
            "a tap is never held"
        );
    }
}

/// Tests: one Link to this node, on which the upgrade proved `peer`.
#[cfg(test)]
pub(super) fn link_with_proved_peer(
    link_id: [u8; min_packet::LINK_ID_LEN],
    target_kind: crate::link::state::LinkTargetKind,
    peer: [u8; ADDRESS_LEN],
) -> crate::link::state::LinkRegistry {
    use crate::link::state::{LinkRole, LinkSession, LinkState, UpgradeStage};
    let asker = PrivateIdentity::generate();
    let now = std::time::Instant::now();
    let mut links = crate::link::state::LinkRegistry::new();
    let _ = links.insert(LinkSession {
        established_hops: None,
        link_id,
        derived_key: zeroize::Zeroizing::new([0x2C; 64]),
        role: LinkRole::Responder,
        target_kind,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: Some(asker.public_bytes()),
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    });
    links.set_upgrading(&link_id, UpgradeStage::AwaitDone);
    assert!(links.upgrade(
        &link_id,
        &[9u8; 64],
        min_ratchet::link_upgrade::VerifiedPeer {
            address: peer,
            identity: asker.public(),
        }
    ));
    links
}

#[cfg(test)]
mod serve_refusal_tests {
    use super::*;

    /// TASK-638 item 1: a holder node served a file segment past the busy
    /// check — `held_job` came before `has_outgoing` — so a recipient could
    /// keep starting outgoing Resources on one Link without bound. The
    /// control is the same ask on a quiet Link, which is served.
    #[test]
    fn a_held_file_is_not_served_past_an_outgoing_resource() {
        use crate::link::state::{LinkRole, LinkTargetKind};
        use min_store::pn_files::PnFileRequest;
        const LINK: [u8; min_packet::LINK_ID_LEN] = [0x4E; min_packet::LINK_ID_LEN];
        let dir = std::env::temp_dir().join(format!("min-pn-serve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state(
            [0xAA; ADDRESS_LEN],
        );
        state.store = min_store::Store::open(dir.join("node.db"), None).unwrap();

        state.link_registry =
            link_with_proved_peer(LINK, LinkTargetKind::Propagation, [0x3A; ADDRESS_LEN]);

        let file_id = [0x6A; FILE_ID_LEN];
        let (size, chunk_len) = (1024u64, 1024u32);
        let key = [0x3B; file_hold::HOLD_KEY_LEN];
        let req = PnFileRequest {
            file_id,
            pull_commit: file_hold::pull_commit(&key),
            put_commit: [0x3C; file_hold::HOLD_COMMIT_LEN],
            size,
            chunk_len,
            sealed_len: min_crypto::file_seal::sealed_len(size, chunk_len),
        };
        state.store.pn_file_reserve(&req, u64::MAX, 1).unwrap();
        state.store.pn_file_complete(&file_id, 2).unwrap();
        let ask = fp::encode_request(&file_id, 0, Some(&key));

        assert!(
            serve_job(LINK, Some(&ask), &mut state).is_ok(),
            "control: a quiet Link is served"
        );
        // TASK-935: whoever does not show the file's key is not served,
        // whatever address the Link proved.
        for wrong in [None, Some(&[0x3D; file_hold::HOLD_KEY_LEN])] {
            let ask = fp::encode_request(&file_id, 0, wrong);
            assert_eq!(
                serve_job(LINK, Some(&ask), &mut state).err(),
                Some(Refusal::NotServed),
                "{wrong:?}"
            );
        }
        let mut rctx =
            ResourceLinkContext::new([0x2C; 64], LINK, LinkRole::Responder, min_packet::RNS_MTU);
        rctx.start_send_raw(&[0x5A; 2048], &[1, 2, 3, 4], &[5, 6, 7, 8])
            .unwrap();
        assert!(rctx.has_outgoing(), "scene: a Resource is going out");
        state.resources.resource_links.insert(LINK, rctx);
        let refused = serve_job(LINK, Some(&ask), &mut state).err();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            refused,
            Some(Refusal::Busy),
            "a held file served past an outgoing Resource"
        );
    }

    /// TASK-582 AC#2: a read error that may pass answers `Busy`, which the
    /// asker retries; only a file gone from the disk is `NotServed`. A
    /// locked store's own refusal is covered by the scene
    /// `file_pull_locked::file_pull_survives_locked_sender`.
    #[test]
    fn file_serve_transient_error_is_not_refusal() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Interrupted,
            ErrorKind::UnexpectedEof,
            ErrorKind::Other,
        ] {
            assert_eq!(read_refusal(Error::from(kind)), Refusal::Busy, "{kind:?}");
        }
        assert_eq!(
            read_refusal(Error::from(ErrorKind::NotFound)),
            Refusal::NotServed,
            "a file gone stays refused"
        );
    }
}

#[cfg(test)]
mod locked_ref_tests {
    use super::*;

    const DEK: [u8; 32] = [0x70; 32];

    /// TASK-770, security review of `7927f2602`: under the lock a reference
    /// read out of the spool resumes from a partial file only if that file
    /// opens under its key. A partial file left under the same id by another
    /// reference (the id is the sender's choice) goes, and the pull starts
    /// from nothing. The control is the reference's own key: it resumes.
    #[test]
    fn a_partial_file_of_another_reference_is_not_resumed() {
        let me = PrivateIdentity::generate();
        let plain: Vec<u8> = (0..3 * (1u32 << 20) + 12_345)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let mut seen = Vec::new();
        for own_key in [true, false] {
            let mut state = crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state(
                [0xAA; ADDRESS_LEN],
            );
            let db = std::env::temp_dir().join(format!(
                "min-node-locked-ref-{own_key}-{}.db",
                std::process::id()
            ));
            state.store = min_store::Store::open(&db, Some(DEK)).unwrap();
            let dir = state.store.files_dir().unwrap();
            let pulled = min_store::files::seal_into_dir(&dir, plain.as_slice()).unwrap();
            let id = pulled.file_id;
            let sealed = sealed_file_path(&dir, &id);
            let partial = pulling_file_path(&dir, &id);
            let first = fp::segment_bytes(pulled.size, pulled.chunk_len, 0).unwrap();
            let bytes = std::fs::read(&sealed).unwrap();
            std::fs::write(&partial, &bytes[..first.end as usize]).unwrap();
            std::fs::remove_file(&sealed).unwrap();
            state.store.lock();

            let key = if own_key {
                *pulled.file_key
            } else {
                [0x5B; 32]
            };
            let reference = min_lxmf::FileRef::new(
                id,
                key,
                pulled.content_hash,
                pulled.size,
                "clip.mp4",
                "video/mp4",
            )
            .unwrap();
            let rec = crate::spool::SpoolRecord {
                source_hash: [4; ADDRESS_LEN],
                title: None,
                content: Vec::new(),
                received_at: 1,
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp: 1.0,
                image: None,
                file: None,
                msg_hash: Some([7; min_identity::TRUNCATED_HASH_LEN]),
                voice: false,
                file_ref: Some(Box::new(reference)),
                attachments_dropped: 0,
            };
            let row = crate::spool::seal_to_self(&me, &rec).unwrap();
            state.store.spool_append(&row, 1).unwrap();

            read_locked_refs(&me, &mut state);
            let held = state
                .file_pulls
                .locked
                .transfer(&id)
                .expect("the pull is held");
            seen.push((own_key, held.next_segment, partial.exists()));

            drop(state);
            let _ = std::fs::remove_dir_all(&dir);
            for suffix in ["", "-wal", "-shm"] {
                let mut name = db.as_os_str().to_os_string();
                name.push(suffix);
                let _ = std::fs::remove_file(PathBuf::from(name));
            }
        }
        assert_eq!(
            seen,
            vec![(true, 1, true), (false, 0, false)],
            "(own key, resumes from segment, partial file kept)"
        );
    }
}
