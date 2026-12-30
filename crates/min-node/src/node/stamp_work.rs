// SPDX-License-Identifier: Apache-2.0
//! TASK-279 (`STAMP-AWAIT-STALLS-NODE-LOOP`): proof-of-work stamps are worked
//! off `node_loop`.
//!
//! A stamp at the ceiling price is tens of seconds of a core, and it used to
//! be awaited inside the arm that needed it: for that long the node took no
//! packets, answered no keepalive and ran no tick. Now the arm hands the
//! work to the blocking pool together with what to do once it is done
//! ([`FollowUp`]), and the loop's stamp arm finishes the send
//! ([`on_stamp_done`]).

use super::*;
use crate::stamp::STAMP_SIZE;
use tokio::task::JoinSet;

/// TASK-767: under paused tokio time (the simulator, paused tests) a finished
/// stamp is taken this long of virtual time after the work was handed off,
/// and not at the moment its pool thread ends.
///
/// The work stays on the blocking pool even there: the loop serving while a
/// stamp is worked is measured in wall time (`channel_archive_sim`). Virtual
/// time cannot pass while the work runs (tokio inhibits auto-advance for a
/// pending blocking task), so the stamp is always done when this deadline
/// fires; the deadline is set at the hand-off, in task order, so the moment
/// the loop takes the stamp no longer depends on the OS scheduler.
const PAUSED_STAMP_SETTLE: Duration = Duration::from_millis(1);

/// The stamps being worked, and the outbox rows they are for.
#[derive(Default)]
pub(super) struct StampWork {
    jobs: JoinSet<StampDone>,
    /// Rows whose upload stamp is being worked: the delivery tick comes back
    /// to such a row before the work ends, and must not start a second one.
    uploads: HashSet<i64>,
}

/// A finished stamp job.
pub(super) struct StampDone {
    follow_up: FollowUp,
    /// One stamp per material, in order; `Err` when the work did not finish.
    stamps: Result<Vec<[u8; STAMP_SIZE]>, String>,
}

/// What a stamp is for: the rest of the send it was asked by.
pub(super) enum FollowUp {
    Upload(StampedUpload),
    Archive(channel::StampedArchive),
    Carry(StampedCarry),
    FilePut(file_put::StampedClaim),
}

impl StampWork {
    /// No stamp is being worked: the loop's stamp arm sleeps.
    pub(super) fn is_idle(&self) -> bool {
        self.jobs.is_empty()
    }

    /// The upload of `outbox_id` waits for its stamp.
    pub(super) fn uploading(&self, outbox_id: i64) -> bool {
        self.uploads.contains(&outbox_id)
    }

    /// Work one stamp per material at `cost`; `follow_up` gets them.
    pub(super) fn spawn(&mut self, materials: Vec<[u8; 32]>, cost: u32, follow_up: FollowUp) {
        if let FollowUp::Upload(upload) = &follow_up {
            self.uploads.insert(upload.outbox_id);
        }
        let now = tokio::time::Instant::now();
        let settle_at = crate::clock::time_stands_still(now).then(|| now + PAUSED_STAMP_SETTLE);
        self.jobs.spawn(async move {
            let work = tokio::task::spawn_blocking(move || {
                materials
                    .iter()
                    .map(|material| crate::stamp::generate_envelope_stamp(material, cost))
                    .collect()
            });
            if let Some(at) = settle_at {
                tokio::time::sleep_until(at).await;
            }
            let stamps = work.await.map_err(|e| e.to_string());
            StampDone { follow_up, stamps }
        });
    }

    /// The next finished job; `None` when none is being worked.
    pub(super) async fn next(&mut self) -> Option<StampDone> {
        while let Some(joined) = self.jobs.join_next().await {
            match joined {
                Ok(done) => {
                    if let FollowUp::Upload(upload) = &done.follow_up {
                        self.uploads.remove(&upload.outbox_id);
                    }
                    return Some(done);
                }
                // The wrapper task only awaits the blocking one, so this is
                // a cancellation at shutdown.
                Err(e) => warn!(error = %e, "TASK-279: stamp task lost"),
            }
        }
        None
    }
}

/// The loop's stamp arm: finish the send the stamp was worked for.
pub(super) async fn on_stamp_done<T: Transport>(
    done: StampDone,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let StampDone { follow_up, stamps } = done;
    match follow_up {
        FollowUp::Upload(mut upload) => {
            let stamp = match stamps.as_deref() {
                Ok([stamp]) => *stamp,
                other => {
                    warn!(send_id = %upload.send_id, outcome = ?other.err(),
                        "P3-C.2: stamp work failed — the row stays queued");
                    return;
                }
            };
            upload.envelope.extend_from_slice(&stamp);
            let mut store = std::mem::take(&mut state.store);
            if row_awaits_upload(&store, upload.outbox_id) {
                upload_envelope(
                    upload,
                    clock,
                    my_lxmf_dest,
                    &mut store,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            state.store = store;
        }
        FollowUp::Archive(archive) => {
            channel::finish_archive(archive, stamps, transport, events_tx, state).await;
        }
        FollowUp::FilePut(claim) => {
            file_put::on_stamp(claim, stamps, clock, transport, state).await;
        }
        FollowUp::Carry(carry) => {
            finish_carry(
                carry,
                stamps,
                clock,
                my_lxmf_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
    }
}

/// The row is still undelivered: the stamp took seconds, and in them a
/// direct delivery or the queue's TTL may have settled it. An upload over a
/// settled row would revive it.
fn row_awaits_upload(store: &min_store::Store, outbox_id: i64) -> bool {
    use min_store::outbox::Status;
    // TASK-836, CB-9: an owed service message awaits it while it is owed
    // and not yet on the node.
    if let Some(row) = super::owed::row_of_upload(outbox_id) {
        return store
            .owed_service_on_node(row)
            .is_ok_and(|on_node| on_node == Some(false));
    }
    match store.outbox_get(outbox_id) {
        Ok(Some(row)) => matches!(row.status, Status::Pending | Status::InFlight),
        Ok(None) => false,
        Err(e) => {
            warn!(error = %e, outbox_id, "P3-C.2: queue row unreadable after the stamp");
            false
        }
    }
}

/// Tests: run every stamp job to its end, the way the loop's stamp arm would.
#[cfg(test)]
pub(super) async fn finish_all<T: Transport>(
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    while let Some(done) = state.propagation.stamps.next().await {
        on_stamp_done(done, clock, my_lxmf_dest, transport, events_tx, state).await;
    }
}
