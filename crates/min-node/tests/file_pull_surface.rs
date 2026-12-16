// SPDX-License-Identifier: Apache-2.0
//! TASK-420 (a): **what the file bubble learns when the user taps "download"
//! or "continue"**.
//!
//! The phone round 2026-10-19: an mp4 stood at 0 % and "Continue" did nothing.
//! The tap moved the store row to `Downloading` and raised a Link, but no
//! `FileTransfer` event left the node until a whole segment (15 chunks,
//! ≈ 960 KiB) was written, so the bubble kept its "Continue" button through
//! the Link, the upgrade and the first segment, and forever when any of them
//! failed. A failed try was retried after `PULL_RETRY` with nothing told.
//!
//! # Scene
//!
//! One `node_loop`, no peer on the network. The node holds a pull planted the
//! way a received message leaves it, waiting for the tap, with one segment
//! already written (the "Continue · N %" case). Two arms differ in one lever,
//! what the node knows of the sender:
//! * **unknown** — no key at all, so the try is refused before anything is
//!   sent (`LinkPqFailure::PeerUnknown`);
//! * **known, absent** — its key is in the address book, so a Link request
//!   goes out and nobody answers it: the try fails later, on the Link.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::file_pull::{MAX_PULLS, PULL_RETRY};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::files::{SealedFile, TransferState};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::serve;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const MIB: usize = 1 << 20;

/// "At once": the command is handled on the next loop turn. A second is
/// orders of magnitude above that and below any tick that could stand in for
/// the answer by accident (`tick_interval_secs` is set far above it).
const AT_ONCE: Duration = Duration::from_secs(1);

/// Long enough for an unanswered Link request to be given up: its proof wait
/// is 10 s at zero hops (`RESOURCE_LINK_TTL_BASE`), plus the 1 s watchdog.
const LINK_GIVES_UP: Duration = Duration::from_secs(30);

fn slow_tick_config() -> Config {
    let mut c = Config::default();
    // The tick also starts pulls; held far off so only the tap can answer.
    c.outbox.tick_interval_secs = 600;
    c
}

/// A sealed file of `len` bytes, as its sender would reference it.
fn reference(len: usize) -> SealedFile {
    let scratch = Store::open(tmp_db("sealer"), None).unwrap();
    let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
    min_store::files::seal_into_dir(&scratch.files_dir().unwrap(), plain.as_slice()).unwrap()
}

/// The pull a received message leaves, waiting for the tap, with
/// `segments_held` segments already written.
fn plant_pull(
    store: &Store,
    file: &SealedFile,
    peer: &[u8; min_identity::ADDRESS_LEN],
    segments_held: u64,
) {
    let now = min_store::now_ms();
    assert!(store
        .file_record_reference(file, "clip.mp4", "video/mp4", now)
        .unwrap());
    assert!(store
        .file_transfer_offer(&file.file_id, peer, None, now)
        .unwrap());
    if segments_held > 0 {
        assert!(store
            .file_transfer_advance(&file.file_id, segments_held, now)
            .unwrap());
    }
    assert!(store
        .file_transfer_set(&file.file_id, TransferState::AskToDownload, now)
        .unwrap());
}

/// What one arm observed.
struct Seen {
    /// Every status the bubble was told within the window, with when.
    told: Vec<(Duration, FileTransferStatus)>,
    /// The row after the window: the execution proof that the tap ran.
    row_state: TransferState,
    /// Plaintext bytes the planted segment covers.
    held: u64,
    size: u64,
}

/// One step of the user's script: a command, then how long to listen.
enum Step {
    Tap(Duration),
    Pause(Duration),
}

/// Tap "continue" on the planted pull and record what the bubble is told
/// during `window`. `known_sender`: the sender's key is in the address book.
async fn tap(known_sender: bool, window: Duration) -> Seen {
    script(known_sender, 0, &[Step::Tap(window)]).await
}

/// Run the user's `steps` on the planted pull, recording every status the
/// bubble is told, with when since the first command. `busy` other files of
/// the same sender are tapped first, each try left on its Link.
async fn script(known_sender: bool, busy: usize, steps: &[Step]) -> Seen {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    // A sender nobody on the network announces.
    let sender_id = PrivateIdentity::generate();
    let sender = Destination::single_input(&sender_id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let file = reference(3 * MIB + 7);
    let db = tmp_db("node");
    let store = Store::open(&db, None).unwrap();
    plant_pull(&store, &file, &sender, 1);
    let others: Vec<SealedFile> = (1..=busy).map(|i| reference(MIB + i)).collect();
    for other in &others {
        plant_pull(&store, other, &sender, 0);
    }
    if known_sender {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: sender,
                identity_pub: sender_id.public().hybrid_bytes().expect("hybrid pub"),
                next_hop: None,
                hops: 0,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .unwrap();
    }
    let held = min_node::file_pull::bytes_before(file.size, file.chunk_len, 1);
    assert!(
        held > 0 && held < file.size,
        "one segment of several is held"
    );

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "me".to_string(),
        me,
        my_lxmf_dest: my_lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: slow_tick_config(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(server, ctx).await });

    for other in &others {
        cmd_tx
            .send(NodeCommand::FileDownload {
                file_id: other.file_id,
                accept_slow: false,
            })
            .await
            .unwrap();
    }
    let start = tokio::time::Instant::now();
    let mut told = Vec::new();
    for step in steps {
        let (command, window) = match *step {
            Step::Tap(window) => (
                NodeCommand::FileDownload {
                    file_id: file.file_id,
                    accept_slow: false,
                },
                window,
            ),
            Step::Pause(window) => (
                NodeCommand::FilePause {
                    file_id: file.file_id,
                },
                window,
            ),
        };
        cmd_tx.send(command).await.unwrap();
        let deadline = tokio::time::sleep(window);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                ev = ev_rx.recv() => match ev {
                    Some(NodeEvent::FileTransfer { file_id, status }) if file_id == file.file_id => {
                        told.push((start.elapsed(), status))
                    }
                    Some(_) => continue,
                    None => panic!("node events closed"),
                },
            }
        }
    }
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let row_state = Store::open(&db, None)
        .unwrap()
        .file_transfer(&file.file_id)
        .unwrap()
        .expect("the planted pull")
        .state;
    Seen {
        told,
        row_state,
        held,
        size: file.size,
    }
}

fn statuses(seen: &Seen) -> Vec<FileTransferStatus> {
    seen.told.iter().map(|(_, s)| s.clone()).collect()
}

/// The tap leaves "continue" at once, and a try refused on the spot says
/// the pull waits rather than leaving the bubble on "connecting".
///
/// Re-pinned by TASK-420 (progress of a pull): was `[Progress { held, size,
/// None }, Waiting]`, now `[Waiting]`. The tap no longer answers "downloading"
/// on its own word: the try that follows does, and this one is refused before
/// it starts, so the only truth to tell is the wait. The relation the test
/// guards holds — the tap is answered at once and never by "connecting"
/// without a try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_on_continue_is_answered_at_once() {
    let seen = tap(false, AT_ONCE).await;
    // Execution proof: without it an empty `told` could mean the tap never ran.
    assert_eq!(
        seen.row_state,
        TransferState::Downloading,
        "the tap was handled"
    );
    assert_eq!(
        statuses(&seen),
        vec![FileTransferStatus::Waiting {
            retry_in_secs: PULL_RETRY.as_secs(),
        }],
        "a try refused on the spot reads as waiting for the next one"
    );
}

/// TASK-420 (item 4): **the tap lifts the retry pause**. A known sender that
/// is away: the tries fail on the Link and the bubble reads `Waiting`.
/// The user pauses and taps "continue" again — a new try goes out at once
/// and says so, rather than "connecting" over a pause that still has most of
/// `PULL_RETRY` to run. TASK-795: the first failure in a row has no pause,
/// so two tries fail before the bubble waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_after_waiting_tries_again_at_once() {
    let seen = script(
        true,
        0,
        &[
            Step::Tap(LINK_GIVES_UP),
            Step::Tap(LINK_GIVES_UP),
            Step::Pause(AT_ONCE),
            Step::Tap(AT_ONCE),
        ],
    )
    .await;
    assert_eq!(
        seen.row_state,
        TransferState::Downloading,
        "the second tap was handled"
    );
    let waited = 2 * LINK_GIVES_UP;
    let second_tap = waited + AT_ONCE;
    // The lever held: the tries failed and were told so before the pause.
    assert!(
        seen.told
            .iter()
            .any(|(at, s)| *at < waited && matches!(s, FileTransferStatus::Waiting { .. })),
        "the first try never read as waiting: {:?}",
        seen.told
    );
    assert!(
        seen.told
            .iter()
            .any(|(at, s)| *at < second_tap && *s == FileTransferStatus::AskToDownload),
        "the pause was not handled: {:?}",
        seen.told
    );
    let after_tap: Vec<_> = seen
        .told
        .iter()
        .filter(|(at, _)| *at >= second_tap)
        .map(|(_, s)| s.clone())
        .collect();
    assert_eq!(
        after_tap.first(),
        Some(&FileTransferStatus::Connecting {
            received: seen.held,
            size: seen.size,
        }),
        "the second tap started no try at once: {:?}",
        seen.told
    );
}

/// A Link request nobody answers: the try fails on the Link, later than the
/// tap, and the bubble is told the pull waits. The row stays downloading.
///
/// Re-pinned by TASK-795 (the first failure of a pull's Link resumes at
/// once): was one tap, its failure told as `Waiting { PULL_RETRY }`. The
/// first failure in a row now has no pause and tells nothing: the pull is
/// raised again on the next tick (here held off, so a second tap stands in
/// for it), and the bubble keeps the `Connecting` that try is. The second
/// failure in a row pauses for `PULL_RETRY` and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_that_never_answers_reads_as_waiting() {
    let seen = script(
        true,
        0,
        &[Step::Tap(LINK_GIVES_UP), Step::Tap(LINK_GIVES_UP)],
    )
    .await;
    assert_eq!(
        seen.row_state,
        TransferState::Downloading,
        "the pull still runs: it is retried, not dropped"
    );
    let told = statuses(&seen);
    // Re-pinned by TASK-420 (progress of a pull): was `Progress { held,
    // size, None }`, told by the tap itself; now `Connecting`, told by the
    // try the tap starts. The relation holds: the first word is "the pull
    // runs from what is held", before the Link fails.
    assert_eq!(
        told.first(),
        Some(&FileTransferStatus::Connecting {
            received: seen.held,
            size: seen.size,
        }),
        "{:?}",
        seen.told
    );
    assert!(
        !seen
            .told
            .iter()
            .any(|(at, s)| *at < LINK_GIVES_UP && matches!(s, FileTransferStatus::Waiting { .. })),
        "the first failed try waits for nothing: {:?}",
        seen.told
    );
    let waiting = seen
        .told
        .iter()
        .find(|(_, s)| matches!(s, FileTransferStatus::Waiting { .. }))
        .unwrap_or_else(|| panic!("the second failed try is never told: {:?}", seen.told));
    assert_eq!(
        waiting.1,
        FileTransferStatus::Waiting {
            retry_in_secs: PULL_RETRY.as_secs()
        }
    );
    // The lever held: these tries went out and failed on the Link, they
    // were not refused on the spot like the unknown sender's.
    assert!(
        waiting.0 > LINK_GIVES_UP,
        "the tries failed on the Link, not before it: {:?}",
        seen.told
    );
}

/// TASK-420 (item 5): **a pull with no slot reads as queued, not as
/// connecting**. `MAX_PULLS` other files of the same sender are tapped first
/// and their tries hang on the Link; the tap on this one starts no try, and
/// the bubble is told it waits for a slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tap_beyond_the_slots_reads_as_queued() {
    let seen = script(true, MAX_PULLS, &[Step::Tap(AT_ONCE)]).await;
    assert_eq!(
        seen.row_state,
        TransferState::Downloading,
        "the tap was handled"
    );
    assert_eq!(
        statuses(&seen),
        vec![FileTransferStatus::Queued {
            received: seen.held,
            size: seen.size,
        }],
        "a tap beyond the slots is told the queue, once"
    );
}
