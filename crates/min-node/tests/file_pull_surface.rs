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
use min_node::file_pull::PULL_RETRY;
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

/// Tap "continue" on the planted pull and record what the bubble is told
/// during `window`. `known_sender`: the sender's key is in the address book.
async fn tap(known_sender: bool, window: Duration) -> Seen {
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

    let start = tokio::time::Instant::now();
    cmd_tx
        .send(NodeCommand::FileDownload {
            file_id: file.file_id,
            accept_slow: false,
        })
        .await
        .unwrap();
    let mut told = Vec::new();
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
        vec![
            FileTransferStatus::Progress {
                received: seen.held,
                size: seen.size,
                eta_secs: None,
            },
            FileTransferStatus::Waiting {
                retry_in_secs: PULL_RETRY.as_secs(),
            },
        ],
        "downloading from what is held, then waiting for the next try"
    );
}

/// A Link request nobody answers: the try fails on the Link, later than the
/// tap, and the bubble is told the pull waits. The row stays downloading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_that_never_answers_reads_as_waiting() {
    let seen = tap(true, LINK_GIVES_UP).await;
    assert_eq!(
        seen.row_state,
        TransferState::Downloading,
        "the pull still runs: it is retried, not dropped"
    );
    let told = statuses(&seen);
    assert_eq!(
        told.first(),
        Some(&FileTransferStatus::Progress {
            received: seen.held,
            size: seen.size,
            eta_secs: None,
        }),
        "{:?}",
        seen.told
    );
    let waiting = seen
        .told
        .iter()
        .find(|(_, s)| matches!(s, FileTransferStatus::Waiting { .. }))
        .unwrap_or_else(|| panic!("the failed try is never told: {:?}", seen.told));
    assert_eq!(
        waiting.1,
        FileTransferStatus::Waiting {
            retry_in_secs: PULL_RETRY.as_secs()
        }
    );
    // The lever held: this try went out and failed on the Link, it was not
    // refused on the spot like the unknown sender's.
    assert!(
        waiting.0 > AT_ONCE,
        "the try failed on the Link, not before it: {:?}",
        seen.told
    );
}
