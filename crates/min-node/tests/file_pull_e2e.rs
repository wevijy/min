// SPDX-License-Identifier: Apache-2.0
//! TASK-333 (`plans/large-files.md` §3.3, §5): a referenced file is pulled
//! by its recipient, segment by segment, between two full `node_loop`s over
//! loopback TCP.
//!
//! - Over the auto-download threshold the pull waits for the tap
//!   (`FileTransfer::AskToDownload`); `NodeCommand::FileDownload` starts it,
//!   progress is reported and the file reads back whole on the recipient.
//! - The sender serves only what it sent to the asker: a file it holds but
//!   never sent to Bob, and an id it never had, get the same `NotServed`.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::{FileRefusal, FileTransferStatus};
use min_node::file_policy::FileLimits;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::files::{SealedFile, TransferState, FILE_READ_MAX};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const MIB: usize = 1 << 20;

fn fast_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c.outbox.tick_interval_secs = 1;
    c
}

fn content(seed: u32, len: usize) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (s >> 24) as u8
        })
        .collect()
}

fn import(store: &Store, plain: &[u8], name: &str) -> SealedFile {
    let sealed = min_store::files::seal_into_dir(&store.files_dir().unwrap(), plain).unwrap();
    store
        .file_insert(
            &sealed,
            name,
            "application/octet-stream",
            min_store::now_ms(),
        )
        .unwrap();
    sealed
}

/// A pull Bob holds without a message: `file` offered by `peer`, waiting for
/// the tap.
fn plant_pull(store: &Store, file: &SealedFile, peer: &[u8; min_identity::ADDRESS_LEN]) {
    let now = min_store::now_ms();
    assert!(store
        .file_record_reference(file, "planted.bin", "application/octet-stream", now)
        .unwrap());
    assert!(store
        .file_transfer_offer(&file.file_id, peer, None, now)
        .unwrap());
    assert!(store
        .file_transfer_set(&file.file_id, TransferState::AskToDownload, now)
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_referenced_file_is_pulled_on_tap_and_only_by_its_recipient() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // Alice holds two files and will send Bob one of them.
    let db_a = tmp_db("a");
    let store_a = Store::open(&db_a, None).unwrap();
    let plain = content(0xF11E, 3 * MIB + 12_345);
    let sent = import(&store_a, &plain, "big.bin");
    let unsent = import(&store_a, &content(0x5EC2, 200_000), "private.bin");

    // Bob holds two pulls no message of Alice's offered him: her real but
    // unsent file, and an id nobody has.
    let db_b = tmp_db("b");
    let store_b = Store::open(&db_b, None).unwrap();
    plant_pull(&store_b, &unsent, &alice_dest_hash);
    let nobodys = SealedFile {
        file_id: [0x0B; 32],
        file_key: unsent.file_key.clone(),
        size: unsent.size,
        chunk_len: unsent.chunk_len,
        content_hash: unsent.content_hash,
    };
    plant_pull(&store_b, &nobodys, &alice_dest_hash);

    // --- node-B (responder, the recipient) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmdb_tx, cmdb_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmdb_rx),
    };
    // Below the file's size: the pull waits for the tap.
    cmdb_tx
        .send(NodeCommand::SetFileLimits {
            limits: FileLimits {
                auto_download_bytes: MIB as u64,
                ..FileLimits::default()
            },
        })
        .await
        .unwrap();
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- node-A (initiator, the sender) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmda_tx, cmda_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmda_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });
    // TASK-334: what Alice is told of Bob's progress, from his requests.
    // TASK-338: and Bob's "downloaded" once he holds the file whole.
    let (got_tx, got_rx) = tokio::sync::oneshot::channel();
    let peer_progress_a = tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut got_tx = Some(got_tx);
        while let Some(ev) = eva_rx.recv().await {
            match ev {
                NodeEvent::FilePeerProgress {
                    file_id,
                    peer,
                    received,
                    size,
                } => seen.push((file_id, peer, received, size)),
                NodeEvent::FileDownloadedByPeer { file_id, peer } => {
                    if let Some(tx) = got_tx.take() {
                        let _ = tx.send((file_id, peer));
                    }
                }
                _ => {}
            }
        }
        seen
    });

    // Bob learns Alice's path before anything is asked of her.
    let saw_alice = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == alice_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-B events closed before alice's announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B learns the path to alice");

    // 1. Negative first: the planted pulls, tapped, are refused alike.
    for planted in [unsent.file_id, nobodys.file_id] {
        cmdb_tx
            .send(NodeCommand::FileDownload {
                file_id: planted,
                accept_slow: false,
            })
            .await
            .unwrap();
    }
    let mut refused = Vec::new();
    while refused.len() < 2 {
        match tokio::time::timeout(Duration::from_secs(60), evb_rx.recv()).await {
            // TASK-420: the tap's own answer, before anything is asked.
            Ok(Some(NodeEvent::FileTransfer {
                status: FileTransferStatus::Connecting { .. },
                ..
            })) => continue,
            Ok(Some(NodeEvent::FileTransfer { file_id, status })) => {
                assert_eq!(
                    status,
                    FileTransferStatus::Refused {
                        reason: FileRefusal::NotServed
                    },
                    "{}",
                    hex::encode(file_id)
                );
                refused.push(file_id);
            }
            Ok(Some(_)) => continue,
            other => panic!("planted pulls not answered: {other:?}"),
        }
    }
    refused.sort();
    let mut want = vec![unsent.file_id, nobodys.file_id];
    want.sort();
    assert_eq!(refused, want);

    // 2. The file, by reference: Bob is asked, taps, and it arrives.
    cmda_tx
        .send(NodeCommand::SendFile {
            send_id: "file-1".into(),
            recipient_hash: bob_dest_hash,
            content: b"the big one".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            file_id: sent.file_id,
        })
        .await
        .unwrap();
    let asked = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent.file_id => {
                    break status
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the ask"),
            }
        }
    };
    let first = tokio::time::timeout(Duration::from_secs(60), asked)
        .await
        .expect("node-B is asked to download");
    assert_eq!(first, FileTransferStatus::AskToDownload);
    cmdb_tx
        .send(NodeCommand::FileDownload {
            file_id: sent.file_id,
            accept_slow: false,
        })
        .await
        .unwrap();
    // TASK-420: progress is also told while a segment crosses, at most once
    // a second; what this scene counts is the segments written, whose
    // progress ends on a segment's boundary. A part's never does: it is short
    // of the segment's end and past its start by at least one part.
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(sent.chunk_len);
    let written = |received: u64| received % segment_plain == 0;
    let mut progress = Vec::new();
    // TASK-420: what each tap is answered with at once, before a segment.
    let mut tap_answers = Vec::new();
    // TASK-334: after the first segment Bob taps the cross. The pull waits
    // for the tap again, with nothing more written, and the next tap goes on
    // from where it stopped.
    let paused = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent.file_id => {
                    match status {
                        FileTransferStatus::Connecting { received, .. } => {
                            tap_answers.push(received)
                        }
                        FileTransferStatus::Progress { received, .. } if !written(received) => {}
                        FileTransferStatus::Progress { received, .. } => {
                            if progress.is_empty() {
                                cmdb_tx
                                    .send(NodeCommand::FilePause {
                                        file_id: sent.file_id,
                                    })
                                    .await
                                    .unwrap();
                            }
                            progress.push(received);
                        }
                        FileTransferStatus::AskToDownload => break,
                        other => panic!("the paused pull must wait, got {other:?}"),
                    }
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the pause"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), paused)
        .await
        .expect("the pause is answered");
    let at_pause = progress.len();
    let quiet = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent.file_id => {
                    break status
                }
                Some(_) => continue,
                None => std::future::pending().await,
            }
        }
    };
    if let Ok(status) = tokio::time::timeout(Duration::from_secs(5), quiet).await {
        panic!("a paused pull went on: {status:?}");
    }
    cmdb_tx
        .send(NodeCommand::FileDownload {
            file_id: sent.file_id,
            accept_slow: false,
        })
        .await
        .unwrap();
    let done = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent.file_id => {
                    match status {
                        FileTransferStatus::Connecting { received, .. } => {
                            tap_answers.push(received)
                        }
                        FileTransferStatus::Progress { received, .. } if !written(received) => {}
                        FileTransferStatus::Progress { received, .. } => progress.push(received),
                        FileTransferStatus::Done => break,
                        other => panic!("the resumed pull must finish, got {other:?}"),
                    }
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the end"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), done)
        .await
        .expect("the file arrives whole");
    assert!(
        at_pause >= 1 && at_pause < progress.len(),
        "progress on both sides of the pause: {at_pause} of {progress:?}"
    );
    // 3 MiB in 15-chunk segments: four segments, three progress reports.
    assert_eq!(progress.len(), 3, "{progress:?}");
    assert!(progress.windows(2).all(|w| w[0] < w[1]), "{progress:?}");
    // TASK-420: the first tap starts from nothing, the resume from what the
    // pause left on disk.
    assert_eq!(
        tap_answers,
        vec![0, progress[at_pause - 1]],
        "{tap_answers:?} vs {progress:?}"
    );
    let downloaded = tokio::time::timeout(Duration::from_secs(30), got_rx)
        .await
        .expect("alice hears \"downloaded\"")
        .expect("alice's events");
    assert_eq!(downloaded, (sent.file_id, bob_dest_hash));

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    let told_a = tokio::time::timeout(Duration::from_secs(10), peer_progress_a)
        .await
        .expect("alice's events close with her node")
        .expect("alice's events");

    // 3. What Bob holds: the plaintext Alice sealed, read through his key.
    let bob_store = Store::open(&db_b, None).unwrap();
    let mut read = Vec::with_capacity(plain.len());
    while (read.len() as u64) < plain.len() as u64 {
        let len = FILE_READ_MAX.min((plain.len() - read.len()) as u64);
        read.extend(
            bob_store
                .file_read(&sent.file_id, read.len() as u64, len)
                .unwrap(),
        );
    }
    assert!(read == plain, "the pulled file reads back as sent");
    // Alice heard of Bob's progress once per segment asked, from Bob, never
    // past what he held and never for a file she did not send him.
    assert!(!told_a.is_empty(), "alice told of bob's progress");
    for &(file_id, peer, received, size) in &told_a {
        assert_eq!((file_id, peer), (sent.file_id, bob_dest_hash));
        assert_eq!(size, plain.len() as u64);
        assert!(received < size, "{told_a:?}");
    }
    let told: Vec<u64> = told_a.iter().map(|t| t.2).collect();
    assert_eq!(told.first(), Some(&0), "the first request holds nothing");
    assert_eq!(
        told.last(),
        progress.last(),
        "the last request holds what bob had before the last segment"
    );
    let pull = bob_store.file_transfer(&sent.file_id).unwrap().unwrap();
    assert_eq!((pull.state, pull.next_segment), (TransferState::Done, 4));
    let dir = bob_store.files_dir().unwrap();
    assert!(!min_store::files::pulling_file_path(&dir, &sent.file_id).exists());
    for planted in [unsent.file_id, nobodys.file_id] {
        assert_eq!(
            bob_store.file_transfer(&planted).unwrap().unwrap().state,
            TransferState::Refused
        );
    }
}
