// SPDX-License-Identifier: Apache-2.0
//! TASK-483: **a pull does not spin while the store is locked**.
//!
//! The field round 2026-10-27 (Redmi, a 67 MB video from a PC over Wi-Fi):
//! the store locked when the user left Min, and from then on the phone took
//! the whole ~983 KB segment, dropped it and asked for it again, every 10–20
//! s, for as long as it stayed locked. The segment's file key is sealed under
//! the DEK, so a locked store cannot write what arrives; the tick started the
//! pull again regardless.
//!
//! # Scene
//!
//! Two `node_loop`s over loopback TCP. Alice sends Bob a four-segment file,
//! which he downloads on his own (under his auto-download limit). After his
//! first segment is written his store locks. Alice's `FilePeerProgress` is
//! the instrument: she emits one per segment request she serves.
//!
//! Read before the run: **red** — requests reach Alice through the quiet
//! window after the lock (the pull starts over); **green** — none do, and
//! after the unlock the pull goes on from where the lock left it and the
//! file reads back whole.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::FileTransferStatus;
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

/// Bob's store key: a real DEK, so a lock has a key to drop.
const BOB_DEK: [u8; 32] = [0x48; 32];

/// What the segment in flight at the lock needs to arrive and be dropped.
const SETTLE: Duration = Duration::from_secs(3);

/// Long enough for several restarts: the 1 s tick starts a pull, and a Link
/// plus one segment over loopback takes a few seconds.
const QUIET: Duration = Duration::from_secs(15);

fn fast_config() -> Config {
    let mut c = Config::default();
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

/// The requests Alice served since the last call.
fn drain(requests: &mut mpsc::UnboundedReceiver<u64>) -> Vec<u64> {
    let mut seen = Vec::new();
    while let Ok(received) = requests.try_recv() {
        seen.push(received);
    }
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_store_asks_for_no_segment_until_unlock() {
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

    let db_a = tmp_db("a");
    let store_a = Store::open(&db_a, None).unwrap();
    let plain = content(0x483, 3 * MIB + 12_345);
    let sent = import(&store_a, &plain, "big.bin");

    let db_b = tmp_db("b");
    let store_b = Store::open(&db_b, Some(BOB_DEK)).unwrap();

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
    // Above the file's size: Bob downloads it without a tap.
    cmdb_tx
        .send(NodeCommand::SetFileLimits {
            limits: FileLimits {
                auto_download_bytes: 64 * MIB as u64,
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
    let (requests_tx, mut requests) = mpsc::unbounded_channel();
    let sent_id = sent.file_id;
    let requests_a = tokio::spawn(async move {
        while let Some(ev) = eva_rx.recv().await {
            if let NodeEvent::FilePeerProgress {
                file_id, received, ..
            } = ev
            {
                if file_id == sent_id {
                    let _ = requests_tx.send(received);
                }
            }
        }
    });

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

    cmda_tx
        .send(NodeCommand::SendFile {
            send_id: "file-483".into(),
            recipient_hash: bob_dest_hash,
            content: b"the big one".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            file_id: sent.file_id,
        })
        .await
        .unwrap();
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(sent.chunk_len);
    let written = |received: u64| received > 0 && received % segment_plain == 0;

    // 1. The first segment is written; the store locks.
    let first = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer {
                    file_id,
                    status: FileTransferStatus::Progress { received, .. },
                }) if file_id == sent.file_id && written(received) => break received,
                Some(_) => continue,
                None => panic!("node-B events closed before the first segment"),
            }
        }
    };
    let first = tokio::time::timeout(Duration::from_secs(120), first)
        .await
        .expect("the first segment is written");
    cmdb_tx.send(NodeCommand::DekLock).await.unwrap();

    // 2. Locked: after the segment in flight, nothing more is asked.
    tokio::time::sleep(SETTLE).await;
    let before_quiet = drain(&mut requests);
    assert!(
        !before_quiet.is_empty(),
        "execution proof: alice served bob's requests before the lock"
    );
    tokio::time::sleep(QUIET).await;
    let in_quiet = drain(&mut requests);
    assert!(
        in_quiet.is_empty(),
        "a locked store asked for segments again: {in_quiet:?} (before: {before_quiet:?})"
    );
    // Whatever Bob wrote before the lock took hold stays; nothing after it.
    let mut held = first;
    while let Ok(ev) = evb_rx.try_recv() {
        if let NodeEvent::FileTransfer {
            file_id,
            status: FileTransferStatus::Progress { received, .. },
        } = ev
        {
            if file_id == sent.file_id && written(received) {
                held = held.max(received);
            }
        }
    }

    // 3. Unlocked: the pull goes on from what the lock left, to the end.
    cmdb_tx
        .send(NodeCommand::DekUnlock {
            dek: BOB_DEK.into(),
        })
        .await
        .unwrap();
    let mut resumed_from = None;
    let done = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent.file_id => {
                    match status {
                        FileTransferStatus::Connecting { received, .. } => {
                            resumed_from.get_or_insert(received);
                        }
                        FileTransferStatus::Done => break,
                        _ => {}
                    }
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the end"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), done)
        .await
        .expect("the file arrives whole after the unlock");
    assert_eq!(
        resumed_from,
        Some(held),
        "the resume starts where the lock stopped"
    );
    let after = drain(&mut requests);
    assert_eq!(
        after.first(),
        Some(&held),
        "the first request after the unlock holds what bob had: {after:?}"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    requests_a.abort();

    let bob_store = Store::open(&db_b, Some(BOB_DEK)).unwrap();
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
    let pull = bob_store.file_transfer(&sent.file_id).unwrap().unwrap();
    assert_eq!((pull.state, pull.next_segment), (TransferState::Done, 4));
}
