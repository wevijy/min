// SPDX-License-Identifier: Apache-2.0
//! TASK-336: a propagation node
//! holds a file for a recipient whose sender has gone, over full
//! `node_loop`s on loopback TCP.
//!
//! - Alice uploads two files onto node C: one within C's per-file limit is
//!   held whole, one over it is refused before a byte moves.
//! - Alice leaves. Bob, who never had a path to her, pulls the file from C
//!   (the holder his pull names): the try at Alice fails to start, and the
//!   next one goes to C, whose own pause is not Alice's.
//! - C served the last segment to Bob and marked the file served.

use std::time::Duration;

use min_crypto::file_hold;
use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::files::{
    SealedFile, TransferHolder, TransferState, UploadClaim, UploadState, FILE_READ_MAX,
};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const MIB: usize = 1 << 20;
/// What resumes Alice's uploads.
const PUT_KEY: [u8; file_hold::HOLD_KEY_LEN] = [0xA7; file_hold::HOLD_KEY_LEN];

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

/// What Alice's message gives Bob to show the node for `f`.
fn pull_key(f: &SealedFile) -> [u8; file_hold::HOLD_KEY_LEN] {
    file_hold::pull_key(&f.file_key, &f.file_id, &PUT_KEY)
}

/// The claim Alice's app makes for `f` when the message is written.
fn claim(f: &SealedFile) -> UploadClaim {
    UploadClaim {
        put_key: PUT_KEY,
        pull_commit: file_hold::pull_commit(&pull_key(f)),
    }
}

/// Wait until `cond` holds of a fresh look at the database at `db`.
async fn until_db(db: &std::path::Path, what: &str, cond: impl Fn(&Store) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        if cond(&Store::open(db, None).unwrap()) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_held_by_the_node_reaches_its_recipient_after_the_sender_left() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let node = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();

    // Alice holds two files for Bob, both to be uploaded onto C.
    let db_a = tmp_db("holder-a");
    let plain = content(0xF11E, 3 * MIB + 12_345);
    let (sent, too_big) = {
        let store_a = Store::open(&db_a, None).unwrap();
        let sent = import(&store_a, &plain, "big.bin");
        let too_big = import(&store_a, &content(0xB16, 5 * MIB), "bigger.bin");
        let now = min_store::now_ms();
        for f in [&sent, &too_big] {
            assert!(store_a
                .file_upload_add(&f.file_id, &bob_lxmf.hash, &c_prop.hash, &claim(f), now)
                .unwrap());
            // As the message on the node starts it.
            assert!(store_a.file_upload_start(&f.file_id, now).unwrap());
        }
        (sent, too_big)
    };

    // --- node C (the propagation node) ---
    let mut c_config = fast_config();
    c_config.propagation.enabled = true;
    c_config.propagation.max_file_bytes = 4 * MIB as u64;
    // The test's databases sit on a RAM disk; the guard still reads it.
    c_config.propagation.file_disk_reserve_bytes = 0;
    let db_c = tmp_db("holder-c");
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, _evc_rx) = mpsc::channel::<NodeEvent>(4096);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&db_c, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let join_c = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- Alice uploads, then leaves ---
    let cancel_a = CancellationToken::new();
    let (eva_tx, _eva_rx) = mpsc::channel::<NodeEvent>(4096);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(&db_a, None).unwrap(),
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: None,
    };
    let client_a = connect_persistent(&c_addr, None)
        .await
        .expect("alice connect");
    let join_a = tokio::spawn(async move { node_loop(client_a, ctx_a).await });
    let (sent_id, too_big_id) = (sent.file_id, too_big.file_id);
    until_db(&db_a, "both uploads settle", |s| {
        [sent_id, too_big_id].iter().all(|id| {
            s.file_upload(id)
                .unwrap()
                .is_some_and(|u| u.state != UploadState::Pending)
        })
    })
    .await;
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    {
        let store_a = Store::open(&db_a, None).unwrap();
        assert_eq!(
            store_a.file_upload(&sent_id).unwrap().unwrap().state,
            UploadState::OnNode
        );
        assert_eq!(
            store_a.file_upload(&too_big_id).unwrap().unwrap().state,
            UploadState::Refused,
            "over C's per-file limit"
        );
    }
    {
        let store_c = Store::open(&db_c, None).unwrap();
        let held = store_c.pn_file(&sent_id).unwrap().expect("C holds it");
        assert!(held.complete);
        // TASK-935: under the file's keys, not the correspondents' names.
        assert_eq!(held.pull_commit, claim(&sent).pull_commit);
        assert_eq!(held.put_commit, file_hold::put_commit(&PUT_KEY));
        assert!(
            store_c.pn_file(&too_big_id).unwrap().is_none(),
            "a refused file leaves no row"
        );
    }

    // --- Bob arrives, with Alice's reference naming C ---
    let db_b = tmp_db("holder-b");
    {
        let store_b = Store::open(&db_b, None).unwrap();
        let now = min_store::now_ms();
        let holder = TransferHolder {
            node: c_prop.hash,
            pull_key: pull_key(&sent),
        };
        assert!(store_b
            .file_record_reference(&sent, "big.bin", "application/octet-stream", now)
            .unwrap());
        assert!(store_b
            .file_transfer_offer(&sent_id, &alice_lxmf.hash, Some(&holder), now)
            .unwrap());
        assert!(store_b
            .file_transfer_set(&sent_id, TransferState::AskToDownload, now)
            .unwrap());
    }
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(4096);
    let (cmdb_tx, cmdb_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_b, None).unwrap(),
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmdb_rx),
    };
    let client_b = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect");
    let join_b = tokio::spawn(async move { node_loop(client_b, ctx_b).await });
    let saw_c = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("node-B events closed before C's announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_c)
        .await
        .expect("bob hears C");
    cmdb_tx
        .send(NodeCommand::FileDownload {
            file_id: sent_id,
            accept_slow: false,
        })
        .await
        .unwrap();
    let done = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == sent_id => {
                    match status {
                        // TASK-420: the try to the sender who left fails,
                        // and the next turns to C.
                        FileTransferStatus::Progress { .. }
                        | FileTransferStatus::Connecting { .. }
                        | FileTransferStatus::Waiting { .. } => continue,
                        FileTransferStatus::Done => break,
                        other => panic!("the pull from C must finish, got {other:?}"),
                    }
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the end"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), done)
        .await
        .expect("the file arrives whole from C");
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_c).await;

    // What Bob holds: the plaintext Alice sealed, read through his key.
    let bob_store = Store::open(&db_b, None).unwrap();
    let mut read = Vec::with_capacity(plain.len());
    while read.len() < plain.len() {
        let len = FILE_READ_MAX.min((plain.len() - read.len()) as u64);
        read.extend(
            bob_store
                .file_read(&sent_id, read.len() as u64, len)
                .unwrap(),
        );
    }
    assert!(
        read == plain,
        "the file from C reads back as Alice sealed it"
    );
    let store_c = Store::open(&db_c, None).unwrap();
    assert!(
        store_c
            .pn_file(&sent_id)
            .unwrap()
            .unwrap()
            .served_at_ms
            .is_some(),
        "C marked the file served"
    );
}
