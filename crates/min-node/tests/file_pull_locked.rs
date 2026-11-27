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
//! TASK-484 (decision 2026-10-27): with "background delivery" on, the
//! lock does not pause the pull. At the lock the node seals each running
//! pull's file key to its own identity, and the segments are verified and
//! written with that copy. With the toggle off, the pull pauses as before.
//!
//! # Scene
//!
//! Two `node_loop`s over loopback TCP. Alice sends Bob a four-segment file,
//! which he downloads on his own (under his auto-download limit). After his
//! first segment is written his store locks. Alice's `FilePeerProgress` is
//! the instrument: she emits one per segment request she serves.
//!
//! Read before the run, toggle off: **red** — requests reach Alice through
//! the quiet window after the lock (the pull starts over); **green** — none
//! do, and after the unlock the pull goes on from where the lock left it and
//! the file reads back whole. Toggle on: **red** — `Done` never comes while
//! locked; **green** — it does, and the file reads back whole after it.

use std::path::PathBuf;
use std::time::Duration;

use min_crypto::file_seal::{FILE_CHUNK_LEN, FILE_ID_LEN};
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::file_policy::FileLimits;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::files::{SealedFile, TransferState, FILE_READ_MAX};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const MIB: usize = 1 << 20;

/// Bob's store key: a real DEK, so a lock has a key to drop.
const BOB_DEK: [u8; 32] = [0x48; 32];

/// TASK-582: Alice's store key, for the scene that locks the sender.
const ALICE_DEK: [u8; 32] = [0x41; 32];

/// What the segment in flight at the lock needs to arrive and be dropped.
const SETTLE: Duration = Duration::from_secs(3);

/// Long enough for several restarts: the 1 s tick starts a pull, and a Link
/// plus one segment over loopback takes a few seconds.
const QUIET: Duration = Duration::from_secs(15);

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

/// The requests Alice served since the last call.
fn drain(requests: &mut mpsc::UnboundedReceiver<u64>) -> Vec<u64> {
    let mut seen = Vec::new();
    while let Ok(received) = requests.try_recv() {
        seen.push(received);
    }
    seen
}

/// Whether `received` plaintext bytes end on a segment of `chunk_len`
/// chunks: a segment written, not one in flight.
fn written(chunk_len: u32, received: u64) -> bool {
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(chunk_len);
    received > 0 && received % segment_plain == 0
}

/// Two nodes over loopback TCP, Alice's file sent to Bob and his first
/// segment written: what both tests share.
struct Scene {
    plain: Vec<u8>,
    sent: SealedFile,
    db_b: PathBuf,
    evb_rx: mpsc::Receiver<NodeEvent>,
    cmdb_tx: mpsc::Sender<NodeCommand>,
    /// Alice's commands: the scene that locks the sender.
    cmda_tx: mpsc::Sender<NodeCommand>,
    requests: mpsc::UnboundedReceiver<u64>,
    /// Alice's `FileDownloadedByPeer` for the file: Bob's "downloaded".
    got: mpsc::UnboundedReceiver<()>,
    cancel_a: CancellationToken,
    cancel_b: CancellationToken,
    join_a: JoinHandle<()>,
    join_b: JoinHandle<()>,
    requests_a: JoinHandle<()>,
}

impl Scene {
    /// Start both nodes, Bob's "background delivery" set to `background`,
    /// and send the file. With `auto` Bob downloads it on his own, and this
    /// returns once he wrote his first segment, with the bytes it covers;
    /// without, it waits for his tap, and this returns once he is asked (0).
    async fn start(background: bool, auto: bool) -> (Self, u64) {
        Self::start_with(background, auto, None).await
    }

    /// [`Self::start`], Alice's store opened with `alice_dek` when given.
    async fn start_with(background: bool, auto: bool, alice_dek: Option<[u8; 32]>) -> (Self, u64) {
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
        let store_a = Store::open(&db_a, alice_dek).unwrap();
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
        // Above the file's size, Bob downloads it without a tap; below, he
        // is asked.
        let auto_download_bytes = if auto { 64 * MIB } else { MIB } as u64;
        cmdb_tx
            .send(NodeCommand::SetFileLimits {
                limits: FileLimits {
                    auto_download_bytes,
                    ..FileLimits::default()
                },
            })
            .await
            .unwrap();
        // TASK-484: the toggle decides whether a lock pauses the pull.
        cmdb_tx
            .send(NodeCommand::SetBackgroundDelivery {
                enabled: background,
            })
            .await
            .unwrap();
        let join_b = tokio::spawn(async move {
            let _ = node_loop(server, ctx_b).await;
        });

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
        let join_a = tokio::spawn(async move {
            let _ = node_loop(client, ctx_a).await;
        });
        let (requests_tx, requests) = mpsc::unbounded_channel();
        let (got_tx, got) = mpsc::unbounded_channel();
        let sent_id = sent.file_id;
        let requests_a = tokio::spawn(async move {
            while let Some(ev) = eva_rx.recv().await {
                match ev {
                    NodeEvent::FilePeerProgress {
                        file_id, received, ..
                    } if file_id == sent_id => {
                        let _ = requests_tx.send(received);
                    }
                    NodeEvent::FileDownloadedByPeer { file_id, .. } if file_id == sent_id => {
                        let _ = got_tx.send(());
                    }
                    _ => {}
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

        let chunk_len = sent.chunk_len;
        let first = async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::FileTransfer {
                        file_id,
                        status: FileTransferStatus::Progress { received, .. },
                    }) if file_id == sent_id && written(chunk_len, received) => break received,
                    Some(NodeEvent::FileTransfer {
                        file_id,
                        status: FileTransferStatus::AskToDownload,
                    }) if file_id == sent_id && !auto => break 0,
                    Some(_) => continue,
                    None => panic!("node-B events closed before the first segment"),
                }
            }
        };
        let first = tokio::time::timeout(Duration::from_secs(120), first)
            .await
            .expect("the first segment is written, or the tap asked for");
        let scene = Self {
            plain,
            sent,
            db_b,
            evb_rx,
            cmdb_tx,
            cmda_tx,
            requests,
            got,
            cancel_a,
            cancel_b,
            join_a,
            join_b,
            requests_a,
        };
        (scene, first)
    }

    /// Wait for Bob's `Done` on the file; the first `Connecting` before it,
    /// if any.
    async fn done(&mut self, within: Duration, what: &str) -> Option<u64> {
        let file = self.sent.file_id;
        let mut resumed_from = None;
        let done = async {
            loop {
                match self.evb_rx.recv().await {
                    Some(NodeEvent::FileTransfer { file_id, status }) if file_id == file => {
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
        tokio::time::timeout(within, done).await.expect(what);
        resumed_from
    }

    /// Stop both nodes; Bob's store opened again with his DEK, the
    /// plaintext sent and the file.
    async fn stop(self) -> (Store, Vec<u8>, SealedFile) {
        self.cancel_a.cancel();
        self.cancel_b.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.join_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.join_b).await;
        self.requests_a.abort();
        let bob_store = Store::open(&self.db_b, Some(BOB_DEK)).unwrap();
        (bob_store, self.plain, self.sent)
    }
}

/// The whole file of `len` bytes, read back from `store`.
fn read_back(store: &Store, sent: &SealedFile, len: usize) -> Vec<u8> {
    let mut read = Vec::with_capacity(len);
    while read.len() < len {
        let chunk = FILE_READ_MAX.min((len - read.len()) as u64);
        read.extend(
            store
                .file_read(&sent.file_id, read.len() as u64, chunk)
                .unwrap(),
        );
    }
    read
}

/// TASK-582: the sender's store locks after the first segment — the phone
/// in a pocket. Serving a segment needs no key: the file on disk is sealed
/// to its own key, which the recipient holds, and the size and chunk length
/// lie in the clear. So the pull goes on to the end, and is never refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_pull_survives_locked_sender() {
    let (mut scene, _first) = Scene::start_with(true, true, Some(ALICE_DEK)).await;
    let sent_id = scene.sent.file_id;
    scene.cmda_tx.send(NodeCommand::DekLock).await.unwrap();
    let file = sent_id;
    let refused = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::FileTransfer { file_id, status }) if file_id == file => {
                    match status {
                        FileTransferStatus::Done => break false,
                        FileTransferStatus::Refused { .. } => break true,
                        _ => {}
                    }
                }
                Some(_) => continue,
                None => panic!("node-B events closed before the end"),
            }
        }
    };
    let refused = tokio::time::timeout(Duration::from_secs(120), refused)
        .await
        .expect("the pull ends while the sender is locked");
    assert!(!refused, "the locked sender's file was refused");
    let (bob_store, plain, sent) = scene.stop().await;
    let read = read_back(&bob_store, &sent, plain.len());
    assert!(read == plain, "the pulled file reads back as sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_store_asks_for_no_segment_until_unlock() {
    // TASK-484: with "background delivery" off, a lock pauses the pull.
    let (mut scene, first) = Scene::start(false, true).await;
    let (sent_id, chunk_len) = (scene.sent.file_id, scene.sent.chunk_len);

    // 1. The first segment is written; the store locks.
    scene.cmdb_tx.send(NodeCommand::DekLock).await.unwrap();

    // 2. Locked: after the segment in flight, nothing more is asked.
    tokio::time::sleep(SETTLE).await;
    let before_quiet = drain(&mut scene.requests);
    assert!(
        !before_quiet.is_empty(),
        "execution proof: alice served bob's requests before the lock"
    );
    tokio::time::sleep(QUIET).await;
    let in_quiet = drain(&mut scene.requests);
    assert!(
        in_quiet.is_empty(),
        "a locked store asked for segments again: {in_quiet:?} (before: {before_quiet:?})"
    );
    // Whatever Bob wrote before the lock took hold stays; nothing after it.
    let mut held = first;
    while let Ok(ev) = scene.evb_rx.try_recv() {
        if let NodeEvent::FileTransfer {
            file_id,
            status: FileTransferStatus::Progress { received, .. },
        } = ev
        {
            if file_id == sent_id && written(chunk_len, received) {
                held = held.max(received);
            }
        }
    }

    // 3. Unlocked: the pull goes on from what the lock left, to the end.
    scene
        .cmdb_tx
        .send(NodeCommand::DekUnlock {
            dek: BOB_DEK.into(),
        })
        .await
        .unwrap();
    let resumed_from = scene
        .done(
            Duration::from_secs(120),
            "the file arrives whole after the unlock",
        )
        .await;
    assert_eq!(
        resumed_from,
        Some(held),
        "the resume starts where the lock stopped"
    );
    let after = drain(&mut scene.requests);
    assert_eq!(
        after.first(),
        Some(&held),
        "the first request after the unlock holds what bob had: {after:?}"
    );

    let (bob_store, plain, sent) = scene.stop().await;
    let read = read_back(&bob_store, &sent, plain.len());
    assert!(read == plain, "the pulled file reads back as sent");
    let pull = bob_store.file_transfer(&sent.file_id).unwrap().unwrap();
    assert_eq!((pull.state, pull.next_segment), (TransferState::Done, 4));
}

/// TASK-484: with "background delivery" on, the lock does not stop the
/// pull. Bob taps the download and his store locks right after it: the tap
/// raises the Link, and the lock is the next command, already queued while
/// the Link and its PQ upgrade take their round trips, so every segment is
/// asked for under the lock. They are verified with the key copy sealed to
/// Bob's identity and written; the file ends while the store is still
/// locked, reads back whole, and its key copy is gone. Red before the fix:
/// a locked store asks for nothing, so `Done` never comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_store_pulls_on_with_background_delivery() {
    let (mut scene, _) = Scene::start(true, false).await;
    let file_id = scene.sent.file_id;
    let tap = NodeCommand::FileDownload {
        file_id,
        accept_slow: false,
    };
    scene.cmdb_tx.send(tap).await.unwrap();
    scene.cmdb_tx.send(NodeCommand::DekLock).await.unwrap();
    scene
        .done(
            Duration::from_secs(90),
            "the file arrives whole while locked",
        )
        .await;
    let served = drain(&mut scene.requests);
    assert_eq!(
        served.first(),
        Some(&0),
        "execution proof: alice served the pull from its first segment: {served:?}"
    );
    assert!(served.len() >= 4, "every segment was asked: {served:?}");
    let (bob_store, plain, sent) = scene.stop().await;
    let pull = bob_store.file_transfer(&sent.file_id).unwrap().unwrap();
    assert_eq!((pull.state, pull.next_segment), (TransferState::Done, 4));
    assert_eq!(
        bob_store.file_transfer_key_copy(&sent.file_id).unwrap(),
        None,
        "the key copy is erased with the pull done"
    );
    let read = read_back(&bob_store, &sent, plain.len());
    assert!(read == plain, "the pulled file reads back as sent");
}

/// TASK-535: Bob's "downloaded" for a file he pulled under the lock reaches
/// Alice, so she stops holding her copy for him: at once, or once his
/// store unlocks. The pull ends while locked, as in
/// `a_locked_store_pulls_on_with_background_delivery`; then Alice is
/// watched through a quiet window while Bob stays locked, and again after
/// his unlock. Execution proof: `Done` came while locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_got_after_a_locked_pull_reaches_the_sender() {
    let (mut scene, _) = Scene::start(true, false).await;
    let file_id = scene.sent.file_id;
    let tap = NodeCommand::FileDownload {
        file_id,
        accept_slow: false,
    };
    scene.cmdb_tx.send(tap).await.unwrap();
    scene.cmdb_tx.send(NodeCommand::DekLock).await.unwrap();
    scene
        .done(
            Duration::from_secs(90),
            "the file arrives whole while locked",
        )
        .await;
    let while_locked = tokio::time::timeout(QUIET, scene.got.recv()).await.is_ok();
    let after_unlock = while_locked || {
        scene
            .cmdb_tx
            .send(NodeCommand::DekUnlock {
                dek: BOB_DEK.into(),
            })
            .await
            .unwrap();
        tokio::time::timeout(QUIET, scene.got.recv()).await.is_ok()
    };
    let _ = scene.stop().await;
    assert!(
        after_unlock,
        "alice never heard bob's \"downloaded\" (while locked: {while_locked})"
    );
}

/// How long a lone node gets to act on its store before the scene gives up.
const ACT: Duration = Duration::from_secs(15);

/// A store with DEK holding one pull of a peer's file (no content, no peer
/// on the wire); the file's id.
fn store_with_a_pull(db: &std::path::Path) -> (Store, [u8; FILE_ID_LEN]) {
    let store = Store::open(db, Some(BOB_DEK)).unwrap();
    let reference = SealedFile {
        file_id: rand::random(),
        file_key: zeroize::Zeroizing::new(rand::random()),
        size: 3 * MIB as u64,
        chunk_len: FILE_CHUNK_LEN,
        content_hash: [0xC0; 32],
    };
    let now = min_store::now_ms();
    assert!(store
        .file_record_reference(&reference, "big.bin", "application/octet-stream", now)
        .unwrap());
    assert!(store
        .file_transfer_offer(&reference.file_id, &[0x5E; ADDRESS_LEN], None, now)
        .unwrap());
    (store, reference.file_id)
}

/// A node with `store` and no peer: its command sender, its stop token and
/// its task. It downloads without a tap, so the pull stays downloading.
async fn lone_node(store: Store) -> (mpsc::Sender<NodeCommand>, CancellationToken, JoinHandle<()>) {
    let me = PrivateIdentity::generate();
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    cmd_tx
        .send(NodeCommand::SetFileLimits {
            limits: FileLimits {
                auto_download_bytes: 64 * MIB as u64,
                ..FileLimits::default()
            },
        })
        .await
        .unwrap();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move {
        tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });
        let _ = node_loop(server, ctx).await;
    });
    (cmd_tx, cancel, join)
}

/// Waits until the key copy of `file_id`, read through a second connection
/// to `db`, is there (`want`) or gone; `false` when it never got so.
async fn copy_becomes(db: &std::path::Path, file_id: &[u8; FILE_ID_LEN], want: bool) -> bool {
    let reader = Store::open(db, Some(BOB_DEK)).unwrap();
    let deadline = tokio::time::Instant::now() + ACT;
    while tokio::time::Instant::now() < deadline {
        if reader.file_transfer_key_copy(file_id).unwrap().is_some() == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// TASK-484 review: a process that died while locked leaves the copies it
/// minted; a node that starts on an unlocked store opens the keys with the
/// DEK, so it erases them. Red before the fix: the copy stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_started_unlocked_keeps_no_key_copy() {
    let db = tmp_db("restart");
    let (store, file_id) = store_with_a_pull(&db);
    assert!(store
        .file_transfer_key_copy_set(&file_id, b"left by a locked run")
        .unwrap());
    let (_cmd, cancel, join) = lone_node(store).await;
    let gone = copy_becomes(&db, &file_id, false).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    assert!(gone, "the copy outlived a start on an unlocked store");
}

/// TASK-484 review: "background delivery" turned off means no download
/// under the lock, so the copies the lock minted go at once. The lock is
/// seen to mint one first (execution proof). Red before the fix: it stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_delivery_off_erases_the_key_copies() {
    let db = tmp_db("bg-off");
    let (store, file_id) = store_with_a_pull(&db);
    let (cmd, cancel, join) = lone_node(store).await;
    cmd.send(NodeCommand::DekLock).await.unwrap();
    let minted = copy_becomes(&db, &file_id, true).await;
    cmd.send(NodeCommand::SetBackgroundDelivery { enabled: false })
        .await
        .unwrap();
    let gone = copy_becomes(&db, &file_id, false).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    assert!(minted, "execution proof: the lock minted a key copy");
    assert!(gone, "the copy outlived \"background delivery\" turned off");
}
