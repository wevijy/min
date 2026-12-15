// SPDX-License-Identifier: Apache-2.0
//! TASK-770: **a file whose reference arrives while the store is locked is
//! pulled before the unlock**, with "background delivery" on.
//!
//! Emulator, 2026-12-15 (`target/gate-logs/an756/`): a file sent to a
//! minimised Min waited five minutes with no `pull starts`; after the unlock
//! it started in 150 ms. The reference could not be recorded under the lock
//! (`files` seals the key, name and type under the DEK), so it waited in
//! the inbound spool for the drain; TASK-484's key copies are minted at the
//! lock, before this pull existed.
//!
//! Decision 2026-12-15 (option B): the reference stays in the store
//! sealed to the node's identity (the spool row), the pull under the lock
//! reads it from there and survives a restart. Beyond TASK-484 only the
//! partial file `<file_id>` and its length lie in the clear; the sender's
//! address, the content hash, the name, the type and the file key do not.
//! The drain at the unlock writes the usual `files`/`file_transfers` rows
//! and takes up the segments already pulled.
//!
//! # Scene
//!
//! Two `node_loop`s over loopback TCP; Bob dials Alice, so a restart of Bob
//! dials her again. They chat first (a text Bob takes unlocked), then Bob's
//! store locks and Alice sends a four-segment file with no caption. Alice's
//! `FilePeerProgress` on a segment boundary is the instrument of what Bob
//! asked for.

use std::path::{Path, PathBuf};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::file_policy::FileLimits;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::files::{sealed_file_path, SealedFile, TransferState, FILE_READ_MAX};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const MIB: usize = 1 << 20;

/// Bob's store key: a real DEK, so a lock has a key to drop.
const BOB_DEK: [u8; 32] = [0x70; 32];

/// The file's name and type: values nothing else in Bob's store carries.
const NAME: &str = "task-770-under-lock.bin";
const MIME: &str = "application/x-min-task-770";

/// How long a step of the scene may take over loopback.
const STEP: Duration = Duration::from_secs(90);

/// Long enough for the drain and a few pull ticks after the unlock.
const QUIET: Duration = Duration::from_secs(10);

fn fast_config() -> Config {
    let mut c = Config::default();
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

/// The requests Alice served since the last call, as the plaintext bytes
/// before the segment asked.
fn drain(requests: &mut mpsc::UnboundedReceiver<u64>) -> Vec<u64> {
    let mut seen = Vec::new();
    while let Ok(received) = requests.try_recv() {
        seen.push(received);
    }
    seen
}

/// Bob's node on `store`, dialling Alice at `addr`: its commands, events,
/// stop token and task. It downloads without a tap, background delivery on.
async fn spawn_bob(
    addr: &str,
    me: PrivateIdentity,
    store: Store,
) -> (
    mpsc::Sender<NodeCommand>,
    mpsc::Receiver<NodeEvent>,
    CancellationToken,
    JoinHandle<()>,
) {
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let client = connect_persistent(addr, None).await.expect("connect");
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel::<NodeEvent>(1024);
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
    cmd_tx
        .send(NodeCommand::SetBackgroundDelivery { enabled: true })
        .await
        .unwrap();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move {
        let _ = node_loop(client, ctx).await;
    });
    (cmd_tx, ev_rx, cancel, join)
}

struct Scene {
    plain: Vec<u8>,
    sent: SealedFile,
    alice_dest: [u8; min_identity::ADDRESS_LEN],
    addr: String,
    bob_bytes: [u8; 64],
    db_b: PathBuf,
    evb_rx: mpsc::Receiver<NodeEvent>,
    cmdb_tx: mpsc::Sender<NodeCommand>,
    /// Alice's commands: held so her loop does not see them close.
    _cmda_tx: mpsc::Sender<NodeCommand>,
    cancel_b: CancellationToken,
    join_b: JoinHandle<()>,
    requests: mpsc::UnboundedReceiver<u64>,
    cancel_a: CancellationToken,
    join_a: JoinHandle<()>,
    watch_a: JoinHandle<()>,
}

impl Scene {
    /// Both nodes up, a text from Alice taken by Bob unlocked, then Bob's
    /// store locked, then Alice's file sent with no caption.
    async fn start() -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_bytes = *bob.private_bytes();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let db_a = tmp_db("770-a");
        let store_a = Store::open(&db_a, None).unwrap();
        let plain = content(0x770, 3 * MIB + 12_345);
        let sent = min_store::files::seal_into_dir(&store_a.files_dir().unwrap(), plain.as_slice())
            .unwrap();
        store_a
            .file_insert(&sent, NAME, MIME, min_store::now_ms())
            .unwrap();
        let db_b = tmp_db("770-b");
        let store_b = Store::open(&db_b, Some(BOB_DEK)).unwrap();
        common::exchange_cards((&store_a, &alice), (&store_b, &bob));

        // --- Alice: the server, the sender ---
        let server = serve("127.0.0.1:0", None).await.expect("serve bind");
        let addr = server.local_addr.to_string();
        let cancel_a = CancellationToken::new();
        let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(1024);
        let (cmda_tx, cmda_rx) = mpsc::channel::<NodeCommand>(16);
        let ctx_a = NodeContext {
            clock: Default::default(),
            identity_name: "alice".to_string(),
            me: alice,
            my_lxmf_dest: alice_lxmf.clone(),
            my_propagation_dest: None,
            store: store_a,
            seconds: 0,
            config: fast_config(),
            events_tx: Some(min_node::EventSink::test(eva_tx)),
            shutdown: Some(cancel_a.clone()),
            commands: Some(cmda_rx),
        };
        let join_a = tokio::spawn(async move {
            let _ = node_loop(server, ctx_a).await;
        });
        let (requests_tx, requests) = mpsc::unbounded_channel();
        let sent_id = sent.file_id;
        let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(sent.chunk_len);
        let watch_a = tokio::spawn(async move {
            while let Some(ev) = eva_rx.recv().await {
                if let NodeEvent::FilePeerProgress {
                    file_id, received, ..
                } = ev
                {
                    if file_id == sent_id && received % segment_plain == 0 {
                        let _ = requests_tx.send(received);
                    }
                }
            }
        });

        // --- Bob: dials Alice ---
        let (cmdb_tx, mut evb_rx, cancel_b, join_b) = spawn_bob(
            &addr,
            PrivateIdentity::from_private_bytes(&bob_bytes),
            store_b,
        )
        .await;

        // They chat first, unlocked: the text arrives.
        cmda_tx
            .send(NodeCommand::SendLxmf {
                send_id: "hello-770".into(),
                recipient_hash: bob_dest,
                title: Vec::new(),
                content: b"hello".to_vec(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                channel_id_hex: None,
                rel_from_hex: None,
            })
            .await
            .unwrap();
        let text = async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::LxmfReceived { .. }) => break,
                    Some(_) => continue,
                    None => panic!("bob's events closed before the text"),
                }
            }
        };
        tokio::time::timeout(STEP, text)
            .await
            .expect("bob takes the text unlocked");

        // Bob's store locks; then the file goes, with no caption.
        cmdb_tx.send(NodeCommand::DekLock).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        cmda_tx
            .send(NodeCommand::SendFile {
                send_id: "file-770".into(),
                recipient_hash: bob_dest,
                content: Vec::new(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                file_id: sent.file_id,
            })
            .await
            .unwrap();
        Self {
            plain,
            sent,
            alice_dest: alice_lxmf.hash,
            addr,
            bob_bytes,
            db_b,
            evb_rx,
            cmdb_tx,
            _cmda_tx: cmda_tx,
            cancel_b,
            join_b,
            requests,
            cancel_a,
            join_a,
            watch_a,
        }
    }

    /// Bob's next `FileTransfer` on the file that `stop` takes; `None` when
    /// none comes within `within`.
    async fn file_status(
        &mut self,
        within: Duration,
        stop: impl Fn(&FileTransferStatus) -> bool,
    ) -> Option<FileTransferStatus> {
        let file = self.sent.file_id;
        let wait = async {
            loop {
                match self.evb_rx.recv().await {
                    Some(NodeEvent::FileTransfer { file_id, status })
                        if file_id == file && stop(&status) =>
                    {
                        break status
                    }
                    Some(_) => continue,
                    None => panic!("bob's events closed"),
                }
            }
        };
        tokio::time::timeout(within, wait).await.ok()
    }

    /// Stop Bob's node and start it again on the same store, locked: an app
    /// the system killed and started again in the background.
    async fn restart_bob_locked(&mut self) {
        self.cancel_b.cancel();
        let join = std::mem::replace(&mut self.join_b, tokio::spawn(async {}));
        let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
        let mut store = Store::open(&self.db_b, Some(BOB_DEK)).unwrap();
        store.lock();
        let me = PrivateIdentity::from_private_bytes(&self.bob_bytes);
        let (cmd, ev, cancel, join) = spawn_bob(&self.addr, me, store).await;
        self.cmdb_tx = cmd;
        self.evb_rx = ev;
        self.cancel_b = cancel;
        self.join_b = join;
    }

    async fn unlock_bob(&self) {
        self.cmdb_tx
            .send(NodeCommand::DekUnlock {
                dek: BOB_DEK.into(),
            })
            .await
            .unwrap();
    }

    /// What a reader of Bob's store must not find in the clear under the
    /// lock: `(what, bytes)`.
    fn secrets(&self) -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("sender address", self.alice_dest.to_vec()),
            ("content hash", self.sent.content_hash.to_vec()),
            ("name", NAME.as_bytes().to_vec()),
            ("mime", MIME.as_bytes().to_vec()),
            ("file key", self.sent.file_key.to_vec()),
        ]
    }

    async fn stop(self) -> (Store, Vec<u8>, SealedFile, PathBuf) {
        self.cancel_a.cancel();
        self.cancel_b.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.join_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.join_b).await;
        self.watch_a.abort();
        let bob_store = Store::open(&self.db_b, Some(BOB_DEK)).unwrap();
        (bob_store, self.plain, self.sent, self.db_b)
    }
}

/// The tables a file reference touches on Bob's side.
const TOUCHED: [&str; 3] = ["files", "file_transfers", "inbound_spool"];

/// Read every row of [`TOUCHED`] through a second connection to `db` (the
/// pages open with the store's key, as SQLCipher's at-rest layer does for
/// whoever holds it) and name each secret found in a cell in the clear:
/// the bytes as a blob (hex) or as text. Also returns the rows read per
/// table, the probe's own proof of execution.
fn clear_hits(db: &Path, secrets: &[(&'static str, Vec<u8>)]) -> (Vec<String>, Vec<usize>) {
    let reader = Store::open(db, Some(BOB_DEK)).unwrap();
    let mut hits = Vec::new();
    let mut rows_read = Vec::new();
    for table in TOUCHED {
        let rows = reader
            .test_query_rows(&format!("SELECT * FROM {table}"))
            .unwrap();
        rows_read.push(rows.len());
        for cell in rows.iter().flatten() {
            for (what, bytes) in secrets {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                let text = String::from_utf8_lossy(bytes);
                if cell.contains(&hex) || cell.contains(text.as_ref()) {
                    hits.push(format!("{table}: {what}"));
                }
            }
        }
    }
    hits.sort();
    hits.dedup();
    (hits, rows_read)
}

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

fn is_done(s: &FileTransferStatus) -> bool {
    matches!(s, FileTransferStatus::Done)
}

/// AC#1, AC#2, AC#4: the file is pulled whole while Bob stays locked; a
/// reader of his store then finds none of the reference's secrets in the
/// clear; after the unlock the drain writes the usual rows, done, the file
/// opens, and nothing is asked for again. The control of the probe: after
/// the unlock it does find the columns that are plain by design (the
/// sender's address in `file_transfers.peer`, the hash in
/// `files.content_hash`). Red before the fix: no `Done` while locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_sent_under_the_lock_is_pulled_before_the_unlock() {
    let mut scene = Scene::start().await;
    let done = scene.file_status(STEP, is_done).await;
    let served = drain(&mut scene.requests);
    assert!(
        done.is_some(),
        "the file is pulled whole while bob is locked (requests served: {served:?})"
    );
    let segments = 4;
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(scene.sent.chunk_len);
    let mut asked: Vec<u64> = served.iter().map(|r| r / segment_plain).collect();
    asked.dedup();
    assert_eq!(
        asked,
        (0..segments).collect::<Vec<_>>(),
        "execution proof: every segment was asked for, under the lock: {served:?}"
    );
    let dir = min_store::files::files_dir_for(&scene.db_b);
    assert!(
        sealed_file_path(&dir, &scene.sent.file_id).exists(),
        "the sealed file is on the disk under the lock"
    );

    let secrets = scene.secrets();
    let (locked_hits, locked_rows) = clear_hits(&scene.db_b, &secrets);
    assert!(
        locked_rows[2] > 0,
        "execution proof: the probe read the spool row of the file message: {locked_rows:?}"
    );
    assert!(
        locked_hits.is_empty(),
        "under the lock the store holds in the clear: {locked_hits:?} (rows read {locked_rows:?})"
    );

    scene.unlock_bob().await;
    tokio::time::sleep(QUIET).await;
    let after_unlock = drain(&mut scene.requests);
    let (unlocked_hits, unlocked_rows) = clear_hits(&scene.db_b, &secrets);
    let (bob_store, plain, sent, _) = scene.stop().await;
    assert!(
        after_unlock.is_empty(),
        "the segments pulled under the lock are taken up, not asked again: {after_unlock:?}"
    );
    assert!(
        unlocked_hits.contains(&"file_transfers: sender address".to_string())
            && unlocked_hits.contains(&"files: content hash".to_string()),
        "control: unlocked, the probe sees the plain columns: {unlocked_hits:?} \
         (rows read {unlocked_rows:?})"
    );
    let pull = bob_store
        .file_transfer(&sent.file_id)
        .unwrap()
        .expect("pull row");
    assert_eq!(
        (pull.state, pull.next_segment),
        (TransferState::Done, segments)
    );
    let info = bob_store
        .file_info(&sent.file_id)
        .unwrap()
        .expect("file row");
    assert_eq!(info.size, plain.len() as u64);
    let read = read_back(&bob_store, &sent, plain.len());
    assert!(
        read == plain,
        "the file pulled under the lock reads back as sent"
    );
}

/// AC#2 of the decision: the process dies under the lock after a segment is
/// written; started again, still locked, it reads the reference from its
/// sealed copy in the spool and raises the pull from the segments the
/// partial file holds, not from zero. Red before the fix: nothing is pulled
/// under the lock at all.
///
/// The Link of that pull does not come up while the restarted node stays
/// locked: a node started locked has not read its rendezvous secrets (they
/// lie under the DEK, `rendezvous: store locked, secrets not read yet`), so
/// it dials the sender's permanent address, which the sender does not
/// answer (TASK-592). That holds for every Link of a node started locked,
/// TASK-484's pulls included, and is not this task's. So the scene unlocks
/// and checks that the pull ends from where the partial file stood, with no
/// segment asked twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_under_the_lock_resumes_the_pull() {
    let mut scene = Scene::start().await;
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * u64::from(scene.sent.chunk_len);
    let first = scene
        .file_status(STEP, |s| {
            matches!(s, FileTransferStatus::Progress { received, .. }
                if *received > 0 && *received % segment_plain == 0)
        })
        .await;
    assert!(
        first.is_some(),
        "a segment is written under the lock before the restart"
    );
    scene.restart_bob_locked().await;
    let before = drain(&mut scene.requests);
    let resumed = scene
        .file_status(STEP, |s| matches!(s, FileTransferStatus::Connecting { .. }))
        .await;
    scene.unlock_bob().await;
    let done = scene.file_status(STEP, is_done).await;
    tokio::time::sleep(QUIET).await;
    let after = drain(&mut scene.requests);
    let (bob_store, plain, sent, _) = scene.stop().await;
    let Some(FileTransferStatus::Connecting { received, .. }) = resumed else {
        panic!("the restarted node raised the pull again under the lock: {resumed:?}");
    };
    assert!(
        received > 0 && received % segment_plain == 0,
        "under the lock the pull resumes from the partial file, not from zero: {received}"
    );
    assert!(
        done.is_some(),
        "the pull ends after the unlock (before the restart: {before:?}, after: {after:?})"
    );
    let mut asked: Vec<u64> = before
        .iter()
        .chain(&after)
        .map(|r| r / segment_plain)
        .collect();
    asked.dedup();
    assert_eq!(
        asked,
        vec![0, 1, 2, 3],
        "every segment asked once, across the restart and the unlock \
         (before: {before:?}, after: {after:?})"
    );
    assert_eq!(
        after.first(),
        Some(&received),
        "after the restart the first request is where the partial file stood"
    );
    let pull = bob_store
        .file_transfer(&sent.file_id)
        .unwrap()
        .expect("pull row");
    assert_eq!((pull.state, pull.next_segment), (TransferState::Done, 4));
    let read = read_back(&bob_store, &sent, plain.len());
    assert!(
        read == plain,
        "the file pulled across the restart reads back as sent"
    );
}
