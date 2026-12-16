// SPDX-License-Identifier: Apache-2.0
//! TASK-787: **does a message from a contact reach a node that started with
//! its store locked?**
//!
//! TASK-770 (`file_ref_under_lock.rs`) found that a node started locked has
//! not read its rendezvous secrets (they lie under the DEK; trace
//! `rendezvous: store locked, secrets not read yet`), so its own Link to a
//! contact is refused. Whether the contact's messages still come **in** was
//! not measured; the decision on the DEK lock is that messages arrive
//! in the background.
//!
//! # Scene
//!
//! Two `node_loop`s over loopback TCP that met by cards (a pair secret on
//! both ends); Bob dials Alice. They chat once with Bob unlocked, then Bob's
//! node stops and starts again on the same store, and Alice sends a second
//! text. The arms differ only in the state of the store Bob starts on:
//!
//! | arm | Bob starts | what it proves |
//! |---|---|---|
//! | `unlocked` | unlocked | **control**: the scene delivers across a restart at all |
//! | `locked_after_start` | unlocked, then `DekLock` | the product's path: a start needs the key |
//! | `locked` | locked | the answer for a node started locked |
//!
//! The product never starts a node on a locked store: the FFI refuses the
//! start with `DekLocked` (`NodeApi::prepare_node`, the identity file is
//! sealed under the DEK as well), and the store locks only by `DekLock`,
//! which the loop takes after it read the rendezvous secrets (`node.rs`,
//! `state.rendezvous.load` before the loop). The app sends `DekLock` at
//! every backgrounding and after a start in the background (TASK-500). So
//! `locked_after_start` is what a phone in the background runs, and
//! `locked` is the state TASK-770's restart scene builds by hand.
//!
//! The instrument is Bob's own report of the message: `LxmfReceived`
//! unlocked, `BackgroundMessageSpooled` locked (the message went into the
//! sealed spool, the FGS notification's source), each from Alice's address.
//! Alice's `SendReceipt` statuses are printed beside it.
//!
//! # Answer (measured 2026-12-16)
//!
//! On the product's path the text arrives under the lock (spooled, drained
//! at the unlock). On a node started locked it does not arrive within
//! [`STEP`] and comes after the unlock. In that arm alone the trace has
//! `rendezvous: store locked, secrets not read yet`, and no Link request
//! reaches either node between the restart and the unlock; that the
//! unread secrets are the whole cause is not isolated by an arm. Alice's
//! statuses do not tell the arms apart (`WaitingForPeer` in each).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Bob's store key: a real DEK, so a lock has a key to drop.
const BOB_DEK: [u8; 32] = [0x78; 32];

/// How long a step of the scene may take over loopback.
const STEP: Duration = Duration::from_secs(90);

fn fast_config() -> Config {
    let mut c = Config::default();
    c.outbox.tick_interval_secs = 1;
    c
}

/// Bob's node on `store`, dialling Alice at `addr`, background delivery on
/// (the setting the DEK-lock decision runs under).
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

fn text(send_id: &str, to: [u8; ADDRESS_LEN], content: &[u8]) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: send_id.into(),
        recipient_hash: to,
        title: Vec::new(),
        content: content.to_vec(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// What Bob reported of Alice's second text.
#[derive(Debug, PartialEq, Eq)]
enum Taken {
    /// Into the inbox: `LxmfReceived` with the content.
    Received,
    /// Into the sealed spool: `BackgroundMessageSpooled` from Alice.
    Spooled,
}

/// What one arm saw: Bob's report of the second text (`None`: nothing
/// within [`STEP`]) and the statuses Alice's send went through.
struct Outcome {
    taken: Option<Taken>,
    statuses: Vec<SendStatus>,
    /// After an unlock of a locked start: Bob took the text into the inbox.
    after_unlock: Option<bool>,
}

/// The state of the store Bob's second node starts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Restart {
    Unlocked,
    LockedAfterStart,
    Locked,
}

async fn run(start: Restart) -> Outcome {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_bytes = *bob.private_bytes();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let db_a = tmp_db("787-a");
    let store_a = Store::open(&db_a, None).unwrap();
    let db_b = tmp_db("787-b");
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
        let _ = node_loop(server, ctx_a).await;
    });
    let (status_tx, mut status_rx) = mpsc::unbounded_channel();
    let watch_a = tokio::spawn(async move {
        while let Some(ev) = eva_rx.recv().await {
            if let NodeEvent::SendReceipt { send_id, status } = ev {
                if send_id == "after-restart-787" {
                    let _ = status_tx.send(status);
                }
            }
        }
    });

    // --- Bob: dials Alice; they chat once, unlocked ---
    let (_cmd, mut evb_rx, cancel_b, join_b) = spawn_bob(
        &addr,
        PrivateIdentity::from_private_bytes(&bob_bytes),
        store_b,
    )
    .await;
    cmda_tx
        .send(text("hello-787", bob_dest, b"hello"))
        .await
        .unwrap();
    let first = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LxmfReceived { .. }) => break,
                Some(_) => continue,
                None => panic!("bob's events closed before the first text"),
            }
        }
    };
    tokio::time::timeout(STEP, first)
        .await
        .expect("control: bob takes the first text, unlocked");

    // --- Bob's node stops and starts again on the same store ---
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    let mut store_b = Store::open(&db_b, Some(BOB_DEK)).unwrap();
    if start == Restart::Locked {
        store_b.lock();
    }
    let (cmdb_tx, mut evb_rx, cancel_b, join_b) = spawn_bob(
        &addr,
        PrivateIdentity::from_private_bytes(&bob_bytes),
        store_b,
    )
    .await;
    if start == Restart::LockedAfterStart {
        cmdb_tx.send(NodeCommand::DekLock).await.unwrap();
    }
    // Let the restarted node settle on the transport before the send.
    tokio::time::sleep(Duration::from_secs(2)).await;
    cmda_tx
        .send(text("after-restart-787", bob_dest, b"after the restart"))
        .await
        .unwrap();
    let second = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    ..
                }) if source_hash == alice_dest && content == b"after the restart" => {
                    break Taken::Received
                }
                Some(NodeEvent::BackgroundMessageSpooled { source_hash })
                    if source_hash == alice_dest =>
                {
                    break Taken::Spooled
                }
                Some(_) => continue,
                None => panic!("bob's events closed"),
            }
        }
    };
    let taken = tokio::time::timeout(STEP, second).await.ok();

    // A locked start: does the text come once Bob unlocks?
    let after_unlock = if start != Restart::Unlocked {
        cmdb_tx
            .send(NodeCommand::DekUnlock {
                dek: BOB_DEK.into(),
            })
            .await
            .unwrap();
        let drained = async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::LxmfReceived {
                        source_hash,
                        content,
                        ..
                    }) if source_hash == alice_dest && content == b"after the restart" => break,
                    Some(_) => continue,
                    None => panic!("bob's events closed"),
                }
            }
        };
        Some(tokio::time::timeout(STEP, drained).await.is_ok())
    } else {
        None
    };

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    watch_a.abort();
    let mut statuses = Vec::new();
    while let Ok(status) = status_rx.try_recv() {
        statuses.push(status);
    }
    Outcome {
        taken,
        statuses,
        after_unlock,
    }
}

/// Control: across a restart on an unlocked store the text arrives, so a
/// miss in the locked arm is the lock's, not the restart's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the reading, printed on green too
async fn a_text_reaches_a_node_restarted_unlocked() {
    let seen = run(Restart::Unlocked).await;
    eprintln!("TASK-787 unlocked restart: statuses={:?}", seen.statuses);
    assert_eq!(
        seen.taken,
        Some(Taken::Received),
        "control: Alice's statuses {:?}",
        seen.statuses
    );
}

/// The product's path: the node starts with the key and locks after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the reading, printed on green too
async fn a_text_to_a_node_locked_after_its_start() {
    let seen = run(Restart::LockedAfterStart).await;
    eprintln!(
        "TASK-787 locked after start: taken={:?} statuses={:?} after_unlock={:?}",
        seen.taken, seen.statuses, seen.after_unlock
    );
    assert_eq!(
        seen.taken,
        Some(Taken::Spooled),
        "under the lock the text goes into the spool"
    );
    assert_eq!(
        seen.after_unlock,
        Some(true),
        "the unlock drains it into the inbox"
    );
}

/// AC#1: the answer, measured on a node that started with its store locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the reading, printed on green too
async fn a_text_to_a_node_started_locked() {
    let seen = run(Restart::Locked).await;
    eprintln!(
        "TASK-787 locked start: taken={:?} statuses={:?} after_unlock={:?}",
        seen.taken, seen.statuses, seen.after_unlock
    );
    assert_eq!(
        seen.taken, None,
        "a node started locked takes nothing from the contact while locked"
    );
    assert!(
        seen.statuses.contains(&SendStatus::Sending),
        "execution proof: Alice sent it: {:?}",
        seen.statuses
    );
    assert_eq!(
        seen.after_unlock,
        Some(true),
        "the text arrives once the node unlocks"
    );
}
