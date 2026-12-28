// SPDX-License-Identifier: Apache-2.0
//! TASK-314: a long 1-1 body over a secure session, refused by the
//! receiver's store, is not proven to the sender.
//!
//! The body travels as a Resource; its completion proof is what marks the
//! sender's queue row delivered. The proof used to go out before the body was
//! decrypted and stored, so a store that refused the write still told the
//! sender "delivered", and the retry that might have saved it never came.
//!
//! The refusal is staged by a trigger on the receiver's own database file
//! that aborts every write to one table: `inbox` (the session state is still
//! written, only the message is not) or `mls_state` (the message opened, but
//! the state it advanced cannot be kept). Then the trigger goes, and the scene
//! measures whether the sender's retry lands.
//!
//! Two full `node_loop`s over loopback TCP, as in `ratchet_e2e.rs`.

use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// What bob's store refuses while the body arrives.
#[derive(Clone, Copy)]
enum Refusal {
    /// Nothing: the control.
    Nothing,
    /// The message: its insert into `inbox`.
    Message,
    /// The session state the decrypt advanced: its write to `mls_state`.
    SessionState,
    /// TASK-898: the session itself: bob dropped it, the Link lives on.
    Session,
}

impl Refusal {
    /// SQL that stages the refusal on bob's database, and SQL that lifts it.
    fn sql(self) -> Option<(&'static str, &'static str)> {
        match self {
            Refusal::Nothing | Refusal::Session => None,
            Refusal::Message => Some((
                "CREATE TRIGGER task314_refuse BEFORE INSERT ON inbox \
                 BEGIN SELECT RAISE(ABORT, 'TASK-314: staged refusal'); END;",
                "DROP TRIGGER task314_refuse;",
            )),
            Refusal::SessionState => Some((
                "CREATE TRIGGER task314_refuse BEFORE INSERT ON mls_state \
                 BEGIN SELECT RAISE(ABORT, 'TASK-314: staged refusal'); END; \
                 CREATE TRIGGER task314_refuse_update BEFORE UPDATE ON mls_state \
                 BEGIN SELECT RAISE(ABORT, 'TASK-314: staged refusal'); END;",
                "DROP TRIGGER task314_refuse; DROP TRIGGER task314_refuse_update;",
            )),
        }
    }
}

/// A body over `SECURE_BODY_LXMF_MAX`: it travels as a Resource.
const LONG: usize = 4096;
/// A body under it: one packet.
const SHORT: usize = 64;

/// How long after the store writes again the retry may take to land: the
/// first three steps of the queue's backoff, each at its widest jitter.
/// TASK-626: in the app's world no announce of the peer makes the row due
/// early, so only the backoff wakes the retry. Measured on the state arm:
/// 184 s here, 80 s with announces on — one backoff step later; the
/// message arm lands on the same step in both worlds (85 s, 86 s).
const LAND_WINDOW_SECS: u64 =
    7 * min_store::retry::BASE.as_secs() + 3 * min_store::retry::JITTER.as_secs();

/// A queue that retries an unacknowledged row within seconds rather than
/// the production half minute. TASK-626: the two met through cards; the
/// library default is the app's.
fn fast_config() -> Config {
    let mut c = Config::default();
    c.outbox.tick_interval_secs = 1;
    c.outbox.unacked_deadline_secs = 5;
    c
}

fn ctx(
    name: &str,
    me: PrivateIdentity,
    store: Store,
    events: mpsc::Sender<NodeEvent>,
    shutdown: CancellationToken,
    commands: mpsc::Receiver<NodeCommand>,
) -> NodeContext {
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    NodeContext {
        clock: Default::default(),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: fast_config(),
        events_tx: Some(min_node::EventSink::test(events)),
        shutdown: Some(shutdown),
        commands: Some(commands),
    }
}

/// Wait up to `secs` for the first event `pick` maps to `Some`.
async fn first<T>(
    rx: &mut mpsc::Receiver<NodeEvent>,
    secs: u64,
    mut pick: impl FnMut(NodeEvent) -> Option<T>,
) -> Option<T> {
    tokio::time::timeout(Duration::from_secs(secs), async {
        while let Some(ev) = rx.recv().await {
            if let Some(found) = pick(ev) {
                return Some(found);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

/// What the sender saw of one body.
struct Seen {
    /// The sender got `Delivered` within the window after the send.
    proven: bool,
    /// Bob showed the body after his store wrote again (`None` when the arm
    /// did not stage a refusal), and how long that took.
    landed_after: Option<Option<Duration>>,
}

/// One scene: a session, then a body of `len` bytes while bob's store
/// refuses what `refusal` names.
async fn scene(refusal: Refusal, len: usize) -> Seen {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let bob_db = tmp_db("b");
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_b_tx, cmd_b_rx) = mpsc::channel::<NodeCommand>(16);
    let cancel_b = CancellationToken::new();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let store_b = Store::open(&bob_db, None).unwrap();
    let store_a = Store::open(tmp_db("a"), None).unwrap();
    common::exchange_cards((&store_a, &alice), (&store_b, &bob));
    let ctx_b = ctx("bob", bob, store_b, evb_tx, cancel_b.clone(), cmd_b_rx);
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let client = connect_persistent(&addr, None).await.expect("connect");
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let cancel_a = CancellationToken::new();
    let ctx_a = ctx("alice", alice, store_a, eva_tx, cancel_a.clone(), cmd_rx);
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest,
        })
        .await
        .unwrap();
    first(&mut eva_rx, 15, |ev| match ev {
        NodeEvent::SecureSessionEstablished { dest_hash, .. } if dest_hash == bob_dest => Some(()),
        NodeEvent::SecureSessionFailed { reason, .. } => panic!("alice: {reason}"),
        _ => None,
    })
    .await
    .expect("alice's session is up");
    first(&mut evb_rx, 15, |ev| match ev {
        NodeEvent::SecureSessionEstablished { .. } => Some(()),
        _ => None,
    })
    .await
    .expect("bob's session is up");

    // The scene: bob's store refuses one thing, and only that.
    let fault = Store::open(&bob_db, None).unwrap();
    if let Some((refuse, _)) = refusal.sql() {
        fault.test_execute_batch(refuse).unwrap();
    }

    if matches!(refusal, Refusal::Session) {
        cmd_b_tx
            .send(NodeCommand::ForgetContact {
                peer_hash: alice_dest,
            })
            .await
            .unwrap();
        // The command has no event of its own on success.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let content = vec![b'R'; len];
    cmd_tx
        // The queued send: `SendLxmfSecure` has no queue row, so nothing
        // there is ever marked delivered.
        .send(NodeCommand::SendLxmf {
            send_id: "refused-long".to_string(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: content.clone(),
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

    let proven = first(&mut eva_rx, 10, |ev| match ev {
        NodeEvent::SendReceipt { send_id, status } if send_id == "refused-long" => {
            matches!(status, SendStatus::Delivered { .. }).then_some(())
        }
        _ => None,
    })
    .await
    .is_some();

    let mut landed_after = None;
    if let Some((_, allow)) = refusal.sql() {
        fault.test_execute_batch(allow).unwrap();
        let healed = Instant::now();
        let landed = first(&mut evb_rx, LAND_WINDOW_SECS, |ev| match ev {
            NodeEvent::LxmfReceived { content: got, .. } if got == content => Some(()),
            _ => None,
        })
        .await;
        landed_after = Some(landed.map(|()| healed.elapsed()));
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    Seen {
        proven,
        landed_after,
    }
}

/// Control: the same scene on a store that writes is proven in the window,
/// so the refused arm's silence is about the refusal, not the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_a_long_body_that_was_stored_is_proven_delivered() {
    assert!(
        scene(Refusal::Nothing, LONG).await.proven,
        "a stored long body was not proven"
    );
}

/// AC #1 and #2: no proof while nothing kept the body; once the store
/// writes again, the sender's retry lands. The retry of a Resource body is
/// encrypted again (its row keeps no frame).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the time to land is the reading, printed on green too
async fn a_long_body_the_store_refused_is_not_proven_delivered() {
    let seen = scene(Refusal::Message, LONG).await;
    eprintln!(
        "TASK-314 long retry after the refusal: {:?}",
        seen.landed_after
    );
    assert!(
        !seen.proven,
        "the sender was told 'delivered' for a body bob's store refused"
    );
    assert!(
        matches!(seen.landed_after, Some(Some(_))),
        "the retry after the refusal did not land"
    );
}

/// The same for a body whose session state bob's store refused: the
/// message opened but is lost, so it is not proven either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the time to land is the reading, printed on green too
async fn a_long_body_whose_session_state_was_refused_is_not_proven() {
    let seen = scene(Refusal::SessionState, LONG).await;
    eprintln!(
        "TASK-314 state retry after the refusal: {:?}",
        seen.landed_after
    );
    assert!(
        !seen.proven,
        "the sender was told 'delivered' for a body whose session state was refused"
    );
    assert!(
        matches!(seen.landed_after, Some(Some(_))),
        "the retry after the refusal did not land"
    );
}

/// AC #2 on the single packet: no proof there, only the ACK held back
/// (TASK-299). Measured here because the task assumed the retry is the same
/// stored frame, which this session cannot open again; the queue encrypts
/// the row again instead (`delivery_tick`), and the retry lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the time to land is the reading, printed on green too
async fn a_short_body_the_store_refused_lands_once_the_store_writes() {
    let seen = scene(Refusal::Message, SHORT).await;
    eprintln!(
        "TASK-314 short retry after the refusal: {:?}",
        seen.landed_after
    );
    assert!(!seen.proven, "a refused short body was acknowledged");
    assert!(
        matches!(seen.landed_after, Some(Some(_))),
        "the retry after the refusal did not land"
    );
}

/// TASK-898: a phone whose Min restarted under its lock lost the session and
/// kept the Link; a voice of 215 KB came under that session, nothing could
/// open it, and the sender was told "delivered" (Redmi to Pixel, 2026-12-28).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_body_no_session_can_open_is_not_proven_delivered() {
    assert!(
        !scene(Refusal::Session, LONG).await.proven,
        "the sender was told 'delivered' for a body bob had no session for"
    );
}
