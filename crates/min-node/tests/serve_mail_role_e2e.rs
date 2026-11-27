// SPDX-License-Identifier: Apache-2.0
//! TASK-627 AC#3: a service node in the mail role keeps a letter for a
//! client who is away and hands it over when the client comes back; in the
//! relay role it keeps nothing.
//!
//! The scene, over loopback TCP: C is the service node, configured exactly
//! as `min serve` does it (`Config::into_service`); A and B are the app's
//! people — they met through cards, they announce nothing and answer on no
//! permanent address, and both have C as their mail node. B is not on the
//! air when A writes. A's letter has nowhere to go but C; once C holds it
//! A leaves, and only then B connects. So whatever B gets came from C.
//!
//! The control is the same scene with C in the relay role: A is never told
//! the letter is stored, and B, connecting after A has left, gets nothing.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, ServiceRole};
use min_node::events::SendStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod common;
use common::{exchange_cards, tmp_db, E2E_SHUTDOWN_WAIT};

/// How long A may take to hand the letter to C: the direct attempt fails
/// first (B is away), then the offline leg goes out.
const HANDOFF_WINDOW: Duration = Duration::from_secs(120);
/// How long B has, once connected, to hear C and collect.
const COLLECT_WINDOW: Duration = Duration::from_secs(60);

/// How much longer than the mail role the relay control waits, and at
/// least how long.
const CONTROL_FACTOR: u32 = 3;
const CONTROL_FLOOR: Duration = Duration::from_secs(10);

/// The clients' wait for a delivery ACK: the letter leaves for C one
/// backoff step after it, so a short one keeps the scene short.
const ACK_WINDOW_SECS: u64 = 5;

const LETTER: &[u8] = b"kept by the mail node";

struct Running {
    cancel: CancellationToken,
    join: JoinHandle<Result<(), std::convert::Infallible>>,
}

impl Running {
    async fn stop(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(E2E_SHUTDOWN_WAIT, self.join).await;
    }
}

/// A client of C in the app's world.
fn client_config(c_prop: &[u8]) -> Config {
    let mut c = Config::default();
    c.outbox.tick_interval_secs = 1;
    c.outbox.unacked_deadline_secs = ACK_WINDOW_SECS;
    c.propagation.node_dest_hex = Some(hex::encode(c_prop));
    c
}

#[allow(clippy::too_many_arguments)]
fn start(
    name: &str,
    me: PrivateIdentity,
    store: Store,
    config: Config,
    propagation: bool,
    transport: MultiTransport,
    events: mpsc::Sender<NodeEvent>,
    commands: Option<mpsc::Receiver<NodeCommand>>,
) -> Running {
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let my_propagation_dest = propagation
        .then(|| Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap());
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events)),
        shutdown: Some(cancel.clone()),
        commands,
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });
    Running { cancel, join }
}

/// What the scene saw.
#[derive(Debug)]
struct Seen {
    /// When A was told its letter is stored on C, after the send.
    stored_after: Option<Duration>,
    /// When B, connecting after A left, got the letter, after connecting.
    collected_after: Option<Duration>,
}

async fn scene(role: ServiceRole, handoff_window: Duration, collect_window: Duration) -> Seen {
    let c_id = PrivateIdentity::generate();
    let c_prop = Destination::single_input(&c_id.public(), "lxmf", &["propagation"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let (db_a, db_b, db_c) = (tmp_db("serve-a"), tmp_db("serve-b"), tmp_db("serve-c"));
    let store_a = Store::open(&db_a, None).unwrap();
    let store_b = Store::open(&db_b, None).unwrap();
    exchange_cards((&store_a, &alice), (&store_b, &bob));

    // --- C: the service node, as `min serve` configures it ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let c = start(
        "node",
        c_id,
        Store::open(&db_c, None).unwrap(),
        Config::default().into_service(role),
        role == ServiceRole::Mail,
        MultiTransport::new(vec![Iface::Server(server)]),
        evc_tx,
        None,
    );
    let drain_c = tokio::spawn(async move { while evc_rx.recv().await.is_some() {} });

    // --- A writes while B is away ---
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let a = start(
        "alice",
        alice,
        store_a,
        client_config(&c_prop),
        false,
        MultiTransport::new(vec![Iface::Client(
            connect_persistent(&addr, None).await.expect("A connects"),
        )]),
        eva_tx,
        Some(cmd_rx),
    );
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "kept".to_string(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: LETTER.to_vec(),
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
    let sent = std::time::Instant::now();
    let stored_after = tokio::time::timeout(handoff_window, async {
        while let Some(ev) = eva_rx.recv().await {
            if let NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::StoredOnNode,
            } = ev
            {
                if send_id == "kept" {
                    return;
                }
            }
        }
        std::future::pending::<()>().await;
    })
    .await
    .ok()
    .map(|()| sent.elapsed());
    a.stop().await;

    // --- B comes back after A has left ---
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let b = start(
        "bob",
        bob,
        store_b,
        client_config(&c_prop),
        false,
        MultiTransport::new(vec![Iface::Client(
            connect_persistent(&addr, None).await.expect("B connects"),
        )]),
        evb_tx,
        None,
    );
    let connected = std::time::Instant::now();
    let collected_after = tokio::time::timeout(collect_window, async {
        while let Some(ev) = evb_rx.recv().await {
            if let NodeEvent::LxmfReceived { content, .. } = ev {
                if content == LETTER {
                    return;
                }
            }
        }
        std::future::pending::<()>().await;
    })
    .await
    .ok()
    .map(|()| connected.elapsed());

    b.stop().await;
    c.stop().await;
    drain_c.abort();
    common::discard_scene_dirs(&[db_a, db_b, db_c]);
    Seen {
        stored_after,
        collected_after,
    }
}

/// AC#3: the mail role keeps the letter for B and hands it over when B is
/// back; the relay role keeps nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)] // the times are the reading, printed on green too
async fn serve_mail_role_delivers_to_a_returning_client() {
    let mail = scene(ServiceRole::Mail, HANDOFF_WINDOW, COLLECT_WINDOW).await;
    eprintln!("TASK-627 mail role: {mail:?}");
    assert!(
        mail.stored_after.is_some(),
        "A was never told C holds it: {mail:?}"
    );
    assert!(
        mail.collected_after.is_some(),
        "B did not collect the letter: {mail:?}"
    );

    // The control waits well past what the mail role took.
    let past = |took: Option<Duration>| (took.unwrap() * CONTROL_FACTOR).max(CONTROL_FLOOR);
    let relay = scene(
        ServiceRole::Relay,
        past(mail.stored_after),
        past(mail.collected_after),
    )
    .await;
    eprintln!("TASK-627 relay role: {relay:?}");
    assert!(
        relay.stored_after.is_none() && relay.collected_after.is_none(),
        "a relay kept the letter: {relay:?}"
    );
}
