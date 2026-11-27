// SPDX-License-Identifier: Apache-2.0
//! TASK-626 AC#1: two nodes that met through cards (`common::exchange_cards`)
//! find each other on the addresses of their pair, with no announce at all.
//!
//! The nodes run the library default — the app's world: no personal
//! announce, no answer on the permanent address. Alice writes to Bob over
//! loopback TCP; the text must arrive, and neither node may hear an announce.
//!
//! The control arm is the same scene with the pair secret erased on both
//! ends after the exchange: the identity and pre-key stay known, only the
//! addresses of the pair are gone. There the text must not arrive, otherwise
//! the scene does not show that the pair's addresses carried it.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{exchange_cards, tmp_db, E2E_SHUTDOWN_WAIT};

/// How long the text has to arrive: a path request, a Link and its
/// post-quantum upgrade over one loopback hop take a few seconds.
const DELIVERY_WINDOW: Duration = Duration::from_secs(30);
/// How long the control arm is watched for a text that must not come.
const CONTROL_WINDOW: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Arm {
    /// The card exchange as the helper leaves it.
    Cards,
    /// The exchange, then the pair secret erased on both ends.
    NoPairSecret,
}

/// What the scene saw.
#[derive(Debug)]
struct Seen {
    arrived: bool,
    announces: usize,
}

fn config() -> Config {
    let mut c = Config::default();
    c.outbox.tick_interval_secs = 1;
    c
}

async fn scene(arm: Arm, window: Duration) -> Seen {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let (alice_dest, bob_dest) = (alice_lxmf.hash, bob_lxmf.hash);

    let db_a = tmp_db("card-a");
    let db_b = tmp_db("card-b");
    let store_a = Store::open(&db_a, None).unwrap();
    let store_b = Store::open(&db_b, None).unwrap();
    exchange_cards((&store_a, &alice), (&store_b, &bob));
    if arm == Arm::NoPairSecret {
        assert!(store_a.rendezvous_forget(&bob_dest).unwrap());
        assert!(store_b.rendezvous_forget(&alice_dest).unwrap());
    }

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "card-1".to_string(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: b"met through a card".to_vec(),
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

    let mut announces = 0usize;
    let mut arrived = false;
    let watch = async {
        loop {
            tokio::select! {
                Some(ev) = eva_rx.recv() => {
                    announces += usize::from(matches!(ev, NodeEvent::AnnounceReceived { .. }));
                }
                Some(ev) = evb_rx.recv() => match ev {
                    NodeEvent::AnnounceReceived { .. } => announces += 1,
                    NodeEvent::LxmfReceived { content, .. }
                        if content == b"met through a card" =>
                    {
                        arrived = true;
                        break;
                    }
                    _ => {}
                },
                else => break,
            }
        }
    };
    let _ = tokio::time::timeout(window, watch).await;

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(E2E_SHUTDOWN_WAIT, async {
        let _ = join_a.await;
        let _ = join_b.await;
    })
    .await;
    common::discard_scene_dirs(&[db_a, db_b]);
    Seen { arrived, announces }
}

/// AC#1: after the card exchange the text arrives with no announce heard by
/// either node; without the pair secret it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_that_met_through_cards_reach_each_other_without_an_announce() {
    let control = scene(Arm::NoPairSecret, CONTROL_WINDOW).await;
    assert!(
        !control.arrived,
        "the text arrived without the pair secret: the scene does not show \
         the pair's addresses carried it ({control:?})"
    );

    let seen = scene(Arm::Cards, DELIVERY_WINDOW).await;
    assert!(
        seen.arrived,
        "the text never arrived after the card exchange"
    );
    assert_eq!(seen.announces, 0, "an announce was heard: {seen:?}");
}
