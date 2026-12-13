// SPDX-License-Identifier: Apache-2.0
//! Does the core hold several TCP servers at once?
//!
//! Topology (full `node_loop`s, two networks that share nothing but Alice):
//!   S1 = [Server]  transport.mode=On      S2 = [Server]  transport.mode=On
//!   Bob   = [Client → S1]                 Carol = [Client → S2]
//!   Alice = [Client → S1, Client → S2]    (the multi-server client)
//!
//! Alice must reach Bob and Carol, and both must reach Alice, secure. The
//! control asserts the scene: Bob never hears Carol, so a delivery to both
//! cannot come from S1 and S2 being bridged behind Alice's back.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, connect_supervised, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

#[path = "../../min-transport/tests/support/port.rs"]
mod port;

const WINDOW: Duration = Duration::from_secs(30);

struct Peer {
    dest: [u8; ADDRESS_LEN],
    events: mpsc::Receiver<NodeEvent>,
    commands: mpsc::Sender<NodeCommand>,
}

/// TASK-626, class "announce": the control's instrument is the announce —
/// Bob never hearing Carol is what shows S1 and S2 are not bridged — so the
/// scene's nodes still meet by announce.
fn config(relay: bool) -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

fn spawn_node(name: &str, ifaces: Vec<Iface>, relay: bool, cancel: &CancellationToken) -> Peer {
    let me = PrivateIdentity::generate();
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let (ev_tx, events) = mpsc::channel::<NodeEvent>(512);
    let (commands, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let dest = lxmf.hash;
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db(name), None).unwrap(),
        seconds: 0,
        config: config(relay),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    tokio::spawn(async move { node_loop(MultiTransport::new(ifaces), ctx).await });
    Peer {
        dest,
        events,
        commands,
    }
}

async fn send(from: &Peer, to: [u8; ADDRESS_LEN], id: &str, body: &[u8]) {
    from.commands
        .send(NodeCommand::SendLxmf {
            send_id: id.to_string(),
            recipient_hash: to,
            title: Vec::new(),
            content: body.to_vec(),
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
}

/// Waits for an announce of `dest`; `false` when the window closes first.
async fn hears(peer: &mut Peer, dest: [u8; ADDRESS_LEN], window: Duration) -> bool {
    tokio::time::timeout(window, async {
        loop {
            match peer.events.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == dest => return,
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await
    .is_ok()
}

/// Waits until every body in `bodies` arrives, in any order; returns each
/// body's `verified` flag, `None` for a body that missed the window.
async fn receives_all(peer: &mut Peer, bodies: &[&[u8]]) -> Vec<Option<bool>> {
    let mut got: Vec<Option<bool>> = vec![None; bodies.len()];
    let _ = tokio::time::timeout(WINDOW, async {
        while got.iter().any(Option::is_none) {
            match peer.events.recv().await {
                Some(NodeEvent::LxmfReceived {
                    content, verified, ..
                }) => {
                    if let Some(i) = bodies.iter().position(|b| *b == content.as_slice()) {
                        got[i] = Some(verified);
                    }
                }
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await;
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_client_on_two_servers_talks_to_people_on_each() {
    let cancel = CancellationToken::new();
    let s1 = serve("127.0.0.1:0", None).await.expect("S1 bind");
    let s2 = serve("127.0.0.1:0", None).await.expect("S2 bind");
    let (a1, a2) = (s1.local_addr.to_string(), s2.local_addr.to_string());
    let _s1 = spawn_node("s1", vec![Iface::Server(s1)], true, &cancel);
    let _s2 = spawn_node("s2", vec![Iface::Server(s2)], true, &cancel);

    let bob_link = connect_persistent(&a1, None).await.expect("Bob → S1");
    let carol_link = connect_persistent(&a2, None).await.expect("Carol → S2");
    let alice_s1 = connect_persistent(&a1, None).await.expect("Alice → S1");
    let alice_s2 = connect_persistent(&a2, None).await.expect("Alice → S2");
    let mut bob = spawn_node("bob", vec![Iface::Client(bob_link)], false, &cancel);
    let mut carol = spawn_node("carol", vec![Iface::Client(carol_link)], false, &cancel);
    let mut alice = spawn_node(
        "alice",
        vec![Iface::Client(alice_s1), Iface::Client(alice_s2)],
        false,
        &cancel,
    );

    assert!(
        hears(&mut alice, bob.dest, WINDOW).await,
        "Alice hears Bob via S1"
    );
    assert!(
        hears(&mut alice, carol.dest, WINDOW).await,
        "Alice hears Carol via S2"
    );
    assert!(hears(&mut bob, alice.dest, WINDOW).await, "Bob hears Alice");
    assert!(
        hears(&mut carol, alice.dest, WINDOW).await,
        "Carol hears Alice"
    );

    send(&alice, bob.dest, "a-b", b"alice to bob over s1").await;
    send(&alice, carol.dest, "a-c", b"alice to carol over s2").await;
    assert_eq!(
        receives_all(&mut bob, &[b"alice to bob over s1"]).await,
        [Some(true)]
    );
    assert_eq!(
        receives_all(&mut carol, &[b"alice to carol over s2"]).await,
        [Some(true)]
    );

    send(&bob, alice.dest, "b-a", b"bob to alice").await;
    send(&carol, alice.dest, "c-a", b"carol to alice").await;
    assert_eq!(
        receives_all(&mut alice, &[b"bob to alice", b"carol to alice"]).await,
        [Some(true), Some(true)]
    );

    // Control: the two networks stay apart, Alice does not bridge them.
    assert!(
        !hears(&mut bob, carol.dest, Duration::from_secs(5)).await,
        "Bob must not hear Carol: S1 and S2 are separate networks"
    );

    cancel.cancel();
}

/// Decision of 2026-09-23: start on the servers that answer and reconnect to
/// the rest in the background. S2 is down when Alice starts; she talks to Bob
/// over S1 at once and reaches Carol once S2 comes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_dead_server_does_not_stop_the_others_and_joins_when_it_comes_up() {
    let cancel = CancellationToken::new();
    let s1 = serve("127.0.0.1:0", None).await.expect("S1 bind");
    let a1 = s1.local_addr.to_string();
    // S2 binds late on this port: below the ephemeral range no one else's
    // `bind(0)` or `connect` takes it meanwhile (TASK-725).
    let a2 = port::free_addr();
    let _s1 = spawn_node("s1-late", vec![Iface::Server(s1)], true, &cancel);

    let bob_link = connect_persistent(&a1, None).await.expect("Bob → S1");
    let mut bob = spawn_node("bob-late", vec![Iface::Client(bob_link)], false, &cancel);
    let alice_s1 = connect_supervised(&a1, None).await.expect("Alice → S1");
    let alice_s2 = connect_supervised(&a2, None)
        .await
        .expect("a dead S2 must not fail Alice's start");
    let mut alice = spawn_node(
        "alice-late",
        vec![Iface::Client(alice_s1), Iface::Client(alice_s2)],
        false,
        &cancel,
    );

    assert!(
        hears(&mut alice, bob.dest, WINDOW).await,
        "Alice hears Bob via S1"
    );
    assert!(hears(&mut bob, alice.dest, WINDOW).await, "Bob hears Alice");
    send(&alice, bob.dest, "a-b", b"alice to bob while s2 is down").await;
    assert_eq!(
        receives_all(&mut bob, &[b"alice to bob while s2 is down"]).await,
        [Some(true)]
    );

    // S2 comes up on the address Alice keeps retrying.
    let s2 = serve(&a2, None).await.expect("S2 bind late");
    let _s2 = spawn_node("s2-late", vec![Iface::Server(s2)], true, &cancel);
    let carol_link = connect_persistent(&a2, None).await.expect("Carol → S2");
    let mut carol = spawn_node(
        "carol-late",
        vec![Iface::Client(carol_link)],
        false,
        &cancel,
    );

    assert!(
        hears(&mut alice, carol.dest, WINDOW).await,
        "Alice hears Carol once S2 is up"
    );
    assert!(
        hears(&mut carol, alice.dest, WINDOW).await,
        "Carol hears Alice"
    );
    send(
        &alice,
        carol.dest,
        "a-c",
        b"alice to carol after s2 came up",
    )
    .await;
    assert_eq!(
        receives_all(&mut carol, &[b"alice to carol after s2 came up"]).await,
        [Some(true)]
    );

    cancel.cancel();
}
