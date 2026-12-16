// SPDX-License-Identifier: Apache-2.0
//! A supervised TCP client starts even when its server is down and
//! reconnects in the background, so one dead server out of several does not
//! stop the node (decision of 2026-09-23: start on the servers that answer).

use std::time::Duration;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use min_transport::tcp_client::connect_budget::MAX_CONNECTS_PER_WINDOW;
use min_transport::{connect_supervised, connect_supervised_profiles, ClientEvent, ClientProfile};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

const WINDOW: Duration = Duration::from_secs(10);

#[path = "support/port.rs"]
mod port;

async fn next_event(events: &mut tokio::sync::mpsc::Receiver<ClientEvent>) -> ClientEvent {
    tokio::time::timeout(WINDOW, events.recv())
        .await
        .expect("no client event within the window")
        .expect("client events closed")
}

#[tokio::test]
async fn starts_while_the_server_is_down_and_reconnects_after_a_drop() {
    let addr = port::free_addr();
    let mut client = connect_supervised(&addr, None)
        .await
        .expect("a dead server must not fail the start");

    // The server comes up after the client: the client finds it by itself.
    let listener = TcpListener::bind(&addr).await.unwrap();
    let (mut first, _) = tokio::time::timeout(WINDOW, listener.accept())
        .await
        .expect("client must retry until the server is up")
        .unwrap();
    assert!(matches!(
        next_event(&mut client.events).await,
        ClientEvent::Connected { .. }
    ));

    // Frames flow on the live connection.
    client.sender().send(b"hello".to_vec()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WINDOW, first.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "server must receive the framed bytes");

    // The server drops the connection: the client reports it and comes back.
    drop(first);
    assert!(matches!(
        next_event(&mut client.events).await,
        ClientEvent::Disconnected { .. }
    ));
    let (_second, _) = tokio::time::timeout(WINDOW, listener.accept())
        .await
        .expect("client must reconnect after the server dropped it")
        .unwrap();
    assert!(matches!(
        next_event(&mut client.events).await,
        ClientEvent::Connected { .. }
    ));
}

#[tokio::test]
async fn frames_sent_while_down_are_dropped_and_counted() {
    let addr = port::free_addr();
    let client = connect_supervised(&addr, None).await.unwrap();
    let sender = client.sender();
    assert!(sender.try_send(b"stale".to_vec()));
    tokio::time::timeout(WINDOW, async {
        while sender.dropped_frames() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a frame queued while the server is down must be dropped and counted");
}

/// TASK-778 AC#2: a node that takes the connection and drops it at once —
/// what a TSPU reset after the ClientHello looks like — gets no more than
/// the connects the window allows. The doubling pause alone reconnects at
/// 0, 0.5, 1.5, 3.5 and 7.5 s: five TLS handshakes in eight seconds, past
/// the ">3 TLS in 60 s" freeze (`plans/net-rendezvous.md` §3.11.1).
#[tokio::test]
async fn a_node_that_drops_at_once_gets_no_burst_of_connects() {
    let (addr, accepted) = dropping_node().await;
    let mut client = connect_supervised(&addr, None).await.unwrap();
    tokio::spawn(async move { while client.events.recv().await.is_some() {} });
    tokio::time::sleep(Duration::from_secs(8)).await;
    let connects = accepted.load(Ordering::Relaxed);
    assert!(
        connects <= MAX_CONNECTS_PER_WINDOW,
        "{connects} connects to one node in 8 s, the window allows {MAX_CONNECTS_PER_WINDOW}"
    );
}

/// A node at `addr` that takes each connection and drops it at once; the
/// count of connections it took.
async fn dropping_node() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    (addr, accepted)
}

fn plain(addr: &str) -> ClientProfile {
    ClientProfile {
        addr: addr.to_owned(),
        obfs: None,
    }
}

/// TASK-776 AC#3 at the transport: the first road is blocked — the node's
/// address resets every connection, as a TSPU does after the ClientHello —
/// and the second road carries the traffic. The node is reported under the
/// first road's address, and the handle names the second as working.
#[tokio::test]
async fn a_blocked_first_profile_falls_through_to_the_second() {
    let (blocked, tried) = dropping_node().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap().to_string();
    let mut client =
        connect_supervised_profiles(vec![plain(&blocked), plain(&open)], &[], None, None)
            .await
            .unwrap();
    assert_eq!(client.peer_addr().to_string(), blocked);

    let (mut stream, _) = tokio::time::timeout(WINDOW, listener.accept())
        .await
        .expect("the second road must be tried after the first fails")
        .unwrap();
    loop {
        if let ClientEvent::Connected { peer_addr } = next_event(&mut client.events).await {
            if client.working_profile().get() == Some(1) {
                assert_eq!(peer_addr.to_string(), blocked, "one name for the node");
                break;
            }
        }
    }
    client
        .sender()
        .send(b"over the second road".to_vec())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(WINDOW, stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "the frame must arrive over the working road");
    assert_eq!(tried.load(Ordering::Relaxed), 1, "the blocked road once");
}

/// TASK-776 AC#2: the road that worked on this network is tried first; the
/// others are not touched while it holds.
#[tokio::test]
async fn the_remembered_profile_is_tried_first() {
    let (first_in_link, tried) = dropping_node().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remembered = listener.local_addr().unwrap().to_string();
    let _client = connect_supervised_profiles(
        vec![plain(&first_in_link), plain(&remembered)],
        &[1],
        None,
        None,
    )
    .await
    .unwrap();
    let _held = tokio::time::timeout(WINDOW, listener.accept())
        .await
        .expect("the remembered road first")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        tried.load(Ordering::Relaxed),
        0,
        "a road that holds leaves the others alone"
    );
}
