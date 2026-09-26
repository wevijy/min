// SPDX-License-Identifier: Apache-2.0
//! TASK-148: a supervised TCP client starts even when its server is down and
//! reconnects in the background, so one dead server out of several does not
//! stop the node (decision of 2026-09-23: start on the servers that answer).

use std::time::Duration;

use min_transport::{connect_supervised, ClientEvent};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

const WINDOW: Duration = Duration::from_secs(10);

/// A loopback port nobody listens on right now.
async fn free_port() -> String {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    probe.local_addr().unwrap().to_string()
}

async fn next_event(events: &mut tokio::sync::mpsc::Receiver<ClientEvent>) -> ClientEvent {
    tokio::time::timeout(WINDOW, events.recv())
        .await
        .expect("no client event within the window")
        .expect("client events closed")
}

#[tokio::test]
async fn starts_while_the_server_is_down_and_reconnects_after_a_drop() {
    let addr = free_port().await;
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
    let addr = free_port().await;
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
