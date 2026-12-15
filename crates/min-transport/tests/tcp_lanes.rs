// SPDX-License-Identifier: Apache-2.0
//! TASK-737: over a real socket, a text overtakes the file parts queued for
//! the same peer, on both ends of a TCP link.
//!
//! The peer does not read until both are queued, so the parts stack up:
//! the socket takes what fits its buffers (the unsent part bounded by
//! `TCP_NOTSENT_LOWAT`), the rest waits in the handle's queue. Then the
//! text goes in, and the peer reads everything. Without the lanes the text
//! is the last frame; with them it comes right after what the socket had
//! already taken.

#![allow(clippy::print_stdout)]

use std::net::SocketAddr;
use std::time::Duration;

use min_packet::hdlc::FLAG;
use min_transport::{connect_persistent, serve, Lane, Transport, TransportAddr, TransportEvent};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

/// File parts queued ahead of the text: some 1.2 MB, past any socket
/// buffer a loopback grants a peer that does not read.
const PARTS: usize = 300;
/// A part at the TCP Link MTU, less the frame's header room.
const PART_LEN: usize = 4_000;
/// Fill bytes that HDLC leaves as they are.
const PART_FILL: u8 = 0xB0;
const TEXT_FILL: u8 = 0x1A;
/// How long the writer gets to fill the socket before the text goes in.
const SETTLE: Duration = Duration::from_millis(300);

/// Read `stream` until `frames` HDLC frames have come; the index of the
/// first frame of `TEXT_FILL`, and the frames read.
async fn text_index(stream: &mut TcpStream, frames: usize) -> (Option<usize>, usize) {
    let mut seen = Vec::new();
    let mut current = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    while seen.len() < frames {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("the frames keep coming")
            .expect("read");
        assert!(n > 0, "the writer closed after {} frames", seen.len());
        for &b in &buf[..n] {
            if b == FLAG {
                if let Some(&first) = current.first() {
                    seen.push(first);
                }
                current.clear();
            } else {
                current.push(b);
            }
        }
    }
    (seen.iter().position(|b| *b == TEXT_FILL), seen.len())
}

/// Queue the parts and, once the writer has filled the socket, the text.
async fn queue_parts_then_text<T: Transport>(transport: &T, to: TransportAddr) {
    for _ in 0..PARTS {
        transport
            .try_send_to_lane(to, vec![PART_FILL; PART_LEN], Lane::Bulk)
            .await
            .expect("room for the part");
    }
    tokio::time::sleep(SETTLE).await;
    transport
        .try_send_to_lane(to, vec![TEXT_FILL; 64], Lane::Interactive)
        .await
        .expect("room for the text");
}

/// Registered before the run: the text comes before the first half of the
/// parts; without the lanes it is frame `PARTS`, the last.
fn assert_overtook(index: Option<usize>, read: usize, end: &str) {
    let index = index.unwrap_or_else(|| panic!("{end}: the text never came in {read} frames"));
    println!("{end}: the text is frame {index} of {read}");
    assert!(
        index < PARTS / 2,
        "{end}: the text is frame {index} of {read}: it waited behind the parts"
    );
}

/// The client's queue to its server.
#[tokio::test]
async fn a_text_overtakes_queued_parts_from_a_tcp_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = connect_persistent(&addr.to_string(), None)
        .await
        .expect("connect");
    let (mut server_side, _) = listener.accept().await.expect("accept");
    queue_parts_then_text(&client, TransportAddr::Tcp(addr)).await;
    let (index, read) = text_index(&mut server_side, PARTS + 1).await;
    assert_overtook(index, read, "client");
}

/// The server's queue to a connected peer.
#[tokio::test]
async fn a_text_overtakes_queued_parts_from_a_tcp_server() {
    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let mut peer = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");
    let me: SocketAddr = peer.local_addr().expect("addr");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), Transport::recv(&mut server))
            .await
            .expect("the server tells of the peer")
        {
            Some(TransportEvent::PeerConnected(TransportAddr::Tcp(a))) if a == me => break,
            Some(_) => {}
            None => panic!("the server ended"),
        }
    }
    queue_parts_then_text(&server, TransportAddr::Tcp(me)).await;
    let (index, read) = text_index(&mut peer, PARTS + 1).await;
    assert_overtook(index, read, "server");
}
