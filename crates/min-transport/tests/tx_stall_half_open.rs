// SPDX-License-Identifier: Apache-2.0
//! `F12-TX-STALL-UNBOUNDED-AWAIT` gate: a broadcast has no right to stall
//! forever because of one peer that has stopped reading.
//!
//! Mechanism (before the fix): `handle_client` drains `out_rx` and writes to the socket
//! `write_all`. A peer that accepted the connection and does not read closes the
//! TCP window ⇒ `write_all` stalls ⇒ `out_rx` stops draining ⇒
//! the bounded `mpsc(OUTBOUND_CAPACITY)` fills up ⇒ `Transport::broadcast`
//! in `TcpClientHandle` went into `outbound.send().await` without a timeout.
//! Higher up the stack `MultiTransport::broadcast` waits for ALL ifaces to be ready,
//! so one such peer hung any broadcast of the node as a whole.
//!
//! `tcp_server` solves the same case with `try_send` + drop — here we check
//! that the client half behaves the same way.

use std::time::Duration;

use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::net::TcpListener;

/// Large packets — so that the loopback socket buffers (tcp_wmem+tcp_rmem,
/// a few MiB in total) fill up in hundreds of iterations, not hundreds of thousands.
const JAM_PACKET: usize = 128 * 1024;
/// A budget with margin over the sum of the Linux buffer maxima + the queue itself.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: it was 512 with a queue of 64
/// frames. The queue grew to 512 (one segmented message — up to 255
/// frames, and a drop of any one buries it whole), and 512 rounds stopped
/// overflowing it: the scene reported `dropped == 0`, that is, the condition was not
/// reproduced at all. The test's discriminator was already in place and turned red —
/// hence the doubling here, rather than "tuning it to green".
const JAM_ROUNDS: usize = 1024;
/// No `broadcast` has the right to stand longer than this: it has
/// best-effort semantics, and it is called directly from `node_loop`.
const BROADCAST_BUDGET: Duration = Duration::from_secs(3);

/// A peer that accepted the connection and NEVER reads. The `TcpStream`
/// is kept alive, no RST is sent — exactly half-open by data.
async fn spawn_deaf_peer() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // Not a single read: the window closes, the writer stalls.
        std::future::pending::<()>().await;
        drop(stream);
    });
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_broadcast_never_blocks_on_deaf_peer() {
    let (addr, peer) = spawn_deaf_peer().await;
    let client = connect_persistent(&addr, None).await.unwrap();

    let payload = vec![0u8; JAM_PACKET];
    let mut dropped = 0usize;
    for round in 0..JAM_ROUNDS {
        let res = tokio::time::timeout(
            BROADCAST_BUDGET,
            Transport::broadcast(&client, payload.clone()),
        )
        .await;
        let sent = res.unwrap_or_else(|_| {
            panic!("broadcast hung on round {round}: outbound queue full, and send has no timeout")
        });
        if sent == 0 {
            dropped += 1;
        }
    }

    // Discriminator: a green test without a single drop would mean that the queue
    // never filled up, that is, there was nothing to check.
    assert!(
        dropped > 0,
        "the queue never overflowed — the scene did not reproduce the condition \
         (increase JAM_ROUNDS/JAM_PACKET)"
    );

    // `F12-BROADCAST-DROP-UNCOUNTED`: the loss must be NAMED, not only
    // inferred from a reduced number of successful sends. "Sent to zero
    // peers" and "no peers" looked the same before this, that is, zero read
    // as "there were no losses".
    assert_eq!(
        Transport::dropped_frames(&client),
        dropped as u64,
        "the counter must name exactly the frames that broadcast could not \
         enqueue"
    );

    peer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_fanout_survives_one_deaf_iface() {
    // A live iface: a real TCP server (no peers — the broadcast will return 0,
    // but the future must resolve).
    let server = serve("127.0.0.1:0", None).await.unwrap();
    let (addr, peer) = spawn_deaf_peer().await;
    let client = connect_persistent(&addr, None).await.unwrap();

    let multi = MultiTransport::new(vec![Iface::Server(server), Iface::Client(client)]);

    let payload = vec![0u8; JAM_PACKET];
    for round in 0..JAM_ROUNDS {
        tokio::time::timeout(BROADCAST_BUDGET, multi.broadcast(payload.clone()))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "MultiTransport::broadcast hung on round {round}: one deaf iface \
                        holds the fan-out join sum, that is, all outgoing traffic of the node"
                )
            });
    }

    // `F12-BROADCAST-DROP-UNCOUNTED`: the breakdown, not only the sum. On a node with
    // several interfaces "how many were lost" does not answer "which link
    // is choking", and the cure for an overloaded TCP peer and for BLE is different.
    let per_iface = multi.dropped_frames_per_iface();
    assert_eq!(per_iface.len(), 2, "the breakdown must be per interface");
    assert_eq!(
        per_iface[0], 0,
        "a server without peers has nothing to drop — otherwise the counter counts the wrong thing"
    );
    assert!(
        per_iface[1] > 0,
        "the deaf iface must be NAMED as the source of loss, not dissolved in the sum"
    );
    assert_eq!(
        Transport::dropped_frames(&multi),
        per_iface.iter().sum::<u64>(),
        "the sum must match the breakdown"
    );

    peer.abort();
}
