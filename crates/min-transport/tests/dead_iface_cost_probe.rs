// SPDX-License-Identifier: Apache-2.0
//! `F12-stale-socket-cleanup` — measurement before code: what does a dead
//! interface cost `MultiTransport::broadcast`?
//!
//! `join_sum` (`multi.rs`) already keeps a stalled interface from holding the
//! fan-out, and its doc calls a per-socket dead-marker "an optimisation, not
//! correctness". This probe prices that optimisation. Arm A fans out to one
//! live TCP server with one reading peer; arm B adds a supervised TCP client
//! whose server is down, the shape production takes once a client holds
//! several servers. Blocks of the
//! two arms alternate so machine drift lands on both.
//!
//! Pre-registered reading: the cost is visible if B − A is at least 5 µs per
//! broadcast AND at least 10 % of A — then a dead-marker is written with a
//! counterfactual arm; otherwise the line closes on this measurement.
//!
//! Proof of execution: the dead interface's `dropped_frames` must count the
//! frames arm B offered it, and the live server must reach its peer in both
//! arms without a single drop — a zero delta from an arm that never touched the dead socket would
//! read as "free".
//!
//! # Measured 2026-09-26 (this machine, `--release`, 80 blocks x 256 per arm)
//!
//! | run | arm A (live only) | arm B (+ dead) | B − A |
//! |---|---|---|---|
//! | 1 | 375 ns | 1217 ns | 841 ns |
//! | 2 | 370 ns | 1202 ns | 831 ns |
//! | 3 | 375 ns | 1203 ns | 828 ns |
//! | 4 | 370 ns | 1245 ns | 875 ns |
//!
//! Relative cost is large (≈ 2.2x A) but absolute is under 1 µs per
//! broadcast, below the pre-registered 5 µs: not visible, no dead-marker. A
//! dead interface costs one `try_send` into a queue its supervisor drains
//! during backoff. The live peer dropped 0 frames and the dead one dropped
//! every frame offered, in every run.
//!
//! `#[ignore]`: a timing run does not belong in the gate.
//! `cargo test -p min-transport --release --test dead_iface_cost_probe -- --ignored --nocapture`

#![allow(clippy::print_stderr)]

use std::time::{Duration, Instant};

use min_transport::{connect_supervised, serve, Iface, MultiTransport, Transport};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

const BLOCKS: usize = 80;
/// Below the 512-frame per-peer queue, so the live peer never drops: a
/// dropped frame is cheaper than a queued one and would flatter the arm.
const BLOCK_LEN: usize = 256;
/// Between blocks the reader drains the live queue.
const DRAIN_PAUSE: Duration = Duration::from_millis(20);
const FRAME_LEN: usize = 500;
/// Time for the reader to be accepted and the supervised client to fail its
/// first connect, so both arms measure the steady state.
const SETTLE: Duration = Duration::from_millis(300);

/// A live server with one peer that drains everything it is sent.
async fn live_server() -> (Iface, tokio::task::JoinHandle<()>) {
    let server = serve("127.0.0.1:0", None).await.unwrap();
    let mut reader = TcpStream::connect(server.local_addr).await.unwrap();
    let drain = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while matches!(reader.read(&mut buf).await, Ok(n) if n > 0) {}
    });
    (Iface::Server(server), drain)
}

/// A port nobody listens on: bound, read, released.
async fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    addr
}

/// Mean nanoseconds per broadcast over one block.
async fn run_block(multi: &MultiTransport, frame: &[u8]) -> f64 {
    tokio::time::sleep(DRAIN_PAUSE).await;
    let start = Instant::now();
    for _ in 0..BLOCK_LEN {
        multi.broadcast(frame.to_vec()).await;
    }
    start.elapsed().as_nanos() as f64 / BLOCK_LEN as f64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn dead_iface_cost_in_broadcast_fanout() {
    let (live_a, drain_a) = live_server().await;
    let arm_a = MultiTransport::new(vec![live_a]);

    let (live_b, drain_b) = live_server().await;
    let dead = connect_supervised(&closed_port().await, None)
        .await
        .unwrap();
    let arm_b = MultiTransport::new(vec![live_b, Iface::Client(dead)]);
    tokio::time::sleep(SETTLE).await;

    let frame = vec![0x5au8; FRAME_LEN];
    let (mut ns_a, mut ns_b) = (Vec::new(), Vec::new());
    for _ in 0..BLOCKS {
        ns_a.push(run_block(&arm_a, &frame).await);
        ns_b.push(run_block(&arm_b, &frame).await);
    }
    // Every frame queued to the live peer is a delivery attempt; the
    // per-interface drop counters below prove none of them was dropped.
    let delivered_a = arm_a.broadcast(frame.clone()).await;
    let delivered_b = arm_b.broadcast(frame.clone()).await;

    // The blocks plus the one broadcast that counted deliveries.
    let offered = (BLOCKS * BLOCK_LEN) as u64 + 1;
    let live_drops = [
        arm_a.dropped_frames_per_iface()[0],
        arm_b.dropped_frames_per_iface()[0],
    ];
    tokio::time::sleep(DRAIN_PAUSE).await;
    let dead_drops = arm_b.dropped_frames_per_iface()[1];
    let median = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let (med_a, med_b) = (median(&mut ns_a), median(&mut ns_b));
    let delta = med_b - med_a;
    eprintln!(
        "dead-iface probe: {BLOCKS}x{BLOCK_LEN} broadcasts of {FRAME_LEN} B per arm\n\
         arm A (live only): median {med_a:.0} ns/broadcast, live drops {}\n\
         arm B (+ dead):    median {med_b:.0} ns/broadcast, live drops {}\n\
         delta B-A: {delta:.0} ns ({:.1} % of A); dead iface dropped {dead_drops} of {offered}",
        live_drops[0],
        live_drops[1],
        100.0 * delta / med_a
    );

    assert_eq!(delivered_a, 1, "arm A's live server has its peer");
    assert_eq!(
        delivered_b, 2,
        "arm B: live peer plus the dead client's queue"
    );
    assert_eq!(
        live_drops,
        [0, 0],
        "the live peer took every frame in both arms"
    );
    assert_eq!(
        dead_drops, offered,
        "every frame of arm B reached the dead socket's queue and was dropped"
    );

    drain_a.abort();
    drain_b.abort();
}
