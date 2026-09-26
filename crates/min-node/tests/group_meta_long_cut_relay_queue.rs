// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-LONG-CUT-VS-OUTBOUND-QUEUE` (TASK-152): does a long group-meta
//! cut overflow a relay's per-peer TCP queue?
//!
//! A relay floods every SINGLE Data frame to all its peers but the sender
//! (`node.rs`, `broadcast_except` → `try_send`): a full queue drops the
//! frame, and nobody retries. So every receiver's queue carries the frames
//! of every target, not just its own, and whether it overflows depends on
//! the ratio of the relay's in-rate to that receiver's drain rate, not on
//! the cut alone.
//!
//! Scene: a real `node_loop` hub with `transport = on`; a raw originator
//! writes `TARGETS × PARTS` Data frames of the originator budget
//! (`mtu::ORIGINATOR_WIRE_MAX`) to it as fast as TCP takes them; raw
//! receivers count the frames the hub floods to them.
//!
//! - Fast arm: every receiver reads at loopback speed.
//! - Slow arm: one receiver has a 4 KiB receive buffer and reads 1 KiB per
//!   5 ms, like a phone behind a slow downlink.
//! - Stalled arm: the same receiver reads nothing for 10 s first.
//! - Stalled ×4: four times the burst to the stalled receiver — the red
//!   control, proving the instrument can see a loss at all.
//!
//! Proof of execution: the fast receivers see every frame in every arm, so
//! the burst reached the hub and was flooded. The last receiver's shortfall
//! is then frames the hub dropped.
//!
//! Measured 2026-09-26, three runs: 0 lost of 2631 in the first three arms;
//! stalled ×4 lost 6451–6460 of 10524, so a stalled receiver absorbs about
//! 4070 frames (≈ 2 MB), of which the queue holds 512 and the loopback
//! kernel buffers the rest. On a slow real link the kernel share is smaller;
//! this scene does not measure it.
//!
//! Run: `cargo test -p min-node --test group_meta_long_cut_relay_queue -- --ignored --nocapture`.

#![allow(clippy::print_stdout)]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_packet::{hdlc, mtu, DataPacket};
use min_store::Store;
use min_transport::{serve, try_parse_packet, Iface, IncomingPacket, MultiTransport};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Parts of the add burst on both carried caps (TASK-142).
const PARTS: usize = 877;
/// Targets of one add: each gets its own cut, and the hub floods all of
/// them to every receiver.
const TARGETS: usize = 3;
/// Receivers connected to the hub.
const RECEIVERS: usize = 3;
/// A receiver is done once nothing arrives for this long.
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
struct Throttle {
    recv_buffer: u32,
    chunk: usize,
    pause: Duration,
    /// Reads nothing for this long first, as a receiver whose downlink
    /// stalls through the whole burst.
    stall: Duration,
}

/// Counts distinct target frames flooded to this receiver.
async fn receive(
    stream: TcpStream,
    targets: HashSet<[u8; ADDRESS_LEN]>,
    throttle: Option<Throttle>,
) -> usize {
    let mut stream = stream;
    let mut seen = HashSet::new();
    let mut rx_buf = Vec::new();
    let chunk = throttle.map_or(64 * 1024, |t| t.chunk);
    let mut buf = vec![0u8; chunk];
    if let Some(t) = throttle {
        tokio::time::sleep(t.stall).await;
    }
    let started = Instant::now();
    loop {
        if started.elapsed() > DEADLINE {
            break;
        }
        let n = match tokio::time::timeout(QUIET, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => n,
        };
        rx_buf.extend_from_slice(&buf[..n]);
        for escaped in hdlc::drain_hdlc_frames(&mut rx_buf) {
            // Drained frames are still escaped: a 0x7D/0x7E byte in an
            // address would shift the parse and hide a whole target.
            let Ok(frame) = hdlc::hdlc_decode_frame(&escaped) else {
                continue;
            };
            if let Some(IncomingPacket::Data(d)) = try_parse_packet(&frame) {
                if let Some(dest) = d.target.as_single() {
                    if targets.contains(dest) {
                        seen.insert(d.encrypted_token.clone());
                    }
                }
            }
        }
        if let Some(t) = throttle {
            tokio::time::sleep(t.pause).await;
        }
    }
    seen.len()
}

async fn connect_receiver(addr: std::net::SocketAddr, throttle: Option<Throttle>) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    if let Some(t) = throttle {
        socket
            .set_recv_buffer_size(t.recv_buffer)
            .expect("SO_RCVBUF");
    }
    socket.connect(addr).await.expect("connect receiver")
}

fn frame(dest: [u8; ADDRESS_LEN]) -> Vec<u8> {
    let mut token = vec![0u8; mtu::ORIGINATOR_WIRE_MAX - mtu::HEADER_MINSIZE_SINGLE];
    rand::thread_rng().fill_bytes(&mut token);
    let wire = DataPacket::new(dest, token, min_packet::CONTEXT_NONE).to_bytes();
    assert_eq!(wire.len(), mtu::ORIGINATOR_WIRE_MAX);
    hdlc::hdlc_encode(&wire)
}

/// Runs one arm; returns frames seen per receiver, out of `TARGETS × PARTS`.
async fn run_arm(name: &str, target_count: usize, slow: Option<Throttle>) -> Vec<usize> {
    let server = serve("127.0.0.1:0", None).await.expect("serve");
    let addr = server.local_addr;
    let hub = PrivateIdentity::generate();
    let hub_lxmf = Destination::single_input(&hub.public(), "lxmf", &["delivery"]).unwrap();
    let mut config = Config::default();
    config.transport.mode = TransportMode::On;
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(4096);
    let (_cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(4);
    let cancel = CancellationToken::new();
    let db = tmp_db("long-cut-hub");
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "hub".into(),
        me: hub,
        my_lxmf_dest: hub_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let node = tokio::spawn(node_loop(
        MultiTransport::new(vec![Iface::Server(server)]),
        ctx,
    ));
    tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });

    let targets: Vec<[u8; ADDRESS_LEN]> = (0..target_count)
        .map(|_| {
            let mut dest = [0u8; ADDRESS_LEN];
            rand::thread_rng().fill_bytes(&mut dest);
            dest
        })
        .collect();
    let target_set: HashSet<_> = targets.iter().copied().collect();

    let mut receivers = Vec::new();
    for i in 0..RECEIVERS {
        let throttle = if i + 1 == RECEIVERS { slow } else { None };
        let stream = connect_receiver(addr, throttle).await;
        let set = target_set.clone();
        receivers.push(tokio::spawn(receive(stream, set, throttle)));
    }
    let mut originator = TcpStream::connect(addr).await.expect("connect originator");
    // Let the hub register every peer before the burst.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let started = Instant::now();
    for dest in &targets {
        for _ in 0..PARTS {
            originator.write_all(&frame(*dest)).await.expect("write");
        }
    }
    let written = started.elapsed();

    let mut seen = Vec::new();
    for r in receivers {
        seen.push(r.await.expect("receiver"));
    }
    println!(
        "arm={name} burst={} frames written in {:?}; seen per receiver: {:?}",
        target_count * PARTS,
        written,
        seen,
    );
    cancel.cancel();
    let _ = node.await;
    common::discard_scene_dirs(&[db]);
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement arm, run by hand"]
async fn long_cut_through_a_relay_fast_and_slow_receivers() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let slow = Throttle {
        recv_buffer: 4096,
        chunk: 1024,
        pause: Duration::from_millis(5),
        stall: Duration::ZERO,
    };
    let stalled = Throttle {
        stall: Duration::from_secs(10),
        ..slow
    };
    // The last arm is the red control: four times the burst to a stalled
    // receiver outruns the queue plus the loopback kernel buffers, so the
    // instrument can see a loss at all.
    let arms = [
        ("fast", TARGETS, None, false),
        ("slow", TARGETS, Some(slow), false),
        ("stalled", TARGETS, Some(stalled), false),
        ("stalled-x4", 4 * TARGETS, Some(stalled), true),
    ];
    for (name, target_count, throttle, loses) in arms {
        let total = target_count * PARTS;
        let seen = run_arm(name, target_count, throttle).await;
        for (i, n) in seen.iter().enumerate().take(RECEIVERS - 1) {
            assert_eq!(*n, total, "{name}: fast receiver {i} saw the whole burst");
        }
        let lost = total - seen[RECEIVERS - 1];
        println!("{name}: last receiver lost {lost} of {total}");
        assert_eq!(lost > 0, loses, "{name}: last receiver lost {lost}");
    }
}
