// SPDX-License-Identifier: Apache-2.0
//! `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: the tasks `serve` spawns must end with
//! their `ServerHandle`.
//!
//! A node's `stop()` ends `node_loop`, which drops its transport and with it
//! the `ServerHandle`. The accept loop learned about it only from the next
//! inbound connection (a `try_send` into the closed event channel), so with no
//! such connection the listener stayed bound and a restart on the same port
//! failed. A connected peer that only listened stayed until
//! `PEER_IDLE_TIMEOUT`, for the same reason.
//!
//! Instruments: the listening port, probed with a bind of our own (it fails
//! with `AddrInUse` while the listener lives); the alive-task count of the test
//! runtime, where `serve` spawns the accept loop and one task per peer; a
//! connected client that reads EOF. Each arm first shows that its instrument
//! sees the live server, so a green reading cannot come from a probe that sees
//! nothing.

// The printed readings are proof of execution, printed on green too.
#![allow(clippy::print_stdout)]

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use min_transport::serve;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

/// How long the server's tasks may take to end once the handle is dropped.
const END_WINDOW: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(10);

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// `true` while a listener holds `addr`: our own bind fails with `AddrInUse`.
fn port_bound(addr: SocketAddr) -> bool {
    match std::net::TcpListener::bind(addr) {
        Ok(_probe) => false,
        Err(e) if e.kind() == ErrorKind::AddrInUse => true,
        Err(e) => panic!("the port probe on {addr} failed for another reason: {e}"),
    }
}

#[tokio::test]
async fn a_dropped_handle_releases_the_listening_port() {
    let base = alive_tasks();
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr;
    let (live_bound, live_tasks) = (port_bound(addr), alive_tasks());
    assert!(
        live_bound && live_tasks == base + 1,
        "instrument void: a live server must read bound with one accept task, \
         read bound={live_bound} tasks {base} -> {live_tasks}"
    );

    // No connection comes in: this is a `stop()` on an idle listener.
    drop(server);
    let started = Instant::now();
    let released = loop {
        if !port_bound(addr) && alive_tasks() == base {
            break Some(started.elapsed());
        }
        if started.elapsed() >= END_WINDOW {
            break None;
        }
        tokio::time::sleep(POLL).await;
    };
    let (bound_now, tasks_now) = (port_bound(addr), alive_tasks());
    println!(
        "ARM listener addr={addr} base_tasks={base} live_tasks={live_tasks} \
         released_after={released:?} bound_now={bound_now} tasks_now={tasks_now}"
    );
    assert!(
        released.is_some(),
        "the accept loop outlived its ServerHandle: {addr} bound={bound_now}, \
         alive tasks {tasks_now} (base {base}) after {END_WINDOW:?}"
    );
}

#[tokio::test]
async fn a_dropped_handle_closes_its_connected_peers() {
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let mut client = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");
    let deadline = Instant::now() + END_WINDOW;
    while sender.peer_count() < 1 {
        assert!(
            Instant::now() < deadline,
            "the server never registered the peer"
        );
        tokio::time::sleep(POLL).await;
    }

    // Control: a live server keeps a silent peer open, so an EOF below can
    // only come from the dropped handle.
    let mut byte = [0u8; 1];
    let live_read = tokio::time::timeout(POLL * 10, client.read(&mut byte)).await;
    assert!(
        live_read.is_err(),
        "instrument void: the live server ended a silent peer: {live_read:?}"
    );

    drop(sender);
    drop(server);
    let started = Instant::now();
    let read = tokio::time::timeout(END_WINDOW, client.read(&mut byte)).await;
    println!(
        "ARM peer live_read={live_read:?} read_after_drop={read:?} after={:?}",
        started.elapsed()
    );
    assert!(
        matches!(read, Ok(Ok(0))),
        "a connected peer outlived the ServerHandle: read {read:?} within {END_WINDOW:?}"
    );
}
