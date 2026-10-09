// SPDX-License-Identifier: Apache-2.0
//! `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT` — both halves of the line.
//!
//! The measurement that opened the line: 3000 attempts → 3000 established, **0
//! refusals**; after 7.5 s of idleness all 3000 are held, RSS 3.9 → 48 MB.
//! The first half is the cap on concurrent connections, the second is the timeout
//! of idleness in `handle_peer`.
//!
//! Both arms assert that the path was EXECUTED, not that it "did not fail": for the cap
//! the observables are the refusal counter and the number of entries in the peer map, for idleness
//! —
//! the `PeerDisconnected` event and the virtual time over which it occurred.

use std::time::Duration;

use min_transport::{serve, ServerEvent, MAX_TCP_PEERS, PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT};
use tokio::net::TcpStream;

/// How long we wait for the accept loop to digest a batch of connections. Not a sleep, but
/// a cap on the wait for convergence: a fixed sleep turns a slow machine
/// into a flaky one.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(10);

/// First half: connections beyond the cap are refused, and the refusal is counted.
///
/// A control inside the same arm — exactly `MAX_TCP_PEERS` entries in the map: without
/// it, "there are refusals" would be indistinguishable from "the server rejected everyone".
#[tokio::test]
async fn the_listener_refuses_connections_above_the_cap() {
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    let extra = 4usize;
    let mut held = Vec::with_capacity(MAX_TCP_PEERS + extra);
    for i in 0..(MAX_TCP_PEERS + extra) {
        held.push(
            TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("connection #{i} failed to establish: {e}")),
        );
    }
    assert_eq!(
        held.len(),
        MAX_TCP_PEERS + extra,
        "examined counter: this many connections were actually established"
    );

    // Wait for the refusal counter to CONVERGE, rather than sleeping at random.
    let deadline = tokio::time::Instant::now() + CONVERGENCE_DEADLINE;
    while sender.refused_connections() < extra as u64 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "within {CONVERGENCE_DEADLINE:?} refusals {} of {extra}, {} peers in the map — \
             the ceiling did not trigger",
            sender.refused_connections(),
            sender.peer_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        sender.peer_count(),
        MAX_TCP_PEERS,
        "the map must hold exactly {MAX_TCP_PEERS} — no more and no less"
    );
    assert_eq!(
        sender.refused_connections(),
        extra as u64,
        "exactly the excess ones were refused, not arbitrary ones"
    );

    drop(held);
    drop(server);
}

/// Second half: a silent connection is closed by us.
///
/// Time is virtual (`start_paused`), otherwise the arm would cost 12 minutes. Exactly
/// for this reason the outcome is checked NOT by the fact of closing, but by HOW MUCH virtual
/// time it took: an "immediate" close would mean any other cause
/// (a socket error, EOF, a cancelled task), and the conclusion about the timeout would be false.
#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_closed_after_the_idle_timeout() {
    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    // Keep the connection open and do not write a single byte to it.
    let _idle = TcpStream::connect(addr).await.expect("connect");

    let started = tokio::time::Instant::now();
    let mut saw_connected = false;
    // The outer cap is three times the one being checked: without it, a tree WITHOUT the branch
    // of idleness would not turn red but hang — no timers would remain at all, and
    // the virtual clock would stand still.
    let outcome = tokio::time::timeout(PEER_IDLE_TIMEOUT * 3, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerConnected { .. }) => saw_connected = true,
                Some(ServerEvent::PeerDisconnected { .. }) => return saw_connected,
                Some(_) => continue,
                None => panic!("INSTRUMENT BROKEN: the event channel closed before an outcome"),
            }
        }
    })
    .await;
    let saw_connected = outcome.unwrap_or_else(|_| {
        panic!(
            "a silent connection did not close within {:?} — there is no idle timeout",
            PEER_IDLE_TIMEOUT * 3
        )
    });
    let waited = tokio::time::Instant::now() - started;

    assert!(
        saw_connected,
        "the peer must first connect — otherwise the arm measures the wrong path"
    );
    assert!(
        waited >= PEER_IDLE_TIMEOUT,
        "the connection closed after {waited:?} with an idle ceiling of \
         {PEER_IDLE_TIMEOUT:?} — this is NOT the idle timeout, but another cause"
    );
    assert_eq!(
        sender.peer_count(),
        0,
        "the peer entry must leave the map together with the task"
    );
}

/// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): a peer that never reads is closed
/// by us, instead of holding a `MAX_TCP_PEERS` slot for good.
///
/// Before the fix the writer sat in `write_all` with nothing to wake it, and
/// every outbound frame pushed the idle deadline forward. The arm measures
/// the virtual time to `PeerDisconnected`: at least the write timeout (so the
/// close is that timeout and not a socket error), and below the idle timeout
/// (so the idle branch did not do the job).
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_reads_is_closed_after_the_write_timeout() {
    /// Large frames fill the loopback buffers in a few rounds.
    const JAM_PACKET: usize = 128 * 1024;
    const JAM_ROUNDS: usize = 64;

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let _deaf = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");

    match server.events.recv().await {
        Some(ServerEvent::PeerConnected { .. }) => {}
        other => panic!("expected PeerConnected first, got {other:?}"),
    }

    let started = tokio::time::Instant::now();
    let mut queued = 0usize;
    for _ in 0..JAM_ROUNDS {
        queued += sender.broadcast(vec![0u8; JAM_PACKET]).await;
        tokio::task::yield_now().await;
    }
    assert!(
        queued > 0,
        "nothing was queued: the arm never wrote to the peer"
    );

    let outcome = tokio::time::timeout(PEER_IDLE_TIMEOUT * 3, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) => return,
                Some(_) => continue,
                None => panic!("instrument broken: event channel closed"),
            }
        }
    })
    .await;
    assert!(
        outcome.is_ok(),
        "a peer that never reads still held its slot after {:?}",
        PEER_IDLE_TIMEOUT * 3
    );
    let waited = tokio::time::Instant::now() - started;
    assert!(
        waited >= PEER_WRITE_TIMEOUT && waited < PEER_IDLE_TIMEOUT,
        "closed after {waited:?}: not the write timeout ({PEER_WRITE_TIMEOUT:?})"
    );
    assert_eq!(sender.peer_count(), 0, "the slot must be released");
}
