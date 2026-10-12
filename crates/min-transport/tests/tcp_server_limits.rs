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

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::{hdlc_encode, AnnouncePacket};
use min_transport::{
    apply_outbound, serve, IfacContext, IncomingPacket, ServerEvent, MAX_TCP_PEERS,
    MAX_TCP_PEERS_PER_IP, PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// How long we wait for the accept loop to digest a batch of connections. Not a sleep, but
/// a cap on the wait for convergence: a fixed sleep turns a slow machine
/// into a flaky one.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(10);

/// Connect to `server` from the loopback address `127.0.0.<host>`. Linux routes
/// all of `127/8` to `lo`, so distinct hosts here are distinct source IPs for
/// the per-IP cap.
async fn connect_from(host: u8, server: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, host), 0)))?;
    socket.connect(server).await
}

/// Wait until the refusal counter reaches `want`, failing past the deadline.
async fn await_refusals(sender: &min_transport::ServerSender, want: u64) {
    let deadline = tokio::time::Instant::now() + CONVERGENCE_DEADLINE;
    while sender.refused_connections() < want {
        assert!(
            tokio::time::Instant::now() < deadline,
            "within {CONVERGENCE_DEADLINE:?} refusals {} of {want}, {} peers in the map — \
             the ceiling did not trigger",
            sender.refused_connections(),
            sender.peer_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// IFAC segment with the given network name.
fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// One announce, IFAC-wrapped for `segment` and HDLC-framed, as it goes on the wire.
fn announce_frame(segment: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let packet = AnnouncePacket::build(&id, &dest, [3u8; 10], b"t278");
    hdlc_encode(&apply_outbound(Some(segment), &packet.to_bytes()).expect("frame fits IFAC"))
}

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
        // Spread over source addresses, so the per-IP cap stays out of this arm.
        let host = u8::try_from(1 + i / MAX_TCP_PEERS_PER_IP).expect("fits in 127.0.0.x");
        held.push(
            connect_from(host, addr)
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
    await_refusals(&sender, extra as u64).await;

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

/// TASK-278 AC #3: one address holds at most [`MAX_TCP_PEERS_PER_IP`] slots.
///
/// The control is a connection from another address right after the refusals:
/// it is accepted, so the refusals came from the per-IP cap and not from the
/// global one or a broken listener.
#[tokio::test]
async fn connections_above_the_per_ip_cap_are_refused() {
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    let extra = 2usize;
    let mut held = Vec::with_capacity(MAX_TCP_PEERS_PER_IP + extra + 1);
    for i in 0..(MAX_TCP_PEERS_PER_IP + extra) {
        held.push(
            connect_from(1, addr)
                .await
                .unwrap_or_else(|e| panic!("connection #{i} failed to establish: {e}")),
        );
    }
    await_refusals(&sender, extra as u64).await;
    assert_eq!(
        sender.peer_count(),
        MAX_TCP_PEERS_PER_IP,
        "one address holds the cap, no more"
    );

    held.push(
        connect_from(2, addr)
            .await
            .expect("connect from a second address"),
    );
    let deadline = tokio::time::Instant::now() + CONVERGENCE_DEADLINE;
    while sender.peer_count() < MAX_TCP_PEERS_PER_IP + 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a second address was not let in: {} peers, {} refused",
            sender.peer_count(),
            sender.refused_connections()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sender.refused_connections(),
        extra as u64,
        "only the excess of one address was refused"
    );
}

/// TASK-278 AC #2: a peer that only receives our frames and never sends one is
/// closed by the idle timeout.
///
/// Before the fix every outbound frame moved the deadline, so a peer that only
/// listened to our announces held its slot for as long as we announced. The
/// server here broadcasts every minute of virtual time and the peer drains
/// them; the close must still come at the idle timeout, not at the outer cap.
#[tokio::test(start_paused = true)]
async fn a_peer_that_only_listens_is_closed_after_the_idle_timeout() {
    const ANNOUNCE_EVERY: Duration = Duration::from_secs(60);

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let mut listener = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");
    match server.events.recv().await {
        Some(ServerEvent::PeerConnected { .. }) => {}
        other => panic!("expected PeerConnected first, got {other:?}"),
    }

    let received = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let mut total = 0usize;
        while let Ok(n) = listener.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });
    let announcer = {
        let sender = sender.clone();
        tokio::spawn(async move {
            loop {
                sender.broadcast(vec![0x42; 64]).await;
                tokio::time::sleep(ANNOUNCE_EVERY).await;
            }
        })
    };

    let started = tokio::time::Instant::now();
    let outcome = tokio::time::timeout(PEER_IDLE_TIMEOUT * 3, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) => return,
                Some(_) => continue,
                None => panic!("INSTRUMENT BROKEN: event channel closed"),
            }
        }
    })
    .await;
    announcer.abort();
    assert!(
        outcome.is_ok(),
        "a peer that only listens still held its slot after {:?}",
        PEER_IDLE_TIMEOUT * 3
    );
    let waited = tokio::time::Instant::now() - started;
    assert!(
        waited >= PEER_IDLE_TIMEOUT && waited < PEER_IDLE_TIMEOUT + ANNOUNCE_EVERY,
        "closed after {waited:?}: not the idle timeout ({PEER_IDLE_TIMEOUT:?})"
    );
    let received = received.await.expect("reader task");
    assert!(
        received > 0,
        "the peer received nothing: the arm never sent it an outbound frame"
    );
    assert_eq!(sender.peer_count(), 0, "the slot must be released");
}

/// TASK-278 AC #1: a frame that fails our IFAC closes the connection, so a
/// stream of them costs one verification, not one per frame.
///
/// On TCP the source is fixed by the handshake: a peer whose frame is not on
/// our segment is not a member, and nothing it sends later can be. The arm
/// sends a burst of foreign frames and reads the socket: the server's close is
/// the positive sign (EOF or reset). Before the fix the connection stayed open
/// and every frame of the burst went through HKDF and Ed25519.
///
/// The control sends frames of our own segment over the same path: they come
/// up as announces and the connection stays to carry a second one.
#[tokio::test]
async fn a_frame_from_another_segment_closes_the_connection() {
    const BURST: usize = 8;
    const DEADLINE: Duration = Duration::from_secs(5);

    let mut server = serve("127.0.0.1:0", Some(seg("ours")))
        .await
        .expect("serve bind");
    let mut foreign = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");
    let theirs = seg("theirs");
    let burst: Vec<u8> = (0..BURST).flat_map(|_| announce_frame(&theirs)).collect();
    foreign.write_all(&burst).await.expect("write the burst");

    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(DEADLINE, foreign.read(&mut buf)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
        "the server kept a connection that sent {BURST} frames of another segment: {closed:?}"
    );
    let mut announces = 0;
    let mut disconnected = false;
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_millis(200), server.events.recv()).await
    {
        match event {
            ServerEvent::Packet { packet, .. }
                if matches!(*packet, IncomingPacket::Announce(_)) =>
            {
                announces += 1;
            }
            ServerEvent::PeerDisconnected { .. } => disconnected = true,
            _ => {}
        }
    }
    assert_eq!(announces, 0, "a foreign frame came up as an announce");
    assert!(
        disconnected,
        "the close must be the server's, seen as PeerDisconnected"
    );

    // Control: our own segment over the same path is delivered and kept.
    let ours = seg("ours");
    let mut member = TcpStream::connect(server.local_addr)
        .await
        .expect("connect member");
    for round in 1..=2 {
        member
            .write_all(&announce_frame(&ours))
            .await
            .expect("write ours");
        let got = tokio::time::timeout(DEADLINE, async {
            loop {
                match server.events.recv().await {
                    Some(ServerEvent::Packet { packet, .. })
                        if matches!(*packet, IncomingPacket::Announce(_)) =>
                    {
                        return true;
                    }
                    Some(ServerEvent::PeerDisconnected { .. }) => return false,
                    Some(_) => continue,
                    None => panic!("INSTRUMENT BROKEN: event channel closed"),
                }
            }
        })
        .await;
        assert_eq!(
            got,
            Ok(true),
            "round {round}: our own segment must come up and keep the connection"
        );
    }
}
