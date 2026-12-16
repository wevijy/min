// SPDX-License-Identifier: Apache-2.0
//! TCP server with HDLC framing. The listening side of peer-to-peer Min.
//!
//! Reference RNS `TCPServerInterface`: one listener, every incoming TCP is
//! a separate "interface". We implement the minimum for Step 3a:
//! - an accept loop on `tokio::net::TcpListener`,
//! - per-connection task: HDLC parsing of incoming + per-peer mpsc for outgoing,
//! - an `mpsc` upward for inbound packets.
//!
//! **Per-peer mpsc (3e Task #30):** previously `tokio::sync::broadcast` was used,
//! which delivered every outgoing message to ALL connected peers.
//! It closed the 3b known limit "LPs are broadcast to everyone". Now `ServerSender`
//! exposes `send_to_peer(addr, bytes)` (addressed unicast) + `broadcast(bytes)`
//! (fan-out when it is intended).
//!
//! Forwarding **between** connected peers (relay) is NOT done in 3a.
//! Full transport relay — Step 3e Task #35 (`transport-mode = on`).
//!
//! The HDLC wire format and packet parsing are identical to `tcp_client.rs`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_packet::hdlc_encode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::lanes::{lane_channel, Lane, LaneRx, LaneTx};
use tracing::{debug, info, trace, warn};

use crate::ifac::{apply_outbound, IfacContext};
#[cfg(feature = "tls")]
use crate::obfs::spawn_pump_io;
use crate::obfs::{server_handshake, spawn_pump, ServerObfs};
use crate::tcp_client::{ClientError, IncomingPacket};
use crate::transport::SEND_ENQUEUE_TIMEOUT;

/// Size of the read chunk when reading from the peer socket.
const READ_CHUNK: usize = 8192;
/// Protection against a malicious peer — a frame without a FLAG.
const MAX_PENDING_FRAME: usize = 64 * 1024;
/// Depth of the mpsc channel per peer. If the CLI sends faster than a slow peer
/// can keep up, `send().await` blocks the CLI (backpressure).
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: it was 64, symmetric with
/// `auto_iface::start_discovery`. The number was right while one message = one
/// frame: then an overflow cost one packet. With segmentation of group meta
/// one message is up to `MAX_GROUP_META_FRAG_PARTS` = 255 frames, and the receiver
/// reassembles it only when complete, that is, **dropping any frame destroys
/// the whole message**. A queue that cannot hold even one message makes this
/// loss routine rather than an edge case.
///
/// Measurement on `group_5node_capstone` (slices of 17–24 parts, hub relay to 4 clients):
/// at 64 — 100 drops in a continuous window of 335 ms, three slices lost, the test
/// hangs until the 60 s timeout; at 512 — **0 drops, the test green in 2.47 s**.
///
/// 512 = 255 (one whole message) × 2, so that a second slice arriving while
/// the first one is draining does not push out the first. The cost is named:
/// 512 × `ORIGINATOR_WIRE_MAX` (499 B since TASK-636) ≈ 255 KB per peer,
/// against ≈ 30 KB before.
///
/// ⚠️ `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX` raised the slice ceiling to
/// 1024 parts (a volley at the ceilings — 877), and the rule "message × 2" no longer
/// holds this number. Whether the queue overflows on such a slice is not measured —
/// `GROUP-META-LONG-CUT-VS-OUTBOUND-QUEUE`.
const OUTBOUND_PEER_CAPACITY: usize = 512;
// TASK-791: the TCP kind declares this queue as its transmit queue.
const _: () = assert!(OUTBOUND_PEER_CAPACITY == crate::interface_kind::TCP_TX_QUEUE_DEPTH);

/// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: cap on concurrent connections.
///
/// There was no cap at all: measurement gave 3000 attempts → 3000 established, **0
/// refusals**, RSS 3.9 → 48 MB. The number is the same policy as for
/// `auto_iface::group::MAX_PEERS` (256): a civilian node does not have that many
/// neighbours on one listening port, and a refusal is cheaper than a task and a queue
/// of 64 frames for every extra connection.
pub const MAX_TCP_PEERS: usize = 256;

/// `TCP-SERVER-HARDENING` (TASK-278): cap on concurrent connections from one IP
/// address. Without it one host could take all [`MAX_TCP_PEERS`] slots; with it
/// one address holds at most a sixteenth of them. The cost is named: more than
/// this many honest peers behind one NAT address are refused as well. Counted
/// per address, so an IPv6 host with a /64 is not held by it.
pub const MAX_TCP_PEERS_PER_IP: usize = 16;

/// How long a peer may send us nothing before we close the connection.
///
/// The second half of the same line: `handle_peer` had no idle timeout, and
/// all 3000 connections were held after 7.5 s of idleness, every one of them.
///
/// The number is chosen so that a live connection cannot reach it by
/// construction, not by luck: the link layer sends a keepalive every
/// `min_node::link::state::KEEPALIVE` = 360 s, and a Min node announces itself
/// every `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS` = 240 s, so a live peer sends
/// bytes at least three times per cap. Only inbound bytes move the deadline
/// (`TCP-SERVER-HARDENING`): when our writes moved it too, a peer that only
/// listened to our announces held its slot for as long as we announced.
pub const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(720);

/// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): how long one outbound frame may
/// wait for room in the peer's socket. A frame is at most a few hundred bytes
/// past the MTU, so a peer that reads at all frees that much well within it;
/// one that never reads would otherwise hold its `MAX_TCP_PEERS` slot for
/// good, since each outbound frame also pushes [`PEER_IDLE_TIMEOUT`] forward.
pub const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// `TCP-SERVER-HARDENING`: pause after a failed `accept`, the same as the
/// client's first reconnect backoff (`tcp_client::RECONNECT_BACKOFF_MIN`).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(500);

/// `PARSE-FAILURE-WARNS-PER-PACKET`, the amplifiers on the server side: an overflow
/// of the event channel arrives on EVERY connection until the consumer drains it,
/// so we report it once per process, and leave the number to the counter.
///
/// ⚠️ Previously EVERY parsed frame also came in here. With
/// `TCP-SERVER-SHARED-EVENT-CHANNEL` packets are no longer dropped at all —
/// [`handle_peer`] waits for a slot, — and only `PeerConnected` from the
/// accept task remains: it must not wait, otherwise the accept itself would
/// stall (`PeerDisconnected` comes from the peer's task and waits). So a
/// non-zero counter now means a lost `PeerConnected`, not a lost packet.
static EVENTS_FULL: AtomicU64 = AtomicU64::new(0);
static EVENTS_FULL_SPOKEN: AtomicU64 = AtomicU64::new(0);

/// Account for an event channel overflow and decide whether to speak up.
fn note_events_full() -> bool {
    if EVENTS_FULL.fetch_add(1, Ordering::Relaxed) != 0 {
        return false;
    }
    EVENTS_FULL_SPOKEN.fetch_add(1, Ordering::Relaxed);
    true
}

/// How many events were dropped by the full channel over the process lifetime.
pub fn events_dropped_on_full() -> u64 {
    EVENTS_FULL.load(Ordering::Relaxed)
}

/// How many times this was reported aloud.
pub fn events_dropped_spoken() -> u64 {
    EVENTS_FULL_SPOKEN.load(Ordering::Relaxed)
}

/// A message coming up from the server loop to the CLI.
///
/// The `Packet` variant is wrapped in a `Box`, because `IncomingPacket` is large
/// (it contains an `AnnouncePacket` of ~240 bytes), while PeerConnected/Disconnected are small.
#[derive(Debug)]
pub enum ServerEvent {
    /// A new peer connected. The CLI may (or may not) send it a greeting via
    /// `ServerSender::send_to_peer`.
    PeerConnected {
        /// Remote address of the accepted connection.
        from: SocketAddr,
    },
    /// The peer closed the connection or we got an error.
    PeerDisconnected {
        /// Remote address of the closed connection.
        from: SocketAddr,
    },
    /// A parsed packet from a specific peer.
    Packet {
        /// Remote address of the connection the packet came on.
        from: SocketAddr,
        /// The parsed packet.
        packet: Box<IncomingPacket>,
    },
}

/// Error of a targeted send to one peer.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// No connected peer has this address.
    #[error("no such peer {0}")]
    PeerNotFound(SocketAddr),
    /// The peer's handler ended before the bytes were enqueued.
    #[error("peer {0} disconnected during send")]
    PeerClosed(SocketAddr),
    /// The peer's queue stayed full for [`SEND_ENQUEUE_TIMEOUT`].
    #[error("outbound queue for {0} full for {secs}s (peer not reading)", secs = SEND_ENQUEUE_TIMEOUT.as_secs())]
    EnqueueTimeout(SocketAddr),
    /// TASK-345: the peer's queue was full and the frame was dropped
    /// ([`ServerSender::try_send_to_peer`] does not wait).
    #[error("outbound queue for {0} full, frame dropped")]
    QueueFull(SocketAddr),
}

impl SendError {
    /// Conversion to `io::Error` for `Transport::send_to`. `EnqueueTimeout`
    /// keeps its own kind — the caller distinguishes "peer hung" from "no peer".
    pub fn into_io(self) -> std::io::Error {
        match self {
            SendError::PeerNotFound(_) => {
                std::io::Error::new(std::io::ErrorKind::NotConnected, self)
            }
            SendError::PeerClosed(_) => std::io::Error::new(std::io::ErrorKind::BrokenPipe, self),
            SendError::EnqueueTimeout(_) => std::io::Error::new(std::io::ErrorKind::TimedOut, self),
            SendError::QueueFull(_) => std::io::Error::new(std::io::ErrorKind::WouldBlock, self),
        }
    }
}

type PeerOutbound = LaneTx<Arc<Vec<u8>>>;
type PeerMap = Arc<Mutex<HashMap<SocketAddr, PeerOutbound>>>;

/// Take the peers map, recovering from poison. The contents of the map are
/// a `HashMap` of outgoing channels, with no panic invariants: poison merely
/// signals that a thread fell while holding the lock. We continue with the same
/// contents instead of a cascading abort of the whole transport (PROD-POLISH).
fn lock_peers(peers: &PeerMap) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, PeerOutbound>> {
    peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The cloneable part of `ServerHandle`, exposing only send operations.
///
/// The CLI clones this into handlers (for example, `handle_incoming_link_request`),
/// so that they can send `send_to_peer(from, ...)` without a `&mut` borrow of events.
#[derive(Clone)]
pub struct ServerSender {
    peers: PeerMap,
    /// `F12-BROADCAST-DROP-UNCOUNTED`: how many broadcast frames did not fit into
    /// a peer's queue and were dropped.
    ///
    /// The drop is intentional in itself (`try_send`, not `send().await`:
    /// `F12-TX-STALL-UNBOUNDED-AWAIT`), but only a REDUCED number of
    /// successful sends went outward. "Sent to three of five" and "only three peers in total"
    /// looked the same, that is, the loss was not visible at all —
    /// a zero without a discriminator reads as "there was none".
    dropped: Arc<AtomicU64>,
    /// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: how many incoming connections
    /// were refused by the cap. A refusal without a counter is indistinguishable from "nobody
    /// connected".
    refused: Arc<AtomicU64>,
}

impl ServerSender {
    /// Send `bytes` to ONE peer. Used for addressed replies:
    /// `LinkProof` to the author of a `LinkRequest`, data to a specific destination, etc.
    ///
    /// Waiting for room in the queue is bounded by [`SEND_ENQUEUE_TIMEOUT`]:
    /// without a cap, a half-open peer hung `node_loop` forever
    /// (`F12-TX-STALL-UNBOUNDED-AWAIT`) — the writer sits in `write_all`,
    /// the 64-frame queue does not drain, `send().await` does not return.
    pub async fn send_to_peer(&self, addr: SocketAddr, bytes: Vec<u8>) -> Result<(), SendError> {
        let tx = {
            let map = lock_peers(&self.peers);
            map.get(&addr).cloned()
        };
        let Some(tx) = tx else {
            return Err(SendError::PeerNotFound(addr));
        };
        match tokio::time::timeout(
            SEND_ENQUEUE_TIMEOUT,
            tx.send(Lane::Interactive, Arc::new(bytes)),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(SendError::PeerClosed(addr)),
            Err(_) => Err(SendError::EnqueueTimeout(addr)),
        }
    }

    /// TASK-345: send `bytes` to ONE peer without waiting for room — the
    /// semantics of [`Self::broadcast`] narrowed to one recipient. A full queue
    /// drops the frame and counts it, as a broadcast does.
    pub fn try_send_to_peer(&self, addr: SocketAddr, bytes: Vec<u8>) -> Result<(), SendError> {
        self.try_send_to_peer_in(addr, bytes, Lane::Interactive)
    }

    /// TASK-737: [`Self::try_send_to_peer`] in `lane` of the peer's queue.
    pub fn try_send_to_peer_in(
        &self,
        addr: SocketAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> Result<(), SendError> {
        let tx = {
            let map = lock_peers(&self.peers);
            map.get(&addr).cloned()
        };
        let Some(tx) = tx else {
            return Err(SendError::PeerNotFound(addr));
        };
        match tx.try_send(lane, Arc::new(bytes)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SendError::PeerClosed(addr)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.note_drop(Some(addr));
                Err(SendError::QueueFull(addr))
            }
        }
    }

    /// Send `bytes` to all connected peers (fan-out). The "broadcast" semantics:
    /// used for self-announce and path-request (we do NOT know who the relay is,
    /// we send to everyone who is linked). Returns the number of peers that managed
    /// to enqueue (via `try_send` — slow ones are dropped, they do not block).
    pub async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let arc = Arc::new(bytes);
        let snapshot: Vec<PeerOutbound> = {
            let map = lock_peers(&self.peers);
            map.values().cloned().collect()
        };
        let mut sent = 0;
        for tx in snapshot {
            if tx.try_send(Lane::Interactive, Arc::clone(&arc)).is_ok() {
                sent += 1;
            } else {
                self.note_drop(None);
            }
        }
        sent
    }

    /// Broadcast to everyone EXCEPT the `except` peer. Used by the transport=on relay logic:
    /// do not send the packet back to the one it was received from (anti-loop).
    pub async fn broadcast_except(&self, except: SocketAddr, bytes: Vec<u8>) -> usize {
        let arc = Arc::new(bytes);
        let snapshot: Vec<(SocketAddr, PeerOutbound)> = {
            let map = lock_peers(&self.peers);
            map.iter()
                .filter(|(addr, _)| **addr != except)
                .map(|(a, tx)| (*a, tx.clone()))
                .collect()
        };
        let mut sent = 0;
        for (addr, tx) in snapshot {
            if tx.try_send(Lane::Interactive, Arc::clone(&arc)).is_ok() {
                sent += 1;
            } else {
                self.note_drop(Some(addr));
            }
        }
        sent
    }

    /// `F12-BROADCAST-DROP-UNCOUNTED`: mark a dropped frame. `peer` is
    /// the address, if known on this path (a full broadcast has a snapshot of the map's
    /// values, without keys).
    fn note_drop(&self, peer: Option<SocketAddr>) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        match peer {
            Some(a) => tracing::debug!(peer = %a, "broadcast: peer queue full — frame dropped"),
            None => tracing::debug!("broadcast: peer queue full — frame dropped"),
        }
    }

    /// How many broadcast frames were dropped on full queues over the whole
    /// server lifetime. Grows monotonically.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// How many peers are connected right now.
    pub fn peer_count(&self) -> usize {
        lock_peers(&self.peers).len()
    }

    /// How many incoming connections were refused by the [`MAX_TCP_PEERS`] cap.
    pub fn refused_connections(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// Server handle: gives the CLI the event channel and the [`ServerSender`].
pub struct ServerHandle {
    /// Events from all connected peers.
    pub events: mpsc::Receiver<ServerEvent>,
    /// The address the server listens on.
    pub local_addr: SocketAddr,
    /// Cloneable sender (via `.sender()`).
    sender: ServerSender,
}

impl ServerHandle {
    /// Get a cloneable [`ServerSender`] (cheap Arc clone).
    pub fn sender(&self) -> ServerSender {
        self.sender.clone()
    }
}

/// Start the TCP server: bind + accept loop in a background task.
pub async fn serve(addr: &str, ifac: Option<IfacContext>) -> Result<ServerHandle, ClientError> {
    serve_obfs(addr, ifac, None).await
}

/// [`serve`], wrapped by the node's `w` profile when `obfs` is given. A
/// wrapped listener speaks only the wrapper: a connection becomes a peer —
/// map entry, `PeerConnected` — only after its hello opens, and one that
/// does not open is held in silence (see [`crate::obfs`]).
pub async fn serve_obfs(
    addr: &str,
    ifac: Option<IfacContext>,
    obfs: Option<ServerObfs>,
) -> Result<ServerHandle, ClientError> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, ifac = ifac.is_some(), wrapped = obfs.is_some(), "TCP server listening");

    // SEC: bounded (mirror of CLIENT_EVENTS_CAPACITY in tcp_client) — unbounded
    // a channel with a slow consumer and a flood of packets would grow without limit.
    let (events_tx, events_rx) = mpsc::channel::<ServerEvent>(SERVER_EVENTS_CAPACITY);
    let peers: PeerMap = Arc::new(Mutex::new(HashMap::new()));

    let peers_for_accept = Arc::clone(&peers);
    let refused = Arc::new(AtomicU64::new(0));
    let refused_for_accept = Arc::clone(&refused);
    tokio::spawn(async move {
        accept_loop(
            listener,
            events_tx,
            peers_for_accept,
            refused_for_accept,
            ifac,
            obfs,
        )
        .await;
    });

    Ok(ServerHandle {
        events: events_rx,
        local_addr,
        sender: ServerSender {
            peers,
            dropped: Arc::new(AtomicU64::new(0)),
            refused,
        },
    })
}

/// SEC: capacity of the server event channel (backpressure: an overflow = drop
/// of the packet with a warn, not unbounded memory growth).
pub const SERVER_EVENTS_CAPACITY: usize = 1024;

async fn accept_loop(
    listener: TcpListener,
    events_tx: mpsc::Sender<ServerEvent>,
    peers: PeerMap,
    refused: Arc<AtomicU64>,
    ifac: Option<IfacContext>,
    obfs: Option<ServerObfs>,
) {
    loop {
        // `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: the event receiver lives in the
        // `ServerHandle`, so its closing is the handle being dropped (a
        // node's `stop()`). Without this arm the loop learned about it only
        // from the next inbound connection: the listener stayed bound and a
        // restart on the same port failed with `AddrInUse`.
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = events_tx.closed() => {
                debug!("server handle dropped — accept loop ends");
                return;
            }
        };
        let (stream, peer_addr) = match accepted {
            Ok(p) => p,
            Err(e) => {
                // `TCP-SERVER-HARDENING`: on `EMFILE` the error repeats at once,
                // and without a pause the loop spun and logged without bound.
                warn!(error = %e, backoff = ?ACCEPT_ERROR_BACKOFF, "TCP accept error, continuing");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        // `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`. The refusal happens BEFORE `set_nodelay` and
        // before any allocation: neither a task nor a 64-frame queue is given to the
        // extra connection. `stream` is dropped right here, that is, the FIN
        // goes out at once — the refusal is visible to the sender, not look like a hang.
        let full = cap_reached(&lock_peers(&peers), peer_addr);
        if let Some(cap) = full {
            let total = refused.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(
                %peer_addr,
                cap,
                refused_total = total,
                "TCP: connection ceiling reached, incoming rejected"
            );
            drop(stream);
            continue;
        }
        if let Err(e) = stream.set_nodelay(true) {
            warn!(error = %e, "failed to set_nodelay on incoming");
        }
        crate::lanes::bound_unsent_bytes(&stream);
        info!(%peer_addr, "TCP peer accepted");

        let Some(obfs) = obfs.clone() else {
            if !start_peer(stream, peer_addr, &events_tx, &peers, ifac.clone()) {
                return;
            }
            continue;
        };
        let events = events_tx.clone();
        let peers = Arc::clone(&peers);
        let ifac = ifac.clone();
        tokio::spawn(async move {
            #[cfg(feature = "tls")]
            if obfs.is_tls() {
                let Some((stream, session)) = crate::tls::server_handshake_tls(stream, &obfs).await
                else {
                    return;
                };
                debug!(%peer_addr, "t1 handshake done");
                let conn = spawn_pump_io(stream, session, obfs.params(), Some(peer_addr));
                start_peer(conn, peer_addr, &events, &peers, ifac);
                return;
            }
            let Some((stream, session)) = server_handshake(stream, &obfs).await else {
                return;
            };
            debug!(%peer_addr, "wrapper handshake done");
            let conn = spawn_pump(stream, session, obfs.params());
            start_peer(conn, peer_addr, &events, &peers, ifac);
        });
    }
}

/// Register a connected peer — map entry, `PeerConnected` — and spawn its
/// handler. `false` — the server handle is gone and the accept loop ends.
fn start_peer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer_addr: SocketAddr,
    events_tx: &mpsc::Sender<ServerEvent>,
    peers: &PeerMap,
    ifac: Option<IfacContext>,
) -> bool {
    let (out_tx, out_rx) = lane_channel::<Arc<Vec<u8>>>(OUTBOUND_PEER_CAPACITY);
    {
        // A wrapped connection passes the accept-time cap before its
        // handshake, so the cap is checked again where the peer is counted
        // (TASK-203).
        let mut map = lock_peers(peers);
        if let Some(cap) = cap_reached(&map, peer_addr) {
            warn!(%peer_addr, cap, "TCP: connection ceiling reached after handshake, peer dropped");
            return true;
        }
        map.insert(peer_addr, out_tx);
    }

    match events_tx.try_send(ServerEvent::PeerConnected { from: peer_addr }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            if note_events_full() {
                warn!(%peer_addr, "server events full — PeerConnected dropped (from here on \
                      silently for this reason, count — events_dropped_on_full())");
            } else {
                trace!(%peer_addr, "server events full — PeerConnected dropped");
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            lock_peers(peers).remove(&peer_addr);
            return false;
        }
    }

    let events = events_tx.clone();
    let peers_for_handle = Arc::clone(peers);
    let own_entry = lock_peers(peers).get(&peer_addr).map(|tx| tx.downgrade());
    tokio::spawn(async move {
        let exit = handle_peer(stream, peer_addr, events.clone(), out_rx, ifac).await;
        if let Some(own_entry) = own_entry {
            remove_own_entry(&peers_for_handle, peer_addr, &own_entry);
        }
        match exit {
            Err(e) => debug!(%peer_addr, error = %e, "peer connection ended"),
            Ok(()) => debug!(%peer_addr, "peer connection ended"),
        }
        // edge-5: this is the peer's own task, not the accept loop, so it
        // may wait for a slot; a dropped disconnect left the peer counted.
        let _ = events
            .send(ServerEvent::PeerDisconnected { from: peer_addr })
            .await;
    });
    true
}

/// Which cap a new connection from `peer_addr` would exceed: the total
/// [`MAX_TCP_PEERS`] or the per-address [`MAX_TCP_PEERS_PER_IP`]. `None` — it
/// may be admitted.
fn cap_reached(
    map: &HashMap<SocketAddr, PeerOutbound>,
    peer_addr: SocketAddr,
) -> Option<&'static str> {
    if map.len() >= MAX_TCP_PEERS {
        return Some("MAX_TCP_PEERS");
    }
    let same_ip = map.keys().filter(|a| a.ip() == peer_addr.ip()).count();
    (same_ip >= MAX_TCP_PEERS_PER_IP).then_some("MAX_TCP_PEERS_PER_IP")
}

/// AUDIT-4: drop `peer_addr` from the map only if the entry is still this
/// connection's. A new connection from the same `SocketAddr` (a NAT or proxy
/// reusing the port) replaces the entry; the old connection ending after that
/// must not take the new one's sender with it.
fn remove_own_entry(peers: &PeerMap, peer_addr: SocketAddr, own: &mpsc::WeakSender<Arc<Vec<u8>>>) {
    let mut map = lock_peers(peers);
    let ours = match (map.get(&peer_addr), own.upgrade()) {
        (Some(current), Some(own)) => current.is_queue_of(&own),
        _ => false,
    };
    if ours {
        map.remove(&peer_addr);
    }
}

/// One TCP peer: select! between reading incoming data, handing up the parsed
/// data and the per-peer mpsc of outgoing data.
///
/// `TCP-SERVER-SHARED-EVENT-CHANNEL`: a parsed packet is no longer put
/// into the shared channel via `try_send` with a drop on overflow. The channel slots are
/// a shared resource without a share per source, and with `try_send` they were taken by whoever
/// was first: a measurement on a "noisy + quiet" scene showed that the packets
/// of the quiet peer did not arrive at all.
///
/// Now the parsed data accumulates in this task's `pending`, and a slot is requested
/// via `reserve()`. Three consequences:
/// - **the queue of waiters at `reserve()` is FIFO**, that is, a freed slot
///   goes to whoever has waited longer, not to whoever was first;
/// - while `pending` is not empty, the socket is NOT read ⇒ a noisy peer is slowed
///   by the TCP window, not by silent dropping. The reference achieves the same outcome
///   with a flow per interface (`TCPInterface.py:400-420`);
/// - memory is bounded as before: we read only with an empty `pending`, and
///   `rx_buf` is still cut by [`MAX_PENDING_FRAME`].
///
/// Handing up an event also moves the idle deadline: a peer whose packets go
/// up is active, not idle.
async fn handle_peer<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ServerEvent>,
    mut out_rx: LaneRx<Arc<Vec<u8>>>,
    ifac: Option<IfacContext>,
) -> Result<(), ClientError> {
    let mut rx_buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut read_chunk = vec![0u8; READ_CHUNK];
    let mut pending: VecDeque<IncomingPacket> = VecDeque::new();
    // `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: the idle deadline. Only what
    // the peer sends moves it (`TCP-SERVER-HARDENING`, [`PEER_IDLE_TIMEOUT`]).
    let mut idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;

    loop {
        tokio::select! {
            // An incoming chunk of bytes from the peer. We read ONLY when the parsed data
            // has already been handed up — otherwise a noisy peer would pile up its own queue.
            read_res = stream.read(&mut read_chunk), if pending.is_empty() => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match read_res {
                    Ok(0) => return Err(ClientError::PeerClosed),
                    Ok(n) => {
                        rx_buf.extend_from_slice(&read_chunk[..n]);
                        trace!(%peer_addr, read = n, buf = rx_buf.len(), "server recv chunk");
                        if rx_buf.len() > MAX_PENDING_FRAME {
                            return Err(ClientError::FrameTooLarge { limit: MAX_PENDING_FRAME });
                        }
                        drain_frames(&mut rx_buf, peer_addr, &mut pending, ifac.as_ref())?;
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }

            // A slot in the shared event channel. Waiting here is not idling, but
            // a queue: `reserve()` hands out freed slots in the order
            // of waiting, and the quiet peer's share versus the noisy one no longer depends on it.
            permit = events_tx.reserve(), if !pending.is_empty() => {
                let Ok(permit) = permit else {
                    return Err(ClientError::PeerClosed);
                };
                let packet = pending
                    .pop_front()
                    .expect("branch enabled only with a non-empty queue");
                permit.send(ServerEvent::Packet {
                    from: peer_addr,
                    packet: Box::new(packet),
                });
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
            }

            // Outgoing per-peer: send the frame to this peer. TASK-737: the
            // interactive lane first (`LaneRx::recv`).
            out_res = out_rx.recv() => {
                match out_res {
                    Some(raw) => {
                        let Some(wrapped) = apply_outbound(ifac.as_ref(), &raw) else {
                            warn!(%peer_addr, bytes = raw.len(), "IFAC: packet too long to wrap, dropped");
                            continue;
                        };
                        let framed = hdlc_encode(&wrapped);
                        // TASK-214: bounded, or a peer that never reads keeps
                        // this task (and its slot) parked here for good.
                        let write = async {
                            stream.write_all(&framed).await?;
                            stream.flush().await
                        };
                        match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(ClientError::Io(e)),
                            Err(_) => {
                                debug!(%peer_addr, timeout = ?PEER_WRITE_TIMEOUT, "peer write timeout");
                                return Err(ClientError::WriteTimeout { after: PEER_WRITE_TIMEOUT });
                            }
                        }
                        trace!(%peer_addr, bytes = framed.len(), "server forwarded outbound");
                    }
                    None => return Ok(()), // sender side dropped (peer removed from map)
                }
            }

            // `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: the `ServerHandle` is gone. The
            // peer map keeps `out_tx` alive, so the branch above never sees
            // `None`, and a peer that only listened stayed connected to a
            // stopped server until `PEER_IDLE_TIMEOUT`.
            () = events_tx.closed() => return Ok(()),

            // Idle in both directions. Without this branch the connection was held
            // indefinitely: a measurement gave 3000 hanging after 7.5 s of silence,
            // RSS 3.9 → 48 MB.
            _ = tokio::time::sleep_until(idle_deadline) => {
                debug!(%peer_addr, timeout = ?PEER_IDLE_TIMEOUT, "peer idle timeout");
                return Err(ClientError::IdleTimeout { after: PEER_IDLE_TIMEOUT });
            }
        }
    }
}

/// Extract all completed frames from `rx_buf`, parse them and put them into
/// the task's queue. They go up via the `reserve()` branch in [`handle_peer`] —
/// one slot at a time and in waiting order.
///
/// `TCP-SERVER-SHARED-EVENT-CHANNEL`: previously `try_send` went from here with a
/// silent drop on overflow, that is, one noisy peer pushed out
/// the packets of the others.
///
/// `TCP-SERVER-HARDENING`: a frame that fails our IFAC ends the connection.
/// The source of a TCP connection is fixed by its handshake, so a peer off our
/// segment stays off it, and verifying every frame of its stream (HKDF and
/// Ed25519 each) only spent our CPU. One rejection per connection is the
/// whole budget; the frames after it are not verified.
fn drain_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    pending: &mut VecDeque<IncomingPacket>,
    ifac: Option<&IfacContext>,
) -> Result<(), ClientError> {
    let (packets, rejected) =
        crate::tcp_client::parse_frames_gated(rx_buf, Some(peer_addr), ifac, true);
    pending.extend(packets);
    if rejected {
        debug!(%peer_addr, "frame failed IFAC, closing the connection");
        return Err(ClientError::IfacRejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:4242".parse().unwrap()
    }

    /// AUDIT-4: the old connection's cleanup leaves the newer connection from
    /// the same address in the map.
    #[test]
    fn an_old_connection_does_not_remove_the_new_one_from_the_same_address() {
        let peers: PeerMap = Arc::default();
        let (old_tx, _old_rx) = lane_channel::<Arc<Vec<u8>>>(1);
        let old_weak = old_tx.downgrade();
        lock_peers(&peers).insert(addr(), old_tx);
        let (new_tx, _new_rx) = lane_channel::<Arc<Vec<u8>>>(1);
        let new_weak = new_tx.downgrade();
        lock_peers(&peers).insert(addr(), new_tx);

        remove_own_entry(&peers, addr(), &old_weak);
        let map = lock_peers(&peers);
        let new_tx = new_weak.upgrade().expect("the new entry is alive");
        assert!(map.get(&addr()).is_some_and(|tx| tx.is_queue_of(&new_tx)));
    }

    /// The connection's own entry still goes when it ends.
    #[test]
    fn a_connection_removes_its_own_entry() {
        let peers: PeerMap = Arc::default();
        let (tx, _rx) = lane_channel::<Arc<Vec<u8>>>(1);
        let weak = tx.downgrade();
        lock_peers(&peers).insert(addr(), tx);
        remove_own_entry(&peers, addr(), &weak);
        assert!(lock_peers(&peers).is_empty());
    }

    /// edge-5: a peer that leaves while the event channel is full is still
    /// reported once a slot frees. A lost `PeerDisconnected` left the
    /// consumer counting a peer that was gone.
    #[tokio::test(start_paused = true)]
    async fn a_disconnect_on_a_full_channel_is_reported_once_a_slot_frees() {
        let (events_tx, mut events_rx) = mpsc::channel::<ServerEvent>(1);
        events_tx
            .try_send(ServerEvent::PeerConnected {
                from: "127.0.0.1:1".parse().unwrap(),
            })
            .unwrap();
        let peers: PeerMap = Arc::default();
        let (server_side, peer_side) = tokio::io::duplex(64);
        assert!(start_peer(server_side, addr(), &events_tx, &peers, None));
        drop(peer_side);
        // Let the peer task see the end of its stream before a slot frees.
        tokio::time::sleep(Duration::from_millis(10)).await;

        assert!(matches!(
            events_rx.recv().await,
            Some(ServerEvent::PeerConnected { .. })
        ));
        let next = tokio::time::timeout(Duration::from_secs(1), events_rx.recv()).await;
        assert!(
            matches!(next, Ok(Some(ServerEvent::PeerDisconnected { from })) if from == addr()),
            "{next:?}"
        );
    }
}
