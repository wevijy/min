// SPDX-License-Identifier: Apache-2.0
//! `BleTransportHandle` — a channel-driven `Transport` for BLE (Step 6 S2).
//!
//! The BLE radio lives on the Kotlin side (S3 FFI / `MockBleTransport`) —
//! Rust does not open sockets. The handle is fed by
//! channels: radio → [`BleInbound`] (peer connect/disc, raw GATT chunk);
//! `send` → [`BleOutbound`] (chunk to a peer) → the radio drains it.
//!
//! A mirror of `AutoInterfaceHandle`: mpsc + a background converter task +
//! `peers` cache. Identity-keyed (D2 — a peer = 16B identity hash, NOT a
//! MAC). Fragmentation = S1 [`crate::ble::fragment`].

use min_identity::ADDRESS_LEN;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::trace;

use crate::ble::fragment::{BleFragmenter, BleReassembler};
use crate::interface_kind::{InterfaceKind, InterfaceSet};
use crate::tcp_client::try_parse_packet;
use crate::transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};

/// Default GATT MTU (ble-reticulum `BLEFragmenter.__init__(mtu=185)`);
/// the per-peer negotiated MTU is passed in [`BleInbound::PeerConnected`].
pub const DEFAULT_BLE_MTU: u16 = 185;

/// Minimum ATT_MTU per the BLE spec. No controller negotiates below it, so a
/// smaller value on input is not a "weak peer" but garbage.
///
/// `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: the range lives here, not with the
/// validator, because there are two validators — the Kotlin radio (`coerceIn`) and
/// the FFI boundary — and their limits must be the same.
pub const MIN_BLE_MTU: u16 = 23;

/// Maximum ATT_MTU per the BLE spec (`BluetoothGatt.requestMtu` will not accept
/// more).
pub const MAX_BLE_MTU: u16 = 517;

const _: () = assert!(
    MIN_BLE_MTU as usize > crate::ble::fragment::HEADER_SIZE,
    "MIN_BLE_MTU must leave room for the BLE fragment header"
);

/// `BLE-HANDLE-PEER-MAP-UNCAPPED`: a ceiling on simultaneously known BLE peers.
///
/// The `peers` map is filled from [`BleInbound::PeerConnected`], the key being the
/// peer's **declared** identity hash, and cleanup is one thing — the matching
/// [`BleInbound::PeerDisconnected`]. Without a ceiling a neighbour, repeating connect
/// with a new declared id, fills the map with fictions, and the cost is not in memory:
/// [`BleTransportHandle::broadcast`] walks the whole map and calls `try_send_chunks_to`
/// on each, while the shared queue has 64 slots — a real neighbour starts receiving
/// `BroadcastQueueFull`, i.e. an announce does not reach it.
///
/// 32 — with margin for the hardware: the Android stack holds on the order of seven
/// simultaneous GATT connections, while the Min BLE mesh is designed for a handful of neighbours.
pub const MAX_BLE_PEERS: usize = 32;

/// The worst LEGAL number of fragments of one Reticulum packet: the packet ceiling
/// at the minimum GATT-MTU. It is computed, not written as a literal: both widths are
/// already declared next to each other, and a drifted literal would be exactly the number
/// nobody recomputes.
pub const WORST_CHUNKS_PER_PACKET: usize = (min_packet::link::RNS_MTU as usize)
    .div_ceil(MIN_BLE_MTU as usize - crate::ble::fragment::HEADER_SIZE);

/// The guaranteed share of ONE neighbour in the shared queue — one worst legal
/// packet. Smaller is not allowed: sending is atomic per packet
/// ([`BleTransportHandle::try_send_chunks_to`]), so a share that cannot fit a whole packet
/// would mean "this neighbour can never send".
pub const PER_PEER_RESERVE: usize = WORST_CHUNKS_PER_PACKET;

/// Depth of the "handle → radio" queue. This same number is the ceiling of fragments of
/// ONE packet on the addressed path: a packet that needs more chunks than the queue
/// holds in full will not get out even into an empty queue, and there is nothing to wait for
/// (see [`BleTransportHandle::send_packet_to`]).
///
/// `BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`: this used to be 64, which was not enough
/// for a reserve. Measurement 2026-09-01: three peers at MIN_BLE_MTU, one broadcast, radio
/// silent — the frame went out to **2 of 3 peers** (the first two took 56 of 64 slots,
/// the third needed 28 more). The decision —
/// **a reserve per peer**, and a reserve of one worst packet for each of
/// [`MAX_BLE_PEERS`] sets this depth.
///
/// The bytes are limited not by the depth but by the number of peers: to occupy many
/// slots, a neighbour must declare a SMALL MTU, and then its chunks are small too.
/// The upper bound of the payload in the queue is `MAX_BLE_PEERS` × share ×
/// chunk size, and the product holds the packet ceiling, not the depth.
pub const BLE_OUTBOUND_QUEUE_DEPTH: usize = MAX_BLE_PEERS * PER_PEER_RESERVE;

/// Period of the `sweep` of incomplete reassembly buffers (C3 TTL cleanup).
/// Less than `fragment::PARTIAL_BUFFER_TTL` ⇒ an expired buffer is evicted
/// at most one interval after the TTL expires.
const BLE_REASM_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Event/data FROM the radio (Kotlin/Mock) TO the handle.
#[derive(Debug)]
pub enum BleInbound {
    /// A peer is connected, GATT-MTU negotiated (D2: peer = identity hash).
    PeerConnected {
        /// The peer's identity hash.
        peer: [u8; ADDRESS_LEN],
        /// Negotiated GATT MTU, in bytes; sets the fragment size for sends.
        mtu: u16,
    },
    /// A peer is disconnected (all its addresses; identity level — D2).
    PeerDisconnected {
        /// The peer's identity hash.
        peer: [u8; ADDRESS_LEN],
    },
    /// A raw GATT chunk (after the identity handshake; the peer is already known).
    Chunk {
        /// Identity hash of the sending peer.
        from: [u8; ADDRESS_LEN],
        /// One fragment, header included, as read from GATT.
        chunk: Vec<u8>,
    },
}

/// Slots in the shared queue occupied by peers: `identity hash → number of chunks
/// that already lie in the queue and have not yet been thrown out by the radio`.
type Inflight = Arc<std::sync::Mutex<HashMap<[u8; ADDRESS_LEN], usize>>>;

/// One accounting slot in the shared queue, occupied by ONE chunk of a specific peer.
///
/// Accounting must end where the chunk actually leaves the queue, and it leaves
/// it at the radio — that is, in code we do not have. The only hook that does exist
/// there is `Drop`: the radio takes a [`BleOutbound`] from the channel and drops it
/// after writing it to GATT. So the counter is decremented not by the sender but by
/// this guard, which travels with the chunk.
#[derive(Debug)]
struct QueueSlot {
    inflight: Inflight,
    peer: [u8; ADDRESS_LEN],
}

impl Drop for QueueSlot {
    fn drop(&mut self) {
        let mut m = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                // An empty entry is a map grown by disconnects, not a
                // "neighbour with zero slots": no difference between them, yet memory is held.
                m.remove(&self.peer);
            }
        }
    }
}

/// One outbound chunk FROM the handle TO the radio (to a specific peer).
#[derive(Debug)]
pub struct BleOutbound {
    /// Identity hash of the destination peer.
    pub to: [u8; ADDRESS_LEN],
    /// One fragment, header included, sized to the peer's MTU.
    pub chunk: Vec<u8>,
    /// An accounting slot in the queue; freed when the radio drops the struct.
    /// Private field: only this module constructs `BleOutbound`, and the slot
    /// must be taken together with the chunk, not separately from it.
    _slot: Option<QueueSlot>,
}

impl BleOutbound {
    /// A chunk without an accounting slot, for tests that drive the radio
    /// side directly.
    #[cfg(test)]
    pub(crate) fn unaccounted(to: [u8; ADDRESS_LEN], chunk: Vec<u8>) -> Self {
        Self {
            to,
            chunk,
            _slot: None,
        }
    }
}

impl Clone for BleOutbound {
    /// A copy does NOT carry an accounting slot, and this is not an oversight: the slot
    /// is held
    /// by the original, and a second guard on the same slot would release it twice.
    /// A clone here is a data snapshot for diagnostics, not a second chunk in the queue.
    fn clone(&self) -> Self {
        Self {
            to: self.to,
            chunk: self.chunk.clone(),
            _slot: None,
        }
    }
}

/// The radio side: S3 FFI / `MockBleTransport` hold this in order to
/// feed inbound and drain outbound.
pub struct BleRadioPort {
    /// Where the radio pushes peer events and received chunks.
    pub inbound_tx: mpsc::Sender<BleInbound>,
    /// Where the radio takes chunks to write to GATT.
    pub outbound_rx: mpsc::Receiver<BleOutbound>,
}

/// identity-hash → negotiated GATT-MTU.
type BlePeers = Arc<RwLock<HashMap<[u8; ADDRESS_LEN], u16>>>;

/// Handle for `node_loop` (via `Iface::Ble`). The send methods fragment
/// and push into outbound; `recv` drains peer/packet events.
pub struct BleTransportHandle {
    events: mpsc::Receiver<TransportEvent>,
    peers: BlePeers,
    outbound_tx: mpsc::Sender<BleOutbound>,
    /// `QUEUE-2`: frames that did not reach the air because the outbound queue was not drained.
    ///
    /// Before this counter, BLE answered [`Transport::dropped_frames`] with the default
    /// zero, and on the Android config `MultiTransport[Ble, Auto]` the **per-interface
    /// breakdown was always `[0, 0]`** — exactly the number it had been created for
    /// ("which link is choking"). The drops were real all along and went
    /// to `trace!`, i.e. invisible even in the debug log.
    dropped: Arc<std::sync::atomic::AtomicU64>,
    /// `BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`: how many slots of the shared
    /// queue are occupied by each peer right now. Without this count the reserve would be
    /// only inside a single `broadcast`, while a neighbour is shortchanged precisely by the
    /// REMAINDER from previous calls — the queue does not empty by itself between calls.
    inflight: Inflight,
    _converter_task: JoinHandle<()>,
}

/// Start the BLE transport. Returns `(handle for node_loop,
/// radio port for S3/Mock)`. The converter task reassembles chunks →
/// `try_parse_packet` → `TransportEvent` (mirror of `data::recv_loop`).
pub fn start_ble_transport() -> (BleTransportHandle, BleRadioPort) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<BleInbound>(64);
    let (outbound_tx, outbound_rx) = mpsc::channel::<BleOutbound>(BLE_OUTBOUND_QUEUE_DEPTH);
    let (events_tx, events_rx) = mpsc::channel::<TransportEvent>(64);
    let peers: BlePeers = Arc::new(RwLock::new(HashMap::new()));
    let peers_conv = Arc::clone(&peers);

    let converter_task = tokio::spawn(async move {
        let mut reasm = BleReassembler::new();
        let mut sweep_tick = tokio::time::interval(BLE_REASM_SWEEP_INTERVAL);
        sweep_tick.tick().await; // skip the immediate tick (there are no buffers yet)
        loop {
            let ev = tokio::select! {
                maybe_ev = inbound_rx.recv() => match maybe_ev {
                    Some(ev) => ev,
                    None => break,
                },
                _ = sweep_tick.tick() => {
                    // C3: evict incomplete partial buffers older than the TTL
                    // without waiting for PeerDisconnected (slow-drip DoS).
                    reasm.sweep(Instant::now());
                    continue;
                }
            };
            match ev {
                BleInbound::PeerConnected { peer, mtu } => {
                    // `BLE-HANDLE-PEER-MAP-UNCAPPED`: a new peer beyond the ceiling is
                    // rejected; an already known one updates its MTU as before.
                    {
                        let mut m = peers_conv.write().await;
                        if !m.contains_key(&peer) && m.len() >= MAX_BLE_PEERS {
                            tracing::debug!(
                                cap = MAX_BLE_PEERS,
                                "ble: peer cap reached, PeerConnected dropped"
                            );
                            continue;
                        }
                        m.insert(peer, mtu);
                    }
                    if events_tx
                        .send(TransportEvent::PeerConnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::PeerDisconnected { peer } => {
                    peers_conv.write().await.remove(&peer);
                    // SEC-2: clean partial fragments of a disconnected
                    // peer, otherwise `reasm.buffers` accumulates garbage for long-gone
                    // peers (memory leak).
                    reasm.clear_peer(peer);
                    if events_tx
                        .send(TransportEvent::PeerDisconnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::Chunk { from, chunk } => match reasm.receive_fragment(&chunk, from) {
                    Ok(Some(packet)) => match try_parse_packet(&packet) {
                        Some(ip) => {
                            if events_tx
                                .send(TransportEvent::Packet {
                                    from: TransportAddr::Ble(from),
                                    packet: Box::new(ip),
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        None => {
                            trace!(len = packet.len(), "ble: unparseable packet dropped")
                        }
                    },
                    Ok(None) => {}
                    Err(e) => trace!(error = %e, "ble: bad fragment dropped"),
                },
            }
        }
    });

    (
        BleTransportHandle {
            events: events_rx,
            peers,
            outbound_tx,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            _converter_task: converter_task,
        },
        BleRadioPort {
            inbound_tx,
            outbound_rx,
        },
    )
}

/// `BLE-SEND-ERROR-REASON-LOST`: why the frame did not go out. Previously
/// `send_packet_to` returned a bare `bool`, and all the reasons collapsed for the
/// caller into a single `ErrorKind::BrokenPipe` — it was impossible to tell
/// "retry later" from "retrying is pointless", although they are cured differently.
///
/// The reason strings live here in a single instance: both the log (`note_drop`)
/// and the `io::Error` text read them, so they cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFailure {
    /// A packet longer than the whole outbound queue. More slots than exist in total will
    /// never be freed ⇒ a retry is pointless; this is a property of the packet.
    TooLongForQueue,
    /// The channel is closed — the radio dropped off. Nothing to retry until a reconnect.
    RadioGone,
    /// The queue did not drain within `SEND_ENQUEUE_TIMEOUT`. The congestion is temporary —
    /// the **only** reason for which a retry makes sense.
    QueueStalled,
    /// Broadcast: there is not enough free space for the whole packet.
    BroadcastQueueFull,
    /// Broadcast: the slot was being checked, but was taken before `try_send`.
    BroadcastRaceLost,
    /// Broadcast: THIS peer's share is exhausted, although there is space in the queue.
    /// A separate reason from [`Self::BroadcastQueueFull`], because the diagnosis
    /// is different: there the queue is full of everyone, here the neighbour used its own.
    PeerReserveSpent,
}

impl SendFailure {
    fn why(self) -> &'static str {
        match self {
            Self::TooLongForQueue => "packet is longer than the whole outbound queue",
            Self::RadioGone => "outbound channel closed (radio gone)",
            Self::QueueStalled => "outbound queue is not draining",
            Self::BroadcastQueueFull => "queue cannot hold the whole packet (broadcast)",
            Self::BroadcastRaceLost => "try_send refused after the capacity check",
            Self::PeerReserveSpent => "the peer's share of the queue is spent (broadcast)",
        }
    }

    /// Discriminator for the caller. `TimedOut` — "retry", the rest —
    /// "retrying is pointless"; `InvalidInput` separates a refusal due to a property of the
    /// packet from a refusal due to the state of the radio.
    fn kind(self) -> io::ErrorKind {
        match self {
            Self::TooLongForQueue => io::ErrorKind::InvalidInput,
            Self::RadioGone => io::ErrorKind::BrokenPipe,
            Self::QueueStalled
            | Self::BroadcastQueueFull
            | Self::BroadcastRaceLost
            | Self::PeerReserveSpent => io::ErrorKind::TimedOut,
        }
    }

    fn to_io_error(self) -> io::Error {
        io::Error::new(self.kind(), self.why())
    }
}

impl BleTransportHandle {
    /// How many BLE peers are connected.
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// How many slots of the shared queue are guaranteed to EACH of the `active` neighbours.
    ///
    /// The share is computed from the number of active peers, not from a constant, and this is not
    /// decoration: with a single neighbour, taking the queue from it serves nobody —
    /// it is entitled to occupy it whole and gives up its share exactly as
    /// others appear. `active = 0` never occurs in calls (a share is needed
    /// only when someone is sent to), but the division must be defined here too.
    fn share_per_peer(active: usize) -> usize {
        BLE_OUTBOUND_QUEUE_DEPTH / active.max(1)
    }

    /// Occupy `n` slots in the queue under `peer`.
    ///
    /// `limit` — the ceiling of its share; `None` = account without a check. Accounting is needed
    /// by BOTH paths (otherwise the share is computed from an incomplete picture); the check
    /// applies only to broadcast: the addressed path has its own guard, one reservation of
    /// `permit`s for the whole call with a single timeout, and a second ceiling on top of
    /// it would turn "wait and go" into "refuse".
    ///
    /// Returns a guard per slot. If they did not reach the queue, the guards
    /// are dropped and the slots return by themselves; there is no separate rollback by
    /// construction.
    fn claim(
        &self,
        peer: [u8; ADDRESS_LEN],
        n: usize,
        limit: Option<usize>,
    ) -> Option<Vec<QueueSlot>> {
        {
            let mut m = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let used = m.get(&peer).copied().unwrap_or(0);
            if let Some(limit) = limit {
                if used + n > limit {
                    return None;
                }
            }
            *m.entry(peer).or_insert(0) += n;
        }
        Some(
            (0..n)
                .map(|_| QueueSlot {
                    inflight: Arc::clone(&self.inflight),
                    peer,
                })
                .collect(),
        )
    }

    /// Fragment the packet under the peer's MTU and push the chunks into outbound.
    /// `false` = the outbound channel is closed (the radio dropped off) or waiting for
    /// a slot exceeded [`SEND_ENQUEUE_TIMEOUT`].
    ///
    /// The addressed path. The ceiling is mandatory: `outbound_rx` is drained by the Kotlin radio,
    /// and if it stopped draining, an unbounded `send().await` hung the
    /// whole `node_loop` (`F12-TX-STALL-UNBOUNDED-AWAIT`, same class as
    /// `tcp_client`/`tcp_server`).
    ///
    /// **Guarantee: "either all fragments of the packet reach the queue, or not one
    /// of them"** (`BLE-SEND-PACKET-TO-NOT-ATOMIC`). Previously the method sent chunks one
    /// by one and on failure did `return false` IN THE MIDDLE of the loop: the prefix stayed
    /// in the queue and went out on the air. That is worse than losing the packet. The receiving
    /// [`BleReassembler`] keys the buffer by the pair `(sender, total)` and resets its
    /// state only on a mismatch of `total`, so the tail of a truncated packet survives
    /// the next packet of the SAME size, and after one more a chimera of halves of two
    /// different messages is assembled, with a valid
    /// header: `try_parse_packet` accepts it.
    ///
    /// The mechanism is capacity reservation, not a `capacity()` check at the start.
    /// The method is async and by construction assumes that the queue is DRAINED during
    /// sending (that is what [`SEND_ENQUEUE_TIMEOUT`] is for);
    /// a bare check "too few slots now ⇒ refuse" would turn "wait and go" into
    /// "refuse at once" — a regression of useful behaviour. So we take
    /// `chunks.len()` permits via [`mpsc::Sender::reserve`] — they wait in exactly the same way —
    /// and only after collecting ALL of them hand over the data. If at least one was
    /// missing ⇒ the `permits` are dropped, the slots return to the queue, and nothing went
    /// onto the air.
    ///
    /// A side benefit: `Permit::send` is synchronous, so the chunks land in the queue
    /// one after another. Two parallel `send_to` calls to the same peer can no longer
    /// interleave their fragments (for packets of equal `total` this was the same
    /// chimera).
    ///
    /// The price is honest: two parallel senders whose packets together do not fit into the
    /// queue may each hold half of a reservation and both be refused. They cannot hang, though —
    /// the WHOLE set of reservations is bounded by one
    /// [`SEND_ENQUEUE_TIMEOUT`], after which the holder releases its slots —
    /// but while a reservation is held, `capacity()` is understated, and the broadcast path
    /// ([`Self::try_send_chunks_to`]) refuses more often. Today this is unreachable:
    /// `node_loop` owns the transport exclusively and calls `send_to` from one
    /// task, so this is a property of the API's shape, not a live bug.
    async fn send_packet_to(
        &self,
        peer: [u8; ADDRESS_LEN],
        mtu: u16,
        bytes: &[u8],
    ) -> Result<(), SendFailure> {
        let chunks = BleFragmenter::new(mtu).fragment_packet(bytes);
        // A packet that would not fit even into an empty queue has nothing to wait for: more
        // slots than exist in total will never be freed. Without this branch such a
        // packet would silently hang for SEND_ENQUEUE_TIMEOUT and only then be refused.
        if chunks.len() > self.outbound_tx.max_capacity() {
            return Err(self.note_drop(peer, SendFailure::TooLongForQueue));
        }
        // `BLE-SEND-RESERVE-TIMEOUT-MULTIPLIES-PER-FRAGMENT`: the timeout is ONE for the
        // whole call, not per iteration. With a timeout inside the loop, the upper bound of
        // `send_to` was `chunks.len() × SEND_ENQUEUE_TIMEOUT`, and the neighbour held both
        // handles: the number of fragments is set by its MTU (28 at minimum GATT-MTU 23),
        // and the drain pace by its connection interval (up to
        // 4 s). At such a pace each single wait fit within 5 s,
        // i.e. the guard never fired, and the sum hung `node_loop` for
        // minutes — a new instance of `F12-TX-STALL-UNBOUNDED-AWAIT`, the very thing
        // the ceiling was introduced for.
        let reserve_all = async {
            let mut permits = Vec::with_capacity(chunks.len());
            for _ in 0..chunks.len() {
                match self.outbound_tx.reserve().await {
                    Ok(permit) => permits.push(permit),
                    Err(_) => return Err(SendFailure::RadioGone),
                }
            }
            Ok(permits)
        };
        let permits = match tokio::time::timeout(SEND_ENQUEUE_TIMEOUT, reserve_all).await {
            Ok(Ok(permits)) => permits,
            Ok(Err(why)) => return Err(self.note_drop(peer, why)),
            Err(_) => return Err(self.note_drop(peer, SendFailure::QueueStalled)),
        };
        // Accounting without a ceiling: the slots are already reserved by the `permit`s above, and
        // refusing here would be too late. `None` cannot be returned — with
        // `limit: None` there is no check at all.
        let slots = self
            .claim(peer, chunks.len(), None)
            .expect("accounting without a ceiling does not refuse");
        for ((permit, chunk), slot) in permits.into_iter().zip(chunks).zip(slots) {
            permit.send(BleOutbound {
                to: peer,
                chunk,
                _slot: Some(slot),
            });
        }
        Ok(())
    }

    /// `QUEUE-2`: the frame did not go out on the air. We count and **name the peer** — the sum
    /// answers "how many" but not "who is choking", and that is cured differently.
    ///
    /// The address prefix is formatted by hand: `hex` is in `min-transport` only as a
    /// dev-dependency, and pulling it into the production graph for a log line is
    /// disproportionate. The `tracing` fields are evaluated lazily (only if the level is
    /// enabled), so the allocation costs nothing on the hot path.
    fn note_drop(&self, peer: [u8; ADDRESS_LEN], why: SendFailure) -> SendFailure {
        self.dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::debug!(
            peer = %peer[..4].iter().fold(String::new(), |mut s, b| {
                use std::fmt::Write;
                let _ = write!(s, "{b:02x}");
                s
            }),
            reason = why.why(),
            "ble: frame dropped, did not go on air"
        );
        why
    }

    /// Best-effort variant for broadcast: waiting for the writer is not allowed at all.
    ///
    /// Atomicity per packet: first we check that there is enough free space for
    /// ALL fragments, and only then push. Otherwise a half-sent packet would leave
    /// the peer with a half-assembled buffer (`BleReassembler` keys by
    /// `(sender, total)`, and the next packet of the same `total` would conflict
    /// with the tail of the previous one).
    ///
    /// The fragments arrive already cut: [`Self::fanout`] cuts once per
    /// distinct MTU, not once per peer.
    fn try_send_chunks_to(
        &self,
        peer: [u8; ADDRESS_LEN],
        chunks: Vec<Vec<u8>>,
        active_peers: usize,
    ) -> bool {
        // The share is asked FIRST, before the free capacity, and the order carries
        // meaning: a neighbour that used up its own must be refused even when the
        // queue is half empty — otherwise it is not a reserve, but "whoever got there first".
        let Some(slots) = self.claim(peer, chunks.len(), Some(Self::share_per_peer(active_peers)))
        else {
            self.note_drop(peer, SendFailure::PeerReserveSpent);
            return false;
        };
        if self.outbound_tx.capacity() < chunks.len() {
            self.note_drop(peer, SendFailure::BroadcastQueueFull);
            return false;
        }
        for (chunk, slot) in chunks.into_iter().zip(slots) {
            if self
                .outbound_tx
                .try_send(BleOutbound {
                    to: peer,
                    chunk,
                    _slot: Some(slot),
                })
                .is_err()
            {
                self.note_drop(peer, SendFailure::BroadcastRaceLost);
                return false;
            }
        }
        true
    }
    /// Send `bytes` to all peers except `except`.
    ///
    /// `broadcast` and `broadcast_except` were a copy-paste of one loop with one
    /// variation — a snapshot filter. Besides, the cutting is now done ONCE
    /// per distinct MTU, not anew for each peer: peers almost always have the
    /// same `DEFAULT_BLE_MTU`, and with N peers this was N full
    /// fragmentations of one packet.
    async fn fanout(&self, except: Option<[u8; ADDRESS_LEN]>, bytes: &[u8]) -> usize {
        // Active peers are counted BEFORE the `except` filter, recipients — after.
        // The share divisor is all connected peers, not the recipients of this frame: a slot
        // in the queue is taken also by the one we are skipping now, and its chunks
        // went nowhere. Counting by recipients would mean changing the share from
        // frame to frame with an unchanged set of neighbours.
        let (active_peers, snapshot): (usize, Vec<([u8; ADDRESS_LEN], u16)>) = {
            let m = self.peers.read().await;
            (
                m.len(),
                m.iter()
                    .filter(|(p, _)| except != Some(**p))
                    .map(|(p, mtu)| (*p, *mtu))
                    .collect(),
            )
        };
        let mut by_mtu: BTreeMap<u16, Vec<Vec<u8>>> = BTreeMap::new();
        let mut sent = 0;
        for (peer, mtu) in snapshot {
            let chunks = by_mtu
                .entry(mtu)
                .or_insert_with(|| BleFragmenter::new(mtu).fragment_packet(bytes))
                .clone();
            if self.try_send_chunks_to(peer, chunks, active_peers) {
                sent += 1;
            }
        }
        sent
    }
}

impl Transport for BleTransportHandle {
    /// `ANNOUNCE-CAP-BANDWIDTH`: **we do not know**, and that is the answer, not an omission.
    ///
    /// The temptation to answer "BLE ≈ this much" is great, but the bandwidth of GATT notifications
    /// cannot be derived from what is here. It equals `payload_per_event /
    /// connection_interval`, where the payload is taken from the negotiated MTU (we have it,
    /// per-peer), while the `connection_interval` is chosen by the controller and no layer
    /// we can reach exposes it. The spread of the interval is 7.5 ms…4 s, i.e. more than two
    /// orders of magnitude: a number assembled from the MTU and an assumption about the interval
    /// would be a guess with less accuracy than the limiter itself.
    ///
    /// Until the interval is delivered from the Android side, the bandwidth is set by the operator
    /// via `announce.capacity_bps`. Once the interval is available, it will be computed here.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    /// `RELAY-DOES-NOT-CHECK-MTU`: **we know, and it is not 500 B.**
    ///
    /// The GATT-MTU has nothing to do with it — it sets the size of a CHUNK, not of a packet:
    /// a Reticulum frame is cut by [`BleFragmenter`] and reassembled, so
    /// fragmentation is transparent to the upper layer. The ceiling is set by the receiving
    /// side, and it is named as a constant — [`crate::ble::fragment::
    /// MAX_REASSEMBLY_BYTES`]: the reassembler rejects a buffer above it.
    ///
    /// The answer is confident, not "probably", because both ends of the BLE link are Min:
    /// the peer is identified by identity hash in the handshake; the fragment format is ours.
    /// A foreign RNS node cannot be on this link by construction — unlike
    /// TCP and AutoInterface, which answer `None`.
    fn mtu(&self) -> Option<usize> {
        Some(crate::ble::fragment::MAX_REASSEMBLY_BYTES)
    }

    /// `QUEUE-2`: before this method BLE answered with the default zero, and the breakdown
    /// of `MultiTransport` on Android was `[0, 0]` despite live drops.
    fn dropped_frames(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.fanout(None, &bytes).await
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Ble(_))
    }

    /// TASK-435: every peer here is behind one interface, [`InterfaceKind::Ble`].
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress.admits(InterfaceKind::Ble) {
            Transport::broadcast_except(self, except, bytes).await
        } else {
            0
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        // Ble except → exclude this peer; an address that is not ours →
        // broadcast to everyone (correct relay fan-out on another iface).
        let except_id = match except {
            TransportAddr::Ble(id) => Some(id),
            _ => None,
        };
        self.fanout(except_id, &bytes).await
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Ble(peer) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BleTransportHandle supports only Ble addresses",
            ));
        };
        let mtu = {
            let m = self.peers.read().await;
            *m.get(&peer)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "BLE peer not found"))?
        };
        self.send_packet_to(peer, mtu, &bytes)
            .await
            .map_err(SendFailure::to_io_error)
    }

    /// TASK-345: one recipient of [`Self::broadcast`]'s fan-out — the same
    /// per-peer share and the same drop on a full queue, no waiting.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Ble(peer) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BleTransportHandle supports only Ble addresses",
            ));
        };
        let (active_peers, mtu) = {
            let m = self.peers.read().await;
            let mtu = *m
                .get(&peer)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "BLE peer not found"))?;
            (m.len(), mtu)
        };
        let chunks = BleFragmenter::new(mtu).fragment_packet(&bytes);
        if self.try_send_chunks_to(peer, chunks, active_peers) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "BleTransportHandle: outbound queue full, frame dropped",
            ))
        }
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        self.events.recv().await
    }
}
