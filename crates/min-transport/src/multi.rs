// SPDX-License-Identifier: Apache-2.0
//! `MultiTransport` — a fan-out wrapper over `Vec<Iface>`.
//!
//! Step 6 (S0). `node_loop<T: Transport>` stays generic: the tests
//! (`propagation_client`/`propagation_node`/`node_loop_stress`) supply
//! their own `impl Transport` directly — changing the signature to
//! `Vec<Iface>` would break exactly these e2e tests, i.e. the gate
//! of S0 wire-neutrality. `MultiTransport` itself `impl Transport` ⇒
//! one `T`, the fan-out is hidden inside, zero changes at the call sites.
//!
//! N=1 ⇒ a transparent forwarder (wire-neutral — proven by
//! the green `attachment_e2e`/`ifac_e2e`/`resource_e2e`/`propagation_*`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::{poll_fn, Future};
use std::io;
use std::sync::Mutex;
use std::task::Poll;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::iface::Iface;
use crate::interface_kind::InterfaceSet;
use crate::transport::{Transport, TransportAddr, TransportEvent};

mod switch;
pub use switch::{Applied, IfaceSwitch, TransportGone};
use switch::{IfaceChange, SwitchRequest};

/// LRU cap of the table (BLE rate is slow — memory is not under pressure).
const TUNNEL_CAP: usize = 256;
/// Entry TTL: longer — false drops of legitimate traffic; shorter — a loop
/// gets through twice. ~30s covers the relay RTT of a heterogeneous mesh with margin.
const TUNNEL_TTL: Duration = Duration::from_secs(30);

/// G9 tunnel-table: anti-loop for a heterogeneous relay (BLE↔Wi-Fi).
///
/// Activated **only when `ifaces.len() ≥ 2`** and **only on the
/// relay path** (`broadcast_except` — node.rs:499/508/520
/// `prepare_relayed_*`; self-announce goes through `broadcast` and is NOT
/// deduplicated ⇒ legitimate retransmissions survive). N=1 ⇒ transparent
/// (S0 invariant: Reticulum hop-limit/`broadcast_except(from)`/
/// `our_transport_id` already anti-loop single-iface).
///
/// Key = trunc-16 SHA-256 of the raw relay packet (Reticulum trunc-hash
/// convention). The same packet arriving via a loop ⇒ the same hash ⇒ relay
/// is suppressed (the RNS semantics of "transport has already processed the packet").
#[derive(Default)]
pub struct TunnelTable {
    /// NOT an address: the key is a truncated SHA-256 of the relay packet itself, it stays
    /// 16 bytes when the address is extended.
    seen: HashMap<[u8; 16], Instant>,
}

impl TunnelTable {
    /// `true` ⇒ this packet has already been relayed within the TTL (a loop —
    /// do not relay again). `false` ⇒ first time (recorded, relay).
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: expiry is read **at its own
    /// entry**, not by an unconditional `retain` of the whole map on every
    /// relay packet. The previous order made two full passes per packet:
    /// `retain` (46% of the call) and `min_by_key` on eviction (30%) — against 20%
    /// for the mandatory SHA-256; on an occupied table the share of `retain` grew
    /// 0.121 → 0.329 → 0.759 at occupancy 16 → 64 → 256 (release, N=100 000,
    /// 7 repetitions, median).
    ///
    /// The comment "cheap at cap=256" described ONE pass and was correct about
    /// it: the cost is not in the size of the map, but in the fact that there are as many passes
    /// as there are packets. The decision did not change — an entry past its TTL
    /// is read here exactly as it was read by the absence left after `retain`.
    fn already_relayed(&mut self, bytes: &[u8]) -> bool {
        let now = Instant::now();
        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);

        if let Some(seen_at) = self.seen.get_mut(&key) {
            if now.duration_since(*seen_at) < TUNNEL_TTL {
                return true;
            }
            // The entry has expired — this is the same case as "never seen".
            *seen_at = now;
            return false;
        }
        self.make_room(now);
        self.seen.insert(key, now);
        false
    }

    /// Free space for a new entry: first remove the expired ones, and only if
    /// that did not help — evict the oldest. Both full passes live here,
    /// that is, once per [`TUNNEL_CAP`] insertions, not once per packet.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < TUNNEL_CAP {
            return;
        }
        self.seen.retain(|_, t| now.duration_since(*t) < TUNNEL_TTL);
        if self.seen.len() >= TUNNEL_CAP {
            if let Some(oldest) = self.seen.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                self.seen.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tunnel_table_tests {
    use super::*;

    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: moving expiry to the entry does not
    /// change decisions. A duplicate within the window is suppressed, a unique packet passes,
    /// and the table does not outgrow the cap.
    #[test]
    fn dedup_decision_survives_the_lazy_expiry() {
        let mut t = TunnelTable::default();
        assert!(!t.already_relayed(b"first"), "first time — relay");
        assert!(t.already_relayed(b"first"), "loop copy — suppress");
        assert!(!t.already_relayed(b"second"), "another packet passes");
    }

    #[test]
    fn table_stays_within_the_cap() {
        let mut t = TunnelTable::default();
        let probes = TUNNEL_CAP * 4;
        for i in 0..probes {
            assert!(
                !t.already_relayed(&i.to_be_bytes()),
                "packet {i} is unique — must pass"
            );
            assert!(t.seen.len() <= TUNNEL_CAP, "ceiling breached at {i}");
        }
        // Execution proof: the insertion path was passed by each of the probes
        // iterations, that is, the cap was held, not "zero attempts".
        assert_eq!(t.seen.len(), TUNNEL_CAP);
        assert_eq!(probes, TUNNEL_CAP * 4);
    }

    /// The entry key, computed WITHOUT a call to [`TunnelTable::already_relayed`].
    ///
    /// Otherwise checking "is the entry there" would be impossible: the predicate itself on a
    /// miss INSERTS the entry and thereby evicts another — the instrument would change
    /// what it measures. The formula is repeated by hand (a literal tripwire): a change
    /// of the key in the code must turn red here, not be inherited.
    fn key_of(bytes: &[u8]) -> [u8; 16] {
        let digest = Sha256::digest(bytes);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }

    /// `TUNNEL-CAP-EVICTION-UNMEASURED`: the cost of the cap — measured, not estimated.
    ///
    /// **What exactly is measured.** The backlog entry asked "do 257
    /// distinct packets give relay loops". The instrument here answers half of it,
    /// the part that lives in this module: **how many suppression entries are lost, and
    /// at which packet number**. It does not show the topological consequence
    /// and does not pretend that it does.
    ///
    /// **The result is a window in packets, not in seconds.** Eviction
    /// is one-for-one: each packet beyond the cap removes exactly one earlier
    /// entry, while the TTL is alive. That is, loop suppression holds not
    /// by [`TUNNEL_TTL`] but by `TUNNEL_CAP` relay packets — whichever is shorter, that one
    /// applies.
    ///
    /// Both arms are required: without the first, a table that loses entries before
    /// the cap would be green; without the second, a table that does not lose them at all.
    #[test]
    fn suppression_window_is_the_cap_in_packets_not_the_ttl() {
        // Literal tripwire: the numbers are written out by hand, not taken from the same
        // constants the code computes with — otherwise the test would follow them and would
        // not turn red on a value change. The rate above which the window is capped by the cap
        // rather than by the TTL is also read from here: 256 / 30 s ≈ 8.5 relay packets
        // per second.
        assert_eq!(TUNNEL_CAP, 256);
        assert_eq!(TUNNEL_TTL, Duration::from_secs(30));

        let mut t = TunnelTable::default();
        let victim: &[u8] = b"echo of a relayed packet";
        assert!(!t.already_relayed(victim), "first encounter — relay");

        // Arm 1: the cap minus one entry — the victim is still in place.
        let mut inserted = 0usize;
        for i in 0..TUNNEL_CAP - 1 {
            assert!(!t.already_relayed(&(i as u64).to_be_bytes()));
            inserted += 1;
        }
        assert_eq!(
            inserted,
            TUNNEL_CAP - 1,
            "reference: this many inserts passed"
        );
        assert_eq!(t.seen.len(), TUNNEL_CAP);
        assert!(
            t.seen.contains_key(&key_of(victim)),
            "before the ceiling the entry must live: TTL {TUNNEL_TTL:?} has not expired"
        );

        // Arm 2: one more foreign packet — and the victim is evicted, although its TTL is intact.
        assert!(!t.already_relayed(&(u64::MAX).to_be_bytes()));
        assert_eq!(t.seen.len(), TUNNEL_CAP, "the ceiling did not move");
        assert!(
            !t.seen.contains_key(&key_of(victim)),
            "the entry survived the {TUNNEL_CAP}th packet — the window is wider than the ceiling"
        );

        // The consequence the measurement was for: the same byte-for-byte frame,
        // arriving via the loop, is now relayed a SECOND time.
        assert!(
            !t.already_relayed(victim),
            "suppression lost — this is the price of eviction"
        );
        // Exactly a second time, not endlessly: the repeat insertion restored
        // the entry, and a third copy is suppressed again. The duplicate is bounded.
        assert!(
            t.already_relayed(victim),
            "after re-learning — suppressed again"
        );
    }
}

/// A node holds several interfaces at once (Step 6: BLE +
/// AutoInterface). The send methods fan out to all of them; `recv` merges
/// the events of all `Iface`s into one stream (dep-free select_all).
pub struct MultiTransport {
    ifaces: Vec<Iface>,
    /// Round-robin start for the `recv` poll — otherwise `ifaces[0]` would starve
    /// the others under load (advisor).
    next: usize,
    /// TASK-269: interfaces whose event stream ended, in the order of
    /// `ifaces`. `recv` skips them and ends only when all have.
    closed: Vec<bool>,
    /// G9. A `Mutex` because `broadcast_except` = `&self` (trait); it is locked
    /// BRIEFLY (sync hash+check), the guard is dropped BEFORE the async fan-out —
    /// no holding across an await.
    tunnel: Mutex<TunnelTable>,
    /// TASK-477: the peers each interface has reported up and not yet down,
    /// in the order of `ifaces`. A detached interface reports nothing more,
    /// so these are the peers its detach reports down for it.
    peers: Vec<HashSet<TransportAddr>>,
    /// TASK-477: the `PeerDisconnected`s of a detach, handed up before
    /// anything else.
    pending: VecDeque<TransportEvent>,
    /// TASK-477: requests of the [`IfaceSwitch`], if one was made.
    switch_rx: Option<tokio::sync::mpsc::UnboundedReceiver<SwitchRequest>>,
}

/// What one poll of [`MultiTransport::recv`] found.
enum Polled {
    /// A switch request, or `None` once every [`IfaceSwitch`] is dropped.
    Switch(Option<SwitchRequest>),
    /// An event of the interface at this index.
    Event(usize, TransportEvent),
    /// Nothing can come any more.
    End,
}

impl MultiTransport {
    /// `F12-BROADCAST-DROP-UNCOUNTED`: how many frames each dropped
    /// interface, in the order of `ifaces`. A total without a breakdown names "how many",
    /// but not "who", and the cure for an overloaded TCP peer and for BLE is different.
    pub fn dropped_frames_per_iface(&self) -> Vec<u64> {
        self.ifaces.iter().map(|i| i.dropped_frames()).collect()
    }

    /// # Panics
    /// If `ifaces` is empty: `recv` on an empty set would park
    /// forever (`Poll::Pending`) — this is a lockup; we catch it at construction,
    /// not at runtime (advisor).
    pub fn new(ifaces: Vec<Iface>) -> Self {
        assert!(
            !ifaces.is_empty(),
            "MultiTransport requires ≥1 Iface (an empty set → recv-lockup)"
        );
        Self {
            closed: vec![false; ifaces.len()],
            peers: vec![HashSet::new(); ifaces.len()],
            ifaces,
            next: 0,
            tunnel: Mutex::new(TunnelTable::default()),
            pending: VecDeque::new(),
            switch_rx: None,
        }
    }

    /// TASK-477: a handle that adds and removes interfaces while the node
    /// loop runs on this transport. The requests are applied by
    /// [`Transport::recv`], which the node loop polls every turn.
    ///
    /// While a switch lives the transport does not end for want of
    /// interfaces: with none left, `recv` waits for the next attach. It ends
    /// as before once every interface it has ended by itself, and with none
    /// left once every switch is dropped.
    pub fn switch(&mut self) -> IfaceSwitch {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.switch_rx = Some(rx);
        IfaceSwitch { tx }
    }

    /// Apply one switch request, then acknowledge it. A detached handle is
    /// dropped before the acknowledgement, so its sockets and channels are
    /// closed by the time the caller builds the next one.
    fn apply(&mut self, request: SwitchRequest) {
        match request.change {
            IfaceChange::Attach(iface) => {
                self.ifaces.push(*iface);
                self.closed.push(false);
                self.peers.push(HashSet::new());
            }
            IfaceChange::Detach(kind) => self.remove_where(|iface| iface.kind() == kind),
            IfaceChange::DetachTcpClient(peer) => self.remove_where(
                |iface| matches!(iface, Iface::Client(client) if client.peer_addr() == peer),
            ),
        }
        // The caller gave up waiting: the change stands all the same.
        let _ = request.applied.send(());
    }

    /// Drop every interface `gone` picks; each peer it had reported up and
    /// not yet down is reported down once.
    fn remove_where(&mut self, gone: impl Fn(&Iface) -> bool) {
        let mut idx = 0;
        while idx < self.ifaces.len() {
            if !gone(&self.ifaces[idx]) {
                idx += 1;
                continue;
            }
            drop(self.ifaces.remove(idx));
            self.closed.remove(idx);
            let peers = self.peers.remove(idx);
            self.pending
                .extend(peers.into_iter().map(TransportEvent::PeerDisconnected));
        }
        if self.next >= self.ifaces.len() {
            self.next = 0;
        }
    }

    /// TASK-477: whether an interface of `kind` is in the set.
    pub fn has_kind(&self, kind: crate::interface_kind::InterfaceKind) -> bool {
        self.ifaces.iter().any(|i| i.kind() == kind)
    }

    /// Keep the per-interface peer set in step with what goes up.
    fn note_peer(&mut self, idx: usize, event: &TransportEvent) {
        match event {
            TransportEvent::PeerConnected(addr) => {
                self.peers[idx].insert(*addr);
            }
            TransportEvent::PeerDisconnected(addr) => {
                self.peers[idx].remove(addr);
            }
            TransportEvent::Packet { .. } => {}
        }
    }

    /// One poll over the switch and every interface still open; see
    /// [`Transport::recv`] for the order and the end.
    async fn poll_once(&mut self) -> Polled {
        let len = self.ifaces.len();
        let start = self.next;
        if len > 0 {
            self.next = (self.next + 1) % len;
        }

        let closed = &mut self.closed;
        let switch_rx = &mut self.switch_rx;
        let mut futs: Vec<_> = self.ifaces.iter_mut().map(|i| Box::pin(i.recv())).collect();

        poll_fn(|cx| {
            if let Some(rx) = switch_rx.as_mut() {
                if let Poll::Ready(request) = rx.poll_recv(cx) {
                    return Poll::Ready(Polled::Switch(request));
                }
            }
            for off in 0..len {
                let idx = (start + off) % len;
                if closed[idx] {
                    continue;
                }
                match futs[idx].as_mut().poll(cx) {
                    Poll::Ready(Some(ev)) => return Poll::Ready(Polled::Event(idx, ev)),
                    Poll::Ready(None) => closed[idx] = true,
                    Poll::Pending => {}
                }
            }
            let ended = if len == 0 {
                switch_rx.is_none()
            } else {
                closed.iter().all(|c| *c)
            };
            if ended {
                Poll::Ready(Polled::End)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

/// Dep-free concurrent join: polls all futures at once until ready
/// and returns the sum of their `usize` outputs. Unlike a sequential
/// await loop, a slow/half-dead iface no longer serialises the fan-out behind
/// itself — the total latency = the slowest single iface, not the sum of all.
/// Zero new deps (the same `poll_fn` pattern as in `recv`). Completed
/// futures are not polled again (the `done[i]` gate).
///
/// Head-of-line blocking of live-but-slow ones is removed here. A hung iface, in the shared
/// return, no longer holds it, but NOT because of a timeout: all four `broadcast`s under
/// this join enqueue the frame with a **non-blocking** `try_send` and drop
/// it on overflow (`ServerSender::broadcast`, `TcpClientHandle::
/// broadcast`, `BleTransportHandle::broadcast`, a UDP datagram
/// `auto_iface`) — `F12-TX-STALL-UNBOUNDED-AWAIT`. `SEND_ENQUEUE_TIMEOUT`
/// does not belong here: it guards `send_to`/`send_to_peer`, and those do not go through
/// `join_sum`. The price is a dropped frame, not a hung node; the counter
/// of drops: see `dropped_frames`. A per-socket dead marker (do not poll a dead
/// socket at all) remains an optimisation, not a correctness matter.
async fn join_sum<F: Future<Output = usize>>(futs: Vec<F>) -> usize {
    let mut pinned: Vec<_> = futs.into_iter().map(Box::pin).collect();
    let mut done: Vec<Option<usize>> = vec![None; pinned.len()];
    poll_fn(|cx| {
        let mut all_ready = true;
        for (i, f) in pinned.iter_mut().enumerate() {
            if done[i].is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(n) => done[i] = Some(n),
                    Poll::Pending => all_ready = false,
                }
            }
        }
        if all_ready {
            Poll::Ready(done.iter().map(|d| d.unwrap_or(0)).sum())
        } else {
            Poll::Pending
        }
    })
    .await
}

impl Transport for MultiTransport {
    /// `F12-BROADCAST-DROP-UNCOUNTED`: the total over interfaces. The breakdown is given by
    /// [`MultiTransport::dropped_frames_per_iface`] — on a multi-interface
    /// node the total does not answer "which link is choking".
    fn dropped_frames(&self) -> u64 {
        self.ifaces.iter().map(|i| i.dropped_frames()).sum()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: the NARROWEST of the known bands, not the sum.
    ///
    /// A sum would be wrong for the question's meaning: the announce goes via broadcast to
    /// ALL arms, that is, the same message occupies the air of each. A node with
    /// fast Wi-Fi and slow BLE does not gain the right to be noisy from adding them up —
    /// it is limited by the slow arm. Arms that do not know their band are
    /// dropped from the calculation: the unknown must neither raise the estimate nor lower
    /// it to zero.
    fn capacity_bps(&self) -> Option<u64> {
        self.ifaces.iter().filter_map(|i| i.capacity_bps()).min()
    }

    /// `RELAY-DOES-NOT-CHECK-MTU`: the minimum over arms, but **the unknown here
    /// zeroes the answer**, rather than dropping out of the minimum.
    ///
    /// The difference from [`Self::capacity_bps`] right above this method is not
    /// carelessness nor a copy-paste with a correction. There the question is
    /// "how much we are entitled to be noisy", and an arm that does not know its
    /// band must neither raise the estimate, nor drop it to zero. Here the question
    /// is "will the frame fit", and it is asked before a fan-out that goes to ALL
    /// arms at once: one arm with an unknown ceiling makes the shared answer unknown.
    /// Drop it from the minimum — and you get "it fits", relying on arms that
    /// this frame will not even carry.
    fn mtu(&self) -> Option<usize> {
        self.ifaces
            .iter()
            .map(|i| i.mtu())
            .try_fold(usize::MAX, |acc, m| m.map(|m| acc.min(m)))
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        // Concurrent fan-out (not a sequential await) — one slow
        // iface does not slow delivery to the other peers (sum→max latency).
        match self.ifaces.len() {
            0 => 0,
            1 => self.ifaces[0].broadcast(bytes).await,
            _ => {
                join_sum(
                    self.ifaces
                        .iter()
                        .map(|i| i.broadcast(bytes.clone()))
                        .collect(),
                )
                .await
            }
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        // G9 (dual-transport only): `broadcast_except` = the relay path
        // (node.rs prepare_relayed_*). With ≥2 ifaces the same packet can
        // come back via a loop through another iface ⇒ dedup by hash. N=1 ⇒
        // transparent (S0 invariant). The lock is BRIEF — sync, before the await.
        if self.ifaces.len() >= 2 {
            let mut t = self.tunnel.lock().expect("tunnel mutex poisoned");
            if t.already_relayed(&bytes) {
                return 0; // a loop — this packet has already been relayed.
            }
        }
        // Each Iface matches the `except` variant itself: on the source iface
        // the echo peer is excluded, on the others — a full broadcast (this is
        // the correct relay fan-out; the anti-loop seam is already in the impls
        // ServerHandle/AutoInterfaceHandle/TcpClientHandle/Ble).
        // Concurrent fan-out (see `broadcast`): a slow iface does not
        // serialise the relay for the others.
        match self.ifaces.len() {
            0 => 0,
            1 => self.ifaces[0].broadcast_except(except, bytes).await,
            _ => {
                join_sum(
                    self.ifaces
                        .iter()
                        .map(|i| i.broadcast_except(except, bytes.clone()))
                        .collect(),
                )
                .await
            }
        }
    }

    /// TASK-435: the relay fan-out over the admitted interfaces only. The G9
    /// loop table is consulted exactly as in [`Self::broadcast_except`]: this
    /// is the same relay path, narrowed.
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress.is_empty() {
            return 0;
        }
        if self.ifaces.len() >= 2 {
            let mut t = self.tunnel.lock().expect("tunnel mutex poisoned");
            if t.already_relayed(&bytes) {
                return 0;
            }
        }
        match self.ifaces.len() {
            0 => 0,
            1 => {
                self.ifaces[0]
                    .broadcast_except_over(except, bytes, egress)
                    .await
            }
            _ => {
                join_sum(
                    self.ifaces
                        .iter()
                        .map(|i| i.broadcast_except_over(except, bytes.clone(), egress))
                        .collect(),
                )
                .await
            }
        }
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        self.ifaces.iter().any(|i| i.owns(addr))
    }

    async fn send_to(&self, addr: TransportAddr, mut bytes: Vec<u8>) -> io::Result<()> {
        // Previously the packet was cloned FOR EACH iface and the "wrong" one was filtered out
        // by its own `InvalidInput` guard — up to N−1 extra copies of the full packet
        // on every addressed send. Now only the owners are iterated.
        //
        // Iteration, not `find`: one Tcp address belongs to both `ServerHandle`
        // (owns any Tcp) and `TcpClientHandle` (owns its own peer), so
        // there can be two candidates. We return the first Ok, otherwise
        // the last error (node.rs — log+continue, there is no retry semantics).
        let owners: Vec<&Iface> = self.ifaces.iter().filter(|i| i.owns(&addr)).collect();
        let last = owners.len();
        let mut last_err = None;
        for (idx, iface) in owners.into_iter().enumerate() {
            // The buffer is handed to the last candidate by move — zero copies in
            // the most frequent case (the sole owner).
            let payload = if idx + 1 == last {
                std::mem::take(&mut bytes)
            } else {
                bytes.clone()
            };
            match iface.send_to(addr, payload).await {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "MultiTransport: no iface for the address",
            )
        }))
    }

    /// TASK-345: as [`Self::send_to`], over the owners of `addr`. An owner
    /// that dropped the frame on a full queue answers for all: the peer is
    /// there, and the frame went the way a broadcast's would.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let mut last_err = None;
        for iface in self.ifaces.iter().filter(|i| i.owns(&addr)) {
            match iface.try_send_to(addr, bytes.clone()).await {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "MultiTransport: no iface for the address",
            )
        }))
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        // dep-free select_all: poll each `iface.recv()` in turn.
        // `min-transport` without `futures` (zero new deps, #3).
        // Cancel-safe: the lower recvs are mpsc (cancel-safe) or
        // `tokio::select!` over mpsc (`AutoInterfaceHandle::recv`,
        // transport.rs:139 — `live_peers.read()` AFTER the select resolves,
        // outside the cancel point); `futs` is recreated on each recv call,
        // node_loop recreates recv on every select! iteration.
        //
        // TASK-269: one interface ending is not the node ending — its `None`
        // takes it off the poll, and `None` goes up only once all have ended.
        //
        // TASK-477: the disconnects of a detach go up first, and a switch
        // request is applied before the interfaces are polled. Neither
        // awaits between taking the request and applying it, so a cancelled
        // `recv` loses no request.
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Some(ev);
            }
            match self.poll_once().await {
                Polled::Switch(Some(request)) => self.apply(request),
                Polled::Switch(None) => self.switch_rx = None,
                Polled::Event(idx, ev) => {
                    self.note_peer(idx, &ev);
                    return Some(ev);
                }
                Polled::End => return None,
            }
        }
    }
}

#[cfg(test)]
mod join_tests {
    use super::join_sum;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// A future that returns Pending once (waking itself), then Ready(n).
    /// Checks that `join_sum` does not hang on a pending future and sums them all.
    struct PendOnce {
        polled: bool,
        val: usize,
    }
    impl Future for PendOnce {
        type Output = usize;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
            if self.polled {
                Poll::Ready(self.val)
            } else {
                self.polled = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    #[tokio::test]
    async fn join_sum_sums_all_and_survives_pending() {
        let futs = vec![
            PendOnce {
                polled: false,
                val: 1,
            },
            PendOnce {
                polled: true,
                val: 2,
            }, // ready immediately
            PendOnce {
                polled: false,
                val: 3,
            },
        ];
        assert_eq!(join_sum(futs).await, 6);
    }

    #[tokio::test]
    async fn join_sum_empty_is_zero() {
        let futs: Vec<PendOnce> = vec![];
        assert_eq!(join_sum(futs).await, 0);
    }
}

#[cfg(test)]
mod hot_switch_tests;
