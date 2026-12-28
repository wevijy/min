// SPDX-License-Identifier: Apache-2.0
//! `SimNet` — simulator node graph + packet delivery over [`crate::LinkModel`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_transport::lanes::{Lane, LaneTurn};
use min_transport::{InterfaceKind, InterfaceSet, TransportAddr, TransportEvent};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::clock::{VirtualClock, VIRTUAL_CLOCK_TICK_US};
use crate::interface::SimInterface;
use crate::link::{LinkModel, LossModel, MtuPolicy};
use crate::medium::{Frame, MediumModel, MediumReport, RadioState};
use crate::report::{LatencyStats, SimReport};
use crate::trace::{PktClass, PktCtx, PktOutcome, TraceEvent, TraceRecord, TraceSink};

/// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: RNG salt of the medium model.
///
/// Until 2026-09-01 one `StdRng` fed both the CSMA backoff and the loss/reorder/dup draws.
/// The number of draws per transmission depends on the number of neighbours, on whether
/// `[medium]` is present and on the number of frames ⇒ **any change that alters the count
/// of transmissions re-phased the loss stream**, so "before/after" on one seed stopped
/// being a paired sample, and the project's counterfactual method missed. The salt separates
/// the streams with the same trick already applied next to it: `WORKLOAD_SEED_SALT`
/// (`harness.rs`) and `LAYOUT_SEED_SALT` (`geo.rs`).
const MEDIUM_SEED_SALT: u64 = 0x5349_4d31_4d45_4449; // "SIM1MEDI"

/// P0: the class and hop counter of one transmission, what the trace lacked
/// to separate service traffic from payload, and flood relaying from the
/// original send.
///
/// `Copy`, computed once per transmission (not per destination): parsing for each
/// neighbour would cost O(degree) per broadcast, and broadcasts are exactly what
/// we care about cost-wise.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PktMeta {
    pub(crate) class: PktClass,
    pub(crate) hops: Option<u8>,
    /// `SIM-COVERAGE-MATRIX`: the mechanism within the class, from the open
    /// context byte of the header. `None` means a class without context.
    pub(crate) ctx: Option<PktCtx>,
}

impl PktMeta {
    fn classify(bytes: &[u8]) -> Self {
        use min_transport::tcp_client::IncomingPacket as P;
        let parsed = min_transport::tcp_client::try_parse_packet(bytes);
        // TASK-387: the node's own classifier, so a device's counters and a
        // scene's share one markup.
        let ctx = Some(PktCtx::of_parsed(parsed.as_ref()));
        let (class, hops) = match parsed {
            Some(P::Announce(p)) => (PktClass::Announce, Some(p.hops)),
            Some(P::Data(p)) => (PktClass::Data, Some(p.hops)),
            Some(P::PathRequest(p)) => (PktClass::PathRequest, Some(p.hops)),
            Some(P::LinkRequest(p)) => (PktClass::LinkRequest, Some(p.hops)),
            Some(P::LinkProof(p)) => (PktClass::LinkProof, Some(p.hops)),
            Some(P::Proof(p)) => (PktClass::Proof, Some(p.hops)),
            Some(P::PreauthFragment(_)) => (PktClass::Preauth, None),
            None => (PktClass::Unparsed, None),
        };
        Self { class, hops, ctx }
    }
}

/// First synthetic TCP port used to encode a [`NodeId`] in
/// [`TransportAddr::Tcp`] (see `synth_addr`/`id_of_addr`).
const SYNTH_PORT_BASE: u16 = 20_000;

/// Node identifier inside one [`SimNet`]. Assigned in registration order
/// (`SimNet::add_node`), 0-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

/// Synthetic node address on the simulator's "wire".
///
/// `min_transport::TransportAddr` has no variant for the simulator (it cannot be
/// added without editing `min-transport`, which is outside the SIM-1 S1 perimeter) —
/// so we reuse `TransportAddr::Tcp`, the same opaque-by-equality pattern that
/// `ServerHandle`/`node_loop` already key peers by. `node_loop` does not
/// know, and must not know, that the address is not a real socket.
///
/// Each node is its own loopback host (`127.1.x.y`), not a port of one:
/// a node narrows a TCP hop to its host (TASK-145, `anon_key`), and on one
/// host the whole simulated crowd shared every per-hop budget — measured on
/// TASK-170 4b-3, where `ble_crowd_capacity` fell to 0.577 on the shared
/// "answers about itself" budget and passed with a host per node.
fn synth_addr(id: NodeId) -> SocketAddr {
    let [_, _, hi, lo] = id.0.to_be_bytes();
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 1, hi, lo)),
        SYNTH_PORT_BASE.wrapping_add(id.0 as u16),
    )
}

/// TASK-435: the marker of a synthetic BLE id and AutoInterface address —
/// "SIM1" — so a decode never mistakes a foreign address for a node.
const SYNTH_MARKER: [u8; 4] = *b"SIM1";

/// The address a peer has on an edge of `kind`: the variant a real node
/// would see for that interface ([`InterfaceKind::of`] reads it back), the
/// node id inside.
fn synth_addr_on(kind: InterfaceKind, id: NodeId) -> TransportAddr {
    match kind {
        InterfaceKind::Tcp => TransportAddr::Tcp(synth_addr(id)),
        InterfaceKind::Ble => {
            let mut peer = [0u8; min_identity::ADDRESS_LEN];
            peer[..4].copy_from_slice(&SYNTH_MARKER);
            peer[4..8].copy_from_slice(&id.0.to_be_bytes());
            TransportAddr::Ble(peer)
        }
        InterfaceKind::Auto => {
            let [m0, m1, m2, m3] = SYNTH_MARKER;
            let [i0, i1, i2, i3] = id.0.to_be_bytes();
            TransportAddr::Udp {
                addr: Ipv6Addr::new(
                    0xfe80,
                    0,
                    0,
                    0,
                    u16::from_be_bytes([m0, m1]),
                    u16::from_be_bytes([m2, m3]),
                    u16::from_be_bytes([i0, i1]),
                    u16::from_be_bytes([i2, i3]),
                ),
                scope_id: 0,
            }
        }
    }
}

fn id_of_addr(addr: TransportAddr) -> Option<NodeId> {
    match addr {
        TransportAddr::Tcp(sock) if sock.ip().is_loopback() => {
            let port = sock.port();
            (port >= SYNTH_PORT_BASE).then(|| NodeId((port - SYNTH_PORT_BASE) as u32))
        }
        TransportAddr::Ble(peer) if peer[..4] == SYNTH_MARKER => {
            let id: [u8; 4] = peer[4..8].try_into().ok()?;
            Some(NodeId(u32::from_be_bytes(id)))
        }
        TransportAddr::Udp { addr, .. } => {
            let o = addr.octets();
            (o[8..12] == SYNTH_MARKER)
                .then(|| NodeId(u32::from_be_bytes([o[12], o[13], o[14], o[15]])))
        }
        _ => None,
    }
}

/// Normalises a pair of nodes into a symmetric key for `links` (undirected edge).
pub(crate) fn edge_key(a: NodeId, b: NodeId) -> (NodeId, NodeId) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// TASK-652: one edge is a pair of nodes over one interface. Two nodes
/// with two radios in common are two edges, as on a phone with BLE and
/// Wi-Fi; [`edge_key`] stays the key of the topology, which has one.
type LinkKey = (NodeId, NodeId, InterfaceKind);

fn link_key(a: NodeId, b: NodeId, kind: InterfaceKind) -> LinkKey {
    let (a, b) = edge_key(a, b);
    (a, b, kind)
}

/// A neighbour as a node hears it: the node, and the interface of the edge.
pub(crate) type Hop = (NodeId, InterfaceKind);

/// TASK-705: one direction of one edge, sender first.
type DirectedEdge = (NodeId, Hop);

/// TASK-705: one packet waiting for its turn on a directed edge.
struct Arrival {
    at: Instant,
    bytes: Vec<u8>,
    delay_ms: u64,
    is_dup: bool,
    meta: PktMeta,
}

/// TASK-705: the deliveries of one directed edge, in the order sent.
///
/// A real BLE or TCP link delivers in order, so a packet does not arrive
/// before the one sent ahead of it on the same edge, however much shorter
/// it is. One task drains the queue: a timer per packet would not do, since
/// tokio does not promise an order among timers on the same tick.
#[derive(Default)]
struct EdgeQueue {
    /// When the last in-order packet arrives; the next one waits for it.
    tail: Option<Instant>,
    /// TASK-738: when the edge is done putting out what it was given; the
    /// next packet starts then. A lost packet took its time too.
    tx_free: Option<Instant>,
    pending: VecDeque<Arrival>,
    draining: bool,
    /// TASK-737: packets sent while the edge was busy, by lane
    /// (interactive, bulk), in the order sent within a lane.
    waiting: [VecDeque<OnWire>; 2],
    /// TASK-737: the choice between the lanes, as a TCP handle makes it.
    turn: LaneTurn,
    /// TASK-737: a task puts the waiting packets out.
    pumping: bool,
}

/// TASK-737: a packet sent on a directed edge, with the draws of its send.
struct OnWire {
    sent: Instant,
    link: LinkModel,
    bytes: Vec<u8>,
    meta: PktMeta,
    lost: bool,
    reordered: bool,
    jitter: u64,
    copies: usize,
}

/// TASK-737: what is left to do once a packet is on the edge.
enum Transmitted {
    Nothing,
    /// The in-order queue got its first packet: start draining it.
    Drain,
    /// A packet `reorder_p` picked, delivered on its own timer.
    Reordered {
        at: Instant,
        delay_ms: u64,
        bytes: Vec<u8>,
        copies: usize,
        meta: PktMeta,
    },
}

impl EdgeQueue {
    fn waiting_is_empty(&self) -> bool {
        self.waiting.iter().all(VecDeque::is_empty)
    }

    fn waiting_mut(&mut self, lane: Lane) -> &mut VecDeque<OnWire> {
        match lane {
            Lane::Interactive => &mut self.waiting[0],
            Lane::Bulk => &mut self.waiting[1],
        }
    }

    /// Put `frame` on the edge: it starts when the edge is free and not
    /// before it was sent, takes `len·8/bw`, and arrives `latency` later,
    /// in order (TASK-705, TASK-738).
    fn transmit(&mut self, frame: OnWire) -> Transmitted {
        let start = self.tx_free.map_or(frame.sent, |free| free.max(frame.sent));
        let done = start + Duration::from_micros(frame.link.serialization_us(frame.bytes.len()));
        self.tx_free = Some(done);
        if frame.lost {
            return Transmitted::Nothing;
        }
        let own = done + Duration::from_millis(frame.link.latency_ms);
        let in_order = self.tail.map_or(own, |tail| own.max(tail));
        if frame.reordered {
            let at = in_order + Duration::from_millis(frame.jitter);
            return Transmitted::Reordered {
                at,
                delay_ms: at.duration_since(frame.sent).as_millis() as u64,
                bytes: frame.bytes,
                copies: frame.copies,
                meta: frame.meta,
            };
        }
        let delay_ms = in_order.duration_since(frame.sent).as_millis() as u64;
        self.tail = Some(in_order);
        for copy_idx in 0..frame.copies {
            self.pending.push_back(Arrival {
                at: in_order,
                bytes: frame.bytes.clone(),
                delay_ms,
                is_dup: copy_idx > 0,
                meta: frame.meta,
            });
        }
        if self.draining {
            return Transmitted::Nothing;
        }
        self.draining = true;
        Transmitted::Drain
    }
}

struct SimNetInner {
    inboxes: HashMap<NodeId, mpsc::UnboundedSender<TransportEvent>>,
    /// Adjacency: who is connected to whom and over which interface (filled
    /// symmetrically in `connect_via`).
    peers: HashMap<NodeId, Vec<Hop>>,
    links: HashMap<LinkKey, LinkModel>,
    /// CHANNEL randomness stream: loss, reorder jitter, duplicates.
    rng: StdRng,
    /// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: a separate randomness stream
    /// for the MEDIUM (CSMA backoff). Kept separate precisely so that a change
    /// that alters the number of transmissions does not shift the loss stream's phase.
    backoff_rng: StdRng,
    clock: VirtualClock,
    report: SimReport,
    /// S4: optional NDJSON trace sink (link_up/link_down/pkt).
    trace: Option<TraceSink>,
    /// P1: shared-medium parameters. `None` is the pre-P1 model (infinite
    /// capacity): each sender-destination pair gets its own bandwidth.
    medium: Option<MediumModel>,
    /// P1: radio state of each node (queue, busy state, receptions).
    /// Empty while the medium is disabled.
    radios: HashMap<NodeId, RadioState>,
    /// `SYNC-IDENTIFY-RETRY`: test hook for targeted loss, see [`DropHook`].
    /// Needed to model the loss of a specific packet counterfactually without
    /// a loss on the whole channel (`Scenario`/`LinkModel.loss` hits all packets at
    /// once and cannot tell "identify was lost" from "anything was lost").
    /// `None` means the hook is off: a normal run.
    drop_hook: Option<DropHook>,
    /// TASK-384: every frame `from` sends that `matches` is lost, for the
    /// whole run. Models a peer or relay that drops one kind of frame by its
    /// bytes, which `PktCtx` cannot name (all ratchet frames share one
    /// context byte). `None` means off.
    drop_filter: Option<DropFilter>,
    /// TASK-382: directions `(from, to)` an edge does not carry. An edge stays
    /// undirected in the topology; a blocked direction loses every frame, as
    /// a BLE link heard one way only does.
    blocked_directions: HashSet<(NodeId, NodeId)>,
    /// TASK-599: every transmission's bytes, kept once [`SimNet::tap_wire`]
    /// asked for them.
    wire_tap: Option<Vec<(NodeId, PktCtx, Vec<u8>)>>,
    /// TASK-705: per directed edge, the packets in flight without a medium.
    edge_queues: HashMap<DirectedEdge, EdgeQueue>,
    /// TASK-652 p.3: edges that stopped carrying and whose ends have not
    /// heard it yet ([`SimNet::disconnect_via_detected_after`]), each with
    /// the cut it belongs to: TASK-745, an edge raised again before its
    /// break is heard leaves the set, and a later cut's detection is not
    /// done by an earlier one's timer.
    dead_links: HashMap<LinkKey, u64>,
    /// TASK-745: the number of the last cut put in `dead_links`.
    cuts: u64,
    /// TASK-652 p.4: addressed frames the transmitter queue refused.
    unicast_refused: UnicastRefusals,
    /// TASK-652 p.2: the interface `connect` gives an edge.
    edge_kind: InterfaceKind,
    /// TASK-652 p.7: the field's BLE reassembler per directed edge, used
    /// when [`MediumModel::field_reassembly`] is on.
    reassemblers: HashMap<DirectedEdge, min_transport::ble::fragment::BleReassembler>,
    /// TASK-652 p.7: the reassembler's clock is `std`; virtual time is
    /// added to this origin.
    reassembly_origin: std::time::Instant,
    /// TASK-741: frames the field reassembler handed a receiver that are
    /// not the frame sent (splices of two packets).
    reassembly_splices: u64,
}

impl SimNetInner {
    /// TASK-652 p.7: `bytes` cut into fragments of `frag_payload`, each lost
    /// with `p_frag`, the rest put through the edge's reassembler at
    /// `now_us`. What comes out — the frame, a splice of frames, or
    /// nothing — is what the receiver gets.
    fn reassemble(
        &mut self,
        edge: DirectedEdge,
        bytes: &[u8],
        frag_payload: usize,
        p_frag: f64,
        now_us: u64,
    ) -> Option<Vec<u8>> {
        let mut rng = std::mem::replace(&mut self.rng, StdRng::seed_from_u64(0));
        let out = self.reassemble_with(edge, bytes, frag_payload, now_us, || {
            rng.random_bool(p_frag.clamp(0.0, 1.0))
        });
        self.rng = rng;
        out
    }

    /// [`Self::reassemble`] with the loss of each fragment told by `lost`.
    fn reassemble_with(
        &mut self,
        edge: DirectedEdge,
        bytes: &[u8],
        frag_payload: usize,
        now_us: u64,
        mut lost: impl FnMut() -> bool,
    ) -> Option<Vec<u8>> {
        use min_transport::ble::fragment::{BleFragmenter, HEADER_SIZE};
        let mtu = u16::try_from(frag_payload.max(1) + HEADER_SIZE).unwrap_or(u16::MAX);
        let at = self.reassembly_origin + Duration::from_micros(now_us);
        // A sender id per directed edge; the reassembler keys by it.
        let mut sender = [0u8; min_identity::ADDRESS_LEN];
        sender[..4].copy_from_slice(&edge.0 .0.to_be_bytes());
        let mut out = None;
        for fragment in BleFragmenter::new(mtu).fragment_packet(bytes) {
            if lost() {
                continue;
            }
            let reasm = self.reassemblers.entry(edge).or_default();
            if let Ok(Some(packet)) = reasm.receive_fragment_at(&fragment, sender, at) {
                out = Some(packet);
            }
        }
        if out.as_deref().is_some_and(|p| p != bytes) {
            self.reassembly_splices += 1;
        }
        out
    }
}

/// TASK-745: how long the field takes to hear that a neighbour on `kind`
/// is gone, when the link just stops (out of range, no FIN).
///
/// - TCP: [`min_transport::tcp_server::PEER_WRITE_TIMEOUT`] (30 s), the
///   kernel's bound on unacknowledged data (`TCP_USER_TIMEOUT`, TASK-489).
///   It runs from the first frame written into the dead link, and a node
///   writes at least its announce; the model starts it at the cut, so a
///   silent node is heard to go earlier than in the field (lower bound).
/// - AutoInterface: [`min_transport::auto_iface::PEERING_TIMEOUT`] (22 s).
/// - BLE: [`crate::presets::BLE_SUPERVISION_TIMEOUT`] (5 s).
pub fn detection_delay(kind: InterfaceKind) -> Duration {
    match kind {
        InterfaceKind::Tcp => min_transport::tcp_server::PEER_WRITE_TIMEOUT,
        InterfaceKind::Auto => min_transport::auto_iface::PEERING_TIMEOUT,
        InterfaceKind::Ble => crate::presets::BLE_SUPERVISION_TIMEOUT,
    }
}

/// TASK-652 p.4: how a node asked to send one addressed frame. In the
/// field `send_to` waits for room in the queue (BLE: up to 5 s) and
/// `try_send_to` answers `WouldBlock` at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unicast {
    /// `Transport::send_to`.
    Wait,
    /// `Transport::try_send_to`.
    Try,
}

/// TASK-652 p.4: addressed frames a full transmitter queue refused, by how
/// they were sent. Only a medium has a queue; without one both stay 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnicastRefusals {
    /// Refused `try_send_to` frames (the field answers `WouldBlock`).
    pub tried: u64,
    /// Refused `send_to` frames (the field would wait for room).
    pub waited: u64,
}

/// TASK-384: a standing loss of one sender's frames picked by their bytes.
#[derive(Debug, Clone, Copy)]
struct DropFilter {
    from: NodeId,
    matches: fn(&[u8]) -> bool,
}

/// Targeted loss for tests: the next `remaining` packets with this `ctx` —
/// to `to`, if it is set, otherwise to anyone. Once exhausted, the hook is removed.
///
/// The destination and count were added 2026-09-18 with the parity fix for group meta
/// slicing: one lost part is now recovered, so a scene that must actually LOSE a message
/// has to erase two parts for one receiver. Without a destination, "the first two
/// packets" of a broadcast part on a full grid are one part sent to two neighbours,
/// and parity repairs it.
/// (the fix works per part, not per count).
#[derive(Debug, Clone, Copy)]
struct DropHook {
    ctx: PktCtx,
    to: Option<NodeId>,
    over: Option<InterfaceKind>,
    remaining: usize,
}

impl SimNetInner {
    /// Consume one packet with the hook, if it fits.
    fn take_injected_drop(&mut self, ctx: Option<PktCtx>, (target, kind): Hop) -> bool {
        let Some(hook) = self.drop_hook.as_mut() else {
            return false;
        };
        if ctx != Some(hook.ctx)
            || hook.to.is_some_and(|to| to != target)
            || hook.over.is_some_and(|over| over != kind)
        {
            return false;
        }
        hook.remaining -= 1;
        if hook.remaining == 0 {
            self.drop_hook = None;
        }
        true
    }

    /// TASK-384: the standing filter takes this frame; TASK-382: or the edge
    /// does not carry this direction; TASK-652 p.3: or the edge is dead and
    /// not yet detected.
    fn filtered_out(&self, from: NodeId, (target, kind): Hop, bytes: &[u8]) -> bool {
        self.blocked_directions.contains(&(from, target))
            || self.dead_links.contains_key(&link_key(from, target, kind))
            || self
                .drop_filter
                .is_some_and(|f| f.from == from && (f.matches)(bytes))
    }
}

impl SimNetInner {
    fn emit_trace(&self, event: TraceEvent) {
        if let Some(sink) = &self.trace {
            let _ = sink.send(TraceRecord {
                t: self.clock.now_ms(),
                event,
            });
        }
    }
}

/// Deterministic simulator network: a node graph + a model of each edge.
///
/// Cheap `Clone` (an `Arc` handle around `Mutex<SimNetInner>`) — handed out to
/// each [`SimInterface`], which keeps its own copy for outgoing
/// operations (`Transport::broadcast`/`send_to` take `&self`, so the whole
/// mutable part sits behind a `Mutex`).
///
/// Locking uses `std::sync::Mutex`: critical sections never hold the lock across
/// `.await` (RNG roll + delay computation is pure synchronous work),
/// so an async `tokio::sync::Mutex` would be redundant (KISS).
#[derive(Clone)]
pub struct SimNet {
    inner: Arc<Mutex<SimNetInner>>,
}

impl SimNet {
    /// New empty network with a seeded RNG: a fixed `seed` gives a
    /// reproducible run (loss/duplicates/reorder are deterministic).
    pub fn new(seed: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimNetInner {
                inboxes: HashMap::new(),
                peers: HashMap::new(),
                links: HashMap::new(),
                rng: StdRng::seed_from_u64(seed),
                backoff_rng: StdRng::seed_from_u64(seed ^ MEDIUM_SEED_SALT),
                clock: VirtualClock::start(),
                report: SimReport::default(),
                trace: None,
                medium: None,
                radios: HashMap::new(),
                drop_hook: None,
                drop_filter: None,
                blocked_directions: HashSet::new(),
                wire_tap: None,
                edge_queues: HashMap::new(),
                dead_links: HashMap::new(),
                cuts: 0,
                unicast_refused: UnicastRefusals::default(),
                edge_kind: InterfaceKind::Tcp,
                reassemblers: HashMap::new(),
                reassembly_origin: std::time::Instant::now(),
                reassembly_splices: 0,
            })),
        }
    }

    /// Keep the bytes of every transmission from now on, for
    /// [`SimNet::tapped_wire`]. Off by default: a long scene would hold its
    /// whole traffic in memory.
    pub fn tap_wire(&self) {
        self.inner.lock().expect("SimNet mutex poisoned").wire_tap = Some(Vec::new());
    }

    /// Every transmission since [`SimNet::tap_wire`], in the order sent: the
    /// mechanism and the packet as the air carried it, once per transmission
    /// however many neighbours heard it. Empty when the tap is off.
    pub fn tapped_wire(&self) -> Vec<(PktCtx, Vec<u8>)> {
        self.tapped_wire_from()
            .into_iter()
            .map(|(_, ctx, bytes)| (ctx, bytes))
            .collect()
    }

    /// TASK-825: [`SimNet::tapped_wire`] with the node that transmitted each
    /// packet, for a split by direction.
    pub fn tapped_wire_from(&self) -> Vec<(NodeId, PktCtx, Vec<u8>)> {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .wire_tap
            .clone()
            .unwrap_or_default()
    }

    /// `SYNC-IDENTIFY-RETRY` test hook: drop the first packet with the given
    /// `ctx`, let the others (including later ones with the same `ctx`) through
    /// as usual. One-shot: a second call re-arms the hook.
    pub fn drop_first_pkt_with_ctx(&self, ctx: PktCtx) {
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: None,
            over: None,
            remaining: 1,
        });
    }

    /// Drop the next `count` packets with this `ctx` addressed to `to`;
    /// packets to other nodes are neither touched nor counted by the hook.
    pub fn drop_pkts_to_with_ctx(&self, to: NodeId, ctx: PktCtx, count: usize) {
        assert!(count > 0, "a hook on zero packets is not a hook");
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: Some(to),
            over: None,
            remaining: count,
        });
    }

    /// TASK-911: drop the next `count` packets with this `ctx` that cross an
    /// edge over `kind`; the same packet on another edge is untouched.
    pub fn drop_pkts_over_with_ctx(&self, kind: InterfaceKind, ctx: PktCtx, count: usize) {
        assert!(count > 0, "a hook on zero packets is not a hook");
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: None,
            over: Some(kind),
            remaining: count,
        });
    }

    /// TASK-384: lose every frame `from` sends for which `matches` is true,
    /// to every neighbour, for the rest of the run. A second call replaces it.
    pub fn drop_pkts_from_matching(&self, from: NodeId, matches: fn(&[u8]) -> bool) {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .drop_filter = Some(DropFilter { from, matches });
    }

    /// TASK-382: the edge `from—to` stops carrying frames from `from` to `to`;
    /// the other direction is untouched. Lasts for the rest of the run.
    pub fn block_direction(&self, from: NodeId, to: NodeId) {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .blocked_directions
            .insert((from, to));
    }

    /// TASK-475: undo [`Self::block_direction`]; frames from `from` reach
    /// `to` again. A silent block that lifts — a VPN on the phone that drops
    /// Wi-Fi neighbours and is then switched off — not an edge torn down.
    pub fn unblock_direction(&self, from: NodeId, to: NodeId) {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .blocked_directions
            .remove(&(from, to));
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: the NARROWEST bandwidth among the node's edges, bit/s.
    ///
    /// `None` if the node has no edges at all: "unknown", not zero,
    /// because zero bandwidth would mean "no channel" and the limiter would compute
    /// a zero budget, i.e. forbid announces entirely.
    ///
    /// Why the minimum and not the sum or the average: an announce goes out
    /// **as a broadcast**, it occupies the air of every arm, so the budget must
    /// respect the tightest of them. The same argument by which `MultiTransport`
    /// takes the minimum of the known bands.
    pub fn narrowest_bandwidth_bps(&self, id: NodeId) -> Option<u64> {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner
            .links
            .iter()
            .filter(|((a, b, _), _)| *a == id || *b == id)
            .map(|(_, link)| link.bandwidth_bps)
            .min()
    }

    /// `SIM-INTERFACE-NO-DROPPED-FRAMES`: frames the transmitter queue of `id`
    /// has cut since the start, the per-node share of
    /// [`MediumReport::queue_drops`].
    ///
    /// `0` without a medium is a fact, not a default: the pre-P1 model has no
    /// transmitter queue, so there is nothing to overflow.
    pub(crate) fn queue_drops(&self, id: NodeId) -> u64 {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.radios.get(&id).map_or(0, |radio| radio.queue_drops)
    }

    /// Attach an NDJSON trace sink (S4). Events before the call are not buffered.
    pub fn set_trace(&self, sink: TraceSink) {
        self.inner.lock().expect("SimNet mutex poisoned").trace = Some(sink);
    }

    /// P1: enable the shared-medium model. Without the call the network works as pre-P1,
    /// with infinite channel capacity.
    ///
    /// With the medium enabled, the source of serialization time becomes
    /// [`MediumModel::bitrate_bps`], and `LinkModel::bandwidth_bps` drops out of the
    /// calculation: the band is shared, not "its own on each edge". `LinkModel`
    /// still covers the stack's latency, loss, duplicates and MTU.
    pub fn set_medium(&self, model: MediumModel) {
        self.inner.lock().expect("SimNet mutex poisoned").medium = Some(model);
    }

    /// Summary of the medium model; `None` means the medium is disabled.
    pub fn medium_report(&self) -> Option<MediumReport> {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        let model = inner.medium?;
        let elapsed_us = inner.clock.now_us().max(1);

        let mut report = MediumReport {
            model,
            tx_frames: 0,
            offered_frames: 0,
            queue_drops: 0,
            collisions: 0,
            collision_rate: 0.0,
            airtime_ms: 0,
            busy_fraction_mean: 0.0,
            busy_fraction_max: 0.0,
            deferral_ms: 0,
            airtime_share_pct: Default::default(),
            airtime_share_by_ctx_pct: Default::default(),
            queue_depth: None,
        };
        let mut airtime_us = 0u64;
        let mut deferral_us = 0u64;
        let mut by_class: std::collections::BTreeMap<PktClass, u64> = Default::default();
        let mut by_ctx: std::collections::BTreeMap<PktCtx, u64> = Default::default();
        let mut busy_sum = 0.0;
        let mut depth_samples: Vec<u64> = Vec::new();

        for radio in inner.radios.values() {
            report.tx_frames += radio.tx_frames;
            report.offered_frames += radio.offered_frames;
            report.queue_drops += radio.queue_drops;
            report.collisions += radio.collisions;
            airtime_us += radio.tx_airtime_us;
            deferral_us += radio.deferral_us;
            // The union is already computed (`RadioState::note_heard`), so the
            // share cannot exceed one except through the tail of a transmission
            // that is still in progress when the report is taken.
            let busy = (radio.heard_union_us as f64 / elapsed_us as f64).min(1.0);
            busy_sum += busy;
            report.busy_fraction_max = report.busy_fraction_max.max(busy);
            depth_samples.extend_from_slice(&radio.queue_depth_samples);
            for (class, us) in &radio.airtime_by_class {
                *by_class.entry(*class).or_insert(0) += us;
            }
            for (ctx, us) in &radio.airtime_by_ctx {
                *by_ctx.entry(*ctx).or_insert(0) += us;
            }
        }
        if airtime_us > 0 {
            report.airtime_share_pct = by_class
                .into_iter()
                .map(|(class, us)| (class, 100.0 * us as f64 / airtime_us as f64))
                .collect();
            report.airtime_share_by_ctx_pct = by_ctx
                .into_iter()
                .map(|(ctx, us)| (ctx, 100.0 * us as f64 / airtime_us as f64))
                .collect();
        }

        let node_count = inner.radios.len().max(1) as f64;
        report.busy_fraction_mean = busy_sum / node_count;
        report.airtime_ms = airtime_us / 1_000;
        report.deferral_ms = deferral_us / 1_000;
        let received = report.collisions + inner.report.delivered;
        if received > 0 {
            report.collision_rate = report.collisions as f64 / received as f64;
        }
        report.queue_depth = LatencyStats::from_samples(&depth_samples);
        Some(report)
    }

    /// Register a new node, return its [`NodeId`] and the connected
    /// [`SimInterface`] (implements `min_transport::Transport`, plugged into
    /// `min_node::node_loop` without changes on its side).
    pub fn add_node(&self) -> (NodeId, SimInterface) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let id = NodeId(inner.inboxes.len() as u32);
        let (tx, rx) = mpsc::unbounded_channel();
        inner.inboxes.insert(id, tx);
        inner.peers.insert(id, Vec::new());
        inner.radios.insert(id, RadioState::default());
        drop(inner);
        (id, SimInterface::new(id, self.clone(), rx))
    }

    /// TASK-170: the interface of node `id` started again (`node_restart`).
    /// The old inbox went with the old loop, so what was in flight to the
    /// node is lost, as on a device that went down. The node hears
    /// `PeerConnected` for each of its edges, as at its first start, and
    /// the trace gets `node_up`.
    pub fn reattach(&self, id: NodeId) -> SimInterface {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let (tx, rx) = mpsc::unbounded_channel();
        for (peer, kind) in inner.peers.get(&id).cloned().unwrap_or_default() {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_on(kind, peer)));
        }
        inner.inboxes.insert(id, tx);
        inner.emit_trace(TraceEvent::NodeUp { node: id.0 });
        drop(inner);
        SimInterface::new(id, self.clone(), rx)
    }

    /// Link two nodes with a bidirectional channel `link`. Both see each other
    /// as peers for `broadcast`/`broadcast_except`. Emits
    /// `TransportEvent::PeerConnected` to both sides (mirrors the behaviour of
    /// real transports when a connection is established).
    /// TASK-652 p.2: over the interface [`Self::set_edge_kind`] names, `Tcp`
    /// until set.
    pub fn connect(&self, a: NodeId, b: NodeId, link: LinkModel) {
        let kind = self.inner.lock().expect("SimNet mutex poisoned").edge_kind;
        self.connect_via(a, b, link, kind);
    }

    /// TASK-652 p.2: the interface [`Self::connect`] gives an edge from now
    /// on, so a scene's nodes hear their neighbours under that address
    /// variant (`Ble`, `Udp` for AutoInterface) and run its branches.
    pub fn set_edge_kind(&self, kind: InterfaceKind) {
        self.inner.lock().expect("SimNet mutex poisoned").edge_kind = kind;
    }

    /// TASK-435: [`Self::connect`] over an interface of `kind`. Each end hears
    /// the other under the address variant a real node has for that
    /// interface (`Ble`, `Udp` for AutoInterface, `Tcp`), so the node's
    /// per-interface relay gate sees the edge for what it is.
    ///
    /// TASK-652: a second interface between the same two nodes is a second
    /// edge, not a replacement of the first; the same interface again only
    /// replaces its model.
    pub fn connect_via(&self, a: NodeId, b: NodeId, link: LinkModel, kind: InterfaceKind) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        // TASK-745: back before its break was heard, the edge carries again
        // and its ends never hear that it went.
        inner.dead_links.remove(&link_key(a, b, kind));
        if inner.links.insert(link_key(a, b, kind), link).is_none() {
            inner.peers.entry(a).or_default().push((b, kind));
            inner.peers.entry(b).or_default().push((a, kind));
        }
        inner.emit_trace(TraceEvent::LinkUp { a: a.0, b: b.0 });
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_on(kind, b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_on(kind, a)));
        }
    }

    /// Tear down edge `a`—`b`: remove adjacency both ways, drop the
    /// `LinkModel`, emit `TransportEvent::PeerDisconnected` to both
    /// (mirrors `connect`). Packets already scheduled for delivery
    /// (`schedule_delivery` before the teardown) still arrive: "in flight" they are
    /// not cancelled by the channel teardown (physical semantics). No edge: no-op.
    /// Every interface between the two goes; one is [`Self::disconnect_via`].
    pub fn disconnect(&self, a: NodeId, b: NodeId) {
        for kind in InterfaceKind::ALL {
            self.disconnect_via(a, b, kind);
        }
    }

    /// TASK-652: tear down only the edge `a`—`b` over `kind`; another
    /// interface between them stays.
    pub fn disconnect_via(&self, a: NodeId, b: NodeId, kind: InterfaceKind) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if inner.links.remove(&link_key(a, b, kind)).is_none() {
            return;
        }
        inner.emit_trace(TraceEvent::LinkDown { a: a.0, b: b.0 });
        if let Some(peers) = inner.peers.get_mut(&a) {
            peers.retain(|p| *p != (b, kind));
        }
        if let Some(peers) = inner.peers.get_mut(&b) {
            peers.retain(|p| *p != (a, kind));
        }
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_on(kind, b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_on(kind, a)));
        }
    }

    /// TASK-652 p.3: the edge `a`—`b` over `kind` stops carrying now, and its
    /// ends hear `PeerDisconnected` only `detect_after` later, when
    /// [`Self::disconnect_via`] tears it down.
    ///
    /// The field learns of a peer gone out of range late: AutoInterface
    /// after its peering timeout (22 s), BLE after the link's supervision
    /// timeout. Until then a node keeps sending into the edge, and every
    /// frame on it is lost.
    pub fn disconnect_via_detected_after(
        &self,
        a: NodeId,
        b: NodeId,
        kind: InterfaceKind,
        detect_after: Duration,
    ) {
        let key = link_key(a, b, kind);
        let cut = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            if !inner.links.contains_key(&key) {
                return;
            }
            inner.cuts += 1;
            let cut = inner.cuts;
            inner.dead_links.insert(key, cut);
            cut
        };
        let net = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(detect_after).await;
            let still_this_cut = {
                let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
                let ours = inner.dead_links.get(&key) == Some(&cut);
                if ours {
                    inner.dead_links.remove(&key);
                }
                ours
            };
            if still_this_cut {
                net.disconnect_via(a, b, kind);
            }
        });
    }

    /// TASK-745 (decision): cut the edge `a`—`b` on every interface
    /// it has, each heard by its ends after that interface's
    /// [`detection_delay`]. What a scene's `link_down` and `node_offline`
    /// do; [`Self::disconnect`] stays the break heard at once.
    pub fn disconnect_detected(&self, a: NodeId, b: NodeId) {
        for kind in InterfaceKind::ALL {
            self.disconnect_via_detected_after(a, b, kind, detection_delay(kind));
        }
    }

    /// TASK-354: the Link MTU of the edge from `id` to `hop`: the interface
    /// kind's, clamped by the edge's channel model
    /// ([`LinkModel::link_mtu_ceiling`]). An edge that is gone answers the
    /// kind's own.
    pub(crate) fn link_mtu(&self, id: NodeId, hop: Hop) -> u32 {
        let (peer, kind) = hop;
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        let kind_mtu = kind.link_mtu();
        inner
            .links
            .get(&link_key(id, peer, kind))
            .map_or(kind_mtu, |link| kind_mtu.min(link.link_mtu_ceiling()))
    }

    /// The neighbour `addr` names: its node and the interface of the edge.
    pub(crate) fn resolve_addr(&self, addr: TransportAddr) -> Option<Hop> {
        id_of_addr(addr).map(|id| (id, InterfaceKind::of(&addr)))
    }

    /// Virtual network time (ms since `SimNet::new`).
    pub fn now_ms(&self) -> u64 {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .clock
            .now_ms()
    }

    /// Snapshot of the metrics accumulated so far.
    pub fn report(&self) -> SimReport {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .report
            .clone()
    }

    /// `from` sends `bytes` to all peers except `except` (if set).
    /// Returns the number of destinations for which delivery is **scheduled**
    /// (mirrors the return semantics of `ServerHandle`/`AutoInterfaceHandle`:
    /// "how many started sending", not "how many actually arrived" — the real
    /// delivery is asynchronous and subject to `LinkModel`).
    pub(crate) async fn broadcast(
        &self,
        from: NodeId,
        except: Option<Hop>,
        bytes: Vec<u8>,
    ) -> usize {
        self.broadcast_over(from, except.as_slice(), bytes, InterfaceSet::ALL)
            .await
    }

    /// TASK-435: [`Self::broadcast`] only over the edges whose interface
    /// `egress` admits. TASK-743: `except` may name several edges, one
    /// neighbour's interfaces.
    pub(crate) async fn broadcast_over(
        &self,
        from: NodeId,
        except: &[Hop],
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        let targets: Vec<Hop> = {
            let inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner
                .peers
                .get(&from)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|p| !except.contains(p) && egress.admits(p.1))
                .collect()
        };
        // P0: classify once per broadcast, not per destination.
        let meta = PktMeta::classify(&bytes);
        // `NOTE-TX-SKIPPED-FOR-ISOLATED-BROADCASTER`: count ALWAYS, including
        // when there are no neighbours. The previous revision sat under
        // `!targets.is_empty()` and thereby contradicted the contract of [`Self::note_tx`]
        // ("does the scene exercise the mechanism", not "did anyone hear it"): a node
        // left without edges does exercise the mechanism, but never reached
        // `tx_by_ctx` — i.e. it produced exactly the zero that reads as
        // "there is no mechanism".
        self.note_tx(from, meta, &bytes);
        // P1: with a medium a broadcast is ONE transmission, however many neighbours
        // listen. Without it (pre-P1 model) it is k independent deliveries, each with
        // its own bandwidth; that is where the falsely optimistic capacity figures came from.
        if let Some(model) = self.medium() {
            // TASK-652 p.5: a frame per neighbour, each with its own airtime.
            if model.broadcast_per_peer {
                return targets
                    .iter()
                    .map(|&target| {
                        self.enqueue_frame(
                            from,
                            Frame {
                                bytes: bytes.clone(),
                                meta,
                                targets: vec![target],
                            },
                        )
                    })
                    .sum();
            }
            return self.enqueue_frame(
                from,
                Frame {
                    bytes,
                    meta,
                    targets: targets.clone(),
                },
            );
        }
        for &target in &targets {
            self.schedule_delivery(from, target, bytes.clone(), meta, Lane::Interactive);
        }
        targets.len()
    }

    /// TASK-741: splices the field reassembler handed receivers so far
    /// ([`crate::MediumModel::field_reassembly`]); what the node then does
    /// with them is the node's own count.
    pub fn reassembly_splices(&self) -> u64 {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .reassembly_splices
    }

    /// TASK-652 p.4: addressed frames the transmitter queue refused so far.
    pub fn unicast_refusals(&self) -> UnicastRefusals {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .unicast_refused
    }

    #[cfg(test)]
    pub(crate) async fn send_to(
        &self,
        from: NodeId,
        target: Hop,
        bytes: Vec<u8>,
        mode: Unicast,
    ) -> io::Result<()> {
        self.send_to_lane(from, target, bytes, mode, Lane::Interactive)
            .await
    }

    /// TASK-737: an addressed send in a lane of the sender's queue for the
    /// peer. A wired edge honours it; a radio's transmitter queue is one
    /// FIFO, as the BLE handle's is, and ignores it.
    pub(crate) async fn send_to_lane(
        &self,
        from: NodeId,
        target: Hop,
        bytes: Vec<u8>,
        mode: Unicast,
        lane: Lane,
    ) -> io::Result<()> {
        let connected = {
            let inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner
                .peers
                .get(&from)
                .map(|v| v.contains(&target))
                .unwrap_or(false)
        };
        if !connected {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "min-sim: peer not connected (no edge in SimNet)",
            ));
        }
        let meta = PktMeta::classify(&bytes);
        self.note_tx(from, meta, &bytes);
        if self.medium_enabled() {
            // Addressed sending on radio occupies the air just like a broadcast:
            // neighbours hear it anyway, the addressee is simply one.
            let accepted = self.enqueue_frame(
                from,
                Frame {
                    bytes,
                    meta,
                    targets: vec![target],
                },
            );
            if accepted == 0 {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                match mode {
                    // As a BLE or TCP handle answers a full queue: the frame
                    // is dropped, and the caller knows.
                    Unicast::Try => {
                        inner.unicast_refused.tried += 1;
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "min-sim: transmitter queue full, frame dropped",
                        ));
                    }
                    // The field waits for room here; the scenes measured
                    // never got here (TASK-652 p.4), so it is counted only.
                    Unicast::Wait => inner.unicast_refused.waited += 1,
                }
            }
            return Ok(());
        }
        self.schedule_delivery(from, target, bytes, meta, lane);
        Ok(())
    }

    /// `SIM-COVERAGE-MATRIX`: account the TRANSMISSION (not reception) per mechanism.
    ///
    /// Called once per transmission, before loss is rolled and before the
    /// transmitter queue: the coverage-table question is "does the scene exercise the
    /// mechanism", not "did the packet arrive". Otherwise the cell would go dark on a
    /// scene with losses and read as "no mechanism".
    fn note_tx(&self, from: NodeId, meta: PktMeta, bytes: &[u8]) {
        let len = bytes.len();
        let Some(ctx) = meta.ctx else { return };
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if let Some(tap) = inner.wire_tap.as_mut() {
            tap.push((from, ctx, bytes.to_vec()));
        }
        *inner.report.tx_by_ctx.entry(ctx).or_insert(0) += 1;
        *inner.report.tx_bytes_by_ctx.entry(ctx).or_insert(0) += len as u64;
        if meta.hops.is_some_and(|h| h > 0) {
            *inner.report.tx_relayed_by_ctx.entry(ctx).or_insert(0) += 1;
        }
    }

    fn medium_enabled(&self) -> bool {
        self.medium().is_some()
    }

    /// TASK-791: the depth of a node's transmitter queue under the medium,
    /// frames; `None` without a medium.
    pub(crate) fn medium_queue_depth(&self) -> Option<usize> {
        self.medium().map(|m| m.queue_depth)
    }

    fn medium(&self) -> Option<MediumModel> {
        self.inner.lock().expect("SimNet mutex poisoned").medium
    }

    /// Put a frame into the transmitter queue. Returns the number of destinations
    /// for which transmission is scheduled (`0` on queue overflow, mirrors the
    /// `broadcast` semantics: "how many started sending").
    ///
    /// Overflow is drop-tail and a VISIBLE loss
    /// ([`PktOutcome::QueueDrop`]): this is exactly what separates "the network is
    /// overloaded" from "the network lost a packet on the air".
    fn enqueue_frame(&self, from: NodeId, frame: Frame) -> usize {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let Some(model) = inner.medium else {
            return 0;
        };
        let radio = inner.radios.entry(from).or_default();
        radio.offered_frames += 1;

        if radio.queue.len() >= model.queue_depth {
            radio.queue_drops += 1;
            let (targets, bytes_len, meta) = (frame.targets, frame.bytes.len() as u64, frame.meta);
            inner.report.lost += targets.len() as u64;
            for (target, _) in targets {
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes_len,
                    outcome: PktOutcome::QueueDrop,
                    delay_ms: 0,
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
            }
            return 0;
        }

        let accepted = frame.targets.len();
        // `QUEUE-DEPTH-SAMPLE-SATURATES`: the sample is taken AFTER the overflow cut,
        // i.e. only for frames that actually got into the queue. The previous revision
        // wrote it before the cut, and every discarded frame added one more sample equal
        // to the ceiling: in a scene "40 offered, 4 fit" 36 of the 40 samples were the
        // ceiling, so the depth distribution described not the queue occupancy but the
        // number of refusals, a quantity that already has its own counter
        // ([`RadioState::queue_drops`]). The sampling range is now
        // `[0, queue_depth)`: the ceiling is unreachable by construction, and "the queue
        // is full" no longer looks the same as "overflowing tenfold".
        radio.queue_depth_samples.push(radio.queue.len() as u64);
        radio.queue.push_back(frame);
        let need_spawn = !radio.tx_running;
        if need_spawn {
            radio.tx_running = true;
        }
        drop(inner);

        if need_spawn {
            let net = self.clone();
            tokio::spawn(async move { net.run_tx(from).await });
        }
        accepted
    }

    /// A node's transmitter: while there are frames in the queue it listens to the air,
    /// backs off when busy, occupies the medium for the frame's duration, and hands out
    /// receptions to addressees. One frame at a time: this is the half-duplex transmitter.
    ///
    /// TASK-783: the transmitter keeps its time in microseconds, as
    /// [`EdgeQueue::transmit`] does for an edge without a medium: a frame
    /// starts where the previous one ended plus its back-off, not where the
    /// clock woke the task. tokio's paused clock wakes in whole
    /// milliseconds ([`VIRTUAL_CLOCK_TICK_US`]), so sleeping each frame's
    /// air and back-off cost a sub-millisecond frame one tick, and 15 back-off
    /// draws in 16 another: a Wi-Fi part's 0.68 ms of air cost about 2 ms,
    /// and 200 Mbit/s gave the numbers of 20. The task now only waits until
    /// the clock is within a tick of the frame's moment
    /// ([`Self::wait_until_within_tick`]); the frame is registered with its
    /// exact start, up to one tick ahead.
    async fn run_tx(self, node: NodeId) {
        loop {
            let (frame, model) = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let Some(model) = inner.medium else { return };
                let Some(radio) = inner.radios.get_mut(&node) else {
                    return;
                };
                match radio.queue.pop_front() {
                    Some(frame) => (frame, model),
                    None => {
                        radio.tx_running = false;
                        return;
                    }
                }
            };

            let start_us = self.carrier_sense(node, &model).await;
            let end_us = self.begin_transmission(node, &frame, &model, start_us);
            self.wait_until_within_tick(end_us).await;
        }
    }

    /// TASK-783: let virtual time run until it is within one clock tick of
    /// `at_us`, never past it. tokio rounds a deadline up to its next tick,
    /// so a sleep to `at_us − (tick − 1)` wakes in `[at_us − tick + 1, at_us]`.
    async fn wait_until_within_tick(&self, at_us: u64) {
        let now_us = self
            .inner
            .lock()
            .expect("SimNet mutex poisoned")
            .clock
            .now_us();
        let lead_us = at_us.saturating_sub(now_us);
        if lead_us >= VIRTUAL_CLOCK_TICK_US {
            tokio::time::sleep(Duration::from_micros(lead_us - (VIRTUAL_CLOCK_TICK_US - 1))).await;
        }
    }

    /// Listen-before-talk: while someone else's transmission is audible, wait for its end
    /// plus a random delay from a growing contention window. After
    /// `max_backoff` attempts the node transmits anyway: real radios do not
    /// defer a frame forever, and the resulting collision must be visible.
    ///
    /// Before the very first attempt the station ALWAYS sits out a random number
    /// of slots, even if the air is free. This is not decoration: under virtual
    /// clocks events pile up at the same instant, and without an initial spread
    /// the nodes start strictly in sync: the model would show collisions where
    /// they come from discrete time, not physics. In real DCF the same role is
    /// played by the mandatory backoff.
    ///
    /// TASK-783: returns the frame's start, µs. The waits are added to that
    /// moment, not slept from the clock's: the medium sees the back-off in
    /// microseconds. The first moment is the later of now and the end of the
    /// node's own previous frame, which may still be on the air (it was
    /// registered up to a tick ahead).
    async fn carrier_sense(&self, node: NodeId, model: &MediumModel) -> u64 {
        let mut at_us = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let backoff = model.backoff_us(0, &mut inner.backoff_rng);
            let free_us = inner.clock.now_us().max(
                inner
                    .radios
                    .get(&node)
                    .map_or(0, |radio| radio.tx_busy_until_us),
            );
            if let Some(radio) = inner.radios.get_mut(&node) {
                radio.deferral_us += backoff;
            }
            free_us + backoff
        };

        for attempt in 0..model.max_backoff {
            // Let the neighbourhood register what starts before `at_us`.
            self.wait_until_within_tick(at_us).await;
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let busy_until = Self::neighbour_busy_until_us(&inner, node);
            if busy_until <= at_us {
                return at_us;
            }
            let backoff = model.backoff_us(attempt, &mut inner.backoff_rng);
            // Wait for the end of someone else's transmission, plus the delay. The term
            // `busy_until − at` guarantees the start moves on even with a zero
            // random delay, otherwise the loop would hang.
            let wait = (busy_until - at_us) + backoff;
            if let Some(radio) = inner.radios.get_mut(&node) {
                radio.deferral_us += wait;
            }
            at_us += wait;
        }
        self.wait_until_within_tick(at_us).await;
        at_us
    }

    /// Until what moment any of `node`'s neighbours is transmitting.
    fn neighbour_busy_until_us(inner: &SimNetInner, node: NodeId) -> u64 {
        inner
            .peers
            .get(&node)
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|(p, _)| inner.radios.get(p))
                    .map(|r| r.tx_busy_until_us)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Occupy the air for a frame from `start_us` and hand out receptions to
    /// addressees. Returns the frame's end (µs): the transmitter waits for it.
    fn begin_transmission(
        &self,
        from: NodeId,
        frame: &Frame,
        model: &MediumModel,
        start_us: u64,
    ) -> u64 {
        let airtime_us = model.airtime_us(frame.bytes.len());
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let end_us = start_us + airtime_us;

        if let Some(radio) = inner.radios.get_mut(&from) {
            radio.tx_busy_from_us = start_us;
            radio.tx_busy_until_us = end_us;
            radio.tx_frames += 1;
            radio.tx_airtime_us += airtime_us;
            radio.note_heard(start_us, end_us);
            *radio.airtime_by_class.entry(frame.meta.class).or_insert(0) += airtime_us;
            // A frame WITHOUT context must still go into the breakdown: it is already in the
            // denominator (`tx_airtime_us`), and a silent skip would give a sum of shares
            // below 100% with no key explaining the shortfall. This is exactly the "zero
            // without a discriminator" that the breakdown was built to remove, so such
            // frames go into `Unparsed`.
            let ctx = frame.meta.ctx.unwrap_or(PktCtx::Unparsed);
            *radio.airtime_by_ctx.entry(ctx).or_insert(0) += airtime_us;
        }
        // Channel occupancy is a property of the neighbourhood: neighbours "hear" the air
        // even if the frame is not addressed to them.
        // One radio per node in this model: a neighbour on two edges hears once.
        let mut neighbours: Vec<NodeId> = inner
            .peers
            .get(&from)
            .map(|peers| peers.iter().map(|(p, _)| *p).collect())
            .unwrap_or_default();
        neighbours.sort_unstable_by_key(|n| n.0);
        neighbours.dedup();
        for nb in &neighbours {
            if let Some(radio) = inner.radios.get_mut(nb) {
                radio.note_heard(start_us, end_us);
            }
        }

        for &target in &frame.targets {
            self.start_reception(
                &mut inner, from, target, frame, start_us, end_us, airtime_us,
            );
        }
        end_us
    }

    /// Start receiving a frame at one addressee: MTU, loss roll, registration
    /// of the reception (for collision detection) and deferred delivery.
    ///
    /// The reception window is taken equal to the transmission window `[start_us, end_us)`,
    /// so the stack latency (`LinkModel::latency_ms`) does not affect collision geometry:
    /// it is added at delivery time. The real propagation delay within radio range is
    /// negligible next to the frame's airtime, and `latency_ms` in the presets describes
    /// the stack, not the flight of the signal.
    #[allow(clippy::too_many_arguments)]
    fn start_reception(
        &self,
        inner: &mut SimNetInner,
        from: NodeId,
        (target, kind): Hop,
        frame: &Frame,
        start_us: u64,
        end_us: u64,
        airtime_us: u64,
    ) {
        // The edge may have disappeared while the frame sat in the queue: no one to accept it.
        let Some(link) = inner.links.get(&link_key(from, target, kind)).copied() else {
            return;
        };
        let len = frame.bytes.len();
        let meta = frame.meta;
        let drop_with = |inner: &mut SimNetInner, outcome: PktOutcome| {
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: len as u64,
                outcome,
                delay_ms: 0,
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
            });
        };

        if len > link.mtu && link.mtu_policy == MtuPolicy::Drop {
            drop_with(inner, PktOutcome::MtuDrop);
            return;
        }
        // `SYNC-IDENTIFY-RETRY`: a targeted drop, not tied to `LinkModel.loss`.
        if inner.take_injected_drop(meta.ctx, (target, kind))
            || inner.filtered_out(from, (target, kind), &frame.bytes)
        {
            drop_with(inner, PktOutcome::Loss);
            return;
        }
        let field_reassembly = inner.medium.is_some_and(|m| m.field_reassembly);
        let payload = match link.loss {
            LossModel::PerFragment {
                frag_payload,
                p_frag,
            } if field_reassembly => {
                match inner.reassemble(
                    (from, (target, kind)),
                    &frame.bytes,
                    frag_payload,
                    p_frag,
                    start_us,
                ) {
                    Some(packet) => packet,
                    None => {
                        drop_with(inner, PktOutcome::Loss);
                        return;
                    }
                }
            }
            _ => {
                let loss_p = link.loss.packet_loss_p(len);
                if inner.rng.random_bool(loss_p.clamp(0.0, 1.0)) {
                    drop_with(inner, PktOutcome::Loss);
                    return;
                }
                frame.bytes.clone()
            }
        };

        let jitter_ms = if inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0)) {
            inner.rng.random_range(0..=link.latency_ms.max(1))
        } else {
            0
        };
        let dup = inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0));
        // TASK-783: the frame may start up to a clock tick from now.
        let clock_us = inner.clock.now_us();
        let collided = inner
            .radios
            .entry(target)
            .or_default()
            .begin_rx(clock_us, start_us, end_us);

        let prop_us = link
            .latency_ms
            .saturating_add(jitter_ms)
            .saturating_mul(1_000);
        let total_us = airtime_us.saturating_add(prop_us);
        let delay_ms = total_us / 1_000;
        let wake_us = start_us.saturating_sub(clock_us).saturating_add(total_us);

        for copy_idx in 0..if dup { 2 } else { 1 } {
            let net = self.clone();
            let payload = payload.clone();
            let flag = Arc::clone(&collided);
            let is_dup = copy_idx > 0;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(wake_us)).await;
                if flag.load(Ordering::Relaxed) {
                    net.report_collision(from, target, payload.len() as u64, delay_ms, meta);
                    return;
                }
                net.deliver(from, (target, kind), payload, delay_ms, is_dup, meta);
            });
        }
    }

    /// The frame died on the air: someone else's transmission overlapped, or the receiver
    /// was itself transmitting at that moment.
    fn report_collision(
        &self,
        from: NodeId,
        target: NodeId,
        bytes: u64,
        delay_ms: u64,
        meta: PktMeta,
    ) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.report.lost += 1;
        if let Some(radio) = inner.radios.get_mut(&target) {
            radio.collisions += 1;
        }
        inner.emit_trace(TraceEvent::Pkt {
            from: from.0,
            to: target.0,
            bytes,
            outcome: PktOutcome::Collision,
            delay_ms,
            class: meta.class,
            hops: meta.hops,
            ctx: meta.ctx,
        });
    }

    /// Roll the RNG for loss/dup/reorder, compute the delay from the `LinkModel` of the
    /// edge `from-target`, queue the delivery on the directed edge. Under
    /// `#[tokio::test(start_paused = true)]` `tokio::time::sleep` is
    /// virtualised: there is no real waiting, but the relative delivery order and the
    /// accumulated `latency_ms` in the report match the model.
    ///
    /// TASK-705: a packet arrives `latency + len·8/bw` after it is sent, but
    /// not before the packet sent ahead of it on the same edge. TASK-738:
    /// and the edge puts out one packet at a time, so `len·8/bw` runs from
    /// when the packets ahead are out (the medium model shares the air of a
    /// radio; this is a wire). A packet `reorder_p` picks is the exception the
    /// knob asks for: it arrives its jitter after the queue's tail and does
    /// not hold the queue, so a later packet may overtake it.
    ///
    /// TASK-737: a packet that finds the edge busy waits in the sender's
    /// queue for that peer, in its [`Lane`], as in a TCP handle
    /// (`min_transport::lanes`); when the edge frees, the next one comes by
    /// [`LaneTurn`]. The draws are made here, at the send, in the order they
    /// always were, so a seed's streams do not depend on the lanes.
    fn schedule_delivery(&self, from: NodeId, hop: Hop, bytes: Vec<u8>, meta: PktMeta, lane: Lane) {
        let (target, kind) = hop;
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let link = inner
            .links
            .get(&link_key(from, target, kind))
            .copied()
            .unwrap_or_else(LinkModel::ideal);
        if bytes.len() > link.mtu && link.mtu_policy == MtuPolicy::Drop {
            // Datagram channel: a packet larger than the MTU is lost. With
            // `MtuPolicy::Fragment` the packet gets through: the cost is paid by
            // `LossModel::PerFragment` + serialization over the full volume.
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: bytes.len() as u64,
                outcome: PktOutcome::MtuDrop,
                delay_ms: 0,
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
            });
            return;
        }
        // `SYNC-IDENTIFY-RETRY`: targeted drop, not tied to `LinkModel.loss`.
        let injected_drop =
            inner.take_injected_drop(meta.ctx, hop) || inner.filtered_out(from, hop, &bytes);
        let loss_p = link.loss.packet_loss_p(bytes.len());
        let lost = injected_drop || inner.rng.random_bool(loss_p.clamp(0.0, 1.0));
        let (reordered, jitter, copies) = if lost {
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: bytes.len() as u64,
                outcome: PktOutcome::Loss,
                delay_ms: 0,
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
            });
            (false, 0, 0)
        } else {
            let base_delay = link.base_delay_ms(bytes.len());
            // The draws keep their order (loss, reorder, dup), so a seed's loss
            // stream does not shift with this change.
            let reordered = inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0));
            let jitter = if reordered {
                inner.rng.random_range(0..=base_delay.max(1))
            } else {
                0
            };
            let copies = if inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0)) {
                2
            } else {
                1
            };
            (reordered, jitter, copies)
        };
        let frame = OnWire {
            sent: Instant::now(),
            link,
            bytes,
            meta,
            lost,
            reordered,
            jitter,
            copies,
        };
        let edge = inner.edge_queues.entry((from, hop)).or_default();
        let busy = edge.tx_free.is_some_and(|free| free > frame.sent);
        if !busy && edge.waiting_is_empty() {
            // A lost packet took the edge's time as well.
            edge.turn
                .next(lane == Lane::Interactive, lane == Lane::Bulk);
            let follow = edge.transmit(frame);
            drop(inner);
            self.follow_up(from, hop, follow);
            return;
        }
        edge.waiting_mut(lane).push_back(frame);
        let start = !edge.pumping;
        edge.pumping = true;
        drop(inner);
        if start {
            let net = self.clone();
            tokio::spawn(async move { net.pump_edge(from, hop).await });
        }
    }

    /// TASK-737: put the edge's waiting packets out one by one, each when
    /// the one ahead is out, the next by [`LaneTurn`]; stop when none waits.
    async fn pump_edge(self, from: NodeId, hop: Hop) {
        loop {
            let free_at = {
                let inner = self.inner.lock().expect("SimNet mutex poisoned");
                let Some(edge) = inner.edge_queues.get(&(from, hop)) else {
                    return;
                };
                edge.tx_free.filter(|free| *free > Instant::now())
            };
            if let Some(free) = free_at {
                tokio::time::sleep_until(free).await;
                continue;
            }
            let follow = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let Some(edge) = inner.edge_queues.get_mut(&(from, hop)) else {
                    return;
                };
                let next = edge
                    .turn
                    .next(!edge.waiting[0].is_empty(), !edge.waiting[1].is_empty());
                let Some(lane) = next else {
                    edge.pumping = false;
                    return;
                };
                let frame = edge
                    .waiting_mut(lane)
                    .pop_front()
                    .expect("the turn names a lane that holds a packet");
                edge.transmit(frame)
            };
            self.follow_up(from, hop, follow);
        }
    }

    /// What [`EdgeQueue::transmit`] left to do outside the lock.
    fn follow_up(&self, from: NodeId, hop: Hop, follow: Transmitted) {
        match follow {
            Transmitted::Nothing => {}
            Transmitted::Drain => {
                let net = self.clone();
                tokio::spawn(async move { net.drain_edge(from, hop).await });
            }
            Transmitted::Reordered {
                at,
                delay_ms,
                bytes,
                copies,
                meta,
            } => {
                for copy_idx in 0..copies {
                    let net = self.clone();
                    let payload = bytes.clone();
                    tokio::spawn(async move {
                        if delay_ms > 0 {
                            tokio::time::sleep_until(at).await;
                        }
                        net.deliver(from, hop, payload, delay_ms, copy_idx > 0, meta);
                    });
                }
            }
        }
    }

    /// TASK-705: deliver one directed edge's packets in the order queued,
    /// each at its time; stop when the queue runs dry.
    async fn drain_edge(self, from: NodeId, hop: Hop) {
        loop {
            let next = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let Some(edge) = inner.edge_queues.get_mut(&(from, hop)) else {
                    return;
                };
                match edge.pending.pop_front() {
                    Some(next) => next,
                    None => {
                        edge.draining = false;
                        return;
                    }
                }
            };
            // A zero delay does not sleep, as before the queue: a sleep on
            // the deadline already reached still yields to the timer.
            if next.at > Instant::now() {
                tokio::time::sleep_until(next.at).await;
            }
            self.deliver(from, hop, next.bytes, next.delay_ms, next.is_dup, next.meta);
        }
    }

    /// Parse raw wire bytes into an `IncomingPacket` (the same parser that
    /// `tcp_client`/`tcp_server` use — SimNet does not HDLC-frame,
    /// and the `Transport::broadcast` contract accepts already-un-framed bytes anyway,
    /// see `min-transport/src/tcp_client.rs:send_raw` vs `try_parse_packet`)
    /// and put it into the addressee's inbox.
    fn deliver(
        &self,
        from: NodeId,
        (target, kind): Hop,
        bytes: Vec<u8>,
        latency_ms: u64,
        is_dup: bool,
        meta: PktMeta,
    ) {
        let Some(packet) = min_transport::tcp_client::try_parse_packet(&bytes) else {
            tracing::warn!("min-sim: unparsed packet on delivery, drop");
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: bytes.len() as u64,
                outcome: PktOutcome::ParseDrop,
                delay_ms: latency_ms,
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
            });
            return;
        };
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if let Some(tx) = inner.inboxes.get(&target) {
            let ev = TransportEvent::Packet {
                from: synth_addr_on(kind, from),
                packet: Box::new(packet),
            };
            if tx.send(ev).is_ok() {
                inner.report.delivered += 1;
                inner.report.bytes_on_wire += bytes.len() as u64;
                inner.report.latency_ms.push(latency_ms);
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes.len() as u64,
                    outcome: if is_dup {
                        PktOutcome::Dup
                    } else {
                        PktOutcome::Ok
                    },
                    delay_ms: latency_ms,
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
            }
        }
    }
}

#[cfg(test)]
mod addr_tests;

#[cfg(test)]
mod direction_tests;

#[cfg(test)]
mod fifo_tests;

#[cfg(test)]
mod unicast_tests;

#[cfg(test)]
mod reassembly_tests;

#[cfg(test)]
mod medium_tests;

#[cfg(test)]
mod detection_tests;

#[cfg(test)]
mod serialise_tests;
