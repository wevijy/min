// SPDX-License-Identifier: Apache-2.0
//! `SimNet` — simulator node graph + packet delivery over [`crate::LinkModel`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_transport::{TransportAddr, TransportEvent};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::mpsc;

use crate::clock::VirtualClock;
use crate::interface::SimInterface;
use crate::link::{LinkModel, MtuPolicy};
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
        use min_packet::ProofKind;
        use min_transport::tcp_client::IncomingPacket as P;
        let (class, hops, ctx) = match min_transport::tcp_client::try_parse_packet(bytes) {
            Some(P::Announce(p)) => {
                let ctx = if p.is_path_response {
                    PktCtx::PathResponse
                } else {
                    PktCtx::Announce
                };
                (PktClass::Announce, Some(p.hops), Some(ctx))
            }
            Some(P::Data(p)) => (
                PktClass::Data,
                Some(p.hops),
                Some(PktCtx::from_data_context(p.context)),
            ),
            Some(P::PathRequest(p)) => (
                PktClass::PathRequest,
                Some(p.hops),
                Some(PktCtx::PathRequest),
            ),
            Some(P::LinkRequest(p)) => (
                PktClass::LinkRequest,
                Some(p.hops),
                Some(PktCtx::LinkRequest),
            ),
            Some(P::LinkProof(p)) => (PktClass::LinkProof, Some(p.hops), Some(PktCtx::LinkProof)),
            Some(P::Proof(p)) => {
                let ctx = match p.kind {
                    ProofKind::Packet => PktCtx::ProofPacket,
                    ProofKind::Lxmf => PktCtx::ProofLxmf,
                };
                (PktClass::Proof, Some(p.hops), Some(ctx))
            }
            Some(P::PreauthFragment(_)) => (PktClass::Preauth, None, Some(PktCtx::Preauth)),
            None => (PktClass::Unparsed, None, Some(PktCtx::Unparsed)),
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

fn id_of_addr(addr: TransportAddr) -> Option<NodeId> {
    match addr {
        TransportAddr::Tcp(sock) if sock.ip().is_loopback() => {
            let port = sock.port();
            (port >= SYNTH_PORT_BASE).then(|| NodeId((port - SYNTH_PORT_BASE) as u32))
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

struct SimNetInner {
    inboxes: HashMap<NodeId, mpsc::UnboundedSender<TransportEvent>>,
    /// Adjacency: who is connected to whom (filled symmetrically in `connect`).
    peers: HashMap<NodeId, Vec<NodeId>>,
    links: HashMap<(NodeId, NodeId), LinkModel>,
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
    remaining: usize,
}

impl SimNetInner {
    /// Consume one packet with the hook, if it fits.
    fn take_injected_drop(&mut self, ctx: Option<PktCtx>, target: NodeId) -> bool {
        let Some(hook) = self.drop_hook.as_mut() else {
            return false;
        };
        if ctx != Some(hook.ctx) || hook.to.is_some_and(|to| to != target) {
            return false;
        }
        hook.remaining -= 1;
        if hook.remaining == 0 {
            self.drop_hook = None;
        }
        true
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
            })),
        }
    }

    /// `SYNC-IDENTIFY-RETRY` test hook: drop the first packet with the given
    /// `ctx`, let the others (including later ones with the same `ctx`) through
    /// as usual. One-shot: a second call re-arms the hook.
    pub fn drop_first_pkt_with_ctx(&self, ctx: PktCtx) {
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: None,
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
            remaining: count,
        });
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
            .filter(|((a, b), _)| *a == id || *b == id)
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
            contention_below_clock_tick: model.contention_below_clock_tick(),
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
        for peer in inner.peers.get(&id).cloned().unwrap_or_default() {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(peer)));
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
    pub fn connect(&self, a: NodeId, b: NodeId, link: LinkModel) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.peers.entry(a).or_default().push(b);
        inner.peers.entry(b).or_default().push(a);
        inner.links.insert(edge_key(a, b), link);
        inner.emit_trace(TraceEvent::LinkUp { a: a.0, b: b.0 });
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(a)));
        }
    }

    /// Tear down edge `a`—`b`: remove adjacency both ways, drop the
    /// `LinkModel`, emit `TransportEvent::PeerDisconnected` to both
    /// (mirrors `connect`). Packets already scheduled for delivery
    /// (`schedule_delivery` before the teardown) still arrive: "in flight" they are
    /// not cancelled by the channel teardown (physical semantics). No edge: no-op.
    pub fn disconnect(&self, a: NodeId, b: NodeId) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if inner.links.remove(&edge_key(a, b)).is_none() {
            return;
        }
        inner.emit_trace(TraceEvent::LinkDown { a: a.0, b: b.0 });
        if let Some(peers) = inner.peers.get_mut(&a) {
            peers.retain(|p| *p != b);
        }
        if let Some(peers) = inner.peers.get_mut(&b) {
            peers.retain(|p| *p != a);
        }
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_transport(b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_transport(a)));
        }
    }

    pub(crate) fn resolve_addr(&self, addr: TransportAddr) -> Option<NodeId> {
        id_of_addr(addr)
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
        except: Option<NodeId>,
        bytes: Vec<u8>,
    ) -> usize {
        let targets: Vec<NodeId> = {
            let inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner
                .peers
                .get(&from)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|p| Some(*p) != except)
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
        self.note_tx(meta);
        // P1: with a medium a broadcast is ONE transmission, however many neighbours
        // listen. Without it (pre-P1 model) it is k independent deliveries, each with
        // its own bandwidth; that is where the falsely optimistic capacity figures came from.
        if self.medium_enabled() {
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
            self.schedule_delivery(from, target, bytes.clone(), meta);
        }
        targets.len()
    }

    pub(crate) async fn send_to(
        &self,
        from: NodeId,
        target: NodeId,
        bytes: Vec<u8>,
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
        self.note_tx(meta);
        if self.medium_enabled() {
            // Addressed sending on radio occupies the air just like a broadcast:
            // neighbours hear it anyway, the addressee is simply one.
            self.enqueue_frame(
                from,
                Frame {
                    bytes,
                    meta,
                    targets: vec![target],
                },
            );
            return Ok(());
        }
        self.schedule_delivery(from, target, bytes, meta);
        Ok(())
    }

    /// `SIM-COVERAGE-MATRIX`: account the TRANSMISSION (not reception) per mechanism.
    ///
    /// Called once per transmission, before loss is rolled and before the
    /// transmitter queue: the coverage-table question is "does the scene exercise the
    /// mechanism", not "did the packet arrive". Otherwise the cell would go dark on a
    /// scene with losses and read as "no mechanism".
    fn note_tx(&self, meta: PktMeta) {
        let Some(ctx) = meta.ctx else { return };
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        *inner.report.tx_by_ctx.entry(ctx).or_insert(0) += 1;
        if meta.hops.is_some_and(|h| h > 0) {
            *inner.report.tx_relayed_by_ctx.entry(ctx).or_insert(0) += 1;
        }
    }

    fn medium_enabled(&self) -> bool {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .medium
            .is_some()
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
            for target in targets {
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

            self.carrier_sense(node, &model).await;
            let airtime_us = self.begin_transmission(node, &frame, &model);
            tokio::time::sleep(Duration::from_micros(airtime_us)).await;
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
    async fn carrier_sense(&self, node: NodeId, model: &MediumModel) {
        let initial_us = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let backoff = model.backoff_us(0, &mut inner.backoff_rng);
            if let Some(radio) = inner.radios.get_mut(&node) {
                radio.deferral_us += backoff;
            }
            backoff
        };
        if initial_us > 0 {
            tokio::time::sleep(Duration::from_micros(initial_us)).await;
        }

        for attempt in 0..model.max_backoff {
            let wait_us = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let now_us = inner.clock.now_us();
                let busy_until = Self::neighbour_busy_until_us(&inner, node);
                if busy_until <= now_us {
                    return;
                }
                let backoff = model.backoff_us(attempt, &mut inner.backoff_rng);
                // Wait for the end of someone else's transmission, plus the delay. The term
                // `busy_until − now` guarantees virtual time advances even with a zero
                // random delay, otherwise the loop would hang.
                let wait = (busy_until - now_us) + backoff;
                if let Some(radio) = inner.radios.get_mut(&node) {
                    radio.deferral_us += wait;
                }
                wait
            };
            tokio::time::sleep(Duration::from_micros(wait_us)).await;
        }
    }

    /// Until what moment any of `node`'s neighbours is transmitting.
    fn neighbour_busy_until_us(inner: &SimNetInner, node: NodeId) -> u64 {
        inner
            .peers
            .get(&node)
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|p| inner.radios.get(p))
                    .map(|r| r.tx_busy_until_us)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Occupy the air for a frame and hand out receptions to addressees. Returns the
    /// frame's airtime (µs): the transmitter sleeps for it.
    fn begin_transmission(&self, from: NodeId, frame: &Frame, model: &MediumModel) -> u64 {
        let airtime_us = model.airtime_us(frame.bytes.len());
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let now_us = inner.clock.now_us();
        let end_us = now_us + airtime_us;

        if let Some(radio) = inner.radios.get_mut(&from) {
            radio.tx_busy_until_us = end_us;
            radio.tx_frames += 1;
            radio.tx_airtime_us += airtime_us;
            radio.note_heard(now_us, end_us);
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
        let neighbours = inner.peers.get(&from).cloned().unwrap_or_default();
        for nb in &neighbours {
            if let Some(radio) = inner.radios.get_mut(nb) {
                radio.note_heard(now_us, end_us);
            }
        }

        for &target in &frame.targets {
            self.start_reception(&mut inner, from, target, frame, now_us, end_us, airtime_us);
        }
        airtime_us
    }

    /// Start receiving a frame at one addressee: MTU, loss roll, registration
    /// of the reception (for collision detection) and deferred delivery.
    ///
    /// The reception window is taken equal to the transmission window `[now_us, end_us)`,
    /// so the stack latency (`LinkModel::latency_ms`) does not affect collision geometry:
    /// it is added at delivery time. The real propagation delay within radio range is
    /// negligible next to the frame's airtime, and `latency_ms` in the presets describes
    /// the stack, not the flight of the signal.
    #[allow(clippy::too_many_arguments)]
    fn start_reception(
        &self,
        inner: &mut SimNetInner,
        from: NodeId,
        target: NodeId,
        frame: &Frame,
        now_us: u64,
        end_us: u64,
        airtime_us: u64,
    ) {
        // The edge may have disappeared while the frame sat in the queue: no one to accept it.
        let Some(link) = inner.links.get(&edge_key(from, target)).copied() else {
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
        if inner.take_injected_drop(meta.ctx, target) {
            drop_with(inner, PktOutcome::Loss);
            return;
        }
        let loss_p = link.loss.packet_loss_p(len);
        if inner.rng.random_bool(loss_p.clamp(0.0, 1.0)) {
            drop_with(inner, PktOutcome::Loss);
            return;
        }

        let jitter_ms = if inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0)) {
            inner.rng.random_range(0..=link.latency_ms.max(1))
        } else {
            0
        };
        let dup = inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0));
        let collided = inner
            .radios
            .entry(target)
            .or_default()
            .begin_rx(now_us, end_us);

        let prop_us = link
            .latency_ms
            .saturating_add(jitter_ms)
            .saturating_mul(1_000);
        let total_us = airtime_us.saturating_add(prop_us);
        let delay_ms = total_us / 1_000;

        for copy_idx in 0..if dup { 2 } else { 1 } {
            let net = self.clone();
            let payload = frame.bytes.clone();
            let flag = Arc::clone(&collided);
            let is_dup = copy_idx > 0;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(total_us)).await;
                if flag.load(Ordering::Relaxed) {
                    net.report_collision(from, target, payload.len() as u64, delay_ms, meta);
                    return;
                }
                net.deliver(from, target, payload, delay_ms, is_dup, meta);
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
    /// edge `from-target`, spawn the delivering tokio task. Under
    /// `#[tokio::test(start_paused = true)]` `tokio::time::sleep` inside it is
    /// virtualised: there is no real waiting, but the relative delivery order and the
    /// accumulated `latency_ms` in the report match the model.
    fn schedule_delivery(&self, from: NodeId, target: NodeId, bytes: Vec<u8>, meta: PktMeta) {
        let (drop_pkt, delay_ms, copies) = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let link = inner
                .links
                .get(&edge_key(from, target))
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
            let injected_drop = inner.take_injected_drop(meta.ctx, target);
            let loss_p = link.loss.packet_loss_p(bytes.len());
            let drop_pkt = injected_drop || inner.rng.random_bool(loss_p.clamp(0.0, 1.0));
            if drop_pkt {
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
                (true, 0, 0)
            } else {
                let base_delay = link.base_delay_ms(bytes.len());
                let jitter = if inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0)) {
                    inner.rng.random_range(0..=base_delay.max(1))
                } else {
                    0
                };
                let dup = inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0));
                (
                    false,
                    base_delay.saturating_add(jitter),
                    if dup { 2 } else { 1 },
                )
            }
        };
        if drop_pkt {
            return;
        }
        for copy_idx in 0..copies {
            let net = self.clone();
            let payload = bytes.clone();
            let is_dup = copy_idx > 0;
            tokio::spawn(async move {
                if delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
                net.deliver(from, target, payload, delay_ms, is_dup, meta);
            });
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
        target: NodeId,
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
                from: synth_addr_transport(from),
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

fn synth_addr_transport(id: NodeId) -> TransportAddr {
    TransportAddr::Tcp(synth_addr(id))
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    /// Every node is a host of its own, so no per-host budget of a node is
    /// shared by the crowd, and its address still names it.
    #[test]
    fn each_node_is_its_own_host_and_its_address_names_it() {
        let ids = [NodeId(0), NodeId(1), NodeId(255), NodeId(256)];
        for (i, a) in ids.iter().enumerate() {
            assert_eq!(id_of_addr(synth_addr_transport(*a)), Some(*a));
            for b in &ids[i + 1..] {
                assert_ne!(synth_addr(*a).ip(), synth_addr(*b).ip());
            }
        }
    }
}

#[cfg(test)]
mod medium_tests {
    use super::*;
    use crate::interface::SimInterface;

    /// A frame of arbitrary bytes. The medium layer (air, queue, collisions) counts
    /// them BEFORE the packet is parsed, so a valid wire format is not needed here: on
    /// delivery such a frame becomes `ParseDrop`, which is immaterial for capacity checks.
    /// This way the test does not pull a dependency on `min-packet` and does not
    /// pay for generating PQ keys.
    fn frame(len: usize) -> Vec<u8> {
        vec![0xA5; len]
    }

    /// Edges are `LinkModel::ideal()` deliberately: these tests check the MEDIUM, and
    /// a loss roll on a radio link (BLE gives ~21% at 2 KB) would mask
    /// collisions with random drops. Air time is still taken from
    /// [`MediumModel`], not from `LinkModel::bandwidth_bps`.
    fn clean_link() -> LinkModel {
        LinkModel::ideal()
    }

    /// Star network with the medium enabled. The interfaces are returned so that
    /// `drop` does not discard them — otherwise the addressees' inboxes would close.
    fn star_net(
        medium: MediumModel,
        leaves: u32,
    ) -> (SimNet, NodeId, Vec<NodeId>, Vec<SimInterface>) {
        let net = SimNet::new(1);
        net.set_medium(medium);
        let mut ifaces = Vec::new();
        let (hub, hub_iface) = net.add_node();
        ifaces.push(hub_iface);
        let mut leaf_ids = Vec::new();
        for _ in 0..leaves {
            let (leaf, iface) = net.add_node();
            ifaces.push(iface);
            net.connect(hub, leaf, clean_link());
            leaf_ids.push(leaf);
        }
        (net, hub, leaf_ids, ifaces)
    }

    /// The model MUST be able to DEGRADE. Before P1 an offered load of any
    /// magnitude went through silently, which is exactly why the capacity figures were
    /// falsely optimistic. Here an overload must hit the queue and push out part of the
    /// frames as a visible loss.
    #[tokio::test(start_paused = true)]
    async fn offered_load_above_capacity_drops_tail_and_carries_less() {
        let mut model = MediumModel::preset_ble();
        model.queue_depth = 4;
        let (net, hub, _leaves, _ifaces) = star_net(model, 1);

        // 40 frames in a row without a single await: the transmitter does not manage
        // to push out even one, and the queue overflows on the fifth.
        for _ in 0..40 {
            net.broadcast(hub, None, frame(512)).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;

        let report = net.medium_report().expect("medium enabled");
        assert_eq!(report.offered_frames, 40);
        assert_eq!(report.tx_frames, 4, "exactly the queue depth goes to air");
        assert_eq!(report.queue_drops, 36);
        assert!(
            report.tx_frames < report.offered_frames,
            "carried load must be BELOW offered under overload"
        );
        let depth = report.queue_depth.expect("depth samples were taken");
        // `QUEUE-DEPTH-SAMPLE-SATURATES`, before/after measurement on THIS scene:
        // was `count = 40`, `max = 4` (the ceiling), became
        // `count = 4`, `p50 = 1`, `max = 3`. The difference is 36 samples,
        // which were written for rejected frames, and all of them equal the
        // ceiling.
        assert_eq!(
            depth.count, 4,
            "the depth sample is taken only from frames that ENTERED the queue \
             (4 of 40 offered): {depth:?}"
        );
        assert_eq!(
            depth.max_ms,
            model.queue_depth as u64 - 1,
            "the depth ceiling is unreachable by construction — a frame that found \
             the queue full is dropped and records no sample: {depth:?}"
        );
    }

    /// The discriminator for which the sample was moved past the cut
    /// (`QUEUE-DEPTH-SAMPLE-SATURATES`): "queue is full" and "queue overflowed tenfold"
    /// must read as DIFFERENT numbers.
    ///
    /// Both arms are the same scene; only the offered load differs
    /// (40 frames against 400). Before the fix their depth distributions matched fully
    /// (both samples were 90+% ceiling samples), so a tenfold overload was invisible by
    /// this metric. Afterwards the depth is the same for both IN MEANING (one and the same
    /// queue), and the arms are told apart by the refusal counter, which has its own cell
    /// for exactly that.
    ///
    /// Execution proof: the arm asserts that both scenes actually overflowed
    /// (`queue_drops > 0` in each), otherwise it would compare two under-loaded queues
    /// and would turn green on anything.
    #[tokio::test(start_paused = true)]
    async fn queue_depth_no_longer_hides_a_tenfold_overload() {
        async fn offer(frames: usize) -> MediumReport {
            let mut model = MediumModel::preset_ble();
            model.queue_depth = 4;
            let (net, hub, _leaves, _ifaces) = star_net(model, 1);
            for _ in 0..frames {
                net.broadcast(hub, None, frame(512)).await;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
            net.medium_report().expect("medium enabled")
        }

        let full = offer(40).await;
        let tenfold = offer(400).await;

        assert!(
            full.queue_drops > 0 && tenfold.queue_drops > 0,
            "no arm reached overflow — nothing to compare: \
             {} vs {}",
            full.queue_drops,
            tenfold.queue_drops
        );
        assert_eq!(
            (full.offered_frames, tenfold.offered_frames),
            (40, 400),
            "the offered load is not distinguished by hand"
        );
        // The only number that must tell the arms apart is the refusals.
        assert_eq!((full.queue_drops, tenfold.queue_drops), (36, 396));

        // The depth must stop depending on the refusal count: the same
        // queue at the same ceiling.
        let (d_full, d_ten) = (
            full.queue_depth.expect("depth samples"),
            tenfold.queue_depth.expect("depth samples"),
        );
        assert_eq!(
            (d_full.count, d_ten.count),
            (4, 4),
            "rejected frames leaked into the depth sample: {d_full:?} / {d_ten:?}"
        );
        assert_eq!(
            d_full, d_ten,
            "the depth distribution shifted with tenfold overload, \
             although the queue is the same: {d_full:?} vs {d_ten:?}"
        );
    }

    /// The other side: under a load BELOW capacity nothing is lost.
    /// Without this the previous test could not tell the model from a broken one.
    #[tokio::test(start_paused = true)]
    async fn load_below_capacity_is_carried_in_full() {
        let (net, hub, _leaves, _ifaces) = star_net(MediumModel::preset_ble(), 1);
        for _ in 0..5 {
            net.broadcast(hub, None, frame(512)).await;
            // 512 B at 700 kbit/s ≈ 6.9 ms of air — 50 ms is enough with margin.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let report = net.medium_report().expect("medium enabled");
        assert_eq!(report.tx_frames, 5);
        assert_eq!(report.queue_drops, 0);
        assert_eq!(report.collisions, 0);
    }

    /// `SIM-INTERFACE-NO-DROPPED-FRAMES`: a node learns that its transmitter
    /// queue cut a frame only through [`Transport::dropped_frames`]. With the
    /// trait default of `0` the group-meta fragment retry in `min-node` (gated
    /// on that counter growing) never ran in any sim scene, while the BLE
    /// queue cut most fragments of `group_air_cost` and no one retried them.
    ///
    /// The count belongs to the node's own radio: a leaf whose queue never
    /// overflowed reports zero even though the hub next to it dropped.
    #[tokio::test(start_paused = true)]
    async fn sim_interface_reports_its_own_queue_drops_as_dropped_frames() {
        use min_transport::Transport;

        let mut model = MediumModel::preset_ble();
        model.queue_depth = 4;
        let (net, _hub, _leaves, ifaces) = star_net(model, 1);
        let (hub_iface, leaf_iface) = (&ifaces[0], &ifaces[1]);

        for _ in 0..40 {
            hub_iface.broadcast(frame(512)).await;
        }

        let report = net.medium_report().expect("medium is enabled");
        assert_eq!(
            report.queue_drops, 36,
            "precondition: the hub queue has to cut the tail of the burst"
        );
        assert_eq!(
            hub_iface.dropped_frames(),
            report.queue_drops,
            "the hub transport must report every frame its queue cut"
        );
        assert_eq!(
            leaf_iface.dropped_frames(),
            0,
            "the leaf never offered a frame, so its queue cut nothing"
        );
    }

    /// `BANDWIDTH-BPS-HALF-DEAD-UNDER-MEDIUM`: with the medium enabled
    /// `LinkModel::bandwidth_bps` takes no part in air time, and stays
    /// alive for the announce budget.
    ///
    /// This must be known precisely because a sweep over `--set
    /// link.bandwidth_bps=…` on a scene with `[medium]` looks executed:
    /// the runs go through, the capacity numbers stay put, and this reads as
    /// "bandwidth affects nothing". In fact the source
    /// of serialization time there is [`MediumModel::bitrate_bps`]
    /// (doc block of [`SimNet::set_medium`]), and `bandwidth_bps` feeds
    /// [`SimNet::narrowest_bandwidth_bps`], i.e. the ceiling of the announce budget
    /// of the node.
    ///
    /// Both halves are needed together: the single half "air did not change" would turn
    /// green even on a field that nobody reads, and then this would be
    /// a different finding and a different fix.
    #[tokio::test(start_paused = true)]
    async fn bandwidth_bps_is_inert_for_airtime_and_live_for_the_announce_budget() {
        let mut airtimes = Vec::new();
        let mut narrowest = Vec::new();
        for bandwidth_bps in [700_000u64, 7_000_000] {
            let net = SimNet::new(1);
            net.set_medium(MediumModel::preset_ble());
            let mut ifaces = Vec::new();
            let (hub, hub_iface) = net.add_node();
            ifaces.push(hub_iface);
            let (leaf, leaf_iface) = net.add_node();
            ifaces.push(leaf_iface);
            let mut link = clean_link();
            link.bandwidth_bps = bandwidth_bps;
            net.connect(hub, leaf, link);

            net.broadcast(hub, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let report = net.medium_report().expect("medium enabled");
            assert_eq!(
                report.tx_frames, 1,
                "the frame did not go — nothing to measure"
            );
            assert!(report.airtime_ms > 0, "airtime is zero: {report:?}");
            airtimes.push(report.airtime_ms);
            narrowest.push(net.narrowest_bandwidth_bps(hub));
        }
        assert_eq!(
            airtimes[0], airtimes[1],
            "airtime shifted with link.bandwidth_bps — so the source \
             of serialization time under [medium] is no longer MediumModel::bitrate_bps"
        );
        assert_eq!(
            narrowest,
            vec![Some(700_000), Some(7_000_000)],
            "the second half of the lever is dead: the announce budget no longer sees \
             the edge bandwidth"
        );
    }

    /// `NOTE-TX-SKIPPED-FOR-ISOLATED-BROADCASTER`: a node without neighbours
    /// EXECUTES the mechanism, and the coverage table must see that.
    ///
    /// Before the fix the count sat under `!targets.is_empty()`, i.e. it answered
    /// the question "did anyone hear it", although the doc block of [`SimNet::note_tx`]
    /// promises exactly the opposite: "does the scene exercise the mechanism". The cost
    /// of the error is not theoretical: in a direct pair, the addressee leaving leaves the
    /// sender without edges (`docs/sim-coverage-matrix.md`), and all its subsequent
    /// broadcasts gave zero in `tx_by_ctx`: that very zero
    /// that reads as "there is no mechanism".
    ///
    /// An asymmetry the fix also removes: with the medium enabled such a
    /// frame still went into [`SimNet::enqueue_frame`] and occupied the air, so
    /// it did land in `airtime_by_ctx`, but not in `tx_by_ctx`.
    ///
    /// Both halves of the arm are needed: without the second (a node WITH a neighbour)
    /// a green result would be compatible with a counter that counts everything in a row.
    #[tokio::test(start_paused = true)]
    async fn isolated_broadcaster_is_counted_as_an_executed_mechanism() {
        let net = SimNet::new(1);
        let (lonely, _lonely_iface) = net.add_node();
        let started = net.broadcast(lonely, None, frame(512)).await;
        assert_eq!(started, 0, "the node has no edges — nobody to send to");
        assert_eq!(
            net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
            Some(1),
            "a node's transmission without neighbours did not enter the breakdown by mechanism"
        );

        // Second half: with a neighbour the count is the same and is not doubled.
        let (peer, _peer_iface) = net.add_node();
        net.connect(lonely, peer, clean_link());
        let started = net.broadcast(lonely, None, frame(512)).await;
        assert_eq!(started, 1, "one neighbour — delivery scheduled to one");
        assert_eq!(
            net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
            Some(2),
            "broadcast is counted once per transmission, not per addressee"
        );
    }

    /// The main P1 fix: a broadcast is ONE transmission, not one per
    /// neighbour. Before this, 30 neighbours cost as 30 transmissions, and a dense crowd
    /// in the model came for free.
    #[tokio::test(start_paused = true)]
    async fn broadcast_airtime_is_independent_of_degree() {
        let model = MediumModel::preset_ble();
        let mut airtimes = Vec::new();
        for leaves in [2u32, 8] {
            let (net, hub, _leaves, _ifaces) = star_net(model, leaves);
            net.broadcast(hub, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let report = net.medium_report().expect("medium enabled");
            assert_eq!(
                report.tx_frames, 1,
                "one transmission with {leaves} neighbours"
            );
            airtimes.push(report.airtime_ms);
        }
        assert_eq!(
            airtimes[0], airtimes[1],
            "airtime must not depend on the number of listeners"
        );
    }

    /// CSMA works: two nodes that HEAR each other spread apart in
    /// time, and both frames get through, at the price of a deferral.
    #[tokio::test(start_paused = true)]
    async fn carrier_sense_defers_the_second_transmitter() {
        let net = SimNet::new(7);
        net.set_medium(MediumModel::preset_ble());
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        net.connect(a, b, clean_link());

        net.broadcast(a, None, frame(2_048)).await;
        net.broadcast(b, None, frame(2_048)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("medium enabled");
        assert_eq!(report.tx_frames, 2, "both frames went to air");
        assert_eq!(
            report.collisions, 0,
            "listen-before-talk removed the collision"
        );
        // 2048 B at 700 kbit/s ≈ 24 ms of air. A wait longer than 20 ms means
        // the second node sat out SOMEONE ELSE's transmission, not just the initial
        // spread over slots (that does not exceed cw_min × slot = 2.5 ms).
        assert!(
            report.deferral_ms >= 20,
            "the second transmitter had to wait out the foreign frame, waited {} ms",
            report.deferral_ms
        );
    }

    /// Hidden terminal: `a` and `b` do not hear each other, but both are heard by `c`.
    /// Carrier sense does not save them: both frames die at the shared neighbour.
    /// This effect is the reason mesh capacity falls faster than
    /// bandwidth arithmetic suggests.
    #[tokio::test(start_paused = true)]
    async fn hidden_terminals_collide_at_the_shared_neighbour() {
        let net = SimNet::new(3);
        net.set_medium(MediumModel::preset_ble());
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        let (c, _ic) = net.add_node();
        // There is NO a—b edge: they do not hear each other.
        net.connect(a, c, clean_link());
        net.connect(b, c, clean_link());

        net.broadcast(a, None, frame(2_048)).await;
        net.broadcast(b, None, frame(2_048)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("medium enabled");
        assert_eq!(
            report.collisions, 2,
            "both frames must die at the common neighbour"
        );
        // The initial spread over slots (≤ 2.5 ms) is always there, but a foreign frame
        // (~24 ms) nobody sat out, and that is exactly how a hidden terminal
        // differs from fair contention in the neighbouring test.
        assert!(
            report.deferral_ms < 20,
            "they do not hear each other, nothing to wait out: {} ms",
            report.deferral_ms
        );
    }

    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: two overlapping transmissions
    /// occupy the shared neighbour's air ONCE, as a union.
    ///
    /// The scene is a hidden terminal: `a` and `b` do not hear each other, carrier
    /// sense does not separate them, and both frames reach `c` overlapping. While
    /// busy-time was summed, `c` "heard" twice as much air as had elapsed
    /// time; the value was not bounded by one, and **113% busy** got into
    /// the publication: a metric artefact, not air overload.
    #[tokio::test(start_paused = true)]
    async fn busy_fraction_unions_overlapping_transmissions() {
        const LEN: usize = 2_048;
        let model = MediumModel::preset_ble();
        let net = SimNet::new(3);
        net.set_medium(model);
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        let (c, _ic) = net.add_node();
        // There is NO a—b edge: they do not hear each other.
        net.connect(a, c, clean_link());
        net.connect(b, c, clean_link());

        net.broadcast(a, None, frame(LEN)).await;
        net.broadcast(b, None, frame(LEN)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("medium enabled");
        // Execution proof: the overlap really happened. Without it
        // the comparison below would also pass on a scene where the transmissions drifted
        // apart, i.e. it would guard an empty result.
        assert_eq!(
            report.collisions, 2,
            "the transmissions had to overlap at the common neighbour"
        );

        let airtime_us = model.airtime_us(LEN);
        let heard = {
            let inner = net.inner.lock().expect("SimNet mutex poisoned");
            inner.radios[&c].heard_union_us
        };
        assert!(
            heard < 2 * airtime_us,
            "the common neighbour counted {heard} us of busy time with two overlapping \
             transmissions of {airtime_us} us each — the air is summed, not merged"
        );
        assert!(
            heard >= airtime_us,
            "the common neighbour counted {heard} us for a transmission of {airtime_us} us — \
             the merge lost the interval"
        );
        assert!(
            report.busy_fraction_max <= 1.0,
            "busy {} > 1: the merge cannot exceed the elapsed time",
            report.busy_fraction_max
        );
    }

    /// Analytic bound: a node cannot transmit for longer than time elapses.
    /// Catches air-accounting errors (double counting, negative windows).
    #[tokio::test(start_paused = true)]
    async fn own_airtime_never_exceeds_elapsed_time() {
        let (net, hub, leaves, _ifaces) = star_net(MediumModel::preset_ble(), 3);
        for i in 0..30 {
            let from = if i % 2 == 0 { hub } else { leaves[0] };
            net.broadcast(from, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;

        let inner = net.inner.lock().expect("SimNet mutex poisoned");
        let elapsed_us = inner.clock.now_us();
        for (id, radio) in &inner.radios {
            assert!(
                radio.tx_airtime_us <= elapsed_us,
                "node {id:?} transmitted {} us over {elapsed_us} us of time",
                radio.tx_airtime_us
            );
        }
    }

    /// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: the randomness stream
    /// of the CHANNEL (loss/reorder/duplicates) must not be re-phased by the
    /// number of CSMA-backoff draws.
    ///
    /// Why this guards the method itself and not a cosmetic detail: the project's
    /// counterfactual method ("before/after on one seed") assumes a paired sample. While
    /// both mechanisms ate one stream, the number of draws per transmission depended on
    /// the number of neighbours, on `[medium]` being present and on the number of frames,
    /// and a change altering the transmission count shifted the loss phase. "Before/after"
    /// then compared different draws, not different mechanisms.
    #[test]
    fn medium_backoff_draws_do_not_rephase_the_loss_stream() {
        /// How many backoff draws simulate "a change that altered the transmission
        /// count". The number is deliberately not round: a multiple of the period would
        /// align and mask the phase shift.
        const BACKOFF_DRAWS: usize = 37;

        fn streams_after(backoff_draws: usize) -> (Vec<bool>, Vec<u64>) {
            let net = SimNet::new(11);
            let model = MediumModel::preset_wifi_adhoc();
            let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
            for _ in 0..backoff_draws {
                let _ = model.backoff_us(0, &mut inner.backoff_rng);
            }
            let loss: Vec<bool> = (0..24).map(|_| inner.rng.random_bool(0.5)).collect();
            let backoff: Vec<u64> = (0..8)
                .map(|_| model.backoff_us(0, &mut inner.backoff_rng))
                .collect();
            (loss, backoff)
        }

        let (loss_idle, backoff_idle) = streams_after(0);
        let (loss_busy, backoff_busy) = streams_after(BACKOFF_DRAWS);

        // Execution proof: the backoff draws really happened and really shifted THEIR
        // OWN stream. Without this check the test would turn green even on a dead
        // `backoff_us`, guarding nothing.
        assert_ne!(
            backoff_idle, backoff_busy,
            "{BACKOFF_DRAWS} samples did not shift the medium stream — the sample is dead, \
             and the channel stream comparison below proves nothing"
        );
        // Positive control on the channel stream itself: a degenerate one (all
        // true or all false) would coincide with itself under any phase shift.
        assert!(
            loss_idle.iter().any(|b| *b) && loss_idle.iter().any(|b| !*b),
            "the channel stream is degenerate: {loss_idle:?}"
        );

        assert_eq!(
            loss_idle, loss_busy,
            "the channel stream is re-phased by CSMA-backoff draws: the streams are not \
             separated by a salt, and the before/after sample pairing is lost"
        );
    }

    /// Without `[medium]` the behaviour must stay the same, otherwise all
    /// earlier runs on wired presets would become incomparable.
    #[tokio::test(start_paused = true)]
    async fn without_medium_there_is_no_report_and_no_queue() {
        let net = SimNet::new(1);
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        net.connect(a, b, LinkModel::preset_tcp_lan());
        // All 100 frames were accepted for sending: there is no transmitter queue, so
        // there is no drop-tail either: as many offered as scheduled.
        for _ in 0..100 {
            assert_eq!(net.broadcast(a, None, frame(512)).await, 1);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(net.medium_report().is_none());
    }
}
