// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-UPGRADE` commit 2: the node arms of the design's test plan.
//! Every arm's outcome and control were written down before the code, in
//! the notes of task 115; the numbering here is that table's.
//!
//! One harness, three levels:
//! - **pair** — two `node_loop`s joined by a router that can drop, hold,
//!   corrupt or reorder frames by class and ordinal;
//! - **scripted I** — the test is the initiator against a real node: it builds
//!   the classical Link with the public `link::initiator` and drives the upgrade
//!   with `min_ratchet::link_upgrade`, so it holds `base_classic` and can
//!   inject what an attacker with that key could;
//! - **scripted R** — the same for the responder side.
//!
//! A node's wire is [`Wire`]: frames it sends come out of a channel, frames
//! for it go in as parsed packets. Nothing here reaches into the node.

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::client_channel::DELIVERY_RETRY_FIRST;
use min_node::config::Config;
use min_node::events::PropagationSyncStatus;
use min_node::link::pq::{LinkPqFailure, PqLeg};
use min_node::link::state::LinkRole;
use min_node::resource_session::ResourceLinkContext;
use min_node::{
    node_loop, EventSink, Metrics, MetricsSnapshot, NodeCommand, NodeContext, NodeEvent,
};
use min_packet::{DataPacket, CONTEXT_LINKCLOSE, RESOURCE_ADV_CONTEXT};
use min_ratchet::link_upgrade as lu;
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{try_parse_packet, IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

mod common;

/// Stamp cost for these scenes: the work has to fit in milliseconds.
const COST: u32 = 4;
/// How long a scene waits for an outcome it expects.
const WAIT: Duration = Duration::from_secs(20);
/// A wait that outlasts the upgrade deadline plus the 1 s tick that notices
/// it, with the slack the 30 s deadline had.
const PAST_DEADLINE: Duration =
    Duration::from_secs(min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE.as_secs() + 15);

/// The node's clock follows the scene's runtime. The deadline arms run on a
/// paused current-thread runtime (`start_paused`), where a node on the real
/// clock would still wait out `LINK_PQ_UPGRADE_DEADLINE` on the wall; on
/// virtual time the deadline passes as soon as both nodes are idle. The
/// budget-window arms (N9, N14, N15, N27) run paused too: on the wall a
/// loaded machine stretched their flood past `LINK_PQ_ANON_BUDGET_WINDOW`
/// (TASK-183, TASK-523, TASK-529). Every
/// other scene here is multi-thread and keeps the real clock.
fn scene_clock() -> min_node::Clock {
    match tokio::runtime::Handle::current().runtime_flavor() {
        tokio::runtime::RuntimeFlavor::CurrentThread => {
            min_node::Clock::virtual_paused(min_store::now_ms() as u64)
        }
        _ => min_node::Clock::real(),
    }
}

// ───────────────────────────────── the wire ─────────────────────────────────

/// A node's transport: what it sends goes to `out`, what it receives comes
/// from `rx`.
struct Wire {
    rx: mpsc::Receiver<TransportEvent>,
    out: mpsc::UnboundedSender<Vec<u8>>,
}

impl Transport for Wire {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let _ = self.out.send(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        let _ = self.out.send(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let _ = self.out.send(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

fn addr(last: u8) -> TransportAddr {
    TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last as u16),
        scope_id: 1,
    }
}

/// Who a node is: its identity's public half and its destinations.
#[derive(Clone)]
struct Ids {
    pub64: [u8; 64],
    public: min_identity::PublicIdentity,
    lxmf: Destination,
    propagation: Option<Destination>,
}

/// A running `node_loop` on a [`Wire`].
struct Node {
    ids: Ids,
    inject: mpsc::Sender<TransportEvent>,
    out: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    events: mpsc::Receiver<NodeEvent>,
    metrics: Arc<Metrics>,
    commands: mpsc::Sender<NodeCommand>,
    cancel: CancellationToken,
    loop_task: Option<tokio::task::JoinHandle<()>>,
}

impl Node {
    /// Start a node. `propagation` gives it an `lxmf.propagation` destination
    /// (the upgrade's destination in the first slice); `seed` writes its store
    /// before the loop starts.
    fn start(
        name: &str,
        me: PrivateIdentity,
        config: Config,
        propagation: bool,
        seed: impl FnOnce(&Store),
    ) -> Self {
        let store = Store::open_in_memory().expect("in-memory store");
        seed(&store);
        Self::start_with_store(name, me, config, propagation, store)
    }

    /// The same, on a store the caller opened — a file-backed one outlives
    /// the node and can be read after it stops.
    fn start_with_store(
        name: &str,
        me: PrivateIdentity,
        config: Config,
        propagation: bool,
        store: Store,
    ) -> Self {
        let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let prop = propagation
            .then(|| Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap());
        let ids = Ids {
            pub64: me.public().to_bytes(),
            public: me.public(),
            lxmf: lxmf.clone(),
            propagation: prop.clone(),
        };
        let metrics = Arc::new(Metrics::default());
        let (events_tx, events) = mpsc::channel::<NodeEvent>(4096);
        let (inject, rx) = mpsc::channel::<TransportEvent>(4096);
        let (out_tx, out) = mpsc::unbounded_channel::<Vec<u8>>();
        let (commands, cmd_rx) = mpsc::channel::<NodeCommand>(64);
        let cancel = CancellationToken::new();
        let ctx = NodeContext {
            clock: scene_clock(),
            identity_name: name.to_string(),
            me,
            my_lxmf_dest: lxmf,
            my_propagation_dest: prop,
            store,
            seconds: 0,
            config,
            events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
            shutdown: Some(cancel.clone()),
            commands: Some(cmd_rx),
        };
        let wire = Wire { rx, out: out_tx };
        let loop_task = tokio::spawn(async move {
            let _ = node_loop(wire, ctx).await;
        });
        Self {
            ids,
            inject,
            out: Some(out),
            events,
            metrics,
            commands,
            cancel,
            loop_task: Some(loop_task),
        }
    }

    fn propagation_dest(&self) -> [u8; ADDRESS_LEN] {
        self.ids
            .propagation
            .as_ref()
            .expect("the node has lxmf.propagation")
            .hash
    }

    fn snapshot(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Hand the node one frame, as its transport would.
    async fn feed(&self, from: TransportAddr, bytes: &[u8]) {
        let packet = try_parse_packet(bytes).expect("a frame the node's parser takes");
        self.inject
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop alive");
    }

    /// The node has handled everything fed before this call: it handles
    /// events one by one, so its answer to a marker comes after all of them.
    async fn barrier(&mut self) {
        let marker = addr(0xEE);
        self.inject
            .send(TransportEvent::PeerConnected(marker))
            .await
            .expect("node_loop alive");
        let seen = tokio::time::timeout(WAIT, async {
            while let Some(ev) = self.events.recv().await {
                if matches!(ev, NodeEvent::PeerConnected { addr } if addr == marker) {
                    return true;
                }
            }
            false
        })
        .await;
        assert!(matches!(seen, Ok(true)), "barrier marker lost: {seen:?}");
    }

    /// Wait for an event matching `pick`, dropping the others.
    async fn event<T>(&mut self, what: &str, pick: impl FnMut(&NodeEvent) -> Option<T>) -> T {
        self.event_within(what, WAIT, pick).await
    }

    async fn event_within<T>(
        &mut self,
        what: &str,
        within: Duration,
        mut pick: impl FnMut(&NodeEvent) -> Option<T>,
    ) -> T {
        tokio::time::timeout(within, async {
            loop {
                let ev = self.events.recv().await.expect("node events closed");
                if let Some(v) = pick(&ev) {
                    return v;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what} within {within:?}"))
    }

    /// Poll the counters until `done` holds.
    async fn metrics_until(
        &self,
        what: &str,
        within: Duration,
        done: impl Fn(&MetricsSnapshot) -> bool,
    ) -> MetricsSnapshot {
        let started = tokio::time::Instant::now();
        loop {
            let m = self.snapshot();
            if done(&m) {
                return m;
            }
            // The last snapshot tells a slow scene from a predicate that has
            // been overshot (TASK-183: `ok` may have gone past 1).
            assert!(
                started.elapsed() < within,
                "no {what} within {within:?}; last counters: {m:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// This node's own upgrade failed; its reason and Link.
    async fn failed(&mut self, within: Duration) -> (LinkPqFailure, Option<[u8; 16]>) {
        self.event_within("LinkPqUpgradeFailed", within, |ev| match ev {
            NodeEvent::LinkPqUpgradeFailed {
                reason, link_id, ..
            } => Some((*reason, *link_id)),
            _ => None,
        })
        .await
    }

    /// Events the node has already emitted and nothing has taken.
    fn drain_events(&mut self) -> Vec<NodeEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            out.push(ev);
        }
        out
    }

    /// The Link is upgraded; its id and the proved peer.
    async fn upgraded(&mut self) -> ([u8; 16], [u8; ADDRESS_LEN]) {
        self.event("LinkPqUpgraded", |ev| match ev {
            NodeEvent::LinkPqUpgraded { link_id, peer } => Some((*link_id, *peer)),
            _ => None,
        })
        .await
    }

    fn stop(&self) {
        self.cancel.cancel();
    }

    /// Stop the loop and wait for it to let go of the store.
    async fn shutdown(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.loop_task.take() {
            let _ = tokio::time::timeout(WAIT, task).await;
        }
    }
}

// ──────────────────────────── a scripted Link end ────────────────────────────

/// The upgrade's Link context (§3.2).
const CTX: u8 = lu::CONTEXT_LINK_PQ_UPGRADE;

/// The time base of `ResourceLinkContext`, as the node's loop uses it.
fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs_f64()
}

/// Four bytes that differ between transfers; a resource hash collides only
/// on a repeat.
fn nonce4() -> [u8; 4] {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed).to_be_bytes()
}

/// Frames a node sent, handed out as the test asks for them; what a wait
/// does not take stays parked in order.
struct Frames {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    parked: std::collections::VecDeque<Vec<u8>>,
}

impl Frames {
    fn of(node: &mut Node) -> Self {
        Self {
            rx: node.out.take().expect("the node's wire is free"),
            parked: std::collections::VecDeque::new(),
        }
    }

    /// The first frame, parked or new, that `pick` takes.
    async fn take<T>(
        &mut self,
        within: Duration,
        mut pick: impl FnMut(&[u8]) -> Option<T>,
    ) -> Option<T> {
        if let Some(pos) = self.parked.iter().position(|f| pick(f).is_some()) {
            let frame = self.parked.remove(pos).expect("just found");
            return pick(&frame);
        }
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let frame = tokio::time::timeout_at(deadline, self.rx.recv())
                .await
                .ok()??;
            if let Some(v) = pick(&frame) {
                return Some(v);
            }
            self.parked.push_back(frame);
        }
    }

    /// Everything the node has sent by now, into `parked`.
    fn drain(&mut self) {
        while let Ok(frame) = self.rx.try_recv() {
            self.parked.push_back(frame);
        }
    }

    /// What `pick` takes out of the frames seen so far.
    fn seen<T>(&mut self, pick: impl FnMut(&[u8]) -> Option<T>) -> Vec<T> {
        self.drain();
        self.parked
            .iter()
            .map(|f| f.as_slice())
            .filter_map(pick)
            .collect()
    }
}

/// What a pump of a Link stopped on.
#[derive(Debug)]
enum Got {
    /// The peer's upgrade message, assembled by this end's context.
    Message(Vec<u8>),
    /// A Link packet outside the Resource contexts.
    Packet(DataPacket),
    /// A Resource packet of a watched context, and whether it opened.
    Resource(u8, bool),
    Nothing,
}

/// The test's end of a Link to a real node: the classical keys, a Resource
/// context of its own, and (at I) the transcript binding of §3.3.
struct ScriptedLink {
    link_id: [u8; 16],
    /// `base_classic`, whatever the Link switched to.
    base: Zeroizing<[u8; 64]>,
    /// The key this end seals with now: `base'` after the switch.
    key: Zeroizing<[u8; 64]>,
    role: LinkRole,
    /// The node sees the test at this transport address.
    me_at: TransportAddr,
    tb: lu::Tb,
    /// TASK-354: the MTU this end settled the Link on, as a real peer does
    /// (`settled_mtu` of the LP at I, its own answer at R); its Resource
    /// context slices and counts parts by it.
    mtu: u32,
    rctx: ResourceLinkContext,
    /// Contexts the pump handled, and whether each opened: the order of the
    /// switch is read here (N10).
    handled: Vec<(u8, bool)>,
    /// N17: withhold the proof of an assembled transfer, keeping its hash.
    drop_prf: bool,
    withheld_prf: Option<Vec<u8>>,
    /// N13: this end has switched to `base'`, so every frame the node sends
    /// from now on is tried against `base_classic` as well.
    switched: bool,
    /// N13: frames from the node **after** the switch that `base_classic`
    /// opened. The reading of the arm is that this stays zero.
    classic_opens: usize,
    /// N13: Resource advertisements from the node, in all and after the
    /// switch. The second is the proof of execution: without one the arm
    /// watched nothing.
    adv_seen: usize,
    adv_after_switch: usize,
    /// N13: payloads this end assembled off the Link — the deferred action's
    /// body when the boundary sent one.
    assembled: Vec<Vec<u8>>,
}

impl ScriptedLink {
    /// As I: send an LR to `dest` of `node`, finish on its LP, and bind the
    /// transcript the upgrade signs (§3.3).
    async fn initiate(
        node: &Node,
        frames: &mut Frames,
        dest: [u8; ADDRESS_LEN],
        me_at: TransportAddr,
    ) -> Self {
        let built = min_node::link::initiator::build_direct_link_request(dest, node.ids.pub64);
        Self::complete(node, frames, dest, built, me_at).await
    }

    /// As I, from an LR the caller built: a restore LR, for instance.
    async fn complete(
        node: &Node,
        frames: &mut Frames,
        dest: [u8; ADDRESS_LEN],
        built: min_node::link::initiator::BuiltLinkRequest,
        me_at: TransportAddr,
    ) -> Self {
        node.feed(me_at, &built.lr.to_bytes()).await;
        let link_id = built.pending.expected_link_id;
        let (base, responder_x25519, mtu) = frames
            .take(WAIT, |frame| match try_parse_packet(frame) {
                Some(IncomingPacket::LinkProof(lp)) if lp.link_id == link_id => {
                    min_node::link::initiator::complete_initiated_link(&built.pending, &lp).map(
                        |dk| {
                            (
                                dk,
                                lp.responder_x25519_pub,
                                min_node::link::initiator::settled_mtu(&lp),
                            )
                        },
                    )
                }
                _ => None,
            })
            .await
            .expect("the node proves the Link");
        let ephemeral = built.pending.ephemeral.public();
        let lr_ed25519 = ephemeral.sign_pub_bytes();
        let tb = lu::Tb::new(
            &link_id,
            &dest,
            &ephemeral.encryption_pub_bytes(),
            &lr_ed25519,
            &responder_x25519,
        );
        Self::new(link_id, base, LinkRole::Initiator, me_at, tb, mtu)
    }

    /// As R: answer the node's LR to `my_dest` from this end's own registry.
    async fn respond(
        node: &Node,
        frames: &mut Frames,
        me: &PrivateIdentity,
        my_lxmf: &Destination,
        my_dest: &Destination,
        me_at: TransportAddr,
    ) -> Self {
        let dest_hash = my_dest.hash;
        let lr = frames
            .take(WAIT, |frame| match try_parse_packet(frame) {
                Some(IncomingPacket::LinkRequest(lr)) if lr.destination_hash == dest_hash => {
                    Some(lr)
                }
                _ => None,
            })
            .await
            .expect("an LR to the responder's destination");
        let (out, mut proofs) = mpsc::unbounded_channel::<Vec<u8>>();
        let (_inject, rx) = mpsc::channel::<TransportEvent>(1);
        let capture = Wire { rx, out };
        let mut registry = min_node::link::state::LinkRegistry::new();
        let outcome = min_node::handlers::handle_incoming_link_request(
            min_node::Clock::real(),
            &lr,
            me,
            my_lxmf,
            Some(my_dest),
            &capture,
            me_at,
            &mut registry,
        )
        .await
        .expect("the LR is ours");
        let lp = proofs.try_recv().expect("the LP of our own answer");
        node.feed(me_at, &lp).await;
        let session = registry.get(&outcome.link_id).expect("our session");
        let tb = session.pq.tb.clone().expect("TB is bound at the LR (§3.3)");
        let base = *session.derived_key;
        Self::new(
            outcome.link_id,
            base,
            LinkRole::Responder,
            me_at,
            tb,
            session.mtu,
        )
    }

    fn new(
        link_id: [u8; 16],
        base: [u8; 64],
        role: LinkRole,
        me_at: TransportAddr,
        tb: lu::Tb,
        mtu: u32,
    ) -> Self {
        Self {
            link_id,
            base: Zeroizing::new(base),
            key: Zeroizing::new(base),
            role,
            me_at,
            tb,
            mtu,
            rctx: ResourceLinkContext::new(base, link_id, role, mtu),
            handled: Vec::new(),
            drop_prf: false,
            withheld_prf: None,
            switched: false,
            classic_opens: 0,
            adv_seen: 0,
            adv_after_switch: 0,
            assembled: Vec::new(),
        }
    }

    /// A Link packet from the test, sealed under `key`.
    fn packet_under(&self, key: &[u8; 64], context: u8, plain: &[u8]) -> Vec<u8> {
        let sealed =
            min_crypto::seal_link(key, &self.link_id, self.role.tx_dir(), context, 0, plain);
        DataPacket::new_for_link(self.link_id, sealed, context).to_bytes()
    }

    fn packet(&self, context: u8, plain: &[u8]) -> Vec<u8> {
        self.packet_under(&self.key.clone(), context, plain)
    }

    /// Sealed under the key this end uses now.
    async fn send(&self, node: &Node, context: u8, plain: &[u8]) {
        node.feed(self.me_at, &self.packet(context, plain)).await;
    }

    /// Sealed under `key` — `base_classic` after the switch, for instance.
    async fn send_under(&self, node: &Node, key: &[u8; 64], context: u8, plain: &[u8]) {
        node.feed(self.me_at, &self.packet_under(key, context, plain))
            .await;
    }

    fn open_with(&self, key: &[u8; 64], data: &DataPacket) -> Option<Vec<u8>> {
        min_crypto::open_link(
            key,
            &self.link_id,
            self.role.rx_dir(),
            data.context,
            &data.encrypted_token,
        )
        .ok()
        .map(|(_, plain)| plain)
    }

    /// The next Link packet of this Link from the node.
    async fn next(&self, frames: &mut Frames, within: Duration) -> Option<DataPacket> {
        let link_id = self.link_id;
        frames
            .take(within, move |frame| match try_parse_packet(frame) {
                Some(IncomingPacket::Data(data)) if data.target.as_link() == Some(&link_id) => {
                    Some(data)
                }
                _ => None,
            })
            .await
    }

    /// The next Link packet of `context`, opened under the current key.
    async fn expect(&self, frames: &mut Frames, context: u8) -> Vec<u8> {
        let data = self
            .next_of(frames, WAIT, context)
            .await
            .unwrap_or_else(|| panic!("no packet of context {context:#04x} from the node"));
        self.open_with(&self.key.clone(), &data)
            .expect("it opens under our key")
    }

    /// The next Link packet of `context`, leaving the others parked.
    async fn next_of(
        &self,
        frames: &mut Frames,
        within: Duration,
        context: u8,
    ) -> Option<DataPacket> {
        let link_id = self.link_id;
        frames
            .take(within, move |frame| match try_parse_packet(frame) {
                Some(IncomingPacket::Data(data))
                    if data.target.as_link() == Some(&link_id) && data.context == context =>
                {
                    Some(data)
                }
                _ => None,
            })
            .await
    }

    /// Run this Link's Resource traffic until the peer's upgrade message
    /// assembles, a packet outside the Resource contexts arrives, or one of
    /// the `watch` contexts is handled.
    async fn pump(
        &mut self,
        node: &Node,
        frames: &mut Frames,
        within: Duration,
        watch: &[u8],
    ) -> Got {
        loop {
            let Some(data) = self.next(frames, within).await else {
                return Got::Nothing;
            };
            // N13, §5.3 item 1: every frame the node sends after the switch,
            // tried against the key the Link no longer uses.
            if self.switched {
                if self.open_with(&self.base.clone(), &data).is_some() {
                    self.classic_opens += 1;
                }
                if data.context == RESOURCE_ADV_CONTEXT {
                    self.adv_after_switch += 1;
                }
            }
            if data.context == RESOURCE_ADV_CONTEXT {
                self.adv_seen += 1;
            }
            if !min_node::resource_session::is_resource_context(data.context) {
                self.handled.push((data.context, false));
                return Got::Packet(data);
            }
            let mut out = self
                .rctx
                .on_link_packet(data.context, &data.encrypted_token, unix_now());
            if let Some(body) = out.completed_lxmf.take() {
                self.assembled.push(body);
            }
            self.handled.push((data.context, out.opened));
            for (context, payload) in out.sends {
                if self.drop_prf && context == min_packet::RESOURCE_PRF_CONTEXT {
                    let key = self.key.clone();
                    let plain = min_crypto::open_link(
                        &key,
                        &self.link_id,
                        self.role.tx_dir(),
                        context,
                        &payload,
                    )
                    .expect("our own proof opens")
                    .1;
                    self.withheld_prf = Some(plain[..min_packet::RESOURCE_HASH_LEN].to_vec());
                    continue;
                }
                node.feed(
                    self.me_at,
                    &DataPacket::new_for_link(self.link_id, payload, context).to_bytes(),
                )
                .await;
            }
            if let Some(message) = out.upgrade_message {
                return Got::Message(message);
            }
            if watch.contains(&data.context) {
                return Got::Resource(data.context, out.opened);
            }
        }
    }

    /// An upgrade message out, uncompressed, as §3.2 item 3 wants it.
    async fn send_message(&mut self, node: &Node, message: &[u8]) {
        let (context, payload) = self
            .rctx
            .start_send_upgrade(message, &nonce4(), &nonce4())
            .expect("the transfer starts");
        node.feed(
            self.me_at,
            &DataPacket::new_for_link(self.link_id, payload, context).to_bytes(),
        )
        .await;
    }

    /// N17: refuse the transfer whose proof was withheld.
    async fn refuse_withheld(&self, node: &Node) {
        let hash = self.withheld_prf.clone().expect("a withheld proof");
        self.send(node, min_packet::RESOURCE_RCL_CONTEXT, &hash)
            .await;
    }

    /// §5.3: this end switches to `base'` — the key and a fresh context.
    fn switch(&mut self, base: &[u8; 64]) {
        self.key = Zeroizing::new(*base);
        self.rctx = ResourceLinkContext::new(*base, self.link_id, self.role, self.mtu);
        self.switched = true;
    }

    // ── the upgrade as I ──

    /// I0: build M1 for `r_key` and announce it; the answer is the `ACK`'s
    /// echo, if one came.
    #[allow(clippy::too_many_arguments)]
    async fn i_announce(
        &mut self,
        node: &Node,
        frames: &mut Frames,
        me: &PrivateIdentity,
        my_dest: &Destination,
        claim: bool,
        r_key: lu::ResponderKey,
        within: Duration,
    ) -> (lu::InitiatorAwaitResp, Option<u16>) {
        let resp = lu::initiator_start(
            self.tb.clone(),
            lu::LINK_PQ_KNOWN_VERSIONS,
            r_key,
            me,
            my_dest,
            claim,
        )
        .expect("M1 builds");
        self.i_announce_built(node, frames, resp, within).await
    }

    /// I0 for an M1 the arm built itself.
    async fn i_announce_built(
        &mut self,
        node: &Node,
        frames: &mut Frames,
        resp: lu::InitiatorAwaitResp,
        within: Duration,
    ) -> (lu::InitiatorAwaitResp, Option<u16>) {
        self.send(node, CTX, &lu::encode_announce(resp.m1_len()))
            .await;
        let ack = match self.next_of(frames, within, CTX).await {
            Some(data) => self
                .open_with(&self.key.clone(), &data)
                .and_then(|plain| lu::parse_announce_ack(&plain).ok()),
            None => None,
        };
        (resp, ack)
    }

    /// I1: M1 out. `m1` is `resp.m1()` unless an arm rewrites it.
    async fn i_m1(&mut self, node: &Node, resp: &lu::InitiatorAwaitResp, m1: &[u8]) {
        self.rctx.set_upgrade_gate(resp.expected_m2_lens());
        self.send_message(node, m1).await;
    }

    /// I2: M3 out, M4 in; the Link switches. The `Err` names what came
    /// instead.
    async fn i_m3_m4(
        &mut self,
        node: &Node,
        frames: &mut Frames,
        done: lu::InitiatorAwaitDone,
        m3: &[u8],
    ) -> Result<(), String> {
        let pending_base = *done.pending_base();
        self.rctx.set_upgrade_gate(Vec::new());
        self.send_message(node, m3).await;
        loop {
            match self.pump(node, frames, WAIT, &[]).await {
                Got::Packet(data) if data.context == CTX => {
                    let plain = self
                        .open_with(&pending_base, &data)
                        .ok_or("the 0x13 packet did not open under base'")?;
                    match lu::initiator_on_m4(done, &plain) {
                        Ok(lu::DoneStep::Upgraded(outcome)) => {
                            self.switch(&outcome.base);
                            return Ok(());
                        }
                        Ok(lu::DoneStep::NotM4(_)) => return Err("not an M4".into()),
                        Ok(lu::DoneStep::Refused(reason)) => {
                            return Err(format!("refused, reason {reason}"))
                        }
                        Err(e) => return Err(format!("M4 refused: {e}")),
                    }
                }
                Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => {
                    return Err("LINKCLOSE".into())
                }
                Got::Packet(_) | Got::Resource(..) | Got::Message(_) => continue,
                Got::Nothing => return Err("nothing came".into()),
            }
        }
    }

    /// The whole upgrade as I.
    async fn i_upgrade(
        &mut self,
        node: &Node,
        frames: &mut Frames,
        me: &PrivateIdentity,
        my_dest: &Destination,
        claim: bool,
        r_key: lu::ResponderKey,
    ) -> Result<(), String> {
        let (resp, ack) = self
            .i_announce(node, frames, me, my_dest, claim, r_key, WAIT)
            .await;
        if ack != Some(resp.m1_len()) {
            return Err(format!("no ACK of our m1_len: {ack:?}"));
        }
        let m1 = resp.m1().to_vec();
        self.i_m1(node, &resp, &m1).await;
        let Got::Message(m2) = self.pump(node, frames, WAIT, &[]).await else {
            return Err("no M2".into());
        };
        let base = *self.base.clone();
        let (done, m3) =
            lu::initiator_on_m2(resp, &m2, me, &base).map_err(|e| format!("M2 refused: {e}"))?;
        self.i_m3_m4(node, frames, done, &m3).await
    }
}

// ─────────────────────────────── scene material ──────────────────────────────

fn prekeys_of(bob: &PrivateIdentity) -> ([u8; 32], [u8; 1568]) {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    (bob.public().encryption_pub_bytes(), ek)
}

/// A `ver=3` envelope: no stamp, so only an allow-listed uploader stores it.
fn unstamped_envelope(body: &[u8]) -> Vec<u8> {
    let bob = PrivateIdentity::generate();
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (x25519, ek) = prekeys_of(&bob);
    min_ratchet::offline_envelope::seal_offline_envelope(&dest, &x25519, &ek, body)
        .expect("seal ver=3")
}

fn core_hash(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::PublicIdentity::from_bytes(&identity.public_bytes())
        .unwrap()
        .hash()
}

fn propagation_of(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["propagation"])
        .unwrap()
        .hash
}

/// A proved identity of `peer` on `dest`, as a bound bundle part A leaves it.
fn bound_row(dest: [u8; ADDRESS_LEN], peer: &PrivateIdentity) -> KnownDest {
    KnownDest {
        dest_hash: dest,
        identity_pub: peer.public().hybrid_bytes().expect("hybrid pub"),
        next_hop: None,
        hops: 1,
        last_seen_ms: min_store::now_ms(),
        prekey: None,
    }
}

// ─────────────────────────────────── N22 ─────────────────────────────────────

/// A PN whose operator lets `allowed` upload without a stamp, with `peer` in
/// its peer table and proved.
fn pn_with_allow_list(allowed: &PrivateIdentity, peer: &PrivateIdentity) -> Node {
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config.propagation.enforce_stamps = true;
    config.propagation.stamp_cost = COST;
    config.propagation.allow_unstamped_from = vec![hex::encode(core_hash(allowed))];
    config.propagation.peers = vec![hex::encode(propagation_of(peer))];
    let peer_row = bound_row(propagation_of(peer), peer);
    Node::start(
        "pn",
        PrivateIdentity::generate(),
        config,
        true,
        move |store| {
            store.known_dest_upsert(&peer_row).unwrap();
        },
    )
}

/// Upload one unstamped envelope as `uploader` over a classical Link to the
/// PN's `lxmf.propagation`, with a `LINKIDENTIFY` first. Returns the verdict.
async fn classic_upload(
    pn: &mut Node,
    uploader: &PrivateIdentity,
) -> min_node::propagation::UploadVerdict {
    let dest = pn.ids.propagation.as_ref().unwrap().hash;
    let mut frames = Frames::of(pn);
    let link = ScriptedLink::initiate(pn, &mut frames, dest, addr(0x21)).await;
    let identify = min_node::link::state::build_identify_packet(link.link_id, &link.base, uploader);
    pn.feed(link.me_at, &identify.to_bytes()).await;
    let bound = pn
        .event("LinkIdentified", |ev| match ev {
            NodeEvent::LinkIdentified { pubkey64, .. } => Some(*pubkey64),
            _ => None,
        })
        .await;
    assert_eq!(
        bound,
        uploader.public_bytes(),
        "the classical core is bound (§5.4)"
    );
    link.send(pn, min_packet::CONTEXT_NONE, &unstamped_envelope(b"n22"))
        .await;
    let verdict = link
        .expect(
            &mut frames,
            min_node::propagation::PROPAGATION_VERDICT_CONTEXT,
        )
        .await;
    min_node::propagation::decode_upload_verdict(&verdict).expect("a verdict")
}

/// N22 (revision 4): P is a configured, proved peer and its core is on the
/// operator's `allow_unstamped` list. A classical `LINKIDENTIFY` with P's core
/// binds it and emits `LinkIdentified`, but the stamp exception is withheld:
/// the unpaid upload is refused and `link_identify_peer_core_classic` = 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n22_classic_peer_core_pays_a_stamp() {
    let p = PrivateIdentity::generate();
    let mut pn = pn_with_allow_list(&p, &p);
    let verdict = classic_upload(&mut pn, &p).await;
    pn.barrier().await;
    let m = pn.snapshot();
    assert_eq!(
        verdict,
        min_node::propagation::UploadVerdict::Rejected(
            min_node::propagation::UploadReject::InvalidStamp
        )
    );
    assert_eq!(m.link_identify_peer_core_classic, 1);
    assert_eq!(m.prop_ingest_refused_stamp, 1);
    assert_eq!(m.prop_ingest_stored, 0);
    pn.stop();
}

/// N22 control: a listed core that is not a peer's keeps the exception.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n22_control_listed_non_peer_uploads_unstamped() {
    let p = PrivateIdentity::generate();
    let client = PrivateIdentity::generate();
    let mut pn = pn_with_allow_list(&client, &p);
    let verdict = classic_upload(&mut pn, &client).await;
    pn.barrier().await;
    let m = pn.snapshot();
    assert_eq!(verdict, min_node::propagation::UploadVerdict::Accepted);
    assert_eq!(m.link_identify_peer_core_classic, 0);
    assert_eq!(m.prop_ingest_stored, 1);
    pn.stop();
}

// ─────────────────────────────────── pair ───────────────────────────────────

/// Frames between two nodes, both ways, with nothing touched.
fn join_pair(a: &mut Node, b: &mut Node) -> tokio::task::JoinHandle<()> {
    let mut a_out = a.out.take().expect("a's wire is free");
    let mut b_out = b.out.take().expect("b's wire is free");
    let (a_in, b_in) = (a.inject.clone(), b.inject.clone());
    tokio::spawn(async move {
        loop {
            let (bytes, to, from) = tokio::select! {
                Some(f) = a_out.recv() => (f, &b_in, addr(0x0A)),
                Some(f) = b_out.recv() => (f, &a_in, addr(0x0B)),
                else => break,
            };
            let Some(packet) = try_parse_packet(&bytes) else {
                continue;
            };
            let ev = TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            };
            if to.send(ev).await.is_err() {
                break;
            }
        }
    })
}

/// Which way a frame goes between I and R.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    IToR,
    RToI,
}

/// What a frame is, as far as the tap can tell from outside: the sealed
/// `0x13` messages differ in length (§3.2), and the advertisements are told
/// apart by direction and order (M1 before M2 was seen, M3 after).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Announce,
    Ack,
    M4,
    Other0x13,
    AdvM1,
    AdvM2,
    AdvM3,
    LinkClose,
    Link(u8),
    NotLink,
}

/// Length of a Link token that seals `plain` bytes.
fn sealed_len(plain: usize) -> usize {
    min_crypto::seal_link(
        &[0u8; 64],
        &[0u8; 16],
        0,
        min_packet::CONTEXT_NONE,
        0,
        &vec![0u8; plain],
    )
    .len()
}

fn classify(dir: Dir, bytes: &[u8], log: &[Seen]) -> Class {
    let Some(IncomingPacket::Data(data)) = try_parse_packet(bytes) else {
        return Class::NotLink;
    };
    if data.target.as_link().is_none() {
        return Class::NotLink;
    }
    let len = data.encrypted_token.len();
    let m2_seen = log.iter().any(|s| s.class == Class::AdvM2);
    match (data.context, dir) {
        (lu::CONTEXT_LINK_PQ_UPGRADE, Dir::IToR) if len == sealed_len(lu::ANNOUNCE_LEN) => {
            Class::Announce
        }
        (lu::CONTEXT_LINK_PQ_UPGRADE, Dir::RToI) if len == sealed_len(lu::ANNOUNCE_ACK_LEN) => {
            Class::Ack
        }
        (lu::CONTEXT_LINK_PQ_UPGRADE, Dir::RToI) if len == sealed_len(lu::M4_V1_LEN) => Class::M4,
        (lu::CONTEXT_LINK_PQ_UPGRADE, _) => Class::Other0x13,
        (RESOURCE_ADV_CONTEXT, Dir::RToI) => Class::AdvM2,
        (RESOURCE_ADV_CONTEXT, Dir::IToR) if m2_seen => Class::AdvM3,
        (RESOURCE_ADV_CONTEXT, Dir::IToR) => Class::AdvM1,
        (CONTEXT_LINKCLOSE, _) => Class::LinkClose,
        (context, _) => Class::Link(context),
    }
}

/// One frame a node sent, and whether the tap handed it on.
#[derive(Clone, Debug)]
struct Seen {
    dir: Dir,
    class: Class,
    /// Its ordinal among the frames of its direction and class, from 0.
    nth: usize,
    bytes: Vec<u8>,
    delivered: bool,
}

/// A release condition over the log, for a held frame.
type Until = Box<dyn Fn(&[Seen]) -> bool + Send>;

/// What the tap does to a frame.
enum Act {
    Pass,
    Drop,
    /// Deliver these bytes instead.
    Replace(Vec<u8>),
    /// Deliver when the condition holds (checked after every frame and
    /// every 20 ms).
    Hold(Until),
}

/// The log of a tapped pair.
#[derive(Clone)]
struct Tap(Arc<Mutex<Vec<Seen>>>);

impl Tap {
    fn log(&self) -> Vec<Seen> {
        self.0.lock().unwrap().clone()
    }

    /// Frames the node sent, whatever the tap did with them.
    fn sent(&self, dir: Dir, class: Class) -> usize {
        self.log()
            .iter()
            .filter(|s| s.dir == dir && s.class == class)
            .count()
    }

    fn delivered(&self, dir: Dir, class: Class) -> usize {
        self.log()
            .iter()
            .filter(|s| s.dir == dir && s.class == class && s.delivered)
            .count()
    }

    fn first(&self, dir: Dir, class: Class) -> Option<Seen> {
        self.log()
            .into_iter()
            .find(|s| s.dir == dir && s.class == class)
    }

    /// Wait until `done` holds over the log.
    async fn until(&self, what: &str, within: Duration, done: impl Fn(&[Seen]) -> bool) {
        let started = tokio::time::Instant::now();
        while !done(&self.log()) {
            assert!(
                started.elapsed() < within,
                "tap: no {what} within {within:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Hand one frame to a node, and mark it delivered.
async fn deliver(
    log: &Mutex<Vec<Seen>>,
    idx: usize,
    to: &mpsc::Sender<TransportEvent>,
    from: TransportAddr,
    bytes: &[u8],
) {
    if let Some(packet) = try_parse_packet(bytes) {
        let _ = to
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await;
    }
    log.lock().unwrap()[idx].delivered = true;
}

/// I's frames go to R from address `0x0A`, R's to I from `0x0B`; `rule`
/// decides each frame's fate before it is logged.
fn join_tapped(
    i: &mut Node,
    r: &mut Node,
    mut rule: impl FnMut(&Seen, &[Seen]) -> Act + Send + 'static,
) -> Tap {
    let mut i_out = i.out.take().expect("I's wire is free");
    let mut r_out = r.out.take().expect("R's wire is free");
    let (i_in, r_in) = (i.inject.clone(), r.inject.clone());
    let tap = Tap(Arc::new(Mutex::new(Vec::new())));
    let log = Arc::clone(&tap.0);
    tokio::spawn(async move {
        let mut held: Vec<(usize, Dir, Vec<u8>, Until)> = Vec::new();
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        let route = |dir: Dir| match dir {
            Dir::IToR => (&r_in, addr(0x0A)),
            Dir::RToI => (&i_in, addr(0x0B)),
        };
        loop {
            let frame = tokio::select! {
                Some(f) = i_out.recv() => Some((Dir::IToR, f)),
                Some(f) = r_out.recv() => Some((Dir::RToI, f)),
                _ = poll.tick() => None,
            };
            if let Some((dir, bytes)) = frame {
                let (idx, act) = {
                    let mut log = log.lock().unwrap();
                    let class = classify(dir, &bytes, &log);
                    let nth = log
                        .iter()
                        .filter(|s| s.dir == dir && s.class == class)
                        .count();
                    let seen = Seen {
                        dir,
                        class,
                        nth,
                        bytes: bytes.clone(),
                        delivered: false,
                    };
                    let act = rule(&seen, &log);
                    log.push(seen);
                    (log.len() - 1, act)
                };
                let (to, from) = route(dir);
                match act {
                    Act::Pass => deliver(&log, idx, to, from, &bytes).await,
                    Act::Drop => {}
                    Act::Replace(other) => deliver(&log, idx, to, from, &other).await,
                    Act::Hold(until) => held.push((idx, dir, bytes, until)),
                }
            }
            loop {
                let ready = {
                    let log = log.lock().unwrap();
                    held.iter().position(|h| (h.3)(&log))
                };
                let Some(pos) = ready else { break };
                let (idx, dir, bytes, _) = held.remove(pos);
                let (to, from) = route(dir);
                deliver(&log, idx, to, from, &bytes).await;
            }
        }
    });
    tap
}

/// Flip the last byte of a frame: the tag of its token, the nonce intact.
fn corrupt_tag(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    *out.last_mut().expect("a frame") ^= 0x01;
    out
}

/// I and R, both with `lxmf.propagation`. I holds R's proved identity; R
/// holds I's and has it in its peer table, so I's claim verifies.
struct Pair {
    i: Node,
    r: Node,
    tap: Tap,
    r_dest: [u8; ADDRESS_LEN],
    i_prop: [u8; ADDRESS_LEN],
}

impl Pair {
    fn start(
        tweak_i: impl FnOnce(&mut Config),
        tweak_r: impl FnOnce(&mut Config),
        rule: impl FnMut(&Seen, &[Seen]) -> Act + Send + 'static,
    ) -> Self {
        Self::start_with_row(tweak_i, tweak_r, None, rule)
    }

    /// `r_row` replaces the proved row of R that I holds.
    fn start_with_row(
        tweak_i: impl FnOnce(&mut Config),
        tweak_r: impl FnOnce(&mut Config),
        r_row: Option<KnownDest>,
        rule: impl FnMut(&Seen, &[Seen]) -> Act + Send + 'static,
    ) -> Self {
        let i_id = PrivateIdentity::generate();
        let r_id = PrivateIdentity::generate();
        let (i_prop, r_dest) = (propagation_of(&i_id), propagation_of(&r_id));
        let r_row = r_row
            .map(|row| KnownDest {
                dest_hash: r_dest,
                ..row
            })
            .unwrap_or_else(|| bound_row(r_dest, &r_id));
        let i_row = bound_row(i_prop, &i_id);
        let i_delivery = delivery_of(&i_id);
        // TASK-626, class "permanent address": the node talks to a storage node on its permanent
        // address.
        let mut config = common::met_by_announce();
        tweak_i(&mut config);
        let mut i = Node::start("i", i_id, config, true, move |store| {
            store.known_dest_upsert(&r_row).unwrap();
        });
        // TASK-626, class "permanent address": a storage node is a service; it announces and
        // answers on its permanent address, as `--listen` does.
        let mut config = common::met_by_announce();
        config.propagation.enabled = true;
        config.propagation.peers = vec![hex::encode(i_prop)];
        tweak_r(&mut config);
        // R once wrote to I: the relation I's lane ticket needs (TASK-153).
        let mut r = Node::start("r", r_id, config, true, move |store| {
            store.known_dest_upsert(&i_row).unwrap();
            wrote_to(store, i_delivery);
        });
        let tap = join_tapped(&mut i, &mut r, rule);
        Self {
            i,
            r,
            tap,
            r_dest,
            i_prop,
        }
    }

    /// I's command: an upgraded Link to R, on the peer leg.
    async fn open(&self) {
        self.i
            .commands
            .send(NodeCommand::OpenPqLink {
                dest_hash: self.r_dest,
                leg: PqLeg::Peer,
            })
            .await
            .expect("I alive");
    }

    /// Both ends report `Upgraded` on one Link, each naming the other.
    async fn both_upgraded(&mut self) -> [u8; 16] {
        let (link_i, peer_at_i) = self.i.upgraded().await;
        let (link_r, peer_at_r) = self.r.upgraded().await;
        assert_eq!(link_i, link_r, "one Link");
        assert_eq!(peer_at_i, self.r_dest, "I proved R's address");
        assert_eq!(peer_at_r, self.i_prop, "R proved I's address");
        link_i
    }

    /// Counters of both ends after everything sent so far was handled.
    async fn settle(&mut self) -> (MetricsSnapshot, MetricsSnapshot) {
        self.i.barrier().await;
        self.r.barrier().await;
        (self.i.snapshot(), self.r.snapshot())
    }

    /// R holds no session of the Link: a recorded Link packet of I, fed
    /// again, is `link_data_dropped_no_session`.
    async fn r_has_no_session(&mut self, recorded: &[u8]) -> bool {
        self.r.barrier().await;
        let before = self.r.snapshot().link_data_dropped_no_session;
        self.r.feed(addr(0x0A), recorded).await;
        self.r.barrier().await;
        self.r.snapshot().link_data_dropped_no_session == before + 1
    }

    fn stop(&self) {
        self.i.stop();
        self.r.stop();
    }
}

/// The counters §3.2 item 2 splits a late or foreign `0x13` into, and the
/// quarantine: N26 wants each of them where it belongs and nowhere else.
fn stray_counters(m: &MetricsSnapshot) -> [u64; 4] {
    [
        m.link_pq_stale_duplicate,
        m.link_pq_m1_len_conflict,
        m.link_pq_announce_not_admitted,
        m.link_pq_quarantine_drops,
    ]
}

// ─────────────────────────────── pair arms ──────────────────────────────────

/// Control of N1, N19, N20 and N26: an honest pair upgrades, each end proves
/// the other, and no stray counter moves. I's `stale_duplicate` is read
/// before R's first M4 resend (`LINK_PQ_DONE_RESEND_FLOOR` after M4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_control_upgrades_both_ends() {
    let mut p = Pair::start(|_| {}, |_| {}, |_, _| Act::Pass);
    p.open().await;
    p.both_upgraded().await;
    let (mi, mr) = p.settle().await;
    assert_eq!((mi.link_pq_upgrade_ok, mr.link_pq_upgrade_ok), (1, 1));
    assert_eq!(mi.link_pq_upgrade_started, 1);
    assert_eq!(mr.link_pq_upgrade_started, 1);
    assert_eq!(mi.link_pq_announce_resent, 0, "N19 control");
    assert_eq!(stray_counters(&mi), [0; 4], "N26 control at I");
    assert_eq!(stray_counters(&mr), [0; 4], "N26 control at R");
    assert_eq!(
        (mr.link_pq_claim_unverifiable, mr.link_pq_claim_bad),
        (0, 0),
        "I's claim verified"
    );
    assert_eq!(mi.link_pq_unopened_after_switch, 0);
    assert_eq!(mr.link_pq_unopened_after_switch, 0);
    p.stop();
}

/// Document issue, measured: in commit 2 I sends nothing under `base'` after
/// `Upgraded`, so R resends M4 `LINK_PQ_DONE_RESENDS` times and I counts each
/// copy as `stale_duplicate`. TASK-601: the resends double their period and
/// span 31 s, so the scene runs on virtual time.
#[tokio::test(start_paused = true)]
async fn pair_m4_resends_reach_i_as_stale_duplicates() {
    let mut p = Pair::start(|_| {}, |_| {}, |_, _| Act::Pass);
    p.open().await;
    p.both_upgraded().await;
    let resends = u64::from(lu::LINK_PQ_DONE_RESENDS);
    let mi =
        p.i.metrics_until("every M4 resend", PAST_DEADLINE, |m| {
            m.link_pq_stale_duplicate >= resends
        })
        .await;
    // One more resend period, the doubled one: nothing beyond the budget.
    tokio::time::sleep(lu::LINK_PQ_DONE_RESEND_FLOOR * (1 << resends) + Duration::from_secs(1))
        .await;
    let (mi_after, _) = p.settle().await;
    assert_eq!(mi.link_pq_stale_duplicate, resends);
    assert_eq!(mi_after.link_pq_stale_duplicate, resends);
    assert_eq!(p.tap.sent(Dir::RToI, Class::M4), 1 + resends as usize);
    p.stop();
}

/// TASK-601: the Link's path breaks right after R's switch, for 20 s — the
/// longest cut of `min_sim::random_graph` — and every M4 sent in it is lost.
/// R's resends must outlast the break: before the cure all four went out
/// within 4 s of M4, and I sat in `AwaitDone` until its 60 s deadline,
/// holding the chat Link "already upgrading" all that while.
#[tokio::test(start_paused = true)]
async fn m4_lost_through_a_twenty_second_break_still_upgrades() {
    const BREAK: Duration = Duration::from_secs(20);
    let mut first_m4: Option<tokio::time::Instant> = None;
    let mut p = Pair::start(
        |_| {},
        |_| {},
        move |s, _| {
            if s.class != Class::M4 {
                return Act::Pass;
            }
            let now = tokio::time::Instant::now();
            if now.duration_since(*first_m4.get_or_insert(now)) < BREAK {
                Act::Drop
            } else {
                Act::Pass
            }
        },
    );
    p.open().await;
    p.r.upgraded().await;
    p.i.event_within("LinkPqUpgraded at I", PAST_DEADLINE, |ev| match ev {
        NodeEvent::LinkPqUpgraded { .. } => Some(()),
        _ => None,
    })
    .await;
    let (mi, _) = p.settle().await;
    assert_eq!(mi.link_pq_failed_timeout, 0);
    assert!(
        p.tap.sent(Dir::RToI, Class::M4) >= 2,
        "proof of execution: the break took at least one M4"
    );
    p.stop();
}

/// N1: a stage's messages all lost. I fails with `timeout` at its deadline
/// and closes the Link; R's session is gone. R's own `LINKCLOSE` is dropped
/// so that I's reason is its own deadline, whichever end's tick comes first.
async fn n1_scene(lost: Class, linkcloses: usize) {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        move |s, _| match s.class {
            c if c == lost => Act::Drop,
            Class::LinkClose if s.dir == Dir::RToI => Act::Drop,
            _ => Act::Pass,
        },
    );
    p.open().await;
    let (reason, link_id) = p.i.failed(PAST_DEADLINE).await;
    assert_eq!(reason, LinkPqFailure::Timeout);
    assert!(link_id.is_some(), "the failure names the Link");
    p.tap
        .until("I's LINKCLOSE delivered", WAIT, |log| {
            log.iter()
                .filter(|s| s.dir == Dir::IToR && s.class == Class::LinkClose && s.delivered)
                .count()
                == linkcloses
        })
        .await;
    let (mi, _) = p.settle().await;
    assert_eq!(mi.link_pq_failed_timeout, 1);
    assert_eq!(mi.link_pq_upgrade_ok, 0);
    let announce = p.tap.first(Dir::IToR, Class::Announce).expect("ANNOUNCE");
    assert!(
        p.r_has_no_session(&announce.bytes).await,
        "R still holds the Link"
    );
    assert_eq!(p.tap.sent(Dir::IToR, Class::LinkClose), linkcloses);
    p.stop();
}

/// N1 (a): every advertisement of M2 lost; I in `AwaitResp`.
#[tokio::test(start_paused = true)]
async fn n1a_m2_lost_times_out() {
    n1_scene(Class::AdvM2, 1).await;
}

/// N1 (b) and N18: every advertisement of M3 lost; I in `AwaitDone` closes
/// under both keys.
#[tokio::test(start_paused = true)]
async fn n1b_n18_m3_lost_times_out_and_closes_twice() {
    n1_scene(Class::AdvM3, 2).await;
}

/// N1 (c): every M4 lost. R is `Upgraded`, so only the `LINKCLOSE` under
/// `base'` closes it.
#[tokio::test(start_paused = true)]
async fn n1c_m4_lost_times_out_and_closes_upgraded_r() {
    n1_scene(Class::M4, 2).await;
}

/// N4: R accepts no version. It admits no `ANNOUNCE` and sends no `ACK`; I
/// fails with `announce_unacked` and never advertises M1.
#[tokio::test(start_paused = true)]
async fn n4_responder_off_leaves_announce_unacked() {
    let mut p = Pair::start(
        |_| {},
        |r| r.link_pq.accepted_versions = Vec::new(),
        |_, _| Act::Pass,
    );
    p.open().await;
    let (reason, _) = p.i.failed(PAST_DEADLINE).await;
    let (mi, mr) = p.settle().await;
    assert_eq!(reason, LinkPqFailure::AnnounceUnacked);
    assert_eq!(mi.link_pq_failed_announce_unacked, 1);
    assert!(mr.link_pq_announce_not_admitted >= 1);
    assert_eq!(mr.link_pq_upgrade_started, 0);
    assert_eq!(p.tap.sent(Dir::RToI, Class::Ack), 0);
    assert_eq!(p.tap.sent(Dir::IToR, Class::AdvM1), 0);
    p.stop();
}

/// N19: the first `ANNOUNCE` lost; the resend carries the upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n19_lost_announce_is_resent() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, _| match (s.class, s.nth) {
            (Class::Announce, 0) => Act::Drop,
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    let (mi, _) = p.settle().await;
    assert!(mi.link_pq_announce_resent >= 1);
    assert_eq!(mi.link_pq_upgrade_ok, 1);
    p.stop();
}

/// N20: M1 leaves only after an `ACK` reached I.
fn m1_after_first_ack(tap: &Tap) {
    let log = tap.log();
    let ack = log
        .iter()
        .position(|s| s.class == Class::Ack && s.delivered)
        .expect("an ACK reached I");
    let m1 = log
        .iter()
        .position(|s| s.class == Class::AdvM1)
        .expect("M1 advertised");
    assert!(
        m1 > ack,
        "M1 at {m1} before the first delivered ACK at {ack}"
    );
}

/// N20 (a): the first `ANNOUNCE` overtaken by I's next packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n20a_announce_overtaken_still_upgrades() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, log| match (s.class, s.nth) {
            (Class::Announce, 0) => {
                let idx = log.len();
                Act::Hold(Box::new(move |log: &[Seen]| {
                    log.iter()
                        .skip(idx + 1)
                        .any(|s| s.dir == Dir::IToR && s.delivered)
                }))
            }
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    m1_after_first_ack(&p.tap);
    p.stop();
}

/// N20 (b): the first `ACK` lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n20b_first_ack_lost_still_upgrades() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, _| match (s.class, s.nth) {
            (Class::Ack, 0) => Act::Drop,
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    m1_after_first_ack(&p.tap);
    p.stop();
}

/// N23: the first copy of a `0x13` message is corrupted in its tag, the
/// nonce intact: the receiver records the nonce, the resend is sealed afresh
/// and passes.
async fn n23_scene(class: Class) {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        move |s, _| match (s.class, s.nth) {
            (c, 0) if c == class => Act::Replace(corrupt_tag(&s.bytes)),
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    assert!(p.tap.sent(Dir::IToR, Class::Announce) + p.tap.sent(Dir::RToI, Class::M4) >= 2);
    p.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n23_corrupt_announce_then_resend_upgrades() {
    n23_scene(Class::Announce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n23_corrupt_ack_then_resend_upgrades() {
    n23_scene(Class::Ack).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n23_corrupt_m4_then_resend_upgrades() {
    n23_scene(Class::M4).await;
}

/// N23 control: the first `ANNOUNCE` opens at R, which spends its nonce and
/// ACKs; every `ACK` is lost, and every resend is replaced by a byte copy of
/// the first — a replay, dropped before opening. R never ACKs again (a resend
/// sealed afresh would earn one), and the upgrade fails. Which side gives up
/// first — I on `announce_unacked` or R closing the Link — is timing, not the
/// replay, so the arm reads the ACK count.
///
/// TASK-197: the control used to corrupt the first copy and count on that
/// copy spending the nonce — the very defect. A copy that does not open
/// spends nothing now, so the replay must follow a copy that did.
#[tokio::test(start_paused = true)]
async fn n23_control_byte_copy_resend_is_a_replay() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, log| match (s.class, s.nth) {
            (Class::Announce, 0) => Act::Pass,
            (Class::Announce, _) => {
                let first = log
                    .iter()
                    .find(|f| f.class == Class::Announce)
                    .expect("the first ANNOUNCE");
                Act::Replace(first.bytes.clone())
            }
            (Class::Ack, _) => Act::Drop,
            _ => Act::Pass,
        },
    );
    p.open().await;
    let _ = p.i.failed(PAST_DEADLINE).await;
    let (_, mr) = p.settle().await;
    assert!(p.tap.delivered(Dir::IToR, Class::Announce) >= 2);
    assert_eq!(
        p.tap.sent(Dir::RToI, Class::Ack),
        1,
        "only the first ANNOUNCE opened at R"
    );
    assert_eq!(mr.link_pq_stale_duplicate, 0, "no byte copy opened at R");
    p.stop();
}

/// N24: I offers only a version it does not know. Refused before any Link:
/// no `0x13` from I, nothing started at R.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n24_no_common_version_sends_nothing() {
    let mut p = Pair::start(
        |i| i.link_pq.accepted_versions = vec![2],
        |_| {},
        |_, _| Act::Pass,
    );
    p.open().await;
    let (reason, link_id) = p.i.failed(WAIT).await;
    let (mi, mr) = p.settle().await;
    assert_eq!(reason, LinkPqFailure::NoCommonVersion);
    assert_eq!(link_id, None);
    assert_eq!(mi.link_pq_failed_no_common_version, 1);
    assert_eq!(mr.link_pq_upgrade_started, 0);
    let upgrade_frames = p
        .tap
        .log()
        .iter()
        .filter(|s| s.dir == Dir::IToR && matches!(s.class, Class::Announce | Class::Other0x13))
        .count();
    assert_eq!(upgrade_frames, 0);
    p.stop();
}

/// N26 (a): an `ANNOUNCE` resend held until R is in `AwaitFin` is a stale
/// duplicate there. The first `ACK` is dropped so that I resends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n26a_late_announce_at_await_fin_is_stale() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, _| match (s.class, s.nth) {
            (Class::Ack, 0) => Act::Drop,
            (Class::Announce, 1) => Act::Hold(Box::new(|log: &[Seen]| {
                log.iter().any(|s| s.class == Class::AdvM2 && s.delivered)
            })),
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    let (mi, mr) = p.settle().await;
    assert_eq!(mr.link_pq_stale_duplicate, 1);
    assert_eq!(mr.link_pq_m1_len_conflict, 0);
    for m in [&mi, &mr] {
        assert_eq!(m.link_pq_announce_not_admitted, 0);
        assert_eq!(m.link_pq_quarantine_drops, 0);
    }
    p.stop();
}

/// N26 (b): two `ACK`s at I; the second is a stale duplicate. Read before
/// R's first M4 resend, which is one too (see
/// `pair_m4_resends_reach_i_as_stale_duplicates`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n26b_second_ack_at_i_is_stale() {
    let mut p = Pair::start(
        |_| {},
        |_| {},
        |s, _| match (s.class, s.nth) {
            (Class::Ack, 0) => Act::Hold(Box::new(|log: &[Seen]| {
                log.iter()
                    .any(|s| s.class == Class::Ack && s.nth == 1 && s.delivered)
            })),
            _ => Act::Pass,
        },
    );
    p.open().await;
    p.both_upgraded().await;
    let (mi, mr) = p.settle().await;
    assert_eq!(mi.link_pq_stale_duplicate, 1);
    assert_eq!(mi.link_pq_m1_len_conflict, 0);
    for m in [&mi, &mr] {
        assert_eq!(m.link_pq_announce_not_admitted, 0);
        assert_eq!(m.link_pq_quarantine_drops, 0);
    }
    p.stop();
}

/// N16 (a): I holds a proved identity on R's address that does not hash to
/// it. Refused before the LR; the row stays, so a second attempt is refused
/// the same way (a forgotten row would be `peer_unknown`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n16a_foreign_bound_identity_is_refused_before_the_link() {
    let stranger = PrivateIdentity::generate();
    let foreign = bound_row([0u8; ADDRESS_LEN], &stranger);
    let mut p = Pair::start_with_row(|_| {}, |_| {}, Some(foreign), |_, _| Act::Pass);
    for _ in 0..2 {
        p.open().await;
        let (reason, link_id) = p.i.failed(WAIT).await;
        assert_eq!(reason, LinkPqFailure::ResponderAddrMismatch);
        assert_eq!(link_id, None);
    }
    let (mi, _) = p.settle().await;
    assert_eq!(mi.link_pq_failed_responder_addr_mismatch, 2);
    assert_eq!(mi.link_pq_peer_unknown, 0);
    assert_eq!(p.tap.sent(Dir::IToR, Class::Announce), 0);
    p.stop();
}

// ─────────────────────────────────── N25 ─────────────────────────────────────

/// N25 (revision 4): P is in the PN's peer table, and P takes its own
/// delivery mailbox over a classical Link with `LINKIDENTIFY`, as any client
/// does: rule E withholds a stamp exception and nothing else, so the mail is
/// handed out. Counterfactual 9 (`note_identified` never binds) makes the
/// sync fail with `NoIdentity`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n25_peer_takes_its_mailbox_classically() {
    let p = PrivateIdentity::generate();
    let p_delivery = Destination::single_input(&p.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (x25519, ek) = prekeys_of(&p);
    let body = min_lxmf::build(&alice, p_delivery, 1_700.0, b"n25 mail");
    let envelope =
        min_ratchet::offline_envelope::seal_offline_envelope(&p_delivery, &x25519, &ek, &body)
            .unwrap();

    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config.propagation.peers = vec![hex::encode(propagation_of(&p))];
    // The client needs a path to the PN: the PN announces every second.
    config.announce.self_interval_secs = 1;
    let p_rows = [bound_row(p_delivery, &p), bound_row(propagation_of(&p), &p)];
    let stored = envelope.clone();
    let mut pn = Node::start(
        "pn",
        PrivateIdentity::generate(),
        config,
        true,
        move |store| {
            for row in &p_rows {
                store.known_dest_upsert(row).unwrap();
            }
            use sha2::{Digest, Sha256};
            let tid = Sha256::digest(&stored)[..16].to_vec();
            assert!(store
                .propagation_store(&tid, &p_delivery, &stored, 1000, None)
                .unwrap());
        },
    );
    let pn_prop = pn.ids.propagation.as_ref().unwrap().hash;

    // TASK-626, class "permanent address": the node talks to a storage node on its permanent
    // address.
    let mut config = common::met_by_announce();
    config.propagation.node_dest_hex = Some(hex::encode(pn_prop));
    config.announce.rate_cap_percent = 0.0;
    let alice_row = bound_row(alice_dest, &alice);
    let mut client = Node::start("p", p, config, false, move |store| {
        store.known_dest_upsert(&alice_row).unwrap();
    });
    let _router = join_pair(&mut pn, &mut client);

    client
        .event("the PN's propagation announce", |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == pn_prop => Some(()),
            _ => None,
        })
        .await;
    client
        .commands
        .send(NodeCommand::SyncPropagation)
        .await
        .unwrap();
    let got = client
        .event("the mail", |ev| match ev {
            NodeEvent::LxmfReceived { content, .. } => Some(content.clone()),
            NodeEvent::PropagationSyncState {
                status: PropagationSyncStatus::Failed { reason },
            } => panic!("sync failed: {reason}"),
            _ => None,
        })
        .await;
    assert_eq!(got, b"n25 mail");
    pn.stop();
    client.stop();
}

// ───────────────────────── scenes for the scripted ends ─────────────────────

/// A node that answers upgrades on its `lxmf.propagation`.
fn responder_node(
    peers: &[[u8; ADDRESS_LEN]],
    tweak: impl FnOnce(&mut Config),
    seed: impl FnOnce(&Store),
) -> Node {
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config.propagation.peers = peers.iter().map(hex::encode).collect();
    tweak(&mut config);
    Node::start("r", PrivateIdentity::generate(), config, true, seed)
}

/// R's key as an I that proved R's address holds it (§4.1).
fn bound_key(node: &Node) -> lu::ResponderKey {
    lu::ResponderKey::Bound {
        identity: node.ids.public.clone(),
        name_hash: node
            .ids
            .propagation
            .as_ref()
            .expect("the node has lxmf.propagation")
            .name_hash,
    }
}

/// Who the test plays as I, and what it acts for.
struct Client {
    me: PrivateIdentity,
    delivery: Destination,
    propagation: Destination,
}

impl Client {
    fn new() -> Self {
        Self::of(PrivateIdentity::generate())
    }

    fn of(me: PrivateIdentity) -> Self {
        Self {
            delivery: Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap(),
            propagation: Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap(),
            me,
        }
    }
}

/// One upgrade attempt of a scripted I, driven as far as R's answer to M1.
struct Attempt {
    link: ScriptedLink,
    resp: lu::InitiatorAwaitResp,
}

/// What R did with an M1.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// It answered: M2 is on its way.
    Responded,
    /// It closed the Link.
    Closed,
    Nothing,
}

/// Everything before the budget: the Link, the `ANNOUNCE` and its `ACK`, and
/// M1 built and ready to go.
async fn prepare_attempt(
    node: &Node,
    frames: &mut Frames,
    who: &Client,
    claim: bool,
    me_at: TransportAddr,
) -> Attempt {
    let dest = node.propagation_dest();
    let mut link = ScriptedLink::initiate(node, frames, dest, me_at).await;
    let my_dest = if claim {
        &who.propagation
    } else {
        &who.delivery
    };
    let (resp, ack) = link
        .i_announce(node, frames, &who.me, my_dest, claim, bound_key(node), WAIT)
        .await;
    assert_eq!(ack, Some(resp.m1_len()), "the ANNOUNCE was admitted");
    Attempt { link, resp }
}

/// M1 out (possibly rewritten), and what R answered.
async fn fire(attempt: &mut Attempt, node: &Node, frames: &mut Frames, m1: &[u8]) -> Answer {
    attempt.link.i_m1(node, &attempt.resp, m1).await;
    loop {
        match attempt
            .link
            .pump(node, frames, WAIT, &[RESOURCE_ADV_CONTEXT])
            .await
        {
            Got::Resource(RESOURCE_ADV_CONTEXT, _) | Got::Message(_) => return Answer::Responded,
            Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => return Answer::Closed,
            Got::Packet(_) | Got::Resource(..) => continue,
            Got::Nothing => return Answer::Nothing,
        }
    }
}

/// The rest of a fired attempt: M2, M3, M4. `Ok` is the `base'` it
/// switched to.
async fn finish(
    attempt: Attempt,
    node: &Node,
    frames: &mut Frames,
    who: &Client,
) -> Result<[u8; 64], String> {
    let Attempt { mut link, resp } = attempt;
    let m2 = loop {
        match link.pump(node, frames, WAIT, &[]).await {
            Got::Message(m2) => break m2,
            Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => {
                return Err("LINKCLOSE".into())
            }
            Got::Packet(_) | Got::Resource(..) => continue,
            Got::Nothing => return Err("no M2".into()),
        }
    };
    let base = *link.base.clone();
    let (done, m3) =
        lu::initiator_on_m2(resp, &m2, &who.me, &base).map_err(|e| format!("M2 refused: {e}"))?;
    link.i_m3_m4(node, frames, done, &m3).await?;
    Ok(*link.key)
}

// ───────────────────────────── scripted I arms ──────────────────────────────

/// N5: a classical `LINKIDENTIFY` with a peer's core binds the core and
/// emits `LinkIdentified` — and nothing of the upgrade happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n5_classic_identify_is_not_an_upgrade() {
    let p = Client::new();
    let p_prop = p.propagation.hash;
    let p_row = bound_row(p_prop, &p.me);
    let mut r = responder_node(
        &[p_prop],
        |_| {},
        move |store| {
            store.known_dest_upsert(&p_row).unwrap();
        },
    );
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    let identify = min_node::link::state::build_identify_packet(link.link_id, &link.base, &p.me);
    r.feed(link.me_at, &identify.to_bytes()).await;
    let bound = r
        .event("LinkIdentified", |ev| match ev {
            NodeEvent::LinkIdentified { pubkey64, .. } => Some(*pubkey64),
            _ => None,
        })
        .await;
    r.barrier().await;
    assert_eq!(bound, p.me.public_bytes());
    assert!(
        !r.drain_events()
            .iter()
            .any(|ev| matches!(ev, NodeEvent::LinkPqUpgraded { .. })),
        "a classical identify is not an upgrade"
    );
    assert_eq!(r.snapshot().link_pq_upgrade_ok, 0);
    r.stop();
}

/// N5 control: the same identity through the upgrade proves its address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n5_control_upgrade_proves_the_peer() {
    let p = Client::new();
    let p_prop = p.propagation.hash;
    let p_row = bound_row(p_prop, &p.me);
    let mut r = responder_node(
        &[p_prop],
        |_| {},
        move |store| {
            store.known_dest_upsert(&p_row).unwrap();
        },
    );
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.i_upgrade(&r, &mut frames, &p.me, &p.propagation, true, bound_key(&r))
        .await
        .expect("the upgrade finishes");
    let (_, peer) = r.upgraded().await;
    r.barrier().await;
    assert_eq!(peer, p_prop, "R proved P's address");
    assert!(
        !r.drain_events()
            .iter()
            .any(|ev| matches!(ev, NodeEvent::LinkIdentified { .. })),
        "the upgrade binds without LINKIDENTIFY"
    );
    r.stop();
}

/// N6: payload before the announcement. The `ANNOUNCE` is not admitted, no
/// `ACK` comes, and the Link goes on serving keepalives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n6_payload_before_announce_is_not_admitted() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.send(&r, min_packet::CONTEXT_NONE, &unstamped_envelope(b"n6"))
        .await;
    r.barrier().await;
    let (_, ack) = link
        .i_announce(
            &r,
            &mut frames,
            &p.me,
            &p.delivery,
            false,
            bound_key(&r),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(ack, None, "no ACK after payload");
    link.send(
        &r,
        min_packet::CONTEXT_KEEPALIVE,
        &[min_node::link::state::KEEPALIVE_PROBE],
    )
    .await;
    let reply = link
        .expect(&mut frames, min_packet::CONTEXT_KEEPALIVE)
        .await;
    assert_eq!(reply, vec![min_node::link::state::KEEPALIVE_REPLY]);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_announce_not_admitted, 1);
    assert_eq!(m.link_pq_upgrade_started, 0);
    r.stop();
}

/// N6 control: the announcement first is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n6_control_announce_first_is_acked() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    let (resp, ack) = link
        .i_announce(
            &r,
            &mut frames,
            &p.me,
            &p.delivery,
            false,
            bound_key(&r),
            WAIT,
        )
        .await;
    assert_eq!(ack, Some(resp.m1_len()));
    r.barrier().await;
    assert_eq!(r.snapshot().link_pq_announce_not_admitted, 0);
    r.stop();
}

/// One advertisement of the test's own making, under `base_classic`.
async fn inject_adv(
    link: &ScriptedLink,
    node: &Node,
    scratch: &mut ResourceLinkContext,
    len: usize,
) {
    let (context, payload) = scratch
        .start_send_upgrade(&vec![0x5Au8; len], &nonce4(), &nonce4())
        .expect("the scratch transfer starts");
    node.feed(
        link.me_at,
        &DataPacket::new_for_link(link.link_id, payload, context).to_bytes(),
    )
    .await;
}

/// The classes §3.6 I2 keeps out of an upgrading Link, sealed under
/// `base_classic`: a `LINKIDENTIFY`, four other contexts, a foreign `0x13`
/// and an advertisement of the wrong length. The eighth class — a second
/// advertisement — has to follow the admitted one, so it is injected
/// separately.
async fn inject_before(
    link: &ScriptedLink,
    node: &Node,
    who: &PrivateIdentity,
    scratch: &mut ResourceLinkContext,
) {
    let base = *link.base.clone();
    let identify = min_node::link::state::build_identify_packet(link.link_id, &link.base, who);
    node.feed(link.me_at, &identify.to_bytes()).await;
    for (context, plain) in [
        (min_packet::CONTEXT_NONE, vec![0x01, 0x02]),
        (min_packet::REQUEST_CONTEXT, vec![0x03]),
        (min_packet::CONTEXT_PQ_BUNDLE_REQ, vec![0x04]),
        (
            min_node::propagation::PROPAGATION_VERDICT_CONTEXT,
            vec![0x05],
        ),
        (
            CTX,
            vec![
                lu::LINK_PQ_UPGRADE_MAGIC,
                lu::LINK_PQ_NEGOTIATION_VER,
                0x09,
                0x00,
                0x00,
            ],
        ),
    ] {
        link.send_under(node, &base, context, &plain).await;
    }
    inject_adv(link, node, scratch, 512).await;
}

/// How many packets `inject_before` plus one second advertisement is.
const QUARANTINE_INJECTIONS: u64 = 8;

/// N7: every class of §3.6 I2, injected under `base_classic` in `AwaitInit`
/// and again in `AwaitFin`, is dropped and counted — and the upgrade still
/// finishes. The control is the other half of the same scene: after the
/// switch a keepalive under `base'` is answered while the same injection
/// under `base_classic` is `unopened_after_switch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n7_quarantine_drops_every_class_and_counts_it() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    let base = *link.base.clone();
    let mut scratch = ResourceLinkContext::new(base, link.link_id, link.role, link.mtu);
    let (resp, ack) = link
        .i_announce(
            &r,
            &mut frames,
            &p.me,
            &p.delivery,
            false,
            bound_key(&r),
            WAIT,
        )
        .await;
    assert_eq!(ack, Some(resp.m1_len()));

    // R is in `AwaitInit`.
    inject_before(&link, &r, &p.me, &mut scratch).await;
    let m1 = resp.m1().to_vec();
    link.i_m1(&r, &resp, &m1).await;
    inject_adv(&link, &r, &mut scratch, usize::from(resp.m1_len())).await;
    let m2 = loop {
        match link
            .pump(&r, &mut frames, WAIT, &[RESOURCE_ADV_CONTEXT])
            .await
        {
            // R is in `AwaitFin`: M2 is on the wire.
            Got::Resource(RESOURCE_ADV_CONTEXT, _) => {
                inject_before(&link, &r, &p.me, &mut scratch).await;
                continue;
            }
            Got::Message(m2) => break m2,
            Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => panic!("Link closed"),
            Got::Packet(_) | Got::Resource(..) => continue,
            Got::Nothing => panic!("no M2"),
        }
    };
    let (done, m3) = lu::initiator_on_m2(resp, &m2, &p.me, &base).expect("M2 verifies");
    let pending_base = *done.pending_base();
    link.rctx.set_upgrade_gate(Vec::new());
    link.send_message(&r, &m3).await;
    inject_adv(&link, &r, &mut scratch, m3.len()).await;
    let upgraded = loop {
        match link.pump(&r, &mut frames, WAIT, &[]).await {
            Got::Packet(data) if data.context == CTX => {
                let plain = link
                    .open_with(&pending_base, &data)
                    .expect("M4 under base'");
                break matches!(
                    lu::initiator_on_m4(done, &plain),
                    Ok(lu::DoneStep::Upgraded(_))
                );
            }
            Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => panic!("Link closed"),
            Got::Packet(_) | Got::Resource(..) | Got::Message(_) => continue,
            Got::Nothing => panic!("no M4"),
        }
    };
    assert!(upgraded, "the upgrade finished through the injections");
    link.switch(&pending_base);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(
        m.link_pq_quarantine_drops,
        2 * QUARANTINE_INJECTIONS,
        "every injection of both states counted once"
    );
    assert_eq!(m.link_pq_upgrade_ok, 1);
    assert_eq!(m.link_pq_unopened_after_switch, 0);
    assert!(
        !r.drain_events()
            .iter()
            .any(|ev| matches!(ev, NodeEvent::LinkIdentified { .. })),
        "the quarantined LINKIDENTIFY bound nothing"
    );

    // Control: `base'` works, `base_classic` no longer opens anything.
    link.send(
        &r,
        min_packet::CONTEXT_KEEPALIVE,
        &[min_node::link::state::KEEPALIVE_PROBE],
    )
    .await;
    let reply = link
        .expect(&mut frames, min_packet::CONTEXT_KEEPALIVE)
        .await;
    assert_eq!(reply, vec![min_node::link::state::KEEPALIVE_REPLY]);
    let mut stale = ResourceLinkContext::new(base, link.link_id, link.role, link.mtu);
    inject_before(&link, &r, &p.me, &mut stale).await;
    inject_adv(&link, &r, &mut stale, 512).await;
    r.barrier().await;
    let after = r.snapshot();
    assert_eq!(after.link_pq_unopened_after_switch, QUARANTINE_INJECTIONS);
    assert_eq!(after.link_pq_quarantine_drops, 2 * QUARANTINE_INJECTIONS);
    r.stop();
}

/// N8: a second `ANNOUNCE` under `base'` on an upgraded Link is silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n8_announce_after_the_switch_is_silent() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.i_upgrade(&r, &mut frames, &p.me, &p.delivery, false, bound_key(&r))
        .await
        .expect("the upgrade finishes");
    r.barrier().await;
    let before = r.snapshot();
    link.send(
        &r,
        CTX,
        &lu::encode_announce(u16::try_from(lu::M1_LEN).unwrap()),
    )
    .await;
    link.send(
        &r,
        min_packet::CONTEXT_KEEPALIVE,
        &[min_node::link::state::KEEPALIVE_PROBE],
    )
    .await;
    let reply = link
        .expect(&mut frames, min_packet::CONTEXT_KEEPALIVE)
        .await;
    assert_eq!(reply, vec![min_node::link::state::KEEPALIVE_REPLY]);
    r.barrier().await;
    let after = r.snapshot();
    assert_eq!(
        (
            after.link_pq_upgrade_started,
            after.link_pq_announce_not_admitted,
            after.link_pq_stale_duplicate,
            after.link_pq_m1_len_conflict,
            after.link_pq_quarantine_drops,
            after.link_pq_unopened_after_switch,
        ),
        (
            before.link_pq_upgrade_started,
            before.link_pq_announce_not_admitted,
            before.link_pq_stale_duplicate,
            before.link_pq_m1_len_conflict,
            before.link_pq_quarantine_drops,
            before.link_pq_unopened_after_switch,
        ),
        "no counter of the 0x13 path moved"
    );
    let link_id = link.link_id;
    let acks = frames.seen(|frame| match try_parse_packet(frame) {
        Some(IncomingPacket::Data(data))
            if data.target.as_link() == Some(&link_id)
                && data.context == CTX
                && data.encrypted_token.len() == sealed_len(lu::ANNOUNCE_ACK_LEN) =>
        {
            Some(())
        }
        _ => None,
    });
    assert!(acks.is_empty(), "R answered an ANNOUNCE after the switch");
    r.stop();
}

/// N9: nine anonymous upgrades from one neighbour inside one budget window.
/// Eight are answered, the ninth is refused with `budget_anon`.
#[tokio::test(start_paused = true)]
async fn n9_anonymous_flood_spends_the_neighbours_budget() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for _ in 0..=quota {
        attempts.push(prepare_attempt(&r, &mut frames, &p, false, addr(0x21)).await);
    }
    let started = tokio::time::Instant::now();
    let mut answers = Vec::new();
    for attempt in attempts.iter_mut() {
        let m1 = attempt.resp.m1().to_vec();
        answers.push(fire(attempt, &r, &mut frames, &m1).await);
    }
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    assert_eq!(
        answers.iter().filter(|a| **a == Answer::Responded).count(),
        quota
    );
    assert_eq!(answers[quota], Answer::Closed);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    assert_eq!(m.link_pq_failed_budget_peer, 0);
    r.stop();
}

/// N9 control: a flood inside the quota is answered whole.
#[tokio::test(start_paused = true)]
async fn n9_control_flood_within_the_quota_passes() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for _ in 0..quota {
        attempts.push(prepare_attempt(&r, &mut frames, &p, false, addr(0x21)).await);
    }
    let started = tokio::time::Instant::now();
    for attempt in attempts.iter_mut() {
        let m1 = attempt.resp.m1().to_vec();
        assert_eq!(fire(attempt, &r, &mut frames, &m1).await, Answer::Responded);
    }
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_anon, 0);
    assert_eq!(m.link_pq_upgrade_started, quota as u64);
    r.stop();
}

/// N9, the other hop (§6.4, decision Q1): a neighbour that spent its
/// window does not spend anyone else's. After one hop's refused attempt, an
/// attempt from a second hop in the same window is answered. Counterfactual:
/// keying the flight's budget by `None` instead of `session.source` turns
/// the last answer red, which neither N9 nor the unit test would notice.
#[tokio::test(start_paused = true)]
async fn n9_flood_from_one_neighbour_leaves_another_its_quota() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for _ in 0..=quota {
        attempts.push(prepare_attempt(&r, &mut frames, &p, false, addr(0x21)).await);
    }
    attempts.push(prepare_attempt(&r, &mut frames, &p, false, addr(0x22)).await);
    let started = tokio::time::Instant::now();
    let mut answers = Vec::new();
    for attempt in attempts.iter_mut() {
        let m1 = attempt.resp.m1().to_vec();
        answers.push(fire(attempt, &r, &mut frames, &m1).await);
    }
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    assert_eq!(
        answers[quota],
        Answer::Closed,
        "the flooding hop is refused"
    );
    assert_eq!(
        answers[quota + 1],
        Answer::Responded,
        "the other hop is answered"
    );
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    // Every attempt was admitted; the budget is spent later, at M1.
    assert_eq!(m.link_pq_upgrade_started, attempts.len() as u64);
    r.stop();
}

// ───────────────── §17: the known initiator's lane (TASK-147) ────────────────

/// A scripted I upgrades once to `node`, acting for `acting`; the ticket
/// both ends derive from that `base'` (§17.2).
async fn known_ticket(
    node: &Node,
    frames: &mut Frames,
    who: &Client,
    acting: &Destination,
    me_at: TransportAddr,
) -> [u8; lu::LANE_TICKET_LEN] {
    let dest = node.propagation_dest();
    let mut link = ScriptedLink::initiate(node, frames, dest, me_at).await;
    link.i_upgrade(node, frames, &who.me, acting, false, bound_key(node))
        .await
        .expect("the first upgrade finishes");
    lu::lane_ticket(&link.key)
}

/// [`prepare_attempt`] for an M1 that shows `ticket` instead of a claim.
async fn prepare_attempt_with_ticket(
    node: &Node,
    frames: &mut Frames,
    who: &Client,
    acting: &Destination,
    ticket: [u8; lu::LANE_TICKET_LEN],
    me_at: TransportAddr,
) -> Attempt {
    let dest = node.propagation_dest();
    let mut link = ScriptedLink::initiate(node, frames, dest, me_at).await;
    let resp = lu::initiator_start_with_ticket(
        link.tb.clone(),
        lu::LINK_PQ_KNOWN_VERSIONS,
        bound_key(node),
        &who.me,
        acting,
        ticket,
    )
    .expect("M1 builds");
    let (resp, ack) = link.i_announce_built(node, frames, resp, WAIT).await;
    assert_eq!(ack, Some(resp.m1_len()), "the ANNOUNCE was admitted");
    Attempt { link, resp }
}

/// Fires every attempt with its own M1, in order. The answers mean
/// something only if every M1 fell into one budget window, so the scene
/// asserts that too.
async fn fire_all(attempts: &mut [Attempt], node: &Node, frames: &mut Frames) -> Vec<Answer> {
    let started = tokio::time::Instant::now();
    let mut answers = Vec::new();
    for attempt in attempts.iter_mut() {
        answers.push(fire_own(attempt, node, frames).await);
    }
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    answers
}

/// §17.4 item 1: a neighbour spends its anonymous quota, and an initiator R
/// issued a ticket to still upgrades through the same neighbour; the
/// anonymous control right after it is refused. Counterfactual: R that
/// ignores the ticket refuses the known initiator with `budget_anon`.
#[tokio::test(start_paused = true)]
async fn n27_a_known_initiator_passes_its_neighbours_flood() {
    let (known, anon) = (Client::new(), Client::new());
    let known_dest = known.delivery.hash;
    let mut r = responder_node(&[], |_| {}, |store| wrote_to(store, known_dest));
    let mut frames = Frames::of(&mut r);
    let ticket = known_ticket(&r, &mut frames, &known, &known.delivery, addr(0x23)).await;
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for _ in 0..quota {
        attempts.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    attempts.push(
        prepare_attempt_with_ticket(&r, &mut frames, &known, &known.delivery, ticket, addr(0x21))
            .await,
    );
    attempts.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    let answers = fire_all(&mut attempts, &r, &mut frames).await;
    assert!(answers[..quota].iter().all(|a| *a == Answer::Responded));
    assert_eq!(answers[quota], Answer::Responded, "the known initiator");
    assert_eq!(answers[quota + 1], Answer::Closed, "the anonymous control");
    let base = finish(attempts.remove(quota), &r, &mut frames, &known)
        .await
        .expect("the known initiator upgrades");
    let (_, peer) = r.upgraded().await;
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(peer, known.delivery.hash);
    assert_eq!(m.link_pq_ticket_known, 1);
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    assert_eq!(
        (m.link_pq_failed_budget_known, m.link_pq_ticket_unknown),
        (0, 0)
    );
    assert_ne!(lu::lane_ticket(&base), ticket, "each upgrade issues anew");
    r.stop();
}

/// §17.4 item 2: a ticket R never issued is counted and costs the anonymous
/// quota like no ticket at all — it is not a failure. The forged M1 is
/// answered; the quota after it holds one fewer, so the last is refused.
#[tokio::test(start_paused = true)]
async fn n27_a_forged_ticket_spends_the_anonymous_quota() {
    let anon = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut attempts = vec![
        prepare_attempt_with_ticket(
            &r,
            &mut frames,
            &anon,
            &anon.delivery,
            [0xab; lu::LANE_TICKET_LEN],
            addr(0x21),
        )
        .await,
    ];
    for _ in 0..quota {
        attempts.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    let answers = fire_all(&mut attempts, &r, &mut frames).await;
    assert!(answers[..quota].iter().all(|a| *a == Answer::Responded));
    assert_eq!(answers[quota], Answer::Closed);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_ticket_unknown, 1);
    assert_eq!(m.link_pq_ticket_known, 0);
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    r.stop();
}

/// §17.4 item 3: hops each inside their own quota still meet the node-wide
/// ceiling. The ceiling's worth is answered (control); the next M1, from a
/// fresh hop, is refused with `budget_anon_global`.
#[tokio::test(start_paused = true)]
async fn n27_the_anonymous_ceiling_holds_across_neighbours() {
    let anon = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW;
    let ceiling = lu::LINK_PQ_ANON_GLOBAL_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for hop in 0..lu::LINK_PQ_ANON_GLOBAL_PER_WINDOW / quota {
        for _ in 0..quota {
            let at = addr(0x30 + hop as u8);
            attempts.push(prepare_attempt(&r, &mut frames, &anon, false, at).await);
        }
    }
    attempts.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x3f)).await);
    let answers = fire_all(&mut attempts, &r, &mut frames).await;
    assert!(answers[..ceiling].iter().all(|a| *a == Answer::Responded));
    assert_eq!(answers[ceiling], Answer::Closed);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_anon_global, 1);
    assert_eq!(m.link_pq_failed_budget_anon, 0);
    r.stop();
}

/// §17.4 item 4: the known lane has a quota of its own. One ticket shown
/// more times than it holds in one window is refused with `budget_known`.
/// Paused like its siblings: on the wall, 17 M1 in debug outran the window
/// under load (TASK-523).
#[tokio::test(start_paused = true)]
async fn n27_a_known_initiator_spends_its_own_quota() {
    let known = Client::new();
    let known_dest = known.delivery.hash;
    let mut r = responder_node(&[], |_| {}, |store| wrote_to(store, known_dest));
    let mut frames = Frames::of(&mut r);
    let ticket = known_ticket(&r, &mut frames, &known, &known.delivery, addr(0x23)).await;
    let quota = lu::LINK_PQ_KNOWN_BUDGET_PER_WINDOW as usize;
    let mut attempts = Vec::new();
    for _ in 0..=quota {
        let (acting, at) = (&known.delivery, addr(0x21));
        attempts
            .push(prepare_attempt_with_ticket(&r, &mut frames, &known, acting, ticket, at).await);
    }
    let answers = fire_all(&mut attempts, &r, &mut frames).await;
    assert!(answers[..quota].iter().all(|a| *a == Answer::Responded));
    assert_eq!(answers[quota], Answer::Closed);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_known, 1);
    assert_eq!(m.link_pq_failed_budget_anon, 0);
    assert_eq!(m.link_pq_ticket_known, quota as u64 + 1);
    r.stop();
}

/// Records that the node once wrote to `dest`: the relation a contact's lane
/// ticket needs (TASK-153). A dead row, so the scene sends nothing.
fn wrote_to(store: &Store, dest: [u8; ADDRESS_LEN]) {
    let id = store.outbox_insert(dest, b"hi", 0).unwrap();
    store.outbox_mark_dead(id, "scene").unwrap();
}

/// One upgrade of `who` acting for `acting`, then an M1 showing the ticket
/// that upgrade left; R's `(ticket_known, ticket_unknown)` after it.
async fn ticket_counts(mut r: Node, who: &Client, acting: &Destination) -> (u64, u64) {
    let mut frames = Frames::of(&mut r);
    let ticket = known_ticket(&r, &mut frames, who, acting, addr(0x23)).await;
    let mut attempt =
        prepare_attempt_with_ticket(&r, &mut frames, who, acting, ticket, addr(0x21)).await;
    assert_eq!(
        fire_own(&mut attempt, &r, &mut frames).await,
        Answer::Responded
    );
    r.barrier().await;
    let m = r.snapshot();
    r.stop();
    (m.link_pq_ticket_known, m.link_pq_ticket_unknown)
}

/// TASK-153: an upgrade alone earns no ticket. A stranger's second M1 shows
/// the ticket its first upgrade derived, and R does not know it — so N
/// identities cannot fill the known lanes' ceiling. Red before the fix:
/// `(1, 0)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_a_stranger_gets_no_lane_ticket() {
    let who = Client::new();
    let r = responder_node(&[], |_| {}, |_| {});
    assert_eq!(ticket_counts(r, &who, &who.delivery).await, (0, 1));
}

/// TASK-153: a contact — an address the node itself wrote to — gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_a_contact_gets_a_lane_ticket() {
    let who = Client::new();
    let dest = who.delivery.hash;
    let r = responder_node(&[], |_| {}, |store| wrote_to(store, dest));
    assert_eq!(ticket_counts(r, &who, &who.delivery).await, (1, 0));
}

/// TASK-153: a propagation peer from the operator's list gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_a_configured_peer_gets_a_lane_ticket() {
    let who = Client::new();
    let r = responder_node(&[who.propagation.hash], |_| {}, |_| {});
    assert_eq!(ticket_counts(r, &who, &who.propagation).await, (1, 0));
}

/// TASK-153: the client's own propagation node gets one, so its deliveries
/// of a long queue stay in the known lane. It delivers from its
/// `lxmf.delivery` while the config names its `lxmf.propagation`, so R has to
/// match the proved identity, not the acting address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_its_own_propagation_node_gets_a_lane_ticket() {
    let who = Client::new();
    let pn = hex::encode(who.propagation.hash);
    let r = responder_node(
        &[],
        |config| config.propagation.node_dest_hex = Some(pn),
        |_| {},
    );
    assert_eq!(ticket_counts(r, &who, &who.delivery).await, (1, 0));
}

/// §17.2, the node as I: after one upgrade on the client leg, its next Link
/// to the same responder shows the ticket R issued, and R knows it.
/// Counterfactual: an I that does not look its tickets up leaves R's
/// `ticket_known` at zero in the second round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_the_node_shows_its_ticket_on_the_next_upgrade() {
    let mut p = Pair::start(|_| {}, |_| {}, |_, _| Act::Pass);
    for round in 1..=2u64 {
        p.i.commands
            .send(NodeCommand::OpenPqLink {
                dest_hash: p.r_dest,
                leg: PqLeg::Client,
            })
            .await
            .expect("I alive");
        let (link_i, _) = p.i.upgraded().await;
        let (link_r, _) = p.r.upgraded().await;
        assert_eq!(link_i, link_r, "one Link");
        let (_, mr) = p.settle().await;
        assert_eq!(mr.link_pq_upgrade_ok, round);
        assert_eq!(mr.link_pq_ticket_known, round - 1, "round {round}");
        assert_eq!(mr.link_pq_ticket_unknown, 0);
    }
    p.stop();
}

/// N10: the switch. R's proof of M3 goes out under `base_classic` before M4;
/// after the switch a packet under `base_classic` is
/// `unopened_after_switch`, and a Resource under `base'` is served — which
/// only a replaced Resource context can do (§5.3 item 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n10_switch_replaces_key_and_resource_context() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.i_upgrade(&r, &mut frames, &p.me, &p.delivery, false, bound_key(&r))
        .await
        .expect("the upgrade finishes");
    let proof = link
        .handled
        .iter()
        .position(|(context, opened)| *context == min_packet::RESOURCE_PRF_CONTEXT && *opened)
        .expect("R proved M3");
    let m4 = link
        .handled
        .iter()
        .position(|(context, _)| *context == CTX)
        .expect("M4 came");
    assert!(proof < m4, "the proof of M3 came before M4");
    let base = *link.base.clone();
    link.send_under(
        &r,
        &base,
        min_packet::CONTEXT_KEEPALIVE,
        &[min_node::link::state::KEEPALIVE_PROBE],
    )
    .await;
    r.barrier().await;
    assert_eq!(r.snapshot().link_pq_unopened_after_switch, 1);
    // A Resource under `base'`: its proof comes back.
    let (context, payload) = link
        .rctx
        .start_send_upgrade(&unstamped_envelope(b"n10"), &nonce4(), &nonce4())
        .expect("the transfer starts");
    r.feed(
        link.me_at,
        &DataPacket::new_for_link(link.link_id, payload, context).to_bytes(),
    )
    .await;
    let proved = loop {
        match link
            .pump(&r, &mut frames, WAIT, &[min_packet::RESOURCE_PRF_CONTEXT])
            .await
        {
            Got::Resource(context, opened) if context == min_packet::RESOURCE_PRF_CONTEXT => {
                break opened
            }
            Got::Packet(_) | Got::Resource(..) | Got::Message(_) => continue,
            Got::Nothing => break false,
        }
    };
    assert!(proved, "the Resource under base' was received and proved");
    r.stop();
}

/// N11: a `LINKIDENTIFY` before the announcement is payload too — the
/// `ANNOUNCE` after it is not admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n11_identify_before_announce_is_not_admitted() {
    let p = Client::new();
    let c = PrivateIdentity::generate();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    let identify = min_node::link::state::build_identify_packet(link.link_id, &link.base, &c);
    r.feed(link.me_at, &identify.to_bytes()).await;
    let bound = r
        .event("LinkIdentified", |ev| match ev {
            NodeEvent::LinkIdentified { pubkey64, .. } => Some(*pubkey64),
            _ => None,
        })
        .await;
    assert_eq!(bound, c.public_bytes());
    let (_, ack) = link
        .i_announce(
            &r,
            &mut frames,
            &p.me,
            &p.delivery,
            false,
            bound_key(&r),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(ack, None, "no ACK after a LINKIDENTIFY");
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_announce_not_admitted, 1);
    assert_eq!(m.link_pq_upgrade_ok, 0);
    assert!(
        !r.drain_events()
            .iter()
            .any(|ev| matches!(ev, NodeEvent::LinkPqUpgraded { .. })),
        "nothing upgraded"
    );
    r.stop();
}

/// An identity whose `lxmf.delivery` address starts with `first`.
fn delivery_starting_with(first: u8) -> PrivateIdentity {
    for _ in 0..4096 {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        if dest.hash[0] == first {
            return me;
        }
    }
    panic!("no address starting with {first:#04x} in 4096 draws");
}

/// What a plain LXMF Resource did at the node: the mail that came up, the
/// two counters that tell its drops apart, and the Resource proofs it sent.
struct PlainLxmfOutcome {
    mail: Option<Vec<u8>>,
    quarantine_drops: u64,
    classic_lxmf_drop: u64,
    proofs: usize,
}

/// A plain LXMF from a PQ-bound Alice, sent as a Resource over a delivery
/// Link to a node whose address starts with `first_byte`. With `upgrade`,
/// Alice upgrades the Link first. The first byte of the wire is the
/// recipient's address, so the address is what the scene picks. With
/// `store_refuses`, the node's store file is read-only: every write fails
/// with an SQLite error.
async fn plain_lxmf_on_link(
    first_byte: u8,
    upgrade: bool,
    store_refuses: bool,
) -> PlainLxmfOutcome {
    use std::os::unix::fs::PermissionsExt;
    let me = delivery_starting_with(first_byte);
    let alice = Client::new();
    let alice_row = bound_row(alice.delivery.hash, &alice.me);
    let db = common::tmp_db("r");
    {
        let store = Store::open(&db, None).expect("a store of its own file");
        store.known_dest_upsert(&alice_row).unwrap();
    }
    if store_refuses {
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let store = Store::open(&db, None).expect("the same file");
    assert_eq!(
        store.pair_seen_insert(&[0u8; 32], 0).is_err(),
        store_refuses,
        "the scene did not assemble: the store writes iff it should"
    );
    // TASK-626, class "permanent address": the scripted initiator reaches the node on its own
    // delivery address.
    let mut node = Node::start_with_store("r", me, common::met_by_announce(), false, store);
    let dest = node.ids.lxmf.hash;
    assert_eq!(dest[0], first_byte);
    let mut frames = Frames::of(&mut node);
    let mut link = ScriptedLink::initiate(&node, &mut frames, dest, addr(0x21)).await;
    if upgrade {
        link.i_upgrade(
            &node,
            &mut frames,
            &alice.me,
            &alice.delivery,
            false,
            bound_delivery_key(&node),
        )
        .await
        .expect("the upgrade finishes");
    }
    let body = min_lxmf::build(&alice.me, dest, 1_700.0, b"n12 mail");
    assert_eq!(body[0], first_byte, "the wire starts with the address");
    let (context, payload) = link
        .rctx
        .start_send_untracked(&body, &nonce4(), &nonce4())
        .expect("the transfer starts")
        .expect("not deferred");
    // The upgrade's own transfers are proven too; only the mail's count.
    let handled_before = link.handled.len();
    node.feed(
        link.me_at,
        &DataPacket::new_for_link(link.link_id, payload, context).to_bytes(),
    )
    .await;
    let mut mail = None;
    for _ in 0..64 {
        let idle = matches!(
            link.pump(&node, &mut frames, Duration::from_millis(200), &[])
                .await,
            Got::Nothing
        );
        if let Some(content) = node.drain_events().into_iter().find_map(|ev| match ev {
            NodeEvent::LxmfReceived { content, .. } => Some(content),
            _ => None,
        }) {
            mail = Some(content);
            break;
        }
        if idle {
            break;
        }
    }
    node.barrier().await;
    let snapshot = node.snapshot();
    node.stop();
    let proofs = link.handled[handled_before..]
        .iter()
        .filter(|(context, _)| *context == min_packet::RESOURCE_PRF_CONTEXT)
        .count();
    PlainLxmfOutcome {
        mail,
        quarantine_drops: snapshot.link_pq_quarantine_drops,
        classic_lxmf_drop: snapshot.link_pq_classic_lxmf_drop,
        proofs,
    }
}

/// N12: an LXMF whose first byte is the upgrade's magic, over an upgraded
/// delivery Link, is delivered and not taken for an upgrade message.
async fn n12_scene(first_byte: u8) {
    let outcome = plain_lxmf_on_link(first_byte, true, false).await;
    assert_eq!(
        outcome.mail.as_deref(),
        Some(&b"n12 mail"[..]),
        "the mail arrived"
    );
    assert_eq!(outcome.quarantine_drops, 0);
    assert_eq!(outcome.classic_lxmf_drop, 0);
    assert_eq!(outcome.proofs, 1, "the stored mail is proven");
}

/// TASK-281: a plain LXMF Resource from a PQ-bound contact on a classical
/// Link is not delivered. Its signature is Ed25519 only, and the classical
/// Link adds no second lock, so whoever breaks Ed25519 could pass as the
/// contact. N12 above is the control: the same scene upgraded delivers. The
/// counter proves the drop is this gate, not a lost transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_lxmf_resource_on_a_classical_link_is_dropped() {
    let outcome = plain_lxmf_on_link(0x00, false, false).await;
    assert_eq!(outcome.mail, None, "delivered on a classical Link");
    assert_eq!(outcome.classic_lxmf_drop, 1, "the drop is counted");
}

/// TASK-282: a plain LXMF Resource the store refused is not proven. The
/// proof used to go out at assembly, and the sender took a message nothing
/// kept as delivered. N12 is the control: the same scene on a store that
/// writes proves once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_lxmf_resource_the_store_refused_is_not_proven() {
    let outcome = plain_lxmf_on_link(0x00, true, true).await;
    assert_eq!(outcome.proofs, 0, "a mail nothing kept was proven");
    assert_eq!(outcome.mail, None, "a mail nothing kept went up");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n12_lxmf_starting_with_the_magic_is_delivered() {
    n12_scene(lu::LINK_PQ_UPGRADE_MAGIC).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n12_control_lxmf_starting_with_zero_is_delivered() {
    n12_scene(0x00).await;
}

/// A responder that holds P's proved identity and has P in its peer table.
fn responder_knowing(p: &Client) -> Node {
    let p_prop = p.propagation.hash;
    let p_row = bound_row(p_prop, &p.me);
    responder_node(
        &[p_prop],
        |_| {},
        move |store| {
            store.known_dest_upsert(&p_row).unwrap();
        },
    )
}

/// Fire a prepared attempt with the M1 it built.
async fn fire_own(attempt: &mut Attempt, node: &Node, frames: &mut Frames) -> Answer {
    let m1 = attempt.resp.m1().to_vec();
    fire(attempt, node, frames, &m1).await
}

/// N14: the peer's budget is its own. The neighbour's anonymous quota is
/// spent, a peer with a verifiable claim still upgrades, and the next
/// anonymous attempt is refused.
#[tokio::test(start_paused = true)]
async fn n14_peer_budget_is_not_the_anonymous_one() {
    let p = Client::new();
    let anon = Client::new();
    let mut r = responder_knowing(&p);
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut flood = Vec::new();
    for _ in 0..quota {
        flood.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    let mut peer = prepare_attempt(&r, &mut frames, &p, true, addr(0x21)).await;
    let mut extra = prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await;
    let started = tokio::time::Instant::now();
    for attempt in flood.iter_mut() {
        assert_eq!(fire_own(attempt, &r, &mut frames).await, Answer::Responded);
    }
    let peer_answer = fire_own(&mut peer, &r, &mut frames).await;
    let extra_answer = fire_own(&mut extra, &r, &mut frames).await;
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    assert_eq!(peer_answer, Answer::Responded, "the peer got its own quota");
    assert_eq!(extra_answer, Answer::Closed);
    finish(peer, &r, &mut frames, &p)
        .await
        .expect("the peer upgrades");
    let (_, who) = r.upgraded().await;
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(who, p.propagation.hash);
    assert_eq!(m.link_pq_failed_budget_peer, 0);
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    assert_eq!((m.link_pq_claim_unverifiable, m.link_pq_claim_bad), (0, 0));
    r.stop();
}

/// N14 control: one shared budget (`separate_peer_budget = false`) spends
/// the peer's upgrade on the anonymous quota, and it is refused.
#[tokio::test(start_paused = true)]
async fn n14_control_shared_budget_refuses_the_peer() {
    let p = Client::new();
    let anon = Client::new();
    let p_prop = p.propagation.hash;
    let p_row = bound_row(p_prop, &p.me);
    let mut r = responder_node(
        &[p_prop],
        |config| config.link_pq.separate_peer_budget = false,
        move |store| {
            store.known_dest_upsert(&p_row).unwrap();
        },
    );
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut flood = Vec::new();
    for _ in 0..quota {
        flood.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    let mut peer = prepare_attempt(&r, &mut frames, &p, true, addr(0x21)).await;
    let started = tokio::time::Instant::now();
    for attempt in flood.iter_mut() {
        assert_eq!(fire_own(attempt, &r, &mut frames).await, Answer::Responded);
    }
    let peer_answer = fire_own(&mut peer, &r, &mut frames).await;
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    assert_eq!(peer_answer, Answer::Closed);
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    assert_eq!(m.link_pq_failed_budget_peer, 0);
    r.stop();
}

/// N15: a claim to P's address signed by someone else, against a proved P.
/// It is `claim_bad`, it is answered all the same (revision 6: the refusal
/// waits for M3), and it pays the anonymous budget — the eighth attempt of
/// the window.
#[tokio::test(start_paused = true)]
async fn n15_forged_claim_is_bad_and_pays_the_anonymous_budget() {
    let p = Client::new();
    let x = Client::new();
    let anon = Client::new();
    let mut r = responder_knowing(&p);
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut flood = Vec::new();
    for _ in 0..quota - 1 {
        flood.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    let mut forged = prepare_attempt(&r, &mut frames, &x, true, addr(0x21)).await;
    let mut extra = prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await;
    let mut m1 = forged.resp.m1().to_vec();
    m1[lu::M1_LEN..lu::M1_LEN + ADDRESS_LEN].copy_from_slice(&p.propagation.hash);
    let started = tokio::time::Instant::now();
    for attempt in flood.iter_mut() {
        assert_eq!(fire_own(attempt, &r, &mut frames).await, Answer::Responded);
    }
    let forged_answer = fire(&mut forged, &r, &mut frames, &m1).await;
    let extra_answer = fire_own(&mut extra, &r, &mut frames).await;
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    assert_eq!(forged_answer, Answer::Responded, "M2 came, the Link lives");
    assert_eq!(extra_answer, Answer::Closed, "the window is spent");
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_claim_bad, 1);
    assert_eq!(m.link_pq_claim_unverifiable, 0);
    assert_eq!(m.link_pq_failed_budget_anon, 1);
    assert_eq!(m.link_pq_failed_budget_peer, 0);
    r.stop();
}

/// N15 control: P's own claim is verified, pays the peer budget, and the
/// whole anonymous quota still fits after it.
#[tokio::test(start_paused = true)]
async fn n15_control_true_claim_pays_the_peer_budget() {
    let p = Client::new();
    let anon = Client::new();
    let mut r = responder_knowing(&p);
    let mut frames = Frames::of(&mut r);
    let quota = lu::LINK_PQ_ANON_BUDGET_PER_WINDOW as usize;
    let mut peer = prepare_attempt(&r, &mut frames, &p, true, addr(0x21)).await;
    let mut flood = Vec::new();
    for _ in 0..quota {
        flood.push(prepare_attempt(&r, &mut frames, &anon, false, addr(0x21)).await);
    }
    let started = tokio::time::Instant::now();
    assert_eq!(
        fire_own(&mut peer, &r, &mut frames).await,
        Answer::Responded
    );
    for attempt in flood.iter_mut() {
        assert_eq!(fire_own(attempt, &r, &mut frames).await, Answer::Responded);
    }
    let window = started.elapsed();
    assert!(
        window < lu::LINK_PQ_ANON_BUDGET_WINDOW,
        "the scene outran the budget window: {window:?}"
    );
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!((m.link_pq_claim_bad, m.link_pq_claim_unverifiable), (0, 0));
    assert_eq!(m.link_pq_failed_budget_anon, 0);
    assert_eq!(m.link_pq_failed_budget_peer, 0);
    r.stop();
}

/// N26 (c): an `ANNOUNCE` of another `m1_len` in `AwaitInit`, from the
/// holder of `base_classic`. One counter moves, and no second `ACK` goes
/// out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n26c_announce_of_another_m1_len_is_a_conflict() {
    let p = Client::new();
    let mut r = responder_node(&[], |_| {}, |_| {});
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    let (resp, ack) = link
        .i_announce(
            &r,
            &mut frames,
            &p.me,
            &p.delivery,
            false,
            bound_key(&r),
            WAIT,
        )
        .await;
    assert_eq!(ack, Some(resp.m1_len()));
    link.send(&r, CTX, &lu::encode_announce(resp.m1_len() + 2))
        .await;
    r.barrier().await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_m1_len_conflict, 1);
    assert_eq!(m.link_pq_stale_duplicate, 0);
    assert_eq!(m.link_pq_announce_not_admitted, 0);
    assert_eq!(m.link_pq_quarantine_drops, 0);
    let link_id = link.link_id;
    let acks = frames.seen(|frame| match try_parse_packet(frame) {
        Some(IncomingPacket::Data(data))
            if data.target.as_link() == Some(&link_id)
                && data.context == CTX
                && data.encrypted_token.len() == sealed_len(lu::ANNOUNCE_ACK_LEN) =>
        {
            Some(())
        }
        _ => None,
    });
    assert!(acks.is_empty(), "the conflicting ANNOUNCE was answered");
    r.stop();
}

/// The next hop of the row N21 forges: the upgrade must not lose it.
const N21_NEXT_HOP: [u8; ADDRESS_LEN] = [0x77; ADDRESS_LEN];

/// A row that names an identity without proving it (core keys only).
fn core_only_row(dest: [u8; ADDRESS_LEN], who: &PrivateIdentity, hops: u8) -> KnownDest {
    KnownDest {
        dest_hash: dest,
        identity_pub: who.public_bytes().to_vec(),
        next_hop: Some(N21_NEXT_HOP),
        hops,
        last_seen_ms: min_store::now_ms(),
        prekey: None,
    }
}

/// R's config for the N21 scenes: P is a peer.
fn peer_config(p_prop: [u8; ADDRESS_LEN]) -> Config {
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config.propagation.peers = vec![hex::encode(p_prop)];
    config
}

/// P upgrades to `r` and R reports it; the counters are R's afterwards.
async fn upgrade_as_peer(r: &mut Node, frames: &mut Frames, p: &Client) {
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(r, frames, dest, addr(0x21)).await;
    let key = bound_key(r);
    link.i_upgrade(r, frames, &p.me, &p.propagation, true, key)
        .await
        .expect("the upgrade finishes");
    let (_, who) = r.upgraded().await;
    assert_eq!(who, p.propagation.hash, "R proved P's address");
    r.barrier().await;
}

/// N21: R holds a forged core-only row on P's address. The claim cannot be
/// verified against it, the upgrade goes through all the same, and what M3
/// proved replaces the row — keeping the path the row carried. A second
/// Link of P is then verifiable, which is where a read from the wrong place
/// would show.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n21_forged_core_row_is_replaced_by_what_m3_proved() {
    let p = Client::new();
    let stranger = PrivateIdentity::generate();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    store
        .known_dest_upsert(&core_only_row(p.propagation.hash, &stranger, 3))
        .unwrap();
    let mut r = Node::start_with_store(
        "r",
        PrivateIdentity::generate(),
        peer_config(p.propagation.hash),
        true,
        store,
    );
    let mut frames = Frames::of(&mut r);
    upgrade_as_peer(&mut r, &mut frames, &p).await;
    let first = r.snapshot();
    assert_eq!(first.link_pq_claim_unverifiable, 1);
    assert_eq!(first.link_pq_claim_bad, 0);

    upgrade_as_peer(&mut r, &mut frames, &p).await;
    let second = r.snapshot();
    assert_eq!(
        second.link_pq_claim_unverifiable, 1,
        "the second claim was verifiable"
    );
    assert_eq!(second.link_pq_claim_bad, 0);
    assert_eq!(second.link_pq_upgrade_ok, 2);

    r.shutdown().await;
    let store = Store::open(&db, None).expect("the same file");
    let row = store
        .known_dest_get(p.propagation.hash)
        .unwrap()
        .expect("P's row");
    assert_eq!(
        row.identity_pub,
        p.me.public_hybrid_bytes(),
        "the row carries what M3 proved"
    );
    assert_eq!(row.next_hop, Some(N21_NEXT_HOP), "the path is kept");
    assert_eq!(row.hops, 3);
    common::discard_scene_dirs(&[db]);
}

/// The path-table probe: `ResolveContact` asks the network for a path
/// exactly when the table has none. The second command is the marker that
/// the first was handled — commands are served in order.
async fn asks_for_a_path(node: &mut Node, frames: &mut Frames, dest: [u8; ADDRESS_LEN]) -> usize {
    node.commands
        .send(NodeCommand::ResolveContact { dest_hash: dest })
        .await
        .expect("the node is alive");
    node.commands
        .send(NodeCommand::OpenPqLink {
            dest_hash: [0xAB; ADDRESS_LEN],
            leg: PqLeg::Client,
        })
        .await
        .expect("the node is alive");
    let (reason, _) = node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::PeerUnknown, "the marker command ran");
    frames
        .seen(|frame| match try_parse_packet(frame) {
            Some(IncomingPacket::PathRequest(request)) if request.target_hash == dest => Some(()),
            _ => None,
        })
        .len()
}

/// N21, the revision-5 variant: R holds nothing at all for P. After M3 the
/// identity is kept with no path, so a warm start reads the identity from
/// disk and still invents no route to P.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n21_variant_peer_without_a_row_is_kept_pathless() {
    let p = Client::new();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    let r_id = PrivateIdentity::generate();
    let r_bytes = r_id.private_bytes();
    let mut r = Node::start_with_store("r", r_id, peer_config(p.propagation.hash), true, store);
    let mut frames = Frames::of(&mut r);
    upgrade_as_peer(&mut r, &mut frames, &p).await;
    let m = r.snapshot();
    assert_eq!(m.link_pq_claim_unverifiable, 1, "nothing to verify against");
    assert_eq!(m.link_pq_claim_bad, 0);
    r.shutdown().await;

    let store = Store::open(&db, None).expect("the same file");
    let row = store
        .known_dest_get(p.propagation.hash)
        .unwrap()
        .expect("P's identity kept");
    assert_eq!(row.identity_pub, p.me.public_hybrid_bytes());
    assert_eq!(
        row.hops,
        min_node::pq_bundle_session::NO_PATH_HOPS,
        "the row says it carries no path"
    );
    assert_eq!(row.next_hop, None);

    let mut warm = Node::start_with_store(
        "r",
        PrivateIdentity::from_private_bytes(&r_bytes),
        peer_config(p.propagation.hash),
        true,
        store,
    );
    let mut warm_frames = Frames::of(&mut warm);
    assert_eq!(
        asks_for_a_path(&mut warm, &mut warm_frames, p.propagation.hash).await,
        1,
        "the warm start seeded a path to P"
    );
    upgrade_as_peer(&mut warm, &mut warm_frames, &p).await;
    let m = warm.snapshot();
    assert_eq!(
        m.link_pq_claim_unverifiable, 0,
        "the identity was read from disk"
    );
    assert_eq!(m.link_pq_claim_bad, 0);
    warm.stop();
    common::discard_scene_dirs(&[db]);
}

/// N21 control of the probe: a row with a real path is seeded by the warm
/// start, and nothing is asked of the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n21_control_row_with_a_path_is_warmed_up() {
    let p = Client::new();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    let mut row = bound_row(p.propagation.hash, &p.me);
    row.next_hop = Some(N21_NEXT_HOP);
    row.hops = 2;
    store.known_dest_upsert(&row).unwrap();
    let mut r = Node::start_with_store(
        "r",
        PrivateIdentity::generate(),
        peer_config(p.propagation.hash),
        true,
        store,
    );
    let mut frames = Frames::of(&mut r);
    assert_eq!(
        asks_for_a_path(&mut r, &mut frames, p.propagation.hash).await,
        0,
        "the path was in the table"
    );
    r.stop();
    common::discard_scene_dirs(&[db]);
}

// ───────────────────────────── scripted R arms ──────────────────────────────

/// σ_R: Ed25519 and ML-DSA-65 over the same message, at the end of M2.
const HYBRID_SIG_LEN: usize = 64 + min_identity::ML_DSA_65_SIG_LEN;

/// A node told to upgrade to a responder the test plays.
struct NodeAsI {
    node: Node,
    frames: Frames,
    me: PrivateIdentity,
    lxmf: Destination,
    propagation: Destination,
}

/// `bound` — the node holds R's proved identity; otherwise only R's core
/// keys, and M1 will ask for part A (§4.1).
fn node_as_i(bound: bool) -> NodeAsI {
    let store = Store::open_in_memory().expect("in-memory store");
    node_as_i_on(bound, store, |_, _| {})
}

/// The same on `store`; `seed` writes it knowing R's proved address.
fn node_as_i_on(
    bound: bool,
    store: Store,
    seed: impl FnOnce(&Store, [u8; ADDRESS_LEN]),
) -> NodeAsI {
    let me = PrivateIdentity::generate();
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let propagation = Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let row = if bound {
        bound_row(propagation.hash, &me)
    } else {
        KnownDest {
            dest_hash: propagation.hash,
            identity_pub: me.public_bytes().to_vec(),
            next_hop: None,
            hops: 1,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        }
    };
    store.known_dest_upsert(&row).unwrap();
    seed(&store, propagation.hash);
    let mut node = Node::start_with_store(
        "i",
        PrivateIdentity::generate(),
        // TASK-626, class "permanent address": the node talks to a storage node on its permanent
        // address.
        common::met_by_announce(),
        true,
        store,
    );
    let frames = Frames::of(&mut node);
    NodeAsI {
        node,
        frames,
        me,
        lxmf,
        propagation,
    }
}

impl NodeAsI {
    /// `PROP-PEER-PQ-CHANNEL`: the boundary — a body for the peer. The node
    /// raises the Link on the peer leg itself and holds the body until the
    /// upgrade finishes (commit 3).
    async fn send_to_peer(&self, body: &[u8]) {
        self.node
            .commands
            .send(NodeCommand::SendToPeer {
                dest_hash: self.propagation.hash,
                body: body.to_vec(),
            })
            .await
            .expect("the node is alive");
    }

    async fn open(&self) {
        self.node
            .commands
            .send(NodeCommand::OpenPqLink {
                dest_hash: self.propagation.hash,
                leg: PqLeg::Client,
            })
            .await
            .expect("the node is alive");
    }

    /// Answer the node's LR and take its `ANNOUNCE`.
    async fn accept(&mut self) -> (ScriptedLink, u16) {
        let link = ScriptedLink::respond(
            &self.node,
            &mut self.frames,
            &self.me,
            &self.lxmf,
            &self.propagation,
            addr(0x31),
        )
        .await;
        let data = link
            .next_of(&mut self.frames, WAIT, CTX)
            .await
            .expect("an ANNOUNCE");
        let plain = link
            .open_with(&link.key.clone(), &data)
            .expect("it opens under base_classic");
        let m1_len = lu::parse_announce(&plain).expect("an ANNOUNCE");
        (link, m1_len)
    }

    /// `ACK` out, M1 in.
    async fn take_m1(&mut self, link: &mut ScriptedLink, echo: u16, m1_len: u16) -> Vec<u8> {
        link.send(&self.node, CTX, &lu::encode_announce_ack(echo))
            .await;
        link.rctx.set_upgrade_gate(vec![usize::from(m1_len)]);
        loop {
            match link.pump(&self.node, &mut self.frames, WAIT, &[]).await {
                Got::Message(m1) => return m1,
                Got::Packet(data) if data.context == CONTEXT_LINKCLOSE => {
                    panic!("the Link closed before M1")
                }
                Got::Packet(_) | Got::Resource(..) => continue,
                Got::Nothing => panic!("no M1"),
            }
        }
    }

    /// M2 out, M3 in. The Link's own traffic — `LRRTT`, keepalives — is not
    /// an answer to M2.
    async fn exchange_m2(&mut self, link: &mut ScriptedLink, m2: &[u8], m3_len: usize) -> Got {
        link.rctx.set_upgrade_gate(vec![m3_len]);
        link.send_message(&self.node, m2).await;
        loop {
            match link.pump(&self.node, &mut self.frames, WAIT, &[]).await {
                Got::Resource(..) => continue,
                Got::Packet(data)
                    if matches!(
                        data.context,
                        min_packet::LRRTT_CONTEXT | min_packet::CONTEXT_KEEPALIVE
                    ) =>
                {
                    continue
                }
                other => return other,
            }
        }
    }

    /// The switch and M4 under `base'`.
    async fn finish_m3(&mut self, link: &mut ScriptedLink, fin: lu::ResponderAwaitFin, m3: &[u8]) {
        let base = *link.base.clone();
        let (outcome, m4) = lu::responder_on_m3(fin, m3, &base).expect("M3 verifies");
        link.switch(&outcome.base);
        link.send(&self.node, CTX, &m4).await;
    }
}

/// R's answer to M1, ready to be mangled.
fn respond_to(
    link: &ScriptedLink,
    m1: &[u8],
    me: &PrivateIdentity,
    my_dest: &Destination,
) -> (lu::ResponderAwaitFin, Vec<u8>) {
    let parsed = lu::parse_m1(m1).expect("M1 parses");
    lu::responder_respond(&link.tb, &parsed, lu::LINK_PQ_KNOWN_VERSIONS, me, my_dest)
        .expect("M2 builds")
}

/// N2: one byte of σ_R.ed flipped. I refuses M2 and closes the Link before
/// M3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n2_corrupt_responder_signature_closes_the_link() {
    let mut peer = node_as_i(true);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, mut m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let ed_at = m2.len() - HYBRID_SIG_LEN;
    m2[ed_at] ^= 0x01;
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    assert!(
        matches!(&got, Got::Packet(data) if data.context == CONTEXT_LINKCLOSE),
        "the Link closed before M3: {got:?}"
    );
    let (reason, link_id) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::BadResponderSig);
    assert!(link_id.is_some());
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_failed_bad_responder_sig, 1);
    peer.node.stop();
}

/// N3: σ_R.mldsa by a stranger's key over the true transcript, the Ed25519
/// half intact. Both halves have to verify, so this is refused too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n3_foreign_mldsa_half_is_refused() {
    use sha2::{Digest, Sha256};
    let mut peer = node_as_i(true);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, mut m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let stranger = PrivateIdentity::generate();
    let unsigned = m2.len() - HYBRID_SIG_LEN;
    let mut t1 = Vec::new();
    t1.extend_from_slice(lu::LABEL);
    t1.extend_from_slice(link.tb.as_bytes());
    t1.extend_from_slice(&m1);
    let context = lu::link_upgrade_context(
        &link.link_id,
        min_crypto::suite::SUITE_TAG_XCHACHA_PQ_HYBRID,
        &t1,
    );
    let th2 = Sha256::digest([context.as_slice(), &m2[..unsigned]].concat());
    let mut signed = [0u8; lu::SIGNED_MESSAGE_LEN];
    signed[..lu::SIGNED_LABEL_LEN].copy_from_slice(lu::LABEL_RESPONDER);
    signed[lu::SIGNED_LABEL_LEN..].copy_from_slice(&th2);
    m2[unsigned + 64..].copy_from_slice(&stranger.mldsa_sign(&signed));
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    assert!(
        matches!(&got, Got::Packet(data) if data.context == CONTEXT_LINKCLOSE),
        "the Link closed before M3: {got:?}"
    );
    let (reason, _) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::BadResponderSig);
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_failed_bad_responder_sig, 1);
    peer.node.stop();
}

/// N2 and N3 control: an honest responder upgrades the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n2_control_honest_responder_upgrades() {
    let mut peer = node_as_i(true);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    peer.finish_m3(&mut link, fin, &m3).await;
    let (_, who) = peer.node.upgraded().await;
    assert_eq!(who, peer.propagation.hash, "I proved R's address");
    peer.node.barrier().await;
    let m = peer.node.snapshot();
    assert_eq!(m.link_pq_upgrade_ok, 1);
    assert_eq!(m.link_pq_failed_bad_responder_sig, 0);
    peer.node.stop();
}

/// Audit 2026-10-09, pq N-1: R has switched, M4 has not reached I yet, and R's
/// first ordinary packet under `base'` arrives at I in `AwaitDone`. It is
/// dropped, and the upgrade still finishes once M4 lands; TASK-304: the
/// quarantine opens it under the pending `base'` too, so the loss is counted.
/// The counter-arm sends the same packet under `base` first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n_audit_base_prime_packet_before_m4_is_dropped_at_i() {
    let mut peer = node_as_i(true);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    let base = *link.base.clone();
    let (outcome, m4) = lu::responder_on_m3(fin, &m3, &base).expect("M3 verifies");

    // Counter-arm: under `base` the quarantine opens it and counts it.
    link.send(&peer.node, min_packet::CONTEXT_NONE, b"under base")
        .await;
    peer.node.barrier().await;
    let under_base = peer.node.snapshot().link_pq_quarantine_drops;
    assert_eq!(under_base, 1, "the counter sees a packet it can open");

    link.switch(&outcome.base);
    link.send(&peer.node, min_packet::CONTEXT_NONE, b"under base'")
        .await;
    peer.node.barrier().await;
    let m = peer.node.snapshot();
    let under_base_prime = m.link_pq_quarantine_drops - under_base;
    assert_eq!(
        under_base_prime, 1,
        "a `base'` packet dropped in AwaitDone was not counted"
    );
    assert_eq!(m.link_pq_upgrade_ok, 0, "I is still in AwaitDone");

    link.send(&peer.node, CTX, &m4).await;
    let (_, who) = peer.node.upgraded().await;
    assert_eq!(who, peer.propagation.hash);
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_upgrade_ok, 1);
    peer.node.stop();
}

/// N16 (b): the responder's part A proves another address. The unverified
/// card is forgotten — a second attempt has no key of R at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n16b_foreign_part_a_forgets_the_unverified_card() {
    let mut peer = node_as_i(false);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    assert!(
        lu::parse_m1(&m1).expect("M1 parses").wants_part_a(),
        "a core-only card asks for part A"
    );
    let (fin, mut m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let stranger = PrivateIdentity::generate();
    let stranger_dest =
        Destination::single_input(&stranger.public(), "lxmf", &["propagation"]).unwrap();
    let part_a = min_ratchet::pq_bundle::PqBundlePartA::build(&stranger, &stranger_dest).to_bytes();
    let at = m2.len() - HYBRID_SIG_LEN - min_ratchet::pq_bundle::PQ_BUNDLE_PART_A_WIRE_LEN;
    m2[at..at + min_ratchet::pq_bundle::PQ_BUNDLE_PART_A_WIRE_LEN].copy_from_slice(&part_a);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    assert!(
        matches!(&got, Got::Packet(data) if data.context == CONTEXT_LINKCLOSE),
        "the Link closed before M3: {got:?}"
    );
    let (reason, _) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::ResponderAddrMismatch);
    peer.node.barrier().await;
    let m = peer.node.snapshot();
    assert_eq!(m.link_pq_responder_key_inline, 1);
    assert_eq!(m.link_pq_failed_responder_addr_mismatch, 1);

    peer.open().await;
    let (reason, link_id) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::PeerUnknown, "the card was forgotten");
    assert_eq!(link_id, None);
    peer.node.stop();
}

/// N16 (b) control: a true part A binds the card, and the next attempt asks
/// for no part A because the address is proved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n16b_control_true_part_a_binds_the_card() {
    let mut peer = node_as_i(false);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    peer.finish_m3(&mut link, fin, &m3).await;
    peer.node.upgraded().await;

    peer.open().await;
    let (mut second, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut second, m1_len, m1_len).await;
    assert!(
        !lu::parse_m1(&m1).expect("M1 parses").wants_part_a(),
        "the card is proved now"
    );
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_responder_key_inline, 1);
    peer.node.stop();
}

/// N17: R refuses the transfer that carried M3 and sends M4 anyway. The
/// sender's own failure is not the upgrade's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n17_refused_m3_transfer_still_upgrades() {
    let mut peer = node_as_i(true);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    link.drop_prf = true;
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    link.refuse_withheld(&peer.node).await;
    peer.finish_m3(&mut link, fin, &m3).await;
    let (_, who) = peer.node.upgraded().await;
    assert_eq!(who, peer.propagation.hash);
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_upgrade_ok, 1);
    peer.node.stop();
}

/// N26 (d): an `ACK` echoing another `m1_len`. I fails at once, before M1
/// is advertised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n26d_ack_with_a_foreign_echo_fails_at_once() {
    let mut peer = node_as_i(true);
    peer.open().await;
    let (link, m1_len) = peer.accept().await;
    link.send(&peer.node, CTX, &lu::encode_announce_ack(m1_len + 2))
        .await;
    let (reason, link_id) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::AckMismatch);
    assert!(link_id.is_some());
    peer.node.barrier().await;
    let m = peer.node.snapshot();
    assert_eq!(m.link_pq_failed_ack_mismatch, 1);
    assert_eq!(m.link_pq_announce_not_admitted, 0);
    assert_eq!(m.link_pq_quarantine_drops, 0);
    let link_id = link.link_id;
    let advs = peer.frames.seen(|frame| match try_parse_packet(frame) {
        Some(IncomingPacket::Data(data))
            if data.target.as_link() == Some(&link_id) && data.context == RESOURCE_ADV_CONTEXT =>
        {
            Some(())
        }
        _ => None,
    });
    assert!(advs.is_empty(), "M1 was advertised after a bad ACK");
    peer.node.stop();
}

// ─────────────────────────────────── N13 ─────────────────────────────────────
//
// `PROP-PEER-PQ-CHANNEL` (commit 3) is what makes N13 an instrument. In
// commit 2 the node had nothing to send after `Upgraded`, so "no copies of the
// old key" was true of an empty set and the control read the same as the arm.
// With the boundary there is a deferred action — a body handed to the peer
// before the session existed — and the three readings below differ:
//
// - N13a: it goes out, and nothing the node sends after the switch opens under
//   `base_classic`;
// - N13b: the upgrade fails, and the body does not go out at all (fail-closed);
// - N13c: the same question asked of the other side, whose packets after the
//   switch are its M4 resends.

/// The body the boundary is asked to carry. Its content is nothing to the
/// channel — what the Link carries is the caller's (§9).
const PEER_BODY: &[u8] = b"PROP-PEER-PQ-CHANNEL: a body for the peer";

/// Resource advertisements of `link_id` still parked in `frames`.
fn parked_advs(frames: &mut Frames, link_id: [u8; 16]) -> usize {
    frames
        .seen(|frame| match try_parse_packet(frame) {
            Some(IncomingPacket::Data(data))
                if data.target.as_link() == Some(&link_id)
                    && data.context == RESOURCE_ADV_CONTEXT =>
            {
                Some(())
            }
            _ => None,
        })
        .len()
}

/// N13 (a): the deferred action runs under the key the switch installed.
///
/// The body was handed to the boundary **before** any Link existed, so it is
/// the upgrade that released it. Reading, pre-registered: zero frames of the
/// node open under `base_classic` after the switch, with the proof of
/// execution that at least one advertisement of the deferred action was seen
/// and its body assembled whole.
///
/// Counterfactuals that turn it red: a `ResourceLinkContext` built from the
/// classical `dk` and inserted over the switch's; `insert` in place of
/// `entry().or_insert_with`; sending the body before `Upgraded`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n13a_the_deferred_body_goes_only_under_the_new_key() {
    let mut peer = node_as_i(true);
    peer.send_to_peer(PEER_BODY).await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    peer.finish_m3(&mut link, fin, &m3).await;
    let (_, who) = peer.node.upgraded().await;
    assert_eq!(who, peer.propagation.hash, "I proved R's address");
    // The body arrives as an ordinary transfer, so the pump is told to come
    // back on its parts — otherwise it would keep routing them and return
    // only when the frames ran out.
    // Collect first and read after: a frame sealed under the wrong key is
    // still a frame, and the reading of this arm is which key opened it.
    while link.assembled.is_empty() {
        let got = link
            .pump(
                &peer.node,
                &mut peer.frames,
                WAIT,
                &[RESOURCE_ADV_CONTEXT, min_packet::RESOURCE_CONTEXT],
            )
            .await;
        if matches!(got, Got::Nothing) {
            break;
        }
    }
    assert_eq!(
        link.classic_opens, 0,
        "a frame the node sent after the switch opened under base_classic"
    );
    assert!(
        link.adv_after_switch >= 1,
        "proof of execution: the deferred action advertised nothing"
    );
    assert_eq!(
        link.assembled,
        vec![PEER_BODY.to_vec()],
        "the body the boundary was given, whole"
    );
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_upgrade_ok, 1);
    peer.node.stop();
}

/// N13 (b), the fail-closed control of the same scene: σ_R.ed is flipped, the
/// upgrade fails, and the held body never leaves the node. This is the
/// reading "0 bytes of payload" that commit 2 could not tell apart, because
/// there was no payload to withhold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n13b_a_failed_upgrade_carries_no_body() {
    let mut peer = node_as_i(true);
    peer.send_to_peer(PEER_BODY).await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, mut m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let ed_at = m2.len() - HYBRID_SIG_LEN;
    m2[ed_at] ^= 0x01;
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    assert!(
        matches!(&got, Got::Packet(data) if data.context == CONTEXT_LINKCLOSE),
        "the Link closed before M3: {got:?}"
    );
    let (reason, _) = peer.node.failed(WAIT).await;
    assert_eq!(reason, LinkPqFailure::BadResponderSig);
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().link_pq_failed_bad_responder_sig, 1);
    assert_eq!(
        link.adv_seen, 1,
        "the only transfer advertised was the upgrade's own M1"
    );
    assert_eq!(
        parked_advs(&mut peer.frames, link.link_id),
        0,
        "an advertisement was left over the failed upgrade"
    );
    assert!(
        link.assembled.is_empty(),
        "fail-closed: a body left the node without a session"
    );
    peer.node.stop();
}

/// N13 (c), the other side: everything R sends after its own switch — the M4
/// resends of §6.2 — is sealed under `base'`. Same reading, same proof of
/// execution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n13c_the_responder_sends_nothing_under_the_old_key() {
    let p = Client::new();
    let p_prop = p.propagation.hash;
    let p_row = bound_row(p_prop, &p.me);
    let mut r = responder_node(
        &[p_prop],
        |_| {},
        move |store| {
            store.known_dest_upsert(&p_row).unwrap();
        },
    );
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.i_upgrade(&r, &mut frames, &p.me, &p.propagation, true, bound_key(&r))
        .await
        .expect("the upgrade finishes");
    let (_, peer) = r.upgraded().await;
    assert_eq!(peer, p_prop, "R proved P's address");
    // Two M4 resends are a full second apart (`LINK_PQ_DONE_RESEND_FLOOR`),
    // so the wait outlives them and `Got::Nothing` ends the loop rather than
    // failing it.
    let mut frames_after = 0usize;
    while frames_after < 2 {
        match link
            .pump(&r, &mut frames, Duration::from_secs(4), &[])
            .await
        {
            Got::Nothing => break,
            _ => frames_after += 1,
        }
    }
    assert!(
        frames_after >= 1,
        "proof of execution: R sent nothing after its switch"
    );
    assert_eq!(
        link.classic_opens, 0,
        "a frame R sent after the switch opened under base_classic"
    );
    r.stop();
}

/// N13 (d): the session is held while bodies flow — the requirement of the
/// review of 2026-09-19 ("keep the Link to the peer while the bodies go"),
/// which is what makes a 16.3 KB handshake affordable. A second body handed
/// to the boundary rides the same Link: no second `LinkRequest`, no second
/// upgrade, and still nothing under `base_classic`.
///
/// It does **not** walk the rebuild branch of `send_body`: an arm that
/// refused to rebuild a missing context left this one green, so the Resource
/// context survives the first body's proof here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n13d_a_second_body_reuses_the_session() {
    let mut peer = node_as_i(true);
    peer.send_to_peer(PEER_BODY).await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    peer.finish_m3(&mut link, fin, &m3).await;
    let (link_id, _) = peer.node.upgraded().await;
    assert_eq!(link_id, link.link_id, "one Link");
    let second = b"a second body for the same session".to_vec();
    let mut sent_second = false;
    while link.assembled.len() < 2 {
        let got = link
            .pump(
                &peer.node,
                &mut peer.frames,
                WAIT,
                &[RESOURCE_ADV_CONTEXT, min_packet::RESOURCE_CONTEXT],
            )
            .await;
        if matches!(got, Got::Nothing) {
            break;
        }
        if !sent_second && !link.assembled.is_empty() {
            peer.send_to_peer(&second).await;
            sent_second = true;
        }
    }
    assert_eq!(
        link.assembled,
        vec![PEER_BODY.to_vec(), second],
        "both bodies, in order, over one session"
    );
    assert_eq!(
        link.classic_opens, 0,
        "a frame the node sent after the switch opened under base_classic"
    );
    peer.node.barrier().await;
    let m = peer.node.snapshot();
    assert_eq!(
        (m.link_pq_upgrade_started, m.link_pq_upgrade_ok),
        (1, 1),
        "the second body did not pay for a second upgrade"
    );
    peer.node.stop();
}

// ──────────── LINK-PQ-DELIVERY-LEGS: a responder on lxmf.delivery ────────────

fn delivery_of(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Two nodes joined untouched; I holds R's proved identity on both of R's
/// addresses. `r_is_pn` gives R an `lxmf.propagation` as well, so M2 has two
/// destinations to choose from and only the one the LR named verifies
/// (§16.2 D2).
struct DeliveryPair {
    i: Node,
    r: Node,
    _tap: Tap,
    i_lxmf: [u8; ADDRESS_LEN],
    r_lxmf: [u8; ADDRESS_LEN],
    r_prop: [u8; ADDRESS_LEN],
}

impl DeliveryPair {
    fn start(r_is_pn: bool) -> Self {
        let i_id = PrivateIdentity::generate();
        let r_id = PrivateIdentity::generate();
        let i_lxmf = delivery_of(&i_id);
        let (r_lxmf, r_prop) = (delivery_of(&r_id), propagation_of(&r_id));
        let rows = [bound_row(r_lxmf, &r_id), bound_row(r_prop, &r_id)];
        // TASK-626, class "bare address": the peer is seeded as an identity row without a pair
        // secret, and is reached on its own address.
        let mut i = Node::start("i", i_id, common::met_by_announce(), false, move |store| {
            for row in &rows {
                store.known_dest_upsert(row).unwrap();
            }
        });
        // TASK-626, class "permanent address": R answers on its own delivery or storage
        // address, which I holds as a bare row.
        let mut r_config = common::met_by_announce();
        r_config.propagation.enabled = r_is_pn;
        let mut r = Node::start("r", r_id, r_config, r_is_pn, |_| {});
        let tap = join_tapped(&mut i, &mut r, |_, _| Act::Pass);
        Self {
            i,
            r,
            _tap: tap,
            i_lxmf,
            r_lxmf,
            r_prop,
        }
    }

    async fn open(&self, dest_hash: [u8; ADDRESS_LEN], leg: PqLeg) {
        self.i
            .commands
            .send(NodeCommand::OpenPqLink { dest_hash, leg })
            .await
            .expect("I alive");
    }

    /// The delivery leg upgrades end to end, each end naming the other's
    /// `lxmf.delivery`. Returns the Link.
    async fn upgrades_on_delivery(&mut self) -> [u8; 16] {
        self.open(self.r_lxmf, PqLeg::Delivery).await;
        let (link_i, peer_at_i) = self.i.upgraded().await;
        let (link_r, peer_at_r) = self.r.upgraded().await;
        assert_eq!(link_i, link_r, "one Link");
        assert_eq!(peer_at_i, self.r_lxmf, "I proved R's delivery address");
        assert_eq!(peer_at_r, self.i_lxmf, "R proved I's delivery address");
        link_i
    }

    fn stop(&self) {
        self.i.stop();
        self.r.stop();
    }
}

/// D1: a node with no `lxmf.propagation` answers an upgrade on its
/// `lxmf.delivery`. Before §16 R did not admit it (`upgrade_destination`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d1_a_node_without_propagation_answers_on_its_delivery_address() {
    let mut p = DeliveryPair::start(false);
    p.upgrades_on_delivery().await;
    p.stop();
}

/// TASK-497: each end binds the upgraded Link to the delivery address its
/// upgrade proved, on the target the diag journal pairs Links by; a pair
/// report renames only those. Lines of other tests' Links are filtered out
/// by the Link id (`cargo test` runs them in one process).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_end_binds_the_link_to_the_proved_peer_for_the_pair_report() {
    let bound = pair_links();
    let mut p = DeliveryPair::start(false);
    let link = hex::encode(p.upgrades_on_delivery().await);
    let mut seen: Vec<(String, String)> = bound
        .lock()
        .unwrap()
        .iter()
        .filter(|(l, _)| *l == link)
        .cloned()
        .collect();
    seen.sort();
    let mut want = vec![
        (link.clone(), hex::encode(p.r_lxmf)),
        (link.clone(), hex::encode(p.i_lxmf)),
    ];
    want.sort();
    assert_eq!(seen, want, "I binds R's address, R binds I's, once each");
    p.stop();
}

/// TASK-497: `(link_id, peer)` of every line on
/// [`min_node::DIAG_PAIR_LINK_TARGET`].
type PairLinks = Arc<Mutex<Vec<(String, String)>>>;

static PAIR_LINKS: std::sync::OnceLock<PairLinks> = std::sync::OnceLock::new();

struct PairLinkLayer(PairLinks);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for PairLinkLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != min_node::DIAG_PAIR_LINK_TARGET {
            return;
        }
        let mut fields = PairFields::default();
        event.record(&mut fields);
        self.0.lock().unwrap().push((fields.link_id, fields.peer));
    }
}

#[derive(Default)]
struct PairFields {
    link_id: String,
    peer: String,
}

impl tracing::field::Visit for PairFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "link_id" => self.link_id = format!("{value:?}"),
            "peer" => self.peer = format!("{value:?}"),
            _ => {}
        }
    }
}

/// The process-wide capture of [`PairLinks`], installed once.
fn pair_links() -> PairLinks {
    PAIR_LINKS
        .get_or_init(|| {
            use tracing_subscriber::layer::SubscriberExt;
            let sink = PairLinks::default();
            let subscriber = tracing_subscriber::registry().with(PairLinkLayer(sink.clone()));
            let _ = tracing::subscriber::set_global_default(subscriber);
            sink
        })
        .clone()
}

/// D2: R is a PN as well; the LR named its delivery address, so M2 must be
/// signed with that one — signing with `lxmf.propagation` fails at R with
/// `WrongLocalDestination` and nothing is upgraded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_a_pn_signs_m2_with_the_address_the_lr_named() {
    let mut p = DeliveryPair::start(true);
    p.upgrades_on_delivery().await;
    p.stop();
}

/// D3: the leg picks the aspect R's address is recomputed with. R's key on
/// its propagation address does not recompute to it as `lxmf.delivery`, and
/// the same key on its delivery address does not recompute as
/// `lxmf.propagation`: both are refused before an LR. The instrument is the
/// `link_id` of the failure: a refusal after LP names the Link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d3_the_leg_names_the_aspect_the_responder_address_is_checked_with() {
    let mut p = DeliveryPair::start(true);
    p.open(p.r_prop, PqLeg::Delivery).await;
    assert_eq!(
        p.i.failed(WAIT).await,
        (LinkPqFailure::ResponderAddrMismatch, None),
        "the delivery leg to a propagation address"
    );
    p.open(p.r_lxmf, PqLeg::Client).await;
    assert_eq!(
        p.i.failed(WAIT).await,
        (LinkPqFailure::ResponderAddrMismatch, None),
        "the client leg to a delivery address"
    );
    p.stop();
}

// ─────── LINK-PQ-DELIVERY-LEGS step 2: a PN delivers to its recipient ───────

/// One envelope sealed to `bob`, as a sender would have left it on the PN.
fn sealed_for(
    alice: &PrivateIdentity,
    bob: &PrivateIdentity,
    bob_dest: [u8; ADDRESS_LEN],
    n: u8,
) -> (Vec<u8>, Vec<u8>) {
    let raw = min_lxmf::build(alice, bob_dest, 1_700.0 + f64::from(n), &[n; 64]);
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &raw,
    )
    .expect("a sealed envelope");
    (min_lxmf::transient_id(&raw).to_vec(), envelope)
}

/// A PN holding `stored` envelopes for Bob, and Bob, joined untouched. Bob
/// announces once, at start (the default interval is 240 s), and that
/// announce is what wakes the PN's delivery. `bob_upgrades = false` turns
/// the upgrade off at Bob: he admits no `ANNOUNCE`.
struct PnScene {
    pn: Node,
    bob: Node,
    _tap: Tap,
    bob_dest: [u8; ADDRESS_LEN],
    pn_db: std::path::PathBuf,
}

impl PnScene {
    fn start(stored: usize, bob_upgrades: bool) -> Self {
        let bob_id = PrivateIdentity::generate();
        let bob_dest = delivery_of(&bob_id);
        let alice = PrivateIdentity::generate();
        let pn_db = common::tmp_db("pn");
        let store = Store::open(&pn_db, None).expect("a store of its own file");
        for n in 0..stored {
            let (tid, envelope) = sealed_for(&alice, &bob_id, bob_dest, u8::try_from(n).unwrap());
            assert!(store
                .propagation_store(&tid, &bob_dest, &envelope, min_store::now_ms(), None)
                .unwrap());
        }
        // TASK-626, class "permanent address": a storage node is a service; it announces and
        // answers on its permanent address, as `--listen` does.
        let mut pn_config = common::met_by_announce();
        pn_config.propagation.enabled = true;
        let pn_id = PrivateIdentity::generate();
        let pn_dest = propagation_of(&pn_id);
        let mut pn = Node::start_with_store("pn", pn_id, pn_config, true, store);
        // The PN is Bob's own: its deliveries get a lane ticket (TASK-153).
        // TASK-626, class "permanent address": the node talks to a storage node on its permanent
        // address.
        let mut bob_config = common::met_by_announce();
        bob_config.propagation.node_dest_hex = Some(hex::encode(pn_dest));
        if !bob_upgrades {
            bob_config.link_pq.accepted_versions = Vec::new();
        }
        // Bob knows the sender, as he would after her announce: an LXMF
        // signature from an unknown source is not delivered as a message.
        let alice_row = bound_row(delivery_of(&alice), &alice);
        let mut bob = Node::start("bob", bob_id, bob_config, false, move |store| {
            store.known_dest_upsert(&alice_row).unwrap();
        });
        let tap = join_tapped(&mut pn, &mut bob, |_, _| Act::Pass);
        Self {
            pn,
            bob,
            _tap: tap,
            bob_dest,
            pn_db,
        }
    }

    /// Stop both and read what the PN still holds for Bob.
    async fn queue_left(mut self) -> usize {
        self.bob.stop();
        self.pn.shutdown().await;
        let store = Store::open(&self.pn_db, None).expect("the same file");
        let left = store
            .propagation_list_for_dest(&self.bob_dest)
            .expect("the PN's queue")
            .len();
        common::discard_scene_dirs(&[self.pn_db.clone()]);
        left
    }
}

/// The PN's own attempts that ended without a session, whatever the reason.
fn pn_attempts_failed(m: &MetricsSnapshot) -> u64 {
    m.link_pq_failed_announce_unacked
        + m.link_pq_failed_timeout
        + m.link_pq_failed_link_closed
        + m.link_pq_failed_ack_mismatch
}

/// Step 2 control: the envelope reaches Bob, and the PN proved Bob's
/// delivery address first — the classical delivery Link is gone, so a
/// delivery without `LinkPqUpgraded` at the PN has no path left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s2_the_pn_delivers_after_proving_the_recipient() {
    let mut s = PnScene::start(1, true);
    let (_, peer_at_pn) = s.pn.upgraded().await;
    assert_eq!(
        peer_at_pn, s.bob_dest,
        "the PN proved Bob's delivery address"
    );
    // At least one, not exactly one: Bob syncs with this PN over his own
    // Link, and the PN counts that upgrade too, as responder. `== 1` held
    // only while the poll ran ahead of Bob's sync (TASK-183: the PN's `ok`
    // ends at 2 in 20 of 20 runs, at 1 in 20 of 20 with Bob's PN unset).
    s.pn.metrics_until("the PN's upgrade", WAIT, |m| m.link_pq_upgrade_ok >= 1)
        .await;
    s.bob
        .event("LxmfReceived", |ev| {
            matches!(ev, NodeEvent::LxmfReceived { .. }).then_some(())
        })
        .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(s.queue_left().await, 0, "delete-on-proof");
}

/// Step 2 refusal and §16.4 D4 in one scene. Bob takes no upgrade: every
/// envelope stays on the PN and Bob receives none (fail-closed). The queue
/// is longer than the delivery cap, so the backlog tick keeps coming back to
/// Bob; D4 makes it wait first [`DELIVERY_RETRY_FIRST`], then twice that.
///
/// The instrument is the pause from a round's first failure (the one that
/// starts the pause) to the next round's first upgrade start, read off the
/// PN's counters. It is a lower bound by construction: the pause starts at
/// the tick after that failure, and a start is counted only after LR, LP and
/// M1. Without the pause the next round starts within a tick; without the
/// doubling the second pause is as short as the first.
#[tokio::test(start_paused = true)]
async fn s2_a_recipient_without_the_upgrade_gets_nothing_and_backs_off() {
    const POLL: Duration = Duration::from_millis(20);
    const SLACK: Duration = Duration::from_millis(100);
    let cap = min_node::config::DEFAULT_MAX_CONCURRENT_DELIVERIES as u64;
    let stored = cap as usize + 2;
    let mut s = PnScene::start(stored, false);

    // The first moment a counter passes a mark.
    let window = 2 * PAST_DEADLINE + Duration::from_secs(30);
    let deadline = tokio::time::Instant::now() + window;
    let mut first_failure = [None; 3];
    let mut round_start = [None; 3];
    while round_start[2].is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "three rounds within {window:?}; failure marks {first_failure:?}, starts {round_start:?}"
        );
        let m = s.pn.snapshot();
        let now = tokio::time::Instant::now();
        for k in 0..3u64 {
            let (fail, start) = (&mut first_failure[k as usize], &mut round_start[k as usize]);
            if fail.is_none() && pn_attempts_failed(&m) > k * cap {
                *fail = Some(now);
            }
            if start.is_none() && m.link_pq_upgrade_started > k * cap {
                *start = Some(now);
            }
        }
        tokio::time::sleep(POLL).await;
    }
    let pause = |k: usize| round_start[k + 1].unwrap() - first_failure[k].unwrap();
    assert!(
        pause(0) + SLACK >= DELIVERY_RETRY_FIRST,
        "the second round waited {:?}, the first pause is {DELIVERY_RETRY_FIRST:?}",
        pause(0)
    );
    assert!(
        pause(1) + SLACK >= 2 * DELIVERY_RETRY_FIRST,
        "the third round waited {:?}, the pause doubles to {:?}",
        pause(1),
        2 * DELIVERY_RETRY_FIRST
    );

    let m = s.pn.snapshot();
    assert_eq!(m.link_pq_upgrade_ok, 0);
    let received = s
        .bob
        .drain_events()
        .into_iter()
        .filter(|ev| matches!(ev, NodeEvent::LxmfReceived { .. }))
        .count();
    assert_eq!(received, 0, "Bob received nothing");
    assert_eq!(s.queue_left().await, stored, "every envelope kept");
}

/// §17.4 item 4: a PN draining a queue twelve delivery caps long to one
/// recipient never runs out of that recipient's known lane. After the first
/// round the PN holds a ticket, so its later M1s spend the known quota; the
/// reading is that no budget refusal of any lane shows at Bob and every
/// envelope arrives. Proof of execution: Bob counted known tickets, so the
/// known lane carried traffic at all. Counterfactual 2026-09-26: a quota of
/// 8 refused the PN 4–6 times in three of three runs on 24 envelopes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n27_a_pn_draining_a_long_queue_stays_within_the_known_quota() {
    let cap = min_node::config::DEFAULT_MAX_CONCURRENT_DELIVERIES;
    let stored = 12 * cap;
    let mut s = PnScene::start(stored, true);
    let mut received = 0;
    let deadline = Instant::now() + Duration::from_secs(120);
    while received < stored {
        assert!(Instant::now() < deadline, "{received} of {stored} arrived");
        received += s
            .bob
            .drain_events()
            .into_iter()
            .filter(|ev| matches!(ev, NodeEvent::LxmfReceived { .. }))
            .count();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let m = s.bob.snapshot();
    assert!(
        m.link_pq_ticket_known > 0,
        "the known lane carried traffic; {} upgrades",
        m.link_pq_upgrade_ok
    );
    assert_eq!(m.link_pq_failed_budget_known, 0);
    assert_eq!(m.link_pq_failed_budget_anon, 0);
    assert_eq!(m.link_pq_failed_budget_anon_global, 0);
    assert_eq!(m.link_pq_failed_budget_known_global, 0);
    assert_eq!(s.queue_left().await, 0, "delete-on-proof");
}

// ──────── LINK-PQ-DELIVERY-LEGS step 3: chat and restore (§16.5, §16.6) ────────

/// A frame the node quiets down within: eight secure-flush ticks
/// (`SECURE_FLUSH_TICK_MS`, 250 ms), well short of the 10 s in which a node's
/// own restore LR falls back to vanilla.
const QUIET: Duration = Duration::from_secs(2);

/// One end of a chat, on a store file of its own: a second start on the same
/// file is the same node with its persisted sessions.
struct ChatEnd {
    private: [u8; 64],
    dest: [u8; ADDRESS_LEN],
    db: std::path::PathBuf,
}

impl ChatEnd {
    fn new(tag: &str) -> Self {
        let me = PrivateIdentity::generate();
        Self {
            private: *me.private_bytes(),
            dest: delivery_of(&me),
            db: common::tmp_db(tag),
        }
    }

    fn identity(&self) -> PrivateIdentity {
        PrivateIdentity::from_private_bytes(&self.private)
    }

    /// A node on this end's store that holds `peer`'s proved delivery
    /// identity and their pair secret — the two met through cards
    /// (TASK-626). `upgrades = false`: it admits no `ANNOUNCE`.
    fn start(&self, name: &str, peer: &ChatEnd, upgrades: bool) -> Node {
        self.start_in(name, peer, upgrades, Config::default())
    }

    /// [`Self::start`] for a scene whose scripted initiator then reaches
    /// this node with a Link request of its own.
    fn start_scripted(&self, name: &str, peer: &ChatEnd, upgrades: bool) -> Node {
        // TASK-626, class "permanent address": the scripted initiator reaches the node on
        // its own delivery address.
        self.start_in(name, peer, upgrades, common::met_by_announce())
    }

    fn start_in(&self, name: &str, peer: &ChatEnd, upgrades: bool, mut config: Config) -> Node {
        let store = Store::open(&self.db, None).expect("a store of its own file");
        store
            .known_dest_upsert(&bound_row(peer.dest, &peer.identity()))
            .unwrap();
        common::hold_meeting_secret(&store, &self.dest, &peer.dest);
        if !upgrades {
            config.link_pq.accepted_versions = Vec::new();
        }
        Node::start_with_store(name, self.identity(), config, false, store)
    }
}

async fn establish(from: &Node, to: [u8; ADDRESS_LEN]) {
    from.commands
        .send(NodeCommand::EstablishSecureSession { dest_hash: to })
        .await
        .expect("the node is alive");
}

/// `node`'s session with `peer` comes up, and only after the Link to `peer`
/// was upgraded.
async fn session_after_upgrade(node: &mut Node, peer: [u8; ADDRESS_LEN]) {
    let mut upgraded = false;
    node.event("SecureSessionEstablished", |ev| match ev {
        NodeEvent::LinkPqUpgraded { peer: p, .. } if *p == peer => {
            upgraded = true;
            None
        }
        NodeEvent::SecureSessionEstablished { dest_hash, .. } if *dest_hash == peer => Some(()),
        _ => None,
    })
    .await;
    assert!(upgraded, "the session came up before its Link was upgraded");
}

fn sessions_up(events: &[NodeEvent]) -> usize {
    events
        .iter()
        .filter(|ev| matches!(ev, NodeEvent::SecureSessionEstablished { .. }))
        .count()
}

/// Contexts of the data packets the node sent on `link_id`.
fn contexts_on(frames: &mut Frames, link_id: [u8; 16]) -> Vec<u8> {
    frames.seen(|f| match try_parse_packet(f) {
        Some(IncomingPacket::Data(d)) if d.target.as_link() == Some(&link_id) => Some(d.context),
        _ => None,
    })
}

/// R's key on its delivery address, as an I that proved it holds it.
fn bound_delivery_key(node: &Node) -> lu::ResponderKey {
    lu::ResponderKey::Bound {
        identity: node.ids.public.clone(),
        name_hash: node.ids.lxmf.name_hash,
    }
}

/// §16.7 item 3, refusal: Bob takes no upgrade. Alice's chat Link gets its
/// LP, its upgrade fails, and nothing of the ratchet leaves Alice — no frame
/// in the ratchet context, no Resource advertisement (the oversized
/// `BUNDLE_REQUEST` rides one). No session at either end. Proof of
/// execution: the failure names the Link, so it came after LP.
#[tokio::test(start_paused = true)]
async fn s3_a_peer_refusing_the_upgrade_gets_no_bundle() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let mut alice = a.start("alice", &b, true);
    let mut bob = b.start("bob", &a, false);
    let tap = join_tapped(&mut alice, &mut bob, |_, _| Act::Pass);
    establish(&alice, b.dest).await;
    let (mut failed_link, mut why) = (None, None);
    alice
        .event_within("both failures", PAST_DEADLINE, |ev| {
            match ev {
                NodeEvent::LinkPqUpgradeFailed { link_id, .. } => failed_link = Some(*link_id),
                NodeEvent::SecureSessionFailed { dest_hash, reason } if *dest_hash == b.dest => {
                    why = Some(reason.clone())
                }
                _ => {}
            }
            (failed_link.is_some() && why.is_some()).then_some(())
        })
        .await;
    assert!(
        matches!(failed_link, Some(Some(_))),
        "the upgrade failed after LP"
    );
    let why = why.unwrap();
    assert!(why.contains("PQ upgrade"), "{why}");
    assert_eq!(
        tap.sent(Dir::IToR, Class::Link(min_packet::CONTEXT_RATCHET)),
        0,
        "no ratchet frame from Alice"
    );
    assert_eq!(
        tap.sent(Dir::IToR, Class::AdvM1),
        0,
        "no Resource from Alice"
    );
    assert_eq!(sessions_up(&alice.drain_events()), 0);
    assert_eq!(sessions_up(&bob.drain_events()), 0);
    alice.shutdown().await;
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// §16.7 item 3, control: both ends upgrade the chat Link before their
/// sessions come up, and the refusal arm's instrument reads here — the tap
/// sees Alice's ratchet frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_control_the_chat_upgrades_before_its_bundle() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let mut alice = a.start("alice", &b, true);
    let mut bob = b.start("bob", &a, true);
    let tap = join_tapped(&mut alice, &mut bob, |_, _| Act::Pass);
    establish(&alice, b.dest).await;
    session_after_upgrade(&mut alice, b.dest).await;
    session_after_upgrade(&mut bob, a.dest).await;
    assert!(
        tap.sent(Dir::IToR, Class::Link(min_packet::CONTEXT_RATCHET)) >= 1,
        "the tap sees Alice's ratchet frames"
    );
    assert_eq!(bob.snapshot().link_pq_classic_ratchet_drop, 0);
    alice.shutdown().await;
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// Alice and Bob establish a session and stop. Bob comes back alone — no
/// session in memory, the persisted one on disk — and is asked to send to
/// Alice, so the message waits in his queue for a session. Returns Bob, his
/// wire, and the fingerprint of Alice's copy: what her restore LR carries.
async fn restored_bob(a: &ChatEnd, b: &ChatEnd) -> (Node, Frames, min_ratchet::StateFingerprint) {
    {
        let mut alice = a.start("alice", b, true);
        let mut bob = b.start("bob", a, true);
        let _join = join_pair(&mut alice, &mut bob);
        establish(&alice, b.dest).await;
        session_after_upgrade(&mut alice, b.dest).await;
        session_after_upgrade(&mut bob, a.dest).await;
        alice.shutdown().await;
        bob.shutdown().await;
    }
    let fingerprint = {
        let store = Store::open(&a.db, None).expect("Alice's file");
        let row = store
            .mls_state_load(&b.dest)
            .unwrap()
            .expect("Alice persisted the session");
        min_ratchet::Session::from_snapshot(&row.blob)
            .expect("a session")
            .state_fingerprint()
    };
    let mut bob = b.start_scripted("bob", a, true);
    let frames = Frames::of(&mut bob);
    bob.commands
        .send(NodeCommand::SendLxmf {
            send_id: "queued".into(),
            recipient_hash: a.dest,
            title: Vec::new(),
            content: b"waits for a session".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .expect("Bob is alive");
    bob.event("the queued send", |ev| {
        matches!(
            ev,
            NodeEvent::SendReceipt {
                status: min_node::events::SendStatus::Queued,
                ..
            }
        )
        .then_some(())
    })
    .await;
    (bob, frames, fingerprint)
}

/// A restore LR to Bob with `fingerprint`; the Link it proves, if it does.
async fn restore_link(
    bob: &Node,
    frames: &mut Frames,
    b: &ChatEnd,
    fingerprint: min_ratchet::StateFingerprint,
) -> ScriptedLink {
    let built = min_node::link::initiator::build_restore_link_request(
        b.dest,
        b.identity().public().to_bytes(),
        fingerprint,
    );
    ScriptedLink::complete(bob, frames, b.dest, built, addr(0x0A)).await
}

/// §16.7 item 3, restore I6: a restore LR with the fingerprint of Alice's
/// copy matches at Bob — his LP is the proof of execution — and then the
/// initiator does nothing. Bob, holding a message for Alice, sends no data
/// packet on that Link and reports no session. Before D6 he resumed on the
/// LP, and his flush sent the queued message under the classical key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_b_the_restore_responder_waits_for_the_upgrade() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let (mut bob, mut frames, fingerprint) = restored_bob(&a, &b).await;
    let link = restore_link(&bob, &mut frames, &b, fingerprint).await;
    tokio::time::sleep(QUIET).await;
    let contexts = contexts_on(&mut frames, link.link_id);
    assert!(
        contexts.is_empty(),
        "Bob sent {contexts:?} on the restored Link before its upgrade"
    );
    assert_eq!(
        sessions_up(&bob.drain_events()),
        0,
        "no session before the upgrade"
    );
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// §16.7 item 3, restore control: Alice's own identity upgrades the restored
/// Link. Bob resumes the session only then, and the message he held goes out
/// on that Link — the instrument of the arm above reads here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_control_the_restore_resumes_after_the_upgrade() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let (mut bob, mut frames, fingerprint) = restored_bob(&a, &b).await;
    let mut link = restore_link(&bob, &mut frames, &b, fingerprint).await;
    let alice = Client::of(a.identity());
    link.i_upgrade(
        &bob,
        &mut frames,
        &alice.me,
        &alice.delivery,
        false,
        bound_delivery_key(&bob),
    )
    .await
    .expect("the restored Link upgrades");
    session_after_upgrade(&mut bob, a.dest).await;
    tokio::time::sleep(QUIET).await;
    let contexts = contexts_on(&mut frames, link.link_id);
    assert!(
        contexts.contains(&min_packet::CONTEXT_RATCHET),
        "the held message went out on the Link: {contexts:?}"
    );
    assert_eq!(bob.snapshot().link_pq_restore_peer_mismatch, 0);
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// §16.7 item 3, D6: Mallory sends a restore LR with the fingerprint of
/// Alice's copy — the marker is not authenticated, so it matches — and
/// upgrades the Link with her own identity. Bob counts the mismatch, closes
/// the Link, reports no session, and the message he holds for Alice does not
/// go to Mallory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_c_a_marker_of_one_peer_and_a_proof_of_another_raise_no_session() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let (mut bob, mut frames, fingerprint) = restored_bob(&a, &b).await;
    let mut link = restore_link(&bob, &mut frames, &b, fingerprint).await;
    let mallory = Client::new();
    // Bob may close the Link right after his M4 or before Mallory reads it.
    let _ = link
        .i_upgrade(
            &bob,
            &mut frames,
            &mallory.me,
            &mallory.delivery,
            false,
            bound_delivery_key(&bob),
        )
        .await;
    bob.metrics_until("the mismatch", WAIT, |m| {
        m.link_pq_restore_peer_mismatch == 1
    })
    .await;
    tokio::time::sleep(QUIET).await;
    let contexts = contexts_on(&mut frames, link.link_id);
    assert!(
        contexts.contains(&CONTEXT_LINKCLOSE),
        "Bob closed the Link: {contexts:?}"
    );
    assert!(
        !contexts.contains(&min_packet::CONTEXT_RATCHET),
        "nothing of Alice's session went to Mallory: {contexts:?}"
    );
    assert_eq!(sessions_up(&bob.drain_events()), 0);
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// §16.7 item 3, R: a classical `BUNDLE_REQUEST` on a Link to Bob's
/// `lxmf.delivery`, from an I whose identity Bob holds proved — its Resource
/// marker and then the Resource. Bob counts the marker as a classical ratchet
/// frame and answers nothing: no ratchet frame and no Resource of his own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_d_a_classical_bundle_is_dropped_by_the_responder() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let mut bob = b.start_scripted("bob", &a, true);
    let mut frames = Frames::of(&mut bob);
    let mut link = ScriptedLink::initiate(&bob, &mut frames, b.dest, addr(0x0A)).await;
    let alice = a.identity();
    let mut registry = min_node::ratchet_session::RatchetRegistry::new(a.dest);
    registry.start_initiator(b.dest, &alice).unwrap();
    let actions = registry
        .on_link_established_as_initiator(b.dest, link.link_id)
        .unwrap();
    let Some(min_node::ratchet_session::RatchetAction::SendOnLink { plain, .. }) =
        actions.into_iter().next()
    else {
        panic!("a BUNDLE_REQUEST to send");
    };
    let marker = min_node::ratchet_session::wrap_for_ratchet(
        &[],
        &link.link_id,
        min_crypto::LINK_DIR_INITIATOR,
        min_crypto::wrapper::flags::F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
        &link.base.clone(),
    );
    bob.feed(
        addr(0x0A),
        &DataPacket::new_for_link(link.link_id, marker, min_packet::CONTEXT_RATCHET).to_bytes(),
    )
    .await;
    let (context, adv) = link
        .rctx
        .start_send_untracked(
            &min_node::ratchet_session::wrap_handshake_resource(&plain),
            &nonce4(),
            &nonce4(),
        )
        .expect("the transfer starts")
        .expect("nothing else is under way");
    bob.feed(
        addr(0x0A),
        &DataPacket::new_for_link(link.link_id, adv, context).to_bytes(),
    )
    .await;
    let quiet_until = Instant::now() + QUIET;
    let mut ratchet_from_bob = 0;
    loop {
        let left = quiet_until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match link.pump(&bob, &mut frames, left, &[]).await {
            Got::Packet(d) if d.context == min_packet::CONTEXT_RATCHET => ratchet_from_bob += 1,
            Got::Nothing => break,
            _ => {}
        }
    }
    assert_eq!(
        bob.snapshot().link_pq_classic_ratchet_drop,
        1,
        "the marker was counted"
    );
    assert_eq!(ratchet_from_bob, 0, "Bob answered in the ratchet context");
    assert_eq!(link.adv_seen, 0, "Bob answered with a Resource");
    assert_eq!(sessions_up(&bob.drain_events()), 0);
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// TASK-352: a delivery ACK is a ratchet frame like any other, so on a
/// classical Link it is dropped and counted before its flags are read: no
/// ACK keeps a classical leg.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_ack_on_a_classical_link_is_dropped() {
    let (a, b) = (ChatEnd::new("chat-a"), ChatEnd::new("chat-b"));
    let mut bob = b.start_scripted("bob", &a, true);
    let mut frames = Frames::of(&mut bob);
    let link = ScriptedLink::initiate(&bob, &mut frames, b.dest, addr(0x0A)).await;
    let ack = min_node::ratchet_session::wrap_for_ratchet(
        &min_node::ratchet_session::encode_delivery_acks(&[[0x5A; min_lxmf::DELIVERY_ACK_LEN]]),
        &link.link_id,
        min_crypto::LINK_DIR_INITIATOR,
        min_crypto::wrapper::flags::F_DELIVERY_ACK,
        &link.base.clone(),
    );
    bob.feed(
        addr(0x0A),
        &DataPacket::new_for_link(link.link_id, ack, min_packet::CONTEXT_RATCHET).to_bytes(),
    )
    .await;
    bob.metrics_until("the dropped ACK", WAIT, |m| {
        m.link_pq_classic_ratchet_drop == 1
    })
    .await;
    bob.shutdown().await;
    common::discard_scene_dirs(&[a.db.clone(), b.db.clone()]);
}

/// R's config for the TASK-149 scenes: a propagation node with no peers, so
/// §6.4 item 6's PeerTable case never applies.
fn no_peer_config() -> Config {
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config
}

/// I upgrades to `r` over an unclaimed chat leg; returns once R reports it.
async fn upgrade_unclaimed(r: &mut Node, frames: &mut Frames, p: &Client) {
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(r, frames, dest, addr(0x21)).await;
    let key = bound_key(r);
    link.i_upgrade(r, frames, &p.me, &p.delivery, false, key)
        .await
        .expect("the upgrade finishes");
    let (_, who) = r.upgraded().await;
    assert_eq!(who, p.delivery.hash, "R proved I's delivery address");
    r.barrier().await;
}

/// TASK-149 `CHAT-UPGRADE-REPULLS-THE-BUNDLE`: R knows I only by its card's
/// core. M3 proves I's hybrid identity, and R keeps it, so A4's identity
/// check finds I proved and pulls no bundle. Pre-registration: on the base
/// tree the row stays core-only (red); after the fix it carries what M3
/// proved, with the card's path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t149_card_known_peer_is_kept_as_m3_proved_it() {
    let p = Client::new();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    store
        .known_dest_upsert(&core_only_row(p.delivery.hash, &p.me, 2))
        .unwrap();
    let mut r = Node::start_with_store(
        "r",
        PrivateIdentity::generate(),
        no_peer_config(),
        true,
        store,
    );
    let mut frames = Frames::of(&mut r);
    upgrade_unclaimed(&mut r, &mut frames, &p).await;
    assert_eq!(r.snapshot().link_pq_upgrade_ok, 1, "proof of execution");
    r.shutdown().await;

    let store = Store::open(&db, None).expect("the same file");
    let row = store
        .known_dest_get(p.delivery.hash)
        .unwrap()
        .expect("I's row");
    assert_eq!(
        row.identity_pub,
        p.me.public_hybrid_bytes(),
        "the row carries what M3 proved"
    );
    assert_eq!(row.next_hop, Some(N21_NEXT_HOP), "the card's path is kept");
    assert_eq!(row.hops, 2);
    common::discard_scene_dirs(&[db]);
}

/// TASK-149 control: a stranger with no card gets no row from its upgrade —
/// the fix keeps only what a pull would have bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t149_control_stranger_without_a_card_gets_no_row() {
    let p = Client::new();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    let mut r = Node::start_with_store(
        "r",
        PrivateIdentity::generate(),
        no_peer_config(),
        true,
        store,
    );
    let mut frames = Frames::of(&mut r);
    upgrade_unclaimed(&mut r, &mut frames, &p).await;
    assert_eq!(r.snapshot().link_pq_upgrade_ok, 1, "proof of execution");
    r.shutdown().await;

    let store = Store::open(&db, None).expect("the same file");
    assert!(
        store.known_dest_get(p.delivery.hash).unwrap().is_none(),
        "a stranger's upgrade wrote a row"
    );
    common::discard_scene_dirs(&[db]);
}

// ─────────────────────── TASK-170 §7.3: re-ack after the switch ─────────────

/// The seed of the one pair a scene's node holds.
const PAIR_SEED: [u8; 32] = [0x5E; 32];

/// `store` holds one live pair that `sender` gave its node.
fn save_inbound_pair(store: &Store, sender: [u8; ADDRESS_LEN]) {
    use min_ratchet::pair_registry::{InboundPair, PairRegistry, SenderTrust};
    let now = unix_now() as u64;
    let mut registry = PairRegistry::default();
    registry.accept_inbound(
        InboundPair {
            sender,
            seed: Zeroizing::new(PAIR_SEED),
            established_at: now,
            expires_at: now + min_ratchet::pair_secret::PAIR_LIFETIME_SECS,
            trust: SenderTrust::Contact,
            last_used: now,
        },
        now,
    );
    store
        .pair_secrets_save(&registry.to_bytes())
        .expect("the sidecar is written");
}

/// The pair acks the node sent on `link` so far, opened under its key now.
fn pair_acks(frames: &mut Frames, link: &ScriptedLink) -> Vec<Vec<u8>> {
    let link_id = link.link_id;
    let key = link.key.clone();
    frames.seen(|frame| match try_parse_packet(frame) {
        Some(IncomingPacket::Data(data))
            if data.target.as_link() == Some(&link_id)
                && data.context == min_packet::CONTEXT_PAIR_ACK =>
        {
            link.open_with(&key, &data)
        }
        _ => None,
    })
}

/// R holds a pair of I. Its ack goes after I's first packet under `base'`,
/// not with M4: an I still in `AwaitDone` drops it, and M4 may be the lost
/// one. Once only — a later packet of I sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r_acks_the_pairs_of_i_after_its_first_packet_under_the_new_key() {
    let p = Client::new();
    let db = common::tmp_db("r");
    let store = Store::open(&db, None).expect("a store of its own file");
    save_inbound_pair(&store, p.delivery.hash);
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    let mut r = Node::start_with_store("r", PrivateIdentity::generate(), config, true, store);
    let mut frames = Frames::of(&mut r);
    let dest = r.propagation_dest();
    let mut link = ScriptedLink::initiate(&r, &mut frames, dest, addr(0x21)).await;
    link.i_upgrade(&r, &mut frames, &p.me, &p.delivery, false, bound_key(&r))
        .await
        .expect("the upgrade finishes");
    let (_, who) = r.upgraded().await;
    assert_eq!(who, p.delivery.hash, "scene: R proved I's address");
    r.barrier().await;
    assert!(pair_acks(&mut frames, &link).is_empty(), "no ack with M4");

    let probe = [min_node::link::state::KEEPALIVE_PROBE];
    for _ in 0..2 {
        link.send(&r, min_packet::CONTEXT_KEEPALIVE, &probe).await;
        link.expect(&mut frames, min_packet::CONTEXT_KEEPALIVE)
            .await;
        r.barrier().await;
    }
    let ack = min_crypto::pair_envelope::pair_ack(&PAIR_SEED).to_vec();
    assert_eq!(pair_acks(&mut frames, &link), vec![ack], "one ack, once");
    assert_eq!(r.snapshot().pair_reack_sent_link, 1);
    r.stop();
    common::discard_scene_dirs(&[db]);
}

/// I holds a pair of R. R switched at M3, so the ack goes as soon as M4
/// switches I too. The pair is keyed by the address this leg proves, R's
/// propagation one; on a chat Link that is R's delivery address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i_acks_the_pairs_of_r_once_m4_switches_it() {
    let db = common::tmp_db("i");
    let store = Store::open(&db, None).expect("a store of its own file");
    let mut peer = node_as_i_on(true, store, save_inbound_pair);
    peer.open().await;
    let (mut link, m1_len) = peer.accept().await;
    let m1 = peer.take_m1(&mut link, m1_len, m1_len).await;
    let (fin, m2) = respond_to(&link, &m1, &peer.me, &peer.propagation);
    let got = peer
        .exchange_m2(&mut link, &m2, fin.expected_m3_len())
        .await;
    let Got::Message(m3) = got else {
        panic!("no M3: {got:?}")
    };
    peer.finish_m3(&mut link, fin, &m3).await;
    peer.node.upgraded().await;
    let ack = link
        .expect(&mut peer.frames, min_packet::CONTEXT_PAIR_ACK)
        .await;
    assert_eq!(
        ack,
        min_crypto::pair_envelope::pair_ack(&PAIR_SEED).to_vec()
    );
    peer.node.barrier().await;
    assert_eq!(peer.node.snapshot().pair_reack_sent_link, 1);
    peer.node.stop();
    common::discard_scene_dirs(&[db]);
}
