// SPDX-License-Identifier: Apache-2.0
//! TASK-687 (`plans/user-data-migration.md` §4.2 item 4, M5): an old node and
//! a packet from a newer build.
//!
//! The scene is a line S — T — R. S is a bare interface the test drives: it
//! sends frames no build of ours sends. T relays (`transport = on`); R is the
//! addressee. Arms, registered before the run:
//! - `unknown context`: one Data frame to R's permanent address for every
//!   context byte, under a body R cannot open (the packet of a newer build).
//!   T forwards each by its address without looking inside, the context
//!   bytes [`PktCtx`] files under `DataOther` included; only
//!   `CONTEXT_NEARBY` stops at T, by design (TASK-593: it is for the
//!   neighbour). R delivers none and proves none.
//! - `reserved htype`: the same frame with `htype` 2 and 3. The parse on T
//!   refuses it and counts it (`foreign_segment_frames_dropped`: on the wire
//!   such a byte carries the IFAC wrapper bit); T forwards nothing.
//! - control: R's own announce crosses T and parses at S — the frames of the
//!   current build still parse once the reserved values are refused.

// The examined counters are printed: a zero must read together with what was
// examined.
#![allow(clippy::print_stdout)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, Clock, Metrics, NodeContext, NodeEvent};
use min_packet::{DataPacket, CONTEXT_NEARBY, CONTEXT_NONE, CONTEXT_PAIR_ACK};
use min_sim::{
    LinkModel, LossModel, MtuPolicy, NodeId, PktClass, PktCtx, PktOutcome, SimNet, TraceEvent,
};
use min_store::Store;
use min_transport::tcp_client::IncomingPacket;
use min_transport::{foreign_segment_frames_dropped, Transport, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const S: NodeId = NodeId(0);
const T: NodeId = NodeId(1);
const R: NodeId = NodeId(2);

/// Virtual time for the announces to cross T before S sends anything.
const SETTLE: Duration = Duration::from_secs(20);
/// Gap between two frames from S, so that none waits behind another.
const FRAME_GAP: Duration = Duration::from_millis(50);
/// Virtual time R has to deliver or prove the last frame, were it to.
const DRAIN: Duration = Duration::from_secs(30);
/// Body length of S's frames: above every floor of `DataPacket::from_bytes`.
const BODY_LEN: usize = 96;
/// The `htype` values the header reserves.
const RESERVED_HTYPES: [u8; 2] = [2, 3];

struct Node {
    dest_hash: [u8; ADDRESS_LEN],
    metrics: Arc<Metrics>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

fn link() -> LinkModel {
    LinkModel {
        latency_ms: 20,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn spawn_node(name: &str, iface: min_sim::SimInterface, relay: bool) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let dest_hash = my_lxmf_dest.hash;
    let mut config = Config::default();
    // R answers on its permanent address, so S's frames reach its
    // single-packet path rather than the gate in front of it.
    min_sim::met_by_announce(&mut config);
    config.announce.self_interval_secs = 2;
    if relay {
        config.transport.mode = TransportMode::On;
    }
    let metrics = Arc::new(Metrics::default());
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(4096);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().unwrap(),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    Node {
        dest_hash,
        metrics,
        ev_rx,
        cancel,
        join,
    }
}

/// A Data frame to `dest` under `context`, with a body no node can open. The
/// body differs per `(context, salt)`, so T's dedup keeps every frame apart.
fn frame_to(dest: [u8; ADDRESS_LEN], context: u8, salt: u8) -> Vec<u8> {
    let mut body = vec![0xA5; BODY_LEN];
    body[0] = context;
    body[1] = salt;
    DataPacket::new(dest, body, context).to_bytes()
}

/// What the run saw.
struct Seen {
    /// Context bytes of the frames T relayed to R (hops 1 on the wire).
    forwarded: BTreeSet<u8>,
    /// Data deliveries T → R the medium completed.
    delivered_to_r: usize,
    /// Frames from S the parse on T refused.
    parse_drops_on_t: usize,
    /// Unparsed frames T transmitted.
    unparsed_from_t: usize,
    /// Proofs R transmitted.
    proofs_from_r: usize,
    /// LXMF R handed to the application (`Metrics::rx`).
    r_rx: u64,
    /// `LxmfReceived` events R emitted.
    r_lxmf_events: usize,
    /// R's counters of the single packets it refused, by name.
    r_refused: Vec<(&'static str, u64)>,
    /// Growth of the foreign-segment drop counter over the reserved arm.
    reserved_counted: u64,
    /// R's announce reached S through T and parsed there.
    r_announce_parsed_at_s: bool,
}

async fn run_scene() -> Seen {
    let net = SimNet::new(687);
    let (trace_tx, mut trace_rx) = mpsc::unbounded_channel();
    net.set_trace(trace_tx);
    net.tap_wire();
    let mut ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    net.connect(S, T, link());
    net.connect(T, R, link());
    let r_iface = ifaces.pop().expect("R");
    let t_iface = ifaces.pop().expect("T");
    let mut s = ifaces.pop().expect("S");
    let t = spawn_node("t", t_iface, true);
    let mut r = spawn_node("r", r_iface, false);

    tokio::time::sleep(SETTLE).await;
    for context in 0..=u8::MAX {
        s.broadcast(frame_to(r.dest_hash, context, 0)).await;
        tokio::time::sleep(FRAME_GAP).await;
    }
    let before = foreign_segment_frames_dropped();
    for htype in RESERVED_HTYPES {
        let mut frame = frame_to(r.dest_hash, CONTEXT_NONE, htype);
        frame[0] = (frame[0] & 0b0011_1111) | (htype << 6);
        s.broadcast(frame).await;
        tokio::time::sleep(FRAME_GAP).await;
    }
    tokio::time::sleep(DRAIN).await;
    let reserved_counted = foreign_segment_frames_dropped() - before;

    let mut forwarded = BTreeSet::new();
    for (_, wire) in net.tapped_wire() {
        if let Ok(p) = DataPacket::from_bytes(&wire) {
            if p.target.as_single() == Some(&r.dest_hash) && p.hops == 1 {
                forwarded.insert(p.context);
            }
        }
    }
    let (mut delivered_to_r, mut parse_drops_on_t, mut unparsed_from_t, mut proofs_from_r) =
        (0, 0, 0, 0);
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            outcome,
            class,
            ..
        } = rec.event
        {
            let (from, to) = (NodeId(from), NodeId(to));
            match (from, to, class, outcome) {
                (T, R, PktClass::Data, PktOutcome::Ok) => delivered_to_r += 1,
                (S, T, _, PktOutcome::ParseDrop) => parse_drops_on_t += 1,
                (T, _, PktClass::Unparsed, _) => unparsed_from_t += 1,
                (R, _, PktClass::Proof, _) => proofs_from_r += 1,
                _ => {}
            }
        }
    }
    let mut r_announce_parsed_at_s = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(1), s.recv()).await {
        if let TransportEvent::Packet { packet, .. } = ev {
            if let IncomingPacket::Announce(a) = *packet {
                r_announce_parsed_at_s |= a.destination_hash == r.dest_hash;
            }
        }
    }
    let mut r_lxmf_events = 0;
    while let Ok(ev) = r.ev_rx.try_recv() {
        if matches!(ev, NodeEvent::LxmfReceived { .. }) {
            r_lxmf_events += 1;
        }
    }
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    let r_rx = load(&r.metrics.rx);
    let m = &r.metrics;
    let r_refused = vec![
        // TASK-695: a context the single-packet path does not read is
        // refused by its context, before the body.
        (
            "data_refused_unknown_context",
            load(&m.data_refused_unknown_context),
        ),
        (
            "pair_envelope_unknown_pair",
            load(&m.pair_envelope_unknown_pair),
        ),
        ("pair_ack_unmatched", load(&m.pair_ack_unmatched)),
        (
            "data_dropped_not_our_dest",
            load(&m.data_dropped_not_our_dest),
        ),
    ];
    for node in [t, r] {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    Seen {
        forwarded,
        delivered_to_r,
        parse_drops_on_t,
        unparsed_from_t,
        proofs_from_r,
        r_rx,
        r_lxmf_events,
        r_refused,
        reserved_counted,
        r_announce_parsed_at_s,
    }
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// All arms in one run: the foreign-segment counter is one per process, and
/// a second test in this binary would share it.
#[test]
fn transit_forwards_an_unknown_context_and_the_recipient_refuses_it() {
    let seen = paused().block_on(run_scene());

    let unknown: BTreeSet<u8> = (0..=u8::MAX)
        .filter(|&c| PktCtx::from_data_context(c) == PktCtx::DataOther)
        .collect();
    let expected: BTreeSet<u8> = (0..=u8::MAX).filter(|&c| c != CONTEXT_NEARBY).collect();
    let not_forwarded: Vec<u8> = (0..=u8::MAX)
        .filter(|c| !seen.forwarded.contains(c))
        .collect();
    println!("context bytes sent by S          : 256");
    println!("  of which unknown (DataOther)   : {}", unknown.len());
    println!(
        "  forwarded by T to R            : {}",
        seen.forwarded.len()
    );
    println!("  not forwarded                  : {not_forwarded:02x?}");
    println!("Data deliveries T -> R           : {}", seen.delivered_to_r);
    println!("R: Metrics::rx                   : {}", seen.r_rx);
    println!("R: LxmfReceived events           : {}", seen.r_lxmf_events);
    println!("R: proofs transmitted            : {}", seen.proofs_from_r);
    for (name, n) in &seen.r_refused {
        println!("R: {name:<30}: {n}");
    }
    println!(
        "reserved htype frames sent       : {}",
        RESERVED_HTYPES.len()
    );
    println!(
        "  refused at parse on T          : {}",
        seen.parse_drops_on_t
    );
    println!(
        "  foreign-segment counter growth : {}",
        seen.reserved_counted
    );
    println!(
        "  unparsed frames T transmitted  : {}",
        seen.unparsed_from_t
    );
    println!(
        "control: R's announce parsed at S: {}",
        seen.r_announce_parsed_at_s
    );

    // Unknown context: T forwards every one, R takes none.
    assert!(
        unknown.is_subset(&seen.forwarded),
        "T held back an unknown context: {:02x?}",
        unknown.difference(&seen.forwarded).collect::<Vec<_>>()
    );
    assert_eq!(seen.forwarded, expected, "forwarded set");
    assert!(
        seen.delivered_to_r >= seen.forwarded.len(),
        "the medium did not carry every forwarded frame to R"
    );
    assert_eq!(seen.r_rx, 0, "R delivered a frame it cannot read");
    assert_eq!(seen.r_lxmf_events, 0, "R emitted LxmfReceived");
    assert_eq!(seen.proofs_from_r, 0, "R proved a frame it cannot read");
    // The zeros above read with this count: R handled every forwarded frame
    // and counted each refusal.
    let r_refused: u64 = seen.r_refused.iter().map(|(_, n)| n).sum();
    assert_eq!(
        r_refused,
        seen.forwarded.len() as u64,
        "R's refusals do not cover the frames it got"
    );
    // TASK-695: R refuses by the context every frame but those on the two
    // contexts its single-packet path reads; those two the body refuses.
    let read_by_r = [CONTEXT_NONE, CONTEXT_PAIR_ACK];
    let by_context = seen
        .r_refused
        .iter()
        .find(|(name, _)| *name == "data_refused_unknown_context")
        .map(|(_, n)| *n);
    assert_eq!(
        by_context,
        Some(
            seen.forwarded
                .iter()
                .filter(|c| !read_by_r.contains(c))
                .count() as u64
        ),
        "R refused a frame by its body, not by its context"
    );

    // Reserved htype: refused at parse on T, counted, not forwarded.
    assert_eq!(seen.parse_drops_on_t, RESERVED_HTYPES.len());
    assert!(seen.reserved_counted >= RESERVED_HTYPES.len() as u64);
    assert_eq!(
        seen.unparsed_from_t, 0,
        "T transmitted a frame it cannot parse"
    );

    // Control: a frame of the current build crosses T and parses.
    assert!(
        seen.r_announce_parsed_at_s,
        "R's announce did not parse at S"
    );
}
