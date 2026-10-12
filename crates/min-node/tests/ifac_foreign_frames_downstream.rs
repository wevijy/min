// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES` — a GUARD for a closed hole.
//!
//! **What the file was.** Measurement #2: instrument #1
//! (`min-transport/tests/ifac_foreign_frames.rs`) showed that 6.93% of frames from a
//! neighbour WITH an IFAC segment are parsed on a node WITHOUT the segment, and the question was
//! which path then runs in the real `node_loop`. The foreign-segment gate
//! (`IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`, `d2ff9ff`) cut almost everything, but
//! **not everything**: the pre-auth marker branch stood ABOVE the gate and was its unconditional
//! bypass for frames whose masked first byte matched `0xFF`
//! (≈1 in 256, measured — 55 of 8000). Such frames went up as a
//! `PreauthFragment` and entered the pre-auth assembly.
//!
//! **What changed.** `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` moved the marker to
//! `0x0A` (bit 7 is absent) and put the gate FIRST. No bypass remains: the measurement on
//! 10 000 frames gives **0 parses**. As a side effect the entry into the pre-auth assembly
//! for foreign garbage is also closed — this was not the goal of the fix and was found by the run.
//!
//! A zero here must be distinguishable from "the instrument did not execute", so next to it
//! stands a positive control: the same pipeline on OWN frames must
//! parse all of them.
//!
//! The instrument is a histogram of the node's `tracing` events plus call counters of the
//! transport. It sees ANY branch that writes or sends something, not only the expected one:
//! a zero in it means "the node did nothing with such a packet", and the marker barrier
//! lets one tell it from "the instrument did not execute"
//! (`PeerConnected` after the last packet: `node_loop` processes events
//! strictly one at a time, so its arrival = all packets are processed).
//!
//! Two arms, both read:
//! * `transport.mode = Off` — the dispatcher only;
//! * `transport.mode = On`  — the dispatcher + `relay_packet`.
//!   The difference between the arms attributes the branch to the relay, not to the dispatcher.

// Printing to stdout/stderr here is the PURPOSE of the file (a measurement stand),
// not a debug trace.
// The rule "only tracing in the library" (workspace lint print_stdout) does not apply to it,
// so it is lifted targeted, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod common;

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, DataPacket, DataTarget};
use min_store::Store;
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::try_parse_packet;
use min_transport::{Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::Layer;

/// How many neighbour frames to build. At a parse share of ≈6.9% this is ≈690 packets,
/// i.e. ≈170 for each of the four combinations (target × hop gate) — enough
/// that a zero in any of them reads as "no branch", not as "did not come up".
const FRAMES: usize = 10_000;

// ---------------------------------------------------------------- log collection

type Histogram = Arc<Mutex<BTreeMap<String, usize>>>;

struct MessageCollector(Histogram);

struct MessageVisitor(Option<String>);

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for MessageCollector {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut v = MessageVisitor(None);
        event.record(&mut v);
        let Some(msg) = v.0 else { return };
        let key = format!(
            "[{}] {} :: {}",
            event.metadata().level(),
            event.metadata().target(),
            msg.trim_matches('"')
        );
        *self.0.lock().unwrap().entry(key).or_insert(0) += 1;
    }
}

// ------------------------------------------------------------ mock transport

#[derive(Default, Debug)]
struct Calls {
    broadcast: AtomicUsize,
    broadcast_except: AtomicUsize,
    send_to: AtomicUsize,
}

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    calls: Arc<Calls>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast_except.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        self.calls.send_to.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// --------------------------------------------------------------- scene

/// A neighbour frame WITH a segment, already passed through `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

/// Raw bytes of those frames that the node WITHOUT a segment will parse as a packet.
/// Built once and reused by both arms (the packet is not `Clone`,
/// the bytes are), so both arms see ONE scene.
fn parsable_foreign_frames(frames: usize) -> (usize, Vec<Vec<u8>>) {
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut out = Vec::new();
    for _ in 0..frames {
        let framed = wrapped_announce(&theirs);
        let raw = apply_inbound(None, framed)
            .expect("without its own segment the bytes pass through as they are");
        if try_parse_packet(&raw).is_some() {
            out.push(raw);
        }
    }
    (frames, out)
}

/// Positive control of the instrument: OWN frames through the same pipeline.
///
/// Built with the same `wrapped_announce`, but WITHOUT a foreign segment, so the bytes
/// pass through as they are and must all parse.
fn own_frames_that_parse(frames: usize) -> usize {
    let mut parsed = 0usize;
    for _ in 0..frames {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
        let passed =
            apply_inbound(None, raw).expect("without a segment the bytes pass through as they are");
        if try_parse_packet(&passed).is_some() {
            parsed += 1;
        }
    }
    parsed
}

/// What the scene consists of. It is printed so that the branch count below adds up without a
/// remainder, not "roughly".
fn classify(raws: &[Vec<u8>]) -> BTreeMap<&'static str, usize> {
    let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
    for raw in raws {
        let pkt = try_parse_packet(raw).expect("the bytes were already parsed");
        let key = match pkt {
            min_transport::IncomingPacket::Announce(_) => "Announce",
            min_transport::IncomingPacket::PathRequest(_) => "PathRequest",
            min_transport::IncomingPacket::LinkRequest(_) => "LinkRequest",
            min_transport::IncomingPacket::LinkProof(_) => "LinkProof",
            min_transport::IncomingPacket::Proof(_) => "Proof",
            min_transport::IncomingPacket::PreauthFragment(_) => "PreauthFragment",
            min_transport::IncomingPacket::Data(d) => {
                let link = matches!(d.target, DataTarget::Link(_));
                let relayable = d.hops < 128;
                match (link, relayable) {
                    (true, true) => "Data target=Link   hops<MAX",
                    (true, false) => "Data target=Link   hops>=MAX",
                    (false, true) => "Data target=Single hops<MAX",
                    (false, false) => "Data target=Single hops>=MAX",
                }
            }
        };
        *m.entry(key).or_insert(0) += 1;
    }
    m
}

struct ArmOutcome {
    hist: BTreeMap<String, usize>,
    calls: Arc<Calls>,
    fed: usize,
}

/// Run `raws` through a real `node_loop` with the given relay mode.
///
/// Returns the node's log histogram and the transport counters. **Panics** if the
/// marker barrier did not arrive: without it zeros in the histogram would mean
/// "the instrument did not
/// execute", and they could not be read.
async fn run_arm(raws: &[Vec<u8>], mode: TransportMode, hist: Histogram) -> ArmOutcome {
    hist.lock().unwrap().clear();

    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let control_dest = my_lxmf_dest.hash;
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    // The node's own announce tick must not make noise in the histogram more than once
    // per run, and must not compete for the queue.
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let transport = CountingTransport {
        rx: transport_rx,
        calls: Arc::clone(&calls),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "ifac-foreign".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let mut fed = 0usize;
    for raw in raws {
        let packet = try_parse_packet(raw).expect("the bytes were already parsed");
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop is alive");
        fed += 1;
    }

    // POSITIVE CONTROL. The same dispatcher path (`node.rs:7435` →
    // `handlers::handle_incoming_data`), but the packet is addressed to US. If
    // silence on 307 foreign Single packets meant "the dispatcher does not go
    // there", this frame would be silent too. It must produce a line from inside
    // `handle_incoming_data` — then the silence of the others is attributed to the
    // address gate (`handlers.rs:396-398`), not to a dead instrument.
    let control = DataPacket::new(control_dest, vec![0x5Au8; 160], 0);
    transport_tx
        .send(TransportEvent::Packet {
            from,
            packet: Box::new(min_transport::IncomingPacket::Data(control)),
        })
        .await
        .expect("node_loop is alive");

    // Marker barrier: `node_loop` processes events one at a time, so its
    // arrival means that ALL packets above are already processed.
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop is alive");

    let barrier = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(ev) = events_rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(barrier, Ok(true)),
        "the barrier marker did not arrive ({barrier:?}): the node did NOT finish processing {fed} packets, \
         and the zeros in the histogram cannot be read"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let snapshot = hist.lock().unwrap().clone();
    ArmOutcome {
        hist: snapshot,
        calls,
        fed,
    }
}

fn dump(title: &str, arm: &ArmOutcome) {
    println!("\n=== {title} ===");
    println!("packets fed to node    : {}", arm.fed);
    println!(
        "transport.broadcast        : {}",
        arm.calls.broadcast.load(Ordering::Relaxed)
    );
    println!(
        "transport.broadcast_except : {}",
        arm.calls.broadcast_except.load(Ordering::Relaxed)
    );
    println!(
        "transport.send_to          : {}",
        arm.calls.send_to.load(Ordering::Relaxed)
    );
    println!("-- node log (event: how many times) --");
    for (k, v) in &arm.hist {
        println!("{v:>6}  {k}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_foreign_ifac_frame_reaches_the_parser_any_more() {
    let hist: Histogram = Arc::new(Mutex::new(BTreeMap::new()));
    let subscriber = tracing_subscriber::registry()
        .with(MessageCollector(Arc::clone(&hist)))
        .with(tracing_subscriber::filter::LevelFilter::TRACE);
    tracing::subscriber::set_global_default(subscriber).expect("one collector per binary");

    let (fed_frames, raws) = parsable_foreign_frames(FRAMES);
    println!("== scene ==");
    println!("neighbor frames built  : {fed_frames}");
    println!(
        "of which decoded        : {} ({:.2}%)",
        raws.len(),
        100.0 * raws.len() as f64 / fed_frames as f64
    );
    // Positive control: the same `apply_inbound(None, …)` + the same
    // `try_parse_packet` on OWN frames. Without it the zero above is indistinguishable from
    // "the scene built nothing" or "the parser is broken".
    let control = own_frames_that_parse(64);
    println!("control (own frames)     : {control} of 64 decoded");
    assert_eq!(
        control, 64,
        "INSTRUMENT BROKEN: our own frames do not parse ({control} of 64) — \
         zero on foreign frames means nothing"
    );

    // The Off/On arms exist so that on a REGRESSION the report names the branch —
    // the dispatcher or the relay. Normally there is nothing to feed them, and running them
    // for nothing
    // would mean holding the gate for a minute and a half for zeros. The order is this:
    // diagnostics first, then the verdict — otherwise the stand would become dead code
    // that does not check itself.
    if raws.is_empty() {
        println!("\nno foreign frame reaches the node — nothing to diagnose");
    } else {
        println!("\n⚠️ REGRESSION: running arms to name the branch");

        println!("-- scene composition --");
        for (k, v) in classify(&raws) {
            println!("{v:>6}  {k}");
        }

        let off = run_arm(&raws, TransportMode::Off, Arc::clone(&hist)).await;
        dump("arm A: transport.mode = Off (dispatcher only)", &off);

        let on = run_arm(&raws, TransportMode::On, Arc::clone(&hist)).await;
        dump(
            "arm B: transport.mode = On (dispatcher + relay_packet)",
            &on,
        );

        println!("\n=== arm difference (branches owned by the relay) ===");
        for (k, v) in &on.hist {
            let base = off.hist.get(k).copied().unwrap_or(0);
            if *v > base {
                println!("{:>6}  {k}", *v - base);
            }
        }
        for (k, v) in &off.hist {
            if !on.hist.contains_key(k) {
                println!("{:>6}  ONLY IN Off: {k}", v);
            }
        }
    }

    assert!(
        raws.is_empty(),
        "foreign frames reach parsing again ({} of {fed_frames}) — this is a regression: \
         the marker branch bypasses the foreign-segment gate again",
        raws.len()
    );
}
