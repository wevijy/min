// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — acceptance of the separation of causes.
//!
//! The "not relayed" branch on the relay path answered two questions at once:
//! was the frame a **repeat inside the dedup window**, or did its **hash fail to compute**?
//! For Data this was done via `fresh = false`; for an announce, literally by returning
//! `AnnounceRelay::Duplicate` in both cases. The merged value answers neither
//! "how many loops we are damping" nor "how many frames are broken" (the `PKT-F20` argument).
//!
//! **The causes turned out to be not two but one and a half.** The corpus
//! (`relay_dedup_causes_are_separable.rs`) showed: on the production path
//! `compute_packet_hash` never returns `None` — the length threshold inside it
//! is below the mandatory AEAD tail. Therefore:
//!
//! * a **repeat** gets a counter, and the arms below move it;
//! * an **uncomputed hash** deliberately has NO counter: a counter that never
//!   moves is indistinguishable from an absent one. The branch is separated structurally
//!   (`AnnounceRelay::Unhashable`, `let ... else` for Data) and locked by a guard with a
//!   literal tripwire in a neighbouring file.
//!
//! There are four types of repeat, not six: `Proof` and `LinkProof` have no dedup —
//! they go unicast back along the return path.
//!
//! **A green arm that did not execute its transition does not count as acceptance**: each arm
//! asserts that its counter moved by exactly one AND that the three neighbouring ones did not
//! move. There are two negative controls — an empty input and a **single copy**:
//! the second matters more, it distinguishes "we count a repeat" from "we count a packet".

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::link::{signalling_bytes, RNS_MTU, SIGNALLING_MODE};
use min_packet::{AnnouncePacket, DataPacket, LinkRequest, PathRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Four repeat counters, in declaration order.
type Dups = [u64; 4];

const NAMES: [&str; 4] = ["announce", "data", "path_request", "link_request"];

fn dups_of(s: &MetricsSnapshot) -> Dups {
    [
        s.relay_duplicate_announce,
        s.relay_duplicate_data,
        s.relay_duplicate_path_request,
        s.relay_duplicate_link_request,
    ]
}

fn only(idx: usize) -> Dups {
    let mut d = [0u64; 4];
    d[idx] = 1;
    d
}

fn show(d: &Dups) -> String {
    NAMES
        .iter()
        .zip(d.iter())
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------- log-line capture

/// Marker of the target line. The writer stores ONLY it: `node_loop` on
/// `trace` is verbose, and only one event needs to be found.
const DUP_LINE: &str = "duplicate within the dedup window";

/// Accumulating writer: `tracing` calls it for every event, we keep
/// lines carrying the marker. Shared across the whole binary — the subscriber is installed once.
#[derive(Clone, Default)]
struct DupLines(Arc<Mutex<Vec<String>>>);

impl io::Write for DupLines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(buf).to_string();
        if line.contains(DUP_LINE) {
            self.0.lock().unwrap().push(line);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DupLines {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

static CAPTURE: OnceLock<DupLines> = OnceLock::new();

/// Install the subscriber once per binary and return the accumulator.
fn capture() -> DupLines {
    CAPTURE
        .get_or_init(|| {
            let sink = DupLines::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(sink.clone())
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            sink
        })
        .clone()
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

// -------------------------------------------------------------------- scene

/// Run `packets` through a real `node_loop` and return the delta of the four
/// counters.
///
/// **Panics** if the marker barrier was not reached: `node_loop` processes events
/// strictly one at a time, so the arrival of `PeerConnected` after the last packet
/// means all packets have been processed. Without the barrier, zeros must not be read.
async fn dedup_delta(packets: Vec<IncomingPacket>) -> Dups {
    let _ = capture();
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = TransportMode::On;
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = dups_of(&metrics.snapshot());

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "dedup-causes".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn(async move {
        node_loop(
            CountingTransport {
                rx: transport_rx,
                calls,
            },
            ctx,
        )
        .await
    });

    let from = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let fed = packets.len();
    for packet in packets {
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop is alive");
    }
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
        "the barrier marker did not arrive ({barrier:?}): the node did NOT finish processing {fed} packets"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let after = dups_of(&metrics.snapshot());
    let mut delta = [0u64; 4];
    for i in 0..4 {
        delta[i] = after[i] - before[i];
    }
    delta
}

async fn assert_only_dup(idx: usize, packets: Vec<IncomingPacket>) {
    let d = dedup_delta(packets).await;
    println!("{:>13}: {}", NAMES[idx], show(&d));
    assert_eq!(
        d,
        only(idx),
        "the duplicate counter `{}` must move by exactly 1, neighbors by 0; got {}",
        NAMES[idx],
        show(&d)
    );
}

// ------------------------------------------------------------- builders

/// A copy of the frame is THE SAME frame arriving a second time. The dedup key is
/// relay-invariant, so a copy through the loop is indistinguishable from a literal
/// repeat of the bytes, and the scene is honest.
fn announce_of(id: &PrivateIdentity, dest: &Destination) -> AnnouncePacket {
    let mut a = AnnouncePacket::build(id, dest, [3u8; 10], b"dedup-causes");
    a.hops = 1;
    a
}

fn data_of(dest_hash: [u8; min_identity::ADDRESS_LEN]) -> DataPacket {
    let mut d = DataPacket::new(dest_hash, vec![0x5A; 160], 0);
    d.hops = 1;
    d
}

fn path_request_of() -> PathRequest {
    PathRequest {
        target_hash: [0x51; min_identity::ADDRESS_LEN],
        tag: [0x52; 16],
        transport_id: None,
        hops: 1,
    }
}

fn link_request_of(dest_hash: [u8; min_identity::ADDRESS_LEN]) -> LinkRequest {
    LinkRequest {
        destination_hash: dest_hash,
        hops: 1,
        initiator_x25519_pub: [0x11; 32],
        initiator_ed25519_pub: [0x22; 32],
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: None,
        initiator_mlkem_ek: None,
    }
}

// --------------------------------------------------------------------- arms

/// Negative control 1: with no input none of the four moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_dedup_counter() {
    let d = dedup_delta(Vec::new()).await;
    println!("   nothing_fed: {}", show(&d));
    assert_eq!(
        d, [0; 4],
        "a node without input moved the counter — it counts background"
    );
}

/// Negative control 2, the main one: ONE copy of each type. All four
/// pass through the relay, nobody has a repeat — the counters must stand still.
/// Without this arm, the green arms below would equally turn green if the counter
/// counted "the packet passed through the branch" rather than "the packet was a repeat".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_copy_moves_no_dedup_counter() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let stranger = PrivateIdentity::generate();
    let s_dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();

    let d = dedup_delta(vec![
        IncomingPacket::Announce(announce_of(&id, &dest)),
        IncomingPacket::Data(data_of(s_dest.hash)),
        IncomingPacket::PathRequest(path_request_of()),
        IncomingPacket::LinkRequest(link_request_of(s_dest.hash)),
    ])
    .await;
    println!("   single_copy: {}", show(&d));
    assert_eq!(
        d, [0; 4],
        "a single copy moved the duplicate counter — the wrong event is being counted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_duplicate_is_counted() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let a = announce_of(&id, &dest);
    assert_only_dup(
        0,
        vec![
            IncomingPacket::Announce(a.clone()),
            IncomingPacket::Announce(a),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_duplicate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let d = data_of(dest.hash);
    assert_only_dup(
        1,
        vec![IncomingPacket::Data(d.clone()), IncomingPacket::Data(d)],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_duplicate_is_counted() {
    let pr = path_request_of();
    assert_only_dup(
        2,
        vec![
            IncomingPacket::PathRequest(pr.clone()),
            IncomingPacket::PathRequest(pr),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_request_duplicate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let lr = link_request_of(dest.hash);
    assert_only_dup(
        3,
        vec![
            IncomingPacket::LinkRequest(lr.clone()),
            IncomingPacket::LinkRequest(lr),
        ],
    )
    .await;
}

/// The `trace!` payload of `PathRequest` — the same one as before
/// unification: `target` and `tag`. From a damped frame these bytes cannot be
/// recovered from anywhere else, and repeats of `PathRequest` are a storm scenario, where
/// "one address many times" and "many addresses" are different diagnoses.
///
/// The scene is deliberately DOUBLE — a repeat of `PathRequest` and a repeat of `Data` in one
/// run: without a second type in the capture there would be nothing to compare against, and the arm
/// would turn green equally from "fields came back where they should" and from "fields are
/// stuck on everyone".
///
/// The arm asserts that it **executed the transition**: the counter delta is named, the lines
/// are in the capture, and both checks are read only together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_duplicate_trace_carries_target_and_tag() {
    let sink = capture();
    // The key is ITS OWN, not the shared `path_request_of()`: the capture is one per binary, and
    // a neighbouring arm with the same tag would give a second line with the same hex
    // (measured: 2 matches instead of 1). A unique key makes the line count
    // independent of what happens in neighbouring tests.
    let pr = PathRequest {
        target_hash: [0x71; min_identity::ADDRESS_LEN],
        tag: [0x72; 16],
        transport_id: None,
        hops: 1,
    };
    let target_hex = hex::encode(pr.target_hash);
    let tag_hex = hex::encode(pr.tag);
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let dat = data_of(dest.hash);

    let d = dedup_delta(vec![
        IncomingPacket::PathRequest(pr.clone()),
        IncomingPacket::PathRequest(pr),
        IncomingPacket::Data(dat.clone()),
        IncomingPacket::Data(dat),
    ])
    .await;
    assert_eq!(
        d,
        [0, 1, 1, 0],
        "the arm did not reach both duplicate branches: {}",
        show(&d)
    );

    let lines = sink.0.lock().unwrap().clone();
    let with_key: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains(&target_hex) && l.contains(&tag_hex))
        .collect();
    let without_key: Vec<&String> = lines.iter().filter(|l| !l.contains("target=")).collect();
    let stray: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("target=") && !l.contains("path_request"))
        .collect();
    println!(
        "перехвачено {} строк: с ключом {}, без ключа {}, чужих с ключом {}",
        lines.len(),
        with_key.len(),
        without_key.len(),
        stray.len()
    );

    assert_eq!(
        with_key.len(),
        1,
        "exactly one line must carry target and tag; got {} of {}",
        with_key.len(),
        lines.len()
    );
    assert!(
        with_key[0].contains("path_request"),
        "fields hang on the wrong type: {}",
        with_key[0]
    );
    assert!(
        !without_key.is_empty(),
        "there is not a single line WITHOUT a key in the capture — nothing to compare with, the discriminator is empty"
    );
    assert!(
        stray.is_empty(),
        "a key reached a type that does not have it: {stray:?}"
    );
}
