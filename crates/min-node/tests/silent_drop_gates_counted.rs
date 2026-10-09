// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED` — acceptance of the observability of four
//! silent gates.
//!
//! Four gates dropped a foreign frame without a counter, two of them without a single
//! log line, so "the frame died at gate X" was indistinguishable from "there was no frame
//! at all". Here each gate has its own arm, and each arm ASSERTS that it
//! went through its gate: the counter before/after, the delta named as a number. Green without
//! movement of the counter does not count as acceptance — that is precisely why all asserts
//! rest on deltas, not on "did not crash".
//!
//! Gates and the entry that reaches them:
//!
//! | gate | entry |
//! |---|---|
//! | `handlers.rs` address gate | `Data` to a FOREIGN destination |
//! | `handlers.rs` no live link | `Data` to an unknown `link_id` |
//! | `pq_link.rs` guard rejected | the same pre-Link fragment twice (dedup) |
//! | `relay.rs` `hops >= MAX_HOPS` | `Data` with an exhausted hop counter |
//!
//! **Negative control — the `nothing_fed` arm:** the node comes up and is
//! silenced without receiving a single packet. All four counters must
//! stay at zero. Without it a nonzero delta in the other arms could
//! mean the node's background noise, not a gate passed.
//!
//! **Hops are hardcoded as a literal (`128`), not via `relay::MAX_HOPS`** — deliberately.
//! Binding by a constant's name would follow its value and would not turn red on a change
//! of threshold; the literal is a tripwire: if `MAX_HOPS` is raised, the arm
//! stops reaching the gate, which shows as a zero delta.

// The stand prints the captured numbers: they are the content of the acceptance, to be read
// by eye in the log. The library ban on printing does not apply here.
#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::DataPacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// All four counters in one tuple — so that each arm prints not only
/// its own gate but the other three too: this shows the entry reached exactly
/// where the arm claims.
#[derive(Debug, PartialEq, Eq)]
struct Gates {
    not_our_dest: u64,
    no_live_link: u64,
    preauth_guard: u64,
    relay_hop_limit: u64,
}

impl Gates {
    fn of(s: &MetricsSnapshot) -> Self {
        Self {
            not_our_dest: s.data_dropped_not_our_dest,
            no_live_link: s.link_data_dropped_no_session,
            preauth_guard: s.preauth_fragment_dropped_guard,
            relay_hop_limit: s.relay_hop_limit_data,
        }
    }

    fn delta(after: &Self, before: &Self) -> Self {
        Self {
            not_our_dest: after.not_our_dest - before.not_our_dest,
            no_live_link: after.no_live_link - before.no_live_link,
            preauth_guard: after.preauth_guard - before.preauth_guard,
            relay_hop_limit: after.relay_hop_limit - before.relay_hop_limit,
        }
    }

    const fn zero() -> Self {
        Self {
            not_our_dest: 0,
            no_live_link: 0,
            preauth_guard: 0,
            relay_hop_limit: 0,
        }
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

// ------------------------------------------------------------------- scene

/// Run `packets` through a real `node_loop` and return the counter delta.
///
/// **Panics** if the marker barrier did not arrive: `node_loop` processes events
/// strictly one at a time, so the arrival of `PeerConnected` after the last packet
/// means that all packets were processed. Without the barrier a zero in the delta would
/// mean "the instrument did not execute", and it could not be read.
async fn gate_delta(mode: TransportMode, packets: Vec<IncomingPacket>) -> Gates {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    // Our own announce must not tick during the run window: it moves none of
    // our counters, but it occupies the node's queue.
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = Gates::of(&metrics.snapshot());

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
        identity_name: "silent-drops".to_string(),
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

    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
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
        "the barrier marker did not arrive ({barrier:?}): the node did NOT finish processing {fed} packets, \
         so the counter delta must not be read"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    Gates::delta(&Gates::of(&metrics.snapshot()), &before)
}

/// Data to a foreign destination: the receiver's address gate.
fn data_to_stranger(hops: u8) -> IncomingPacket {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut pkt = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    pkt.hops = hops;
    IncomingPacket::Data(pkt)
}

/// Data to a `link_id` we do not have. `context = 0` deliberately: neither a ratchet nor
/// a resource context, otherwise the packet would go down another branch of the dispatcher
/// and would not reach the "no live link" gate.
fn data_to_unknown_link() -> IncomingPacket {
    IncomingPacket::Data(DataPacket::new_for_link([0x7C; 16], vec![0x5A; 160], 0))
}

/// One self-contained pre-Link fragment: `[hs_id:16][seq:2 BE][total:2 BE]`
/// + payload. Bytes as integer literals, not a string.
///
/// `total = 1` ⇒ the first intake assembles in full and puts `hs_id` into the
/// guard's dedup window; the payload is certainly not an LR or an LP, so it does not
/// proceed further through the handshake. **The second identical fragment is rejected by
/// the guard** —
/// this is the entry into the gate.
fn preauth_fragment() -> IncomingPacket {
    let mut frag = Vec::with_capacity(52);
    frag.extend_from_slice(&[0xA7; 16]);
    frag.extend_from_slice(&[0x00, 0x00]);
    frag.extend_from_slice(&[0x00, 0x01]);
    frag.extend_from_slice(&[0x5A; 32]);
    IncomingPacket::PreauthFragment(frag)
}

// -------------------------------------------------------------------- arms

/// Negative control: the node received nothing ⇒ all counters are zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_gate() {
    let d = gate_delta(TransportMode::Off, Vec::new()).await;
    println!("nothing_fed: {d:?}");
    assert_eq!(
        d,
        Gates::zero(),
        "a node without a single packet moved the counter — so it counts background, not the gate"
    );
}

/// Gate of `handlers.rs`: the packet is addressed to a destination that is not ours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_gate_is_counted() {
    let d = gate_delta(TransportMode::Off, vec![data_to_stranger(0)]).await;
    println!("address_gate: {d:?}");
    assert_eq!(
        d.not_our_dest, 1,
        "the address gate did not move its own counter"
    );
    assert_eq!(
        (d.no_live_link, d.preauth_guard, d.relay_hop_limit),
        (0, 0, 0),
        "the input reached more than its own gate — the delta attribution is wrong"
    );
}

/// Gate of `handlers.rs`: Link data without a live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_live_link_gate_is_counted() {
    let d = gate_delta(TransportMode::Off, vec![data_to_unknown_link()]).await;
    println!("no_live_link_gate: {d:?}");
    assert_eq!(
        d.no_live_link, 1,
        "the no-live-link gate did not move the counter"
    );
    assert_eq!(
        (d.not_our_dest, d.preauth_guard, d.relay_hop_limit),
        (0, 0, 0),
        "the input reached more than its own gate — the delta attribution is wrong"
    );
}

/// Gate of `pq_link.rs`: the DoS guard rejected a fragment.
///
/// Two identical fragments, not five different ones: the per-source cap is a number, and
/// an arm built on it would follow the constant's value. Dedup does not depend on
/// numbers at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preauth_guard_rejection_is_counted() {
    let d = gate_delta(
        TransportMode::Off,
        vec![preauth_fragment(), preauth_fragment()],
    )
    .await;
    println!("preauth_guard: {d:?}");
    assert_eq!(
        d.preauth_guard, 1,
        "the first fragment must pass, the second must be rejected by dedup; \
         the counter did not move"
    );
    assert_eq!(
        (d.not_our_dest, d.no_live_link, d.relay_hop_limit),
        (0, 0, 0),
        "the input reached more than its own gate — the delta attribution is wrong"
    );
}

/// Gate of `relay.rs`: `hops >= MAX_HOPS`, the relay did not happen.
///
/// The same packet also passes the receiver's address gate — it is indeed not ours —
/// so the delta is named as a pair, not as a single number: the count adds up without a
/// remainder. The arm requires `transport.mode = On`: with `Off` the relay is not called
/// at all, and that is the neighbouring control below.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_hop_limit_is_counted() {
    let d = gate_delta(TransportMode::On, vec![data_to_stranger(128)]).await;
    println!("relay_hop_limit (mode=On): {d:?}");
    assert_eq!(
        d.relay_hop_limit, 1,
        "the relay hop gate did not move the counter"
    );
    assert_eq!(
        d.not_our_dest, 1,
        "the same packet must also be dropped at the address gate — the count must add up exactly"
    );
    assert_eq!((d.no_live_link, d.preauth_guard), (0, 0));

    // Counterfactual: the same packet with the relay turned off. The relay gate is not
    // executed at all, the address gate is still executed. This is what distinguishes
    // "the counter counts the hop gate" from "the counter counts every Data packet".
    let off = gate_delta(TransportMode::Off, vec![data_to_stranger(128)]).await;
    println!("relay_hop_limit (mode=Off, counterfactual): {off:?}");
    assert_eq!(
        (off.relay_hop_limit, off.not_our_dest),
        (0, 1),
        "with the relay disabled the hop gate does not run, the address gate does"
    );
}
