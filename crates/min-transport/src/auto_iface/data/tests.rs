// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;

use super::*;
// The TX wrapper in production is made by `AutoInterfaceHandle` (once per broadcast),
// not by `send_to`, so here it is needed only by the test.
use crate::ifac::apply_outbound;

/// `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`: the ephemeral port is no longer
/// shared with anyone. The discriminator is `EADDRINUSE` on the second bind of THE SAME
/// port: while reuse was set unconditionally, the second bind went through, and the kernel
/// split datagrams between two sockets (measurement: 105/95 out of 200).
#[tokio::test]
async fn ephemeral_data_port_is_not_shared() {
    let a = build_data_socket(0).expect("bind A");
    let port = a.local_addr().expect("local_addr").port();
    // Execution evidence: the port is really assigned by the kernel, i.e.
    // the arm checks the ephemeral branch, not "did not crash" on zero.
    assert_ne!(port, 0, "the kernel must have assigned a port");

    let stolen = build_data_socket(port);
    let err = match stolen {
        Ok(_) => panic!("a second bind to ephemeral port {port} must be rejected"),
        Err(e) => e,
    };
    assert_eq!(
        err.kind(),
        io::ErrorKind::AddrInUse,
        "expected EADDRINUSE, got {err:?}"
    );
}

/// Positive control: on an EXPLICIT port reuse remained — two Min on one
/// machine must coexist (the `build_data_socket` doc block). Without this arm the cure
/// above cannot be distinguished from "reuse was removed everywhere".
#[tokio::test]
async fn explicit_data_port_stays_shareable() {
    // A free port is obtained with an ephemeral socket and released; the race with
    // neighbours is closed by retrying, not by hope.
    for attempt in 0..8 {
        let probe = build_data_socket(0).expect("probe bind");
        let port = probe.local_addr().expect("local_addr").port();
        drop(probe);
        let Ok(first) = build_data_socket(port) else {
            continue;
        };
        let second = build_data_socket(port);
        assert!(
            second.is_ok(),
            "an explicit port must stay shareable (attempt {attempt}): {:?}",
            second.err()
        );
        drop(first);
        return;
    }
    panic!("no free explicit port found in 8 attempts");
}

#[tokio::test]
async fn data_socket_binds_and_roundtrips_over_loopback() {
    let sock_a = build_data_socket(0).expect("bind A");
    let sock_b = build_data_socket(0).expect("bind B");
    let port_b = sock_b.local_addr().unwrap().port();

    let loopback = "::1".parse::<Ipv6Addr>().unwrap();
    send_to(&sock_a, loopback, 0, port_b, b"hello-min")
        .await
        .expect("send");

    let mut buf = [0u8; 64];
    let (n, src) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sock_b.recv_from(&mut buf),
    )
    .await
    .expect("recv timeout")
    .expect("recv error");

    assert_eq!(&buf[..n], b"hello-min");
    let SocketAddr::V6(v6) = src else {
        panic!("expected v6 src")
    };
    assert_eq!(*v6.ip(), loopback);
}

/// An IFAC segment with the given network name (the same kind as in `tests/ifac_e2e.rs`).
fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// The live peer table of the scene: loopback with `scope_id = 0`.
///
/// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` put the gate "the source must be a
/// known peer", while both sides of the scenes here sit on `::1` with
/// `scope_id = 0` — exactly what `send_to` puts here. Without this line
/// every scene of the file would measure the new gate instead of its own mechanism.
fn loopback_peers() -> super::super::LivePeers {
    let mut map = std::collections::HashMap::new();
    map.insert("::1".parse::<Ipv6Addr>().unwrap(), 0u32);
    Arc::new(tokio::sync::RwLock::new(map))
}

/// One send of an announce over REAL UDP via loopback: `send_to` from
/// one side, `recv_loop` on the other. `true` — the packet got up as
/// `Announce`.
///
/// `recv_loop` cuts its own echo by the sender's address, and both sides here
/// are on `::1`, so the "own" address in watch is necessarily a foreign `fe80::dead`.
async fn delivered_over_udp(tx_ifac: Option<IfacContext>, rx_ifac: Option<IfacContext>) -> bool {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    delivered_over_udp_raw(tx_ifac, rx_ifac, raw).await
}

/// The same, but the frame is set by the caller. Needed where the scene must be
/// REPRODUCIBLE: a random announce on a rare outcome is indistinguishable from
/// "not dropped" (`IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES`).
async fn delivered_over_udp_raw(
    tx_ifac: Option<IfacContext>,
    rx_ifac: Option<IfacContext>,
    raw: Vec<u8>,
) -> bool {
    delivered_over_udp_with_peers(tx_ifac, rx_ifac, raw, loopback_peers()).await
}

/// The same, but the live peer table is set by the caller — this is what distinguishes the
/// arms of `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`.
async fn delivered_over_udp_with_peers(
    tx_ifac: Option<IfacContext>,
    rx_ifac: Option<IfacContext>,
    raw: Vec<u8>,
    peers: super::super::LivePeers,
) -> bool {
    delivered_and_confirmed(tx_ifac, rx_ifac, raw, peers)
        .await
        .0
}

/// The same scene, plus what the loop reported on `confirmations`
/// (`TASK-204`) — read only after the delivery window, so a report that
/// comes with the frame is not missed.
async fn delivered_and_confirmed(
    tx_ifac: Option<IfacContext>,
    rx_ifac: Option<IfacContext>,
    raw: Vec<u8>,
    peers: super::super::LivePeers,
) -> (bool, Option<(Ipv6Addr, u32)>) {
    let sender = build_data_socket(0).expect("bind sender");
    let listener = Arc::new(build_data_socket(0).expect("bind listener"));
    let listener_port = listener.local_addr().unwrap().port();

    let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
    let (packets_tx, mut packets_rx) = mpsc::channel(4);
    let (confirm_tx, mut confirm_rx) = mpsc::channel(4);
    let task = tokio::spawn(recv_loop(
        listener,
        vec![addr_rx],
        peers,
        rx_ifac,
        IfacVerifyBudget::default(),
        packets_tx,
        Arc::new(DataDropCounts::default()),
        confirm_tx,
    ));

    // The wrapper — in the same place where `AutoInterfaceHandle` makes it: before `send_to`.
    let framed = apply_outbound(tx_ifac.as_ref(), &raw).expect("frame fits IFAC");
    let loopback = "::1".parse::<Ipv6Addr>().unwrap();
    send_to(&sender, loopback, 0, listener_port, &framed)
        .await
        .expect("send");

    // Loopback delivery is sub-millisecond and lossless. We take the same
    // window as verified on the TCP matrix (`tests/ifac_e2e.rs:47`): for
    // delivered cases it costs nothing (return on the first packet), while
    // it separates drops from "the machine under load was too slow".
    const DELIVERY_WINDOW: Duration = Duration::from_millis(1500);
    let outcome = tokio::time::timeout(DELIVERY_WINDOW, packets_rx.recv()).await;
    task.abort();
    let delivered = matches!(outcome, Ok(Some((_, _, IncomingPacket::Announce(_)))));
    (delivered, confirm_rx.try_recv().ok())
}

/// `TASK-204` on a real socket: a frame the gates accept confirms its
/// sender to the supervisor; a frame the source gate refuses confirms
/// nothing. Same bytes and sockets in both arms, only the peer table
/// differs — and the accepting arm must also have delivered, so the
/// missing report in the refusing arm is about the gate, not the bench.
#[tokio::test]
async fn only_an_accepted_frame_confirms_its_sender() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"confirm").to_bytes();
    let loopback: Ipv6Addr = "::1".parse().unwrap();

    let (delivered, confirmed) =
        delivered_and_confirmed(None, None, raw.clone(), loopback_peers()).await;
    assert!(
        delivered,
        "control: the frame from a known peer is delivered"
    );
    assert_eq!(confirmed, Some((loopback, 0)), "and confirms its sender");

    let empty = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
    let (delivered, confirmed) = delivered_and_confirmed(None, None, raw, empty).await;
    assert!(!delivered, "an unknown source is refused");
    assert_eq!(confirmed, None, "and a refused frame confirms nothing");
}

/// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` on a real socket.
///
/// Three arms on ONE scene, the discriminator is only the contents of the peer table:
/// bytes, sockets, the source address and IFAC are the same for all three.
/// · empty → the frame does not arrive (reference: `AutoInterface.py:592-594`);
/// · a source with a DIFFERENT scope → also does not arrive (the same address from
///   another interface is not that neighbour);
/// · a source with the same scope → arrives, and this is the positive control:
///   without it "did not arrive" would be indistinguishable from a broken testbed.
#[tokio::test]
async fn the_data_plane_takes_frames_only_from_a_discovered_peer() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"src-gate").to_bytes();

    let empty: super::super::LivePeers =
        Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
    assert!(
        !delivered_over_udp_with_peers(None, None, raw.clone(), empty).await,
        "the source is not in the peer table — the frame must be dropped before the routing layer"
    );

    let wrong_scope: super::super::LivePeers = {
        let mut map = std::collections::HashMap::new();
        map.insert("::1".parse::<Ipv6Addr>().unwrap(), 42u32);
        Arc::new(tokio::sync::RwLock::new(map))
    };
    assert!(
        !delivered_over_udp_with_peers(None, None, raw.clone(), wrong_scope).await,
        "same address with another scope — not the same neighbour"
    );

    assert!(
        delivered_over_udp_with_peers(None, None, raw, loopback_peers()).await,
        "POSITIVE CONTROL: a known peer with the same scope must get through, \
             otherwise the two arms above prove nothing"
    );
}

/// The full enumeration of gate decisions, including the half that the
/// loopback testbed cannot present.
///
/// Execution evidence — the counter of examined cases: the scene must
/// go through all its cases, otherwise "none failed" would read as
/// "all were checked".
#[test]
fn the_source_gate_names_a_cause_for_every_kind_of_stranger() {
    let ll: Ipv6Addr = "fe80::1".parse().unwrap();
    let loopback: Ipv6Addr = "::1".parse().unwrap();
    let routable: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let ula: Ipv6Addr = "fd00::1".parse().unwrap();

    let scene: [(Ipv6Addr, u32, Option<u32>, Option<DataDrop>); 7] = [
        // Address form — `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`. Both arms
        // are refused EVEN when in the table: the form is checked first.
        (routable, 0, Some(0), Some(DataDrop::ForeignSource)),
        (ula, 3, Some(3), Some(DataDrop::ForeignSource)),
        // Membership — `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`.
        (ll, 3, None, Some(DataDrop::UnknownSource)),
        (loopback, 0, None, Some(DataDrop::UnknownSource)),
        // Scope: the address is known, the interface is different.
        (ll, 4, Some(3), Some(DataDrop::UnknownSource)),
        // Only these two are accepted.
        (ll, 3, Some(3), None),
        (loopback, 0, Some(0), None),
    ];

    let mut examined = 0usize;
    for (addr, scope_id, known, expected) in scene {
        assert_eq!(
            source_verdict(addr, scope_id, known),
            expected,
            "source {addr} scope={scope_id} known={known:?}"
        );
        examined += 1;
    }
    assert_eq!(examined, scene.len(), "all scene cases were enumerated");
    assert_eq!(
        scene.iter().filter(|(.., v)| v.is_none()).count(),
        2,
        "exactly two accepting cases — if there are more, the gate has weakened"
    );
}

/// The seed at which a frame from a neighbour WITH a segment is masked into a
/// STRUCTURALLY VALID `Announce` on a receiver WITHOUT a segment.
///
/// Found by enumeration (`search_a_seed_that_masks_into_an_announce` below):
/// 15300 seeds were examined, 937 of them gave a masked `flags` byte of
/// "Announce+Single", and exactly one passed `AnnouncePacket::from_bytes`
/// in full. TASK-625 changed the HEADER_2 layout (no `transport_id`), and the
/// search, re-run 2026-11-29, examined 3051 seeds, 213 of them
/// "Announce+Single", the first to parse giving flags `0x91`.
/// The value itself is not baked into the name — the name outlives the value.
const ANNOUNCE_MASK_SEED: u64 = 3_050;

/// A neighbour's frame, FULLY determined by the seed. Nothing random remains in the chain:
/// the identity is derived from the seed, `AnnouncePacket::build`
/// is deterministic with fixed `random_hash`/`app_data`,
/// the Ed25519 signature is deterministic, and `derive_ifac_key` is as well.
fn seeded_announce_raw(seed: u64) -> Vec<u8> {
    let mut secret = [0u8; 64];
    let mut enc = Vec::from(&b"min-ifac-search-enc"[..]);
    enc.extend_from_slice(&seed.to_le_bytes());
    let mut sig = Vec::from(&b"min-ifac-search-sig"[..]);
    sig.extend_from_slice(&seed.to_le_bytes());
    secret[..32].copy_from_slice(&min_identity::full_hash(&enc));
    secret[32..].copy_from_slice(&min_identity::full_hash(&sig));

    let id = PrivateIdentity::from_private_bytes(&secret);
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes()
}

/// TASK-687: a wrapped frame always carries bit 7, which is also a reserved
/// `htype`, so the parser refuses it whatever the rest says. The structure the
/// seed is chosen for is read with that bit cleared.
fn without_wrapped_bit(framed: &[u8]) -> Vec<u8> {
    let mut unmarked = framed.to_vec();
    unmarked[0] &= !crate::ifac::IFAC_WRAPPED_BIT;
    unmarked
}

/// What [`ANNOUNCE_MASK_SEED`] was found by. Not a check — an instrument: it is kept
/// next to the constant, so that it can be re-found after any change
/// to the announce format or the IFAC wrapper (then the former seed will stop
/// giving an `Announce`, and `a_constructed_frame_...` above will see it).
// Printing here is the PURPOSE of this function (the search hands the seed to a human), and
// not a debug trace. The rule "only tracing in the library"
// (the workspace lint print_stdout) does not apply to it, so it is lifted by address.
#[allow(clippy::print_stdout)]
#[test]
#[ignore = "search, not a check: prints a seed for ANNOUNCE_MASK_SEED"]
fn search_a_seed_that_masks_into_an_announce() {
    const BUDGET: u64 = 200_000;
    let theirs = seg("alpha");
    let mut flags_hit = 0u64;
    let mut any_parse = 0u64;
    for seed in 0..BUDGET {
        let framed = apply_outbound(Some(&theirs), &seeded_announce_raw(seed))
            .expect("frame fits IFAC")
            .into_owned();
        let f = framed[0];
        // The counter of examined items by the INTERMEDIATE step: how many frames
        // gave the flags byte "Announce+Single". Zero here would mean that
        // the search is looking for the wrong thing, not that the sought one is absent.
        if f != 0xFF && (f & 0b11) == 0b01 && ((f >> 2) & 0b11) == 0b00 {
            flags_hit += 1;
        }
        // The same question claim 1 of the acceptance asks: the IFAC gate in
        // `try_parse_packet` now refuses every foreign frame, so the search asks
        // the parser below it.
        if min_packet::AnnouncePacket::from_bytes(&without_wrapped_bit(&framed)).is_ok() {
            println!("FOUND: seed = {seed}, flags = 0x{f:02x}");
            println!("seeds examined: {}", seed + 1);
            println!("of which flags Announce+Single: {flags_hit}");
            return;
        }
        match try_parse_packet(&framed) {
            Some(IncomingPacket::Announce(_)) => {
                println!("FOUND: seed = {seed}, flags = 0x{f:02x}");
                println!("seeds examined: {}", seed + 1);
                println!("of which flags Announce+Single: {flags_hit}");
                println!("of which parsed as anything: {any_parse}");
                return;
            }
            Some(_) => any_parse += 1,
            None => {}
        }
    }
    panic!(
        "no Announce in {BUDGET} seeds: flags hits {flags_hit}, \
             parses {any_parse}"
    );
}

/// The premise of [`ANNOUNCE_MASK_SEED`]: the seed determines something at all, and
/// determines it unambiguously. Without this pair the found seed would not be a
/// constant, but a coincidence of one run.
#[test]
fn the_seeded_frame_is_byte_stable() {
    for seed in [0u64, 1, ANNOUNCE_MASK_SEED] {
        assert_eq!(
            seeded_announce_raw(seed),
            seeded_announce_raw(seed),
            "seed {seed} produced two different frames — the constant means nothing"
        );
    }
    assert_ne!(
        seeded_announce_raw(0),
        seeded_announce_raw(1),
        "different seeds produced one frame — the seed has no effect"
    );
}

/// `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`, acceptance on the UDP plane.
/// A receiver WITHOUT a segment REJECTS a foreign frame. The arm is the same one that
/// guarded the absence of the gate, with the same built frame: the scene is
/// deterministic, so the outcome is read without frequencies.
///
/// Three claims, and each distinguishes its own diagnosis:
/// 1. the seed has not gone stale — the frame is still a STRUCTURALLY valid `Announce`
///    (`AnnouncePacket::from_bytes` passes the gate, which stands higher, in
///    `try_parse_packet`); red here = the format changed, NOT "the gate".
///    TASK-687: bit 7 is also a reserved `htype`, so the parser itself now
///    refuses the frame; the structure is checked with that bit cleared;
/// 2. `try_parse_packet` no longer returns it;
/// 3. over real UDP it no longer arrives — the positive control with the same bytes and
///    the same sockets, but without the wrapper, is the control.
#[tokio::test]
async fn a_constructed_frame_no_longer_crosses_into_a_receiver_without_a_segment() {
    let raw = seeded_announce_raw(ANNOUNCE_MASK_SEED);
    let framed = apply_outbound(Some(&seg("alpha")), &raw)
        .expect("frame fits IFAC")
        .into_owned();

    assert!(
        min_packet::AnnouncePacket::from_bytes(&without_wrapped_bit(&framed)).is_ok(),
        "seed {ANNOUNCE_MASK_SEED} no longer yields a structurally valid \
             Announce — re-find it with `search_a_seed_that_masks_into_an_announce`; \
             this is NOT about the gate"
    );
    assert!(
        min_packet::AnnouncePacket::from_bytes(&framed).is_err(),
        "the parser reads the reserved htype of a wrapped frame again (TASK-687)"
    );
    assert!(
        crate::ifac::has_ifac_wrapped_bit(&framed),
        "the wrapped frame lost its IFAC wrapper bit — the gate has nothing to act on"
    );
    assert!(
        try_parse_packet(&apply_inbound(None, framed).expect("without a segment — as is"))
            .is_none(),
        "the foreign frame is still parsed by the receiver WITHOUT a segment"
    );

    assert!(
        !delivered_over_udp_raw(Some(seg("alpha")), None, raw.clone()).await,
        "the foreign frame still reaches the upper layer over UDP"
    );
    // POSITIVE CONTROL: the same bytes, the same sockets, the same `recv_loop`,
    // the difference is exactly one — no wrapper. Without it "did not arrive" would be
    // indistinguishable from a broken pipeline.
    assert!(
        delivered_over_udp_raw(None, None, raw).await,
        "INSTRUMENT BROKEN: the unwrapped frame does not get through either — the previous \
             assertion must not be read"
    );
}

/// `IFACE-AUTO-LIMITS` item 1 on the data plane of AutoInterface: the same matrix
/// of segment membership as for TCP (`tests/ifac_e2e.rs`), but over real
/// UDP. A mixed mode MUST NOT deliver — otherwise IFAC on Wi-Fi separates nothing;
/// an identical one — MUST.
#[tokio::test]
async fn udp_data_plane_delivers_only_inside_one_ifac_segment() {
    assert!(
        delivered_over_udp(None, None).await,
        "none↔none: the default must stay wire-compatible"
    );
    assert!(
        delivered_over_udp(Some(seg("alpha")), Some(seg("alpha"))).await,
        "an identical segment must deliver"
    );
    assert!(
        !delivered_over_udp(Some(seg("alpha")), Some(seg("beta"))).await,
        "different segments: the token will not match — drop"
    );
    assert!(
        !delivered_over_udp(None, Some(seg("alpha"))).await,
        "node without IFAC on an IFAC receiver: no 0x80 flag — drop"
    );
    // The fifth claim went through two rounds. Initially here stood
    // `!delivered` with the explanation "wrapped bytes will not parse" —
    // the explanation was false (there was no gate, and the frame died only because
    // the masked `flags` USUALLY did not parse: 6.93% did parse),
    // and the claim was a flake of 1 in 2500. A measurement uncovered this, the claim
    // was flipped to `delivered` with a BUILT frame. Now the gate exists
    // (`IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`), and the sign is back — but now
    // with a real mechanism behind it, not a guess. Deterministic:
    // the scene is built, not played out.
    assert!(
        !delivered_over_udp_raw(
            Some(seg("alpha")),
            None,
            seeded_announce_raw(ANNOUNCE_MASK_SEED)
        )
        .await,
        "a node WITHOUT a segment again accepts a neighbour's frame WITH a segment: the gate \
             IFAC wrapper bit stopped working on the UDP plane"
    );
}

/// `IFAC-DROP-SILENT`. A one-shot warning consists of TWO
/// claims — "said it on the first" and "stayed silent on the second" — and the second turns
/// green by itself if measured by the growth of the counter: it grows in both
/// cases. Here the `Some`s of the decision are counted, so "speaks every time" is
/// distinguishable from "said it once".
#[test]
fn the_diagnosis_speaks_once_and_then_keeps_counting_silently() {
    let counts = DataDropCounts::default();

    assert!(
        counts.diagnose(DataDrop::IfacMismatch, true).is_some(),
        "the first case must be reported aloud"
    );
    for i in 2..=5 {
        assert!(
            counts.diagnose(DataDrop::IfacMismatch, true).is_none(),
            "case {i} must stay silent — otherwise the log gets noisy and it gets turned off"
        );
    }

    assert_eq!(counts.count(DataDrop::IfacMismatch), 5, "five occurred");
    assert_eq!(counts.spoken(DataDrop::IfacMismatch), 1, "reported once");

    // The causes are independent: its own first — its own warning.
    assert_eq!(counts.spoken(DataDrop::Unparseable), 0);
    assert!(counts.diagnose(DataDrop::Unparseable, true).is_some());
    assert_eq!(counts.spoken(DataDrop::Unparseable), 1);
    assert_eq!(
        counts.count(DataDrop::IfacMismatch),
        5,
        "a foreign cause must not touch this counter"
    );
}

/// The diagnosis for `Unparseable` is OPPOSITE depending on whether we have a
/// segment: with a segment it is corruption, without a segment — almost certainly
/// the neighbour has a segment. An identical text would lead a person astray.
#[test]
fn an_unparseable_frame_is_diagnosed_by_whether_we_have_a_segment() {
    let with = DataDropCounts::default();
    let without = DataDropCounts::default();

    let a = with
        .diagnose(DataDrop::Unparseable, true)
        .expect("reported");
    let b = without
        .diagnose(DataDrop::Unparseable, false)
        .expect("reported");

    assert_ne!(a, b, "diagnoses must differ");
    assert!(a.contains("corruption"), "with segment: {a}");
    assert!(b.contains("NEIGHBOUR"), "without segment: {b}");
}

/// A literal tripwire on the text that the PRODUCTION NODE tells the operator.
///
/// `IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES`: the phrase "none of its messages will
/// get through" was measured and found false — 1732 frames out of 25000
/// (6.93%) parse as a valid packet and go UP, and with
/// `transport.mode = on` the node relays some of them further into its own network
/// (155 actual `broadcast_except` out of 715 parsed).
///
/// The check runs on the LITERAL, not on the name of a constant: a test that
/// follows the value does not turn red when the value changes, and so guards
/// nothing.
#[test]
fn the_operator_is_not_told_that_nothing_gets_through() {
    let counts = DataDropCounts::default();
    let text = counts
        .diagnose(DataDrop::Unparseable, false)
        .expect("the first case must be reported aloud");

    assert!(
        !text.contains("none of them will arrive"),
        "the node promises the operator a complete cut-off that has NOT been MEASURED: \
             about one foreign frame in 128 goes up \
             as a preauth fragment (`ifac_foreign_frame_gate.rs`): {text}"
    );
    assert!(
        text.contains("UNDERCOUNTED"),
        "the text must name the consequence — that this counter is incomplete: {text}"
    );
    assert!(
        text.contains("one frame in 128"),
        "the text must name the SIZE of the remainder: without it «UNDERCOUNTED» does not \
             tell the current fraction of a percent from the former 6.93%: {text}"
    );
}

/// How long to wait for the loop to count the frames. One and a half seconds for units of
/// frames over loopback — with a margin; the expiry of the deadline means
/// a broken instrument, not a slow machine, and is treated exactly so.
const COUNT_DEADLINE: Duration = Duration::from_millis(1500);

/// One announce from a node with a `tx_ifac` segment, already in the form in which
/// it goes onto the wire. Each call is a new identity, so the bytes too
/// are different each time.
fn wrapped_announce(tx_ifac: Option<&IfacContext>) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(tx_ifac, &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

/// What the receiver with a `rx_ifac` segment will do with the frame: `Some` — the frame
/// goes up as a packet, `None` — it is counted as a drop. The same
/// pipeline as in [`recv_loop`], only without the network.
fn receiver_outcome(rx_ifac: Option<&IfacContext>, framed: &[u8]) -> Option<IncomingPacket> {
    apply_inbound(rx_ifac, framed.to_vec()).and_then(|raw| try_parse_packet(&raw))
}

/// How many times to rebuild the frame until the receiver starts dropping it.
/// After the IFAC wrapper bit gate, a receiver without a segment parses 1 frame
/// out of 128 ⇒ 64 in a row parsed — that is 128^-64: exhausting the budget
/// means a broken premise, not bad luck.
const DROP_SCENE_ATTEMPTS: u32 = 64;

/// A frame that the receiver with `rx_ifac` is GUARANTEED to drop, and the number of
/// attempts spent searching for it.
///
/// `DATA-TEST-SOCKETS-SHARE-A-PORT`: a frame built at random does not guarantee this,
/// and the defect was exactly here — not in the sockets and not in the loop.
/// Previously the IFAC wrapper masked the `flags` byte (`ifac.rs`), the receiver WITHOUT
/// its own segment handed the frame to the parser as is, and 6.9% of frames went
/// UP, without landing in the drop counter. After the gate
/// `ifac::has_ifac_wrapped_bit` only 1 frame in 128 goes that way (the one
/// whose masked first byte matched `PREAUTH_FRAG_MARKER`) —
/// so rebuilding the scene is still needed, it just triggers less often.
fn droppable_frame(tx_ifac: Option<&IfacContext>, rx_ifac: Option<&IfacContext>) -> (Vec<u8>, u32) {
    for attempt in 1..=DROP_SCENE_ATTEMPTS {
        let framed = wrapped_announce(tx_ifac);
        if receiver_outcome(rx_ifac, &framed).is_none() {
            return (framed, attempt);
        }
    }
    panic!(
        "the scene did not build in {DROP_SCENE_ATTEMPTS} attempts: the premise about the frame \
             is wrong, and no numbers after this may be read"
    );
}

/// Acceptance of `DATA-TEST-SOCKETS-SHARE-A-PORT`. Both halves with a counter of
/// examined items: a green arm must assert that it EXECUTED
/// the transition, not that it did not crash.
///
/// First: everything that [`droppable_frame`] yields is dropped by the receiver —
/// otherwise the frame count would come out zero, as it did.
/// Second: the rejection branch is REACHABLE. Waiting for it to fall out is no longer allowed:
/// after the IFAC wrapper bit gate a receiver without a segment parses 1 foreign
/// frame out of 128, and over 200 scenes zero rejections fall out already with
/// a probability of 21% — green on such an arm would mean "not visible", rather than
/// "nothing was to be rejected". Therefore the frame that the receiver WILL parse
/// is now built, not drawn at random.
#[test]
fn the_drop_scene_refuses_a_frame_the_receiver_would_parse() {
    const SCENES: u32 = 200;
    let theirs = seg("alpha");

    for _ in 0..SCENES {
        let (framed, _) = droppable_frame(Some(&theirs), None);
        assert!(
            receiver_outcome(None, &framed).is_none(),
            "the scene produced a frame the receiver will parse: it will go up \
                 as a packet, and the drop count will be zero"
        );
    }

    // A frame the receiver WILL parse: the marker plus a structurally valid
    // fragment header. A marker alone is too little — the discriminator is double
    // (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`).
    let mut parseable = wrapped_announce(Some(&theirs));
    assert!(
        parseable.len() > crate::preauth_frag::HEADER_SIZE,
        "the scene is shorter than the fragment header — nothing to check"
    );
    parseable[0] = crate::tcp_client::PREAUTH_FRAG_MARKER;
    parseable[1 + crate::preauth_frag::HS_ID_LEN] = 0; // high byte of seq
    parseable[1 + crate::preauth_frag::HS_ID_LEN + 1] = 0; // seq = 0
    parseable[1 + crate::preauth_frag::HS_ID_LEN + 2] = 0; // high byte of total
    parseable[1 + crate::preauth_frag::HS_ID_LEN + 3] = 1; // total = 1
    assert!(
        receiver_outcome(None, &parseable).is_some(),
        "the scene predicate does not tell apart a frame the receiver WILL parse — \
             so the first half guards nothing"
    );
}

/// Run `frames` frames through the real `recv_loop` over UDP and return the
/// counters, waiting until the loop has counted them.
///
/// If it does not wait — it PANICS, rather than handing back what it managed: a partial count
/// is indistinguishable from a wrong distribution of causes, and the caller does not know that.
async fn drops_over_udp(
    tx_ifac: Option<IfacContext>,
    rx_ifac: Option<IfacContext>,
    frames: u64,
) -> Arc<DataDropCounts> {
    let sender = build_data_socket(0).expect("bind sender");
    let listener = Arc::new(build_data_socket(0).expect("bind listener"));
    let listener_port = listener.local_addr().unwrap().port();

    // The scene is built BEFORE the loop: the frame MUST be a drop at this receiver,
    // otherwise the helper measures the wrong thing (`DATA-TEST-SOCKETS-SHARE-A-PORT`).
    let (framed, _) = droppable_frame(tx_ifac.as_ref(), rx_ifac.as_ref());

    let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
    let (packets_tx, _packets_rx) = mpsc::channel(8);
    let drops = Arc::new(DataDropCounts::default());
    let task = tokio::spawn(recv_loop(
        listener,
        vec![addr_rx],
        loopback_peers(),
        rx_ifac,
        IfacVerifyBudget::default(),
        packets_tx,
        Arc::clone(&drops),
        mpsc::channel(1).0,
    ));

    let loopback = "::1".parse::<Ipv6Addr>().unwrap();
    for _ in 0..frames {
        send_to(&sender, loopback, 0, listener_port, &framed)
            .await
            .expect("send");
    }

    // We wait for the loop to finish counting, rather than sleeping blindly: otherwise "has not
    // counted" and "is not counting at all" would be one observation.
    // The count is taken BEFORE the deadline check, not only inside the loop:
    // otherwise a deadline expired by the first check would report zero, having
    // read nothing — the same indistinguishability, one level deeper.
    let deadline = tokio::time::Instant::now() + COUNT_DEADLINE;
    let counted = loop {
        let counted = drops.count(DataDrop::IfacMismatch) + drops.count(DataDrop::Unparseable);
        if counted >= frames || tokio::time::Instant::now() >= deadline {
            break counted;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    task.abort();

    // `IFAC-DROP-TEST-DEADLINE-INDISTINGUISHABLE`: an exit by count and an exit
    // by deadline MUST be distinguished HERE, not in the caller.
    //
    // Previously the helper handed back a partial count, and the zero of an instrument that
    // had not waited reached the caller's `assert_eq!` — a red gate said "the distribution by
    // causes is wrong" where the loop had simply not managed. One such run under the full load
    // of the workspace nearly cost a declared regression in someone else's commit:
    // an instrument lying with its diagnosis spoils every measurement after itself,
    // not only its own.
    assert!(
        counted >= frames,
        "INSTRUMENT DID NOT FINISH: {counted} frames out of {frames} within {COUNT_DEADLINE:?}. \
             This is NOT about the cause breakdown — the loop did not finish counting, and any numbers \
             below must not be read"
    );
    drops
}

/// The seam: the loop MUST route drops THROUGH the decision, not around it. If it
/// stops doing so, both numbers become zeros, and that is visible.
///
/// And the main thing here is the distribution by causes. A neighbour WITH a segment, talking
/// to a receiver WITHOUT a segment, lands in `Unparseable`, not in
/// `IfacMismatch`: `apply_inbound` without a context passes the bytes through as
/// is. One counter "for IFAC" would show zero in this configuration and
/// would say "the segment is irrelevant" — exactly the opposite.
#[tokio::test]
async fn the_loop_routes_drops_through_the_diagnosis_and_splits_them_by_cause() {
    let mismatched = drops_over_udp(Some(seg("alpha")), Some(seg("beta")), 3).await;
    assert_eq!(
        mismatched.count(DataDrop::IfacMismatch),
        3,
        "three frames of a foreign segment — three drops"
    );
    assert_eq!(
        mismatched.spoken(DataDrop::IfacMismatch),
        1,
        "must be reported once, not three times"
    );
    assert_eq!(
        mismatched.count(DataDrop::Unparseable),
        0,
        "a foreign segment does not reach parsing"
    );

    let theirs_only = drops_over_udp(Some(seg("alpha")), None, 3).await;
    assert_eq!(
        theirs_only.count(DataDrop::Unparseable),
        3,
        "the segment is at the neighbour, not at us — this is NOT IfacMismatch"
    );
    assert_eq!(theirs_only.spoken(DataDrop::Unparseable), 1);
    assert_eq!(
        theirs_only.count(DataDrop::IfacMismatch),
        0,
        "without its own context the token is not checked at all"
    );
}

/// The budget scene: `frames` sent from a known peer to a [`recv_loop`] with
/// the `alpha` segment and a budget of `failed_cap` failed and `passed_cap`
/// passed verifies. Returns how many packets went up and the drop counts,
/// once every frame is accounted for: delivered or counted as a drop.
///
/// The capacities here are test ones, not the production ones: real UDP does
/// not guarantee delivery when sending faster than the receiver reads the
/// socket, and on a thousand frames in a row over loopback some were lost
/// already at the kernel level, before any budget — the same class of
/// fragility that the other arms of this file avoid by keeping `FRAMES` in
/// the tens.
async fn budget_scene(
    failed_cap: u32,
    passed_cap: u32,
    frames: &[Vec<u8>],
) -> (u64, Arc<DataDropCounts>) {
    let sender = build_data_socket(0).expect("bind sender");
    let listener = Arc::new(build_data_socket(0).expect("bind listener"));
    let listener_port = listener.local_addr().unwrap().port();

    let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
    let (packets_tx, mut packets_rx) = mpsc::channel(frames.len());
    let drops = Arc::new(DataDropCounts::default());
    let task = tokio::spawn(recv_loop(
        listener,
        vec![addr_rx],
        loopback_peers(),
        Some(seg("alpha")),
        IfacVerifyBudget::new(failed_cap, passed_cap, Duration::from_secs(60)),
        packets_tx,
        Arc::clone(&drops),
        mpsc::channel(1).0,
    ));

    let loopback = "::1".parse::<Ipv6Addr>().unwrap();
    for framed in frames {
        send_to(&sender, loopback, 0, listener_port, framed)
            .await
            .expect("send");
    }

    // Execution evidence: wait until every frame is accounted for, rather
    // than sleeping blindly — otherwise "not counted yet" and "not dropped"
    // would be one and the same observation.
    let dropped = |d: &DataDropCounts| {
        d.count(DataDrop::IfacBudgetExhausted) + d.count(DataDrop::IfacMismatch)
    };
    let mut delivered = 0u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while delivered + dropped(&drops) < frames.len() as u64
        && tokio::time::Instant::now() < deadline
    {
        if let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(50), packets_rx.recv()).await
        {
            delivered += 1;
        }
    }
    task.abort();
    assert_eq!(
        delivered + dropped(&drops),
        frames.len() as u64,
        "every frame sent must be accounted for"
    );
    (delivered, drops)
}

/// `AUTO-IFAC-BUDGET-CAPS-HONEST-THROUGHPUT`: frames of OUR segment beyond
/// the failed budget all go up. Before the cure every frame was charged,
/// the honest too, and `CAPACITY + K` of them gave `CAPACITY` delivered and
/// `K` dropped by the budget: 1000 frames a minute was the interface's whole
/// honest throughput.
#[tokio::test]
async fn honest_frames_do_not_spend_the_budget_of_failed_ones() {
    const CAPACITY: u32 = 5;
    let ours = seg("alpha");
    let frames: Vec<Vec<u8>> = (0..CAPACITY + 3)
        .map(|_| wrapped_announce(Some(&ours)))
        .collect();
    let (delivered, drops) = budget_scene(CAPACITY, 100, &frames).await;
    assert_eq!(delivered, frames.len() as u64, "every honest frame goes up");
    assert_eq!(drops.count(DataDrop::IfacBudgetExhausted), 0);
}

/// `IFAC-AMPLIFIER`, the counterfactual of the arm above: frames of a
/// FOREIGN segment are still capped. `CAPACITY + K` of them give exactly
/// `CAPACITY` verifies (`IfacMismatch`) and `K` refused before the
/// expensive path — the stranger's CPU bound did not move.
#[tokio::test]
async fn a_foreign_flood_is_still_capped_before_the_expensive_path() {
    const CAPACITY: u32 = 5;
    const OVER_BUDGET: u32 = 3;
    let theirs = seg("beta");
    let frames: Vec<Vec<u8>> = (0..CAPACITY + OVER_BUDGET)
        .map(|_| wrapped_announce(Some(&theirs)))
        .collect();
    let (delivered, drops) = budget_scene(CAPACITY, 100, &frames).await;
    assert_eq!(delivered, 0);
    assert_eq!(
        drops.count(DataDrop::IfacMismatch),
        u64::from(CAPACITY),
        "exactly the failed budget reaches the token check"
    );
    assert_eq!(
        drops.count(DataDrop::IfacBudgetExhausted),
        u64::from(OVER_BUDGET),
        "the remainder must be dropped by the budget, not silently lost"
    );
    assert_eq!(
        drops.spoken(DataDrop::IfacBudgetExhausted),
        1,
        "must warn once, not for every dropped frame"
    );
}

/// A replay of captured honest frames passes the check at full cost, so
/// passed frames have their own cap: beyond it they are refused by the
/// budget, not by the token (`IfacMismatch` stays 0).
#[tokio::test]
async fn passed_frames_have_their_own_cap() {
    const PASSED: u32 = 5;
    let ours = seg("alpha");
    let frames: Vec<Vec<u8>> = (0..PASSED + 3)
        .map(|_| wrapped_announce(Some(&ours)))
        .collect();
    let (delivered, drops) = budget_scene(100, PASSED, &frames).await;
    assert_eq!(delivered, u64::from(PASSED));
    assert_eq!(drops.count(DataDrop::IfacBudgetExhausted), 3);
    assert_eq!(drops.count(DataDrop::IfacMismatch), 0);
}
