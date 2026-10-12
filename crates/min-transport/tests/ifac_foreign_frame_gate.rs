// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — acceptance of the gate, not a measurement.
//!
//! The gate sits in `try_parse_packet` and suppresses a frame that has
//! [`min_transport::IFAC_WRAPPED_BIT`] set — that is, a frame of a FOREIGN IFAC segment
//! that reached parsing unwrapped. Four things are checked here, and each
//! by an arm:
//!
//! 1. the marker does not touch legitimate traffic — all 128 legitimate `flags` bytes
//!    are enumerated by name;
//! 2. the marker really is set on EVERY wrapped frame — not by the constant's name,
//!    but by a frame built by the real `apply_outbound`;
//! 3. a node without a segment suppresses foreign frames and COUNTS them;
//! 4. the three neighbouring cases are not broken: one's own segment hears its own,
//!    one's own segment still rejects foreigners by token, a network without IFAC is not
//!    touched at all.
//!
//! The counter is per process, so the arms that read it are serialised by [`SERIAL`];
//! the assertions are about the INCREMENT, not the absolute, except for one
//! order-independent one: as soon as at least one suppression has happened in the process,
//! "said aloud" equals one forever.

// Printing to stdout is the purpose of the file: the examined counter must be
// visible, otherwise zero reads as "not visible" rather than "did not happen".
#![allow(clippy::print_stdout)]

use std::sync::Mutex;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_packet::{
    AnnouncePacket, DataPacket, HeaderType, PacketDestinationType, PacketFlags, PacketType,
    TransportType,
};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket, PREAUTH_FRAG_MARKER};
use min_transport::{
    foreign_segment_frames_dropped, foreign_segment_frames_spoken, has_ifac_wrapped_bit,
    IFAC_WRAPPED_BIT,
};

/// The suppression counter is one per process, and the arms assert about its increment —
/// so they must run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// An Announce exactly in the form in which it goes onto the wire from a node with a segment
/// `tx_ifac` (`AutoInterfaceHandle::broadcast` → `apply_outbound` → `send_to`).
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    apply_outbound(Some(tx_ifac), &plain_announce())
        .expect("frame fits IFAC")
        .into_owned()
}

/// A legitimate announce WITHOUT any wrapper — this is how a network speaks where IFAC is
/// used by nobody.
fn plain_announce() -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket::build(&id, &dest, [3u8; 10], b"gate").to_bytes()
}

// ------------------------------------------------------- 1. marker is not false

/// No legitimate `flags` byte carries the wrapper bit. ALL of them are listed:
/// 2×2×2×4×4 = 128 combinations: "zero matches" here is read only together
/// with the counter of what was examined.
#[test]
fn all_128_legal_flags_bytes_are_free_of_the_wrapped_bit() {
    let mut considered = 0usize;
    let mut carrying = Vec::new();
    for header in [HeaderType::Header1, HeaderType::Header2] {
        for context_flag in [false, true] {
            for transport in [TransportType::Broadcast, TransportType::Transport] {
                for dest in [
                    PacketDestinationType::Single,
                    PacketDestinationType::Group,
                    PacketDestinationType::Plain,
                    PacketDestinationType::Link,
                ] {
                    for ptype in [
                        PacketType::Data,
                        PacketType::Announce,
                        PacketType::LinkRequest,
                        PacketType::Proof,
                    ] {
                        let byte = PacketFlags {
                            header_type: header,
                            context_flag,
                            transport_type: transport,
                            destination_type: dest,
                            packet_type: ptype,
                        }
                        .pack();
                        considered += 1;
                        if has_ifac_wrapped_bit(&[byte]) {
                            carrying.push(byte);
                        }
                    }
                }
            }
        }
    }
    println!("legitimate flags bytes examined: {considered}");
    println!("of which with the wrapper bit      : {}", carrying.len());
    assert_eq!(
        considered, 128,
        "enumeration incomplete, zero must not be read"
    );
    assert!(
        carrying.is_empty(),
        "marker matched a legitimate flags byte: {carrying:02x?}"
    );
}

// ------------------------------------------------- 2. marker is set on the frame

/// The marker is bound to the MECHANISM, not to the constant's name: the frames are built by
/// the real `apply_outbound`, and the bit is checked on them. If `wrap_outbound`
/// stops forcing the bit, this arm will turn red, while `IFAC_WRAPPED_BIT` will remain
/// as before.
#[test]
fn every_frame_apply_outbound_produces_carries_the_wrapped_bit() {
    const FRAMES: usize = 200;
    let theirs = seg("alpha");
    let mut without = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if framed[0] & IFAC_WRAPPED_BIT == 0 {
            without += 1;
        }
    }
    println!("wrapped frames built           : {FRAMES}");
    println!("of which without the wrapper bit: {without}");
    assert_eq!(
        without, 0,
        "the bit is not set on all frames — the gate leaks"
    );
}

// ------------------------------------ 3. a node without a segment suppresses and counts

/// The main arm. A node WITHOUT a segment receives `FRAMES` frames from a neighbour WITH
/// a segment. After the gate, ONLY what has a first byte
/// matching `PREAUTH_FRAG_MARKER` may go upward (it legitimately carries the same bit, and
/// the branch of the marker sits above the gate) — that is, not a single `Data`, not a single
/// `Announce`, nothing relayable.
#[test]
fn a_node_without_a_segment_drops_foreign_frames_and_counts_them() {
    const FRAMES: usize = 4000;
    let _guard = serial();

    let theirs = seg("alpha");
    let before = foreign_segment_frames_dropped();

    let mut passed_up = 0usize;
    let mut preauth = 0usize;
    let mut relayable = 0usize;
    let mut marker_bytes = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if framed[0] == PREAUTH_FRAG_MARKER {
            marker_bytes += 1;
        }
        let raw = apply_inbound(None, framed).expect("without its own segment bytes pass as is");
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        passed_up += 1;
        match pkt {
            IncomingPacket::PreauthFragment(_) => preauth += 1,
            _ => relayable += 1,
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== node WITHOUT a segment, neighbour frames WITH a segment ==");
    println!("frames fed                     : {FRAMES}");
    println!("first byte == 0xFF (marker)   : {marker_bytes}");
    println!(
        "went up                       : {passed_up} ({:.2}%)",
        100.0 * passed_up as f64 / FRAMES as f64
    );
    println!("  of which PreauthFragment      : {preauth}");
    println!("  of which relayable packets     : {relayable}");
    println!("dropped by the gate (counter)    : {gated}");

    assert_eq!(
        relayable, 0,
        "the foreign frame still goes up as a relayable packet"
    );
    assert_eq!(
        preauth, marker_bytes,
        "the remainder must consist EXACTLY of frames with a marker first byte"
    );
    assert_eq!(
        gated as usize,
        FRAMES - marker_bytes,
        "the counter must match the number of frames actually dropped"
    );
    assert!(
        gated > 0,
        "zero drops on {FRAMES} frames: the gate did not run, the numbers above must not be read"
    );
    // Order-independent: as soon as at least one suppression has happened in the process,
    // "said aloud" equals one and stays one.
    assert_eq!(
        foreign_segment_frames_spoken(),
        1,
        "must warn exactly once, not on every frame"
    );
}

// ---------------------------------------------- 4. the three neighbouring cases are intact

/// Neighbour 1: a node WITH a segment receives its OWN frame. It must receive it whole, and
/// the gate must stay silent in this case — `unwrap_inbound` clears the bit.
#[test]
fn a_node_with_the_same_segment_still_receives_its_own() {
    const FRAMES: usize = 50;
    let _guard = serial();

    let ours = seg("alpha");
    let before = foreign_segment_frames_dropped();

    let mut delivered = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&ours);
        let raw = apply_inbound(Some(&ours), framed).expect("own segment — the token matches");
        assert!(
            !has_ifac_wrapped_bit(&raw),
            "unwrap_inbound must clear the wrapper bit"
        );
        if matches!(try_parse_packet(&raw), Some(IncomingPacket::Announce(_))) {
            delivered += 1;
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== node WITH a segment, own frame ==");
    println!("announces delivered : {delivered} of {FRAMES}");
    println!("dropped by the gate      : {gated}");
    assert_eq!(delivered, FRAMES, "own segment lost its own frames");
    assert_eq!(
        gated, 0,
        "the gate touched legitimate traffic of its own segment"
    );
}

/// Neighbour 2: a node WITH a segment receives a FOREIGN frame. It was suppressed before too — on
/// token mismatch, BEFORE parsing. The gate does not cancel this and does not
/// intervene in this branch: its counter must remain zero.
#[test]
fn a_node_with_a_different_segment_still_drops_at_the_token() {
    const FRAMES: usize = 50;
    let _guard = serial();

    let theirs = seg("alpha");
    let ours = seg("beta");
    let before = foreign_segment_frames_dropped();

    let mut dropped_at_token = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if apply_inbound(Some(&ours), framed).is_none() {
            dropped_at_token += 1;
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== node WITH a segment, foreign frame ==");
    println!("dropped at the token : {dropped_at_token} of {FRAMES}");
    println!("dropped by the gate    : {gated}");
    assert_eq!(
        dropped_at_token, FRAMES,
        "the foreign frame passed the token check"
    );
    assert_eq!(
        gated, 0,
        "it must not reach the gate — the token rejects it earlier"
    );
}

/// Neighbour 3: a network where NOBODY uses IFAC. All legitimate frame types
/// are parsed exactly as before, the gate stays silent.
#[test]
fn a_network_without_ifac_is_untouched() {
    let _guard = serial();
    let before = foreign_segment_frames_dropped();

    let announce = plain_announce();
    let data = DataPacket::new([7u8; ADDRESS_LEN], vec![0x5Au8; 160], 0).to_bytes();
    // A real fragment, not a stub: the pre-auth discriminator became double
    // (the marker AND the structural zeros of the header) — see `PREAUTH_FRAG_MARKER`.
    let mut fragment = vec![PREAUTH_FRAG_MARKER];
    fragment.extend_from_slice(&[0x11u8; 16]); // hs_id
    fragment.extend_from_slice(&0u16.to_be_bytes()); // seq = 0
    fragment.extend_from_slice(&1u16.to_be_bytes()); // total = 1
    fragment.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

    let cases: [(&str, &[u8]); 3] = [
        ("Announce", &announce),
        ("Data", &data),
        ("PreauthFragment", &fragment),
    ];
    let mut parsed = 0usize;
    for (name, raw) in cases {
        // The same plumbing as for a node without a segment: the bytes go through as is.
        let passed = apply_inbound(None, raw.to_vec()).expect("without a segment — as is");
        let outcome = try_parse_packet(&passed);
        println!(
            "{name:<16}: first byte {:#04x}, parsed {}",
            raw[0],
            outcome.is_some()
        );
        assert!(outcome.is_some(), "{name} stopped parsing after the gate");
        parsed += 1;
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("legitimate frames examined : {parsed}");
    println!("dropped by the gate         : {gated}");
    assert_eq!(parsed, 3, "not all cases were examined");
    assert_eq!(
        gated, 0,
        "the gate touched a network in which nobody uses IFAC"
    );
}
