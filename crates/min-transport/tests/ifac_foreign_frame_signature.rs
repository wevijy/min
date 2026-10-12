// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — MEASUREMENT #4: **does a foreign
//! frame have a structural marker available to a node WITHOUT the segment secret.**
//! There is no fix here.
//!
//! # The hypothesis that had to be killed
//!
//! "IFAC adds a field of known size to the frame (`ifac_size = 16`), so
//! the length of a wrapped frame does not match the declared structure, and a strict
//! length check would reject all such frames." It is checked by a **round trip**:
//! the parsed packet is serialised back, and the length is compared
//! with the input. Divergence ⇒ a remainder exists and is visible. Agreement ⇒ the hypothesis
//! is dead.
//!
//! A control is mandatory: the same round trip is run over a corpus of
//! LEGITIMATE packets. Without it "the lengths agreed" means nothing — perhaps the
//! instrument has no resolving power at all.
//!
//! # A second marker that the instrument looks for at the same time
//!
//! The `flags` byte: `PacketFlags::pack` assembles it from fields, and `header_type`
//! occupies bits 7-6, taking exactly two values (`Header1 = 0`,
//! `Header2 = 1`). So **a legitimate packer never sets bit 7**.
//! And `wrap_outbound` (`ifac.rs:94`) sets it forcibly:
//! `masked.push((byte ^ mask[i]) | 0x80)`. The instrument counts the share of frames with
//! bit 7 set, separately for foreign frames and separately for legitimate ones.
//!
//! The space of legitimate bytes is enumerated **exhaustively** (2 × 2 × 2 × 4
//! × 4 = 64 field combinations), not by a sample of builders: a sample would miss
//! the combination that no builder produces today but that will appear tomorrow.
//!
//! # What was found (2026-08-25, worktree at `8820459`)
//!
//! Rig: **8000** built frames of the neighbour, **595** parsed (7.44%) —
//! `Data` 539 · `PreauthFragment` 55 · `Announce` 1. Control: **128**
//! field combinations of `PacketFlags` (the whole Cartesian enumeration) and **12** legitimate
//! frames from the real builders.
//!
//! * **The length hypothesis is DEAD.** The round trip agreed on length for **595 of
//!   595**; the delta distribution is a single bin `+0`. The reason is visible in
//!   the measurement itself: only those classes survive whose payload is
//!   "the whole rest of the buffer" (`Data`, `Announce` with `app_data`,
//!   `PreauthFragment`), so the extra 16 bytes are read as a longer
//!   body and contradict nothing. Classes with a fixed length (`Proof`,
//!   `LinkRequest`, `LinkProof`) do not survive to this check — they
//!   are rejected earlier, on `header_type`. The instrument is NOT blind though: on 12
//!   legitimate frames the round trip matched **byte for byte**, 12 of 12.
//! * **The marker exists, and it is not in the length but in bit 7 of the `flags` byte.**
//!   `8000 of 8000` wrapped frames carry it (and `header_type ∈ {2,3}` —
//!   also 8000 of 8000), whereas a legitimate packer never sets it:
//!   `0` of 128 combinations, the maximum legitimate byte is `0x7F`. Of
//!   those parsed, the marker catches **595 of 595**, including **539 of 539**
//!   `Data` — that is, everything that is relayed today.
//! * **There is no collision any more, and this is also named by a number:** before,
//!   `PREAUTH_FRAG_MARKER = 0xFF` was the only legitimate Min frame with
//!   bit 7 set (1 of 12 in the corpus), and the marker branch had to
//!   sit ABOVE the gate. After `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` the marker is
//!   `0x0A`, legitimate frames with bit 7 are **0 of 12**, and the order is reversed: the gate
//!   goes first. Foreign frames whose masked byte matched the marker must now
//!   also pass the second half of the discriminator (the structural zeros
//!   of the header), so the remainder is certainly no larger than before; the magnitude
//!   is printed by the run below.
//!
//! # A side finding, measured by this same instrument — fixed
//!
//! **`wrap_outbound`/`unwrap_inbound` are not round trips for a frame whose bit 7
//! was already set.** TX writes `raw[0] | 0x80` (`ifac.rs:154`), RX restores
//! `unmasked[0] & 0x7F` (`ifac.rs:213`) — the original bit is lost, the signature
//! is computed over other bytes, the token does not match. The observation was: of 12
//! legitimate frames **its own segment discarded 1** — exactly
//! `PreauthFragment`. The counterfactual isolated the cause: one and the same buffer of three
//! lengths (6 / 64 / 480 B) survived its own segment **0 times of 3** with a first
//! byte `0xFF` and **3 times of 3** with `0x7F`, so the matter was in the bit, not in the
//! length and not in the "fragment".
//!
//! The fix — branch C of `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: the marker
//! moved to `0x0A` (no bit 7), the discriminator became double. The arms above
//! now guard the **absence** of losses, rather than record their presence.
//!
//! Consequence: on an interface with an IFAC segment the pre-Link PQ handshake
//! (`min-node/src/pq_link.rs:293` `frame_fragment`) would not have got through with a single
//! fragment. ⚠️ **Reachability of this in production has NOT been measured by me**
//! (UNCONFIRMED): PQ-Link has not been wired into production — a conclusion of someone else, frame
//! `1570caf`. Exactly what is written above was measured — the behaviour of the pair
//! `apply_outbound`/`apply_inbound`.
//!
//! Run the rig:
//! `cargo test -p min-transport --test ifac_foreign_frame_signature -- --ignored --nocapture`

// Printing to stdout is the PURPOSE of the file (a measurement rig), not a debug trace.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_packet::link::{MLDSA_SIG_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN};
use min_packet::{
    AnnouncePacket, DataPacket, HeaderType, LinkProof, LinkRequest, PacketDestinationType,
    PacketFlags, PacketType, PathRequest, ProofKind, ProofPacket, TransportType,
};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket};
use min_transport::PREAUTH_FRAG_MARKER;

/// How many neighbour frames to build for the rig. At a parse share of ≈7% this is ≈560
/// parsed frames — enough so that a zero in any cell reads as
/// "no cell", not "did not come up".
const FRAMES: usize = 8_000;

/// Parameters of the foreign segment — the same as for measurements #1-#3.
const IFAC_NETWORK: &str = "alpha";
const IFAC_PASSPHRASE: &str = "pw";
const IFAC_SIZE_BYTES: usize = 16;

// ------------------------------------------------------------------- scene

/// A neighbour's frame WITH a segment, already through `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

/// Serialise a parsed packet back into wire bytes.
fn reserialize(pkt: &IncomingPacket) -> Vec<u8> {
    match pkt {
        IncomingPacket::Announce(a) => a.to_bytes(),
        IncomingPacket::Data(d) => d.to_bytes(),
        IncomingPacket::PathRequest(p) => p.to_bytes(),
        IncomingPacket::LinkRequest(l) => l.to_bytes(),
        IncomingPacket::LinkProof(l) => l.to_bytes(),
        IncomingPacket::Proof(p) => p.to_bytes(),
        IncomingPacket::PreauthFragment(v) => {
            let mut out = Vec::with_capacity(v.len() + 1);
            out.push(PREAUTH_FRAG_MARKER);
            out.extend_from_slice(v);
            out
        }
    }
}

fn kind_of(pkt: &IncomingPacket) -> &'static str {
    match pkt {
        IncomingPacket::Announce(_) => "Announce",
        IncomingPacket::Data(_) => "Data",
        IncomingPacket::PathRequest(_) => "PathRequest",
        IncomingPacket::LinkRequest(_) => "LinkRequest",
        IncomingPacket::LinkProof(_) => "LinkProof",
        IncomingPacket::Proof(_) => "Proof",
        IncomingPacket::PreauthFragment(_) => "PreauthFragment",
    }
}

// -------------------------------------------------- flags byte space

/// ALL `flags` bytes that a legitimate packer can produce: the full
/// Cartesian enumeration of the [`PacketFlags`] fields, not a sample of builders.
fn packable_flag_bytes() -> (usize, Vec<u8>) {
    let headers = [HeaderType::Header1, HeaderType::Header2];
    let transports = [TransportType::Broadcast, TransportType::Transport];
    let dests = [
        PacketDestinationType::Single,
        PacketDestinationType::Group,
        PacketDestinationType::Plain,
        PacketDestinationType::Link,
    ];
    let types = [
        PacketType::Data,
        PacketType::Announce,
        PacketType::LinkRequest,
        PacketType::Proof,
    ];
    let mut out = Vec::new();
    let mut candidates = 0usize;
    for h in headers {
        for cf in [false, true] {
            for tr in transports {
                for d in dests {
                    for t in types {
                        candidates += 1;
                        out.push(
                            PacketFlags {
                                header_type: h,
                                context_flag: cf,
                                transport_type: tr,
                                destination_type: d,
                                packet_type: t,
                            }
                            .pack(),
                        );
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    (candidates, out)
}

/// Corpus of LEGITIMATE frames: one from each builder, both header types where
/// they occur. Needed as a control — without it "foreign frames have the bit set" means nothing
/// on its own.
fn legit_corpus() -> Vec<(&'static str, Vec<u8>)> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let tid = [0x5Au8; ADDRESS_LEN];

    let announce_h1 = AnnouncePacket::build(&id, &dest, [3u8; 10], b"corpus");
    let mut announce_h2 = announce_h1.clone();
    announce_h2.transport_id = Some(tid);
    announce_h2.hops = 1;
    let mut announce_pr = announce_h1.clone();
    announce_pr.is_path_response = true;

    let data_h1 = DataPacket::new(dest.hash, vec![0x11; 64], 0x00);
    let mut data_h2 = DataPacket::new(dest.hash, vec![0x11; 64], 0x10);
    data_h2.transport_id = Some(tid);
    data_h2.hops = 3;
    let data_link = DataPacket::new_for_link([0x77; 16], vec![0x22; 48], 0xFA);

    let path_req = PathRequest::new([0x33; ADDRESS_LEN], [0x44; min_packet::TAG_LEN]);

    let lr = LinkRequest {
        destination_hash: dest.hash,
        hops: 0,
        initiator_x25519_pub: [0x01; min_identity::X25519_PUB_LEN],
        initiator_ed25519_pub: [0x02; min_identity::X25519_PUB_LEN],
        signalling: Some(min_packet::signalling_bytes(
            500,
            min_packet::SIGNALLING_MODE,
        )),
        restore_marker: None,
        initiator_mlkem_ek: Some(Box::new([0x03; MLKEM_EK_LEN])),
    };
    let lp = LinkProof {
        link_id: [0x66; min_packet::LINK_ID_LEN],
        hops: 0,
        signature: [0x04; min_identity::ED25519_SIG_LEN],
        responder_x25519_pub: [0x05; min_identity::X25519_PUB_LEN],
        signalling: Some(min_packet::signalling_bytes(
            500,
            min_packet::SIGNALLING_MODE,
        )),
        responder_mlkem_ct: Some(Box::new([0x06; MLKEM_CT_LEN])),
        responder_mldsa_sig: Some(Box::new([0x07; MLDSA_SIG_LEN])),
    };
    let proof_pkt = ProofPacket::build([0x08; 16], ProofKind::Packet, &id);
    let proof_lxmf = ProofPacket::build([0x09; 16], ProofKind::Lxmf, &id);

    // A real fragment: the pre-auth discriminator is double — the marker AND the structural
    // zeros of the header (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`), a five-
    // byte stub no longer counts as a fragment.
    let mut preauth = vec![PREAUTH_FRAG_MARKER];
    preauth.extend_from_slice(&[0xAAu8; 16]);
    preauth.extend_from_slice(&0u16.to_be_bytes());
    preauth.extend_from_slice(&1u16.to_be_bytes());
    preauth.extend_from_slice(&[0xDE, 0xAD]);

    vec![
        ("Announce HEADER_1", announce_h1.to_bytes()),
        ("Announce HEADER_2 (relayed)", announce_h2.to_bytes()),
        ("Announce path-response", announce_pr.to_bytes()),
        ("Data HEADER_1 single", data_h1.to_bytes()),
        ("Data HEADER_2 relayed", data_h2.to_bytes()),
        ("Data target=Link", data_link.to_bytes()),
        ("PathRequest", path_req.to_bytes()),
        ("LinkRequest (PQ)", lr.to_bytes()),
        ("LinkProof (PQ)", lp.to_bytes()),
        ("Proof kind=Packet", proof_pkt.to_bytes()),
        ("Proof kind=Lxmf", proof_lxmf.to_bytes()),
        ("PreauthFragment (marker)", preauth),
    ]
}

// ------------------------------------------------------------------ control

/// The control half, cheap and therefore not `#[ignore]`: without it the rig's numbers
/// cannot be read. It asserts two things and prints both with the counter
/// of what was examined.
#[test]
fn legit_frames_never_set_bit7_and_roundtrip_by_length() {
    let (candidates, bytes) = packable_flag_bytes();
    let with_bit7 = bytes.iter().filter(|b| *b & 0x80 != 0).count();
    let reserved_header = bytes.iter().filter(|b| (*b >> 6) & 0b11 > 1).count();
    println!("== space of legitimate flags bytes ==");
    println!("field combinations enumerated : {candidates}");
    println!("distinct bytes obtained : {}", bytes.len());
    println!("of which with bit 7              : {with_bit7}");
    println!("of which header_type ∈ {{2,3}}  : {reserved_header}");
    println!(
        "maximum byte                    : 0x{:02X}",
        bytes.iter().copied().max().unwrap()
    );
    assert_eq!(
        with_bit7, 0,
        "the legitimate packer sets bit 7 — the marker is no longer a marker"
    );
    assert_eq!(
        reserved_header, 0,
        "legitimate header_type went outside {{0,1}}"
    );

    let corpus = legit_corpus();
    let mut bit7 = 0usize;
    let mut roundtrip_len_ok = 0usize;
    let mut roundtrip_bytes_ok = 0usize;
    let mut parsed = 0usize;
    println!("\n== corpus of legitimate frames ==");
    for (name, raw) in &corpus {
        let b0 = raw[0];
        if b0 & 0x80 != 0 {
            bit7 += 1;
        }
        let re = try_parse_packet(raw).map(|p| reserialize(&p));
        let (len_ok, byte_ok) = match &re {
            Some(r) => {
                parsed += 1;
                (r.len() == raw.len(), r == raw)
            }
            None => (false, false),
        };
        if len_ok {
            roundtrip_len_ok += 1;
        }
        if byte_ok {
            roundtrip_bytes_ok += 1;
        }
        println!(
            "  {name:<30} flags=0x{b0:02X} bit7={} len={} parsed={} len_ok={len_ok} \
             bytes_ok={byte_ok}",
            u8::from(b0 & 0x80 != 0),
            raw.len(),
            re.is_some()
        );
    }
    println!(
        "total: frames {} · parsed {parsed} · bit 7 at {bit7} · round-trip by length {} \
         · byte-by-byte {}",
        corpus.len(),
        roundtrip_len_ok,
        roundtrip_bytes_ok
    );

    // ⚠️ Previously this stood as `bit7 == 1`: the pre-Link fragment marker was
    // the only legitimate frame with bit 7, and this was the price of the marker, named by a number
    // of the marker. `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` removed this price — the marker
    // moved to `0x0A`, and the marker has no legitimate exceptions any more, not
    // a single one. Zero here is stronger than one: as long as it holds, "a frame with bit 7"
    // means exactly one thing — a foreign segment.
    assert_eq!(
        bit7, 0,
        "a legitimate frame with bit 7 came back ({bit7} of them) — the foreign-segment marker \
         has an exception again, and the gate is ambiguous again"
    );
    // The resolving power of the round trip: on legitimate frames it must
    // agree, otherwise "agreed for foreign ones" means nothing.
    assert!(
        roundtrip_len_ok >= parsed,
        "the round-trip parse does not match on length even for legitimate frames — \
         an instrument without resolving power"
    );

    // The third half of the control: two legitimate roads by which a frame arrives
    // for parsing, and on both bit 7 must be CLEARED. Otherwise the marker,
    // placed before `try_parse_packet`, would kill its own traffic too.
    let ours = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);
    let mut no_segment_bit7 = 0usize;
    let mut same_segment_bit7 = 0usize;
    let mut same_segment_unwrapped = 0usize;
    let mut lost_in_own_segment: Vec<&'static str> = Vec::new();
    for (name, raw) in &corpus {
        // Road 1: nobody has a segment — `apply_outbound(None, ..)` hands over
        // the bytes as is.
        if apply_outbound(None, raw).expect("frame fits IFAC")[0] & 0x80 != 0 {
            no_segment_bit7 += 1;
        }
        // Road 2: the same segment — the wrapper is removed by `apply_inbound`.
        let framed = apply_outbound(Some(&ours), raw)
            .expect("frame fits IFAC")
            .into_owned();
        match apply_inbound(Some(&ours), framed) {
            Some(unwrapped) => {
                same_segment_unwrapped += 1;
                if unwrapped[0] & 0x80 != 0 {
                    same_segment_bit7 += 1;
                }
            }
            None => lost_in_own_segment.push(name),
        }
    }
    println!(
        "\nlegitimate paths: without a segment bit7 at {no_segment_bit7} of {} · \
         the same segment unwrapped {same_segment_unwrapped} of {}, bit7 at {same_segment_bit7}",
        corpus.len(),
        corpus.len()
    );
    println!("did not survive OUR segment: {lost_in_own_segment:?}");
    assert_eq!(
        same_segment_bit7, 0,
        "after `apply_inbound` with its own segment, bit 7 must be cleared"
    );
    // No legitimate frame carries bit 7 on the "without a segment" road either.
    assert_eq!(
        no_segment_bit7, 0,
        "without a segment, bit 7 must not appear on any legitimate frame"
    );
    // ⚠️ Here stood the SIDE FINDING of this instrument, which became the line
    // `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: `wrap_outbound` wrote `raw[0] | 0x80`,
    // `unwrap_inbound` restored `unmasked[0] & 0x7F`, and a frame with an already
    // set bit (marker `0xFF`) did not survive its OWN segment — losses
    // were 1 of 12. Fixed by changing the marker to `0x0A`; now the list of losses
    // is empty, and it must remain empty.
    assert_eq!(
        lost_in_own_segment,
        Vec::<&str>::new(),
        "our segment loses its own frames again: {lost_in_own_segment:?} — \
         this is a regression of `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`"
    );

    // Counterfactual to the side finding: the cause is precisely the already set bit 7, not
    // the frame length and not the "fragment". The same buffer, differing exactly
    // by this bit, and three lengths, so that length is not confused with the cause.
    let mut survived_with_bit7 = 0usize;
    let mut survived_without_bit7 = 0usize;
    let mut checked = 0usize;
    for len in [6usize, 64, 480] {
        for (first, counter) in [
            (0xFFu8, &mut survived_with_bit7),
            (0x7Fu8, &mut survived_without_bit7),
        ] {
            let mut buf = vec![0xA5u8; len];
            buf[0] = first;
            checked += 1;
            let framed = apply_outbound(Some(&ours), &buf)
                .expect("frame fits IFAC")
                .into_owned();
            if apply_inbound(Some(&ours), framed).as_deref() == Some(buf.as_slice()) {
                *counter += 1;
            }
        }
    }
    println!(
        "counter-factual for bit 7: {checked} buffers checked · survived their own segment \
         with bit 7 — {survived_with_bit7} of 3, without bit 7 — {survived_without_bit7} of 3"
    );
    assert_eq!(
        (survived_with_bit7, survived_without_bit7),
        (0, 3),
        "the counter-factual did not separate the arms: the cause of loss is not bit 7"
    );
}

// -------------------------------------------------------------------- rig

#[test]
#[ignore = "rig ~25 s (PQ-announce assembly ≈2.7 ms per frame)"]
fn foreign_frame_length_and_flag_signature() {
    let theirs = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);

    let mut built = 0usize;
    let mut wrapped_bit7 = 0usize;
    let mut wrapped_reserved_header = 0usize;
    let mut wrapped_is_marker = 0usize;
    let mut parsed = 0usize;
    let mut parsed_bit7 = 0usize;
    let mut len_equal = 0usize;
    let mut len_differs = 0usize;
    let mut bytes_equal = 0usize;
    let mut by_kind: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut kind_caught_by_bit7: std::collections::BTreeMap<&'static str, usize> =
        Default::default();
    let mut len_delta: std::collections::BTreeMap<i64, usize> = Default::default();

    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        built += 1;
        let raw = apply_inbound(None, framed).expect("without its own segment bytes pass as is");
        let b0 = raw[0];
        if b0 & 0x80 != 0 {
            wrapped_bit7 += 1;
        }
        if (b0 >> 6) & 0b11 > 1 {
            wrapped_reserved_header += 1;
        }
        if b0 == PREAUTH_FRAG_MARKER {
            wrapped_is_marker += 1;
        }
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        parsed += 1;
        let kind = kind_of(&pkt);
        *by_kind.entry(kind).or_insert(0) += 1;
        if b0 & 0x80 != 0 {
            parsed_bit7 += 1;
            *kind_caught_by_bit7.entry(kind).or_insert(0) += 1;
        }
        let re = reserialize(&pkt);
        let delta = re.len() as i64 - raw.len() as i64;
        *len_delta.entry(delta).or_insert(0) += 1;
        if delta == 0 {
            len_equal += 1;
        } else {
            len_differs += 1;
        }
        if re == raw {
            bytes_equal += 1;
        }
    }

    println!("== MEASUREMENT #4: structural marker of a foreign IFAC frame ==");
    println!("neighbour frames built             : {built}");
    println!(
        "bit 7 in the flags byte          : {wrapped_bit7} ({:.2}%)",
        100.0 * wrapped_bit7 as f64 / built as f64
    );
    println!(
        "header_type ∈ {{2,3}}              : {wrapped_reserved_header} ({:.2}%)",
        100.0 * wrapped_reserved_header as f64 / built as f64
    );
    println!(
        "flags byte == 0xFF (marker)      : {wrapped_is_marker} ({:.2}%)",
        100.0 * wrapped_is_marker as f64 / built as f64
    );
    println!(
        "parsed as a packet                : {parsed} ({:.2}%)",
        100.0 * parsed as f64 / built as f64
    );
    for (k, v) in &by_kind {
        println!("   {k:<16} : {v}");
    }
    println!("\n-- hypothesis about LENGTH (round-trip parse) --");
    println!("length matched                    : {len_equal}");
    println!("length differed                   : {len_differs}");
    println!("byte-for-byte matched            : {bytes_equal}");
    println!("distribution of the length delta (bytes) :");
    for (d, c) in &len_delta {
        println!("   {d:>+5} : {c}");
    }
    println!("\n-- marker «bit 7» --");
    println!("catches among those parsed     : {parsed_bit7} of {parsed}");
    for (k, v) in &kind_caught_by_bit7 {
        println!("   {k:<16} : {v} of {}", by_kind[k]);
    }
    println!(
        "remainder when placed AFTER the marker branch: {wrapped_is_marker} frames \
         (those whose flags matched 0xFF)"
    );

    assert!(
        parsed > 0,
        "zero parses on {built} frames — the instrument did not run, the numbers must not be read"
    );
    assert_eq!(
        built, FRAMES,
        "the instrument built a different number of frames than declared"
    );
}
