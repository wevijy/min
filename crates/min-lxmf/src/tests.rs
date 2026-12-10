// SPDX-License-Identifier: Apache-2.0
//! Crate tests — moved out when `lib.rs` was split into modules.

use super::*;
use min_identity::{Destination, PrivateIdentity, PublicIdentity};

fn make_dest(recipient: &PublicIdentity) -> [u8; DESTINATION_LEN] {
    Destination::single_input(recipient, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

#[test]
fn build_then_parse_then_verify_roundtrip() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let wire = build(&alice, bob_dest, 1_700_000_000.5, b"hello, bob");
    let msg = parse(&wire).unwrap();
    assert_eq!(msg.destination_hash, bob_dest);
    // source_hash = the sender's LXMF delivery dest (as in python-LXMF), not the identity hash.
    assert_eq!(msg.source_hash, make_dest(&alice.public()));
    assert_eq!(msg.content, b"hello, bob");
    assert_eq!(msg.title, b"");
    assert!((msg.timestamp - 1_700_000_000.5).abs() < 1e-6);

    verify(&msg, &alice.public(), &wire).unwrap();
}

/// TASK-348: the opportunistic body drops the destination, and the
/// destination the packet names brings the message back whole; another
/// destination fails the signature.
#[test]
fn an_opportunistic_body_comes_back_by_its_packet_destination() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let wire = build(&alice, bob_dest, 1_700_000_000.5, b"hello, bob");

    let body = opportunistic_body(&wire);
    assert_eq!(body.len(), wire.len() - DESTINATION_LEN);
    let back = from_opportunistic(&bob_dest, body);
    assert_eq!(back, wire);
    verify(&parse(&back).unwrap(), &alice.public(), &back).unwrap();

    let elsewhere = from_opportunistic(&make_dest(&alice.public()), body);
    assert!(verify(&parse(&elsewhere).unwrap(), &alice.public(), &elsewhere).is_err());
}

/// PROD-WIRE-TS-GUARD: a NaN/±Inf wire timestamp is normalized to 0.0 on parse
/// (otherwise `(ts*1000.0) as i64` would give 0/i64::MAX and break sorting). verify
/// passes — the guard touches only the field, not the signed bytes.
#[test]
fn parse_sanitizes_nonfinite_timestamp() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let wire = build(&alice, bob_dest, bad, b"x");
        let msg = parse(&wire).unwrap();
        assert_eq!(msg.timestamp, 0.0, "non-finite ts {bad} → 0.0");
        // The signature covers the raw payload (with the NaN bytes) ⇒ verify holds.
        verify(&msg, &alice.public(), &wire).unwrap();
    }
    // Finite values (including "future" ones) pass through untouched.
    let wire = build(&alice, bob_dest, 4_000_000_000.0, b"x");
    assert_eq!(parse(&wire).unwrap().timestamp, 4_000_000_000.0);
}

#[test]
fn finite_or_zero_unit() {
    assert_eq!(finite_or_zero(1.5), 1.5);
    assert_eq!(finite_or_zero(0.0), 0.0);
    assert_eq!(finite_or_zero(-2.0), -2.0);
    assert_eq!(finite_or_zero(f64::NAN), 0.0);
    assert_eq!(finite_or_zero(f64::INFINITY), 0.0);
    assert_eq!(finite_or_zero(f64::NEG_INFINITY), 0.0);
}

#[test]
fn verify_fails_with_wrong_source_pubkey() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let wire = build(&alice, bob_dest, 1.0, b"x");
    let msg = parse(&wire).unwrap();
    assert!(matches!(
        verify(&msg, &mallory.public(), &wire),
        Err(LxmfError::BadSourceKey)
    ));
}

#[test]
fn transient_id_is_full_sha256_and_stable() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let wire = build(&alice, make_dest(&bob.public()), 1.0, b"hi");
    let t1 = transient_id(&wire);
    let t2 = transient_id(&wire);
    assert_eq!(t1, t2, "deterministic");
    assert_eq!(t1.len(), 32, "full SHA-256, not truncated");
    // Sensitive to the content.
    let mut tampered = wire.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 0x01;
    assert_ne!(transient_id(&tampered), t1);
}

#[test]
fn propagation_batch_roundtrip() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let m1 = build(&alice, bob_dest, 1.0, b"first");
    let m2 = build(&alice, bob_dest, 2.0, b"second");

    let encoded = encode_propagation_batch(1700.5, &[m1.clone(), m2.clone()]).unwrap();
    let (timebase, msgs) = parse_propagation_batch(&encoded).unwrap();
    assert!((timebase - 1700.5).abs() < 1e-6);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0], m1);
    assert_eq!(msgs[1], m2);
    // The parsed message is still a valid LXMF.
    let parsed = parse(&msgs[0]).unwrap();
    assert_eq!(parsed.content, b"first");
}

#[test]
fn parse_propagation_batch_rejects_bad_shape() {
    // A 3-element outer instead of 2 → BadPayloadShape.
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 3).unwrap();
    rmp::encode::write_f64(&mut buf, 1.0).unwrap();
    rmp::encode::write_array_len(&mut buf, 0).unwrap();
    rmp::encode::write_nil(&mut buf).unwrap();
    assert!(matches!(
        parse_propagation_batch(&buf),
        Err(LxmfError::BadPayloadShape)
    ));
}

#[test]
fn verify_fails_with_tampered_content() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let mut wire = build(&alice, bob_dest, 1.0, b"original");
    let len = wire.len();
    wire[len - 1] ^= 0x01;
    let msg = parse(&wire).unwrap();
    assert!(matches!(
        verify(&msg, &alice.public(), &wire),
        Err(LxmfError::BadSignature)
    ));
}

// --- MSGR-EPHEMERAL E2: ttl wire roundtrip + forward-compat decode ---

#[test]
fn build_with_ttl_roundtrips_and_build_is_none() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());

    let w = build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(3600));
    assert_eq!(parse(&w).unwrap().ttl_secs, Some(3600));
    // verify covers signed_part (the fields under the signature).
    let m = parse(&w).unwrap();
    verify(&m, &alice.public(), &w).unwrap();

    // build() (without ttl) and build_with_ttl(None)/Some(0) ⇒ None and
    // byte-identical (regression: signed_part==wire, empty fields).
    let plain = build(&alice, bob_dest, 1.0, b"eph");
    assert_eq!(parse(&plain).unwrap().ttl_secs, None);
    assert_eq!(build_with_ttl(&alice, bob_dest, 1.0, b"eph", None), plain);
    assert_eq!(
        build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(0)),
        plain
    );
}

/// Helper: assemble the payload `[ts,"",content,fields]` and wrap it in a
/// dummy header (parse does not verify the signature).
fn wire_with_fields(content: &[u8], fields: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    rmp::encode::write_array_len(&mut payload, 4).unwrap();
    rmp::encode::write_f64(&mut payload, 1.0).unwrap();
    rmp::encode::write_bin(&mut payload, b"").unwrap();
    rmp::encode::write_bin(&mut payload, content).unwrap();
    payload.extend_from_slice(fields);
    let mut wire = vec![0u8; HEADER_LEN];
    wire.extend_from_slice(&payload);
    wire
}

#[test]
fn decode_ttl_zero_is_none() {
    // fields = {0xFD: {"min:ttl_s": 0}} → 0 is treated as off.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 0).unwrap();
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().ttl_secs, None);
}

#[test]
fn decode_forward_compat_malformed_0xfd_and_unknown_keys() {
    // (a) the 0xFD value is not a map (garbage / a foreign client) → ttl None, parse OK.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_str(&mut f, "garbage-not-a-map").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.content, b"x"); // the payload is still parsed

    // (b) only foreign fields (FIELD_TELEMETRY=0x02 with bin) → None, does not fail.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0x02).unwrap();
    rmp::encode::write_bin(&mut g, b"\x00\x01foreign").unwrap();
    assert_eq!(parse(&wire_with_fields(b"y", &g)).unwrap().ttl_secs, None);

    // (c) 0xFD map without "min:ttl_s" (another min: key) → None.
    let mut h = Vec::new();
    rmp::encode::write_map_len(&mut h, 1).unwrap();
    rmp::encode::write_uint(&mut h, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut h, 1).unwrap();
    rmp::encode::write_str(&mut h, "min:other").unwrap();
    rmp::encode::write_uint(&mut h, 42).unwrap();
    assert_eq!(parse(&wire_with_fields(b"z", &h)).unwrap().ttl_secs, None);
}

// --- MSGR-REPLY R1: reply snippet codec (roundtrip, cap, forward-compat) ---

#[test]
fn reply_roundtrip_cap_and_combo() {
    let a = PrivateIdentity::generate();
    let d = make_dest(&PrivateIdentity::generate().public());

    // reply-only roundtrip + the signature covers the field.
    let w = build_with_fields(&a, d, 1.0, b"body", None, Some("quoted bit"));
    let m = parse(&w).unwrap();
    assert_eq!(m.reply_quote.as_deref(), Some("quoted bit"));
    assert_eq!(m.ttl_secs, None);
    verify(&m, &a.public(), &w).unwrap();

    // ttl + reply together.
    let w2 = build_with_fields(&a, d, 1.0, b"b", Some(3600), Some("q"));
    let m2 = parse(&w2).unwrap();
    assert_eq!(
        (m2.ttl_secs, m2.reply_quote.as_deref()),
        (Some(3600), Some("q"))
    );

    // char-safe cap: >120 characters → exactly 120 (not a byte slice of UTF-8).
    let long: String = "д".repeat(300); // 2-byte code points
    let wl = build_with_fields(&a, d, 1.0, b"b", None, Some(&long));
    let got = parse(&wl).unwrap().reply_quote.unwrap();
    assert_eq!(got.chars().count(), MAX_REPLY_CHARS);
    assert!(got.chars().all(|c| c == 'д')); // no code point was split

    // None/empty ⇒ byte-identical to build() (regression-safe).
    let plain = build(&a, d, 1.0, b"b");
    assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, None), plain);
    assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, Some("")), plain);
    assert_eq!(parse(&plain).unwrap().reply_quote, None);
}

// --- TASK-433: a reply names its target by side and stamp ---

fn reply_wire(
    a: &PrivateIdentity,
    d: [u8; DESTINATION_LEN],
    reply_to: Option<ReplyTarget>,
) -> Vec<u8> {
    build_with_attach(
        a,
        d,
        1.0,
        b"ok",
        None,
        Some("snippet"),
        reply_to,
        Attach::Inline {
            image: None,
            files: &[],
        },
    )
}

#[test]
fn a_reply_target_roundtrips_under_the_key_of_its_side() {
    let a = PrivateIdentity::generate();
    let d = make_dest(&PrivateIdentity::generate().public());
    for target in [ReplyTarget::Sent(10.5), ReplyTarget::Received(10.5)] {
        let w = reply_wire(&a, d, Some(target));
        let m = parse(&w).unwrap();
        verify(&m, &a.public(), &w).unwrap();
        assert_eq!(m.reply_to, Some(target));
        assert_eq!(m.reply_quote.as_deref(), Some("snippet"), "old receivers");
    }
    let plain = reply_wire(&a, d, None);
    assert_eq!(parse(&plain).unwrap().reply_to, None);
    assert!(!plain
        .windows(11)
        .any(|w| w == b"min:reply_t" || w == b"min:reply_r"));
    let sent = reply_wire(&a, d, Some(ReplyTarget::Sent(10.5)));
    assert_eq!(sent.len() - plain.len(), 21, "fixstr key + f64");
}

#[test]
fn a_reply_with_both_sides_or_a_bad_stamp_names_no_target() {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:reply_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    rmp::encode::write_str(&mut f, "min:reply_r").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().reply_to, None);

    for bad in [f64::NAN, f64::INFINITY] {
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_str(&mut g, "min:reply_r").unwrap();
        rmp::encode::write_f64(&mut g, bad).unwrap();
        assert_eq!(parse(&wire_with_fields(b"x", &g)).unwrap().reply_to, None);

        let a = PrivateIdentity::generate();
        let d = make_dest(&PrivateIdentity::generate().public());
        assert_eq!(
            reply_wire(&a, d, Some(ReplyTarget::Sent(bad))),
            reply_wire(&a, d, None),
            "a non-finite stamp is not written"
        );
    }
}

#[test]
fn decode_reply_oversized_ignored_keeps_ttl() {
    // 0xFD = { "min:ttl_s": 7, "min:reply": <600-byte string> }.
    // Order-independent decode: ttl is extracted, reply is rejected
    // (> MAX_REPLY_BYTES) — parse does NOT fail (forward-compat/DoS).
    let huge = "a".repeat(600);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 7).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(7), "ttl extracted despite a broken reply");
    assert_eq!(m.reply_quote, None, "oversized reply rejected");

    // reply next to a foreign inner key → reply is still extracted.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut g, 2).unwrap();
    rmp::encode::write_str(&mut g, "x:foreign").unwrap();
    rmp::encode::write_array_len(&mut g, 0).unwrap();
    rmp::encode::write_str(&mut g, "min:reply").unwrap();
    rmp::encode::write_str(&mut g, "ok").unwrap();
    assert_eq!(
        parse(&wire_with_fields(b"y", &g))
            .unwrap()
            .reply_quote
            .as_deref(),
        Some("ok"),
    );
}

#[test]
fn build_read_receipt_roundtrip_and_signed() {
    // MSGR-READ S1: read_to f64 → wire → parse → ts matches; verified.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let cursor_ts = 1_700_000_123.456;
    let w = build_read_receipt(&alice, bob_dest, 1.0, cursor_ts);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.read_to, Some(cursor_ts), "cursor reached the end");
    assert!(m.content.is_empty(), "read-receipt without content");
    assert!(m.title.is_empty(), "read-receipt without title");
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert!(m.image.is_none() && m.files.is_empty());
}

#[test]
fn read_to_decoded_alongside_ttl_and_reply_any_order() {
    // 0xFD = { min:read_to: f64, min:ttl_s: 3, min:reply: "hi" }
    // in arbitrary order — all three are extracted (forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_f64(&mut f, 42.5).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "hi").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.read_to, Some(42.5));
    assert_eq!(m.ttl_secs, Some(3));
    assert_eq!(m.reply_quote.as_deref(), Some("hi"));
}

#[test]
fn read_to_wrong_type_ignored_does_not_break_parse() {
    // min:read_to with a non-f64 value (str) ⇒ read_to=None, parse does not fail
    // (forward-compat). The neighbouring ttl is still extracted.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 7).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_str(&mut f, "not-a-float").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(7));
    assert_eq!(m.read_to, None, "wrong-type read_to is silently ignored");
}

#[test]
fn build_without_read_to_is_byte_identical_to_pre_read_to() {
    // Regression: the read_to=None path — bytes without MIN_READ_TO_KEY
    // (build/build_with_ttl/reply stay byte-identical to before).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(!plain.windows(11).any(|w| w == b"min:read_to"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
    assert!(!with_ttl.windows(11).any(|w| w == b"min:read_to"));
}

// --- MSGR-REACT S1: emoji reactions via the paired min:react_t/_e ---

#[test]
fn build_reaction_roundtrip_and_signed() {
    // Roundtrip + Ed25519 verify: target_ts AND emoji reached the reaction.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let target_ts = 1_700_000_123.456;
    let w = build_reaction(&alice, bob_dest, 1.0, target_ts, "👍");
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    let r = m.reaction.expect("reaction is present");
    assert!((r.target_ts - target_ts).abs() < 1e-9, "ts matches");
    assert_eq!(r.emoji, "👍");
    assert!(m.content.is_empty() && m.title.is_empty());
    // Does not touch the other fields.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
}

#[test]
fn build_reaction_unreact_preserves_empty_emoji() {
    // emoji="" = a semantic unreact (explicitly removed) — the key pair
    // is still sent; reaction.emoji=="" distinguishes "none"
    // (reaction=None) from "removed" (reaction=Some{e:""}).
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let w = build_reaction(&alice, bob_dest, 1.0, 42.5, "");
    let r = parse(&w).unwrap().reaction.expect("paired keys sent");
    assert_eq!(r.target_ts, 42.5);
    assert_eq!(r.emoji, "", "empty ⇒ unreact semantics preserved");
}

#[test]
fn reaction_decoded_alongside_other_min_fields_any_order() {
    // 0xFD with arbitrary order of ttl/reply/read_to/react_t/react_e —
    // forward-compat: all fields are extracted.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 5).unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, "❤️").unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_f64(&mut f, 100.25).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_f64(&mut f, 50.0).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "hi").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(3));
    assert_eq!(m.reply_quote.as_deref(), Some("hi"));
    assert_eq!(m.read_to, Some(50.0));
    let r = m
        .reaction
        .expect("react assembled from the pair in arbitrary order");
    assert_eq!(r.target_ts, 100.25);
    assert_eq!(r.emoji, "❤️");
}

#[test]
fn reaction_atomic_pair_partial_keys_ignored() {
    // Only react_t (without react_e) ⇒ reaction=None (atomicity of the pair).
    // Only react_e (without react_t) ⇒ also None.
    // An invalid type for either one ⇒ both ⇒ None.
    let mk = |single_key: &str, encode: &dyn Fn(&mut Vec<u8>)| {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, single_key).unwrap();
        encode(&mut f);
        wire_with_fields(b"x", &f)
    };
    let only_ts = mk("min:react_t", &|b| {
        rmp::encode::write_f64(b, 1.5).unwrap();
    });
    assert!(parse(&only_ts).unwrap().reaction.is_none(), "ts without e");
    let only_e = mk("min:react_e", &|b| {
        rmp::encode::write_str(b, "👍").unwrap();
    });
    assert!(parse(&only_e).unwrap().reaction.is_none(), "e without ts");

    // wrong-type react_t (str instead of f64) — the pair is invalid.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_str(&mut f, "not-float").unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, "👍").unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .reaction
        .is_none());
}

#[test]
fn reaction_emoji_oversized_dropped_pair_invalid() {
    // emoji string longer than MAX_REACT_EMOJI_BYTES (declared span gate) ⇒
    // emoji=None ⇒ the pair is invalid ⇒ reaction=None. Adversarial-DoS resistance.
    let huge = "x".repeat(1024);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .reaction
        .is_none());
}

#[test]
fn reaction_non_finite_ts_dropped() {
    // NaN/Inf target_ts ⇒ reaction=None (incomparable with lxmf_timestamp_f64
    // cursor; an explicit finite guard in extract).
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:react_t").unwrap();
        rmp::encode::write_f64(&mut f, bad).unwrap();
        rmp::encode::write_str(&mut f, "min:react_e").unwrap();
        rmp::encode::write_str(&mut f, "👍").unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .reaction
            .is_none());
    }
}

#[test]
fn build_without_reaction_is_byte_identical_to_pre_react() {
    // Regression: the react=None path — bytes without react keys. build/
    // build_with_ttl/reply/read_receipt stay byte-identical to before.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(!plain
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
    assert!(!with_ttl
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
    let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
    assert!(!receipt
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
}

// --- MSGR-CHANNEL C-S1: min:channel wire extension ---

#[test]
fn build_channel_post_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let roster_id_hex = "aabbccddeeff00112233445566778899";
    let w = build_channel_post(&alice, bob_dest, 1.0, b"hello channel", roster_id_hex);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.channel_id.as_deref(), Some(roster_id_hex));
    assert_eq!(m.content, b"hello channel");
    // Does not touch the other fields.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
    assert!(m.reaction.is_none());
}

#[test]
fn build_without_channel_id_is_byte_identical_to_pre_channel() {
    // Regression: the channel=None path — bytes without the min:channel key.
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    assert!(!plain.windows(11).any(|w| w == b"min:channel"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    assert!(!with_ttl.windows(11).any(|w| w == b"min:channel"));
    let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
    assert!(!receipt.windows(11).any(|w| w == b"min:channel"));
    let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
    assert!(!react.windows(11).any(|w| w == b"min:channel"));
}

#[test]
fn channel_id_invalid_length_dropped_at_decode() {
    // Too short a hex — the decoder returns channel_id=None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, "abc123").unwrap(); // 6 chars
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
}

#[test]
fn channel_id_non_hex_chars_dropped_at_decode() {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(); // 32 non-hex
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
}

#[test]
fn channel_id_invalid_input_to_encode_drops_silently() {
    // The sender passed bad hex → the encoder dropped the field (does NOT panic).
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let bad = "not-hex-at-all-1234567890123456"; // 32 chars but not hex
    let w = build_channel_post(&alice, bob_dest, 1.0, b"x", bad);
    let m = parse(&w).unwrap();
    assert_eq!(m.channel_id, None, "invalid hex is dropped by the encoder");
    // The wire does NOT contain min:channel (the field is absent entirely).
    assert!(!w.windows(11).any(|w| w == b"min:channel"));
}

// --- MSGR-EDITDEL B2: edit/delete wire ---

#[test]
fn build_edit_message_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let target = 1_700_000_123.5;
    let w = build_edit_message(&alice, bob_dest, 1.0, target, "исправлено");
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    let e = m.edit_ref.expect("edit_ref present");
    assert!((e.target_ts - target).abs() < 1e-9);
    assert_eq!(e.new_content, "исправлено");
    assert!(m.content.is_empty() && m.title.is_empty(), "meta-msg");
    assert!(m.delete_target_ts.is_none(), "edit ≠ delete");
    // Does not touch the other fields.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
    assert!(m.reaction.is_none());
    assert_eq!(m.channel_id, None);
}

#[test]
fn build_delete_message_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let target = 42.0;
    let w = build_delete_message(&alice, bob_dest, 2.0, target);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.delete_target_ts, Some(target));
    assert!(m.edit_ref.is_none(), "delete ≠ edit (no pair)");
    assert!(m.content.is_empty() && m.title.is_empty());
}

/// TASK-417: a request to delete the recipient's own message travels
/// under its own key, so it can never be read as the sender deleting its
/// message with the same stamp.
#[test]
fn build_delete_received_message_roundtrips_under_its_own_key() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let target = 43.25;
    let w = build_delete_received_message(&alice, bob_dest, 2.0, target);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.delete_received_ts, Some(target));
    assert_eq!(m.delete_target_ts, None, "not the sender's own message");
    assert!(m.content.is_empty() && m.title.is_empty(), "meta-msg");

    let own = parse(&build_delete_message(&alice, bob_dest, 2.0, target)).unwrap();
    assert_eq!(own.delete_received_ts, None, "control: the other key");
}

#[test]
fn build_without_edit_delete_is_byte_identical_to_pre_editdel() {
    // Regression: edit_ref+delete_target=None → bytes without the new keys.
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    assert!(!plain
        .windows(10)
        .any(|w| w == b"min:edit_t" || w == b"min:edit_c" || w == b"min:del_t"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    assert!(!with_ttl.windows(10).any(|w| w == b"min:edit_t"));
    let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
    assert!(!react
        .windows(9)
        .any(|w| w == b"min:del_t" || w == b"min:del_r"));
}

#[test]
fn edit_pair_partial_keys_dropped_atomic() {
    // Only min:edit_t without min:edit_c ⇒ edit_ref=None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .edit_ref
        .is_none());

    // Only min:edit_c — also invalid.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_str(&mut g, "min:edit_c").unwrap();
    rmp::encode::write_str(&mut g, "orphan").unwrap();
    assert!(parse(&wire_with_fields(b"x", &g))
        .unwrap()
        .edit_ref
        .is_none());
}

#[test]
fn edit_oversized_content_dropped_at_decode() {
    // 8193 bytes > MAX_EDIT_CONTENT_BYTES=8192 ⇒ content=None ⇒ the pair is invalid.
    let huge = "a".repeat((MAX_EDIT_CONTENT_BYTES + 1) as usize);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_c").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .edit_ref
        .is_none());
}

#[test]
fn delete_non_finite_ts_dropped() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:del_t").unwrap();
        rmp::encode::write_f64(&mut f, bad).unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .delete_target_ts
            .is_none());
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_str(&mut g, "min:del_r").unwrap();
        rmp::encode::write_f64(&mut g, bad).unwrap();
        assert!(parse(&wire_with_fields(b"x", &g))
            .unwrap()
            .delete_received_ts
            .is_none());
    }
}

#[test]
fn channel_id_decoded_alongside_other_min_fields_any_order() {
    let rid = "0123456789abcdef0123456789abcdef";
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    // Arbitrary order: channel before ttl and reply.
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, rid).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "q").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.channel_id.as_deref(), Some(rid));
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.reply_quote.as_deref(), Some("q"));
}

// --- GROUP-leave/remove-wire: min:rost_leave + min:rost_rem_r/_m ---

fn roster_id_hex() -> String {
    "0123456789abcdef0123456789abcdef".to_string()
}
fn member_identity_hex() -> String {
    // 128 hex chars.
    "00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff"
        .to_string()
}

#[test]
fn build_roster_leave_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let w = build_roster_leave(&alice, bob_dest, 1.0, &rid);
    let m = parse(&w).expect("parse leave");
    assert_eq!(m.roster_leave.as_deref(), Some(rid.as_str()));
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: meta only.
    assert!(m.roster_remove.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn build_roster_remove_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let mid = member_identity_hex();
    let w = build_roster_remove(&alice, bob_dest, 1.0, &rid, &mid);
    let m = parse(&w).expect("parse remove");
    let r = m.roster_remove.clone().expect("roster_remove present");
    assert_eq!(r.roster_id_hex, rid);
    assert_eq!(r.member_identity_hex, mid);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(m.roster_leave.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn no_roster_keys_byte_identical_to_pre_carry() {
    // Regression: build_with_ttl without rost_* must leave the wire
    // byte-identical to the build before carry.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let wire_with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    // The wire does NOT contain min:rost_leave / min:rost_rem_r/_m.
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_leave"));
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_r"));
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_m"));
}

#[test]
fn roster_remove_atomic_pair_missing_one_key_ignored() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Build a wire with ONE rost_rem_r and without rost_rem_m.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:rost_rem_r").unwrap();
    rmp::encode::write_str(&mut f, &roster_id_hex()).unwrap();
    // Use the existing wire helper from the tests module.
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    // Atomic pair: one key is not enough — the field is ignored.
    assert!(m.roster_remove.is_none());
    let _ = alice;
    let _ = bob_dest;
}

#[test]
fn roster_leave_invalid_hex_length_ignored() {
    let alice = PrivateIdentity::generate();
    let _ = alice;
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:rost_leave").unwrap();
    // Wrong length (4 hex instead of 32).
    rmp::encode::write_str(&mut f, "abcd").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.roster_leave.is_none());
}

// --- ONBOARD-3 join-wire: min:rost_join (+ paired min:channel) ---

#[test]
fn build_roster_join_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let owner_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let sig = [0x5Au8; ROSTER_JOIN_SIG_LEN];
    let w = build_roster_join(&alice, owner_dest, 1.0, &rid, &sig);
    let m = parse(&w).expect("parse join");
    assert_eq!(m.roster_join_sig, Some(sig), "signature travels in full");
    assert_eq!(
        m.channel_id.as_deref(),
        Some(rid.as_str()),
        "roster_id travels as a paired min:channel — the inbox skip relies on it",
    );
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: the neighbouring roster fields are not written.
    assert!(m.roster_leave.is_none());
    assert!(m.roster_remove.is_none());
    assert!(m.relayed_from.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// A control for the previous arm: a builder WITHOUT a join signature does not write the key
/// at all. Without it, "the field arrived" cannot be told from "the field is always written".
#[test]
fn channel_post_carries_no_join_key() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let w = build_channel_post(&alice, bob_dest, 1.0, b"post", &rid);
    let m = parse(&w).expect("parse post");
    assert_eq!(m.channel_id.as_deref(), Some(rid.as_str()));
    assert!(m.roster_join_sig.is_none());
    assert!(!w.windows(13).any(|c| c == b"min:rost_join"));
}

/// A lone signature without a channel label addresses zero rosters. Encode does not write such a
/// pair at all — checked by the BYTES of the wire, not by parsing: the parse silently ignores
/// what did get through as well.
#[test]
fn join_sig_without_channel_tag_is_not_written() {
    let alice = PrivateIdentity::generate();
    let owner_dest = [3u8; DESTINATION_LEN];
    let sig = [0x5Au8; ROSTER_JOIN_SIG_LEN];
    // The same builder, but with a deliberately invalid channel label: encode will
    // filter it out, and the signature must go out along with it.
    let w = build_roster_join(&alice, owner_dest, 1.0, "не-hex", &sig);
    assert!(
        !w.windows(13).any(|c| c == b"min:rost_join"),
        "without a valid min:channel the signature does not go on the wire",
    );
    let m = parse(&w).expect("parse");
    assert!(m.roster_join_sig.is_none());
    assert!(m.channel_id.is_none());
}

/// Forward-compat: a foreign signature length ⇒ the field is ignored, parse does not fail.
/// It is also a guard against a panic on a mismatched length.
#[test]
fn join_sig_of_wrong_length_ignored() {
    for len in [0usize, 32, 63, 65, 128] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:channel").unwrap();
        rmp::encode::write_str(&mut f, &roster_id_hex()).unwrap();
        rmp::encode::write_str(&mut f, "min:rost_join").unwrap();
        rmp::encode::write_bin(&mut f, &vec![0x11u8; len]).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(
            m.roster_join_sig.is_none(),
            "length {len} accepted, but must be rejected",
        );
        // The paired channel label survives meanwhile — exactly the field is ignored.
        assert!(m.channel_id.is_some(), "length {len}: channel tag lost");
    }
}

// --- GROUP-FS F3: KeyPackage exchange (min:kp_req / min:kp_resp) ---

#[test]
fn build_kp_request_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w = build_kp_request(&alice, bob_dest, 1.5);
    let m = parse(&w).expect("parse kp_req");
    assert!(m.kp_request, "kp_request marker must be true");
    assert!(m.kp_response.is_none(), "kp_response not written");
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: none of the ttl/reply/typing/etc. marks is set.
    assert_eq!(m.ttl_secs, None);
    assert!(!m.typing);
    assert!(m.roster_leave.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn build_kp_response_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Opaque KP bytes (a proxy for tls_codec(KeyPackage)). A real KP is
    // ~500 B; here we use non-magic 256 B bytes + sentinels.
    let kp: Vec<u8> = (0..256u32).map(|i| (i ^ 0xA5) as u8).collect();
    let w = build_kp_response(&alice, bob_dest, 2.0, &kp);
    let m = parse(&w).expect("parse kp_resp");
    assert!(!m.kp_request, "request marker not set");
    assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn kp_response_oversize_dropped_at_encode() {
    // Sender path: a KP longer than MAX_KP_RESP_BYTES is silently NOT written
    // to the wire (force-Resource-path semantic). The receiver sees "no field".
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
    let w = build_kp_response(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(
        m.kp_response.is_none(),
        "oversize KP must not reach the wire"
    );
    // The wire does NOT contain the key — meta_count=0 ⇒ still a valid LXMF.
    assert!(!w.windows(11).any(|w| w == b"min:kp_resp"));
}

#[test]
fn kp_response_oversize_dropped_at_decode() {
    // Receiver: even if a malicious sender ignored the cap and wrote a larger
    // blob — the receiver ignores it (DoS resistance).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    // The cap exceeded by exactly 1 byte.
    let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse must not fail on adversarial blob");
    assert!(m.kp_response.is_none(), "receiver dropped oversize KP");
}

#[test]
fn kp_response_at_cap_accepted() {
    // Boundary: exactly MAX_KP_RESP_BYTES — accepted. This pins the cap
    // in the decode invariant.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let kp: Vec<u8> = vec![0x42; MAX_KP_RESP_BYTES as usize];
    let w = build_kp_response(&alice, bob_dest, 1.0, &kp);
    let m = parse(&w).expect("parse");
    assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
}

#[test]
fn no_kp_keys_byte_identical_to_pre_f3() {
    // Regression: all former builders without kp_* must leave the wire
    // byte-identical to the build before F3. We check 4 key ones: build,
    // build_with_ttl, build_with_fields, build_typing.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let with_reply = build_with_fields(&alice, bob_dest, 1.0, b"hi", None, Some("q"));
    let typing = build_typing(&alice, bob_dest, 1.0);
    for w in [&plain, &with_ttl, &with_reply, &typing] {
        assert!(
            !w.windows(10)
                .any(|s| s == b"min:kp_req" || s == b"min:kp_res"),
            "wire must not contain kp_* keys"
        );
    }
}

// --- SCRSEC-2: min:noss (screen policy A) + min:ss_taken (notification) ---

#[test]
fn build_screen_policy_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for want in [true, false] {
        let w = build_screen_policy(&alice, bob_dest, 1.0, want, false);
        let m = parse(&w).expect("parse screen_policy");
        assert_eq!(m.noss, Some(want));
        assert!(m.title.is_empty() && m.content.is_empty());
        // SEC-5 surface: meta only, the neighbouring markers are not touched.
        assert!(!m.ss_taken && !m.typing);
        verify(&m, &alice.public(), &w).expect("verify signature");
    }
}

// --- MSGR-PROFILE (unit 16): min:avatar, the micro-avatar over the network ---

/// THE "AFTER" ARM: an avatar within the ceiling arrives byte for byte.
#[test]
fn avatar_roundtrip_within_cap() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let webp: Vec<u8> = (0..MAX_AVATAR_BYTES as u8).collect();
    let w = build_avatar(&alice, bob_dest, 1.0, &webp);
    let m = parse(&w).expect("parse avatar");
    assert_eq!(m.avatar.as_deref(), Some(webp.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// THE RECEIVE CAP: one byte longer than the ceiling — there is no avatar at all. We do not
/// truncate:
/// a truncated WebP is a broken picture, not a small one.
#[test]
fn avatar_over_the_cap_is_dropped_not_truncated() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let too_big = vec![7u8; MAX_AVATAR_BYTES + 1];
    let w = build_avatar(&alice, bob_dest, 1.0, &too_big);
    let m = parse(&w).expect("parse");
    assert_eq!(m.avatar, None, "ceiling exceeded ⇒ no field");
    assert!(
        !w.windows(10).any(|s| s == b"min:avatar"),
        "such an avatar is not written to the wire either"
    );
}

/// CONTROL: the key does not leak into neighbouring packets, and an empty avatar is not
/// an avatar (otherwise "there is a photo, but of zero length" would become a separate
/// state that cannot be told apart from "there is no photo").
#[test]
fn control_avatar_key_absent_elsewhere_and_empty_is_none() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for w in [
        build(&alice, bob_dest, 1.0, b"hi"),
        build_typing(&alice, bob_dest, 1.0),
        build_screen_policy(&alice, bob_dest, 1.0, true, true),
    ] {
        assert!(!w.windows(10).any(|s| s == b"min:avatar"));
        assert_eq!(parse(&w).expect("parse").avatar, None);
    }
    let empty = build_avatar(&alice, bob_dest, 1.0, &[]);
    assert_eq!(parse(&empty).expect("parse").avatar, None);
}

// --- FWD-POLICY (unit 15): min:nofwd in the same policy message ---

/// THE "AFTER" ARM: both policy flags arrive independently of each other.
/// Four combinations, so that "arrived" is not confused with "matched".
#[test]
fn policy_carries_both_flags_independently() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for noss in [true, false] {
        for nofwd in [true, false] {
            let w = build_screen_policy(&alice, bob_dest, 1.0, noss, nofwd);
            let m = parse(&w).expect("parse policy");
            assert_eq!(m.noss, Some(noss), "screen-policy corrupted");
            assert_eq!(m.nofwd, Some(nofwd), "forward-policy corrupted");
            assert!(m.title.is_empty() && m.content.is_empty());
            verify(&m, &alice.public(), &w).expect("verify signature");
        }
    }
}

/// THE "BEFORE" ARM: a packet from an old client — the same policy WITHOUT the `min:nofwd` key
/// (exactly what the former builder collected: `nofwd` defaults to `None`).
/// It is read as "did not ask", not as "asked false" and not as an error.
#[test]
fn arm_before_policy_without_the_key_reads_as_not_asked() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let payload = encode_payload(EncodePayloadArgs {
        timestamp: 1.0,
        noss: Some(true),
        ..Default::default()
    });
    let w = assemble_signed_wire(&alice, bob_dest, &payload);
    assert!(
        !w.windows(9).any(|s| s == b"min:nofwd"),
        "the 'before' arm must have no new key — otherwise it is not 'before'"
    );
    let m = parse(&w).expect("parse old policy");
    assert_eq!(m.noss, Some(true), "old flag is read as before");
    assert_eq!(m.nofwd, None, "no new key existed ⇒ None");
}

/// CONTROL: the new key does not appear in packets that do not carry it:
/// an ordinary message, typing and the screenshot notification stay as before
/// (mirror of `no_kp_keys_byte_identical_to_pre_f3`).
#[test]
fn control_nofwd_key_absent_from_other_builders() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let typing = build_typing(&alice, bob_dest, 1.0);
    let ss = build_screenshot_taken(&alice, bob_dest, 1.0);
    for w in [&plain, &typing, &ss] {
        assert!(
            !w.windows(9).any(|s| s == b"min:nofwd"),
            "the policy key must not leak into foreign packets"
        );
        assert_eq!(parse(w).expect("parse").nofwd, None);
    }
}

#[test]
fn build_screenshot_taken_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w = build_screenshot_taken(&alice, bob_dest, 1.0);
    let m = parse(&w).expect("parse screenshot_taken");
    assert!(m.ss_taken);
    assert_eq!(m.noss, None);
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn no_scrsec_keys_byte_identical() {
    // Regression: builders without scrsec do not contain min:noss / min:ss_taken
    // ⇒ the wire is byte-identical to before (append-at-end of the meta map).
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let typing = build_typing(&alice, bob_dest, 1.0);
    for w in [&plain, &with_ttl, &typing] {
        assert!(!w.windows(8).any(|s| s == b"min:noss"));
        assert!(!w.windows(11).any(|s| s == b"min:ss_take"));
    }
}

#[test]
fn scrsec_forward_compat_non_bool_ignored() {
    // A foreign client with min:noss=str / min:ss_taken=str ⇒ noss=None,
    // ss_taken=false (parse does not fail, forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:noss").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    rmp::encode::write_str(&mut f, "min:ss_taken").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse");
    assert_eq!(m.noss, None);
    assert!(!m.ss_taken);
}

#[test]
fn scrsec_coexists_with_other_min_fields_any_order() {
    // Adversarial wire: min:ttl_s + min:noss(false) in arbitrary
    // order (parse is order-independent). Both are extracted.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:noss").unwrap();
    rmp::encode::write_bool(&mut f, false).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse");
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.noss, Some(false));
}

#[test]
fn kp_keys_coexist_with_other_min_fields_any_order() {
    // Adversarial wire: 0xFD with min:ttl_s + min:kp_req + min:kp_resp
    // in arbitrary order (parse is order-independent). All three
    // must be extracted.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    // Deliberately "wrong" order: kp_resp → ttl → kp_req.
    let kp_bytes = b"opaque-keypackage-bytes-here";
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.ttl_secs, Some(60));
    assert!(m.kp_request);
    assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
}

#[test]
fn kp_request_wrong_type_ignored() {
    // Forward-compat: a foreign client with min:kp_req=str ⇒ kp_request=false.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(!m.kp_request);
}

#[test]
fn kp_response_wrong_type_ignored() {
    // min:kp_resp = str (not bin) ⇒ parse does not fail, the field is dropped.
    // (read_bin_or_str technically accepts str, but that is OK — the point
    // is that parse does not fail on an adversarial type).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    // An integer instead of bin ⇒ a forward-compat drop.
    rmp::encode::write_uint(&mut f, 42).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.kp_response.is_none());
}

// --- GROUP-FS F4: MLS Welcome (min:mls_welcome) ---

#[test]
fn build_mls_welcome_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // A proxy for tls_codec Welcome bytes; a real size of ~1.5-2.5 KB is
    // tested by the golden in min-node/tests/group_first_welcome_e2e.rs.
    let welcome: Vec<u8> = (0..1024u32).map(|i| (i ^ 0xC3) as u8).collect();
    let w = build_mls_welcome(&alice, bob_dest, 3.0, &welcome).expect("fits the cap");
    let m = parse(&w).expect("parse welcome");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(!m.kp_request);
    assert!(m.kp_response.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: this test is REVERSED. Until 2026-09-21 it
/// was called `welcome_oversize_dropped_at_encode` and required that a Welcome past
/// the cap silently NOT reach the wire — that is, it pinned as expected exactly the
/// behaviour that made the group stop admitting people without telling anyone
/// about it. The requirement is now different: **a named refusal**.
#[test]
fn welcome_oversize_is_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    let err = build_mls_welcome(&alice, bob_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        GroupMetaTooLarge::Welcome {
            len: (MAX_WELCOME_CARRIED_BYTES as usize) + 1,
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
        "refusal must name both the length and the cap: without them the sender has nothing to show"
    );
    // Exactly at the ceiling — passes: the boundary is named, not "somewhere there".
    build_mls_welcome(&alice, bob_dest, 1.0, &huge[..huge.len() - 1])
        .expect("exactly at the ceiling the assembler must write");
}

#[test]
fn welcome_oversize_dropped_at_decode() {
    // Adversarial: the sender ignored the cap ⇒ the receiver drops it anyway.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse must not fail");
    assert!(m.mls_welcome.is_none());
}

#[test]
fn welcome_at_cap_accepted() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w_bytes: Vec<u8> = vec![0x77; MAX_WELCOME_BYTES as usize];
    let w = build_mls_welcome(&alice, bob_dest, 1.0, &w_bytes).expect("fits the cap");
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_welcome.as_deref(), Some(w_bytes.as_slice()));
}

#[test]
fn no_welcome_key_byte_identical_to_pre_f4() {
    // Regression: all former builders without mls_welcome remain byte-identical.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let kp_req = build_kp_request(&alice, bob_dest, 1.0);
    let kp_resp = build_kp_response(&alice, bob_dest, 1.0, b"opaque-kp");
    for w in [&plain, &with_ttl, &kp_req, &kp_resp] {
        assert!(
            !w.windows(15).any(|s| s == b"min:mls_welcome"),
            "wire must NOT contain min:mls_welcome"
        );
    }
}

#[test]
fn welcome_coexists_with_kp_resp() {
    // Adversarially: 0xFD with min:kp_resp + min:mls_welcome at the same time
    // (an illogical but wire-valid scenario). The parser extracts both.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    let kp_bytes = b"kp";
    let welcome_bytes = b"welcome-blob";
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
}

// --- GROUP-FS F6 S1: MLS Commit (min:mls_commit) ---

#[test]
fn build_mls_commit_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // A proxy for tls_codec Commit bytes; the real-MLS golden is in
    // min-node/tests/commit_lxmf_golden.rs.
    let commit: Vec<u8> = (0..768u32).map(|i| (i ^ 0xA5) as u8).collect();
    let w = build_mls_commit(&alice, bob_dest, 5.0, &commit).expect("fits the cap");
    let m = parse(&w).expect("parse commit");
    assert_eq!(m.mls_commit.as_deref(), Some(commit.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(m.mls_welcome.is_none());
    assert!(m.group_msg.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// A mirror of [`welcome_oversize_is_refused_at_build`] for the Commit; the same
/// reversal of the requirement (`commit_oversize_dropped_at_encode` until 2026-09-21).
#[test]
fn commit_oversize_is_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_CARRIED_BYTES as usize) + 1];
    let err = build_mls_commit(&alice, bob_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        GroupMetaTooLarge::Commit {
            len: (MAX_COMMIT_CARRIED_BYTES as usize) + 1,
            cap: MAX_COMMIT_CARRIED_BYTES,
        },
    );
    build_mls_commit(&alice, bob_dest, 1.0, &huge[..huge.len() - 1])
        .expect("exactly at the ceiling the assembler must write");
}

#[test]
fn commit_oversize_dropped_at_decode() {
    // Adversarial: the sender ignored the cap ⇒ the receiver drops it anyway.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse must not fail");
    assert!(m.mls_commit.is_none());
}

#[test]
fn no_commit_key_byte_identical_to_pre_f6() {
    // Regression: all former builders without mls_commit remain byte-identical —
    // the key does NOT appear on the wire when the field is not requested.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let kp_req = build_kp_request(&alice, bob_dest, 1.0);
    let welcome = build_mls_welcome(&alice, bob_dest, 1.0, b"welcome-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &kp_req, &welcome] {
        assert!(
            !w.windows(14).any(|s| s == b"min:mls_commit"),
            "wire must NOT contain min:mls_commit"
        );
    }
}

// --- GROUP-FS F6 S4: Welcome relay (min:mls_welcome_relay) ---

#[test]
fn build_mls_welcome_relay_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [4u8; DESTINATION_LEN]; // relayer (existing member)
    let carol_target = [9u8; DESTINATION_LEN]; // new member
    let welcome: Vec<u8> = (0..512u32).map(|i| (i ^ 0x55) as u8).collect();
    let gid = b"test-gid-32-bytes-padding-zzzzzz".to_vec();
    let w = build_mls_welcome_relay(
        &alice,
        bob_dest,
        7.0,
        &carol_target,
        &welcome,
        &gid,
        &[bob_dest; crate::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let m = parse(&w).expect("parse relay");
    let relay = m.welcome_relay.clone().expect("welcome_relay parsed");
    assert_eq!(relay.target_dest_hash, carol_target);
    assert_eq!(relay.welcome_bytes, welcome);
    assert_eq!(relay.group_id, gid);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(
        m.mls_welcome.is_none(),
        "relay must not populate mls_welcome"
    );
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner anchor left the wire in a
/// hard cutover, and nothing reads its key any more. A peer still sending it
/// must not break the message it rides on: the key is skipped like any other
/// unknown `min:` key, and the Welcome next to it still parses.
#[test]
fn legacy_welcome_owner_sig_key_is_ignored_on_decode() {
    let welcome: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, &welcome).unwrap();
    rmp::encode::write_str(&mut f, "min:welcome_owner_sig").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, &[0xABu8; min_identity::HYBRID_PUBLIC_LEN]).unwrap();
    rmp::encode::write_bin(&mut f, &[0xCDu8; 64]).unwrap();
    let wire = wire_with_fields(b"", &f);

    let m = parse(&wire).expect("a legacy anchor key does not break parsing");
    assert_eq!(
        m.mls_welcome.as_deref(),
        Some(welcome.as_slice()),
        "the Welcome beside the legacy key still arrives"
    );
    assert!(m.welcome_relay.is_none() && m.mls_commit.is_none());
}

/// A direct Welcome (owner → newcomer) — GROUP-BURST-ANCHOR-FROM-RATCHET-TREE:
/// the same plain form every carrier sends, with no owner field.
///
/// A byte golden, not just a round-trip: the scene is deterministic as a whole
/// (`from_seeds` + a fixed welcome + Ed25519 is deterministic per
/// RFC 8032), so the SHA-256 of the whole wire is pinned. Any change of the key order,
/// the timestamp encoding or the composition of the meta map breaks the pin here, and
/// not at the recipient.
#[test]
fn build_mls_welcome_golden_bytes() {
    use sha2::{Digest, Sha256};

    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();

    let wire = build_mls_welcome(&owner(), [0x11u8; DESTINATION_LEN], 42.0, &welcome)
        .expect("fits the cap");

    // Measurement 2026-09-13; the SHA-256 of the wire — as integer literals.
    const GOLDEN_WIRE_LEN: usize = 449;
    const GOLDEN_WIRE_SHA256: [u8; 32] = [
        0x62, 0x3A, 0x1A, 0xDC, 0xC9, 0xCB, 0x32, 0x1C, 0x4D, 0x12, 0x71, 0x3F, 0xA0, 0xFB, 0x59,
        0x59, 0x52, 0x31, 0x5D, 0x4F, 0x20, 0x4C, 0xED, 0x3B, 0x2F, 0x6B, 0x3E, 0x0D, 0xC5, 0x0B,
        0x87, 0xE7,
    ];
    assert_eq!(wire.len(), GOLDEN_WIRE_LEN, "wire length changed");
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        &GOLDEN_WIRE_SHA256[..],
        "welcome bytes changed — this is the wire format, recheck the pin by eye"
    );

    // What exactly is pinned: one welcome and nothing else.
    let m = parse(&wire).expect("parse welcome");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
    assert!(m.welcome_relay.is_none() && m.mls_commit.is_none());
    assert!(m.title.is_empty() && m.content.is_empty());
    for legacy_key in [&b"min:welcome_owner_sig"[..], &b"min:mls_welcome_owner"[..]] {
        assert!(
            !wire.windows(legacy_key.len()).any(|w| w == legacy_key),
            "owner field {} is back on the wire",
            String::from_utf8_lossy(legacy_key)
        );
    }
    verify(&m, &owner().public(), &wire).expect("verify");
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: the single packet of an add-member burst.
///
/// It introduces no new keys on the wire — what is new here is a COMBINATION of two
/// existing ones (`min:mls_commit`, `min:mls_welcome_relay`) in one
/// message; the owner anchor has been removed from it (GROUP-BURST-ANCHOR-FROM-RATCHET-TREE).
/// A combination is also a wire format: the key order in the meta map is fixed by the
/// order of writing, and a permutation would break byte-exactness at the recipient. Hence the
/// pin is byte-level.
#[test]
fn build_mls_add_burst_golden_bytes() {
    use sha2::{Digest, Sha256};

    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();
    let commit: Vec<u8> = (0..200u32).map(|i| (i ^ 0x3C) as u8).collect();
    let group_id: Vec<u8> = (0..16u8).collect();
    let target = [0x2Au8; DESTINATION_LEN];

    let wire = build_mls_add_burst(
        &owner(),
        [0x11u8; DESTINATION_LEN],
        42.0,
        &target,
        &welcome,
        &group_id,
        &commit,
        &[[0x11u8; DESTINATION_LEN]; crate::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");

    // Measurement 2026-10-05 (TASK-234: +3·24 B of addresses and 2 B of bin header to the
    // 717 B measurement of 2026-09-13); the SHA-256 of the wire — as integer literals.
    const GOLDEN_WIRE_LEN: usize = 791;
    const GOLDEN_WIRE_SHA256: [u8; 32] = [
        0xC6, 0x42, 0xB8, 0x15, 0x95, 0xAF, 0x24, 0x3F, 0xFB, 0xBF, 0x23, 0xB4, 0xDF, 0xBF, 0x0C,
        0x45, 0x6A, 0x4D, 0xF0, 0xB2, 0xD8, 0x23, 0x25, 0xD5, 0x7E, 0x4A, 0x3A, 0x18, 0x88, 0x40,
        0xA5, 0xDD,
    ];
    assert_eq!(wire.len(), GOLDEN_WIRE_LEN, "wire length changed");
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        &GOLDEN_WIRE_SHA256[..],
        "volley packet bytes changed — this is the wire format, recheck the pin by eye"
    );

    // What exactly is pinned: two fields in one message and nothing else.
    let m = parse(&wire).expect("parse add-burst");
    assert_eq!(m.mls_commit.as_deref(), Some(commit.as_slice()));
    let relay = m.welcome_relay.clone().expect("relay present");
    assert_eq!(relay.target_dest_hash, target);
    assert_eq!(relay.welcome_bytes, welcome);
    assert_eq!(relay.group_id, group_id);
    assert!(
        m.mls_welcome.is_none(),
        "Welcome travels INSIDE the relay triple — there must be no second copy on the wire"
    );
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &owner().public(), &wire).expect("verify");

    // The key order in the meta map is a red line: commit, then relay.
    // It is checked by the positions on the wire, not by eye through the code.
    let pos = |k: &str| {
        wire.windows(k.len())
            .position(|w| w == k.as_bytes())
            .unwrap_or_else(|| panic!("key {k} not found on the wire"))
    };
    assert!(
        pos(MIN_MLS_COMMIT_KEY) < pos(MIN_MLS_WELCOME_RELAY_KEY),
        "min:mls_commit must go before min:mls_welcome_relay"
    );
}

/// An independent msgpack reader: exactly as much of the specification as is needed
/// to walk the frame, and **not one call to our decoders**.
///
/// Why it exists. The golden test above pins the length and SHA-256 of the wire, and checks the
/// shape through `parse` — that is, our own `extract_min_fields` is at once both the thing checked
/// and the checker. Such a test catches a regression ("the bytes are not what they were
/// yesterday"), but does not catch a consistent error: if the encoder and the decoder diverged from
/// msgpack in the same way, both would stay silent. A cross-test against python-LXMF cannot exist
/// here — there are no `min:*` keys upstream by construction — so the loop is closed by a second,
/// independent reading.
struct RawMsgpack<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> RawMsgpack<'a> {
    fn byte(&mut self) -> u8 {
        let v = self.b[self.i];
        self.i += 1;
        v
    }

    fn be(&mut self, n: usize) -> usize {
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | self.byte() as usize;
        }
        v
    }

    fn array_len(&mut self) -> usize {
        match self.byte() {
            t @ 0x90..=0x9f => (t & 0x0f) as usize,
            0xdc => self.be(2),
            0xdd => self.be(4),
            t => panic!("expected array, found tag {t:#04x}"),
        }
    }

    fn map_len(&mut self) -> usize {
        match self.byte() {
            t @ 0x80..=0x8f => (t & 0x0f) as usize,
            0xde => self.be(2),
            0xdf => self.be(4),
            t => panic!("expected map, found tag {t:#04x}"),
        }
    }

    fn str(&mut self) -> String {
        let n = match self.byte() {
            t @ 0xa0..=0xbf => (t & 0x1f) as usize,
            0xd9 => self.be(1),
            0xda => self.be(2),
            0xdb => self.be(4),
            t => panic!("expected str, found tag {t:#04x}"),
        };
        let s = String::from_utf8(self.b[self.i..self.i + n].to_vec()).expect("utf-8");
        self.i += n;
        s
    }

    fn bin(&mut self) -> &'a [u8] {
        let n = match self.byte() {
            0xc4 => self.be(1),
            0xc5 => self.be(2),
            0xc6 => self.be(4),
            t => panic!("expected bin, found tag {t:#04x}"),
        };
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        s
    }

    fn uint(&mut self) -> u64 {
        match self.byte() {
            t @ 0x00..=0x7f => t as u64,
            0xcc => self.be(1) as u64,
            0xcd => self.be(2) as u64,
            0xce => self.be(4) as u64,
            0xcf => self.be(8) as u64,
            t => panic!("expected uint, found tag {t:#04x}"),
        }
    }

    fn skip(&mut self) {
        let t = self.byte();
        match t {
            0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => {}
            0xcc | 0xd0 => self.i += 1,
            0xcd | 0xd1 => self.i += 2,
            0xca | 0xce | 0xd2 => self.i += 4,
            0xcb | 0xcf | 0xd3 => self.i += 8,
            0xa0..=0xbf => self.i += (t & 0x1f) as usize,
            0xd9 | 0xc4 => {
                let n = self.be(1);
                self.i += n;
            }
            0xda | 0xc5 => {
                let n = self.be(2);
                self.i += n;
            }
            0xdb | 0xc6 => {
                let n = self.be(4);
                self.i += n;
            }
            0x90..=0x9f => {
                for _ in 0..(t & 0x0f) {
                    self.skip();
                }
            }
            0xdc => {
                let n = self.be(2);
                for _ in 0..n {
                    self.skip();
                }
            }
            0x80..=0x8f => {
                for _ in 0..(t & 0x0f) * 2 {
                    self.skip();
                }
            }
            0xde => {
                let n = self.be(2);
                for _ in 0..n * 2 {
                    self.skip();
                }
            }
            t => panic!("skip: unsupported tag {t:#04x}"),
        }
    }
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: the shape of the burst frame, read by **not our**
/// parser. It complements `build_mls_add_burst_golden_bytes`: that one pins
/// the bytes, this one — that the bytes mean exactly what we think.
#[test]
fn add_burst_wire_shape_read_independently() {
    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();
    let commit: Vec<u8> = (0..200u32).map(|i| (i ^ 0x3C) as u8).collect();
    let group_id: Vec<u8> = (0..16u8).collect();
    let target = [0x2Au8; DESTINATION_LEN];

    let wire = build_mls_add_burst(
        &owner(),
        [0x11u8; DESTINATION_LEN],
        42.0,
        &target,
        &welcome,
        &group_id,
        &commit,
        &[[0x11u8; DESTINATION_LEN]; crate::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");

    // The header is of fixed length: dest ‖ src ‖ signature. Then the payload.
    let mut r = RawMsgpack {
        b: &wire,
        i: DESTINATION_LEN * 2 + SIGNATURE_LEN,
    };

    assert_eq!(
        r.array_len(),
        4,
        "payload LXMF = [timestamp, title, content, fields]"
    );
    r.skip(); // timestamp
    r.skip(); // title
    r.skip(); // content

    // fields: the single key 0xFD, the value is a meta map.
    assert_eq!(
        r.map_len(),
        1,
        "volley has neither attachments nor an image"
    );
    assert_eq!(r.uint(), 0xFD, "field-id of user meta");

    // Two keys and their order — the same red line pinned by the bytes above,
    // but read from the structure, not by a substring search over the wire.
    assert_eq!(r.map_len(), 2, "exactly two fields and nothing else");

    assert_eq!(r.str(), MIN_MLS_COMMIT_KEY);
    assert_eq!(r.bin(), commit.as_slice(), "commit travels as one bin");

    assert_eq!(r.str(), MIN_MLS_WELCOME_RELAY_KEY);
    assert_eq!(
        r.array_len(),
        4,
        "relay: target, welcome, group_id, forwarders"
    );
    assert_eq!(r.bin(), &target[..]);
    assert_eq!(r.bin(), welcome.as_slice());
    assert_eq!(r.bin(), group_id.as_slice());
    assert_eq!(
        r.bin(),
        [[0x11u8; DESTINATION_LEN]; crate::WELCOME_FORWARDERS].concat(),
        "TASK-234: the forwarders ride as one bin of fixed length"
    );

    assert_eq!(
        r.i,
        wire.len(),
        "not a single byte left on the wire after meta"
    );
}

/// MSGR-DELIVERY: an ACK round-trip — the hash arrives whole and the signature matches.
#[test]
fn delivery_ack_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [0x7Au8; DESTINATION_LEN];
    let msg_hash = [0x5Cu8; DELIVERY_ACK_LEN];
    let w = build_delivery_ack(&alice, bob_dest, 3.5, &msg_hash);
    let m = parse(&w).expect("parse delivery ack");
    assert_eq!(m.delivery_ack, Some(msg_hash));
    assert!(m.content.is_empty() && m.title.is_empty(), "ACK — meta-msg");
    verify(&m, &alice.public(), &w).expect("verify");
}

/// An ordinary message does not carry `min:ack` — otherwise the recipient would take
/// the body for a confirmation and silently drop it instead of showing it in the chat.
#[test]
fn ordinary_message_has_no_delivery_ack() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [1u8; DESTINATION_LEN];
    let w = build(&alice, bob_dest, 1.0, b"hello");
    let m = parse(&w).expect("parse");
    assert!(m.delivery_ack.is_none());
    assert!(!w.windows(7).any(|s| s == b"min:ack"));
}

/// Forward-compat/fuzz: a value that is not 16 bytes ⇒ the field is silently ignored,
/// parse does not fail (the general contract of the `min:` fields).
#[test]
fn delivery_ack_wrong_length_ignored() {
    for bad in [0usize, 8, 15, 17, 32] {
        let mut buf = Vec::new();
        rmp::encode::write_bin(&mut buf, &vec![0xEEu8; bad]).unwrap();
        assert!(
            parse_delivery_ack_slice(&buf).is_none(),
            "length {bad} must be rejected",
        );
    }
    // Exactly 16 — accepted (a control, so that the test is not always None).
    let mut ok = Vec::new();
    rmp::encode::write_bin(&mut ok, &[0xEEu8; DELIVERY_ACK_LEN]).unwrap();
    assert_eq!(
        parse_delivery_ack_slice(&ok),
        Some([0xEEu8; DELIVERY_ACK_LEN])
    );
}

/// TASK-338: a "downloaded" receipt round-trips signed, as a meta message,
/// and an ordinary message never carries one.
#[test]
fn file_got_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [0x7Au8; DESTINATION_LEN];
    let file_id = [0x3Fu8; FILE_REF_ID_LEN];
    let w = build_file_got(&alice, bob_dest, 3.5, &file_id);
    let m = parse(&w).expect("parse file_got");
    assert_eq!(m.file_got, Some(file_id));
    assert!(m.delivery_ack.is_none());
    assert!(m.content.is_empty() && m.title.is_empty(), "a meta message");
    verify(&m, &alice.public(), &w).expect("verify");

    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(parse(&plain).expect("parse").file_got.is_none());
    assert!(!plain.windows(12).any(|s| s == b"min:file_got"));
}

/// TASK-426: the `min:heard` value as the wire carries it: an array of f64.
fn heard_value(stamps: &[f64]) -> Vec<u8> {
    let mut v = Vec::new();
    rmp::encode::write_array_len(&mut v, stamps.len() as u32).unwrap();
    for &t in stamps {
        rmp::encode::write_f64(&mut v, t).unwrap();
    }
    v
}

/// TASK-426: a "heard" receipt round-trips signed as a meta message, with
/// one voice and with several, and its 0xFD map holds exactly the key and
/// the array of f64; an ordinary message never carries the key.
#[test]
fn heard_receipt_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let mut probed = 0usize;
    for stamps in [
        vec![1_700_000_123.456],
        vec![1_700_000_100.25, 1_700_000_050.5, 1_700_000_200.75],
    ] {
        let w = build_heard_receipt(&alice, bob_dest, 9.0, &stamps);
        let m = parse(&w).expect("parse heard");
        verify(&m, &alice.public(), &w).expect("signed");
        assert_eq!(m.heard, stamps, "every stamp in its order");
        assert!(m.content.is_empty() && m.title.is_empty(), "a meta message");
        assert_eq!(m.read_to, None, "not a read cursor");
        let mut meta = Vec::new();
        rmp::encode::write_map_len(&mut meta, 1).unwrap();
        rmp::encode::write_str(&mut meta, "min:heard").unwrap();
        meta.extend_from_slice(&heard_value(&stamps));
        assert!(
            w.windows(meta.len()).any(|s| s == meta.as_slice()),
            "0xFD = {{min:heard: [f64; {}]}}",
            stamps.len()
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "execution note: both receipts built");

    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(parse(&plain).expect("parse").heard.is_empty());
    assert!(!plain.windows(9).any(|s| s == b"min:heard"));
}

/// TASK-426: the decoder takes a list of 1..=cap finite f64 and nothing else;
/// one bad entry refuses the whole list. A refused value does not break the
/// parse: the neighbouring key is still read.
#[test]
fn heard_decoder_refuses_garbage() {
    let ok = heard_value(&[1.5, 2.5]);
    assert_eq!(parse_heard_slice(&ok), Some(vec![1.5, 2.5]), "the control");

    let mut scalar = Vec::new();
    rmp::encode::write_f64(&mut scalar, 1.5).unwrap();
    let mut with_str = Vec::new();
    rmp::encode::write_array_len(&mut with_str, 2).unwrap();
    rmp::encode::write_f64(&mut with_str, 1.5).unwrap();
    rmp::encode::write_str(&mut with_str, "x").unwrap();
    let mut with_int = Vec::new();
    rmp::encode::write_array_len(&mut with_int, 1).unwrap();
    rmp::encode::write_uint(&mut with_int, 7).unwrap();
    let mut with_f32 = Vec::new();
    rmp::encode::write_array_len(&mut with_f32, 1).unwrap();
    rmp::encode::write_f32(&mut with_f32, 1.5).unwrap();
    let mut truncated = heard_value(&[1.5, 2.5]);
    truncated.truncate(truncated.len() - 1);
    let over_cap = heard_value(&[1.0; MAX_HEARD_PER_RECEIPT + 1]);
    let bad: [(&str, Vec<u8>); 9] = [
        ("scalar", scalar),
        ("str entry", with_str),
        ("int entry", with_int),
        ("f32 entry", with_f32),
        ("NaN entry", heard_value(&[1.0, f64::NAN])),
        ("inf entry", heard_value(&[f64::INFINITY])),
        ("empty", heard_value(&[])),
        ("over the cap", over_cap),
        ("truncated", truncated),
    ];
    for (what, v) in &bad {
        assert_eq!(parse_heard_slice(v), None, "{what}");
    }
    let at_cap = heard_value(&[1.0; MAX_HEARD_PER_RECEIPT]);
    assert_eq!(
        parse_heard_slice(&at_cap).map(|v| v.len()),
        Some(MAX_HEARD_PER_RECEIPT)
    );

    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:heard").unwrap();
    rmp::encode::write_str(&mut f, "not-a-list").unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 7).unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse does not fail");
    assert!(m.heard.is_empty());
    assert_eq!(m.ttl_secs, Some(7));
}

/// TASK-426: the builder writes no key for a list the decoder would refuse.
#[test]
fn heard_builder_writes_no_key_for_a_list_it_would_refuse() {
    let alice = PrivateIdentity::generate();
    let dest = [0x11u8; DESTINATION_LEN];
    for stamps in [vec![], vec![1.0; MAX_HEARD_PER_RECEIPT + 1], vec![f64::NAN]] {
        let w = build_heard_receipt(&alice, dest, 1.0, &stamps);
        assert!(
            !w.windows(9).any(|s| s == b"min:heard"),
            "{} stamps",
            stamps.len()
        );
    }
}

/// TASK-338: a value that is not exactly a file id is ignored.
#[test]
fn file_got_of_another_length_is_ignored() {
    for bad in [0usize, 16, 31, 33] {
        let mut buf = Vec::new();
        rmp::encode::write_bin(&mut buf, &vec![0xEEu8; bad]).unwrap();
        assert!(parse_file_got_slice(&buf).is_none(), "length {bad}");
    }
    let mut ok = Vec::new();
    rmp::encode::write_bin(&mut ok, &[0xEEu8; FILE_REF_ID_LEN]).unwrap();
    assert_eq!(parse_file_got_slice(&ok), Some([0xEEu8; FILE_REF_ID_LEN]));
}

/// The same reversal on the relay triple and on the burst: both carry a Welcome, and both
/// used to lose it silently together with the whole field.
#[test]
fn relay_and_burst_oversize_are_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [4u8; DESTINATION_LEN];
    let carol = [9u8; DESTINATION_LEN];
    let huge_w: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    let huge_c: Vec<u8> = vec![0u8; (MAX_COMMIT_CARRIED_BYTES as usize) + 1];
    let gid = b"gid".to_vec();
    assert_eq!(
        build_mls_welcome_relay(
            &alice,
            bob_dest,
            1.0,
            &carol,
            &huge_w,
            &gid,
            &[bob_dest; crate::WELCOME_FORWARDERS]
        )
        .expect_err("relay must refuse"),
        GroupMetaTooLarge::Welcome {
            len: huge_w.len(),
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
    );
    assert_eq!(
        build_mls_add_burst(
            &alice,
            bob_dest,
            1.0,
            &carol,
            &huge_w,
            &gid,
            b"c",
            &[bob_dest; crate::WELCOME_FORWARDERS]
        )
        .expect_err("burst must refuse an oversize Welcome"),
        GroupMetaTooLarge::Welcome {
            len: huge_w.len(),
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
    );
    // The second half of the burst is checked separately: a packet without a Commit is
    // again two different packets, not one, and it must not be lost silently in the same
    // way.
    assert_eq!(
        build_mls_add_burst(
            &alice,
            bob_dest,
            1.0,
            &carol,
            b"w",
            &gid,
            &huge_c,
            &[bob_dest; crate::WELCOME_FORWARDERS]
        )
        .expect_err("burst must refuse an oversize Commit"),
        GroupMetaTooLarge::Commit {
            len: huge_c.len(),
            cap: MAX_COMMIT_CARRIED_BYTES,
        },
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT` step 2: the same field is read by two
/// ceilings, and the CARRIER chooses the ceiling.
///
/// The artifact is taken between the two caps: the strict parse (a single packet) must
/// lose it — exactly yesterday's behaviour and today's DoS resistance —
/// while the carrier's parse must return the same bytes. The wire form does not
/// change by a single byte: the keys, the order and the content are the same.
#[test]
fn between_the_two_caps_only_the_carried_parse_sees_the_field() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let carol = [9u8; DESTINATION_LEN];
    let gid = b"gid".to_vec();
    let w: Vec<u8> = vec![0x5A; (MAX_WELCOME_BYTES as usize) + 1];
    let c: Vec<u8> = vec![0x3C; (MAX_COMMIT_BYTES as usize) + 1];

    let welcome_wire = build_mls_welcome(&alice, bob_dest, 1.0, &w).expect("under carried cap");
    assert!(
        parse(&welcome_wire).expect("parse").mls_welcome.is_none(),
        "single packet must stay at its own ceiling"
    );
    assert_eq!(
        parse_carried(&welcome_wire)
            .expect("parse_carried")
            .mls_welcome
            .as_deref(),
        Some(w.as_slice()),
        "the carrier must hand over the Welcome byte-for-byte"
    );

    let commit_wire = build_mls_commit(&alice, bob_dest, 1.0, &c).expect("under carried cap");
    assert!(parse(&commit_wire).expect("parse").mls_commit.is_none());
    assert_eq!(
        parse_carried(&commit_wire)
            .expect("parse_carried")
            .mls_commit
            .as_deref(),
        Some(c.as_slice()),
    );

    // The burst — the same pair in one message, and the relay triple lives by the same
    // rule (its declared-span gate also moves together with the ceiling).
    let burst = build_mls_add_burst(
        &alice,
        bob_dest,
        1.0,
        &carol,
        &w,
        &gid,
        &c,
        &[bob_dest; crate::WELCOME_FORWARDERS],
    )
    .expect("burst builds");
    let strict = parse(&burst).expect("parse");
    assert!(strict.welcome_relay.is_none() && strict.mls_commit.is_none());
    let carried = parse_carried(&burst).expect("parse_carried");
    assert_eq!(
        carried
            .welcome_relay
            .as_ref()
            .map(|r| r.welcome_bytes.as_slice()),
        Some(w.as_slice()),
    );
    assert_eq!(carried.mls_commit.as_deref(), Some(c.as_slice()));

    // The adversarial half is intact: even a carrier does not return what is past ITS
    // ceiling. Otherwise a "relative ceiling" would mean "there is no ceiling".
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    let past: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &past).unwrap();
    let wire = wire_with_fields(b"", &f);
    assert!(parse_carried(&wire)
        .expect("parse does not fail")
        .mls_welcome
        .is_none());
}

#[test]
fn relay_oversize_welcome_dropped_at_decode() {
    // Adversarial: the sender ignored the cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.welcome_relay.is_none());
}

#[test]
fn relay_bad_target_length_dropped() {
    // target=8 bytes instead of 16 ⇒ malformed ⇒ None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
    rmp::encode::write_bin(&mut f, b"welcome").unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.welcome_relay.is_none(), "bad target len → None");
}

#[test]
fn relay_missing_group_id_dropped() {
    // A 2-element array (without gid) ⇒ malformed ⇒ None (S4 wire post-fix).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_bin(&mut f, b"welcome").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.welcome_relay.is_none(), "2-elem array (no gid) → None");
}

#[test]
fn no_relay_key_byte_identical_to_pre_s4() {
    // Regression: a 17th min:-key is added ONLY when set; former
    // builders without the relay → byte-identical (the relay key does not appear).
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &welcome, &commit] {
        assert!(
            !w.windows(20).any(|s| s == b"min:mls_welcome_relay"),
            "wire must NOT contain min:mls_welcome_relay"
        );
    }
}

// ===== GROUP-FS F8 S2 unit tests: min:mls_left =====

#[test]
fn build_mls_left_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_mls_left(&alice, bob_dest, 7.0, &gid);
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_left.as_deref(), Some(gid.as_slice()));
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_mls_left_oversize_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_mls_left(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(m.mls_left.is_none(), "oversize → encode drop");
    assert!(!w.windows(13).any(|s| s == b"min:mls_left"));
}

#[test]
fn build_mls_left_empty_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let w = build_mls_left(&alice, bob_dest, 1.0, &[]);
    let m = parse(&w).expect("parse");
    assert!(m.mls_left.is_none(), "empty gid → encode drop");
}

#[test]
fn mls_left_oversize_dropped_at_decode() {
    // Adversarial: the sender ignored the cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_left").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.mls_left.is_none());
}

#[test]
fn no_mls_left_key_byte_identical_to_pre_f8() {
    // Regression: an 18th min:-key is added ONLY when set; former
    // builders without mls_left → the wire does NOT contain the min:mls_left key.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &welcome, &commit] {
        assert!(
            !w.windows(13).any(|s| s == b"min:mls_left"),
            "wire must NOT contain min:mls_left"
        );
    }
}

// ===== GROUP-FS F9 S3 unit tests: min:mls_kicked =====

#[test]
fn build_mls_kicked_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_mls_kicked(&alice, bob_dest, 7.0, &gid);
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_kicked.as_deref(), Some(gid.as_slice()));
    assert!(
        m.mls_left.is_none(),
        "kicked must not be confused with left on decode"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_mls_kicked_oversize_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_mls_kicked(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(m.mls_kicked.is_none(), "oversize → encode drop");
    assert!(!w.windows(15).any(|s| s == b"min:mls_kicked"));
}

#[test]
fn build_mls_kicked_empty_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let w = build_mls_kicked(&alice, bob_dest, 1.0, &[]);
    let m = parse(&w).expect("parse");
    assert!(m.mls_kicked.is_none(), "empty gid → encode drop");
}

#[test]
fn mls_kicked_oversize_dropped_at_decode() {
    // Adversarial: the sender ignored the cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_kicked").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.mls_kicked.is_none());
}

#[test]
fn no_mls_kicked_key_byte_identical_to_pre_f9() {
    // Regression: a 19th min:-key is added ONLY when set; former
    // builders without mls_kicked → the wire does NOT contain the min:mls_kicked key.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let left = build_mls_left(&alice, dest, 1.0, b"gid");
    for w in [&plain, &with_ttl, &welcome, &left] {
        assert!(
            !w.windows(15).any(|s| s == b"min:mls_kicked"),
            "wire must NOT contain min:mls_kicked"
        );
    }
}

// ===== GROUP-ROLES S6c unit tests: min:member_block =====

#[test]
fn build_member_block_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // actor (owner/admin)
    let dest = [5u8; DESTINATION_LEN]; // fan-out recipient
    let target = [0x11u8; DESTINATION_LEN]; // the one being blocked
    let gid = b"sample-mls-group-id-bytes".to_vec();
    // block=true
    let w = build_member_block(&alice, dest, 7.0, &gid, &target, true);
    let m = parse(&w).expect("parse");
    let mb = m.member_block.clone().expect("member_block parsed");
    assert_eq!(mb.group_id, gid);
    assert_eq!(mb.target_dest_hash, target);
    assert!(mb.blocked);
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("signature verifies");
    // unblock=false also round-trips (one key expresses both).
    let w2 = build_member_block(&alice, dest, 8.0, &gid, &target, false);
    let m2 = parse(&w2).expect("parse");
    assert!(
        !m2.member_block.expect("present").blocked,
        "unblock = false"
    );
}

#[test]
fn member_block_golden_bytes() {
    // Golden: the byte-exact form of the member_block meta fragment. It pins
    // the fixstr key, array(3), the bin8 framing and — most importantly — blocked as
    // a msgpack bool 0xC3 (true), NOT a string/uint. A literal, non-circular.
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let target = [0xABu8; DESTINATION_LEN];
    let w = build_member_block(&alice, dest, 1.0, b"gid8", &target, true);
    // "min:member_block" = 16 characters ⇒ fixstr 0xB0 (0xA0|16).
    let mut expected = vec![
        0xB0, // fixstr len 16
        b'm',
        b'i',
        b'n',
        b':',
        b'm',
        b'e',
        b'm',
        b'b',
        b'e',
        b'r',
        b'_',
        b'b',
        b'l',
        b'o',
        b'c',
        b'k',
        0x93, // array len 3
        0xC4,
        0x04,
        b'g',
        b'i',
        b'd',
        b'8', // bin8(4) group_id
        0xC4,
        DESTINATION_LEN as u8, // bin8 target_dest_hash
    ];
    expected.extend_from_slice(&target);
    expected.push(0xC3); // msgpack bool true, NOT str/uint
    assert!(
        w.windows(expected.len()).any(|s| s == expected.as_slice()),
        "golden byte-exact member_block fragment not found in wire"
    );
}

#[test]
fn build_member_block_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_member_block(&alice, dest, 1.0, &huge, &[1u8; DESTINATION_LEN], true);
    let m = parse(&w).expect("parse");
    assert!(m.member_block.is_none(), "oversize gid → encode drop");
    assert!(!w.windows(16).any(|s| s == b"min:member_block"));
}

#[test]
fn build_member_block_empty_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let w = build_member_block(&alice, dest, 1.0, &[], &[1u8; DESTINATION_LEN], true);
    let m = parse(&w).expect("parse");
    assert!(m.member_block.is_none(), "empty gid → encode drop");
}

#[test]
fn member_block_bad_target_length_dropped_at_decode() {
    // target=8 bytes instead of 16 ⇒ malformed ⇒ None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.member_block.is_none(), "bad target len → None");
}

#[test]
fn member_block_oversize_gid_dropped_at_decode() {
    // Adversarial: the sender ignored the cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.member_block.is_none());
}

#[test]
fn member_block_non_bool_dropped_at_decode() {
    // The blocked field is not a bool (uint) ⇒ malformed ⇒ None (forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 1).unwrap(); // NOT bool
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.member_block.is_none(), "non-bool blocked → None");
}

#[test]
fn no_member_block_key_byte_identical() {
    // Regression: the member_block key is added ONLY when set; former
    // builders without member_block → the wire does NOT contain min:member_block.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
    for w in [&plain, &kicked] {
        assert!(
            !w.windows(16).any(|s| s == b"min:member_block"),
            "wire must NOT contain min:member_block"
        );
    }
}

// ===== GROUP-FS F10 S4 unit tests: min:qr_invite =====

#[test]
fn build_qr_invite_roundtrip_and_signed() {
    let scanner = PrivateIdentity::generate();
    let inviter_dest = [9u8; DESTINATION_LEN];
    let token: [u8; QR_INVITE_TOKEN_LEN] = [0xABu8; QR_INVITE_TOKEN_LEN];
    let w = build_qr_invite(&scanner, inviter_dest, 4.0, &token);
    let m = parse(&w).expect("parse");
    assert_eq!(m.qr_invite_token.as_deref(), Some(token.as_slice()));
    assert!(m.mls_left.is_none() && m.mls_kicked.is_none() && !m.kp_request);
    verify(&m, &scanner.public(), &w).expect("signature verifies");
}

#[test]
fn build_qr_invite_wrong_length_dropped_at_encode() {
    let scanner = PrivateIdentity::generate();
    let inviter_dest = [9u8; DESTINATION_LEN];
    // Too short (31 B).
    let short: [u8; 31] = [1u8; 31];
    let w = build_qr_invite(&scanner, inviter_dest, 1.0, &short);
    let m = parse(&w).expect("parse");
    assert!(m.qr_invite_token.is_none(), "wrong-len token ⇒ encode drop");
    assert!(!w.windows(13).any(|s| s == b"min:qr_invite"));
}

#[test]
fn qr_invite_wrong_length_dropped_at_decode() {
    // Adversarial: the sender ignored the length cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:qr_invite").unwrap();
    let too_long: Vec<u8> = vec![0u8; QR_INVITE_TOKEN_LEN + 1];
    rmp::encode::write_bin(&mut f, &too_long).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.qr_invite_token.is_none());
}

#[test]
fn build_diag_pair_roundtrip_and_signed() {
    let asker = PrivateIdentity::generate();
    let peer_dest = [9u8; DESTINATION_LEN];
    let code = [0x5Au8; DIAG_PAIR_CODE_LEN];
    let w = build_diag_pair(&asker, peer_dest, 4.0, &code);
    let m = parse(&w).expect("parse");
    assert_eq!(m.diag_pair, Some(code));
    assert!(m.content.is_empty() && m.title.is_empty() && m.qr_invite_token.is_none());
    verify(&m, &asker.public(), &w).expect("signature verifies");
}

#[test]
fn diag_pair_of_another_length_is_dropped_at_both_ends() {
    let asker = PrivateIdentity::generate();
    let w = build_diag_pair(
        &asker,
        [9u8; DESTINATION_LEN],
        1.0,
        &[1u8; DIAG_PAIR_CODE_LEN - 1],
    );
    assert!(parse(&w).expect("parse").diag_pair.is_none());
    assert!(!w.windows(13).any(|s| s == b"min:diag_pair"));

    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:diag_pair").unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; DIAG_PAIR_CODE_LEN + 1]).unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse does not fail");
    assert!(m.diag_pair.is_none());
}

#[test]
fn no_qr_invite_key_byte_identical_to_pre_f10() {
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
    for w in [&plain, &welcome, &kicked] {
        assert!(
            !w.windows(13).any(|s| s == b"min:qr_invite"),
            "wire must NOT contain min:qr_invite"
        );
    }
}

#[test]
fn commit_coexists_with_welcome() {
    // Adversarially: 0xFD with min:mls_welcome + min:mls_commit at the same time
    // (in practice they are different LXMF messages; but the parser must be
    // safe on a mixed payload).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    let welcome_bytes = b"welcome";
    let commit_bytes = b"commit";
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
    rmp::encode::write_bin(&mut f, commit_bytes).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
    assert_eq!(m.mls_commit.as_deref(), Some(commit_bytes.as_slice()));
}

// ───────────── symmetry gate for the `min:` extensions ─────────────

/// Collect the names of the `MIN_*_KEY` that occur in the CODE of the file (without comments).
fn min_keys_in_code(src: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in src.lines() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue; // doc and plain comments do not count as handling
        }
        let code = t.split("//").next().unwrap_or(t);
        let b = code.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i..].starts_with(b"MIN_") {
                let mut j = i;
                while j < b.len()
                    && (b[j].is_ascii_uppercase() || b[j] == b'_' || b[j].is_ascii_digit())
                {
                    j += 1;
                }
                let name = &code[i..j];
                if name.ends_with("_KEY") {
                    out.insert(name.to_string());
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    out
}

/// Every declared `min:` key must be both written and read.
///
/// Adding an extension requires edits in several places, and the compiler
/// does not catch them all: a forgotten branch in `extract_min_fields` gives a **silent**
/// loss of the field on receipt — the message parses, the field is simply absent, and
/// no type complains. Here the symmetry is checked against the sources.
///
/// The gate is deliberately crude: it does not know WHETHER the key is handled correctly, only
/// that it is mentioned in the code of both sides. This catches an omission, not an error.
#[test]
fn every_min_key_is_both_written_and_read() {
    let declared = min_keys_in_code(include_str!("consts.rs"));
    let written = min_keys_in_code(include_str!("encode.rs"));
    let read = min_keys_in_code(include_str!("decode.rs"));

    assert!(
        declared.len() >= 32,
        "keys found {} — the regex stopped seeing them, the gate is blind",
        declared.len()
    );

    let not_written: Vec<_> = declared.difference(&written).collect();
    assert!(
        not_written.is_empty(),
        "keys declared but not written in encode: {not_written:?}"
    );

    let not_read: Vec<_> = declared.difference(&read).collect();
    assert!(
        not_read.is_empty(),
        "keys declared but not read in decode — silent field loss on receive: {not_read:?}"
    );
}

/// An attachment one byte past the receive cap does **not vanish silently**. `parse`
/// is still `Ok` (the crate's forward-compat contract), but the loss is expressed
/// as a number: at the boundary `files=1, dropped=0`, past it `files=0,
/// dropped=1`. A measurement BEFORE the fix gave `files=1` → `files=0` with
/// a `dropped` that did not exist — the layer above could not tell the loss from
/// "there were no attachments".
#[test]
fn oversize_attachment_loss_is_expressible_not_silent() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    for (n, expect_files, expect_dropped) in [
        (MAX_BIN_OR_STR_BYTES as usize, 1usize, 0u32),
        (MAX_BIN_OR_STR_BYTES as usize + 1, 0usize, 1u32),
    ] {
        let wire = build_with_attachments(
            &alice,
            bob_dest,
            1700.0,
            b"c",
            None,
            None,
            None,
            &[("f.bin".to_string(), vec![7u8; n])],
        );
        let m = parse(&wire).expect("parse succeeded in both cases");
        assert_eq!(m.files.len(), expect_files, "attachment {n} B: files");
        assert_eq!(
            m.attachments_dropped, expect_dropped,
            "attachment {n} B: dropped"
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "execution note: both points removed");
}

/// A second site of the same class: the picture (`fields[0x06]`) past the cap also went to
/// `None` without a trace. One and the same counter answers for both fields.
#[test]
fn oversize_image_loss_is_expressible_not_silent() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    for (n, expect_some, expect_dropped) in [
        (MAX_BIN_OR_STR_BYTES as usize, true, 0u32),
        (MAX_BIN_OR_STR_BYTES as usize + 1, false, 1u32),
    ] {
        let blob = vec![9u8; n];
        let wire = build_with_attachments(
            &alice,
            bob_dest,
            1700.0,
            b"c",
            None,
            None,
            Some(("image/webp", &blob)),
            &[],
        );
        let m = parse(&wire).expect("parse succeeded in both cases");
        assert_eq!(m.image.is_some(), expect_some, "picture {n} B: image");
        assert_eq!(
            m.attachments_dropped, expect_dropped,
            "picture {n} B: dropped"
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "execution note: both points removed");
}

/// No loss — the counter is zero. Without this arm `attachments_dropped` could be
/// a constant "1" and both arms above would stay half-green.
#[test]
fn intact_attachments_report_zero_dropped() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let wire = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"c",
        None,
        None,
        None,
        &[
            ("a.bin".to_string(), vec![1u8; 16]),
            ("b.bin".to_string(), vec![2u8; 16]),
        ],
    );
    let m = parse(&wire).unwrap();
    assert_eq!(m.files.len(), 2);
    assert_eq!(m.attachments_dropped, 0);

    // A message with no attachments at all — also zero, not "the field is absent".
    let m = parse(&build(&alice, bob_dest, 1700.0, b"hi")).unwrap();
    assert!(m.files.is_empty());
    assert_eq!(m.attachments_dropped, 0);
}

/// The sender attached three files, the second past the cap: the first arrives,
/// and the two remaining ones are declared lost. The counter counts what the sender declared,
/// not "one loss per message".
#[test]
fn dropped_counts_announced_but_undelivered_entries() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let wire = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"c",
        None,
        None,
        None,
        &[
            ("ok.bin".to_string(), vec![1u8; 16]),
            (
                "huge.bin".to_string(),
                vec![2u8; MAX_BIN_OR_STR_BYTES as usize + 1],
            ),
            ("never.bin".to_string(), vec![3u8; 16]),
        ],
    );
    let m = parse(&wire).unwrap();
    assert_eq!(m.files.len(), 1, "only the first arrived");
    assert_eq!(m.attachments_dropped, 2, "declared 3, delivered 1");
}

// ───────────────────── META-PADDING-POLICY ─────────────────────

/// The msgpack `bin` marker with which the padding is written in this wire.
/// `None` — the `min:pad` key is absent from the frame altogether.
fn pad_marker(wire: &[u8]) -> Option<u8> {
    let key = MIN_PAD_KEY.as_bytes();
    wire.windows(key.len())
        .position(|w| w == key)
        .map(|i| wire[i + key.len()])
}

/// Padding hits the bucket by the **total length of the frame**, not by the length of the field.
///
/// This is the trap named in `pad_len_for_bucket`: msgpack
/// writes the length of a `bin` as a prefix of variable size, so "adding N
/// bytes" changes the total not by N. Proof of execution — the count of markers: the scene
/// must pass through BOTH `bin8` AND `bin16`, otherwise it did not touch
/// the trap and would be green for any implementation.
#[test]
fn padding_hits_the_bucket_on_total_wire_length() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    let mut bin8 = 0usize;
    let mut bin16 = 0usize;
    // 375/414 — the working buckets (`ENCRYPTED_MDU`/`LINK_MDU`); 64/128 are placed
    // so that padding also lands in `bin8`: with the working buckets it is
    // always above 255 B, and the `bin8 → bin16` transition the scene would not touch. This
    // is not a guess — the first revision of the grid gave `bin8=0, bin16=1198`.
    for bucket in [64usize, 128, 375, 414] {
        for n in 0..600usize {
            let content = vec![b'x'; n];
            let wire = build_with_attachments_padded(
                &alice,
                bob_dest,
                1700.0,
                &content,
                None,
                None,
                None,
                &[],
                bucket,
            );
            assert_eq!(
                wire.len() % bucket,
                0,
                "content={n} bucket={bucket}: final length {} is not a multiple of the bucket",
                wire.len()
            );
            match pad_marker(&wire) {
                Some(0xc4) => bin8 += 1,
                Some(0xc5) => bin16 += 1,
                Some(m) => panic!("unexpected padding marker {m:#x} for content={n}"),
                None => {}
            }
            probed += 1;
        }
    }
    assert_eq!(probed, 2400, "execution note: scene ran in full");
    assert!(
        bin8 > 0 && bin16 > 0,
        "scene did not cross the prefix boundary: bin8={bin8} bin16={bin16}"
    );
}

/// `bucket = 0` — padding is off; the frame is byte-identical to the unpadded one.
/// Without this arm any golden would shift silently.
#[test]
fn padding_disabled_is_byte_identical() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let files = [("a.bin".to_string(), vec![1u8; 32])];
    let bare = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"hi",
        Some(60),
        Some("q"),
        None,
        &files,
    );
    let padded = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"hi",
        Some(60),
        Some("q"),
        None,
        &files,
        0,
    );
    assert_eq!(bare, padded);
    assert_eq!(
        pad_marker(&bare),
        None,
        "a padding key must not be present in an unpadded frame"
    );
}

/// Padding is invisible to the receiver: it is a fill of length, not a field. The frame
/// is parsed, the signature matches, all user fields are intact.
#[test]
fn padding_is_invisible_to_the_receiver() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let files = [("a.bin".to_string(), vec![7u8; 40])];
    let wire = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"privet",
        Some(60),
        Some("quote"),
        Some(("image/webp", &[9u8; 20])),
        &files,
        375,
    );
    assert_eq!(wire.len() % 375, 0);
    let m = parse(&wire).unwrap();
    verify(&m, &alice.public(), &wire).unwrap();
    assert_eq!(m.content, b"privet");
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.reply_quote.as_deref(), Some("quote"));
    assert_eq!(m.files.len(), 1);
    assert_eq!(
        m.image.as_ref().map(|(t, b)| (t.as_str(), b.len())),
        Some(("image/webp", 20))
    );
    assert_eq!(m.attachments_dropped, 0);
}

/// Large padding (bin32 prefix) — the same multiple. The grid above does not reach the
/// 65536 boundary: there the buckets are 375/414.
#[test]
fn padding_crosses_the_bin32_boundary() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let bucket = 100_000usize;
    let wire = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"x",
        None,
        None,
        None,
        &[],
        bucket,
    );
    assert_eq!(wire.len() % bucket, 0);
    assert_eq!(
        pad_marker(&wire),
        Some(0xc6),
        "padding > 65535 must be bin32"
    );
    parse(&wire).unwrap();
}

// --- `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: min:group_meta_frag ---

#[test]
fn group_meta_frag_roundtrips() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [7u8; GROUP_META_FRAG_ID_LEN];
    let wire = build_group_meta_frag(&alice, bob_dest, 1.0, &blob_id, 1, 3, b"chunk-bytes");
    let m = parse(&wire).expect("parse");
    verify(&m, &alice.public(), &wire).expect("verify");
    let frag = m.group_meta_frag.expect("Some");
    assert_eq!(frag.blob_id, blob_id);
    assert_eq!(frag.index, 1);
    assert_eq!(frag.total, 3);
    assert_eq!(frag.chunk, b"chunk-bytes");
    // Mirror of the other meta msgs: title/content are empty.
    assert!(m.title.is_empty());
    assert!(m.content.is_empty());
}

#[test]
fn group_meta_frag_oversize_chunk_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [0u8; GROUP_META_FRAG_ID_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_META_FRAG_CHUNK_BYTES as usize) + 1];
    let wire = build_group_meta_frag(&alice, bob_dest, 1.0, &blob_id, 0, 2, &huge);
    let m = parse(&wire).expect("parse");
    assert!(
        m.group_meta_frag.is_none(),
        "oversize chunk must not reach the wire"
    );
    assert!(!wire.windows(20).any(|s| s == b"min:group_meta_frag"));
}

#[test]
fn group_meta_frag_index_ge_total_dropped_at_decode() {
    // Adversarial: index>=total on the wire — the receiver can neither assemble
    // the split nor tell a duplicate from the last chunk, so it drops it.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:group_meta_frag").unwrap();
    rmp::encode::write_array_len(&mut f, 4).unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; GROUP_META_FRAG_ID_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 2).unwrap(); // index
    rmp::encode::write_uint(&mut f, 2).unwrap(); // total (index >= total)
    rmp::encode::write_bin(&mut f, b"chunk").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse must not fail");
    assert!(m.group_meta_frag.is_none());
}

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: index and total were always
/// msgpack `uint` on the wire; only the Rust type stopped them at 255. A
/// fragment past that index must now survive the round trip.
#[test]
fn group_meta_frag_index_past_u8_roundtrips() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [7u8; GROUP_META_FRAG_ID_LEN];
    let total = MAX_GROUP_META_FRAG_PARTS;
    let wire = build_group_meta_frag(&alice, bob_dest, 1.0, &blob_id, 300, total, b"chunk");
    let m = parse(&wire).expect("parse");
    let frag = m
        .group_meta_frag
        .expect("a fragment past index 255 is kept");
    assert_eq!((frag.index, frag.total), (300, total));
}

/// The part cap is the reassembler's memory bound, so a declared total past
/// it is refused on decode no matter how it was encoded.
#[test]
fn group_meta_frag_total_past_the_part_cap_dropped_at_decode() {
    let frag_wire = |total: u64| {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:group_meta_frag").unwrap();
        rmp::encode::write_array_len(&mut f, 4).unwrap();
        rmp::encode::write_bin(&mut f, &[1u8; GROUP_META_FRAG_ID_LEN]).unwrap();
        rmp::encode::write_uint(&mut f, 0).unwrap(); // index
        rmp::encode::write_uint(&mut f, total).unwrap();
        rmp::encode::write_bin(&mut f, b"chunk").unwrap();
        wire_with_fields(b"", &f)
    };
    let cap = u64::from(MAX_GROUP_META_FRAG_PARTS);
    // Control: the cap itself is accepted, so the refusal below is the cap's.
    let at = parse(&frag_wire(cap)).expect("parse");
    assert_eq!(
        at.group_meta_frag.map(|f| f.total),
        Some(MAX_GROUP_META_FRAG_PARTS)
    );
    for over in [cap + 1, u64::from(u16::MAX) + 1] {
        let m = parse(&frag_wire(over)).expect("parse must not fail");
        assert!(m.group_meta_frag.is_none(), "total {over} past the cap");
    }
}

/// Encode mirrors the decode cap: a builder asked for more parts writes no
/// fragment key at all.
#[test]
fn group_meta_frag_total_past_the_part_cap_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [0u8; GROUP_META_FRAG_ID_LEN];
    let wire = build_group_meta_frag(
        &alice,
        bob_dest,
        1.0,
        &blob_id,
        0,
        MAX_GROUP_META_FRAG_PARTS + 1,
        b"chunk",
    );
    assert!(parse(&wire).expect("parse").group_meta_frag.is_none());
}

#[test]
fn no_group_meta_frag_key_byte_identical_to_pre_fragmentation() {
    // Regression: builders without group_meta_frag stay byte-identical — the key does NOT
    // appear on the wire when the field is not requested.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let welcome = build_mls_welcome(&alice, bob_dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, bob_dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &welcome, &commit] {
        assert!(
            !w.windows(20).any(|s| s == b"min:group_meta_frag"),
            "wire must NOT contain min:group_meta_frag"
        );
    }
}

// ===== GROUP-CONTROL-NO-APPLY-ACK: min:group_ack =====

/// The fields map `{0xFD: {"min:group_ack": [gid, epoch]}}` with raw parts,
/// for decode arms that break one part the encoder would never write.
fn group_ack_fields(gid: &[u8], epoch: u64) -> Vec<u8> {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:group_ack").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, gid).unwrap();
    rmp::encode::write_uint(&mut f, epoch).unwrap();
    f
}

#[test]
fn build_group_ack_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // whoever delivered Welcome/Commit
    let dest = [5u8; DESTINATION_LEN]; // that same peer's LXMF delivery dest
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_group_ack(&alice, dest, 7.0, &gid, 3);
    let m = parse(&w).expect("parse");
    let ack = m.group_ack.clone().expect("group_ack parsed");
    assert_eq!(ack.group_id, gid);
    assert_eq!(ack.epoch, 3);
    assert!(
        m.title.is_empty() && m.content.is_empty(),
        "applied, epoch=N and nothing else"
    );
    assert!(
        m.member_block.is_none(),
        "group_ack is not mistaken for another group key"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_group_ack_empty_or_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    for (label, gid) in [("empty", &[][..]), ("oversize", &huge[..])] {
        let w = build_group_ack(&alice, dest, 1.0, gid, 1);
        let m = parse(&w).expect("parse");
        assert!(m.group_ack.is_none(), "{label} group_id => not written");
        assert!(
            !w.windows(14).any(|s| s == b"min:group_ack"),
            "{label} group_id => no key on the wire"
        );
    }
}

#[test]
fn group_ack_oversize_gid_dropped_at_decode() {
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let wire = wire_with_fields(b"", &group_ack_fields(&huge, 1));
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.group_ack.is_none());
}

#[test]
fn no_group_ack_key_byte_identical() {
    // Regression: the key is written only when set; other builders stay
    // byte-identical and carry no min:group_ack.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let block = build_member_block(&alice, dest, 1.0, b"gid", &[1u8; DESTINATION_LEN], true);
    for w in [&plain, &block] {
        assert!(
            !w.windows(14).any(|s| s == b"min:group_ack"),
            "the wire must not carry min:group_ack"
        );
    }
}

// ───────────── TASK-686: must-understand (`min:need`) ─────────────

/// TASK-686 AC#1. A message whose `min:need` names a feature this build does
/// not know is "not understood", and the parse has already emptied it: no
/// text, no attachment, no field that changes other state (the reaction
/// here), so no receive path can apply a part of it. Kept: where it belongs
/// and how long it lives. Measured before the change: the same message
/// parsed whole, the edit of an edit message included.
///
/// The control is the same message without the mark, read whole.
#[test]
fn a_message_needing_an_unknown_feature_is_not_understood() {
    let alice = PrivateIdentity::generate();
    let dest = make_dest(&PrivateIdentity::generate().public());
    let channel = "ab".repeat(ROSTER_ID_HEX_LEN / 2);
    let files = [("a.bin".to_string(), vec![1u8; 4])];
    let wire = |need: &[&str]| {
        let payload = encode_payload(EncodePayloadArgs {
            timestamp: 1700.0,
            title: b"t",
            content: b"hello",
            ttl_secs: Some(60),
            files: &files,
            channel_id_hex: Some(&channel),
            reaction: Some((1600.0, "x")),
            need,
            ..Default::default()
        });
        assemble_signed_wire(&alice, dest, &payload)
    };
    let needing_wire = wire(&["x"]);
    let needing = parse(&needing_wire).unwrap();
    let plain = parse(&wire(&[])).unwrap();

    assert!(
        needing.not_understood,
        "an unknown feature is not understood"
    );
    assert_eq!(
        (
            needing.title.len(),
            needing.content.len(),
            needing.files.len(),
            needing.reaction.is_some()
        ),
        (0, 0, 0, false),
        "nothing of it is read"
    );
    assert_eq!(
        (needing.ttl_secs, needing.channel_id.as_deref()),
        (Some(60), Some(channel.as_str())),
        "where it belongs and how long it lives are kept"
    );
    verify(&needing, &alice.public(), &needing_wire).expect("the signature still covers it");

    assert!(!plain.not_understood, "control: no mark, understood");
    assert_eq!(
        (
            plain.content.as_slice(),
            plain.files.len(),
            plain.reaction.is_some()
        ),
        (&b"hello"[..], 1, true),
        "control: read whole"
    );
}

/// TASK-686: the edit as the decoder sees it — `edit_ref` is gone, so no
/// receiver can apply it. The node's half is
/// `an_edit_needing_an_unknown_feature_is_not_applied` (min-node).
#[test]
fn an_edit_needing_an_unknown_feature_carries_no_edit() {
    let alice = PrivateIdentity::generate();
    let dest = make_dest(&PrivateIdentity::generate().public());
    let needing = parse(&build_edit_message_needing(
        &alice,
        dest,
        1700.0,
        1600.0,
        "new",
        &["x"],
    ))
    .unwrap();
    let plain = parse(&build_edit_message(&alice, dest, 1700.0, 1600.0, "new")).unwrap();
    assert_eq!(
        (needing.not_understood, needing.edit_ref.is_some()),
        (true, false)
    );
    assert_eq!(
        (plain.not_understood, plain.edit_ref.is_some()),
        (false, true),
        "control: the same edit without the mark"
    );
}

/// The wire of an edit `{edit_t, edit_c, min:need: <need>}` with content
/// `hi`; `need = None` leaves the key out.
fn edit_with_raw_need(need: Option<&[u8]>) -> Vec<u8> {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2 + u32::from(need.is_some())).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
    rmp::encode::write_f64(&mut f, 1600.0).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_c").unwrap();
    rmp::encode::write_str(&mut f, "new").unwrap();
    if let Some(value) = need {
        rmp::encode::write_str(&mut f, "min:need").unwrap();
        f.extend_from_slice(value);
    }
    wire_with_fields(b"hi", &f)
}

/// TASK-686: unlike every other `min:` key, a malformed `min:need` is not
/// skipped: a reader that cannot tell what the message needs must not
/// guess "nothing". Controls: an empty list and no key are understood.
#[test]
fn a_need_this_build_cannot_read_is_not_understood() {
    let names = |list: &[&[u8]]| {
        let mut v = Vec::new();
        rmp::encode::write_array_len(&mut v, list.len() as u32).unwrap();
        for n in list {
            rmp::encode::write_bin(&mut v, n).unwrap();
        }
        v
    };
    let mut bare_str = Vec::new();
    rmp::encode::write_str(&mut bare_str, "x").unwrap();
    let long = vec![b'a'; MAX_NEED_FEATURE_BYTES as usize + 1];
    let many: Vec<&[u8]> = vec![&b"a"[..]; MAX_NEED_FEATURES + 1];
    let cases: [(&str, Option<Vec<u8>>, bool); 8] = [
        ("unknown name", Some(names(&[&b"x"[..]])), false),
        ("not an array", Some(bare_str), false),
        ("empty name", Some(names(&[&b""[..]])), false),
        ("name over the cap", Some(names(&[&long[..]])), false),
        ("names over the cap", Some(names(&many)), false),
        ("name not UTF-8", Some(names(&[&[0xffu8][..]])), false),
        ("control: empty list", Some(names(&[])), true),
        ("control: no key", None, true),
    ];
    let mut probed = 0;
    for (label, need, understood) in cases {
        let m = parse(&edit_with_raw_need(need.as_deref())).unwrap();
        assert_eq!(
            (
                !m.not_understood,
                m.edit_ref.is_some(),
                m.content.is_empty()
            ),
            (understood, understood, !understood),
            "{label}"
        );
        probed += 1;
    }
    assert_eq!(probed, 8, "execution note: every case ran");
}

/// TASK-686: a message with no text and no field this build knows, only
/// keys it does not (a top-level field id and a `min:` key), arrives with
/// nothing to show. The interface draws such a message as the same stub
/// (`ChatMsg.needsNewerApp`), not as an empty bubble. The parse does not
/// call it "not understood": nothing in it asked to be.
#[test]
fn a_message_with_only_unknown_keys_arrives_with_nothing_to_show() {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_uint(&mut f, 0x10).unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:future").unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    let m = parse(&wire_with_fields(b"", &f)).unwrap();
    assert_eq!(
        (
            m.content.len(),
            m.title.len(),
            m.files.len(),
            m.image.is_some(),
            m.file_ref.is_some(),
            m.not_understood
        ),
        (0, 0, 0, false, false, false)
    );
}
