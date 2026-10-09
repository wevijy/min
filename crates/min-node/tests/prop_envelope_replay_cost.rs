#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE` — an instrument for the remainder of the line.
//!
//! The carrying half of the entry ("dedup runs AFTER the stamp check, so on
//! every replay a workblock is counted") is already refuted by the tree itself:
//! `propagation.rs` calls `propagation_contains` at `:720`, and
//! `validate_envelope_stamp` at `:743`. The order is the reverse of what is described.
//!
//! What remains is what the entry called "inline CPU/IO load without
//! a rate limiter", but did not close with a number. Here is the number: the cost of ONE
//! replay of an already accepted envelope against the same positive control
//! by which the stamp cost was measured — "cheap header parsing".
//!
//! Proof of execution: the arm asserts that it executed precisely the replay path,
//! not that it did not crash — the first pass must return `Stored`, all subsequent
//! `Duplicate`, and the replay counter is checked against the number of passes.

use min_crypto::propagation::{
    parse_envelope_outer, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, IngestPolicy, StampWorkBudget,
};
use min_node::stamp::{envelope_stamp_material, generate_envelope_stamp};
use min_store::Store;
use std::time::{Duration, Instant};

/// Cheap cost: the scene must be built within milliseconds, and it is not what is measured.
const PAID_COST: u32 = 4;
/// Replays per measurement.
const SAMPLES: usize = 200;

fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

fn policy() -> IngestPolicy {
    IngestPolicy {
        enforce_stamps: true,
        stamp_cost: PAID_COST,
        uploader_allowed_unstamped: false,
        admitted: true,
        max_queue_bytes: 0,
        max_queue_bytes_per_dest: 0,
    }
}

/// A paid envelope of battle size: header + ML-KEM tail ≈ 1.7 KB.
/// The size matters here, unlike in the stamp measurement: a replay pays SHA-256 over
/// ALL envelope bytes, and at 90 bytes this half would be understated.
fn paid_envelope() -> Vec<u8> {
    let mut body = vec![0x31; PROPAGATION_ENVELOPE_HEADER_LEN + 1632];
    body[0] = PROPAGATION_ENVELOPE_PREFIX;
    body[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    let material = envelope_stamp_material(&body);
    let stamp = generate_envelope_stamp(&material, PAID_COST);
    body.extend_from_slice(&stamp);
    body
}

/// A replay of an already accepted envelope reaches neither the stamp nor the disk.
///
/// A guard, not a measurement: it holds the order "dedup before payment". Break it — and
/// a replay will again cost a workblock, that is, the entry returns to the form
/// in which it was submitted.
#[test]
fn a_replay_reaches_neither_the_stamp_nor_the_disk() {
    let store = Store::open_in_memory().expect("in-memory store");
    let envelope = paid_envelope();
    let mut work = StampWorkBudget::unlimited();

    assert_eq!(
        ingest_propagation_envelope(&store, &envelope, 1_000, policy(), &mut work),
        IngestOutcome::Stored,
        "proof of execution: the scene is built — the envelope sits in the queue"
    );

    // Replay under a DELIBERATELY impassable cost: if it reached the stamp —
    // the verdict would be `Rejected(InvalidStamp)`, not `Duplicate`.
    let mut unreachable = policy();
    unreachable.stamp_cost = 200;
    let mut replays = 0usize;
    for i in 0..8 {
        let outcome =
            ingest_propagation_envelope(&store, &envelope, 1_001 + i, unreachable, &mut work);
        assert_eq!(
            outcome,
            IngestOutcome::Duplicate,
            "replay {i} must be recognized by dedup before payment"
        );
        replays += 1;
    }
    assert_eq!(replays, 8, "the arm executed 8 replays");
}

/// Cost of one replay against a positive control.
///
/// BOTH outcomes are read, and the threshold is named BEFORE the run: a ratio of the same order
/// as `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` (×60 000) would mean a
/// second line of the same nature; a ratio orders of magnitude smaller means that the
/// remainder of the entry is ordinary packet-processing cost, and it does not
/// warrant a fix.
#[test]
#[ignore = "замер, только --release"]
fn cost_of_a_replay_vs_parsing_it() {
    let store = Store::open_in_memory().expect("in-memory store");
    let envelope = paid_envelope();
    let mut work = StampWorkBudget::unlimited();
    assert_eq!(
        ingest_propagation_envelope(&store, &envelope, 1_000, policy(), &mut work),
        IngestOutcome::Stored
    );

    let mut replay = Vec::with_capacity(SAMPLES);
    let mut parse = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let t = Instant::now();
        let outcome =
            ingest_propagation_envelope(&store, &envelope, 1_001 + i as i64, policy(), &mut work);
        replay.push(t.elapsed());
        assert_eq!(
            outcome,
            IngestOutcome::Duplicate,
            "the arm executed a replay"
        );

        let t = Instant::now();
        let outer = parse_envelope_outer(&envelope);
        parse.push(t.elapsed());
        assert!(outer.is_ok(), "the arm executed the parse");
    }
    let (r, p) = (median(replay), median(parse));
    println!("MEASURE samples={SAMPLES} envelope={} B", envelope.len());
    println!("MEASURE replay ingest       p50 = {r:?}");
    println!("MEASURE parse_envelope_outer p50 = {p:?}");
    println!(
        "MEASURE ratio = ×{:.0}; ns на байт злоумышленника = {:.1}",
        r.as_secs_f64() / p.as_secs_f64(),
        r.as_nanos() as f64 / envelope.len() as f64
    );

    // The second half of the replay cost lives not in ingest, but with the caller:
    // `Duplicate.accepted()` ⇒ the node signs a fresh PROOF
    // (`handlers.rs`). Without this number the measurement would be understated.
    let me = min_identity::PrivateIdentity::generate();
    let packet_hash = [0x5Au8; min_identity::TRUNCATED_HASH_LEN];
    let _ = min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, &me);
    let mut proof = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let pkt = min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, &me);
        proof.push(t.elapsed());
        assert_eq!(pkt.hops, 0, "the arm executed the PROOF signature");
    }
    let pr = median(proof);
    let total = r + pr;
    println!("MEASURE ProofPacket::build  p50 = {pr:?}");
    println!(
        "MEASURE повтор целиком = {total:?}; всё вместе ×{:.0}; ns на байт = {:.1}",
        total.as_secs_f64() / p.as_secs_f64(),
        total.as_nanos() as f64 / envelope.len() as f64
    );
}
