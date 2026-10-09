// SPDX-License-Identifier: Apache-2.0
//! `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE`: a repeat of an envelope does not pay
//! for the PoW check.
//!
//! The discriminator is **order**, not time. The second pass submits the same envelope
//! under a deliberately unpassable stamp cost: if payment is checked before
//! dedup, the verdict must be `Rejected(InvalidStamp)`; if dedup stands first —
//! `Duplicate`, and the workblock is not computed at all. The clock takes no part in
//! this, so the arm is never flaky.
//!
//! The cost this removes is named by the measurement of the neighbouring line
//! (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`): one workblock — 1000
//! rounds of HKDF-SHA256 over 256 000 bytes, units of milliseconds, and it was computed
//! for EVERY repeated packet.

use min_crypto::propagation::{
    PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, IngestPolicy, StampWorkBudget, UploadReject,
};
use min_node::stamp::{envelope_stamp_material, generate_envelope_stamp};
use min_store::Store;

/// A cheap cost: the arm must be computed in milliseconds.
const PAID_COST: u32 = 4;
/// A deliberately unpassable cost — under it the same envelope's stamp does not match.
/// The check costs EXACTLY as much as with `PAID_COST` (the workblock does not depend on
/// the cost), so the substitution does not make the scene cheaper, it only
/// changes the verdict.
const UNREACHABLE_COST: u32 = 200;

fn policy(cost: u32) -> IngestPolicy {
    IngestPolicy {
        enforce_stamps: true,
        stamp_cost: cost,
        uploader_allowed_unstamped: false,
        admitted: true,
        max_queue_bytes: 0,
        max_queue_bytes_per_dest: 0,
    }
}

/// A paid envelope of minimal form: the stamp does not care about the body's content —
/// it is computed over the bytes (see `stamp.rs`).
fn paid_envelope(dest_fill: u8) -> Vec<u8> {
    let mut body = vec![dest_fill; PROPAGATION_ENVELOPE_HEADER_LEN + 64];
    body[0] = PROPAGATION_ENVELOPE_PREFIX;
    body[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    let material = envelope_stamp_material(&body);
    let stamp = generate_envelope_stamp(&material, PAID_COST);
    body.extend_from_slice(&stamp);
    body
}

#[test]
fn duplicate_envelope_is_recognised_before_the_stamp_is_checked() {
    let store = Store::open_in_memory().unwrap();
    let envelope = paid_envelope(0x31);

    // Execution proof of step 1: the envelope really landed in the queue, so the
    // comparison that follows is of a duplicate, not of "nothing found".
    // The stamp-check bucket is removed: this scene's lever is dedup, and the rate limiter
    // (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`) would not have fired on three floods
    // anyway, but it is disabled here explicitly, not by count.
    let mut work = StampWorkBudget::unlimited();

    let first = ingest_propagation_envelope(&store, &envelope, 1_000, policy(PAID_COST), &mut work);
    assert_eq!(
        first,
        IngestOutcome::Stored,
        "первый заход обязан сохранить"
    );

    // The same envelope under an unpassable cost. Before the fix a
    // workblock was computed here and the verdict was `Rejected(InvalidStamp)`.
    let second = ingest_propagation_envelope(
        &store,
        &envelope,
        1_001,
        policy(UNREACHABLE_COST),
        &mut work,
    );
    assert_eq!(
        second,
        IngestOutcome::Duplicate,
        "дубль обязан быть опознан РАНЬШЕ проверки штампа"
    );

    // Control of the premise: under the same unpassable cost a NON-duplicate
    // is still rejected by the stamp — i.e. the check is not disabled,
    // only skipped where there is nothing left to answer it with.
    let other = paid_envelope(0x77);
    let fresh =
        ingest_propagation_envelope(&store, &other, 1_002, policy(UNREACHABLE_COST), &mut work);
    assert_eq!(
        fresh,
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "новый неоплаченный по этой цене конверт обязан быть отвергнут"
    );
}
