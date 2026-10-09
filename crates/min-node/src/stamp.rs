// SPDX-License-Identifier: Apache-2.0
//! LXMF propagation-stamp PoW validator (SEC-2 anti-spam).
//!
//! A pure byte-exact port of the reference python-LXMF 0.9.8:
//! - `stamp_workblock`   — `LXMF/LXStamper.py:49-60`.
//! - `stamp_valid`       — `LXMF/LXStamper.py:73-77`.
//! - `validate_pn_stamp` — `LXMF/LXStamper.py:84-96`.
//! - the enforcement cost — `LXMF/LXMRouter.py:2121` (propagation ingest):
//!   `min_accepted_cost = max(0, propagation_stamp_cost(16) - flex(3)) = 13`
//!   (the caller resolves it from the config; the module is pure and takes `target_cost`).
//!
//! Cross-tested byte-exact against `tests/interop/lxmf_stamp_vectors.json`
//! (golden from a REAL python-LXMF; the project's wire red line — the SEC-2 lesson:
//! self-consistent Rust tests are not enough, a ground-truth authority is needed).
//!
//! **Two stamps, not one.** Both are here:
//! - **the LXMF message stamp** ([`validate_pn_stamp`]) — work over the plaintext of
//!   LXMF. We have no place to check it: a propagation node does not see the plaintext
//!   (SEC-3), and `ingest_propagation_batch` has no production callers.
//!   It is kept as a byte-exact port for interop cross-checking.
//! - **the Min envelope stamp** ([`generate_envelope_stamp`],
//!   [`validate_envelope_stamp`]) — work over the bytes of the ENVELOPE (`ver=4`,
//!   `PKT-F10b`). The sender computes it, the node verifies it, decrypting nothing.
//!   The work formula is the same (`stamp_workblock` + [`stamp_valid`]); it differs
//!   only in the material: `SHA-256(envelope without the trailing 32 bytes)` instead of
//!   `SHA-256(lxm_data)`.
//!
//! The interop boundary is recorded honestly: uploading to a STANDARD LXMF propagation node
//! still will not pass — it needs a message stamp in the batch, while we send an
//! envelope. This is closed not by stamps but by the 24-byte addresses (`ANNOUNCE-A1`).

use min_crypto::hkdf_kdf;
use sha2::{Digest, Sha256};

/// `LXMF/LXMessage.py:62` — `LXMF_OVERHEAD`.
pub const LXMF_OVERHEAD: usize = 112;
/// `LXMF/LXStamper.py:15` — `STAMP_SIZE = HASHLENGTH//8` (256/8).
pub const STAMP_SIZE: usize = 32;
/// `LXMF/LXStamper.py:13` — `WORKBLOCK_EXPAND_ROUNDS_PN` (propagation-node).
pub const PN_ROUNDS: u32 = 1000;
/// HKDF chunk per round (`LXStamper.stamp_workblock` `length=256`).
const WB_CHUNK: usize = 256;

/// The minimum accepted cost of a **LXMF message stamp** — a value
/// of the reference, not our policy.
/// `LXMF/LXMRouter.py:2121` (PN-ingest): `max(0, propagation_stamp_cost
/// minus flexibility)`; reference defaults `PROPAGATION_COST=16` (:54),
/// `PROPAGATION_COST_FLEX=3` (:53) ⇒ `13` (= `PROPAGATION_COST_MIN` :52).
/// A custom cost/flex from the config = carry (MVP: the reference default).
///
/// **Not to be confused with `propagation.stamp_cost`** (`PKT-F10b`, default **10**): this is
/// the cost of OUR envelope stamp, and it is deliberately below the reference —
/// with LXMF it is paid by the desktop daemon, with us by the phone.
pub const MIN_ACCEPTED_COST: u32 = 13;

use min_identity::full_hash;

/// `RNS.vendor.umsgpack.packb(n)` for non-negative ints — byte for byte.
///
/// fixint `0..=127` → 1 byte; uint8 `128..=255` → `cc XX`; uint16
/// `256..=65535` → `cd XX XX` (BE); uint32 → `ce XXXXXXXX` (BE,
/// defensive — for rounds `0..1000` it is not reached). Verified against golden
/// (`0→00 127→7f 128→cc80 255→ccff 256→cd0100 999→cd03e7`).
pub fn umsgpack_packb_uint(n: u32) -> Vec<u8> {
    if n <= 0x7f {
        vec![n as u8]
    } else if n <= 0xff {
        vec![0xcc, n as u8]
    } else if n <= 0xffff {
        vec![0xcd, (n >> 8) as u8, n as u8]
    } else {
        let mut v = vec![0xce];
        v.extend_from_slice(&n.to_be_bytes());
        v
    }
}

/// `LXStamper.stamp_workblock(material, expand_rounds=PN_ROUNDS)`.
///
/// `workblock = ‖_{n=0}^{999} HKDF-SHA256(len=256, ikm=material,
/// salt=SHA256(material‖umsgpack(n)), info=∅)` ⇒ 256000 bytes.
pub fn stamp_workblock(material: &[u8]) -> Vec<u8> {
    let mut wb = Vec::with_capacity(PN_ROUNDS as usize * WB_CHUNK);
    for n in 0..PN_ROUNDS {
        let mut salt_in = Vec::with_capacity(material.len() + 4);
        salt_in.extend_from_slice(material);
        salt_in.extend_from_slice(&umsgpack_packb_uint(n));
        let salt = full_hash(&salt_in);
        // RNS hkdf(context=None) ≡ empty info (verified in IFAC).
        wb.extend_from_slice(&hkdf_kdf::derive(material, Some(&salt), &[], WB_CHUNK));
    }
    wb
}

/// `LXStamper.stamp_valid` — `int(SHA256(wb‖stamp), big) <= 1<<(256-cost)`.
///
/// `target_cost==0` ⇒ always valid (`1<<256` ≥ any 256-bit result).
pub fn stamp_valid(stamp: &[u8], target_cost: u32, workblock: &[u8]) -> bool {
    if target_cost == 0 {
        return true;
    }
    if target_cost > 256 {
        return false;
    }
    let mut h = Sha256::new();
    h.update(workblock);
    h.update(stamp);
    let result: [u8; 32] = h.finalize().into();

    // target = 2^(256-cost): the single set bit. Position from the MSB = cost-1.
    let mut target = [0u8; 32];
    let msb_pos = (target_cost - 1) as usize; // 0..=255
    target[msb_pos / 8] = 1 << (7 - (msb_pos % 8));

    // valid ⇔ result <= target (big-endian lexicographic order).
    result <= target
}

/// `PKT-F10b`: the work material for the envelope stamp — the `SHA-256` of the envelope body
/// (everything except the trailing 32 bytes). The boundary is cut by
/// `min_crypto::propagation::parse_envelope_outer`; here only the hash: this way
/// the sender and the node compute the material with ONE function, not two similar ones.
pub fn envelope_stamp_material(stamp_material_bytes: &[u8]) -> [u8; 32] {
    full_hash(stamp_material_bytes)
}

/// Find a stamp for `material` with cost `target_cost`.
///
/// A port of `LXStamper.generate_stamp` (`LXMF/LXStamper.py:123-144`, the branch
/// `job_simple`): the workblock is computed ONCE, then candidates are enumerated
/// until [`stamp_valid`] holds. The expected number of attempts is `2^cost`.
///
/// **Deliberate difference from the reference:** candidates come from a counter, not
/// `os.urandom`. The material is unique for each envelope (it contains the ephemeral
/// X25519 key), so the search cannot be precomputed even without randomness, while
/// determinism is needed by the simulator (OsRng is its red line) and by the golden vectors.
///
/// `target_cost == 0` ⇒ the first candidate is valid (a port of `stamp_valid`).
/// The work is synchronous and takes seconds — call it only from
/// `spawn_blocking`, never from an async context.
pub fn generate_envelope_stamp(material: &[u8; 32], target_cost: u32) -> [u8; STAMP_SIZE] {
    let workblock = stamp_workblock(material);
    let mut candidate = [0u8; STAMP_SIZE];
    let mut counter: u64 = 0;
    loop {
        candidate[..8].copy_from_slice(&counter.to_be_bytes());
        if stamp_valid(&candidate, target_cost, &workblock) {
            return candidate;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Node side: verify the envelope stamp on the envelope bytes as they arrived.
///
/// `false` — the envelope did not parse, has no stamp (`ver=3`), or the work did not match.
/// The verification cost is one workblock + one hash (units of ms) against the `2^cost`
/// attempts of the sender; this asymmetry is the whole point.
pub fn validate_envelope_stamp(envelope_bytes: &[u8], target_cost: u32) -> bool {
    let Ok(outer) = min_crypto::propagation::parse_envelope_outer(envelope_bytes) else {
        return false;
    };
    let Some(stamp) = outer.stamp else {
        return false;
    };
    let material = envelope_stamp_material(outer.stamp_material);
    let workblock = stamp_workblock(&material);
    stamp_valid(stamp, target_cost, &workblock)
}

/// `LXStamper.validate_pn_stamp` — guard + split + workblock + valid.
///
/// `transient_data = lxm_data ‖ stamp(32)`. `len <= LXMF_OVERHEAD+STAMP_SIZE`
/// ⇒ invalid before PoW (like the reference `return None,…`).
pub fn validate_pn_stamp(transient_data: &[u8], target_cost: u32) -> bool {
    if transient_data.len() <= LXMF_OVERHEAD + STAMP_SIZE {
        return false;
    }
    let split = transient_data.len() - STAMP_SIZE;
    let lxm_data = &transient_data[..split];
    let stamp = &transient_data[split..];
    let transient_id = full_hash(lxm_data);
    let workblock = stamp_workblock(&transient_id);
    stamp_valid(stamp, target_cost, &workblock)
}

#[cfg(test)]
// Printing in a test is a run diagnostic, not a debug trace in the library;
// the workspace print_stdout lint is lifted for this module by address.
#[allow(clippy::print_stdout)]
mod envelope_stamp_tests {
    use super::*;
    use min_crypto::propagation::{
        ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
        PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
    };

    /// An envelope blank: a real `ver=4` is built by
    /// `min_ratchet::offline_envelope`, but the stamp does not care about the content —
    /// it is computed over the bytes.
    fn body(ver: u8, fill: u8) -> Vec<u8> {
        let mut v = vec![fill; PROPAGATION_ENVELOPE_HEADER_LEN + 64];
        v[0] = PROPAGATION_ENVELOPE_PREFIX;
        v[1] = ver;
        v
    }

    fn stamped(mut body: Vec<u8>, cost: u32) -> Vec<u8> {
        let material = envelope_stamp_material(&body);
        let stamp = generate_envelope_stamp(&material, cost);
        body.extend_from_slice(&stamp);
        body
    }

    /// A cheap cost: the test must run in milliseconds. The price of the
    /// product `13` is measured separately (`docs/rns-diff/`), not in units.
    const TEST_COST: u32 = 4;

    #[test]
    fn generated_stamp_validates_at_its_cost() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x11), TEST_COST);
        assert_eq!(
            envelope.len(),
            PROPAGATION_ENVELOPE_HEADER_LEN + 64 + ENVELOPE_STAMP_LEN
        );
        assert!(validate_envelope_stamp(&envelope, TEST_COST));
    }

    /// The stamp commits to ALL bytes of the envelope: an edit to any of them — from the version to
    /// the last byte of the ciphertext — changes the material, and hence the workblock
    /// against which the work is verified.
    ///
    /// The material itself is verified, not the verdict: **rejecting a forgery by PoW
    /// alone is impossible** — a corrupted envelope matches by chance with
    /// probability `2^-cost`. At a test cost of 4 that is 1/16, and one of the
    /// bytes checked fell into it (found by this same test). The guarantee is
    /// provided by the product cost: forging = paying as much as an honest sender
    /// (`2^13` attempts), not "breaking the hash".
    #[test]
    fn any_flipped_byte_changes_the_stamp_material() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x22), TEST_COST);
        let split = envelope.len() - ENVELOPE_STAMP_LEN;
        let material = envelope_stamp_material(&envelope[..split]);

        for pos in 0..split {
            let mut tampered = envelope.clone();
            tampered[pos] ^= 0x01;
            assert_ne!(
                envelope_stamp_material(&tampered[..split]),
                material,
                "editing byte {pos} must change the work material"
            );
        }
    }

    /// A paid stamp cannot be moved to another envelope — the material differs.
    /// The verdict here is deterministic (the bytes are fixed), but the general guarantee is
    /// the same `2^-cost` as for a forgery: see the material test above.
    #[test]
    fn stamp_is_not_transferable_between_envelopes() {
        let paid = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x33), TEST_COST);
        let stolen = &paid[paid.len() - ENVELOPE_STAMP_LEN..];

        let mut other = body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x44);
        other.extend_from_slice(stolen);
        assert!(!validate_envelope_stamp(&other, TEST_COST));
    }

    /// `ver=3` — an envelope without a stamp: the check does not "pass by default",
    /// but honestly returns `false`. The decision "may it go without a stamp"
    /// is made by the node's policy, not by this function.
    #[test]
    fn unstamped_version_is_not_valid_by_default() {
        let envelope = body(PROPAGATION_ENVELOPE_VER_PQ, 0x55);
        assert!(!validate_envelope_stamp(&envelope, TEST_COST));
        assert!(
            !validate_envelope_stamp(&envelope, 0),
            "even at cost=0 a missing stamp does not count as valid"
        );
    }

    /// Garbage and truncations must not panic the parser.
    #[test]
    fn garbage_is_rejected_not_panicked() {
        assert!(!validate_envelope_stamp(&[], TEST_COST));
        assert!(!validate_envelope_stamp(&[0xC0, 4], TEST_COST));
        assert!(!validate_envelope_stamp(&[0xFF; 200], TEST_COST));
    }

    /// `cost = 0` — the mechanism is off: the first candidate is valid (a port of
    /// `stamp_valid`, `1<<256` ≥ any result). Needed by the simulator.
    #[test]
    fn zero_cost_accepts_first_candidate() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x66), 0);
        assert!(validate_envelope_stamp(&envelope, 0));
        assert_eq!(
            &envelope[envelope.len() - ENVELOPE_STAMP_LEN..],
            &[0u8; ENVELOPE_STAMP_LEN],
            "the counter starts at zero ⇒ the first candidate is zero"
        );
    }

    /// The cost of the search on THIS machine — a measurement, not an estimate in the doc.
    /// Run: `cargo test -p min-node --release --lib -- --ignored --nocapture
    /// stamp_cost_price`. `#[ignore]`, because seconds in a regular test run are
    /// not a check but a tax.
    #[test]
    #[ignore = "PoW cost price measurement, not a behaviour check"]
    fn stamp_cost_price_measured() {
        for cost in [10u32, 13, 16] {
            let material = [0x5Au8; 32];
            let t = std::time::Instant::now();
            let _ = generate_envelope_stamp(&material, cost);
            println!("cost={cost}: {:?}", t.elapsed());
        }
    }

    /// A stamp paid below the required cost is rejected.
    #[test]
    fn cheaper_stamp_is_rejected_at_higher_cost() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x77), 1);
        // cost=1 matches with probability 1/2 per candidate, cost=20 — 1/2^20.
        assert!(!validate_envelope_stamp(&envelope, 20));
    }
}
