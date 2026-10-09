// SPDX-License-Identifier: Apache-2.0
//! LXMF propagation-stamp cross-test — byte-exact against the golden from a REAL
//! python-LXMF 0.9.8 (SEC-2). Source: `tests/interop/lxmf_stamp_vectors.json`
//! (committed; `gen_lxmf_stamp_vectors.py`, algo verbatim LXStamper.py:49-96,
//! enforcement LXMRouter.py:2121 `max(0,16-3)=13`).
//!
//! Project wire red-line (lesson SEC-2/IFAC): self-consistent Rust tests are
//! NOT sufficient, the authority is what real python-LXMF emits. Order of
//! asserts narrow→wide (advisor): umsgpack → transient_id → workblock_sha256
//! tripwire → accept/reject. The workblock (256KB) is regenerated locally, not from JSON.

use min_node::stamp::{stamp_valid, stamp_workblock, umsgpack_packb_uint, validate_pn_stamp};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("../../../tests/interop/lxmf_stamp_vectors.json");

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[test]
fn lxmf_stamp_golden_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse lxmf_stamp_vectors.json");

    // (1) umsgpack tripwire — the packer must match BEFORE the workblock test.
    let ump = root["umsgpack_smallint"]
        .as_object()
        .expect("umsgpack_smallint");
    for (n_str, hex_v) in ump {
        let n: u32 = n_str.parse().unwrap();
        assert_eq!(
            hex::encode(umsgpack_packb_uint(n)),
            hex_v.as_str().unwrap(),
            "umsgpack_packb_uint({n}) mismatch"
        );
    }

    let min_cost = root["min_accepted_cost"].as_u64().unwrap() as u32;
    assert_eq!(min_cost, 13, "enforcement cost = max(0,16-3)");

    let vectors = root["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 6, "expected 6 stamp vectors");

    for v in vectors {
        let label = v["label"].as_str().unwrap();
        let lxm_data = hex::decode(v["lxm_data"].as_str().unwrap()).unwrap();
        let stamp = hex::decode(v["stamp"].as_str().unwrap()).unwrap();
        let target_cost = v["target_cost"].as_u64().unwrap() as u32;
        let expected_valid = v["expected_valid"].as_bool().unwrap();

        // (2) transient_id = SHA256(lxm_data).
        let transient_id = Sha256::digest(&lxm_data);
        assert_eq!(
            hex::encode(transient_id),
            v["transient_id"].as_str().unwrap(),
            "[{label}] transient_id mismatch"
        );

        // (3) workblock_sha256 tripwire — catches a derivation bug before accept/reject.
        let wb = stamp_workblock(&transient_id);
        assert_eq!(
            sha256_hex(&wb),
            v["workblock_sha256"].as_str().unwrap(),
            "[{label}] workblock derivation mismatch (umsgpack/hkdf/rounds)"
        );

        // (4) final accept/reject decision, byte-exact.
        assert_eq!(
            stamp_valid(&stamp, target_cost, &wb),
            expected_valid,
            "[{label}] stamp_valid != real LXMF"
        );
    }

    // (5) guard: transient_data <= LXMF_OVERHEAD+STAMP_SIZE → invalid pre-PoW.
    let short_td =
        hex::decode(root["guard_too_short"]["transient_data"].as_str().unwrap()).unwrap();
    assert!(
        !validate_pn_stamp(&short_td, min_cost),
        "too-short transient_data must be rejected before PoW"
    );

    // sanity: full happy path through validate_pn_stamp (split+wb+valid).
    let v0 = &vectors[0];
    let mut td = hex::decode(v0["lxm_data"].as_str().unwrap()).unwrap();
    td.extend_from_slice(&hex::decode(v0["stamp"].as_str().unwrap()).unwrap());
    assert!(
        validate_pn_stamp(&td, v0["target_cost"].as_u64().unwrap() as u32),
        "valid@boundary must pass full validate_pn_stamp"
    );
}
