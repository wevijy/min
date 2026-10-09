// SPDX-License-Identifier: Apache-2.0
//! RES R1b wire red-line: Resource hash-algo
//! (`min_resource::hash`) must produce byte-for-byte the same values as
//! the REAL python-rns `RNS.Identity` over
//! `Resource.py:441-443,505-506,755` concatenations. Source —
//! committed `tests/interop/resource_vectors.json` (`hashes`),
//! the generator calls the real `RNS.Identity.full_hash/truncated_hash`.
//!
//! These hashes go on the wire indirectly (resource `hash`/`map_hash` in
//! advertisement/req/hmu, `proof` in RESOURCE_PRF) — a mismatch
//! breaks interop with any RNS peer ⇒ wire red line, not a self-test.

use min_resource::hash::{expected_proof, map_hash, resource_hash, resource_truncated_hash};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/resource_vectors.json");

#[test]
fn resource_hash_algo_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("resource_vectors.json parse");
    let vectors = root["hashes"].as_array().expect("hashes array");
    assert!(!vectors.is_empty(), "пустой golden");

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let data = hex::decode(v["data_hex"].as_str().unwrap()).unwrap();
        let rh = hex::decode(v["random_hash_hex"].as_str().unwrap()).unwrap();

        assert_eq!(
            hex::encode(resource_hash(&data, &rh)),
            v["resource_hash_hex"].as_str().unwrap(),
            "'{name}': resource_hash НЕ byte-exact vs RNS.Identity.full_hash"
        );
        assert_eq!(
            hex::encode(resource_truncated_hash(&data, &rh)),
            v["truncated_hash_hex"].as_str().unwrap(),
            "'{name}': truncated_hash mismatch"
        );
        assert_eq!(
            hex::encode(map_hash(&data, &rh)),
            v["map_hash_hex"].as_str().unwrap(),
            "'{name}': map_hash mismatch"
        );
        // expected_proof = full_hash(data + resource_hash)
        let rhash = resource_hash(&data, &rh);
        assert_eq!(
            hex::encode(expected_proof(&data, &rhash)),
            v["expected_proof_hex"].as_str().unwrap(),
            "'{name}': expected_proof mismatch"
        );
    }
}
