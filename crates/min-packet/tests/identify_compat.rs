// SPDX-License-Identifier: Apache-2.0
//! G7 LINK_IDENTIFY payload cross-test — byte-exact against golden from a
//! REAL python-rns 1.2.5. RNS step 6.5 G7 (gap-G7, interop with
//! Sideband/Columba after G8).
//!
//! Source: `tests/interop/identify_vectors.json`, generated
//! `tests/interop/gen_identify_vectors.py` (RNS.Link.identify, Link.py:459-475).
//! Project wire red line: authority = the real python-rns, not
//! self-consistent Rust (pattern of Channel/LRRTT/Resource/Buffer).

use ed25519_dalek::{Signer, SigningKey};
use min_packet::identify::{IdentifyProof, LINKIDENTIFY_CONTEXT, PROOF_DATA_LEN, PUBKEY_LEN};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/identify_vectors.json");

#[test]
fn identify_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse identify_vectors.json");

    // Context byte locked against python `RNS.Packet.LINKIDENTIFY`.
    assert_eq!(
        root["linkidentify_context"]
            .as_u64()
            .expect("linkidentify_context"),
        LINKIDENTIFY_CONTEXT as u64,
        "LINKIDENTIFY_CONTEXT diverged from python-rns Packet.LINKIDENTIFY"
    );
    assert_eq!(root["pubkey_len"].as_u64().unwrap(), PUBKEY_LEN as u64);
    assert_eq!(
        root["proof_data_len"].as_u64().unwrap(),
        PROOF_DATA_LEN as u64
    );

    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());
    for (idx, v) in vectors.iter().enumerate() {
        let label = v["label"].as_str().unwrap_or("?");
        let pubkey64_hex = v["pubkey64_hex"].as_str().unwrap();
        let signature_hex = v["signature_hex"].as_str().unwrap();
        let link_id_hex = v["link_id_hex"].as_str().unwrap();
        let signed_hex = v["signed_hex"].as_str().unwrap();
        let proof_data_hex = v["proof_data_hex"].as_str().unwrap();
        let ed25519_priv_hex = v["ed25519_priv_hex"].as_str().unwrap();

        let pubkey64: [u8; PUBKEY_LEN] = hex::decode(pubkey64_hex).unwrap().try_into().unwrap();
        let signature: [u8; 64] = hex::decode(signature_hex).unwrap().try_into().unwrap();
        let link_id: [u8; 16] = hex::decode(link_id_hex).unwrap().try_into().unwrap();
        let expected_signed = hex::decode(signed_hex).unwrap();
        let expected_proof = hex::decode(proof_data_hex).unwrap();

        let proof = IdentifyProof {
            pubkey64,
            signature,
        };

        // (1) pack byte-exact == python-rns proof_data.
        let packed = proof.pack();
        assert_eq!(
            hex::encode(packed),
            hex::encode(&expected_proof),
            "vec[{idx}={label}] pack mismatch vs python-rns"
        );

        // (2) signed_data byte-exact == python-rns link_id ‖ get_public_key().
        let signed = proof.signed_data(&link_id);
        assert_eq!(
            hex::encode(signed),
            hex::encode(&expected_signed),
            "vec[{idx}={label}] signed_data mismatch"
        );

        // (3) verify the python-rns signature against Rust ed25519_dalek.
        proof
            .verify(&link_id)
            .unwrap_or_else(|e| panic!("vec[{idx}={label}] verify failed: {e}"));

        // (4) re-sign with the same private key → byte-for-byte match with golden.
        // We make sure python-rns RFC8032 (ed25519-dalek) gives the same
        // deterministic signature over the same message and private key.
        let ed_priv: [u8; 32] = hex::decode(ed25519_priv_hex).unwrap().try_into().unwrap();
        let sk = SigningKey::from_bytes(&ed_priv);
        let resigned = sk.sign(&expected_signed).to_bytes();
        assert_eq!(
            hex::encode(resigned),
            hex::encode(signature),
            "vec[{idx}={label}] Rust-resign mismatch vs python-rns signature"
        );

        // (5) unpack roundtrip.
        let unpacked = IdentifyProof::unpack(&expected_proof).expect("unpack golden");
        assert_eq!(unpacked, proof);
    }
}
