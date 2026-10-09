// SPDX-License-Identifier: Apache-2.0
//! PKT-F11 wire red-line: the signature of a **stamped** LXMF message must
//! verify byte-for-byte, just as in the REAL python-LXMF 0.9.8.
//!
//! Source — the committed `tests/interop/lxmf_message_stamp_vectors.json`
//! (generator `gen_lxmf_message_stamp_vectors.py`; each vector is
//! self-certified by the real `LXMessage.unpack_from_bytes` →
//! `signature_validated == True`). The pattern is as in `lxmf_stamp_compat` /
//! `lxmf_fields_compat`: a self-consistent Rust test is not sufficient.
//!
//! NOT to be confused with `min-node/tests/lxmf_stamp_compat.rs` — there the
//! propagation-node stamp (PoW, appended AFTER the wire bytes). Here the message stamp is INSIDE
//! the
//! payload (`payload[4]`, `LXMF/LXMessage.py:743-753`).
//!
//! Min's address width is 24 bytes against LXMF's 16 (a deliberate divergence,
//! see `min_identity::ADDRESS_LEN`), so the whole golden wire cannot be fed to
//! our `parse`. What is checked is what does NOT depend on the address width:
//! the byte semantics of the payload. The narrow→wide order:
//! 1. `signed_payload` on a REAL LXMF payload == `msgpack.packb(p[:4])`;
//! 2. on the same vectors the raw tail of the payload ≠ the signed bytes
//!    (otherwise test (1) would also pass on pre-fix code);
//! 3. E2E in the Min format: a stamp element cut from the real LXMF wire,
//!    spliced into our own wire ⇒ `verify` must accept it.

use min_identity::PrivateIdentity;
use min_lxmf::{build, parse, signed_payload, verify, LxmfError, DESTINATION_LEN, SIGNATURE_LEN};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/lxmf_message_stamp_vectors.json");
const MIN_HEADER_LEN: usize = 2 * DESTINATION_LEN + SIGNATURE_LEN;
/// msgpack fixarray header for 5 elements (a payload with a stamp).
const FIXARRAY5: u8 = 0x95;

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn vectors(root: &Value) -> &Vec<Value> {
    root["vectors"].as_array().expect("vectors")
}

/// The msgpack payload of the real LXMF wire (its header is 96 bytes, from the golden).
fn lxmf_payload(root: &Value, v: &Value) -> Vec<u8> {
    let header = root["header_len"].as_u64().expect("header_len") as usize;
    hex_bytes(&v["wire"])[header..].to_vec()
}

/// (1) narrow: strip+repack matches `msgpack.packb(unpacked_payload[:4])`.
#[test]
fn signed_payload_matches_real_lxmf_repack() {
    let root: Value = serde_json::from_str(V).expect("parse vectors json");
    let vs = vectors(&root);
    assert_eq!(vs.len(), 4, "expected 4 message-stamp vectors");

    let mut stamped_seen = 0usize;
    for v in vs {
        let label = v["label"].as_str().unwrap();
        assert!(
            v["lxmf_signature_validated"].as_bool().unwrap(),
            "[{label}] golden must be self-certified by real LXMF"
        );
        let payload = lxmf_payload(&root, v);
        assert_eq!(
            hex::encode(signed_payload(&payload).expect("signed_payload")),
            v["signed_payload"].as_str().unwrap(),
            "[{label}] signed payload bytes != real LXMF re-pack"
        );
        if v["stamped"].as_bool().unwrap() {
            stamped_seen += 1;
        }
    }
    assert_eq!(stamped_seen, 3, "expected 3 stamped vectors");
}

/// (2) regression guard: before PKT-F11 `verify` hashed the raw tail of the wire. On
/// every stamped vector these bytes must differ from the signed ones —
/// otherwise test (1) would pass on the old code too.
#[test]
fn raw_payload_tail_diverges_from_signed_bytes_when_stamped() {
    let root: Value = serde_json::from_str(V).expect("parse vectors json");
    for v in vectors(&root) {
        let label = v["label"].as_str().unwrap();
        let payload = hex::encode(lxmf_payload(&root, v));
        let signed = v["signed_payload"].as_str().unwrap();
        if v["stamped"].as_bool().unwrap() {
            assert_ne!(payload, signed, "[{label}] pre-fix behaviour must be wrong");
        } else {
            assert_eq!(
                payload, signed,
                "[{label}] unstamped payload is signed as-is"
            );
        }
    }
}

/// The bytes of the msgpack element `payload[4]` exactly as the real LXMF emits them:
/// the tail of the wire payload after the signed part.
fn lxmf_stamp_element(root: &Value, v: &Value) -> Vec<u8> {
    let payload = lxmf_payload(root, v);
    let signed_len = hex_bytes(&v["signed_payload"]).len();
    payload[signed_len..].to_vec()
}

/// (3) wide/E2E: we build OUR wire with our builder, then repeat exactly what
/// `LXMessage.pack` does after signing — append the stamp as the fifth
/// element, without touching the signature. `verify` must accept it.
#[test]
fn verify_accepts_min_wire_with_appended_stamp() {
    let root: Value = serde_json::from_str(V).expect("parse vectors json");
    let alice = PrivateIdentity::generate();
    let destination_hash = [0x5Au8; DESTINATION_LEN];

    for v in vectors(&root) {
        if !v["stamped"].as_bool().unwrap() {
            continue;
        }
        let label = v["label"].as_str().unwrap();
        let stamp_element = lxmf_stamp_element(&root, v);

        let plain = build(
            &alice,
            destination_hash,
            1_747_440_000.0,
            b"stamped by a peer",
        );
        let mut stamped = plain[..MIN_HEADER_LEN].to_vec();
        stamped.push(FIXARRAY5);
        stamped.extend_from_slice(&plain[MIN_HEADER_LEN + 1..]);
        stamped.extend_from_slice(&stamp_element);

        // The signed bytes must return to the original 4-element payload.
        assert_eq!(
            signed_payload(&stamped[MIN_HEADER_LEN..])
                .expect("strip")
                .as_ref(),
            &plain[MIN_HEADER_LEN..],
            "[{label}] strip must restore the exact signed payload"
        );

        let msg = parse(&stamped).expect("parse stamped wire");
        verify(&msg, &alice.public(), &stamped)
            .unwrap_or_else(|e| panic!("[{label}] verify rejected stamped wire: {e:?}"));
        assert_eq!(msg.content, b"stamped by a peer", "[{label}] content");

        // Counter-example A: the stamp is NOT covered by the signature (`LXMessage.py:368-375`) —
        // editing it does not break the signature; LXMF validates it separately.
        let mut stamp_tampered = stamped.clone();
        let last = stamp_tampered.len() - 1;
        stamp_tampered[last] ^= 0xFF;
        let msg_st = parse(&stamp_tampered).expect("parse stamp-tampered");
        verify(&msg_st, &alice.public(), &stamp_tampered)
            .unwrap_or_else(|e| panic!("[{label}] stamp is not signed material: {e:?}"));

        // Counter-example B: editing the content must break the signature — a safeguard
        // that "cutting off the stamp" did not degrade into accepting anything.
        let at = stamped
            .windows(b"stamped by a peer".len())
            .position(|w| w == b"stamped by a peer")
            .expect("content present in wire");
        let mut body_tampered = stamped.clone();
        body_tampered[at] ^= 0x01;
        let msg_bt = parse(&body_tampered).expect("parse content-tampered");
        assert!(
            matches!(
                verify(&msg_bt, &alice.public(), &body_tampered),
                Err(LxmfError::BadSignature)
            ),
            "[{label}] tampered content must fail verification"
        );
    }
}

/// A payload with an arity outside `4..=5` is not LXMF; `signed_payload` must reject it,
/// not silently cut off the excess.
#[test]
fn signed_payload_rejects_foreign_arity() {
    // fixarray(3) with three nils — valid msgpack, an invalid LXMF payload.
    let three = [0x93u8, 0xc0, 0xc0, 0xc0];
    assert!(matches!(
        signed_payload(&three),
        Err(LxmfError::BadPayloadShape)
    ));
    // fixarray(6).
    let six = [0x96u8, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0];
    assert!(matches!(
        signed_payload(&six),
        Err(LxmfError::BadPayloadShape)
    ));
    // not an array at all.
    assert!(signed_payload(&[0xc0u8]).is_err());
}
