// SPDX-License-Identifier: Apache-2.0
//! MSGR-EPHEMERAL E2 wire red-line: the Rust `min-lxmf` `fields[0xFD]=
//! {"min:ttl_s":u32}` codec must match byte-for-byte the REAL
//! python-LXMF 0.9.8 (`RNS.vendor.umsgpack`, `LXMessage.py:2`).
//!
//! Source — the committed `tests/interop/lxmf_fields_vectors.json`
//! (generator `gen_lxmf_fields_vectors.py`; the pattern as in
//! `lxmf_stamp_compat`/`buffer_compat`/`lrrtt_compat`, the 6th application of the
//! wire red-line; lesson from SEC-2/IFAC: a self-consistent Rust is not sufficient).
//!
//! Checks:
//! 1. umsgpack-uint tripwire — `rmp::encode::write_uint` == umsgpack
//!    at all boundaries (de-risking narrow→wide before the payload test).
//! 2. ENCODE byte-exact — the `build_with_ttl` payload == golden (incl.
//!    the `empty` regression: `None` ⇒ `{}` fixmap0, signed_part==wire).
//! 3. DECODE forward-compat — `parse` extracts the ttl tolerantly, including
//!    with a foreign standard field next to `0xFD` (it does NOT fail).

use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_with_attachments, build_with_fields, parse, DESTINATION_LEN, SIGNATURE_LEN};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/lxmf_fields_vectors.json");
const HEADER_LEN: usize = 2 * DESTINATION_LEN + SIGNATURE_LEN; // 96

fn expected_ttl(v: &Value) -> Option<u32> {
    v["expected_ttl"].as_u64().map(|n| n as u32)
}

fn expected_reply(v: &Value) -> Option<String> {
    v["expected_reply"].as_str().map(String::from)
}

#[test]
fn umsgpack_uint_tripwire_rmp_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("vectors json parse");
    let m = root["umsgpack_uint"].as_object().expect("umsgpack_uint");
    for (n_str, hex_v) in m {
        let n: u64 = n_str.parse().unwrap();
        let mut buf = Vec::new();
        rmp::encode::write_uint(&mut buf, n).expect("write_uint");
        assert_eq!(
            hex::encode(&buf),
            hex_v.as_str().unwrap(),
            "rmp::write_uint({n}) != umsgpack — msgpack-parity нарушена"
        );
    }
    // str keys: rmp::write_str must match umsgpack (fixstr).
    for (json_key, s) in [
        ("umsgpack_str_min_ttl_s", "min:ttl_s"),
        ("umsgpack_str_min_reply", "min:reply"),
    ] {
        let mut buf = Vec::new();
        rmp::encode::write_str(&mut buf, s).expect("write_str");
        assert_eq!(
            hex::encode(&buf),
            root[json_key].as_str().unwrap(),
            "rmp::write_str({s:?}) != umsgpack"
        );
    }
}

#[test]
fn lxmf_fields_golden_byte_exact_and_decode() {
    let root: Value = serde_json::from_str(V).expect("vectors json parse");
    let ts = root["fixed"]["timestamp"].as_f64().unwrap();
    let content = hex::decode(root["fixed"]["content"].as_str().unwrap()).unwrap();
    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(
        !vectors.is_empty(),
        "пустой golden — генератор не отработал"
    );

    // The build_with_ttl payload is identity-independent (payload =
    // [ts,title,content,fields], without identity); any key will do.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    for v in vectors {
        let label = v["label"].as_str().unwrap();
        let golden = hex::decode(v["payload_hex"].as_str().unwrap()).unwrap();
        let ttl = expected_ttl(v);
        let reply = expected_reply(v);

        // (2) ENCODE byte-exact — only for vectors that Min ITSELF
        // emits (Min does not send foreign standard fields). The fixed
        // ttl→reply order must match the umsgpack dict order
        // in the generator (golden red-line, 6th application).
        if !label.contains("unknown") {
            let wire = build_with_fields(&alice, bob_dest, ts, &content, ttl, reply.as_deref());
            let payload = &wire[HEADER_LEN..];
            assert_eq!(
                hex::encode(payload),
                hex::encode(&golden),
                "vector '{label}': encode payload НЕ byte-exact vs python-LXMF"
            );
        }

        // (3) DECODE forward-compat — a synthetic wire (dummy header +
        // golden payload); parse does not verify the signature. A foreign field
        // next to 0xFD must not break parse; ttl AND reply are extracted.
        let mut wire = vec![0u8; HEADER_LEN];
        wire.extend_from_slice(&golden);
        let msg = parse(&wire).unwrap_or_else(|e| {
            panic!("vector '{label}': parse упал ({e:?}) — forward-compat нарушен")
        });
        assert_eq!(
            msg.ttl_secs, ttl,
            "vector '{label}': decode ttl_secs мismatch"
        );
        assert_eq!(
            msg.reply_quote, reply,
            "vector '{label}': decode reply_quote mismatch"
        );
    }
}

/// R4b: the LXMF reserved attachment fields (FIELD_IMAGE 0x06 / FIELD_FILE_
/// ATTACHMENTS 0x05) — the encoded payload byte-exact vs the REAL
/// python-LXMF + a decode round-trip (image/files + ttl/reply together).
/// Reserved fields (NOT min: extensions) ⇒ interop-critical (Sideband/Columba).
#[test]
fn lxmf_attach_golden_byte_exact_and_decode() {
    let root: Value = serde_json::from_str(V).expect("vectors json parse");
    let ts = root["fixed"]["timestamp"].as_f64().unwrap();
    let content = hex::decode(root["fixed"]["content"].as_str().unwrap()).unwrap();
    let attach = root["attach"].as_array().expect("attach array");
    assert!(
        !attach.is_empty(),
        "пустой attach golden — генератор не отработал"
    );

    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    for v in attach {
        let label = v["label"].as_str().unwrap();
        let golden = hex::decode(v["payload_hex"].as_str().unwrap()).unwrap();

        let img: Option<(String, Vec<u8>)> = v["image"].as_array().map(|a| {
            (
                a[0].as_str().unwrap().to_string(),
                hex::decode(a[1].as_str().unwrap()).unwrap(),
            )
        });
        let files: Vec<(String, Vec<u8>)> = v["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f[0].as_str().unwrap().to_string(),
                    hex::decode(f[1].as_str().unwrap()).unwrap(),
                )
            })
            .collect();
        let ttl = v["ttl"].as_u64().map(|t| t as u32);
        let reply = v["reply"].as_str();

        // (2) ENCODE byte-exact vs python-LXMF (wire red-line).
        let wire = build_with_attachments(
            &alice,
            bob_dest,
            ts,
            &content,
            ttl,
            reply,
            img.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
            &files,
        );
        let payload = &wire[HEADER_LEN..];
        assert_eq!(
            hex::encode(payload),
            hex::encode(&golden),
            "attach '{label}': encode payload НЕ byte-exact vs python-LXMF"
        );

        // (3) DECODE round-trip (synthetic header + golden payload).
        let mut w = vec![0u8; HEADER_LEN];
        w.extend_from_slice(&golden);
        let msg = parse(&w).unwrap_or_else(|e| panic!("attach '{label}': parse {e:?}"));
        assert_eq!(msg.image, img, "attach '{label}': image decode mismatch");
        assert_eq!(msg.files, files, "attach '{label}': files decode mismatch");
        assert_eq!(msg.ttl_secs, ttl, "attach '{label}': ttl mismatch");
        assert_eq!(
            msg.reply_quote.as_deref(),
            reply,
            "attach '{label}': reply mismatch"
        );
    }
}
