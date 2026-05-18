//! MSGR-EPHEMERAL E2 wire red-line: Rust `min-lxmf` `fields[0xFD]=
//! {"min:ttl_s":u32}` кодек обязан совпадать байт-в-байт с РЕАЛЬНЫМ
//! python-LXMF 0.9.8 (`RNS.vendor.umsgpack`, `LXMessage.py:2`).
//!
//! Источник — committed `tests/interop/lxmf_fields_vectors.json`
//! (генератор `gen_lxmf_fields_vectors.py`; паттерн как
//! `lxmf_stamp_compat`/`buffer_compat`/`lrrtt_compat`, 6-е применение
//! wire red-line; урок SEC-2/IFAC: self-consistent Rust недостаточен).
//!
//! Проверяет:
//!  1. umsgpack-uint tripwire — `rmp::encode::write_uint` == umsgpack
//!     на всех границах (narrow→wide де-риск до payload-теста).
//!  2. ENCODE byte-exact — `build_with_ttl` payload == golden (incl.
//!     `empty` regression: `None` ⇒ `{}` fixmap0, signed_part==wire).
//!  3. DECODE forward-compat — `parse` извлекает ttl толерантно, в т.ч.
//!     при чужом стандартном поле рядом с `0xFD` (НЕ падает).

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
    // str-ключи: rmp::write_str обязан совпасть с umsgpack (fixstr).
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
    assert!(!vectors.is_empty(), "пустой golden — генератор не отработал");

    // build_with_ttl payload identity-независим (payload =
    // [ts,title,content,fields], без identity); любой ключ годится.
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

        // (2) ENCODE byte-exact — только для векторов, которые Min САМ
        // эмитит (Min не отправляет чужие стандартные поля). Фикс-
        // порядок ttl→reply обязан совпасть с umsgpack-порядком dict
        // в генераторе (golden red-line, 6-е применение).
        if !label.contains("unknown") {
            let wire = build_with_fields(
                &alice,
                bob_dest,
                ts,
                &content,
                ttl,
                reply.as_deref(),
            );
            let payload = &wire[HEADER_LEN..];
            assert_eq!(
                hex::encode(payload),
                hex::encode(&golden),
                "vector '{label}': encode payload НЕ byte-exact vs python-LXMF"
            );
        }

        // (3) DECODE forward-compat — синтетический wire (dummy header +
        // golden payload); parse не верифицирует подпись. Чужое поле
        // рядом с 0xFD не должно ронять parse; ttl И reply извлекаются.
        let mut wire = vec![0u8; HEADER_LEN];
        wire.extend_from_slice(&golden);
        let msg = parse(&wire).unwrap_or_else(|e| panic!("vector '{label}': parse упал ({e:?}) — forward-compat нарушен"));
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

/// R4b: LXMF reserved attach-поля (FIELD_IMAGE 0x06 / FIELD_FILE_
/// ATTACHMENTS 0x05) — encode payload byte-exact vs РЕАЛЬНОГО
/// python-LXMF + decode round-trip (image/files + ttl/reply вместе).
/// Reserved-поля (НЕ min:-ext) ⇒ interop-критичны (Sideband/Columba).
#[test]
fn lxmf_attach_golden_byte_exact_and_decode() {
    let root: Value = serde_json::from_str(V).expect("vectors json parse");
    let ts = root["fixed"]["timestamp"].as_f64().unwrap();
    let content = hex::decode(root["fixed"]["content"].as_str().unwrap()).unwrap();
    let attach = root["attach"].as_array().expect("attach array");
    assert!(!attach.is_empty(), "пустой attach golden — генератор не отработал");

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

        // (3) DECODE round-trip (синтетический header + golden payload).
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
