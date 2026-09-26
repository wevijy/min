// SPDX-License-Identifier: Apache-2.0
//! PKT-F11 wire red-line: подпись **штампованного** LXMF-сообщения обязана
//! проверяться байт-в-байт так же, как в РЕАЛЬНОМ python-LXMF 0.9.8.
//!
//! Источник — committed `tests/interop/lxmf_message_stamp_vectors.json`
//! (генератор `gen_lxmf_message_stamp_vectors.py`; каждый вектор
//! само-сертифицирован реальным `LXMessage.unpack_from_bytes` →
//! `signature_validated == True`). Паттерн как `lxmf_stamp_compat` /
//! `lxmf_fields_compat`: self-consistent Rust-тест недостаточен.
//!
//! НЕ путать с `min-node/tests/lxmf_stamp_compat.rs` — там propagation-node
//! stamp (PoW, приклеен ПОСЛЕ wire-байт). Здесь message-stamp ВНУТРИ
//! payload'а (`payload[4]`, `LXMF/LXMessage.py:743-753`).
//!
//! Ширина адресов у Min — 24 байта против 16 у LXMF (осознанное расхождение,
//! see `min_identity::ADDRESS_LEN`), поэтому golden-wire целиком нашему
//! `parse` не скормить. Сверяется то, что от ширины адреса НЕ зависит:
//! байтовая семантика payload'а. Порядок narrow→wide:
//!   1. `signed_payload` на РЕАЛЬНОМ LXMF-payload'е == `msgpack.packb(p[:4])`;
//!   2. на тех же векторах сырой хвост payload'а ≠ подписанным байтам
//!      (иначе тест (1) прошёл бы и на до-фиксовом коде);
//!   3. E2E в Min-формате: stamp-элемент, вырезанный из реального LXMF-wire,
//!      вклеен в наш собственный wire ⇒ `verify` обязан принять.

use min_identity::PrivateIdentity;
use min_lxmf::{build, parse, signed_payload, verify, LxmfError, DESTINATION_LEN, SIGNATURE_LEN};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/lxmf_message_stamp_vectors.json");
const MIN_HEADER_LEN: usize = 2 * DESTINATION_LEN + SIGNATURE_LEN;
/// msgpack fixarray-заголовок на 5 элементов (payload со штампом).
const FIXARRAY5: u8 = 0x95;

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn vectors(root: &Value) -> &Vec<Value> {
    root["vectors"].as_array().expect("vectors")
}

/// msgpack-payload реального LXMF-wire (его заголовок — 96 байт, из golden'а).
fn lxmf_payload(root: &Value, v: &Value) -> Vec<u8> {
    let header = root["header_len"].as_u64().expect("header_len") as usize;
    hex_bytes(&v["wire"])[header..].to_vec()
}

/// (1) narrow: strip+repack совпадает с `msgpack.packb(unpacked_payload[:4])`.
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

/// (2) regression-guard: до PKT-F11 `verify` хэшировал сырой хвост wire. На
/// каждом штампованном векторе эти байты обязаны расходиться с подписанными —
/// иначе тест (1) проходил бы и на старом коде.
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

/// Байты msgpack-элемента `payload[4]` ровно так, как их эмитит реальный LXMF:
/// хвост wire-payload'а после подписанной части.
fn lxmf_stamp_element(root: &Value, v: &Value) -> Vec<u8> {
    let payload = lxmf_payload(root, v);
    let signed_len = hex_bytes(&v["signed_payload"]).len();
    payload[signed_len..].to_vec()
}

/// (3) wide/E2E: собираем СВОЙ wire нашим билдером, затем повторяем ровно то,
/// что делает `LXMessage.pack` после подписи — дописываем stamp пятым
/// элементом, не трогая подпись. `verify` обязан принять.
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

        // Подписанные байты обязаны вернуться к исходному 4-элементному payload'у.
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

        // Контр-пример A: stamp подписью НЕ покрыт (`LXMessage.py:368-375`) —
        // его правка подпись не ломает, LXMF валидирует его отдельно.
        let mut stamp_tampered = stamped.clone();
        let last = stamp_tampered.len() - 1;
        stamp_tampered[last] ^= 0xFF;
        let msg_st = parse(&stamp_tampered).expect("parse stamp-tampered");
        verify(&msg_st, &alice.public(), &stamp_tampered)
            .unwrap_or_else(|e| panic!("[{label}] stamp is not signed material: {e:?}"));

        // Контр-пример B: правка content'а обязана ронять подпись — страховка,
        // что «отрезание штампа» не выродилось в приём чего угодно.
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

/// Payload с арностью вне `4..=5` — не LXMF; `signed_payload` обязан отвергнуть,
/// а не молча отрезать лишнее.
#[test]
fn signed_payload_rejects_foreign_arity() {
    // fixarray(3) с тремя nil — валидный msgpack, невалидный LXMF-payload.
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
    // не массив вовсе.
    assert!(signed_payload(&[0xc0u8]).is_err());
}
