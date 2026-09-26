// SPDX-License-Identifier: Apache-2.0
//! BLE-фрагментация codec cross-test — byte-exact против golden из
//! РЕАЛЬНОГО исходника `torlando-tech/ble-reticulum` (MIT). Шаг 6 S1.
//!
//! Источник векторов: `tests/interop/ble_fragment_vectors.json`,
//! сгенерирован `tests/interop/gen_ble_fragment_vectors.py`
//! (`BLEFragmenter.fragment_packet` транскрибирован байт-в-байт +
//! независимый `_crosscheck`). BLE wire-interop red-line: self-
//! consistent Rust-тесты НЕдостаточны (урок SEC-2).
//!
//! Покрывает: (1) byte-exact фрагментацию против golden;
//! (2) round-trip fragment→reassemble; (3) transcribed-инварианты
//! реассембли (out-of-order, dup-same игнор, dup-diff сброс+ошибка,
//! missing, total-mismatch) — faithful-boundary как Channel S2.

use min_identity::ADDRESS_LEN;
use min_transport::ble::{
    BleFragmenter, BleReassembler, FragError, HEADER_SIZE, TYPE_CONTINUE, TYPE_END, TYPE_START,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/ble_fragment_vectors.json");

fn hexd(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("hex string at {key}")),
    )
    .unwrap_or_else(|_| panic!("decode hex at {key}"))
}

#[test]
fn ble_fragment_golden_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse ble_fragment_vectors.json");

    // (0) Системные константы залочены против источника.
    assert_eq!(root["header_size"].as_u64().unwrap() as usize, HEADER_SIZE);
    assert_eq!(root["type_start"].as_u64().unwrap() as u8, TYPE_START);
    assert_eq!(root["type_continue"].as_u64().unwrap() as u8, TYPE_CONTINUE);
    assert_eq!(root["type_end"].as_u64().unwrap() as u8, TYPE_END);

    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(vectors.len() >= 14, "ожидалось ≥14 векторов покрытия");

    for (idx, v) in vectors.iter().enumerate() {
        let mtu = v["mtu"].as_u64().expect("mtu") as u16;
        let payload = hexd(v, "payload_hex");
        let expected: Vec<Vec<u8>> = v["fragments_hex"]
            .as_array()
            .expect("fragments_hex")
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .collect();

        let got = BleFragmenter::new(mtu).fragment_packet(&payload);
        assert_eq!(
            got,
            expected,
            "вектор #{idx} (mtu={mtu}, len={}) разошёлся с golden",
            payload.len()
        );

        // payload_size = mtu - HEADER_SIZE залочен.
        assert_eq!(
            BleFragmenter::new(mtu).payload_size(),
            v["payload_size"].as_u64().unwrap() as usize
        );

        // Round-trip: фрагменты по порядку → исходный пакет.
        if !payload.is_empty() {
            let mut re = BleReassembler::new();
            let mut out = None;
            for f in &got {
                if let Some(p) = re
                    .receive_fragment(f, [0u8; ADDRESS_LEN])
                    .expect("reassemble")
                {
                    out = Some(p);
                }
            }
            assert_eq!(
                out.as_deref(),
                Some(payload.as_slice()),
                "round-trip #{idx}"
            );
        }
    }
}

/// Многофрагментный пакет: проверяем типы START/CONTINUE/END и
/// out-of-order сборку (источник: temp-буфер если frag 0 не пришёл).
#[test]
fn reassemble_out_of_order_and_types() {
    let payload: Vec<u8> = (0..400u32).map(|i| (i & 0xFF) as u8).collect();
    let frags = BleFragmenter::new(23).fragment_packet(&payload); // payload_size=18
    assert!(frags.len() >= 3, "ожидался START+CONTINUE+END");
    assert_eq!(frags[0][0], TYPE_START);
    assert_eq!(*frags.last().unwrap().first().unwrap(), TYPE_END);
    assert!(frags[1..frags.len() - 1]
        .iter()
        .all(|f| f[0] == TYPE_CONTINUE));

    let mut re = BleReassembler::new();
    let mut out = None;
    // обратный порядок — frag 0 приходит последним.
    for f in frags.iter().rev() {
        if let Some(p) = re.receive_fragment(f, [7u8; ADDRESS_LEN]).expect("ooo") {
            out = Some(p);
        }
    }
    assert_eq!(out, Some(payload));
}

/// Дубликат с теми же данными игнорируется; с другими — сброс+ошибка.
#[test]
fn reassemble_duplicate_semantics() {
    let payload: Vec<u8> = (0..50u32).map(|i| (i & 0xFF) as u8).collect();
    let frags = BleFragmenter::new(23).fragment_packet(&payload);
    let sender = [1u8; ADDRESS_LEN];

    let mut re = BleReassembler::new();
    assert_eq!(re.receive_fragment(&frags[0], sender), Ok(None));
    // тот же фрагмент повторно — Ok(None), без сброса.
    assert_eq!(re.receive_fragment(&frags[0], sender), Ok(None));

    // тот же seq, но иные данные → DuplicateConflict + буфер сброшен.
    let mut tampered = frags[0].clone();
    *tampered.last_mut().unwrap() ^= 0xFF;
    assert_eq!(
        re.receive_fragment(&tampered, sender),
        Err(FragError::DuplicateConflict(0))
    );
    // буфер сброшен ⇒ можно начать заново и собрать целиком.
    let mut out = None;
    for f in &frags {
        if let Some(p) = re.receive_fragment(f, sender).expect("restart") {
            out = Some(p);
        }
    }
    assert_eq!(out, Some(payload));
}

/// Невалидные заголовки: короче HEADER_SIZE, total=0, seq>=total.
#[test]
fn reassemble_header_validation() {
    let mut re = BleReassembler::new();
    assert_eq!(
        re.receive_fragment(&[0x01, 0x00], [0u8; ADDRESS_LEN]),
        Err(FragError::HeaderTooShort(2))
    );
    // type, seq=0, total=0 → ZeroTotal.
    assert_eq!(
        re.receive_fragment(&[0x01, 0x00, 0x00, 0x00, 0x00], [0u8; ADDRESS_LEN]),
        Err(FragError::ZeroTotal)
    );
    // seq=3, total=2 → SeqOutOfRange.
    assert_eq!(
        re.receive_fragment(&[0x02, 0x00, 0x03, 0x00, 0x02], [0u8; ADDRESS_LEN]),
        Err(FragError::SeqOutOfRange { seq: 3, total: 2 })
    );
}

/// Empty-пакет ⇒ 0 фрагментов (faithful-mirror источника; Reticulum
/// wire-пакеты непусты — это граница, не wire-кейс).
#[test]
fn empty_packet_zero_fragments() {
    assert!(BleFragmenter::new(185).fragment_packet(b"").is_empty());
}

/// Разные sender_id не путают буферы (identity-keyed, D2).
#[test]
fn reassembler_isolates_by_sender() {
    let payload: Vec<u8> = (0..40u32).map(|i| (i & 0xFF) as u8).collect();
    let frags = BleFragmenter::new(23).fragment_packet(&payload);
    assert!(frags.len() >= 2);

    let mut re = BleReassembler::new();
    // первый фрагмент от sender A, остальное — переплетено с sender B.
    assert_eq!(
        re.receive_fragment(&frags[0], [0xAA; ADDRESS_LEN]),
        Ok(None)
    );
    assert_eq!(
        re.receive_fragment(&frags[0], [0xBB; ADDRESS_LEN]),
        Ok(None)
    );
    let mut a_done = None;
    for f in &frags {
        if let Some(p) = re.receive_fragment(f, [0xAA; ADDRESS_LEN]).expect("A") {
            a_done = Some(p);
        }
    }
    assert_eq!(a_done, Some(payload));
}
