//! LXMF minimal wire-format. Reference: `LXMF/LXMessage.py::pack`/`unpack`.
//!
//! Wire bytes:
//! ```text
//! destination_hash (16) | source_hash (16) | signature (64) | msgpack_payload
//! ```
//!
//! `msgpack_payload = msgpack.packb([timestamp_f64, title_bin, content_bin, fields_map])`.
//!
//! Подпись: `signature = Ed25519.sign(source.priv, signed_part)` где
//! ```text
//! hashed_part = destination_hash || source_hash || msgpack_payload
//! message_hash = SHA-256(hashed_part)             # 32 bytes
//! signed_part  = hashed_part || message_hash
//! ```

use std::io::Cursor;

use min_identity::{PrivateIdentity, PublicIdentity, TRUNCATED_HASH_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DESTINATION_LEN: usize = TRUNCATED_HASH_LEN; // 16
pub const SIGNATURE_LEN: usize = 64;
const HEADER_LEN: usize = DESTINATION_LEN + DESTINATION_LEN + SIGNATURE_LEN; // 96
const MESSAGE_HASH_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub struct LxmfMessage {
    pub destination_hash: [u8; DESTINATION_LEN],
    pub source_hash: [u8; DESTINATION_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub timestamp: f64,
    pub title: Vec<u8>,
    pub content: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum LxmfError {
    #[error("wire-buffer слишком короткий: {got} байт (минимум {min})")]
    TooShort { got: usize, min: usize },
    #[error("msgpack decode error: {0}")]
    MsgpackDecode(String),
    #[error("неожиданная структура payload: ожидался msgpack array из 4 элементов")]
    BadPayloadShape,
    #[error("подпись невалидна")]
    BadSignature,
    #[error("публичный ключ источника невалиден")]
    BadSourceKey,
}

/// Собрать LXMF-сообщение и его подпись.
///
/// `fields` мы оставляем пустым `{}` (нет map-entries). Title пустой —
/// reference Sideband/Columba используют title для notification preview,
/// в Min Шаге 2d не реализуем.
pub fn build(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
) -> Vec<u8> {
    let source_hash = source.hash();
    let title: &[u8] = b"";
    let payload = encode_payload(timestamp, title, content);

    let mut hashed_part = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len());
    hashed_part.extend_from_slice(&destination_hash);
    hashed_part.extend_from_slice(&source_hash);
    hashed_part.extend_from_slice(&payload);

    let mut hasher = Sha256::new();
    hasher.update(&hashed_part);
    let message_hash = hasher.finalize();

    let mut signed_part = Vec::with_capacity(hashed_part.len() + MESSAGE_HASH_LEN);
    signed_part.extend_from_slice(&hashed_part);
    signed_part.extend_from_slice(&message_hash);

    let signature = source.sign(&signed_part);

    let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
    wire.extend_from_slice(&destination_hash);
    wire.extend_from_slice(&source_hash);
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&payload);
    wire
}

/// Распарсить wire-байты в `LxmfMessage` БЕЗ верификации подписи.
/// Для verify смотри `verify` ниже.
pub fn parse(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    if buf.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: buf.len(),
            min: HEADER_LEN,
        });
    }
    let mut destination_hash = [0u8; DESTINATION_LEN];
    destination_hash.copy_from_slice(&buf[..DESTINATION_LEN]);
    let mut source_hash = [0u8; DESTINATION_LEN];
    source_hash.copy_from_slice(&buf[DESTINATION_LEN..DESTINATION_LEN * 2]);
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&buf[DESTINATION_LEN * 2..HEADER_LEN]);
    let payload_bytes = &buf[HEADER_LEN..];

    let (timestamp, title, content) = decode_payload(payload_bytes)?;

    Ok(LxmfMessage {
        destination_hash,
        source_hash,
        signature,
        timestamp,
        title,
        content,
    })
}

/// Проверить подпись `msg` против `source_public`. `source_public.hash()` должен
/// совпадать с `msg.source_hash`, иначе подпись отвергается даже если математика сошлась.
pub fn verify(msg: &LxmfMessage, source_public: &PublicIdentity, wire: &[u8]) -> Result<(), LxmfError> {
    if source_public.hash() != msg.source_hash {
        return Err(LxmfError::BadSourceKey);
    }
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    let payload = &wire[HEADER_LEN..];

    let mut hashed_part = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len());
    hashed_part.extend_from_slice(&msg.destination_hash);
    hashed_part.extend_from_slice(&msg.source_hash);
    hashed_part.extend_from_slice(payload);

    let mut hasher = Sha256::new();
    hasher.update(&hashed_part);
    let message_hash = hasher.finalize();

    let mut signed_part = Vec::with_capacity(hashed_part.len() + MESSAGE_HASH_LEN);
    signed_part.extend_from_slice(&hashed_part);
    signed_part.extend_from_slice(&message_hash);

    if source_public.verify(&signed_part, &msg.signature) {
        Ok(())
    } else {
        Err(LxmfError::BadSignature)
    }
}

/// `transient_id` сообщения — RNS `Identity.full_hash(lxmf_data)` = полный
/// SHA-256 (32 байта) сырых wire-байт. Дедуп-ключ propagation-очереди
/// (Шаг 4.5). В отличие от identity/destination hash (truncated 16) — НЕ
/// обрезается.
pub fn transient_id(lxmf_wire: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(lxmf_wire);
    hasher.finalize().into()
}

/// Контейнер пачки для propagation: `msgpack([timebase_f64, [lxmf_bytes,…]])`
/// (reference LXMF `LXMRouter.propagation_packet` / peering payload).
/// Используется client→node ingestion (Шаг 4.5 Phase 2/3).
pub fn encode_propagation_batch(timebase: f64, messages: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timebase).expect("write_f64 timebase");
    rmp::encode::write_array_len(&mut buf, messages.len() as u32)
        .expect("write_array_len msgs");
    for m in messages {
        rmp::encode::write_bin(&mut buf, m).expect("write_bin lxmf");
    }
    buf
}

/// Распарсить propagation-пачку. Возвращает `(timebase, lxmf_msgs)`.
/// Каждый элемент — сырые LXMF wire-байты (НЕ верифицируются здесь).
pub fn parse_propagation_batch(buf: &[u8]) -> Result<(f64, Vec<Vec<u8>>), LxmfError> {
    let mut cursor = Cursor::new(buf);
    let outer = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if outer != 2 {
        return Err(LxmfError::BadPayloadShape);
    }
    let timebase = read_f64_flexible(&mut cursor)?;
    let n = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    let mut messages = Vec::with_capacity(n as usize);
    for _ in 0..n {
        messages.push(read_bin_or_str(&mut cursor)?);
    }
    Ok((timebase, messages))
}

/// msgpack-кодирование `[timestamp_f64, title_bin, content_bin, fields_map]`.
/// Используется как для signed_part, так и для wire payload — идентичные байты.
fn encode_payload(timestamp: f64, title: &[u8], content: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 4).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timestamp).expect("write_f64");
    rmp::encode::write_bin(&mut buf, title).expect("write_bin title");
    rmp::encode::write_bin(&mut buf, content).expect("write_bin content");
    rmp::encode::write_map_len(&mut buf, 0).expect("write_map_len");
    buf
}

/// Декодирование msgpack-payload `[timestamp, title, content, fields, …]`.
/// Возвращает `(timestamp, title, content)`. Поле `fields` мы игнорируем на Шаге 2d.
fn decode_payload(payload: &[u8]) -> Result<(f64, Vec<u8>, Vec<u8>), LxmfError> {
    let mut cursor = Cursor::new(payload);

    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if !(4..=5).contains(&array_len) {
        return Err(LxmfError::BadPayloadShape);
    }

    let timestamp = read_f64_flexible(&mut cursor)?;
    let title = read_bin_or_str(&mut cursor)?;
    let content = read_bin_or_str(&mut cursor)?;
    // fields и опциональный stamp игнорируются.
    Ok((timestamp, title, content))
}

fn read_f64_flexible(cursor: &mut Cursor<&[u8]>) -> Result<f64, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    let pos = cursor.position();
    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    cursor.set_position(pos);
    match marker {
        Marker::F64 => rmp::decode::read_f64(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}"))),
        Marker::F32 => rmp::decode::read_f32(cursor)
            .map(|v| v as f64)
            .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}"))),
        _ => Err(LxmfError::BadPayloadShape),
    }
}

/// Прочитать `bin` или `str` msgpack тип. Reference LXMF кодирует bytes как `bin`.
fn read_bin_or_str(cursor: &mut Cursor<&[u8]>) -> Result<Vec<u8>, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    use std::io::Read;

    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    let len: u32 = match marker {
        Marker::Bin8 | Marker::Str8 => {
            let mut b = [0u8; 1];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            b[0] as u32
        }
        Marker::Bin16 | Marker::Str16 => {
            let mut b = [0u8; 2];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u16::from_be_bytes(b) as u32
        }
        Marker::Bin32 | Marker::Str32 => {
            let mut b = [0u8; 4];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u32::from_be_bytes(b)
        }
        Marker::FixStr(n) => n as u32,
        _ => return Err(LxmfError::BadPayloadShape),
    };
    let mut buf = vec![0u8; len as usize];
    cursor
        .read_exact(&mut buf)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::Destination;

    fn make_dest(recipient: &PublicIdentity) -> [u8; DESTINATION_LEN] {
        Destination::single_input(recipient, "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    #[test]
    fn build_then_parse_then_verify_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let wire = build(&alice, bob_dest, 1_700_000_000.5, b"hello, bob");
        let msg = parse(&wire).unwrap();
        assert_eq!(msg.destination_hash, bob_dest);
        assert_eq!(msg.source_hash, alice.public().hash());
        assert_eq!(msg.content, b"hello, bob");
        assert_eq!(msg.title, b"");
        assert!((msg.timestamp - 1_700_000_000.5).abs() < 1e-6);

        verify(&msg, &alice.public(), &wire).unwrap();
    }

    #[test]
    fn verify_fails_with_wrong_source_pubkey() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let mallory = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let wire = build(&alice, bob_dest, 1.0, b"x");
        let msg = parse(&wire).unwrap();
        assert!(matches!(verify(&msg, &mallory.public(), &wire), Err(LxmfError::BadSourceKey)));
    }

    #[test]
    fn transient_id_is_full_sha256_and_stable() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let wire = build(&alice, make_dest(&bob.public()), 1.0, b"hi");
        let t1 = transient_id(&wire);
        let t2 = transient_id(&wire);
        assert_eq!(t1, t2, "детерминирован");
        assert_eq!(t1.len(), 32, "полный SHA-256, не truncated");
        // Чувствителен к содержимому.
        let mut tampered = wire.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 0x01;
        assert_ne!(transient_id(&tampered), t1);
    }

    #[test]
    fn propagation_batch_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let m1 = build(&alice, bob_dest, 1.0, b"first");
        let m2 = build(&alice, bob_dest, 2.0, b"second");

        let encoded = encode_propagation_batch(1700.5, &[m1.clone(), m2.clone()]);
        let (timebase, msgs) = parse_propagation_batch(&encoded).unwrap();
        assert!((timebase - 1700.5).abs() < 1e-6);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0], m1);
        assert_eq!(msgs[1], m2);
        // Распарсенное сообщение всё ещё валидный LXMF.
        let parsed = parse(&msgs[0]).unwrap();
        assert_eq!(parsed.content, b"first");
    }

    #[test]
    fn parse_propagation_batch_rejects_bad_shape() {
        // 3-элементный outer вместо 2 → BadPayloadShape.
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, 3).unwrap();
        rmp::encode::write_f64(&mut buf, 1.0).unwrap();
        rmp::encode::write_array_len(&mut buf, 0).unwrap();
        rmp::encode::write_nil(&mut buf).unwrap();
        assert!(matches!(
            parse_propagation_batch(&buf),
            Err(LxmfError::BadPayloadShape)
        ));
    }

    #[test]
    fn verify_fails_with_tampered_content() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let mut wire = build(&alice, bob_dest, 1.0, b"original");
        let len = wire.len();
        wire[len - 1] ^= 0x01;
        let msg = parse(&wire).unwrap();
        assert!(matches!(verify(&msg, &alice.public(), &wire), Err(LxmfError::BadSignature)));
    }
}
