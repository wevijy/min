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

/// LXMF `FIELD_CUSTOM_META` (`LXMF/LXMF.py:36`, python-LXMF 0.9.8) —
/// единственный LXMF-санкционированный слот под произвольную метадату.
/// Min-extension кладёт сюда map с namespace-конвенцией `min:` (НЕ
/// сквоттим неаллоцированный `0x10` — риск коллизии с будущим стандартом).
const FIELD_CUSTOM_META: u8 = 0xFD;
/// Ключ TTL внутри `fields[0xFD]`. `min:`-namespace = project-wide
/// конвенция для будущих Min-расширений (новая фича = новый ключ).
const MIN_TTL_KEY: &str = "min:ttl_s";
/// Защита от adversarial глубоко-вложенного msgpack в `skip_value`
/// (forward-compat decode): превышение ⇒ малформенно ⇒ ttl=None, но
/// `parse()` НЕ падает (DoS-резист, цель п.8).
const MAX_SKIP_DEPTH: u32 = 32;

#[derive(Clone, Debug, PartialEq)]
pub struct LxmfMessage {
    pub destination_hash: [u8; DESTINATION_LEN],
    pub source_hash: [u8; DESTINATION_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub timestamp: f64,
    pub title: Vec<u8>,
    pub content: Vec<u8>,
    /// MSGR-EPHEMERAL E2: per-message TTL (сек) из `fields[0xFD]
    /// ["min:ttl_s"]` (Min-extension). `None` если поля нет, отправитель
    /// не-Min, или структура малформенна — forward-compat: `parse()`
    /// НЕ падает на чужих/битых полях (interop-выживание).
    pub ttl_secs: Option<u32>,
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
    build_with_ttl(source, destination_hash, timestamp, content, None)
}

/// Как [`build`], но с per-message TTL (MSGR-EPHEMERAL E2). При
/// `Some(t)` с `t > 0` payload получает `fields[0xFD] =
/// {"min:ttl_s": t}` (Min-extension); `None`/`0` ⇒ пустой `{}`
/// **байт-идентично** [`build`] (regression-safe — golden
/// `empty_fields`). TTL едет в signed_part И wire через единый seam
/// `encode_payload` (advisor guard #6: подпись покрывает поля).
pub fn build_with_ttl(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
) -> Vec<u8> {
    let source_hash = source.hash();
    let title: &[u8] = b"";
    let payload = encode_payload(timestamp, title, content, ttl_secs);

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

    let p = decode_payload(payload_bytes)?;

    Ok(LxmfMessage {
        destination_hash,
        source_hash,
        signature,
        timestamp: p.timestamp,
        title: p.title,
        content: p.content,
        ttl_secs: p.ttl_secs,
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
/// `fields` = `{}` (нет ttl) либо `{0xFD: {"min:ttl_s": ttl}}` (Min-ext).
/// Byte-exact vs `RNS.vendor.umsgpack` (golden `lxmf_fields_compat`).
fn encode_payload(timestamp: f64, title: &[u8], content: &[u8], ttl_secs: Option<u32>) -> Vec<u8> {
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 4).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timestamp).expect("write_f64");
    rmp::encode::write_bin(&mut buf, title).expect("write_bin title");
    rmp::encode::write_bin(&mut buf, content).expect("write_bin content");
    match ttl_secs {
        Some(t) if t > 0 => {
            // fields = { 0xFD: { "min:ttl_s": t } }. Ключ 0xFD и
            // значение — minimal-uint (`write_uint`), строка — `write_str`
            // (fixstr; НЕ `write_bin` как title/content — advisor guard #1).
            rmp::encode::write_map_len(&mut buf, 1).expect("write_map_len fields");
            rmp::encode::write_uint(&mut buf, u64::from(FIELD_CUSTOM_META))
                .expect("write 0xFD key");
            rmp::encode::write_map_len(&mut buf, 1).expect("write_map_len meta");
            rmp::encode::write_str(&mut buf, MIN_TTL_KEY).expect("write min:ttl_s key");
            rmp::encode::write_uint(&mut buf, u64::from(t)).expect("write ttl value");
        }
        // None или 0 ⇒ пустой fields (байт-идентично прежнему build).
        _ => {
            rmp::encode::write_map_len(&mut buf, 0).expect("write_map_len");
        }
    }
    buf
}

/// Разобранный payload (RORO — вместо «очень сложного» tuple).
struct DecodedPayload {
    timestamp: f64,
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
}

/// Декодирование msgpack-payload `[timestamp, title, content, fields, …]`.
/// `fields` парсится **толерантно** (MSGR-EPHEMERAL E2): извлекаем
/// только `0xFD → {"min:ttl_s": uint}`; чужие поля/типы/битьё ⇒
/// `ttl=None`, но НЕ ошибка (forward-compat: чужой LXMF-клиент с
/// FIELD_TELEMETRY и т.п. рядом не должен ронять приём). Опциональный
/// stamp (`[4]`) игнор.
fn decode_payload(payload: &[u8]) -> Result<DecodedPayload, LxmfError> {
    let mut cursor = Cursor::new(payload);

    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if !(4..=5).contains(&array_len) {
        return Err(LxmfError::BadPayloadShape);
    }

    let timestamp = read_f64_flexible(&mut cursor)?;
    let title = read_bin_or_str(&mut cursor)?;
    let content = read_bin_or_str(&mut cursor)?;
    // fields[0xFD]["min:ttl_s"] — Min-extension; всё прочее толерантно
    // пропускаем. stamp ([4]) не читаем (нам нужен только [3]).
    let ttl_secs = decode_fields_ttl(&mut cursor);
    Ok(DecodedPayload {
        timestamp,
        title,
        content,
        ttl_secs,
    })
}

/// Толерантно извлечь `fields[0xFD]["min:ttl_s"]` из текущей позиции
/// курсора (элемент `[3]` payload). НИКОГДА не возвращает ошибку —
/// любое отклонение (не map, чужие ключи, не-uint, битьё, переполнение
/// глубины) ⇒ `None`. Внешний цикл не десинкается: значение каждого
/// entry проматывается `skip_value` по байтовому span'у, разбор `0xFD`
/// изолирован (малформенный `0xFD` ⇒ `None`, а не сбой parse).
fn decode_fields_ttl(cursor: &mut Cursor<&[u8]>) -> Option<u32> {
    let n = peek_map_len(cursor)?; // не map ⇒ None (fields всегда map в LXMF)
    let mut found: Option<u32> = None;
    for _ in 0..n {
        let key = rmp::decode::read_int::<u64, _>(cursor).ok()?; // FIELD-ключи = int
        let start = cursor.position() as usize;
        skip_value(cursor, 0).ok()?; // десинк недопустим → bail весь fields
        let end = cursor.position() as usize;
        if key == u64::from(FIELD_CUSTOM_META) {
            let slice = cursor.get_ref().get(start..end)?;
            if let Some(t) = extract_min_ttl(slice) {
                found = Some(t);
            }
        }
    }
    found
}

/// Прочитать длину map-маркера (`fixmap`/`map16`/`map32`), продвинув
/// курсор. Если следующий тип НЕ map — `None` (без продвижения семантики
/// дальше: fields-малформ ⇒ ttl отсутствует).
fn peek_map_len(cursor: &mut Cursor<&[u8]>) -> Option<u32> {
    rmp::decode::read_map_len(cursor).ok()
}

/// Изолированный толерантный разбор `{ "min:ttl_s": uint, … }`. Любой
/// структурный сбой ⇒ `None` (не пропагандируется во внешний parse).
/// `ttl == 0` ⇒ `None` (выкл, согласовано с E1b-UI; `received_at + 0`
/// = мгновенное истечение — недопустимо).
fn extract_min_ttl(bytes: &[u8]) -> Option<u32> {
    let mut c = Cursor::new(bytes);
    let n = rmp::decode::read_map_len(&mut c).ok()?;
    for _ in 0..n {
        let key = read_bin_or_str(&mut c).ok()?;
        if key == MIN_TTL_KEY.as_bytes() {
            let v = rmp::decode::read_int::<u64, _>(&mut c).ok()?;
            return u32::try_from(v).ok().filter(|&t| t > 0);
        }
        skip_value(&mut c, 0).ok()?; // значение не-целевого ключа
    }
    None
}

/// Промотать ровно одно msgpack-значение (forward-compat). `Err(())` —
/// малформенно/слишком глубоко (caller трактует как `None`). Рекурсия
/// ограничена [`MAX_SKIP_DEPTH`] (DoS-резист на adversarial вложенность).
fn skip_value(cursor: &mut Cursor<&[u8]>, depth: u32) -> Result<(), ()> {
    use rmp::Marker;
    if depth > MAX_SKIP_DEPTH {
        return Err(());
    }
    let marker = rmp::decode::read_marker(cursor).map_err(|_| ())?;
    let advance = |c: &mut Cursor<&[u8]>, n: u64| -> Result<(), ()> {
        let new = c.position().checked_add(n).ok_or(())?;
        if new as usize > c.get_ref().len() {
            return Err(());
        }
        c.set_position(new);
        Ok(())
    };
    let len_pfx = |c: &mut Cursor<&[u8]>, bytes: usize| -> Result<u64, ()> {
        let p = c.position() as usize;
        let s = c.get_ref().get(p..p + bytes).ok_or(())?;
        let mut v: u64 = 0;
        for &b in s {
            v = (v << 8) | u64::from(b);
        }
        c.set_position((p + bytes) as u64);
        Ok(v)
    };
    match marker {
        Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::True
        | Marker::False => Ok(()),
        Marker::U8 | Marker::I8 => advance(cursor, 1),
        Marker::U16 | Marker::I16 => advance(cursor, 2),
        Marker::U32 | Marker::I32 | Marker::F32 => advance(cursor, 4),
        Marker::U64 | Marker::I64 | Marker::F64 => advance(cursor, 8),
        Marker::FixStr(n) => advance(cursor, u64::from(n)),
        Marker::Str8 | Marker::Bin8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l)
        }
        Marker::Str16 | Marker::Bin16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l)
        }
        Marker::Str32 | Marker::Bin32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l)
        }
        Marker::FixArray(n) => {
            for _ in 0..n {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Array16 | Marker::Array32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Array16 { 2 } else { 4 })?;
            for _ in 0..cnt {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixMap(n) => {
            for _ in 0..(u64::from(n) * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Map16 | Marker::Map32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Map16 { 2 } else { 4 })?;
            for _ in 0..(cnt * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixExt1 => advance(cursor, 2),
        Marker::FixExt2 => advance(cursor, 3),
        Marker::FixExt4 => advance(cursor, 5),
        Marker::FixExt8 => advance(cursor, 9),
        Marker::FixExt16 => advance(cursor, 17),
        Marker::Ext8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l + 1)
        }
        Marker::Ext16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l + 1)
        }
        Marker::Ext32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l + 1)
        }
        Marker::Reserved => Err(()),
    }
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

    // --- MSGR-EPHEMERAL E2: ttl wire roundtrip + forward-compat decode ---

    #[test]
    fn build_with_ttl_roundtrips_and_build_is_none() {
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());

        let w = build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(3600));
        assert_eq!(parse(&w).unwrap().ttl_secs, Some(3600));
        // verify покрывает signed_part (поля под подписью).
        let m = parse(&w).unwrap();
        verify(&m, &alice.public(), &w).unwrap();

        // build() (без ttl) и build_with_ttl(None)/Some(0) ⇒ None и
        // байт-идентичны (regression: signed_part==wire, пустой fields).
        let plain = build(&alice, bob_dest, 1.0, b"eph");
        assert_eq!(parse(&plain).unwrap().ttl_secs, None);
        assert_eq!(build_with_ttl(&alice, bob_dest, 1.0, b"eph", None), plain);
        assert_eq!(build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(0)), plain);
    }

    /// Хелпер: собрать payload `[ts,"",content,fields]` и завернуть в
    /// dummy header (parse не верифицирует подпись).
    fn wire_with_fields(content: &[u8], fields: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        rmp::encode::write_array_len(&mut payload, 4).unwrap();
        rmp::encode::write_f64(&mut payload, 1.0).unwrap();
        rmp::encode::write_bin(&mut payload, b"").unwrap();
        rmp::encode::write_bin(&mut payload, content).unwrap();
        payload.extend_from_slice(fields);
        let mut wire = vec![0u8; HEADER_LEN];
        wire.extend_from_slice(&payload);
        wire
    }

    #[test]
    fn decode_ttl_zero_is_none() {
        // fields = {0xFD: {"min:ttl_s": 0}} → 0 трактуется как выкл.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 0).unwrap();
        assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().ttl_secs, None);
    }

    #[test]
    fn decode_forward_compat_malformed_0xfd_and_unknown_keys() {
        // (a) 0xFD-значение не map (битьё/чужой клиент) → ttl None, parse OK.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_str(&mut f, "garbage-not-a-map").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.content, b"x"); // payload по-прежнему распарсен

        // (b) только чужие поля (FIELD_TELEMETRY=0x02 с bin) → None, не падает.
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0x02).unwrap();
        rmp::encode::write_bin(&mut g, b"\x00\x01foreign").unwrap();
        assert_eq!(parse(&wire_with_fields(b"y", &g)).unwrap().ttl_secs, None);

        // (c) 0xFD map без "min:ttl_s" (другой min:-ключ) → None.
        let mut h = Vec::new();
        rmp::encode::write_map_len(&mut h, 1).unwrap();
        rmp::encode::write_uint(&mut h, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut h, 1).unwrap();
        rmp::encode::write_str(&mut h, "min:other").unwrap();
        rmp::encode::write_uint(&mut h, 42).unwrap();
        assert_eq!(parse(&wire_with_fields(b"z", &h)).unwrap().ttl_secs, None);
    }
}
