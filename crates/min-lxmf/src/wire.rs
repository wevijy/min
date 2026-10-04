// SPDX-License-Identifier: Apache-2.0
//! Wire-кадр: подпись, сборка, разбор, верификация, transient-id.

use std::borrow::Cow;
use std::io::Cursor;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use sha2::{Digest, Sha256};

#[allow(unused_imports)]
use crate::*;

/// Общий хвост сборки wire'а: hashed_part → message_hash → signed_part →
/// signature → wire. Извлечён чтобы [`build_with_attachments`] и
/// [`build_read_receipt`] не дублировали 15 строк.
/// Хеш в source-поле LXMF = **LXMF delivery-destination отправителя**
/// (`Destination::single_input(pub, "lxmf", ["delivery"]).hash`), ровно то,
/// что python-LXMF кладёт в `source` (`LXMessage.source.hash`, где source —
/// RNS.Destination "lxmf.delivery"). Раньше тут был identity-hash
/// (`source.hash()`) — отклонение от wire-эталона, из-за которого announce
/// (несёт dest-hash) и входящее сообщение (несло identity-hash)键овались
/// разными hash → «2 односторонних чата». Теперь source == announce-dest →
/// единый ключ пира на всех слоях (announce/send/receive/store).
/// `single_input` падает только на невалидных aspect-именах — "lxmf"/"delivery"
/// валидны всегда.
pub(crate) fn lxmf_source_hash(source_pub: &PublicIdentity) -> [u8; DESTINATION_LEN] {
    Destination::single_input(source_pub, "lxmf", &["delivery"])
        .expect("lxmf/delivery — валидные aspect-имена")
        .hash
}

/// `signed_part` = `dest ‖ src ‖ payload ‖ SHA-256(dest ‖ src ‖ payload)`.
///
/// Один буфер вместо двух: `hashed_part` — префикс `signed_part`, поэтому
/// хеш дописывается на месте. До этого блок был скопирован в
/// [`assemble_signed_wire`] и [`verify`], и каждый копировал payload лишний
/// раз (build — трижды суммарно, verify — дважды).
pub(crate) fn signed_part_bytes(
    destination_hash: &[u8; DESTINATION_LEN],
    source_hash: &[u8; DESTINATION_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len() + MESSAGE_HASH_LEN);
    buf.extend_from_slice(destination_hash);
    buf.extend_from_slice(source_hash);
    buf.extend_from_slice(payload);
    let message_hash = Sha256::digest(&buf);
    buf.extend_from_slice(&message_hash);
    buf
}

pub(crate) fn assemble_signed_wire(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let source_hash = lxmf_source_hash(&source.public());
    let signature = source.sign(&signed_part_bytes(&destination_hash, &source_hash, payload));

    let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
    wire.extend_from_slice(&destination_hash);
    wire.extend_from_slice(&source_hash);
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(payload);
    wire
}

/// Распарсить wire-байты в `LxmfMessage` БЕЗ верификации подписи.
/// Для verify смотри `verify` ниже.
/// PROD-WIRE-TS-GUARD: нормализовать untrusted wire-timestamp. NaN/±Inf
/// (которые `as i64` превратил бы в `0`/`i64::MAX` и сломали бы сортировку
/// inbox/group-history и read-receipt-курсоры) → `0.0`. Конечные значения
/// (включая «будущие» — легитимная прерогатива отправителя в LXMF) проходят
/// нетронутыми. Enforces инвариант «`LxmfMessage.timestamp` конечен».
#[inline]
pub(crate) fn finite_or_zero(ts: f64) -> f64 {
    if ts.is_finite() {
        ts
    } else {
        0.0
    }
}

/// Разбор сообщения, пришедшего ОДНИМ обычным пакетом: `min:mls_welcome` и
/// `min:mls_commit` капнуты [`MAX_WELCOME_BYTES`] / [`MAX_COMMIT_BYTES`].
pub fn parse(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    parse_with_caps(buf, GroupMetaCaps::SINGLE_PACKET)
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: тот же разбор для сообщения, собранного
/// НОСИТЕЛЕМ — склейкой `min:group_meta_frag` либо Resource'ом поверх
/// поднятого Link'а. Отличие ровно одно: двум MLS-полям управления
/// предлагаются потолки [`MAX_WELCOME_CARRIED_BYTES`] /
/// [`MAX_COMMIT_CARRIED_BYTES`], потому что носитель уже заплатил за вход
/// (число частей у склейки, поднятый Link и объявленная длина у Resource'а).
///
/// Форма провода при этом НЕ меняется: те же ключи, те же байты. Меняется
/// только то, сколько разбор готов выделить, и зовёт этот вход ровно тот,
/// кто знает, каким носителем сообщение приехало.
pub fn parse_carried(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    parse_with_caps(buf, GroupMetaCaps::CARRIED)
}

fn parse_with_caps(buf: &[u8], caps: GroupMetaCaps) -> Result<LxmfMessage, LxmfError> {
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

    let p = decode_payload(payload_bytes, caps)?;

    Ok(LxmfMessage {
        destination_hash,
        source_hash,
        signature,
        // PROD-WIRE-TS-GUARD: untrusted msgpack-f64 — NaN/Inf обнуляем здесь
        // (единственный choke-point входящего wire), делая инвариант «timestamp
        // конечен» истинным для ВСЕХ потребителей: `(ts*1000.0) as i64`
        // (node.rs group-history — иначе 0/i64::MAX ломает сортировку),
        // store `lxmf_timestamp_f64`, read-receipt MAX-cursor, event-emit.
        timestamp: finite_or_zero(p.timestamp),
        title: p.title,
        content: p.content,
        ttl_secs: p.fields.ttl_secs,
        reply_quote: p.fields.reply_quote,
        image: p.fields.image,
        files: p.fields.files,
        attachments_dropped: p.fields.attachments_dropped,
        read_to: p.fields.read_to,
        delivery_ack: p.fields.delivery_ack,
        reaction: p.fields.reaction,
        channel_id: p.fields.channel_id,
        edit_ref: p.fields.edit_ref,
        delete_target_ts: p.fields.delete_target_ts,
        relayed_from: p.fields.relayed_from,
        typing: p.fields.typing,
        roster_leave: p.fields.roster_leave,
        roster_remove: p.fields.roster_remove,
        roster_join_sig: p.fields.roster_join_sig,
        kp_request: p.fields.kp_request,
        kp_response: p.fields.kp_response,
        mls_welcome: p.fields.mls_welcome,
        mls_commit: p.fields.mls_commit,
        group_msg: p.fields.group_msg,
        welcome_relay: p.fields.welcome_relay,
        mls_left: p.fields.mls_left,
        mls_kicked: p.fields.mls_kicked,
        qr_invite_token: p.fields.qr_invite_token,
        noss: p.fields.noss,
        nofwd: p.fields.nofwd,
        avatar: p.fields.avatar,
        ss_taken: p.fields.ss_taken,
        member_block: p.fields.member_block,
        group_meta_frag: p.fields.group_meta_frag,
        roster_invite_blob: p.fields.roster_invite_blob,
        group_ack: p.fields.group_ack,
        group_catchup: p.fields.group_catchup,
        group_nack: p.fields.group_nack,
    })
}

/// Байты payload'а, которые были **под подписью**, из payload'а с провода.
///
/// LXMF подписывает 4-элементный payload и лишь ПОТОМ дописывает
/// message-stamp пятым элементом (`LXMF/LXMessage.py:359-383`):
///
/// ```text
/// payload     = [ts, title, content, fields]        # подписывается
/// signature   = sign(dst‖src‖packb(payload) ‖ SHA256(…))
/// payload.append(stamp)                             # только теперь
/// wire        = dst‖src‖signature‖packb(payload)    # 5 элементов
/// ```
///
/// Симметрично `LXMessage.unpack_from_bytes` (`LXMF/LXMessage.py:743-753`)
/// перед хэшированием отрезает `payload[4]` и **перепаковывает** `payload[:4]`.
/// Валидатор, который хэширует хвост wire как есть, отвергает любое
/// штампованное сообщение стандартного клиента (PKT-F11).
///
/// Reference перепаковывает через `msgpack.packb(unpacked_payload[:4])`; мы
/// копируем байтовый **span** элементов `0..4` под fixarray-заголовком — те же
/// байты (umsgpack эмитит fixarray для len<16, а элементы пришли от него же),
/// но без ре-энкода: наш декодер толерантен и чужие поля не сохраняет, а
/// span-копия гарантирует, что верифицируются ровно те байты, которые
/// [`parse`] и разбирает.
///
/// Принимает **msgpack-payload** (хвост wire после заголовка), а не весь wire:
/// ширина адресов у Min своя (`ADDRESS_LEN=24` против 16 у RNS),
/// а семантика штампа от неё не зависит —
/// так функция сверяется с golden'ом реального LXMF напрямую.
///
/// Непроштампованный (4-элементный) payload возвращается без копии.
pub fn signed_payload(wire_payload: &[u8]) -> Result<Cow<'_, [u8]>, LxmfError> {
    let mut cursor = Cursor::new(wire_payload);
    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if array_len == SIGNED_PAYLOAD_ARITY {
        return Ok(Cow::Borrowed(wire_payload));
    }
    if array_len != STAMPED_PAYLOAD_ARITY {
        return Err(LxmfError::BadPayloadShape);
    }

    let body_start = cursor.position() as usize;
    for _ in 0..SIGNED_PAYLOAD_ARITY {
        skip_value(&mut cursor, 0).map_err(|()| LxmfError::BadPayloadShape)?;
    }
    let body_end = cursor.position() as usize;
    let body = wire_payload
        .get(body_start..body_end)
        .ok_or(LxmfError::BadPayloadShape)?;

    let mut out = Vec::with_capacity(1 + body.len());
    rmp::encode::write_array_len(&mut out, SIGNED_PAYLOAD_ARITY).expect("write_array_len to Vec");
    out.extend_from_slice(body);
    Ok(Cow::Owned(out))
}

/// Проверить подпись `msg` против `source_public`. `source_public.hash()` должен
/// совпадать с `msg.source_hash`, иначе подпись отвергается даже если математика сошлась.
///
/// Message-stamp (`payload[4]`) в `hashed_part` НЕ входит — см.
/// [`signed_payload`]. Это означает и то, что stamp подписью не покрыт:
/// LXMF валидирует его отдельно (`LXMessage.validate_stamp`), по стоимости.
pub fn verify(
    msg: &LxmfMessage,
    source_public: &PublicIdentity,
    wire: &[u8],
) -> Result<(), LxmfError> {
    // source_hash = LXMF delivery-dest отправителя (не identity-hash) — см.
    // [`lxmf_source_hash`]. Сверяем dest-hash источника, не identity-hash.
    if lxmf_source_hash(source_public) != msg.source_hash {
        return Err(LxmfError::BadSourceKey);
    }
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    check_signature(
        &msg.destination_hash,
        &msg.source_hash,
        &msg.signature,
        &wire[HEADER_LEN..],
        source_public,
    )
}

/// Check only the Ed25519 signature of `wire` against `signer`, WITHOUT
/// binding `source_hash` to it.
///
/// For a sender known by a core-only announce: its address cannot be
/// recomputed from the core key, so [`verify`] cannot run, yet the signature
/// can still be checked against the announced key (TASK-196). A pass proves
/// the holder of that key signed the message, not that it owns the address.
pub fn verify_signature(wire: &[u8], signer: &PublicIdentity) -> Result<(), LxmfError> {
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    let mut dest = [0u8; DESTINATION_LEN];
    dest.copy_from_slice(&wire[..DESTINATION_LEN]);
    let mut source = [0u8; DESTINATION_LEN];
    source.copy_from_slice(&wire[DESTINATION_LEN..2 * DESTINATION_LEN]);
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&wire[2 * DESTINATION_LEN..HEADER_LEN]);
    check_signature(&dest, &source, &signature, &wire[HEADER_LEN..], signer)
}

fn check_signature(
    destination_hash: &[u8; DESTINATION_LEN],
    source_hash: &[u8; DESTINATION_LEN],
    signature: &[u8; SIGNATURE_LEN],
    wire_payload: &[u8],
    signer: &PublicIdentity,
) -> Result<(), LxmfError> {
    // PKT-F11: под подписью — payload БЕЗ message-stamp'а, а не сырой хвост wire.
    let payload = signed_payload(wire_payload)?;
    let signed_part = signed_part_bytes(destination_hash, source_hash, &payload);
    if signer.verify(&signed_part, signature) {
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
