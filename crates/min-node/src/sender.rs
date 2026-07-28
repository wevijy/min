//! Pure-logic билдер исходящего LXMF DataPacket'а.
//!
//! Извлечён из `min-cli::send` (там логика осталась — CLI работает one-shot
//! через `TcpAnnounceClient`). В `node_loop` тот же helper вызывается из
//! `handle_send_command` (Stage-4 Phase 3a).

use min_crypto::encrypt as identity_encrypt;
use min_identity::{PrivateIdentity, PublicIdentity, TRUNCATED_HASH_LEN};
use min_packet::{compute_packet_hash, DataPacket, CONTEXT_NONE};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SenderError {
    /// Собранный wire-буфер оказался короче, чем требуется
    /// `compute_packet_hash` — индикатор внутреннего бага кодировщика.
    #[error("compute_packet_hash failed: wire-buffer too short")]
    ShortBuffer,
}

/// Собрать зашифрованный LXMF DataPacket. Возвращает `(wire_bytes, packet_hash)`:
/// `wire_bytes` пишем в outbox + broadcast'им в transport, `packet_hash`
/// прокидываем в `proof_index` для будущего PROOF-matching'а.
///
/// Title пока игнорируется (`min_lxmf::build` не принимает title) — параметр
/// зарезервирован для совместимости с FFI API.
// 8 арг (ttl_secs E2 + reply_quote R2): wire-builder, конвенция как
// node.rs handler/resume-fns. RORO-struct = лишний churn 6 call-сайтов.
#[allow(clippy::too_many_arguments)]
pub fn build_lxmf_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    _title: &[u8],
    content: &[u8],
    timestamp: f64,
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    // MSGR-EPHEMERAL E2 + MSGR-REPLY R2: ttl_secs и reply-цитата едут
    // в LXMF wire `fields[0xFD]` (получатель → inbox.expires_at_ms /
    // reply_quote). Оба None ⇒ байт-идентично прежнему build()
    // (regression-safe, golden empty_fields).
    let lxmf_bytes =
        min_lxmf::build_with_fields(me, dest_hash, timestamp, content, ttl_secs, reply_quote);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// Консервативный потолок opportunistic single-packet LXMF wire
/// (RNS `Reticulum.MTU=500` − HDLC/header запас). Сообщение с
/// вложением больше этого НЕ влезает в один DataPacket ⇒ требует
/// Resource-over-Link (R4a доказан e2e; production-driving в
/// node_loop = carry [RNS-RES-R4b-integ]). Малые миниатюры/короткие
/// файлы ≤ лимита проходят полностью через proven opportunistic-путь.
pub const OPPORTUNISTIC_LXMF_MAX: usize = 440;

/// Как [`build_lxmf_datapacket`], но с LXMF reserved attach-полями
/// (`min_lxmf::build_with_attachments`: `image`→`fields[0x06]`,
/// `files`→`fields[0x05]`). `Err(SenderError::ShortBuffer)` если
/// результирующий wire > [`OPPORTUNISTIC_LXMF_MAX`] (caller обязан
/// эмитить честный Failed — Resource-путь = R4b-integ carry; НЕ
/// молча шлём битый/обрезанный пакет).
#[allow(clippy::too_many_arguments)]
pub fn build_lxmf_datapacket_with_attachments(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    content: &[u8],
    timestamp: f64,
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_with_attachments(
        me,
        dest_hash,
        timestamp,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    );
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    if wire.len() > OPPORTUNISTIC_LXMF_MAX {
        // Честная граница: большое вложение требует Resource-over-Link
        // (протокол доказан 2-node e2e; node_loop-wiring = carry).
        return Err(SenderError::ShortBuffer);
    }
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// MSGR-CHANNEL C-S1: построить один fan-out channel-post DataPacket.
/// Тонкая обёртка над [`min_lxmf::build_channel_post`] + Layer-3 шифрование
/// к получателю. Caller (`roster_post` в min-ffi) делает по одному
/// call'у на каждого member ≠ owner; `roster_id_hex` едет в LXMF
/// `fields[0xFD]["min:channel"]` (получатель резолвит roster + валидирует
/// source == owner в C-S2). Отдельный builder (а не extension существующих)
/// — channel-post в первом слайсе НЕ совмещается с attach (carry).
pub fn build_lxmf_channel_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    content: &[u8],
    timestamp: f64,
    roster_id_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_channel_post(me, dest_hash, timestamp, content, roster_id_hex);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// MSGR-EDITDEL B4: построить edit-meta-msg DataPacket к получателю.
/// Тонкая обёртка над [`min_lxmf::build_edit_message`] + Layer-3 шифрование.
pub fn build_lxmf_edit_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    timestamp: f64,
    target_ts: f64,
    new_content: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_edit_message(me, dest_hash, timestamp, target_ts, new_content);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// MSGR-EDITDEL B4: построить delete-meta-msg DataPacket к получателю.
pub fn build_lxmf_delete_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    timestamp: f64,
    target_ts: f64,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_delete_message(me, dest_hash, timestamp, target_ts);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// GROUP-leave-wire S2: построить roster-leave meta-msg к owner'у roster'а R.
/// Тонкая обёртка над [`min_lxmf::build_roster_leave`] + Layer-3 шифрование.
pub fn build_lxmf_roster_leave_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    owner_hash: [u8; TRUNCATED_HASH_LEN],
    timestamp: f64,
    roster_id_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_roster_leave(me, owner_hash, timestamp, roster_id_hex);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(owner_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// GROUP-remove-wire S2: построить roster-remove meta-msg к исключённому
/// member'у. Тонкая обёртка над [`min_lxmf::build_roster_remove`] + Layer-3.
pub fn build_lxmf_roster_remove_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    member_hash: [u8; TRUNCATED_HASH_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    member_identity_hex: &str,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build_roster_remove(
        me,
        member_hash,
        timestamp,
        roster_id_hex,
        member_identity_hex,
    );
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(member_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

/// Обернуть УЖЕ готовые LXMF wire-байты (оригинальная подпись отправителя
/// сохранена) в зашифрованный DataPacket для propagation-доставки получателю
/// (Шаг 4.5 Phase 2b-3). В отличие от [`build_lxmf_datapacket`] НЕ строит и
/// НЕ переподписывает LXMF — propagation-нода не владеет ключом отправителя;
/// шифрует Layer-3 к ключу получателя поверх неизменных байт.
pub fn build_datapacket_from_raw_lxmf(
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    lxmf_wire: &[u8],
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let envelope = identity_encrypt(recipient_pub, lxmf_wire);
    let packet = DataPacket::new(dest_hash, envelope, CONTEXT_NONE);
    let wire = packet.to_bytes();
    let packet_hash = compute_packet_hash(&wire).ok_or(SenderError::ShortBuffer)?;
    Ok((wire, packet_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::Destination;

    #[test]
    fn build_then_parse_then_decrypt_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let (wire, packet_hash) = build_lxmf_datapacket(
            &alice,
            &bob.public(),
            bob_dest.hash,
            b"",
            b"hello bob",
            1.0,
            None,
            None,
        )
        .unwrap();

        // packet_hash детерминирован относительно собственного wire.
        assert_eq!(compute_packet_hash(&wire).unwrap(), packet_hash);

        // Получатель сможет распарсить и расшифровать.
        let parsed = DataPacket::from_bytes(&wire).expect("from_bytes");
        assert_eq!(parsed.target, min_packet::DataTarget::Single(bob_dest.hash));
        let plaintext = min_crypto::decrypt(&bob, &parsed.encrypted_token).unwrap();
        let lxmf = min_lxmf::parse(&plaintext).unwrap();
        assert_eq!(lxmf.content, b"hello bob");
        // source_hash = delivery-dest отправителя (python-LXMF compat), не identity-hash.
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash,
        );
        min_lxmf::verify(&lxmf, &alice.public(), &plaintext).unwrap();
    }

    #[test]
    fn raw_lxmf_wrap_preserves_original_sender_signature() {
        // Alice подписала; propagation-нода (НЕ владеет ключом Alice) лишь
        // оборачивает готовые байты для Bob. Bob расшифровывает и verify
        // обязан пройти против ALICE (подпись не сломана пересылкой).
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let raw = min_lxmf::build(&alice, bob_dest.hash, 1.0, b"via propagation");

        let (wire, packet_hash) =
            build_datapacket_from_raw_lxmf(&bob.public(), bob_dest.hash, &raw).unwrap();
        assert_eq!(compute_packet_hash(&wire).unwrap(), packet_hash);

        let parsed = DataPacket::from_bytes(&wire).expect("from_bytes");
        let plaintext = min_crypto::decrypt(&bob, &parsed.encrypted_token).unwrap();
        assert_eq!(plaintext, raw, "байты LXMF неизменны при пересылке");
        let lxmf = min_lxmf::parse(&plaintext).unwrap();
        assert_eq!(lxmf.content, b"via propagation");
        // source_hash = delivery-dest отправителя (python-LXMF compat), не identity-hash.
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash,
        );
        min_lxmf::verify(&lxmf, &alice.public(), &plaintext).unwrap();
    }

    #[test]
    fn distinct_recipients_produce_distinct_hashes() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let charlie = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let charlie_dest =
            Destination::single_input(&charlie.public(), "lxmf", &["delivery"]).unwrap();

        let (_, h_bob) = build_lxmf_datapacket(
            &alice,
            &bob.public(),
            bob_dest.hash,
            b"",
            b"x",
            1.0,
            None,
            None,
        )
        .unwrap();
        let (_, h_charlie) = build_lxmf_datapacket(
            &alice,
            &charlie.public(),
            charlie_dest.hash,
            b"",
            b"x",
            1.0,
            None,
            None,
        )
        .unwrap();
        assert_ne!(h_bob, h_charlie);
    }
}
