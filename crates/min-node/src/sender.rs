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
pub fn build_lxmf_datapacket(
    me: &PrivateIdentity,
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    _title: &[u8],
    content: &[u8],
    timestamp: f64,
) -> Result<(Vec<u8>, [u8; TRUNCATED_HASH_LEN]), SenderError> {
    let lxmf_bytes = min_lxmf::build(me, dest_hash, timestamp, content);
    let envelope = identity_encrypt(recipient_pub, &lxmf_bytes);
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
        )
        .unwrap();

        // packet_hash детерминирован относительно собственного wire.
        assert_eq!(compute_packet_hash(&wire).unwrap(), packet_hash);

        // Получатель сможет распарсить и расшифровать.
        let parsed = DataPacket::from_bytes(&wire).expect("from_bytes");
        assert_eq!(parsed.destination_hash, bob_dest.hash);
        let plaintext = min_crypto::decrypt(&bob, &parsed.encrypted_token).unwrap();
        let lxmf = min_lxmf::parse(&plaintext).unwrap();
        assert_eq!(lxmf.content, b"hello bob");
        assert_eq!(lxmf.source_hash, alice.public().hash());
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

        let (_, h_bob) =
            build_lxmf_datapacket(&alice, &bob.public(), bob_dest.hash, b"", b"x", 1.0).unwrap();
        let (_, h_charlie) = build_lxmf_datapacket(
            &alice,
            &charlie.public(),
            charlie_dest.hash,
            b"",
            b"x",
            1.0,
        )
        .unwrap();
        assert_ne!(h_bob, h_charlie);
    }
}
