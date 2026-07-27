//! Announce-пакет Reticulum.
//!
//! WIRE-CRYPTO-2 S8b: гибридный PQ-announce (Ed25519 + ML-DSA-65). Wire-
//! формат (HEADER_1, BROADCAST, SINGLE, ANNOUNCE, без ratchet):
//!
//! ```text
//! flags (1)            = 0x01
//! hops (1)             = 0
//! destination_hash (16)
//! context (1)          = 0x00 (NONE)
//! public_key (64)      = X25519_pub || Ed25519_pub
//! mldsa_public (1952)  = ML-DSA-65 pubkey (ВХОДИТ в destination_hash, S8c)
//! name_hash (10)
//! random_hash (10)     = 5 random + 5 timestamp BE seconds
//! signature (64)       = Ed25519(signed_data)
//! mldsa_signature (3309) = ML-DSA-65(signed_data)
//! app_data (variable)
//! ```
//! где `signed_data = destination_hash || public_key || mldsa_public ||
//! name_hash || random_hash || app_data`.
//!
//! Подпись считается **с** `destination_hash` (привязка к адресу, anti-replay)
//! и **с** `mldsa_public`. Verify = AND-gate: обе подписи обязаны пройти
//! (гибрид против квантового forgery).
//!
//! **Адрес коммитит к PQ-ключу (S8c), и это несущая гарантия — не деталь.**
//! `identity_hash = SHA-256(X25519_pub || Ed25519_pub || ML-DSA_pub)[:16]`
//! (`min_identity::PublicIdentity::hash`), а `verify` пересчитывает
//! `destination_hash` из него (см. cross-check ниже). Следствие: подменить
//! ML-DSA-ключ, СОХРАНИВ адрес, нельзя даже сломав Ed25519 — recomputed
//! dest_hash разойдётся. Поэтому AND-gate защищает установленный адрес, а не
//! только конкретный пакет. Ранее эта шапка утверждала обратное
//! («mldsa_public НЕ входит в destination_hash», «binding без изменения
//! адреса») — текст остался с S8b, до того как S8c изменил вывод адреса.
//! Ошибка не безобидная: из неё следует ровно противоположный вывод о
//! стойкости гибрида (проверено 2026-07-27, `announce.rs:301` +
//! `min-identity/src/lib.rs:394`).
//!
//! Hard-cutover: формат НЕ совместим с python-rns (ноль пользователей).

use min_identity::{
    mldsa_verify, Destination, PrivateIdentity, PublicIdentity, ML_DSA_65_PUB_LEN,
    ML_DSA_65_SIG_LEN, NAME_HASH_LEN, TRUNCATED_HASH_LEN,
};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

pub const PUBLIC_KEY_LEN: usize = 64;
pub const RANDOM_HASH_LEN: usize = 10;
pub const SIGNATURE_LEN: usize = 64;
pub const CONTEXT_NONE: u8 = 0x00;
/// `Packet.PATH_RESPONSE = 0x0B` — announce, отправленный в ответ на path-request.
/// Wire-формат идентичен обычному announce; различается только байт context.
pub const CONTEXT_PATH_RESPONSE: u8 = 0x0B;
/// Минимальный размер announce-пакета HEADER_1 без app_data. S8b: +1952
/// (ML-DSA pubkey) +3309 (ML-DSA sig) к классическому payload.
pub const MIN_ANNOUNCE_LEN_HEADER1: usize = 1
    + 1
    + TRUNCATED_HASH_LEN
    + 1
    + PUBLIC_KEY_LEN
    + ML_DSA_65_PUB_LEN
    + NAME_HASH_LEN
    + RANDOM_HASH_LEN
    + SIGNATURE_LEN
    + ML_DSA_65_SIG_LEN;
/// Минимальный размер announce-пакета HEADER_2 (с transport_id) без app_data:
/// HEADER_1 минимум + 16 байт transport_id = 183 байт.
pub const MIN_ANNOUNCE_LEN_HEADER2: usize = MIN_ANNOUNCE_LEN_HEADER1 + TRUNCATED_HASH_LEN;
/// Алиас для обратной совместимости — равен HEADER_1 минимуму.
pub const MIN_ANNOUNCE_LEN: usize = MIN_ANNOUNCE_LEN_HEADER1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePacket {
    pub destination_hash: [u8; TRUNCATED_HASH_LEN],
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// S8b: ML-DSA-65 публичный ключ (TOFU), аутентифицируется `signature`.
    pub mldsa_public: [u8; ML_DSA_65_PUB_LEN],
    pub name_hash: [u8; NAME_HASH_LEN],
    pub random_hash: [u8; RANDOM_HASH_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    /// S8b: ML-DSA-65 подпись над тем же `signed_data` (гибрид AND-gate).
    pub mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
    pub app_data: Vec<u8>,
    /// Hop count при получении (увеличивается каждым релеем).
    pub hops: u8,
    /// Transport id релея — присутствует только если пакет пришёл с HEADER_2.
    /// При сериализации через `to_bytes()` мы всегда выдаём HEADER_1 (исходящий announce без relay).
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    /// `true`, если announce был получен с `context = PATH_RESPONSE (0x0B)` —
    /// это ответ узла-relay на path-request от нас. Wire-format идентичен обычному announce.
    pub is_path_response: bool,
}

#[derive(Debug, Error)]
pub enum AnnounceParseError {
    #[error("слишком короткий буфер: {got} байт, минимум {min}")]
    TooShort { got: usize, min: usize },
    #[error("неожиданный context = 0x{0:02x}, ожидался 0x00 (NONE) или 0x0B (PATH_RESPONSE)")]
    UnexpectedContext(u8),
    #[error("неподдерживаемые flags 0x{0:02x}: Шаг 1b принимает только базовый announce без ratchet/HEADER_2")]
    UnsupportedFlags(u8),
}

impl AnnouncePacket {
    /// Собрать и подписать announce. `random_hash` задаётся снаружи (тестируемость и
    /// возможность зафиксировать timestamp в `[5..10]` для golden test).
    ///
    /// Для эфирного использования `random_hash` строится как
    /// `5 случайных байт || 5 байт UNIX-time-seconds big-endian` — это формат reference RNS.
    pub fn build(
        identity: &PrivateIdentity,
        destination: &Destination,
        random_hash: [u8; RANDOM_HASH_LEN],
        app_data: &[u8],
    ) -> Self {
        let public_key = identity.public_bytes();
        let mldsa_public = identity.mldsa_public_bytes();
        let destination_hash = destination.hash;
        let name_hash = destination.name_hash;

        let signed = build_signed_data(
            &destination_hash,
            &public_key,
            &mldsa_public,
            &name_hash,
            &random_hash,
            app_data,
        );

        let signature = identity.sign(&signed);
        let mldsa_signature = identity.mldsa_sign(&signed);

        Self {
            destination_hash,
            public_key,
            mldsa_public,
            name_hash,
            random_hash,
            signature,
            mldsa_signature,
            app_data: app_data.to_vec(),
            hops: 0,
            transport_id: None,
            is_path_response: false,
        }
    }

    /// Сериализовать в wire-байты (без HDLC framing).
    ///
    /// Если `transport_id` = `None` → HEADER_1 BROADCAST (originator).
    /// Если `transport_id` = `Some(_)` → HEADER_2 TRANSPORT (relay): между `hops` и
    /// `destination_hash` пишется 16-байтовый transport_id (= hash промежуточного узла).
    /// Это что reference RNS делает в `Transport.transport_outgoing`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type, extra) = match self.transport_id {
            None => (HeaderType::Header1, TransportType::Broadcast, 0),
            Some(_) => (
                HeaderType::Header2,
                TransportType::Transport,
                TRUNCATED_HASH_LEN,
            ),
        };
        let flags = PacketFlags {
            header_type,
            context_flag: false,
            transport_type,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Announce,
        };

        let mut out = Vec::with_capacity(MIN_ANNOUNCE_LEN_HEADER1 + extra + self.app_data.len());
        out.push(flags.pack());
        out.push(self.hops);
        if let Some(tid) = &self.transport_id {
            out.extend_from_slice(tid);
        }
        out.extend_from_slice(&self.destination_hash);
        out.push(if self.is_path_response {
            CONTEXT_PATH_RESPONSE
        } else {
            CONTEXT_NONE
        });
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.mldsa_public);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.random_hash);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.mldsa_signature);
        out.extend_from_slice(&self.app_data);
        out
    }

    /// Парсить wire-байты в `AnnouncePacket`. Поддерживаются HEADER_1 (originator)
    /// и HEADER_2 (через transport-relay), оба без ratchet.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, AnnounceParseError> {
        if buf.len() < MIN_ANNOUNCE_LEN_HEADER1 {
            return Err(AnnounceParseError::TooShort {
                got: buf.len(),
                min: MIN_ANNOUNCE_LEN_HEADER1,
            });
        }

        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let supported_base = !flags.context_flag
            && flags.destination_type == DestinationType::Single
            && flags.packet_type == PacketType::Announce;
        if !supported_base {
            return Err(AnnounceParseError::UnsupportedFlags(flags_byte));
        }

        let hops = buf[1];

        let (transport_id, mut cursor) = match flags.header_type {
            HeaderType::Header1 => (None, 2usize),
            HeaderType::Header2 => {
                if buf.len() < MIN_ANNOUNCE_LEN_HEADER2 {
                    return Err(AnnounceParseError::TooShort {
                        got: buf.len(),
                        min: MIN_ANNOUNCE_LEN_HEADER2,
                    });
                }
                let mut tid = [0u8; TRUNCATED_HASH_LEN];
                tid.copy_from_slice(&buf[2..2 + TRUNCATED_HASH_LEN]);
                (Some(tid), 2 + TRUNCATED_HASH_LEN)
            }
        };

        let mut destination_hash = [0u8; TRUNCATED_HASH_LEN];
        destination_hash.copy_from_slice(&buf[cursor..cursor + TRUNCATED_HASH_LEN]);
        cursor += TRUNCATED_HASH_LEN;

        let context_byte = buf[cursor];
        let is_path_response = match context_byte {
            CONTEXT_NONE => false,
            CONTEXT_PATH_RESPONSE => true,
            other => return Err(AnnounceParseError::UnexpectedContext(other)),
        };
        cursor += 1;

        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        public_key.copy_from_slice(&buf[cursor..cursor + PUBLIC_KEY_LEN]);
        cursor += PUBLIC_KEY_LEN;

        let mut mldsa_public = [0u8; ML_DSA_65_PUB_LEN];
        mldsa_public.copy_from_slice(&buf[cursor..cursor + ML_DSA_65_PUB_LEN]);
        cursor += ML_DSA_65_PUB_LEN;

        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(&buf[cursor..cursor + NAME_HASH_LEN]);
        cursor += NAME_HASH_LEN;

        let mut random_hash = [0u8; RANDOM_HASH_LEN];
        random_hash.copy_from_slice(&buf[cursor..cursor + RANDOM_HASH_LEN]);
        cursor += RANDOM_HASH_LEN;

        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&buf[cursor..cursor + SIGNATURE_LEN]);
        cursor += SIGNATURE_LEN;

        let mut mldsa_signature = [0u8; ML_DSA_65_SIG_LEN];
        mldsa_signature.copy_from_slice(&buf[cursor..cursor + ML_DSA_65_SIG_LEN]);
        cursor += ML_DSA_65_SIG_LEN;

        let app_data = buf[cursor..].to_vec();

        Ok(Self {
            destination_hash,
            public_key,
            mldsa_public,
            name_hash,
            random_hash,
            signature,
            mldsa_signature,
            app_data,
            hops,
            transport_id,
            is_path_response,
        })
    }

    /// Проверить подпись и cross-check destination_hash == SHA-256(name_hash || identity_hash)[:16].
    /// Возвращает `Ok(public_identity)` если announce валиден.
    pub fn verify(&self) -> Result<PublicIdentity, AnnounceVerifyError> {
        // S8c: реконструируем BOUND identity (core + ML-DSA pub из wire) ⇒
        // `hash()` = binding-адрес, cross-check ниже коммитит dest_hash к
        // ML-DSA-ключу. Подмена ML-DSA меняет recomputed identity_hash ⇒
        // DestinationMismatch (поверх Ed25519-binding, который ловит её раньше).
        let pub_identity =
            PublicIdentity::from_core_and_mldsa(&self.public_key, &self.mldsa_public)
                .map_err(|_| AnnounceVerifyError::InvalidPublicKey)?;

        let signed = build_signed_data(
            &self.destination_hash,
            &self.public_key,
            &self.mldsa_public,
            &self.name_hash,
            &self.random_hash,
            &self.app_data,
        );

        // S8b AND-gate: классическая Ed25519 (аутентифицирует mldsa_public,
        // TOFU-binding) И пост-квантовая ML-DSA-65 — обе обязаны пройти.
        if !pub_identity.verify(&signed, &self.signature) {
            return Err(AnnounceVerifyError::BadSignature);
        }
        if !mldsa_verify(&self.mldsa_public, &signed, &self.mldsa_signature) {
            return Err(AnnounceVerifyError::BadMldsaSignature);
        }

        // Cross-check: destination_hash должен соответствовать name_hash + identity_hash.
        let expected = compute_destination_hash_from_parts(&self.name_hash, &pub_identity.hash());
        if expected != self.destination_hash {
            return Err(AnnounceVerifyError::DestinationMismatch);
        }

        Ok(pub_identity)
    }
}

#[derive(Debug, Error)]
pub enum AnnounceVerifyError {
    #[error("публичный ключ невалиден (нельзя восстановить Ed25519/X25519)")]
    InvalidPublicKey,
    #[error("подпись announce невалидна")]
    BadSignature,
    #[error("ML-DSA-65 подпись announce невалидна (S8b гибрид)")]
    BadMldsaSignature,
    #[error(
        "destination_hash в заголовке не совпадает с SHA-256(name_hash || identity_hash)[:16]"
    )]
    DestinationMismatch,
}

/// S8b: общий `signed_data` для обеих подписей announce (DRY между
/// `build` и `verify`): `dest_hash || pubkey || mldsa_pub || name_hash ||
/// random_hash || app_data`.
fn build_signed_data(
    destination_hash: &[u8; TRUNCATED_HASH_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
    mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    random_hash: &[u8; RANDOM_HASH_LEN],
    app_data: &[u8],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        TRUNCATED_HASH_LEN
            + PUBLIC_KEY_LEN
            + ML_DSA_65_PUB_LEN
            + NAME_HASH_LEN
            + RANDOM_HASH_LEN
            + app_data.len(),
    );
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(public_key);
    signed.extend_from_slice(mldsa_public);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(random_hash);
    signed.extend_from_slice(app_data);
    signed
}

fn compute_destination_hash_from_parts(
    name_hash: &[u8; NAME_HASH_LEN],
    identity_hash: &[u8; TRUNCATED_HASH_LEN],
) -> [u8; TRUNCATED_HASH_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(name_hash);
    hasher.update(identity_hash);
    let digest = hasher.finalize();
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&digest[..TRUNCATED_HASH_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn make_random_hash(seed: u8) -> [u8; RANDOM_HASH_LEN] {
        let mut h = [0u8; RANDOM_HASH_LEN];
        for (i, b) in h.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        h
    }

    #[test]
    fn build_then_to_bytes_then_from_bytes_roundtrip() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x42);

        let announce = AnnouncePacket::build(&id, &dest, rh, b"");
        let bytes = announce.to_bytes();
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN);
        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, announce);
    }

    #[test]
    fn roundtrip_with_app_data() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x07);
        let app = b"hello, mesh";

        let announce = AnnouncePacket::build(&id, &dest, rh, app);
        let bytes = announce.to_bytes();
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN + app.len());
        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.app_data, app);
    }

    #[test]
    fn verify_accepts_well_formed_announce() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(1), b"meta");
        let verified = announce.verify().expect("должен валидироваться");
        assert_eq!(verified.hash(), id.public().hash());
    }

    #[test]
    fn verify_rejects_tampered_app_data() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(2), b"orig");
        announce.app_data = b"tamp".to_vec();
        assert!(matches!(
            announce.verify(),
            Err(AnnounceVerifyError::BadSignature)
        ));
    }

    #[test]
    fn verify_rejects_wrong_destination_hash() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(3), b"");
        // Поменяем dest_hash на чужой, но оставим signature от исходного — обе проверки должны провалиться.
        announce.destination_hash[0] ^= 0xFF;
        let err = announce.verify().unwrap_err();
        // Сначала упадёт подпись (т.к. подпись содержит dest_hash), это ожидаемо.
        assert!(matches!(err, AnnounceVerifyError::BadSignature));
    }

    #[test]
    fn verify_rejects_tampered_mldsa_signature() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(5), b"meta");
        // Классическая подпись цела, ML-DSA подпись испорчена ⇒ AND-gate валит.
        announce.mldsa_signature[100] ^= 0xFF;
        assert!(matches!(
            announce.verify(),
            Err(AnnounceVerifyError::BadMldsaSignature)
        ));
    }

    #[test]
    fn verify_rejects_swapped_mldsa_pubkey() {
        let id = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(6), b"");
        // Подменяем TOFU ML-DSA pubkey на чужой: Ed25519 покрывает mldsa_public ⇒
        // классическая подпись падает первой (binding держит).
        announce.mldsa_public = other.mldsa_public_bytes();
        assert!(matches!(
            announce.verify(),
            Err(AnnounceVerifyError::BadSignature)
        ));
    }

    /// S8c: **последняя линия обороны в модели «Ed25519 сломан».**
    ///
    /// `verify_rejects_swapped_mldsa_pubkey` выше проверяет не это: там первой
    /// падает классическая подпись, поэтому адресная привязка не задействуется
    /// вообще. А смысл гибрида — именно тот случай, когда Ed25519 forgeable.
    /// Моделируем такого противника максимально сильно: он умеет подписывать
    /// Ed25519 за жертву (в тесте — просто владеет её ключом), подставляет
    /// СВОЙ ML-DSA-ключ и честно подписывает им же. Обе подписи проходят.
    /// Отвергнуть подделку может только пересчёт `destination_hash` из
    /// identity_hash, куда входит ML-DSA pubkey.
    ///
    /// Если этот тест когда-нибудь начнёт падать — гибридный announce
    /// перестал защищать адрес, а не просто «изменился формат».
    #[test]
    fn s8c_address_binding_rejects_forgery_with_broken_ed25519() {
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let dest = Destination::single_input(&victim.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&victim, &dest, make_random_hash(7), b"");

        // Противник ставит свой PQ-ключ и переподписывает ОБЕ подписи:
        // Ed25519 — ключом жертвы (модель форжа), ML-DSA — своим.
        announce.mldsa_public = attacker.mldsa_public_bytes();
        let signed = build_signed_data(
            &announce.destination_hash,
            &announce.public_key,
            &announce.mldsa_public,
            &announce.name_hash,
            &announce.random_hash,
            &announce.app_data,
        );
        announce.signature = victim.sign(&signed);
        announce.mldsa_signature = attacker.mldsa_sign(&signed);

        // Санити: AND-gate действительно пройден — обе подписи валидны, и
        // отказ ниже даёт именно адресная привязка, а не подпись.
        assert!(matches!(
            announce.verify(),
            Err(AnnounceVerifyError::DestinationMismatch)
        ));
    }

    #[test]
    fn from_bytes_rejects_short_buffer() {
        let err = AnnouncePacket::from_bytes(&[0x01, 0x00]).unwrap_err();
        assert!(matches!(err, AnnounceParseError::TooShort { .. }));
    }

    #[test]
    fn from_bytes_rejects_non_announce_flags() {
        let mut buf = vec![0u8; MIN_ANNOUNCE_LEN];
        buf[0] = 0x00; // DATA
        let err = AnnouncePacket::from_bytes(&buf).unwrap_err();
        assert!(matches!(err, AnnounceParseError::UnsupportedFlags(0x00)));
    }

    #[test]
    fn parses_path_response_context() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(9), b"");
        // Симулируем path-response: помечаем флаг → to_bytes выдаёт context=0x0B.
        announce.is_path_response = true;
        let bytes = announce.to_bytes();
        // context-байт после flags(1) + hops(1) + dest_hash(16) = offset 18.
        assert_eq!(bytes[1 + 1 + TRUNCATED_HASH_LEN], CONTEXT_PATH_RESPONSE);

        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert!(parsed.is_path_response);
        // Подпись остаётся валидной — она не покрывает context.
        let verified = parsed
            .verify()
            .expect("path-response announce должен валидироваться");
        assert_eq!(verified.hash(), id.public().hash());
    }

    #[test]
    fn from_bytes_rejects_unknown_context() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(10), b"");
        let mut bytes = announce.to_bytes();
        bytes[1 + 1 + TRUNCATED_HASH_LEN] = 0x42; // неизвестный context
        assert!(matches!(
            AnnouncePacket::from_bytes(&bytes),
            Err(AnnounceParseError::UnexpectedContext(0x42))
        ));
    }
}
