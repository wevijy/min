//! Announce-пакет Reticulum.
//!
//! ANNOUNCE-A5 (слим-announce): периодическая визитка несёт только то, что
//! нужно, чтобы **узнать о существовании пути**. PQ-материал (ML-DSA-65 pub
//! 1952 Б + подпись 3309 Б) с провода убран — он едет адресно, по запросу, один
//! раз за жизнь контакта (`min_ratchet::pq_bundle`, слайсы A3a/A3b/A4).
//! Wire-формат (HEADER_1, BROADCAST, SINGLE, ANNOUNCE, без ratchet):
//!
//! ```text
//! flags (1)            = 0x01
//! hops (1)             = 0
//! destination_hash (24)  = ADDRESS_LEN (A1: было 16)
//! context (1)          = 0x00 (NONE)
//! public_key (64)      = X25519_pub || Ed25519_pub
//! name_hash (10)
//! random_hash (10)     = 5 random + 5 timestamp BE seconds
//! signature (64)       = Ed25519(signed_data)
//! app_data (variable)  = профиль v2 БЕЗ пре-ключа (`prekey_len = 0`)
//! ```
//! где `signed_data = destination_hash || public_key || name_hash ||
//! random_hash || app_data`. Итого **175 Б** без app_data (было 5428) —
//! паритет с Reticulum. На проводе с профилем это 187 Б (замер
//! `line_convergence`, 2026-07-29) = **2 BLE-фрагмента вместо 39**.
//!
//! # Что даёт подпись, а что нет
//!
//! Ed25519 покрывает `destination_hash` (anti-replay, привязка к конкретной
//! визитке) и доказывает владение `public_key`. Но **пересчитать адрес из
//! слим-визитки нельзя**: адрес = `H(name_hash ‖ H(X25519 ‖ Ed25519 ‖
//! ML-DSA_pub))[:ADDRESS_LEN]` (S8c), а ML-DSA-ключа в ней больше нет.
//! Поэтому кто угодно вправе назвать в визитке ЛЮБОЙ адрес и честно подписать
//! её своим ключом — announce от незнакомого адреса это **непроверенная
//! подсказка «путь туда лежит через меня»**, а не утверждение о личности.
//!
//! Отсюда сигнатура [`AnnouncePacket::verify`]: она требует явно сказать,
//! знаем ли мы уже ML-DSA-ключ этого адреса.
//!
//! - `known_mldsa = None` — адрес не проверяется, возвращается **core-only**
//!   identity. Годится, чтобы запомнить путь; хранилище такую запись не даёт
//!   выдать за проверенную (A2: core-only upsert не трогает ключи).
//! - `known_mldsa = Some(k)` — адрес пересчитывается и обязан совпасть. Это
//!   S8c в полном объёме: путь **уже известного** пира перехватить нельзя,
//!   потому что чужие core-ключи с его ML-DSA-ключом дают другой адрес.
//!
//! Разница между двумя ветками и есть цена слима (`plans/announce-redesign.md`
//! §6.4): под квантовым противником не защищены маршрут к новому адресу и
//! отображаемый текст профиля — но не подлинность личности и не содержимое
//! переписки, которые держит PQ-бандл и MLS поверх него.
//!
//! Hard-cutover: формат НЕ совместим ни с python-rns, ни с предыдущим
//! гибридным announce (ноль пользователей).

use min_identity::{
    Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, ML_DSA_65_PUB_LEN, NAME_HASH_LEN,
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
/// Минимальный размер announce-пакета HEADER_1 без app_data — **175 байт**
/// (A5: было 5428, из них 5261 — ML-DSA pubkey + подпись). Байтовая раскладка
/// закреплена `golden_vector_slim_announce_layout`.
pub const MIN_ANNOUNCE_LEN_HEADER1: usize =
    1 + 1 + ADDRESS_LEN + 1 + PUBLIC_KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + SIGNATURE_LEN;
/// Минимальный размер announce-пакета HEADER_2 (с transport_id) без app_data:
/// HEADER_1 минимум + `ADDRESS_LEN` байт transport_id.
pub const MIN_ANNOUNCE_LEN_HEADER2: usize = MIN_ANNOUNCE_LEN_HEADER1 + ADDRESS_LEN;
/// Алиас для обратной совместимости — равен HEADER_1 минимуму.
pub const MIN_ANNOUNCE_LEN: usize = MIN_ANNOUNCE_LEN_HEADER1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePacket {
    pub destination_hash: [u8; ADDRESS_LEN],
    pub public_key: [u8; PUBLIC_KEY_LEN],
    pub name_hash: [u8; NAME_HASH_LEN],
    pub random_hash: [u8; RANDOM_HASH_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub app_data: Vec<u8>,
    /// Hop count при получении (увеличивается каждым релеем).
    pub hops: u8,
    /// Transport id релея — присутствует только если пакет пришёл с HEADER_2.
    /// При сериализации через `to_bytes()` мы всегда выдаём HEADER_1 (исходящий announce без relay).
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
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
        let destination_hash = destination.hash;
        let name_hash = destination.name_hash;

        let signed = build_signed_data(
            &destination_hash,
            &public_key,
            &name_hash,
            &random_hash,
            app_data,
        );

        let signature = identity.sign(&signed);

        Self {
            destination_hash,
            public_key,
            name_hash,
            random_hash,
            signature,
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
    /// `destination_hash` пишется `ADDRESS_LEN`-байтовый (24) transport_id
    /// (= hash промежуточного узла).
    /// Это что reference RNS делает в `Transport.transport_outgoing`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type, extra) = match self.transport_id {
            None => (HeaderType::Header1, TransportType::Broadcast, 0),
            Some(_) => (HeaderType::Header2, TransportType::Transport, ADDRESS_LEN),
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
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.random_hash);
        out.extend_from_slice(&self.signature);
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
                let mut tid = [0u8; ADDRESS_LEN];
                tid.copy_from_slice(&buf[2..2 + ADDRESS_LEN]);
                (Some(tid), 2 + ADDRESS_LEN)
            }
        };

        let mut destination_hash = [0u8; ADDRESS_LEN];
        destination_hash.copy_from_slice(&buf[cursor..cursor + ADDRESS_LEN]);
        cursor += ADDRESS_LEN;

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

        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(&buf[cursor..cursor + NAME_HASH_LEN]);
        cursor += NAME_HASH_LEN;

        let mut random_hash = [0u8; RANDOM_HASH_LEN];
        random_hash.copy_from_slice(&buf[cursor..cursor + RANDOM_HASH_LEN]);
        cursor += RANDOM_HASH_LEN;

        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&buf[cursor..cursor + SIGNATURE_LEN]);
        cursor += SIGNATURE_LEN;

        let app_data = buf[cursor..].to_vec();

        Ok(Self {
            destination_hash,
            public_key,
            name_hash,
            random_hash,
            signature,
            app_data,
            hops,
            transport_id,
            is_path_response,
        })
    }

    /// Проверить Ed25519-подпись и — если ML-DSA-ключ этого адреса уже известен
    /// — пересчитать адрес (S8c). Возвращает **core-only** [`PublicIdentity`]:
    /// слим-визитка PQ-ключа не несёт, поэтому и добавить к знанию о ключах
    /// пира ей нечего (см. `Store::known_dest_upsert` — core-only запись не
    /// вправе переписать проверенную).
    ///
    /// `known_mldsa` — параметр, а не поиск внутри, потому что решение
    /// «проверяем адрес или принимаем подсказку» обязано приниматься явно на
    /// каждом call-сайте:
    ///
    /// - `None` — о таком адресе мы ещё ничего не знаем. Адрес НЕ проверяется:
    ///   любой узел вправе назвать любой адрес. Годится только чтобы запомнить
    ///   путь; TOFU-решение о личности принимает человек (SEC-15), а ключи
    ///   приезжают PQ-бандлом (A3b/A4).
    /// - `Some(k)` — пир уже проверен (бандл подтянут). Тогда адрес
    ///   пересчитывается из `public_key` визитки И `k`, и обязан совпасть.
    ///   Именно эта ветка не даёт **перехватить путь известного пира**: с
    ///   чужими core-ключами адрес не сойдётся, а подобрать core-ключи под
    ///   готовый адрес = сломать SHA-256.
    pub fn verify(
        &self,
        known_mldsa: Option<&[u8; ML_DSA_65_PUB_LEN]>,
    ) -> Result<PublicIdentity, AnnounceVerifyError> {
        let pub_identity = PublicIdentity::from_bytes(&self.public_key)
            .map_err(|_| AnnounceVerifyError::InvalidPublicKey)?;

        let signed = build_signed_data(
            &self.destination_hash,
            &self.public_key,
            &self.name_hash,
            &self.random_hash,
            &self.app_data,
        );

        if !pub_identity.verify(&signed, &self.signature) {
            return Err(AnnounceVerifyError::BadSignature);
        }

        // S8c в объёме, доступном после слима: адрес коммитит к ML-DSA-ключу,
        // значит проверить его можно ровно тогда, когда этот ключ у нас есть.
        if let Some(mldsa_public) = known_mldsa {
            let bound = PublicIdentity::from_core_and_mldsa(&self.public_key, mldsa_public)
                .map_err(|_| AnnounceVerifyError::InvalidPublicKey)?;
            let expected = min_identity::compute_destination_hash_from_name_hash(
                &self.name_hash,
                &bound.hash(),
            );
            if expected != self.destination_hash {
                return Err(AnnounceVerifyError::DestinationMismatch);
            }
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
    #[error("destination_hash не совпадает с адресом, вычисленным из core-ключей визитки и известного ML-DSA-ключа пира (S8c)")]
    DestinationMismatch,
}

/// Общий `signed_data` announce (DRY между `build` и `verify`):
/// `dest_hash || pubkey || name_hash || random_hash || app_data`.
///
/// A5: `mldsa_public` из подписываемого материала ушёл вместе с проводом.
/// Привязка к PQ-ключу не потеряна, а стала транзитивной — подпись покрывает
/// `destination_hash`, а он коммитит к ML-DSA-ключу (S8c).
fn build_signed_data(
    destination_hash: &[u8; ADDRESS_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    random_hash: &[u8; RANDOM_HASH_LEN],
    app_data: &[u8],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        ADDRESS_LEN + PUBLIC_KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + app_data.len(),
    );
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(public_key);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(random_hash);
    signed.extend_from_slice(app_data);
    signed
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

    /// A5-гейт: слим-визитка = **175 байт** и вот в таком порядке полей.
    ///
    /// Golden-vector здесь не байт-к-байту (подпись зависит от ключа), а
    /// раскладочный: длина + позиции полей + то, что каждое поле лежит там,
    /// где его ждёт `from_bytes`. Ловит ровно то, ради чего затевался слайс —
    /// молчаливое возвращение PQ-материала на провод (любое поле обратно = не
    /// 175) и сдвиг раскладки при смене ширины адреса.
    #[test]
    fn golden_vector_slim_announce_layout() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x11);
        let bytes = AnnouncePacket::build(&id, &dest, rh, b"").to_bytes();

        assert_eq!(bytes.len(), 175, "слим-announce обязан быть 175 Б");
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN);

        let mut at = 0usize;
        assert_eq!(bytes[at], 0x01, "flags: HEADER_1 BROADCAST SINGLE ANNOUNCE");
        at += 1;
        assert_eq!(bytes[at], 0, "hops");
        at += 1;
        assert_eq!(&bytes[at..at + ADDRESS_LEN], &dest.hash[..]);
        at += ADDRESS_LEN;
        assert_eq!(bytes[at], CONTEXT_NONE);
        at += 1;
        assert_eq!(&bytes[at..at + PUBLIC_KEY_LEN], &id.public_bytes()[..]);
        at += PUBLIC_KEY_LEN;
        assert_eq!(&bytes[at..at + NAME_HASH_LEN], &dest.name_hash[..]);
        at += NAME_HASH_LEN;
        assert_eq!(&bytes[at..at + RANDOM_HASH_LEN], &rh[..]);
        at += RANDOM_HASH_LEN;
        at += SIGNATURE_LEN;
        assert_eq!(at, 175, "после подписи буфер обязан кончиться");
    }

    #[test]
    fn verify_accepts_well_formed_announce() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(1), b"meta");

        // Незнакомый пир: подпись сходится, identity приходит core-only —
        // адрес по ней не вычисляется, и это видно в типе.
        let verified = announce.verify(None).expect("должен валидироваться");
        assert!(!verified.is_pq_bound());
        assert_eq!(verified.to_bytes(), id.public().to_bytes());

        // Знакомый пир: адрес пересчитывается и сходится.
        let bound = announce
            .verify(Some(&id.mldsa_public_bytes()))
            .expect("адрес обязан сойтись у известного пира");
        assert!(!bound.is_pq_bound(), "визитка ключей не добавляет");
    }

    #[test]
    fn verify_rejects_tampered_app_data() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(2), b"orig");
        announce.app_data = b"tamp".to_vec();
        assert!(matches!(
            announce.verify(None),
            Err(AnnounceVerifyError::BadSignature)
        ));
    }

    #[test]
    fn verify_rejects_wrong_destination_hash() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(3), b"");
        // Поменяем dest_hash на чужой, но оставим signature от исходного.
        announce.destination_hash[0] ^= 0xFF;
        let err = announce.verify(None).unwrap_err();
        // Падает подпись (она содержит dest_hash) — до адресной проверки не доходит.
        assert!(matches!(err, AnnounceVerifyError::BadSignature));
    }

    /// A5, **несущая линия обороны слим-announce**: путь уже известного пира
    /// перехватить нельзя.
    ///
    /// Противник генерирует свои core-ключи, называет в визитке ЧУЖОЙ адрес и
    /// честно подписывает её своим Ed25519 — подпись безупречна, потому что
    /// подписывает он своё же. Отличить подделку может только пересчёт адреса,
    /// а он возможен ровно потому, что ML-DSA-ключ жертвы у нас уже есть
    /// (PQ-бандл подтянут, A3b/A4).
    ///
    /// Обратная сторона того же теста — первая половина: без известного ключа
    /// (`None`) та же подделка проходит. Это не дефект, а зафиксированная цена
    /// слима (`plans/announce-redesign.md` §6.4): визитка от незнакомца =
    /// подсказка о пути, не утверждение о личности. Если первая половина
    /// когда-нибудь начнёт падать — кто-то вернул проверку, которой нечем
    /// работать; если вторая — слим-announce перестал защищать известные пути.
    #[test]
    fn a5_known_peer_path_cannot_be_hijacked_unknown_peer_is_only_a_hint() {
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest = Destination::single_input(&victim.public(), "min", &["chat"]).unwrap();

        // Визитка противника, но с адресом жертвы; подпись — его собственная.
        let mut forged = AnnouncePacket::build(&attacker, &victim_dest, make_random_hash(7), b"");
        forged.name_hash = victim_dest.name_hash;
        forged.destination_hash = victim_dest.hash;
        let signed = build_signed_data(
            &forged.destination_hash,
            &forged.public_key,
            &forged.name_hash,
            &forged.random_hash,
            &forged.app_data,
        );
        forged.signature = attacker.sign(&signed);

        // Жертва нам неизвестна ⇒ проверять нечем, подделка выглядит валидной.
        assert!(forged.verify(None).is_ok());

        // Жертва известна (её ML-DSA-ключ у нас есть) ⇒ адрес не сходится.
        assert!(matches!(
            forged.verify(Some(&victim.mldsa_public_bytes())),
            Err(AnnounceVerifyError::DestinationMismatch)
        ));
    }

    /// Проверка адреса действительно ЗАВИСИТ от переданного ML-DSA-ключа:
    /// подлинная визитка с чужим ключом обязана быть отвергнута. Иначе
    /// `known_mldsa` был бы декоративным параметром.
    #[test]
    fn verify_with_wrong_known_mldsa_rejects_genuine_announce() {
        let id = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(6), b"");
        assert!(matches!(
            announce.verify(Some(&other.mldsa_public_bytes())),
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
        // context-байт после flags(1) + hops(1) + dest_hash.
        assert_eq!(bytes[1 + 1 + ADDRESS_LEN], CONTEXT_PATH_RESPONSE);

        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert!(parsed.is_path_response);
        // Подпись остаётся валидной — она не покрывает context.
        let verified = parsed
            .verify(Some(&id.mldsa_public_bytes()))
            .expect("path-response announce должен валидироваться");
        assert_eq!(verified.to_bytes(), id.public().to_bytes());
    }

    #[test]
    fn from_bytes_rejects_unknown_context() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(10), b"");
        let mut bytes = announce.to_bytes();
        bytes[1 + 1 + ADDRESS_LEN] = 0x42; // неизвестный context
        assert!(matches!(
            AnnouncePacket::from_bytes(&bytes),
            Err(AnnounceParseError::UnexpectedContext(0x42))
        ));
    }
}
