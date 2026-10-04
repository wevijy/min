// SPDX-License-Identifier: Apache-2.0
//! Link layer packets: `LINK_REQUEST` (initiator → responder) и `LINK_PROOF` /
//! `LRPROOF` (responder → initiator). Подробный wire-format и crypto-derivation
//! — см. `docs/rns-diff/link.md`.
//!
//! Reference: `python-rns/RNS/Link.py` (читается как описание формата).

use min_identity::{ADDRESS_LEN, ML_DSA_65_SIG_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// Reticulum MTU (`RNS.Reticulum.MTU`). Идёт в signalling_bytes.
pub const RNS_MTU: u32 = 500;
/// The mode field of `signalling_bytes`: RNS's `Link.MODE_AES256_CBC` value,
/// sent only to fill the field. No receiver reads it (`docs/rns-diff/link.md`
/// G7); the Link is sealed with XChaCha20-Poly1305 under suite `0x02`
/// whatever the field says.
pub const SIGNALLING_MODE: u8 = 0x01;
/// Context-байт LR-пакета: NONE.
pub const LR_CONTEXT_NONE: u8 = 0x00;
/// Context-байт LP-пакета: LRPROOF (`Packet.LRPROOF = 0xFF`).
pub const LRPROOF_CONTEXT: u8 = 0xFF;

const ECPUB_LEN: usize = min_identity::X25519_PUB_LEN;
/// `signalling_bytes` всегда 3 байта.
pub const SIGNALLING_LEN: usize = 3;
const SIG_LEN: usize = min_identity::ED25519_SIG_LEN;
/// S6-A4: длина ML-KEM-1024 encapsulation-key в PQ-LinkRequest.
pub const MLKEM_EK_LEN: usize = 1568;
/// S6-A4: длина ML-KEM-1024 ciphertext в PQ-LinkProof.
pub const MLKEM_CT_LEN: usize = 1568;
/// S8c-6: длина ML-DSA-65 подписи в PQ-LinkProof (hybrid Ed25519+ML-DSA proof).
pub const MLDSA_SIG_LEN: usize = ML_DSA_65_SIG_LEN; // 3309

/// Ширина `link_id` — 16 байт, и это **не** ширина адреса.
///
/// `link_id` живёт ровно столько, сколько живёт линк, и уникален лишь среди
/// одновременно открытых линков узла; подмена чужого линка защищена не им, а
/// session-ключом (пакет с чужим link_id не пройдёт AEAD). Поэтому при
/// расширении адреса (A1) `link_id` остаётся 16-байтовым — иначе каждый
/// link-адресованный data-пакет, самый частый пакет в разговоре, вырос бы
/// на 8 байт без выигрыша в стойкости.
///
/// Держится отдельной константой именно для того, чтобы `link_id` не поехал
/// за адресом при следующем изменении ширины.
pub const LINK_ID_LEN: usize = 16;

const LR_HEADER_LEN: usize = crate::mtu::HEADER_MINSIZE_SINGLE; // 27
const LR_PAYLOAD_MIN: usize = ECPUB_LEN * 2; // 64
const LR_PAYLOAD_MAX: usize = ECPUB_LEN * 2 + SIGNALLING_LEN; // 67
/// A-S1-persist-startup-wiring S2 + RESTORE-MARKER-UNLINKABLE (волна 4, рука
/// N): размер restore-marker'а в LR-payload = 8B epoch (u64 BE) + 16B salt +
/// 16B blinded-fingerprint = 40B. До правки маркер нёс голый 16B
/// `fingerprint` (mirror `min_ratchet::StateFingerprint`) неизменным между
/// реконнектами одной пары — пассивный наблюдатель коррелировал сессии по
/// нему (замер волны 3). `salt` свежий на каждой попытке ⇒ `blinded =
/// SHA-256(fingerprint‖salt)[:16]` меняется каждый реконнект.
pub const RESTORE_MARKER_LEN: usize = 8 + 16 + 16; // 40
/// LR-payload без signalling + с restore-marker'ом.
const LR_PAYLOAD_RESTORE_MIN: usize = LR_PAYLOAD_MIN + RESTORE_MARKER_LEN; // 104
/// LR-payload с signalling + с restore-marker'ом.
const LR_PAYLOAD_RESTORE_MAX: usize = LR_PAYLOAD_MAX + RESTORE_MARKER_LEN; // 107
                                                                           // S6-A4: greedy-декодер больше не матчит фикс-размеры, но size-консты
                                                                           // остаются документацией wire-ладдера; compile-time проверка связности
                                                                           // (заодно потребляет LR_PAYLOAD_RESTORE_MIN в lib-сборке).
const _: () = assert!(
    LR_PAYLOAD_RESTORE_MIN == LR_PAYLOAD_MIN + RESTORE_MARKER_LEN
        && LR_PAYLOAD_RESTORE_MAX == LR_PAYLOAD_MAX + RESTORE_MARKER_LEN,
);

const LP_HEADER_LEN: usize = crate::mtu::HEADER_MINSIZE_LINK; // 19
const LP_PAYLOAD_MIN: usize = SIG_LEN + ECPUB_LEN; // 96
const LP_PAYLOAD_MAX: usize = SIG_LEN + ECPUB_LEN + SIGNALLING_LEN; // 99

/// Закодировать `signalling_bytes` для MTU и mode (`Link.signalling_bytes`).
/// `struct.pack(">I", value)[1:]` — 3 байта big-endian, value занимает 21+3 битов.
pub fn signalling_bytes(mtu: u32, mode: u8) -> [u8; SIGNALLING_LEN] {
    let value = (mtu & 0x1F_FFFF) | (((mode as u32) << 5) << 16);
    let be = value.to_be_bytes(); // 4 байта
    [be[1], be[2], be[3]]
}

/// Декодировать `signalling_bytes` обратно в `(mtu, mode)`.
pub fn parse_signalling(bytes: [u8; SIGNALLING_LEN]) -> (u32, u8) {
    let value = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
    let mtu = value & 0x1F_FFFF;
    let mode = ((value >> 16) & 0xE0) >> 5;
    (mtu, mode as u8)
}

/// A-S1-persist-startup-wiring S2: marker, который initiator кладёт в LR,
/// если у него есть persisted MLS-state для целевого `destination_hash`.
/// Responder сравнивает с собственным `min_ratchet::Session::state_fingerprint` —
/// match → resume без handshake; mismatch (epoch ИЛИ blinded-значение) →
/// reject → initiator fallback'ится regular-LR (без marker'а).
///
/// Wire-layout (40 байт): `epoch [u8; 8] BE ‖ salt [u8; 16] ‖ blinded [u8;
/// 16]`. **Min-extension** (не существует в python-RNS) — vanilla RNS-peer
/// отвергнет LR из-за `BadPayloadLen` (104/107 не в его таблице). Это
/// ожидаемое поведение fallback'а.
///
/// ## RESTORE-MARKER-UNLINKABLE (волна 4, рука N)
///
/// До этой правки маркер нёс голый `fingerprint` — 16 байт, неизменных на
/// каждом реконнекте одной и той же пары на одном и том же MLS-epoch'е.
/// LR уходит `broadcast`'ом и не шифруется (парсер читает сырые pubkey'и с
/// нулевого смещения), а инициатор при этом каждый раз генерит свежую
/// эфемерную identity (`link_initiator.rs:101`) — то есть ВСЁ в LR не
/// слинкуемо между реконнектами, КРОМЕ этих 16 байт. Пассивный наблюдатель
/// на любом плече коррелировал реконнекты одной пары по неизменному
/// значению (замер волны 3: `LR len=118 marker_at=Some(94) needle_len=24`,
/// из 118 байт между реконнектами меняются 64 — обе pubkey — маркер нет).
///
/// Лечение: `salt` — свежие 16 байт на КАЖДОЙ попытке, `blinded =
/// SHA-256(fingerprint ‖ salt)[:16]` — [`blind_restore_fingerprint`].
/// `epoch` остаётся открытым текстом намеренно (leak «счётчик активности»
/// принимается — это ведущая колонка индекса `idx_mls_state_marker` на
/// стороне ответчика, `min-store/src/mls_state.rs`); снимается только
/// коррелятор, не сам факт восстановления. Ответчик, вместо точного
/// `WHERE epoch = ? AND fingerprint = ?`, перебирает кандидатов на этом
/// `epoch`'е (обычно 0-1-N чужих 1:1-сессий на одном epoch'е у узла, не
/// размер таблицы целиком) и сравнивает блиндированные значения — БЕЗ
/// unseal ни одного blob'а на этом пути (unseal — только на попадании,
/// ровно как раньше).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreMarker {
    pub epoch: u64,
    /// Свежие 16 байт на каждой попытке — то, что не даёт `blinded`
    /// повторяться между реконнектами.
    pub salt: [u8; 16],
    /// `SHA-256(fingerprint ‖ salt)[:16]` — см. [`blind_restore_fingerprint`].
    pub blinded: [u8; 16],
}

impl RestoreMarker {
    fn pack(&self) -> [u8; RESTORE_MARKER_LEN] {
        let mut out = [0u8; RESTORE_MARKER_LEN];
        out[..8].copy_from_slice(&self.epoch.to_be_bytes());
        out[8..24].copy_from_slice(&self.salt);
        out[24..RESTORE_MARKER_LEN].copy_from_slice(&self.blinded);
        out
    }

    fn unpack(buf: &[u8]) -> Self {
        let mut epoch_b = [0u8; 8];
        epoch_b.copy_from_slice(&buf[..8]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[8..24]);
        let mut blinded = [0u8; 16];
        blinded.copy_from_slice(&buf[24..RESTORE_MARKER_LEN]);
        Self {
            epoch: u64::from_be_bytes(epoch_b),
            salt,
            blinded,
        }
    }
}

/// Вычислить blinded-значение restore-маркера: `SHA-256(fingerprint ‖
/// salt)[:16]`. Секрет — `fingerprint` (производная общего MLS-секрета
/// пары); свежий `salt` на каждой попытке не даёт значению повторяться
/// между реконнектами (см. докблок [`RestoreMarker`]).
///
/// **Инвариант:** это единственное определение формулы для стороны
/// инициатора (`min-node/src/link_initiator.rs`, `pq_link.rs`). Сторона
/// ответчика (`min-store/src/mls_state.rs`) не может зависеть от
/// `min-packet` (layering: min-store — низкий слой) и держит байт-идентичную
/// копию формулы под тем же обоснованием, что и `MLS_FINGERPRINT_LEN` там же
/// — изменение одной стороны без другой ломает matching молча, не компиляцией.
pub fn blind_restore_fingerprint(fingerprint: &[u8; 16], salt: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(fingerprint);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRequest {
    pub destination_hash: [u8; ADDRESS_LEN],
    pub hops: u8,
    pub initiator_x25519_pub: [u8; ECPUB_LEN],
    pub initiator_ed25519_pub: [u8; ECPUB_LEN],
    /// `signalling_bytes` (MTU+mode hint). Наш отправитель **всегда** включает их;
    /// парсер принимает оба варианта (присутствуют / отсутствуют).
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
    /// A-S1-persist-startup-wiring S2: opt-in restore-marker. `Some(_)` →
    /// initiator имеет persisted state и просит receiver'а resume'ить (S3
    /// dispatch). `None` → vanilla regular-LR (default, backward-compat).
    /// **НЕ contributes** в `compute_link_id` (mirror signalling) — initiator
    /// и responder получают идентичный link_id независимо от marker'а.
    pub restore_marker: Option<RestoreMarker>,
    /// S6-A4: ML-KEM-1024 encapsulation-key для PQ-Link-handshake (1568B).
    /// `Some(_)` → PQ-LR (hard cutover); `None` → classical (pre-cutover /
    /// тесты). Box — чтобы не раздувать struct на стеке. **НЕ contributes** в
    /// `compute_link_id` (как signalling/marker), но ВХОДИТ в transcript-
    /// binding (`min_ratchet::link_handshake_context` хэширует полный wire).
    pub initiator_mlkem_ek: Option<Box<[u8; MLKEM_EK_LEN]>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkProof {
    pub link_id: [u8; LINK_ID_LEN],
    pub hops: u8,
    pub signature: [u8; SIG_LEN],
    pub responder_x25519_pub: [u8; ECPUB_LEN],
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
    /// S6-A4: ML-KEM-1024 ciphertext для PQ-Link-handshake (1568B). `Some(_)`
    /// → PQ-LP; `None` → classical. Подписан через
    /// [`signed_data_for_proof_pq`] (R4: целостность CT — Ed25519, не link_id).
    pub responder_mlkem_ct: Option<Box<[u8; MLKEM_CT_LEN]>>,
    /// S8c-6: ML-DSA-65 подпись responder'а над тем же `signed_data_for_proof_pq`
    /// transcript'ом, что и Ed25519 [`Self::signature`]. `Some(_)` → PQ-LP с PQ-proof
    /// (responder всегда подписывает); `None` → classical LP. Инициатор verify'ит
    /// её против **bound** ML-DSA pub пира (вшит в dest_hash через S8c) — не
    /// против ключа в самом LP (anti-PQ-театр: квантовый forge Ed25519 без
    /// валидной ML-DSA подписи против привязанного адреса не проходит).
    pub responder_mldsa_sig: Option<Box<[u8; MLDSA_SIG_LEN]>>,
}

#[derive(Debug, Error)]
pub enum LinkParseError {
    #[error("слишком короткий буфер: {got} байт, минимум {min}")]
    TooShort { got: usize, min: usize },
    #[error("неподдерживаемые flags 0x{0:02x}: ожидался LINK_REQUEST (SINGLE+LR) или LRPROOF (LINK+PROOF)")]
    UnsupportedFlags(u8),
    #[error("неожиданный context 0x{got:02x}, ожидался 0x{expected:02x}")]
    BadContext { expected: u8, got: u8 },
    #[error("неожиданная длина payload: {got} байт, ожидалось {expected_min} или {expected_max}")]
    BadPayloadLen {
        expected_min: usize,
        expected_max: usize,
        got: usize,
    },
}

impl LinkRequest {
    /// Сериализовать LR в wire-байты (HEADER_1).
    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::LinkRequest,
        };
        let payload_len = ECPUB_LEN * 2
            + self.signalling.map_or(0, |_| SIGNALLING_LEN)
            + self.restore_marker.map_or(0, |_| RESTORE_MARKER_LEN)
            + self.initiator_mlkem_ek.as_ref().map_or(0, |_| MLKEM_EK_LEN);
        let mut out = Vec::with_capacity(LR_HEADER_LEN + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.destination_hash);
        out.push(LR_CONTEXT_NONE);
        out.extend_from_slice(&self.initiator_x25519_pub);
        out.extend_from_slice(&self.initiator_ed25519_pub);
        if let Some(s) = self.signalling {
            out.extend_from_slice(&s);
        }
        if let Some(m) = self.restore_marker {
            out.extend_from_slice(&m.pack());
        }
        if let Some(ek) = &self.initiator_mlkem_ek {
            out.extend_from_slice(ek.as_slice());
        }
        out
    }

    /// Распарсить wire-байты в `LinkRequest`. The payload is the two 32-byte
    /// keys followed by any of the optional parts: the ML-KEM key, the restore
    /// marker, the signalling bytes.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LR_HEADER_LEN + LR_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LR_HEADER_LEN + LR_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Single
            && flags.packet_type == PacketType::LinkRequest;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut destination_hash = [0u8; ADDRESS_LEN];
        destination_hash.copy_from_slice(&buf[2..2 + ADDRESS_LEN]);
        let ctx_pos = 2 + ADDRESS_LEN;
        if buf[ctx_pos] != LR_CONTEXT_NONE {
            return Err(LinkParseError::BadContext {
                expected: LR_CONTEXT_NONE,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        // S6-A4: greedy size-декомпозиция опциональных компонентов
        // {pq:1568, marker:40, signalling:3} — попарно well-separated
        // (1568 > 40+3, 40 > 3) ⇒ каждая комбинация даёт уникальный размер,
        // greedy с `>=` декодирует однозначно. leftover ≠ 0 ⇒ невалидный LR.
        // (vanilla RNS-peer на 88/91/PQ-LR получит BadPayloadLen и dropнет.)
        let bad_len = || LinkParseError::BadPayloadLen {
            expected_min: LR_PAYLOAD_MIN,
            expected_max: LR_PAYLOAD_RESTORE_MAX + MLKEM_EK_LEN,
            got: payload.len(),
        };
        let mut rem = payload
            .len()
            .checked_sub(LR_PAYLOAD_MIN)
            .ok_or_else(bad_len)?;
        let has_pq = rem >= MLKEM_EK_LEN;
        if has_pq {
            rem -= MLKEM_EK_LEN;
        }
        let has_marker = rem >= RESTORE_MARKER_LEN;
        if has_marker {
            rem -= RESTORE_MARKER_LEN;
        }
        let has_signalling = rem >= SIGNALLING_LEN;
        if has_signalling {
            rem -= SIGNALLING_LEN;
        }
        if rem != 0 {
            return Err(bad_len());
        }
        let mut initiator_x25519_pub = [0u8; ECPUB_LEN];
        initiator_x25519_pub.copy_from_slice(&payload[..ECPUB_LEN]);
        let mut initiator_ed25519_pub = [0u8; ECPUB_LEN];
        initiator_ed25519_pub.copy_from_slice(&payload[ECPUB_LEN..ECPUB_LEN * 2]);
        // wire-порядок: signalling, marker, mlkem_ek (mirror to_bytes).
        let mut off = ECPUB_LEN * 2;
        let signalling = if has_signalling {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[off..off + SIGNALLING_LEN]);
            off += SIGNALLING_LEN;
            Some(s)
        } else {
            None
        };
        let restore_marker = if has_marker {
            let m = RestoreMarker::unpack(&payload[off..off + RESTORE_MARKER_LEN]);
            off += RESTORE_MARKER_LEN;
            Some(m)
        } else {
            None
        };
        let initiator_mlkem_ek = if has_pq {
            let mut ek = Box::new([0u8; MLKEM_EK_LEN]);
            ek.copy_from_slice(&payload[off..off + MLKEM_EK_LEN]);
            Some(ek)
        } else {
            None
        };
        Ok(Self {
            destination_hash,
            hops,
            initiator_x25519_pub,
            initiator_ed25519_pub,
            signalling,
            restore_marker,
            initiator_mlkem_ek,
        })
    }
}

impl LinkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        // Особый flags-byte: при context==LRPROOF Packet.get_packed_flags принудительно
        // ставит destination_type=LINK (Packet.py:171). Здесь же он LINK, и packet_type=PROOF.
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Link,
            packet_type: PacketType::Proof,
        };
        let payload_len = SIG_LEN
            + ECPUB_LEN
            + self.signalling.map_or(0, |_| SIGNALLING_LEN)
            + self.responder_mlkem_ct.as_ref().map_or(0, |_| MLKEM_CT_LEN)
            + self
                .responder_mldsa_sig
                .as_ref()
                .map_or(0, |_| MLDSA_SIG_LEN);
        let mut out = Vec::with_capacity(LP_HEADER_LEN + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.link_id); // вместо destination_hash
        out.push(LRPROOF_CONTEXT);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.responder_x25519_pub);
        if let Some(s) = self.signalling {
            out.extend_from_slice(&s);
        }
        if let Some(ct) = &self.responder_mlkem_ct {
            out.extend_from_slice(ct.as_slice());
        }
        if let Some(sig) = &self.responder_mldsa_sig {
            out.extend_from_slice(sig.as_slice());
        }
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LP_HEADER_LEN + LP_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LP_HEADER_LEN + LP_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Link
            && flags.packet_type == PacketType::Proof;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut link_id = [0u8; LINK_ID_LEN];
        link_id.copy_from_slice(&buf[2..2 + LINK_ID_LEN]);
        let ctx_pos = 2 + LINK_ID_LEN;
        if buf[ctx_pos] != LRPROOF_CONTEXT {
            return Err(LinkParseError::BadContext {
                expected: LRPROOF_CONTEXT,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        // S8c-6: greedy декомпозиция {mldsa_sig:3309, mlkem_ct:1568, signalling:3}
        // над базой 96. Superincreasing сверху (3309 > 1568+3, 1568 > 3) ⇒
        // greedy-largest-first декодирует однозначно; leftover ≠ 0 ⇒ невалидный LP.
        let bad_len = || LinkParseError::BadPayloadLen {
            expected_min: LP_PAYLOAD_MIN,
            expected_max: LP_PAYLOAD_MAX + MLKEM_CT_LEN + MLDSA_SIG_LEN,
            got: payload.len(),
        };
        let mut rem = payload
            .len()
            .checked_sub(LP_PAYLOAD_MIN)
            .ok_or_else(bad_len)?;
        let has_mldsa = rem >= MLDSA_SIG_LEN;
        if has_mldsa {
            rem -= MLDSA_SIG_LEN;
        }
        let has_pq = rem >= MLKEM_CT_LEN;
        if has_pq {
            rem -= MLKEM_CT_LEN;
        }
        let has_signalling = rem >= SIGNALLING_LEN;
        if has_signalling {
            rem -= SIGNALLING_LEN;
        }
        if rem != 0 {
            return Err(bad_len());
        }
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(&payload[..SIG_LEN]);
        let mut responder_x25519_pub = [0u8; ECPUB_LEN];
        responder_x25519_pub.copy_from_slice(&payload[SIG_LEN..SIG_LEN + ECPUB_LEN]);
        // wire-порядок: signalling, mlkem_ct, mldsa_sig (mirror to_bytes).
        let mut off = SIG_LEN + ECPUB_LEN;
        let signalling = if has_signalling {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[off..off + SIGNALLING_LEN]);
            off += SIGNALLING_LEN;
            Some(s)
        } else {
            None
        };
        let responder_mlkem_ct = if has_pq {
            let mut ct = Box::new([0u8; MLKEM_CT_LEN]);
            ct.copy_from_slice(&payload[off..off + MLKEM_CT_LEN]);
            off += MLKEM_CT_LEN;
            Some(ct)
        } else {
            None
        };
        let responder_mldsa_sig = if has_mldsa {
            let mut sig = Box::new([0u8; MLDSA_SIG_LEN]);
            sig.copy_from_slice(&payload[off..off + MLDSA_SIG_LEN]);
            Some(sig)
        } else {
            None
        };
        Ok(Self {
            link_id,
            hops,
            signature,
            responder_x25519_pub,
            signalling,
            responder_mlkem_ct,
            responder_mldsa_sig,
        })
    }
}

/// Вычислить `link_id` из LinkRequest (`Link.link_id_from_lr_packet`).
///
/// `link_id = SHA-256( masked_flags(1) || destination_hash(24) || context(1) || x25519_pub(32) || ed25519_pub(32) )[:16]`.
///
/// **Без** signalling_bytes — даже если LR их включает, в hashable_part они отрезаются
/// (`Link.py:344-345`). Обе стороны (initiator и responder) получают идентичный link_id.
pub fn compute_link_id(lr: &LinkRequest) -> [u8; LINK_ID_LEN] {
    let flags_byte = PacketFlags {
        header_type: HeaderType::Header1,
        context_flag: false,
        transport_type: TransportType::Broadcast,
        destination_type: DestinationType::Single,
        packet_type: PacketType::LinkRequest,
    }
    .pack();
    let masked = flags_byte & 0x0F;

    let mut hasher = Sha256::new();
    hasher.update([masked]);
    hasher.update(lr.destination_hash);
    hasher.update([LR_CONTEXT_NONE]);
    hasher.update(lr.initiator_x25519_pub);
    hasher.update(lr.initiator_ed25519_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; LINK_ID_LEN];
    out.copy_from_slice(&digest[..LINK_ID_LEN]);
    out
}

/// Собрать `signed_data` для LRPROOF (`Link.prove`).
///
/// `signed_data = link_id(16) || responder_x25519_pub(32) || responder_ed25519_pub_LONG_TERM(32) [|| signalling_bytes(3)]`.
///
/// `responder_ed25519_pub_long_term` — постоянный sig pub key Bob'а из destination identity
/// (НЕ ephemeral, в отличие от Alice).
pub fn signed_data_for_proof(
    link_id: &[u8; LINK_ID_LEN],
    responder_x25519_pub: &[u8; ECPUB_LEN],
    responder_ed25519_pub_long_term: &[u8; ECPUB_LEN],
    signalling: Option<&[u8; SIGNALLING_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LINK_ID_LEN + ECPUB_LEN * 2 + SIGNALLING_LEN);
    out.extend_from_slice(link_id);
    out.extend_from_slice(responder_x25519_pub);
    out.extend_from_slice(responder_ed25519_pub_long_term);
    if let Some(s) = signalling {
        out.extend_from_slice(s);
    }
    out
}

/// S6-A4/R4: `signed_data` для PQ-LRPROOF — расширяет
/// [`signed_data_for_proof`] ML-KEM ciphertext'ом в конце.
///
/// `signed_data = link_id(16) || responder_x25519_pub(32) ||
/// responder_ed25519_pub_LT(32) [|| signalling_bytes(3)] || mlkem_ct(1568)`.
///
/// Ed25519-подпись над этим аутентифицирует CT (целостность post-quantum
/// половины): `compute_link_id` и сам link_id KEM-материал НЕ покрывают, без
/// этого атакующий мог бы подменить CT (splice). Инициатор verify'ит подпись
/// над ПОЛУЧЕННЫМ CT до доверия bundle'у.
pub fn signed_data_for_proof_pq(
    link_id: &[u8; LINK_ID_LEN],
    responder_x25519_pub: &[u8; ECPUB_LEN],
    responder_ed25519_pub_long_term: &[u8; ECPUB_LEN],
    signalling: Option<&[u8; SIGNALLING_LEN]>,
    mlkem_ct: &[u8; MLKEM_CT_LEN],
) -> Vec<u8> {
    let mut out = signed_data_for_proof(
        link_id,
        responder_x25519_pub,
        responder_ed25519_pub_long_term,
        signalling,
    );
    out.extend_from_slice(mlkem_ct);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_lr() -> LinkRequest {
        let mut dest = [0u8; ADDRESS_LEN];
        for (i, b) in dest.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut x25519 = [0u8; ECPUB_LEN];
        for (i, b) in x25519.iter_mut().enumerate() {
            *b = (0x40 + i) as u8;
        }
        let mut ed25519 = [0u8; ECPUB_LEN];
        for (i, b) in ed25519.iter_mut().enumerate() {
            *b = (0x80 + i) as u8;
        }
        LinkRequest {
            destination_hash: dest,
            hops: 0,
            initiator_x25519_pub: x25519,
            initiator_ed25519_pub: ed25519,
            signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
            restore_marker: None,
            initiator_mlkem_ek: None,
        }
    }

    #[test]
    fn signalling_encode_decode_roundtrip() {
        let s = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
        let (mtu, mode) = parse_signalling(s);
        assert_eq!(mtu, RNS_MTU);
        assert_eq!(mode, SIGNALLING_MODE);
    }

    #[test]
    fn link_request_roundtrip_with_signalling() {
        let lr = fixed_lr();
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_MAX);
        assert_eq!(bytes[0], 0x02); // flags: SINGLE+LINKREQUEST
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[2 + ADDRESS_LEN], LR_CONTEXT_NONE);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn link_request_roundtrip_without_signalling() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_MIN);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn link_proof_roundtrip_with_signalling() {
        let mut signature = [0u8; SIG_LEN];
        for (i, b) in signature.iter_mut().enumerate() {
            *b = (0xC0 + (i % 64)) as u8;
        }
        let mut x25519 = [0u8; ECPUB_LEN];
        for (i, b) in x25519.iter_mut().enumerate() {
            *b = (0x20 + i) as u8;
        }
        let lp = LinkProof {
            link_id: [0xAB; LINK_ID_LEN],
            hops: 0,
            signature,
            responder_x25519_pub: x25519,
            signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        let bytes = lp.to_bytes();
        assert_eq!(bytes.len(), LP_HEADER_LEN + LP_PAYLOAD_MAX);
        assert_eq!(bytes[0], 0x0F); // flags: LINK(3)<<2 | PROOF(3) = 0x0F
        assert_eq!(bytes[18], LRPROOF_CONTEXT);
        let parsed = LinkProof::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lp);
    }

    #[test]
    fn link_id_is_deterministic_and_independent_of_signalling() {
        let lr = fixed_lr();
        let id_with = compute_link_id(&lr);
        let mut lr_without = lr.clone();
        lr_without.signalling = None;
        let id_without = compute_link_id(&lr_without);
        assert_eq!(
            id_with, id_without,
            "link_id должен игнорировать signalling_bytes"
        );
    }

    // A-S1-S2: restore-marker wire-roundtrip + link_id invariant + reject.

    fn fixed_marker() -> RestoreMarker {
        let mut fp = [0u8; 16];
        for (i, b) in fp.iter_mut().enumerate() {
            *b = 0xE0 + i as u8;
        }
        let mut salt = [0u8; 16];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = 0xD0 + i as u8;
        }
        RestoreMarker {
            epoch: 42,
            salt,
            blinded: blind_restore_fingerprint(&fp, &salt),
        }
    }

    #[test]
    fn link_request_roundtrip_with_marker_and_signalling() {
        let mut lr = fixed_lr();
        lr.restore_marker = Some(fixed_marker());
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_RESTORE_MAX);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
        assert_eq!(parsed.restore_marker, Some(fixed_marker()));
    }

    #[test]
    fn link_request_roundtrip_with_marker_no_signalling() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        lr.restore_marker = Some(fixed_marker());
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_RESTORE_MIN);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn marker_does_not_change_link_id() {
        // КРИТ-инвариант: initiator (с marker'ом) и responder (без на стороне
        // compute) должны получить одинаковый link_id.
        let mut lr_no_marker = fixed_lr();
        let lr_marker = LinkRequest {
            restore_marker: Some(fixed_marker()),
            ..lr_no_marker.clone()
        };
        let id_no = compute_link_id(&lr_no_marker);
        let id_marker = compute_link_id(&lr_marker);
        assert_eq!(
            id_no, id_marker,
            "restore_marker НЕ contributes в link_id (как и signalling)"
        );
        // И через signalling=None комбо тоже.
        lr_no_marker.signalling = None;
        let id_no_sig = compute_link_id(&lr_no_marker);
        assert_eq!(id_no, id_no_sig, "regression-проверка signalling");
    }

    #[test]
    fn marker_endianness_big_endian() {
        // epoch 0x0102030405060708 — wire должен быть 01..08.
        let lr = LinkRequest {
            restore_marker: Some(RestoreMarker {
                epoch: 0x0102030405060708,
                salt: [0xBB; 16],
                blinded: [0xAA; 16],
            }),
            ..fixed_lr()
        };
        let bytes = lr.to_bytes();
        let marker_start = LR_HEADER_LEN + LR_PAYLOAD_MAX;
        assert_eq!(
            &bytes[marker_start..marker_start + 8],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            "epoch BE wire-order"
        );
    }

    #[test]
    fn reject_invalid_payload_lengths() {
        // Payload 70 (между MAX=67 и RESTORE_MIN=104) — ни в одном из 4 valid
        // sizes → BadPayloadLen. fixed_lr().to_bytes() = 19+67=86, обрезаем
        // до 19+70=89 НЕ работает (truncate only reduces); extending байтами
        // даст 70-byte payload.
        let mut bytes = fixed_lr().to_bytes();
        bytes.truncate(LR_HEADER_LEN); // 19 байт header
        bytes.extend_from_slice(&[0u8; 70]); // +70 байт junk payload
        let err = LinkRequest::from_bytes(&bytes).err();
        assert!(
            matches!(err, Some(LinkParseError::BadPayloadLen { .. })),
            "got {err:?}"
        );
    }

    #[test]
    fn vanilla_lr_decodes_with_marker_none() {
        // Регрессия: 64/67-байтный legacy LR — restore_marker должен быть None.
        let mut lr = fixed_lr();
        lr.restore_marker = None;
        let parsed = LinkRequest::from_bytes(&lr.to_bytes()).unwrap();
        assert_eq!(parsed.restore_marker, None);
    }

    #[test]
    fn signed_data_for_proof_layout() {
        let link_id = [0x11; LINK_ID_LEN];
        let xpub = [0x22; ECPUB_LEN];
        let edpub = [0x33; ECPUB_LEN];
        let s = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
        let signed = signed_data_for_proof(&link_id, &xpub, &edpub, Some(&s));
        assert_eq!(signed.len(), 16 + 32 + 32 + 3);
        assert_eq!(&signed[..16], &link_id);
        assert_eq!(&signed[16..48], &xpub);
        assert_eq!(&signed[48..80], &edpub);
        assert_eq!(&signed[80..], &s);
    }

    #[test]
    fn reject_wrong_flags() {
        // 0x01 = ANNOUNCE
        let mut bytes = fixed_lr().to_bytes();
        bytes[0] = 0x01;
        assert!(matches!(
            LinkRequest::from_bytes(&bytes),
            Err(LinkParseError::UnsupportedFlags(0x01))
        ));
    }

    // ── S6-A4: PQ-LinkRequest / PQ-LinkProof ──────────────────────────

    fn fixed_ek() -> Box<[u8; MLKEM_EK_LEN]> {
        let mut ek = Box::new([0u8; MLKEM_EK_LEN]);
        for (i, b) in ek.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        ek
    }

    fn fixed_ct() -> Box<[u8; MLKEM_CT_LEN]> {
        let mut ct = Box::new([0u8; MLKEM_CT_LEN]);
        for (i, b) in ct.iter_mut().enumerate() {
            *b = (0x5A ^ (i % 256)) as u8;
        }
        ct
    }

    fn fixed_mldsa_sig() -> Box<[u8; MLDSA_SIG_LEN]> {
        let mut sig = Box::new([0u8; MLDSA_SIG_LEN]);
        for (i, b) in sig.iter_mut().enumerate() {
            *b = (0xA5 ^ (i % 256)) as u8;
        }
        sig
    }

    /// PQ-LR round-trip во всех 4 комбо (signalling × marker), greedy decode.
    #[test]
    fn pq_link_request_roundtrip_all_combos() {
        for sig in [true, false] {
            for marker in [true, false] {
                let mut lr = fixed_lr();
                lr.signalling = if sig {
                    Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE))
                } else {
                    None
                };
                lr.restore_marker = if marker { Some(fixed_marker()) } else { None };
                lr.initiator_mlkem_ek = Some(fixed_ek());
                let bytes = lr.to_bytes();
                let parsed = LinkRequest::from_bytes(&bytes)
                    .unwrap_or_else(|e| panic!("sig={sig} marker={marker}: {e:?}"));
                assert_eq!(parsed, lr, "sig={sig} marker={marker}");
                assert!(parsed.initiator_mlkem_ek.is_some());
            }
        }
    }

    /// PQ-EK не меняет link_id (как signalling/marker).
    #[test]
    fn pq_ek_does_not_change_link_id() {
        let base = fixed_lr();
        let mut pq = base.clone();
        pq.initiator_mlkem_ek = Some(fixed_ek());
        assert_eq!(compute_link_id(&base), compute_link_id(&pq));
    }

    /// PQ-LP round-trip во всех комбо (signalling × CT × ML-DSA sig), greedy decode.
    #[test]
    fn pq_link_proof_roundtrip() {
        for sig in [true, false] {
            for ct in [true, false] {
                for mldsa in [true, false] {
                    let lp = LinkProof {
                        link_id: [0xAB; LINK_ID_LEN],
                        hops: 0,
                        signature: [0x11; SIG_LEN],
                        responder_x25519_pub: [0x22; ECPUB_LEN],
                        signalling: if sig {
                            Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE))
                        } else {
                            None
                        },
                        responder_mlkem_ct: if ct { Some(fixed_ct()) } else { None },
                        responder_mldsa_sig: if mldsa { Some(fixed_mldsa_sig()) } else { None },
                    };
                    let bytes = lp.to_bytes();
                    let parsed = LinkProof::from_bytes(&bytes)
                        .unwrap_or_else(|e| panic!("sig={sig} ct={ct} mldsa={mldsa}: {e:?}"));
                    assert_eq!(parsed, lp, "sig={sig} ct={ct} mldsa={mldsa}");
                }
            }
        }
    }

    /// signed_data_for_proof_pq = classical signed_data ‖ CT.
    #[test]
    fn signed_data_pq_appends_ct() {
        let link_id = [0x11; LINK_ID_LEN];
        let xpub = [0x22; ECPUB_LEN];
        let edpub = [0x33; ECPUB_LEN];
        let ct = fixed_ct();
        let classical = signed_data_for_proof(&link_id, &xpub, &edpub, None);
        let pq = signed_data_for_proof_pq(&link_id, &xpub, &edpub, None, &ct);
        assert_eq!(pq.len(), classical.len() + MLKEM_CT_LEN);
        assert_eq!(&pq[..classical.len()], &classical[..]);
        assert_eq!(&pq[classical.len()..], ct.as_slice());
    }

    /// Greedy-декомпозиция отвергает leftover-байты (LR с +1B к PQ-размеру).
    #[test]
    fn pq_lr_rejects_leftover_bytes() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        lr.restore_marker = None;
        lr.initiator_mlkem_ek = Some(fixed_ek());
        let mut bytes = lr.to_bytes();
        bytes.push(0xFF); // лишний байт ⇒ rem != 0
        assert!(matches!(
            LinkRequest::from_bytes(&bytes),
            Err(LinkParseError::BadPayloadLen { .. })
        ));
    }
}
