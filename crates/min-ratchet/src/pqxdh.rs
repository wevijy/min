// SPDX-License-Identifier: Apache-2.0
//! A-S2: PQXDH hybrid handshake (X25519 + ML-KEM-1024).
//!
//! Производит общий 32-байтный секрет, который инжектится в MLS как ExternalPsk
//! (см. `Identity::register_external_psk`). Это hybrid PQ-resistant key
//! agreement: атакующему нужно сломать И X25519 (classical), И ML-KEM-1024
//! (post-quantum, Cat-5 ≈AES-256) одновременно, чтобы восстановить итоговый секрет.
//!
//! **Почему ml-kem здесь, но не в IDEXPORT #3.** Backup-конверт #3 с
//! 2026-08-12 тоже AND-gate (пароль И мнемоника), но там обе половины
//! симметричны и уже PQ-стойки, а ML-KEM-ключ деривировался бы из той же
//! мнемоники — ноль прироста, PQ-театр. (В прежнем OR-gate довод был иным:
//! слабое звено = passphrase-плечо, злоумышленник шёл через него. Вывод
//! пережил смену конструкции, обоснование — нет.) Здесь же ikm — конкатенация секретов
//! `X25519_ss ‖ MLKEM_ss` под одним HKDF (S6-A3/R3: публичный `context` ушёл в
//! HKDF-**info**, NIST SP800-56C): компрометация любого одного KEM/DH секрета
//! сама по себе НЕ раскрывает hybrid_secret (другая половина остаётся в ikm и
//! пропускается через HKDF-Extract). Это стандартная конструкция Signal/IETF
//! (см. PQXDH whitepaper).
//!
//! Wire-transport механизм для bundle/response (отдельный pre-MLS обмен или
//! KeyPackage-extension) — design choice; A-S2 scaffold реализует чистую
//! crypto-сторону без wire-кодеков. Привязка к LXMF/Link-arm = A-S3/A-S4.

use core::convert::Infallible;

use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::kem::Key;
use ml_kem::ml_kem_1024 as mlk;
use ml_kem::{
    Ciphertext, Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, MlKem1024, Seed, TryKeyInit,
};
use rand_core::{TryCryptoRng, TryRng};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::RatchetError;

/// `rand_core@0.10`-совместимый OS RNG поверх `getrandom 0.3`. ml-kem 0.3
/// требует `CryptoRng` нового trait-семейства, а workspace всё ещё на
/// `rand@0.8` / `rand_core@0.6` — поэтому здесь мини-обёртка вместо
/// массового апгрейда всего дерева.
#[derive(Debug, Default, Clone, Copy)]
struct OsRandom;

impl TryRng for OsRandom {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(getrandom::u32().expect("getrandom u32"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(getrandom::u64().expect("getrandom u64"))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).expect("getrandom fill");
        Ok(())
    }
}

impl TryCryptoRng for OsRandom {}

/// Длина итогового hybrid-секрета (в байтах). 32B = достаточно для ChaCha20-
/// Poly1305 / AES-256, соответствует MLS PSK-секрету.
pub const PQXDH_HYBRID_SECRET_LEN: usize = 32;

/// HKDF `info` domain-separator для PQXDH (`min-pqxdh-v1`).
pub const PQXDH_INFO: &[u8] = b"min-pqxdh-v1";

/// Длина public-байтов ML-KEM-1024 encapsulation-key.
pub const MLKEM1024_EK_LEN: usize = 1568;
/// Длина ciphertext'а ML-KEM-1024.
pub const MLKEM1024_CT_LEN: usize = 1568;

/// A-S4b: wire-версия codec'а. `0x01` = ML-KEM-768 (legacy, pre-cutover);
/// `0x02` = ML-KEM-1024 (WIRE-CRYPTO-2 max-security). Неизвестная версия = отвергаем.
pub const PQXDH_WIRE_VERSION: u8 = 0x02;
/// Длина сериализованного `InitiatorBundle`: 1B version + 32B X25519 + 1568B MLKEM EK.
pub const PQXDH_BUNDLE_WIRE_LEN: usize = 1 + 32 + MLKEM1024_EK_LEN;
/// Длина сериализованного `ResponderResponse`: 1B version + 32B X25519 + 1568B MLKEM CT.
pub const PQXDH_RESPONSE_WIRE_LEN: usize = 1 + 32 + MLKEM1024_CT_LEN;

type MlkemDk = mlk::DecapsulationKey;
type MlkemEk = mlk::EncapsulationKey;
type MlkemCt = Ciphertext<MlKem1024>;

/// Эфемерное состояние инициатора PQXDH. Уничтожается после `complete`.
///
/// Zeroize approach: `MlkemDk` implements `ZeroizeOnDrop` (but not `Zeroize`
/// directly), so `#[derive(ZeroizeOnDrop)]` cannot be used on the whole struct.
/// Instead we provide a manual `Drop` that zeroizes `x25519_priv` explicitly;
/// `mlkem_dk` is zeroized by its own `ZeroizeOnDrop` impl when dropped.
pub struct InitiatorEphemeral {
    x25519_priv: X25519Secret,
    mlkem_dk: MlkemDk,
}

impl Drop for InitiatorEphemeral {
    fn drop(&mut self) {
        self.x25519_priv.zeroize();
        // mlkem_dk is zeroized by its own ZeroizeOnDrop impl.
    }
}

/// Public-bundle инициатора, передаётся ответчику.
pub struct InitiatorBundle {
    pub x25519_pub: [u8; 32],
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl InitiatorBundle {
    /// A-S4b: сериализация в фиксированный wire-формат
    /// `[version(1) | x25519_pub(32) | mlkem_ek(1568)]`. Размер всегда
    /// `PQXDH_BUNDLE_WIRE_LEN`, никаких length-полей.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQXDH_BUNDLE_WIRE_LEN);
        out.push(PQXDH_WIRE_VERSION);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.mlkem_ek);
        out
    }

    /// A-S4b: десериализация. Отвергает неизвестную версию и любую длину
    /// не равную `PQXDH_BUNDLE_WIRE_LEN`.
    pub fn from_wire_bytes(buf: &[u8]) -> Result<Self, RatchetError> {
        if buf.len() != PQXDH_BUNDLE_WIRE_LEN {
            return Err(RatchetError::Codec(format!(
                "InitiatorBundle: длина {} ≠ {}",
                buf.len(),
                PQXDH_BUNDLE_WIRE_LEN
            )));
        }
        if buf[0] != PQXDH_WIRE_VERSION {
            return Err(RatchetError::Codec(format!(
                "InitiatorBundle: неизвестная wire-версия 0x{:02X}",
                buf[0]
            )));
        }
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[1..33]);
        let mut mlkem_ek = [0u8; MLKEM1024_EK_LEN];
        mlkem_ek.copy_from_slice(&buf[33..33 + MLKEM1024_EK_LEN]);
        Ok(Self {
            x25519_pub,
            mlkem_ek,
        })
    }
}

/// Ответ responder'а, передаётся обратно инициатору.
pub struct ResponderResponse {
    pub x25519_pub: [u8; 32],
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
}

impl ResponderResponse {
    /// A-S4b: сериализация в фиксированный wire-формат
    /// `[version(1) | x25519_pub(32) | mlkem_ct(1568)]`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQXDH_RESPONSE_WIRE_LEN);
        out.push(PQXDH_WIRE_VERSION);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.mlkem_ct);
        out
    }

    /// A-S4b: десериализация. Отвергает неизвестную версию и неподходящую длину.
    pub fn from_wire_bytes(buf: &[u8]) -> Result<Self, RatchetError> {
        if buf.len() != PQXDH_RESPONSE_WIRE_LEN {
            return Err(RatchetError::Codec(format!(
                "ResponderResponse: длина {} ≠ {}",
                buf.len(),
                PQXDH_RESPONSE_WIRE_LEN
            )));
        }
        if buf[0] != PQXDH_WIRE_VERSION {
            return Err(RatchetError::Codec(format!(
                "ResponderResponse: неизвестная wire-версия 0x{:02X}",
                buf[0]
            )));
        }
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[1..33]);
        let mut mlkem_ct = [0u8; MLKEM1024_CT_LEN];
        mlkem_ct.copy_from_slice(&buf[33..33 + MLKEM1024_CT_LEN]);
        Ok(Self {
            x25519_pub,
            mlkem_ct,
        })
    }
}

/// Шаг 1 (инициатор): генерирует эфемерные X25519/ML-KEM пары и публичные
/// материалы для отправки responder'у.
pub fn initiator_start() -> (InitiatorEphemeral, InitiatorBundle) {
    let mut rng = OsRandom;
    let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed).expect("OsRng не падает");
    // SEC-zeroize: X25519Secret::from копирует Copy-массив; занулить local seed.
    let x_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let x_pub = X25519Pub::from(&x_priv).to_bytes();
    let ek_bytes = ek.to_bytes();
    let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
    ek_arr.copy_from_slice(ek_bytes.as_slice());
    (
        InitiatorEphemeral {
            x25519_priv: x_priv,
            mlkem_dk: dk,
        },
        InitiatorBundle {
            x25519_pub: x_pub,
            mlkem_ek: ek_arr,
        },
    )
}

/// Шаг 2 (responder): парсит bundle инициатора, выполняет X25519-DH и
/// ML-KEM-encapsulation, возвращает hybrid-секрет и материалы для отправки
/// инициатору. `context` примешивается в ikm как domain-separator для конкретной
/// сессии (group_id, transcript hash и т.п.) — обе стороны должны передавать
/// идентичный context.
pub fn responder_complete(
    bundle: &InitiatorBundle,
    context: &[u8],
) -> Result<(Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, ResponderResponse), RatchetError> {
    let ek_arr = <Key<MlkemEk>>::try_from(&bundle.mlkem_ek[..])
        .map_err(|_| RatchetError::Library("ml-kem ek длина не 1568".into()))?;
    let ek = <MlkemEk as TryKeyInit>::new(&ek_arr)
        .map_err(|e| RatchetError::Library(format!("ml-kem ek decode: {e:?}")))?;
    let mut rng = OsRandom;
    let (mlkem_ct, mlkem_ss) = ek.encapsulate_with_rng(&mut rng);

    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed).expect("OsRng не падает");
    // SEC-zeroize: X25519Secret::from копирует Copy-массив; занулить local seed.
    let x_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let x_pub = X25519Pub::from(&x_priv).to_bytes();
    let init_x_pub = X25519Pub::from(bundle.x25519_pub);
    let x_ss = x_priv.diffie_hellman(&init_x_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: точка инициатора пришла в бандле с провода.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    let secret = hkdf_combine(x_ss.as_bytes(), mlkem_ss.as_slice(), context, PQXDH_INFO);

    let mut ct_arr = [0u8; MLKEM1024_CT_LEN];
    ct_arr.copy_from_slice(mlkem_ct.as_slice());
    Ok((
        secret,
        ResponderResponse {
            x25519_pub: x_pub,
            mlkem_ct: ct_arr,
        },
    ))
}

/// Шаг 3 (инициатор): получает ответ responder'а, выполняет X25519-DH и
/// ML-KEM-decapsulation, восстанавливает тот же hybrid-секрет. `context`
/// обязан совпадать с тем, что responder подавал в `responder_complete`.
pub fn initiator_finish(
    eph: InitiatorEphemeral,
    response: &ResponderResponse,
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let ct: MlkemCt =
        <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&response.mlkem_ct[..])
            .map_err(|_| RatchetError::Library("ml-kem ct длина не 1568".into()))?;
    let mlkem_ss = eph.mlkem_dk.decapsulate(&ct);

    let resp_x_pub = X25519Pub::from(response.x25519_pub);
    let x_ss = eph.x25519_priv.diffie_hellman(&resp_x_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: точка responder'а пришла в ответе с провода.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    Ok(hkdf_combine(
        x_ss.as_bytes(),
        mlkem_ss.as_slice(),
        context,
        PQXDH_INFO,
    ))
}

/// Длина transcript-привязанного context'а PQ-Link-handshake:
/// `link_id(16) ‖ suite_tag(1) ‖ sha256(lr_wire)(32)`.
pub const LINK_HANDSHAKE_CONTEXT_LEN: usize = 16 + 1 + 32;

/// S6-A3/R4 transcript-binding: строит `context` для PQ-Link-handshake,
/// крипто-привязывая KEM-обмен к ЭТОМУ Link (нет splice KEM-обмена на чужой
/// Link). `lr_wire` — байт-точный wire-образ LinkRequest (X25519-eph ‖
/// ML-KEM EK ‖ link-поля); хэшируется SHA256. Целостность ОТВЕТНОГО CT
/// закрывает Ed25519-подпись LinkProof над CT (A4), поэтому CT в context не
/// входит — он выход `responder_complete` (chicken-egg). Обе стороны подают
/// идентичный результат в `responder_complete`/`initiator_finish`.
pub fn link_handshake_context(link_id: &[u8; 16], suite_tag: u8, lr_wire: &[u8]) -> Vec<u8> {
    let lr_hash = <Sha256 as sha2::Digest>::digest(lr_wire);
    let mut ctx = Vec::with_capacity(LINK_HANDSHAKE_CONTEXT_LEN);
    ctx.extend_from_slice(link_id);
    ctx.push(suite_tag);
    ctx.extend_from_slice(&lr_hash);
    ctx
}

// ─────────────────────────────────────────────────────────────────────────────
// PQ-BODY-1 P3-A: one-shot offline-seal (sealed-sender без round-trip).
//
// Инвертированный PQXDH: получатель публикует СТАТИЧЕСКИЙ ML-KEM ek (+ статич.
// X25519 pub) как пре-ключ; отправитель инкапсулирует к нему без ответного
// сообщения (получатель офлайн). Даёт 32-байтный hybrid-ключ для AEAD-обёртки
// офлайн-конверта (обёртку строит P3-B в min-crypto/min-node — этот слой чисто
// KEM+HKDF, без AEAD, чтобы не тянуть новое ребро крейтов).
//
// Threat-model (см. plan §Threat-model):
//  #2 отдельный ключ: пре-ключ СТАТИЧЕСКИЙ и отдельный от ЭФЕМЕРНОГО ML-KEM
//     Link-handshake ⇒ приватные ключи протоколов не пересекаются.
//  #3 domain-sep: OFFLINE_SEAL_INFO ≠ PQXDH_INFO ⇒ тот же ct под Link-контекстом
//     даёт другой ключ (defense-in-depth поверх #2).
//  Целостность ct: tamper ⇒ ML-KEM FO implicit-reject ⇒ другой mlkem_ss ⇒
//     другой ключ ⇒ AEAD-open (P3-B) не сойдётся.
// ─────────────────────────────────────────────────────────────────────────────

/// HKDF `info` domain-separator для offline-seal (`min-offline-seal-v1`).
/// ОБЯЗАН отличаться от [`PQXDH_INFO`] (изоляция от Link-handshake).
pub const OFFLINE_SEAL_INFO: &[u8] = b"min-offline-seal-v1";

/// Статический ML-KEM-1024 decapsulation-ключ получателя (приватный, at-rest).
pub type OfflineDecapKey = MlkemDk;

/// Результат отправительской стороны offline-seal: производный AEAD-ключ +
/// wire-материал, который получатель кладёт в конверт для восстановления ключа.
pub struct OfflineSealSender {
    /// 32-байтный hybrid-ключ (X25519∧ML-KEM) для AEAD офлайн-конверта.
    pub key: Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>,
    /// Эфемерный X25519 pub отправителя (в конверт).
    pub eph_x25519_pub: [u8; 32],
    /// ML-KEM ciphertext к статич. ek получателя (в конверт, 1568B).
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
}

/// Domain-context для offline-seal: `dest_hash` получателя (привязка к адресату,
/// зеркалит salt=dest_hash классического конверта). Совмещается с trailing-tag
/// [`OFFLINE_SEAL_INFO`] внутри HKDF.
pub fn offline_seal_context(dest_hash: &[u8; min_identity::ADDRESS_LEN]) -> Vec<u8> {
    dest_hash.to_vec()
}

/// Отправитель: запечатать к статическим пре-ключам получателя (без round-trip).
/// `recipient_mlkem_ek` — 1568B публичный ek из пре-ключа; `recipient_x25519_pub`
/// — 32B статич. X25519 pub. `context` = [`offline_seal_context`].
pub fn offline_seal_derive(
    recipient_x25519_pub: &[u8; 32],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    context: &[u8],
) -> Result<OfflineSealSender, RatchetError> {
    let ek_arr = <Key<MlkemEk>>::try_from(&recipient_mlkem_ek[..])
        .map_err(|_| RatchetError::Library("offline-seal: ek длина не 1568".into()))?;
    let ek = <MlkemEk as TryKeyInit>::new(&ek_arr)
        .map_err(|e| RatchetError::Library(format!("offline-seal: ek decode: {e:?}")))?;
    let mut rng = OsRandom;
    let (mlkem_ct, mlkem_ss) = ek.encapsulate_with_rng(&mut rng);

    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed).expect("OsRng не падает");
    // SEC-zeroize: local seed-копия зануляется после consume.
    let eph_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let eph_pub = X25519Pub::from(&eph_priv).to_bytes();
    let peer = X25519Pub::from(*recipient_x25519_pub);
    let x_ss = eph_priv.diffie_hellman(&peer);
    // `X25519-LOW-ORDER-UNCHECKED`: ключ получателя подан сырыми байтами, мимо `PublicIdentity`.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    let key = hkdf_combine(
        x_ss.as_bytes(),
        mlkem_ss.as_slice(),
        context,
        OFFLINE_SEAL_INFO,
    );
    let mut ct_arr = [0u8; MLKEM1024_CT_LEN];
    ct_arr.copy_from_slice(mlkem_ct.as_slice());
    Ok(OfflineSealSender {
        key,
        eph_x25519_pub: eph_pub,
        mlkem_ct: ct_arr,
    })
}

/// Получатель: восстановить тот же 32-байтный ключ из wire-материала конверта,
/// используя СТАТИЧЕСКИЕ приватные ключи (`mlkem_dk` + `x25519_priv`). `context`
/// обязан совпадать с отправительским. Tamper `mlkem_ct` ⇒ FO implicit-reject ⇒
/// другой ключ (не паника).
pub fn offline_seal_recover(
    recipient_mlkem_dk: &OfflineDecapKey,
    recipient_x25519_priv: &X25519Secret,
    eph_x25519_pub: &[u8; 32],
    mlkem_ct: &[u8; MLKEM1024_CT_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let eph = X25519Pub::from(*eph_x25519_pub);
    let x_ss = recipient_x25519_priv.diffie_hellman(&eph);
    // `X25519-LOW-ORDER-UNCHECKED`: эфемерная точка отправителя пришла с провода.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }
    offline_seal_recover_from_dh(recipient_mlkem_dk, x_ss.as_bytes(), mlkem_ct, context)
}

/// Как [`offline_seal_recover`], но X25519-half подаётся уже вычисленным
/// shared-secret'ом `x_ss` (`X25519(recipient_static, eph_pub)`). Нужно, когда
/// приватный X25519 живёт внутри `min_identity::PrivateIdentity` и доступен
/// только через `diffie_hellman()` (долговременный enc-ключ получателя), а не
/// как сырой `StaticSecret` — так офлайн-конверт переиспользует ту же X25519-
/// identity, что и офлайн-конверт (`crate::offline_envelope`).
pub fn offline_seal_recover_from_dh(
    recipient_mlkem_dk: &OfflineDecapKey,
    x_ss: &[u8; 32],
    mlkem_ct: &[u8; MLKEM1024_CT_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let ct: MlkemCt = <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&mlkem_ct[..])
        .map_err(|_| RatchetError::Library("offline-seal: ct длина не 1568".into()))?;
    let mlkem_ss = recipient_mlkem_dk.decapsulate(&ct);
    Ok(hkdf_combine(
        x_ss,
        mlkem_ss.as_slice(),
        context,
        OFFLINE_SEAL_INFO,
    ))
}

/// HKDF `info` для детерминированной деривации d‖z ML-KEM keygen-seed из
/// 32-байтного identity-seed. Отличается от [`OFFLINE_SEAL_INFO`] (это KDF
/// материала ключа, а не keygen) и от identity-слоя `MLKEM_SEED_INFO`.
pub const OFFLINE_MLKEM_KEYGEN_INFO: &[u8] = b"min/mlkem1024/keygen/v1";

/// PQ-BODY-1 P3-B.1: детерминированно деривировать СТАТИЧЕСКИЙ ML-KEM-1024
/// keypair из 32-байтного identity-seed. Тот же seed ⇒ тот же keypair, поэтому
/// офлайн пре-ключ воссоздаётся после рестарта БЕЗ хранения нового key-material
/// (zero blast-radius по identity-at-rest/recovery — зеркалит ML-DSA-деривацию
/// в `min-identity`).
///
/// FIPS-203 keygen принимает 64-байтный seed `d ‖ z`. Расширяем `seed` через
/// `HKDF-SHA256-Expand(prk=seed, info=OFFLINE_MLKEM_KEYGEN_INFO, L=64)` и
/// отдаём ml-kem'у через публичный `FromSeed` (`from_seed` внутри делает
/// `seed.split()` → `d=[..32]`, `z=[32..]`). Итог детерминирован, RNG не
/// участвует.
///
/// Возвращает `(decap_key, ek_bytes)`: `decap_key` — приватный (at-rest, threat-
/// model #2: отдельный от эфемерного Link-ML-KEM), `ek_bytes` (1568B) —
/// публичный пре-ключ для распространения (announce app_data).
pub fn derive_static_mlkem_from_seed(seed: &[u8; 32]) -> (OfflineDecapKey, [u8; MLKEM1024_EK_LEN]) {
    let mut seed64 = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(OFFLINE_MLKEM_KEYGEN_INFO, seed64.as_mut())
        .expect("HKDF-SHA256 expand 64B не должен падать");
    let seed_arr = Seed::try_from(&seed64[..]).expect("ровно 64 байта → ml_kem::Seed");
    let (dk, ek) = MlKem1024::from_seed(&seed_arr);
    let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
    ek_arr.copy_from_slice(ek.to_bytes().as_slice());
    (dk, ek_arr)
}

fn hkdf_combine(
    x_ss: &[u8],
    mlkem_ss: &[u8],
    context: &[u8],
    info_tag: &[u8],
) -> Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]> {
    // WIRE-CRYPTO-2 S6-A3/R3: `context` (публичные transcript/binding-данные)
    // идёт в HKDF **info**, НЕ в ikm. ikm = ТОЛЬКО секреты `x_ss ‖ mlkem_ss`
    // (оба фикс-32B ⇒ граница неоднозначной быть не может). Это и есть
    // NIST SP800-56C two-step (FixedInfo в Expand-info, не в IKM); прежняя
    // схема (context-в-ikm, salt=None) цитату не выполняла. AND-composition
    // секретов сохранена: компрометация одной половины не раскрывает output.
    let mut ikm = Vec::with_capacity(x_ss.len() + mlkem_ss.len());
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(mlkem_ss);
    let h = Hkdf::<Sha256>::new(None, &ikm);
    // SEC-zeroize: ikm аккумулирует X25519/ML-KEM секреты; занулить после
    // HKDF-Extract (PRK уже внутри `h`). Output не меняется.
    ikm.zeroize();
    // info = context ‖ info_tag (domain-sep константа в конце). `info_tag`
    // разводит протоколы: Link-handshake → PQXDH_INFO, offline-seal →
    // OFFLINE_SEAL_INFO ⇒ один и тот же KEM-ct под разными протоколами даёт
    // разные ключи (threat-model #3 defense-in-depth поверх раздельных ключей).
    let mut info = Vec::with_capacity(context.len() + info_tag.len());
    info.extend_from_slice(context);
    info.extend_from_slice(info_tag);
    let mut out = Zeroizing::new([0u8; PQXDH_HYBRID_SECRET_LEN]);
    h.expand(&info, out.as_mut())
        .expect("HKDF-SHA256 expand 32 bytes не должен падать");
    out
}

// Test hooks after the production code: `test_only_api_stays_test_only.rs`
// reads a file only up to its first test-gated item.

/// Test hook for `link_upgrade` U13: the two halves the initiator derives from
/// a response, so a test can replay the combiner with one half replaced.
#[cfg(test)]
pub(crate) fn initiator_halves_for_test(
    eph: &InitiatorEphemeral,
    response: &ResponderResponse,
) -> ([u8; 32], [u8; 32]) {
    let ct: MlkemCt =
        <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&response.mlkem_ct[..])
            .expect("ct is MLKEM1024_CT_LEN by type");
    let mlkem_ss = eph.mlkem_dk.decapsulate(&ct);
    let x_ss = eph
        .x25519_priv
        .diffie_hellman(&X25519Pub::from(response.x25519_pub));
    let mut mlkem = [0u8; 32];
    mlkem.copy_from_slice(mlkem_ss.as_slice());
    (*x_ss.as_bytes(), mlkem)
}

/// Test hook for `link_upgrade` U13: the PQXDH combiner under [`PQXDH_INFO`].
#[cfg(test)]
pub(crate) fn combine_for_test(
    x_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    context: &[u8],
) -> Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]> {
    hkdf_combine(x_ss, mlkem_ss, context, PQXDH_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    #[test]
    fn handshake_produces_matching_secret() {
        let (eph, bundle) = initiator_start();
        let context = b"test-session";
        let (resp_secret, response) =
            responder_complete(&bundle, context).expect("responder complete");
        let init_secret = initiator_finish(eph, &response, context).expect("initiator finish");
        assert_eq!(resp_secret, init_secret);
        assert_eq!(init_secret.len(), PQXDH_HYBRID_SECRET_LEN);
    }

    #[test]
    fn different_context_produces_different_secret() {
        let (eph, bundle) = initiator_start();
        let (resp_secret, response) = responder_complete(&bundle, b"context-A").expect("responder");
        let init_secret = initiator_finish(eph, &response, b"context-B").expect("initiator finish");
        // Contexts mismatch ⇒ обе стороны получили разные HKDF-OKM.
        assert_ne!(resp_secret, init_secret);
    }

    #[test]
    fn bundle_wire_roundtrip() {
        // A-S4b: сериализация → десериализация → байт-в-байт.
        let (_eph, bundle) = initiator_start();
        let wire = bundle.to_wire_bytes();
        assert_eq!(wire.len(), PQXDH_BUNDLE_WIRE_LEN);
        assert_eq!(wire[0], PQXDH_WIRE_VERSION);
        let decoded = InitiatorBundle::from_wire_bytes(&wire).expect("decode bundle");
        assert_eq!(decoded.x25519_pub, bundle.x25519_pub);
        assert_eq!(decoded.mlkem_ek, bundle.mlkem_ek);
    }

    #[test]
    fn response_wire_roundtrip() {
        let (_eph, bundle) = initiator_start();
        let (_secret, response) = responder_complete(&bundle, b"ctx").expect("responder");
        let wire = response.to_wire_bytes();
        assert_eq!(wire.len(), PQXDH_RESPONSE_WIRE_LEN);
        assert_eq!(wire[0], PQXDH_WIRE_VERSION);
        let decoded = ResponderResponse::from_wire_bytes(&wire).expect("decode response");
        assert_eq!(decoded.x25519_pub, response.x25519_pub);
        assert_eq!(decoded.mlkem_ct, response.mlkem_ct);
    }

    #[test]
    fn bundle_rejects_wrong_version() {
        let (_eph, bundle) = initiator_start();
        let mut wire = bundle.to_wire_bytes();
        wire[0] = 0xFF;
        assert!(InitiatorBundle::from_wire_bytes(&wire).is_err());
    }

    #[test]
    fn bundle_rejects_truncated() {
        let (_eph, bundle) = initiator_start();
        let wire = bundle.to_wire_bytes();
        assert!(InitiatorBundle::from_wire_bytes(&wire[..wire.len() - 1]).is_err());
        assert!(InitiatorBundle::from_wire_bytes(&[]).is_err());
    }

    #[test]
    fn full_handshake_via_wire_bytes() {
        // Эмпирическое доказательство: handshake-стороны
        // могут обмениваться только wire-байтами и всё равно получают
        // совпадающий 32-байтный hybrid-secret.
        let (eph, bundle) = initiator_start();
        let bundle_wire = bundle.to_wire_bytes();

        // Передаём только байты — responder восстанавливает структуру и работает.
        let bundle_decoded = InitiatorBundle::from_wire_bytes(&bundle_wire).expect("decode");
        let (resp_secret, response) =
            responder_complete(&bundle_decoded, b"wire-ctx").expect("responder");
        let response_wire = response.to_wire_bytes();

        // Инициатор получает только байты ответа.
        let response_decoded = ResponderResponse::from_wire_bytes(&response_wire).expect("decode");
        let init_secret =
            initiator_finish(eph, &response_decoded, b"wire-ctx").expect("initiator finish");

        assert_eq!(
            resp_secret, init_secret,
            "wire-handshake даёт тот же secret"
        );
    }

    #[test]
    fn link_context_is_deterministic_and_sized() {
        let link_id = [0x11u8; 16];
        let lr = b"linkrequest-wire-image";
        let c1 = link_handshake_context(&link_id, 0x02, lr);
        let c2 = link_handshake_context(&link_id, 0x02, lr);
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), LINK_HANDSHAKE_CONTEXT_LEN);
        // префикс = link_id ‖ suite_tag (transcript-hash в хвосте).
        assert_eq!(&c1[..16], &link_id);
        assert_eq!(c1[16], 0x02);
    }

    #[test]
    fn link_context_differs_on_binding_change() {
        let lr = b"lr";
        let base = link_handshake_context(&[0x11; 16], 0x02, lr);
        // другой link_id
        assert_ne!(base, link_handshake_context(&[0x22; 16], 0x02, lr));
        // другой suite_tag (anti-downgrade)
        assert_ne!(base, link_handshake_context(&[0x11; 16], 0x01, lr));
        // другой transcript
        assert_ne!(base, link_handshake_context(&[0x11; 16], 0x02, b"lr2"));
    }

    #[test]
    fn spliced_link_context_breaks_handshake() {
        // KEM-обмен под context Link-A нельзя «приклеить» к Link-B: разный
        // context ⇒ разный hybrid-секрет ⇒ MLS-PSK не сойдётся.
        let (eph, bundle) = initiator_start();
        let ctx_a = link_handshake_context(&[0xAA; 16], 0x02, b"lr-A");
        let ctx_b = link_handshake_context(&[0xBB; 16], 0x02, b"lr-B");
        let (resp_secret, response) = responder_complete(&bundle, &ctx_a).expect("responder");
        let init_secret = initiator_finish(eph, &response, &ctx_b).expect("initiator");
        assert_ne!(resp_secret, init_secret);
    }

    #[test]
    fn corrupted_mlkem_ciphertext_changes_secret() {
        // Tamper в ciphertext'е ML-KEM не падает на decapsulate (FO-transform
        // даёт implicit rejection — derived "shared" под бракованный ct ≠
        // оригинал), но инициатор получит ДРУГОЙ secret ⇒ MLS-PSK не сойдётся
        // ⇒ join из welcome завалится. Это honest-boundary: integrity у нас на
        // уровне внешнего Token-wrapper'а (HMAC), а не KEM-FO.
        let (eph, bundle) = initiator_start();
        let context = b"corrupt-test";
        let (resp_secret, mut response) = responder_complete(&bundle, context).expect("responder");
        response.mlkem_ct[0] ^= 0xFF;
        let init_secret = initiator_finish(eph, &response, context).expect("decap не падает");
        assert_ne!(resp_secret, init_secret);
    }

    // ─── PQ-BODY-1 P3-A: offline-seal (sealed-sender) ───

    /// Статический получатель: (dk, ek-bytes, x25519-priv, x25519-pub).
    fn static_recipient() -> (
        OfflineDecapKey,
        [u8; MLKEM1024_EK_LEN],
        X25519Secret,
        [u8; 32],
    ) {
        let mut rng = OsRandom;
        let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
        let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
        ek_arr.copy_from_slice(ek.to_bytes().as_slice());
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed).expect("rng");
        let x_priv = X25519Secret::from(seed);
        let x_pub = X25519Pub::from(&x_priv).to_bytes();
        (dk, ek_arr, x_priv, x_pub)
    }

    #[test]
    fn offline_seal_roundtrip_matches() {
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let ctx = offline_seal_context(&[0xAB; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered =
            offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &sender.mlkem_ct, &ctx)
                .expect("recover");
        assert_eq!(
            *sender.key, *recovered,
            "sealed-sender ключ должен совпасть"
        );
    }

    #[test]
    fn offline_seal_cross_context_reject() {
        // Тот же ct/eph, но другой context (другой dest_hash) ⇒ другой ключ.
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let sender = offline_seal_derive(&x_pub, &ek, &offline_seal_context(&[0x11; ADDRESS_LEN]))
            .expect("derive");
        let recovered = offline_seal_recover(
            &dk,
            &x_priv,
            &sender.eph_x25519_pub,
            &sender.mlkem_ct,
            &offline_seal_context(&[0x22; ADDRESS_LEN]),
        )
        .expect("recover не падает");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_tampered_ct_changes_key() {
        // FO implicit-reject: порча ct не паникует, но даёт другой mlkem_ss ⇒
        // другой ключ ⇒ AEAD-open (P3-B) завалится.
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let ctx = offline_seal_context(&[0x33; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let mut ct = sender.mlkem_ct;
        ct[0] ^= 0xFF;
        let recovered = offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &ct, &ctx)
            .expect("decap не паникует");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_wrong_recipient_key_differs() {
        // Чужой получатель (другой dk/x_priv) не восстановит ключ отправителя.
        let (_dk, ek, _x_priv, x_pub) = static_recipient();
        let (other_dk, _ek2, other_x_priv, _x_pub2) = static_recipient();
        let ctx = offline_seal_context(&[0x44; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered = offline_seal_recover(
            &other_dk,
            &other_x_priv,
            &sender.eph_x25519_pub,
            &sender.mlkem_ct,
            &ctx,
        )
        .expect("decap не паникует");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_info_domain_separated_from_pqxdh() {
        // Threat-model #3: тот же (x_ss, mlkem_ss, context), но offline-tag ≠
        // Link-tag ⇒ разные ключи. Прямой вызов приватного hkdf_combine.
        let x = [7u8; 32];
        let m = [9u8; 32];
        let ctx = b"same-context";
        let offline = hkdf_combine(&x, &m, ctx, OFFLINE_SEAL_INFO);
        let link = hkdf_combine(&x, &m, ctx, PQXDH_INFO);
        assert_ne!(
            *offline, *link,
            "offline-seal и Link домены не должны совпасть"
        );
    }

    // ─── PQ-BODY-1 P3-B.1: детерминированная статическая ML-KEM-деривация ───

    #[test]
    fn static_mlkem_derivation_is_deterministic() {
        let seed = [0x5Au8; 32];
        let (_dk1, ek1) = derive_static_mlkem_from_seed(&seed);
        let (_dk2, ek2) = derive_static_mlkem_from_seed(&seed);
        assert_eq!(ek1.len(), MLKEM1024_EK_LEN);
        assert_eq!(ek1, ek2, "тот же seed ⇒ тот же ek (детерминизм)");
        // Другой seed ⇒ другой пре-ключ.
        let (_dk3, ek3) = derive_static_mlkem_from_seed(&[0x5Bu8; 32]);
        assert_ne!(ek1, ek3, "другой seed ⇒ другой ek");
    }

    #[test]
    fn derived_static_keypair_is_valid_for_offline_seal() {
        // Деривованный (dk, ek) — валидная пара: seal под ek ⇒ recover через dk
        // даёт совпадающий ключ. Доказывает, что HKDF→from_seed keygen корректен.
        let (dk, ek) = derive_static_mlkem_from_seed(&[0x77u8; 32]);
        let x_priv = X25519Secret::from([0x11u8; 32]);
        let x_pub = X25519Pub::from(&x_priv).to_bytes();
        let ctx = offline_seal_context(&[0xC0; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered =
            offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &sender.mlkem_ct, &ctx)
                .expect("recover");
        assert_eq!(
            *sender.key, *recovered,
            "деривованный keypair замыкает seal"
        );
    }
    /// Каноническая малопорядковая точка Curve25519 (порядок 8) — тот же
    /// список, что у libsodium. X25519 с ней даёт 32 нуля при ЛЮБОМ секрете.
    const LOW_ORDER_X25519: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    /// `X25519-LOW-ORDER-UNCHECKED` (responder): бандл инициатора приходит с
    /// провода, и его X25519-половину никто, кроме этого гейта, не проверяет.
    /// Молча приняв её, responder свёл бы гибрид к ML-KEM-only.
    #[test]
    fn responder_refuses_a_degenerate_initiator_point() {
        let (_eph, mut bundle) = initiator_start();
        // Контрольная рука на той же сцене: честный бандл проходит.
        assert!(
            responder_complete(&bundle, b"ctx").is_ok(),
            "честный бандл обязан проходить"
        );

        bundle.x25519_pub = LOW_ORDER_X25519;
        // `ResponderResponse` не Debug ⇒ `unwrap_err` неприменим; разбираем
        // руками.
        match responder_complete(&bundle, b"ctx") {
            Err(RatchetError::DegenerateX25519) => {}
            Err(other) => panic!("ожидался DegenerateX25519, получено {other:?}"),
            Ok(_) => panic!("вырожденная точка инициатора принята"),
        }
    }

    /// Тот же гейт с другой стороны: ответ responder'а тоже приходит с провода.
    #[test]
    fn initiator_refuses_a_degenerate_responder_point() {
        let (eph, bundle) = initiator_start();
        let (_secret, mut response) = responder_complete(&bundle, b"ctx").expect("responder");
        response.x25519_pub = LOW_ORDER_X25519;
        let err = initiator_finish(eph, &response, b"ctx").unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "ожидался DegenerateX25519, получено {err:?}"
        );
    }

    /// `offline_seal_recover`: эфемерная точка отправителя — с провода.
    #[test]
    fn offline_seal_recover_refuses_a_degenerate_ephemeral() {
        let id = min_identity::PrivateIdentity::from_seeds([0x31u8; 32], [0x32u8; 32]);
        let seed = id.mlkem_derivation_seed();
        let (dk, _ek) = derive_static_mlkem_from_seed(&seed);
        let x_priv = X25519Secret::from([0x33u8; 32]);
        let err = offline_seal_recover(&dk, &x_priv, &LOW_ORDER_X25519, &[0u8; 1568], b"ctx")
            .unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "ожидался DegenerateX25519, получено {err:?}"
        );
    }
}
