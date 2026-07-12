//! A-S2: PQXDH hybrid handshake (X25519 + ML-KEM-1024).
//!
//! Производит общий 32-байтный секрет, который инжектится в MLS как ExternalPsk
//! (см. `Identity::register_external_psk`). Это hybrid PQ-resistant key
//! agreement: атакующему нужно сломать И X25519 (classical), И ML-KEM-1024
//! (post-quantum, Cat-5 ≈AES-256) одновременно, чтобы восстановить итоговый секрет.
//!
//! **AND-composition vs OR-gate (отличие от IDEXPORT #3).** В IDEXPORT #3
//! recovery-bundle защищается ИЛИ паролем ИЛИ мнемоникой (OR-gate): добавление
//! ml-kem туда было бы PQ-театром — слабое звено = классический passphrase-arm,
//! и злоумышленник идёт через него. Здесь же ikm — конкатенация секретов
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
use ml_kem::{Ciphertext, Decapsulate, Encapsulate, Kem, KeyExport, MlKem1024, TryKeyInit};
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

    let secret = hkdf_combine(x_ss.as_bytes(), mlkem_ss.as_slice(), context);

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

    Ok(hkdf_combine(x_ss.as_bytes(), mlkem_ss.as_slice(), context))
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

fn hkdf_combine(
    x_ss: &[u8],
    mlkem_ss: &[u8],
    context: &[u8],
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
    // info = context ‖ PQXDH_INFO (domain-sep константа в конце).
    let mut info = Vec::with_capacity(context.len() + PQXDH_INFO.len());
    info.extend_from_slice(context);
    info.extend_from_slice(PQXDH_INFO);
    let mut out = Zeroizing::new([0u8; PQXDH_HYBRID_SECRET_LEN]);
    h.expand(&info, out.as_mut())
        .expect("HKDF-SHA256 expand 32 bytes не должен падать");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Эмпирическое закрытие carry [A-S2-wire-bytes]: handshake-стороны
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
}
