// SPDX-License-Identifier: Apache-2.0
//! Криптографическая identity и destination-адресация Reticulum-протокола.
//!
//! Реализация по `python-rns` (markqvist) как референс. Beechat-кода не используется.
//! См. ROADMAP.md, раздел "Zero-Beechat policy".
//!
//! Reticulum identity состоит из двух пар ключей:
//! - Ed25519 — подпись (announce, link proof и т.д.).
//! - X25519  — Diffie-Hellman key exchange для последующего симметричного шифрования.
//!
//! Identity hash = `SHA-256(pub_x25519 || pub_ed25519 || pub_mldsa)[:ADDRESS_LEN]`
//! (S8c — адрес коммитит к PQ-ключу).
//! Destination hash (для SINGLE) =
//! `SHA-256( SHA-256(name_utf8)[:10] || identity_hash )[:ADDRESS_LEN]`,
//! где `name_utf8` это `app_name` либо `app_name.aspect1.aspect2…` без identity hex.
//!
//! [`ADDRESS_LEN`] = 24 байта; RNS использует 16 и на этом месте мы с ним
//! намеренно расходимся (см. doc константы).

pub mod mnemonic;
pub mod storage;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rand_core::UnwrapErr;
use rand::{rngs::SysRng, Rng};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Ширина адреса (`identity_hash`, `destination_hash`, `transport_id`,
/// `source_hash`) — 24 байта (192 бита).
///
/// У самосертифицирующегося адреса две разные стойкости, и они защищают
/// разное. **Second-preimage** (подделать *чужой* существующий адрес) = 2^(8·N)
/// — то, что защищает пользователя, и он был недостижим уже при 16 байтах.
/// **Collision** (найти две своих пары ключей с одним адресом) = 2^(4·N): при
/// 16 байтах это 2^64, порядка минут работы сети масштаба Bitcoin, и ломает
/// логику «адрес однозначно определяет личность» — роли в ростере, членство
/// MLS. 24 байта дают 2^96, чего для этого класса хватает с запасом.
///
/// Почему не 32: адрес присутствует дважды в релеенном пакете
/// (`destination_hash` + `transport_id`), и типичное сообщение 128 Б payload
/// даёт 179 Б при 24 байтах (один BLE-фрагмент) против 195 Б при 32 (два) —
/// удвоение вероятности потери на самом частом пакете в меше. Побочно
/// 24 Б = ровно 32 символа base64, без паддинга.
///
/// **Не путать с [`TRUNCATED_HASH_LEN`]**: та обозначает RNS
/// `Identity.truncated_hash` и остаётся 16-байтовой.
/// Slice `ANNOUNCE-A1`.
pub const ADDRESS_LEN: usize = 24;

/// Длина RNS `Identity.truncated_hash` — 16 байт (128 бит).
///
/// Это **не** ширина адреса (см. [`ADDRESS_LEN`]). Под этой константой живут
/// значения, которые адресами не являются и остаются byte-exact к python-rns:
/// `msg_hash` (хеш подписанного LXMF-wire), `request_id` / `path_hash`
/// (`min-packet::request`, своя константа), resource-хеши (`min-resource`,
/// своя константа), `packet_hash`. Расширять её вместе с адресом было бы
/// ошибкой: это молча раздуло бы и их.
pub const TRUNCATED_HASH_LEN: usize = 16;
/// Compile-time инвариант: адрес ШИРЕ RNS-truncated-hash.
///
/// На этом различии держится вся безопасность миграции ширины: пока длины
/// разные, компилятор не даст подставить `link_id`/`packet_hash`/`msg_hash`
/// туда, где ожидается адрес, и наоборот. Если константы когда-нибудь
/// сравняются, упадёт сборка, а не тест.
const _ASSERT_ADDRESS_WIDER_THAN_TRUNCATED_HASH: () = assert!(ADDRESS_LEN > TRUNCATED_HASH_LEN);

/// Длина хеша имени, используемого для destination — 10 байт (80 бит).
pub const NAME_HASH_LEN: usize = 10;

/// WIRE-CRYPTO-2 S8: длина публичного ключа ML-DSA-65 (FIPS 204, Cat-3) — 1952 байта.
pub const ML_DSA_65_PUB_LEN: usize = 1952;
/// WIRE-CRYPTO-2 S8: длина подписи ML-DSA-65 — 3309 байт.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Длина публичного ключа X25519 — 32 байта. Это же и ширина «первой
/// половины» core-pubkey (`pubkey64[..32]`), которая до этого жила голым
/// литералом в срезах.
pub const X25519_PUB_LEN: usize = 32;
/// Длина публичного ключа Ed25519 — 32 байта («вторая половина» core-pubkey,
/// `pubkey64[32..]`).
pub const ED25519_PUB_LEN: usize = 32;
/// Длина подписи Ed25519 — 64 байта. Фиксирована алгоритмом; единственный
/// источник для всех слоёв (`min-packet` announce/proof/identify/link,
/// `min-crypto` group, `min-lxmf`), где она раньше объявлялась заново.
pub const ED25519_SIG_LEN: usize = 64;
/// Length of a hybrid signature: Ed25519 (64) ‖ ML-DSA-65 (3309).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;

/// Длина classic-части публичной identity: X25519 pub (32) ‖ Ed25519 pub (32).
///
/// ANNOUNCE-A2: это же и длина **core-only** persist-представления — записи
/// о пире, чей PQ-ключ ещё не получен (см. [`PublicIdentity::from_stored_bytes`]).
pub const CORE_PUBLIC_LEN: usize = X25519_PUB_LEN + ED25519_PUB_LEN;
/// Длина hybrid-представления публичной identity: core (64) ‖ ML-DSA-65 pub (1952).
pub const HYBRID_PUBLIC_LEN: usize = CORE_PUBLIC_LEN + ML_DSA_65_PUB_LEN;
/// HKDF-info для деривации ML-DSA seed из Ed25519 sign-seed (domain-separation).
const MLDSA_SEED_INFO: &[u8] = b"min/mldsa65/v1";
/// PQ-BODY-1 P3-B.2: HKDF-info для деривации статического офлайн ML-KEM base-seed
/// из того же Ed25519 sign-seed. Отделён доменом от [`MLDSA_SEED_INFO`] ⇒
/// офлайн-пре-ключ независим от ML-DSA-ключа при общем recovery-seed.
const MLKEM_SEED_INFO: &[u8] = b"min/mlkem1024/v1";

/// `X25519-LOW-ORDER-UNCHECKED`: скаляр пробного DH в
/// [`x25519_pub_is_degenerate`]. Годится любой ненулевой — после клэмпинга
/// X25519 он остаётся ненулевым, а вырожденность проверяемой точки от выбора
/// скаляра не зависит.
const X25519_PROBE_SCALAR: [u8; X25519_PUB_LEN] = [1u8; X25519_PUB_LEN];

/// `X25519-LOW-ORDER-UNCHECKED`: внесли ли ОБЕ стороны свой секрет в этот
/// общий секрет.
///
/// X25519 отдаёт 32 нулевых байта ровно тогда, когда чужая точка имеет малый
/// порядок (RFC 7748 §6.1: «check whether the output is the all-zero value»).
/// Такой «общий секрет» не секрет: он не зависит ни от одного из приватных
/// ключей, поэтому выведенный из него AEAD-ключ считает кто угодно по одним
/// публичным данным. Аналог `x25519_dalek::SharedSecret::was_contributory`,
/// но над сырыми байтами — у нас DH раздаёт `[u8; 32]` через
/// [`PrivateIdentity::diffie_hellman`], а не `SharedSecret`.
///
/// Свёртка `|`, а не ранний выход: аргумент — секрет, ветвиться по нему
/// нельзя.
pub fn x25519_shared_is_contributory(shared: &[u8; X25519_PUB_LEN]) -> bool {
    shared.iter().fold(0u8, |acc, b| acc | b) != 0
}

/// Тот же вопрос к ЧУЖОМУ публичному ключу ДО всякого DH: даст ли он нулевой
/// общий секрет с кем угодно. Отвечает пробный DH на
/// [`X25519_PROBE_SCALAR`] — предикат остаётся один на обе формы вопроса
/// ([`x25519_shared_is_contributory`]).
///
/// Именно проверка по ВЫХОДУ, а не список известных малопорядковых точек:
/// список не покрывает неканонические кодировки (старший бит, значения ≥ p),
/// а выход покрывает их все.
pub fn x25519_pub_is_degenerate(peer_pub: &[u8; X25519_PUB_LEN]) -> bool {
    let probe = StaticSecret::from(X25519_PROBE_SCALAR);
    let shared = probe.diffie_hellman(&PublicKey::from(*peer_pub)).to_bytes();
    !x25519_shared_is_contributory(&shared)
}

/// Split a core public key into its X25519 and Ed25519 halves. The one place
/// that knows the layout `X25519 pub ‖ Ed25519 pub`; the halves are not
/// checked, [`PublicIdentity::from_bytes`] does that.
pub fn split_core_public(
    core: &[u8; CORE_PUBLIC_LEN],
) -> ([u8; X25519_PUB_LEN], [u8; ED25519_PUB_LEN]) {
    let mut x25519 = [0u8; X25519_PUB_LEN];
    let mut ed25519 = [0u8; ED25519_PUB_LEN];
    x25519.copy_from_slice(&core[..X25519_PUB_LEN]);
    ed25519.copy_from_slice(&core[X25519_PUB_LEN..]);
    (x25519, ed25519)
}

/// Join X25519 and Ed25519 public keys into a core public key, the inverse of
/// [`split_core_public`].
pub fn join_core_public(
    x25519: &[u8; X25519_PUB_LEN],
    ed25519: &[u8; ED25519_PUB_LEN],
) -> [u8; CORE_PUBLIC_LEN] {
    let mut core = [0u8; CORE_PUBLIC_LEN];
    core[..X25519_PUB_LEN].copy_from_slice(x25519);
    core[X25519_PUB_LEN..].copy_from_slice(ed25519);
    core
}

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("неверная длина публичного ключа: ожидалось {expected}, получено {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    /// ANNOUNCE-A2: persist-представление допускает ровно две длины —
    /// [`CORE_PUBLIC_LEN`] (PQ-ключ ещё не получен) и [`HYBRID_PUBLIC_LEN`].
    /// Отдельный вариант нужен, чтобы сообщение не врало про единственное
    /// «ожидалось».
    #[error("неверная длина persist-identity: ожидалось {CORE_PUBLIC_LEN} (core-only) либо {HYBRID_PUBLIC_LEN} (hybrid), получено {got}")]
    InvalidStoredLength { got: usize },
    #[error("неверный Ed25519 ключ: {0}")]
    InvalidEd25519(#[from] ed25519_dalek::SignatureError),
    /// `X25519-LOW-ORDER-UNCHECKED`: X25519-половина ключа малопорядковая ⇒
    /// DH с ней даёт нулевой «общий секрет», который вычисляет любой
    /// наблюдатель. Отвергается на разборе, поэтому ниже по стеку
    /// вырожденного получателя быть уже не может — см.
    /// [`x25519_pub_is_degenerate`].
    #[error("X25519-половина публичного ключа вырождена (малый порядок)")]
    DegenerateX25519,
}

#[derive(Debug, Error)]
pub enum DestinationError {
    #[error("app_name не может содержать точку: {0:?}")]
    DotInAppName(String),
    #[error("aspect не может содержать точку: {0:?}")]
    DotInAspect(String),
}

/// Приватная identity — пара секретных ключей.
///
/// SEC-4: оба поля (`SigningKey`, `StaticSecret`) реализуют `ZeroizeOnDrop`
/// через default-features `ed25519-dalek`/`x25519-dalek` (workspace-pin'ы
/// оба с `default-features=true` → включает feature `zeroize`). При drop
/// `PrivateIdentity` происходит cascade-zeroize обоих ключей. Тип не
/// реализует `Clone` (предотвращает silent-copy ключевого материала).
/// Compile-time проверка инварианта — `_assert_dalek_zeroize_on_drop`
/// ниже: если будущий апгрейд dalek отключит feature `zeroize`,
/// крейт не скомпилируется.
pub struct PrivateIdentity {
    sign_key: SigningKey,
    enc_secret: StaticSecret,
    /// AUDIT-4: the ML-DSA-65 public key, expanded once. Every `public()` /
    /// `hash()` used to rederive it from the seed (≈255 µs a call, release).
    /// Public material, so caching it costs nothing in secrecy.
    mldsa_public: std::sync::OnceLock<Box<[u8; ML_DSA_65_PUB_LEN]>>,
}

/// SEC-4 compile-time check: both dalek key types wipe their key material on
/// drop. Since dalek 3 both carry the `ZeroizeOnDrop` marker (x25519-dalek 2.0
/// had `Zeroize` plus a hand-written `Drop` instead). Should a future dalek
/// upgrade turn the `zeroize` feature off, this check fails the gate.
#[allow(dead_code)]
fn _assert_dalek_zeroize_on_drop() {
    fn _check_marker<T: ZeroizeOnDrop>() {}
    _check_marker::<SigningKey>();
    _check_marker::<StaticSecret>();
}

impl std::fmt::Debug for PrivateIdentity {
    /// Безопасный Debug: показывает только публичный hash, без приватных ключей.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateIdentity")
            .field("hash", &hex::encode(self.hash()))
            .finish_non_exhaustive()
    }
}

impl PrivateIdentity {
    /// Сгенерировать новую identity с криптографически стойкой случайностью.
    pub fn generate() -> Self {
        // Same as dalek's `SigningKey::generate`: the secret key is 32 random bytes.
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(&mut *sign_seed);
        let sign_key = SigningKey::from_bytes(&sign_seed);
        let enc_secret = StaticSecret::random();
        Self {
            sign_key,
            enc_secret,
            mldsa_public: std::sync::OnceLock::new(),
        }
    }

    /// Создать identity из фиксированных seed-байт. Используется в interop-тестах
    /// для детерминированной генерации; в продакшн-коде применять только если
    /// seed получен из криптографически стойкого источника (HKDF, OS RNG и т.п.).
    pub fn from_seeds(mut sign_seed: [u8; 32], mut enc_seed: [u8; 32]) -> Self {
        let sign_key = SigningKey::from_bytes(&sign_seed);
        // SEC-4: StaticSecret::from(enc_seed) копирует Copy-массив → local
        // enc_seed остаётся валидной копией; zeroize ниже зануляет её.
        let enc_secret = StaticSecret::from(enc_seed);
        sign_seed.zeroize();
        enc_seed.zeroize();
        Self {
            sign_key,
            enc_secret,
            mldsa_public: std::sync::OnceLock::new(),
        }
    }

    /// Сериализовать приватные ключи в 64 байта: `X25519_priv (32) || Ed25519_priv (32)`.
    /// Тот же формат, что `RNS.Identity.load_private_key` — даёт прозрачную совместимость
    /// для импорта/экспорта identity между Min и reference RNS.
    ///
    /// SEC-4: возвращает `Zeroizing<[u8;64]>` — буфер зануляется при drop,
    /// даже если caller просто прочитал срез через Deref. Промежуточные
    /// `.to_bytes()` от dalek (stack `[u8; 32]`) — тоже Zeroizing-обёрнуты.
    pub fn private_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        let enc = Zeroizing::new(self.enc_secret.to_bytes());
        let sign = Zeroizing::new(self.sign_key.to_bytes());
        out[..32].copy_from_slice(&*enc);
        out[32..].copy_from_slice(&*sign);
        out
    }

    /// Восстановить identity из 64-байтового представления (формат `RNS`).
    pub fn from_private_bytes(bytes: &[u8; 64]) -> Self {
        // SEC-4: локальные seed-копии оборачиваем в Zeroizing —
        // зануление по выходу. Передача в from_seeds — Copy-копия,
        // зануляется уже внутри from_seeds (sign_seed.zeroize/enc_seed
        // .zeroize), здесь же гасим наш собственный stack-arrays.
        let mut enc_arr = Zeroizing::new([0u8; 32]);
        enc_arr.copy_from_slice(&bytes[..32]);
        let mut sign_arr = Zeroizing::new([0u8; 32]);
        sign_arr.copy_from_slice(&bytes[32..]);
        Self::from_seeds(*sign_arr, *enc_arr)
    }

    /// Публичная часть identity. S8c: несёт ML-DSA-65 pub ⇒ `hash()`
    /// возвращает binding-адрес (dest_hash коммитит к PQ-ключу).
    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            verifying_key: self.sign_key.verifying_key(),
            encryption_pub: PublicKey::from(&self.enc_secret),
            mldsa_public: Some(Box::new(self.mldsa_public_bytes())),
        }
    }

    /// Усечённый identity hash ([`ADDRESS_LEN`] байт). S8c: binding (включает ML-DSA pub).
    pub fn hash(&self) -> [u8; ADDRESS_LEN] {
        self.public().hash()
    }

    /// S8c: hybrid-байты своей публичной identity (2016B = 64B core || 1952B
    /// ML-DSA pub). Infallible — своя identity всегда bound. Канонический
    /// формат хранения/сравнения member/owner identity в group-слое.
    pub fn public_hybrid_bytes(&self) -> Vec<u8> {
        self.public()
            .hybrid_bytes()
            .expect("своя identity всегда несёт ML-DSA pub")
    }

    /// Подписать произвольное сообщение Ed25519 ключом.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.sign_key.sign(message).to_bytes()
    }

    /// Сырое представление публичной части в формате Reticulum:
    /// X25519 pub (32) || Ed25519 pub (32) = 64 байта.
    pub fn public_bytes(&self) -> [u8; 64] {
        self.public().to_bytes()
    }

    /// X25519 Diffie-Hellman: общий secret с peer'ом по его X25519 public key.
    pub fn diffie_hellman(&self, peer_pub: &[u8; 32]) -> [u8; 32] {
        let peer = PublicKey::from(*peer_pub);
        self.enc_secret.diffie_hellman(&peer).to_bytes()
    }

    /// A-S4a: 32-байтовый seed Ed25519 ключа (для MLS BasicCredential
    /// signer'а). Zeroizing — зануляется по drop.
    pub fn sign_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sign_key.to_bytes())
    }

    /// Общий примитив: HKDF-expand 32 байт из Ed25519 sign-seed под заданным
    /// `info` (domain-separation). Единственная реализация — [`Self::mldsa_signing_key`]
    /// и [`Self::mlkem_derivation_seed`] отличаются только доменом.
    fn derive_seed32(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let sign_seed = self.sign_key_bytes();
        let mut seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &sign_seed[..])
            .expand(info, &mut seed[..])
            .expect("HKDF expand 32B всегда успешен");
        seed
    }

    /// WIRE-CRYPTO-2 S8: детерминированный ML-DSA-65 signing-key, деривованный
    /// из Ed25519 sign-seed через HKDF. Тот же seed уже запечатан at-rest и в
    /// мнемонике ⇒ PQ-ключ воссоздаётся без нового key-material (zero blast-
    /// radius по identity-at-rest/recovery/FFI). Ключ транзитный (живёт на
    /// время операции); feature `zeroize` ml-dsa даёт zero-on-drop seed'а.
    fn mldsa_signing_key(&self) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        let seed = self.derive_seed32(MLDSA_SEED_INFO);
        let xi = ml_dsa::Seed::try_from(&seed[..]).expect("seed ровно 32 байта");
        ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&xi)
    }

    /// WIRE-CRYPTO-2 S8: публичный ключ ML-DSA-65 (1952 байта). Объявляется
    /// в announce и аутентифицируется классической Ed25519-подписью announce'а.
    /// S8c: ВХОДИТ в destination_hash (см. [`PublicIdentity::hash`]) — адрес
    /// коммитит к PQ-ключу, подмена ML-DSA меняет адрес (hard cutover).
    pub fn mldsa_public_bytes(&self) -> [u8; ML_DSA_65_PUB_LEN] {
        **self.mldsa_public.get_or_init(|| {
            let enc = self
                .mldsa_signing_key()
                .expanded_key()
                .verifying_key()
                .encode();
            let mut out = Box::new([0u8; ML_DSA_65_PUB_LEN]);
            out.copy_from_slice(&enc[..]);
            out
        })
    }

    /// WIRE-CRYPTO-2 S8: detached ML-DSA-65 подпись (3309 байт) над `message`
    /// (deterministic — без RNG, воспроизводимо). Гибрид: рядом с Ed25519.
    pub fn mldsa_sign(&self, message: &[u8]) -> [u8; ML_DSA_65_SIG_LEN] {
        let sig = self
            .mldsa_signing_key()
            .expanded_key()
            .sign_deterministic(message, &[])
            .expect("ML-DSA sign_deterministic с пустым ctx не падает");
        let enc = sig.encode();
        let mut out = [0u8; ML_DSA_65_SIG_LEN];
        out.copy_from_slice(&enc[..]);
        out
    }

    /// PQ-BODY-1 P3-B.2: 32-байтный base-seed для деривации статического офлайн
    /// ML-KEM-1024 пре-ключа (`min-ratchet::pqxdh::derive_static_mlkem_from_seed`).
    /// Деривуется из того же Ed25519 sign-seed через HKDF с domain-sep
    /// [`MLKEM_SEED_INFO`] ⇒ пре-ключ воссоздаётся из recovery-мнемоники без
    /// нового key-material (зеркалит ML-DSA-путь). `min-identity` НЕ тянет
    /// `ml-kem` (иначе цикл `min-ratchet`↔`min-identity`) — keygen делает
    /// вызывающий из min-ratchet. Zeroizing — зануляется по drop.
    pub fn mlkem_derivation_seed(&self) -> Zeroizing<[u8; 32]> {
        self.derive_seed32(MLKEM_SEED_INFO)
    }
}

/// WIRE-CRYPTO-2 S8: проверить detached ML-DSA-65 подпись над `message` для
/// данного публичного ключа. Fail-closed: некорректная длина/кодировка ключа
/// или подписи ⇒ `false`. Pubkey приходит TOFU из announce (см.
/// [`PrivateIdentity::mldsa_public_bytes`]).
pub fn mldsa_verify(
    public_bytes: &[u8; ML_DSA_65_PUB_LEN],
    message: &[u8],
    signature: &[u8; ML_DSA_65_SIG_LEN],
) -> bool {
    let Ok(enc_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(&public_bytes[..])
    else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc_vk);
    let Ok(enc_sig) = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(&signature[..]) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// Публичная identity — то, что можно показывать другим участникам сети.
///
/// S8c dest_hash binding: `mldsa_public` несёт ML-DSA-65 pub (1952B), когда
/// он известен (своя identity или peer из verified announce). `hash()`
/// подмешивает его в адрес ⇒ подмена PQ-ключа меняет dest_hash. `None` —
/// identity, восстановленная из 64B core (link/group/MLS Ed25519-verify),
/// где адрес НЕ вычисляется; `hash()` такой identity = legacy core-hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    verifying_key: VerifyingKey,
    encryption_pub: PublicKey,
    mldsa_public: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
}

impl PublicIdentity {
    /// Создать из сырых 64 байт (X25519 pub || Ed25519 pub).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != CORE_PUBLIC_LEN {
            return Err(IdentityError::InvalidKeyLength {
                expected: CORE_PUBLIC_LEN,
                got: bytes.len(),
            });
        }
        let mut core = [0u8; CORE_PUBLIC_LEN];
        core.copy_from_slice(bytes);
        let (enc_arr, sig_arr) = split_core_public(&core);
        // `X25519-LOW-ORDER-UNCHECKED`: единственная воронка, через которую
        // чужой X25519-ключ попадает в тип. Отсекая вырожденную точку здесь,
        // получаем типовую гарантию для `min_crypto::pair_envelope::seal`, чья сигнатура
        // отказать не умеет.
        if x25519_pub_is_degenerate(&enc_arr) {
            return Err(IdentityError::DegenerateX25519);
        }
        let encryption_pub = PublicKey::from(enc_arr);

        let verifying_key = VerifyingKey::from_bytes(&sig_arr)?;

        Ok(Self {
            verifying_key,
            encryption_pub,
            mldsa_public: None,
        })
    }

    /// S8c: построить bound identity из 64B core (X25519 pub || Ed25519 pub)
    /// и ML-DSA-65 pub (1952B). `hash()` такой identity = binding-адрес.
    /// Использовать на адресных путях (verified announce, warm-up из persist).
    pub fn from_core_and_mldsa(
        core: &[u8; 64],
        mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    ) -> Result<Self, IdentityError> {
        let mut me = Self::from_bytes(&core[..])?;
        me.mldsa_public = Some(Box::new(*mldsa_public));
        Ok(me)
    }

    /// S8c: распарсить hybrid-байты (2016B = 64B core || 1952B ML-DSA pub).
    /// Симметрично [`PublicIdentity::hybrid_bytes`]; используется warm-up'ом
    /// path-table из `known_destinations.identity_pub`.
    pub fn from_hybrid_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != HYBRID_PUBLIC_LEN {
            return Err(IdentityError::InvalidKeyLength {
                expected: HYBRID_PUBLIC_LEN,
                got: bytes.len(),
            });
        }
        let mut core = [0u8; CORE_PUBLIC_LEN];
        core.copy_from_slice(&bytes[..CORE_PUBLIC_LEN]);
        let mut mldsa = [0u8; ML_DSA_65_PUB_LEN];
        mldsa.copy_from_slice(&bytes[CORE_PUBLIC_LEN..]);
        Self::from_core_and_mldsa(&core, &mldsa)
    }

    /// ANNOUNCE-A2: разобрать **persist-представление** — то, что лежит в
    /// `known_destinations.identity_pub`. Допустимы ровно две длины:
    ///
    /// - [`HYBRID_PUBLIC_LEN`] (2016) — PQ-ключ получен, identity bound,
    ///   `hash()` даёт адрес;
    /// - [`CORE_PUBLIC_LEN`] (64) — **PQ-ключ ещё не получен**. Такая identity
    ///   годится для всего classic-пути (X25519-шифрование, Ed25519-verify),
    ///   но её `hash()` — НЕ адрес (см. doc структуры), а `mldsa_public()` даёт
    ///   `None`, и это единственный признак «бандл ещё не подтянут».
    ///
    /// Нужна, потому что после слим-announce (A5) о пире сперва известны
    /// только core-ключи, и путь к нему обязан переживать рестарт до того, как
    /// PQ-бандл запрошен. Обратная операция — [`PublicIdentity::stored_bytes`].
    pub fn from_stored_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        match bytes.len() {
            HYBRID_PUBLIC_LEN => Self::from_hybrid_bytes(bytes),
            CORE_PUBLIC_LEN => Self::from_bytes(bytes),
            got => Err(IdentityError::InvalidStoredLength { got }),
        }
    }

    /// 64 байта: X25519 pub (32) || Ed25519 pub (32).
    pub fn to_bytes(&self) -> [u8; 64] {
        join_core_public(
            self.encryption_pub.as_bytes(),
            self.verifying_key.as_bytes(),
        )
    }

    /// S8c: 2016 байт = `to_bytes()` (64) || ML-DSA-65 pub (1952). Для persist
    /// bound identity в `known_destinations`. `None` для unbound identity
    /// (без ML-DSA pub) — её незачем сохранять как адресуемого peer'а.
    pub fn hybrid_bytes(&self) -> Option<Vec<u8>> {
        let m = self.mldsa_public.as_ref()?;
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_LEN);
        out.extend_from_slice(&self.to_bytes());
        out.extend_from_slice(&m[..]);
        Some(out)
    }

    /// ANNOUNCE-A2: persist-представление — [`HYBRID_PUBLIC_LEN`] байт для
    /// bound identity, [`CORE_PUBLIC_LEN`] для core-only. В отличие от
    /// [`PublicIdentity::hybrid_bytes`] не может вернуть `None`: core-only пир
    /// теперь сохраняем осознанно (путь к нему нужен до PQ-бандла).
    /// Обратная операция — [`PublicIdentity::from_stored_bytes`].
    pub fn stored_bytes(&self) -> Vec<u8> {
        self.hybrid_bytes()
            .unwrap_or_else(|| self.to_bytes().to_vec())
    }

    /// ANNOUNCE-A2: получен ли PQ-ключ этого пира. `false` ⇒ адрес по этой
    /// identity **не вычисляется** и Link-proof PQ-подпись проверять нечем —
    /// нужен запрос PQ-бандла (A3/A4).
    pub fn is_pq_bound(&self) -> bool {
        self.mldsa_public.is_some()
    }

    /// S8c: ML-DSA-65 pub этого peer'а, если identity bound (из announce/
    /// persist). Нужен для verify Link-proof PQ-подписи против ключа,
    /// закоммиченного dest_hash'ем. `None` для unbound (64B-core) identity.
    pub fn mldsa_public(&self) -> Option<&[u8; ML_DSA_65_PUB_LEN]> {
        self.mldsa_public.as_deref()
    }

    /// Сырые 32 байта X25519 публичного ключа.
    pub fn encryption_pub_bytes(&self) -> [u8; 32] {
        *self.encryption_pub.as_bytes()
    }

    /// A-S4a: сырые 32 байта Ed25519 публичного ключа. Совпадают со вторыми
    /// 32B `public_bytes()`; экспортируются отдельно для identity-binding'а
    /// MLS BasicCredential (`min-ratchet::Identity::from_min_identity`).
    pub fn sign_pub_bytes(&self) -> [u8; 32] {
        *self.verifying_key.as_bytes()
    }

    /// Identity hash. Bound (S8c): `SHA-256(X25519_pub || Ed25519_pub ||
    /// ML-DSA-65_pub)[:ADDRESS_LEN]` ⇒ адрес коммитит к PQ-ключу. Unbound
    /// (нет ML-DSA pub): `SHA-256(X25519_pub || Ed25519_pub)[:ADDRESS_LEN]` —
    /// **это НЕ адрес**, а хеш core-ключей той же ширины, и подставить его
    /// вместо адреса компилятор не помешает. Проверяй
    /// [`PublicIdentity::is_pq_bound`] прежде чем трактовать результат как
    /// адрес (ANNOUNCE-A2: core-only записи теперь штатны).
    pub fn hash(&self) -> [u8; ADDRESS_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(self.encryption_pub.as_bytes());
        hasher.update(self.verifying_key.as_bytes());
        if let Some(m) = &self.mldsa_public {
            hasher.update(&m[..]);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(&digest[..ADDRESS_LEN]);
        out
    }

    /// Identity hash в hex (48 символов) — для отображения и для display name destination.
    pub fn hex_hash(&self) -> String {
        hex::encode(self.hash())
    }

    /// Проверить подпись Ed25519 ключом identity.
    pub fn verify(&self, message: &[u8], signature_bytes: &[u8; 64]) -> bool {
        let Ok(sig) = Signature::from_slice(signature_bytes) else {
            return false;
        };
        self.verifying_key.verify_strict(message, &sig).is_ok()
    }
}

/// Тип destination. Поддерживаются SINGLE и GROUP (broadcast).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationType {
    Single,
    /// GROUP — broadcast-адрес каналов/групп. Адрес считается ИДЕНТИЧНО
    /// SINGLE; отличие лишь в шифровании payload'а симметричным PSK
    /// (`min-crypto::GroupSecret`), а не X25519. См. `group_input`.
    Group,
    // Plain, Link — реализуются на следующих Шагах.
}

/// Destination — адресуемый endpoint в сети Reticulum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    destination_type: DestinationType,
    /// Hash самой identity ([`ADDRESS_LEN`] байт).
    pub identity_hash: [u8; ADDRESS_LEN],
    /// Hash destination как такового ([`ADDRESS_LEN`] байт). Это адрес, на который шлются пакеты.
    pub hash: [u8; ADDRESS_LEN],
    /// Hash имени destination (10 байт, без identity hex) — попадает в announce-payload.
    pub name_hash: [u8; NAME_HASH_LEN],
    /// Полное display name: `app_name.identity_hex.aspect1.aspect2`.
    pub display_name: String,
}

impl Destination {
    /// SINGLE destination — однозначно адресуется к конкретной identity.
    ///
    /// Возвращает ошибку, если в `app_name` или любом aspect встречается точка —
    /// reference `python-rns` тоже это запрещает, и тихая разница ломает wire-compat.
    ///
    /// Аргументы:
    /// - `identity` — public-часть владельца destination.
    /// - `app_name` — имя приложения (например, `"min"` или `"lxmf"`).
    /// - `aspects` — уточнения иерархии (`["delivery"]`, `["v1", "chat"]` и т.д.). Может быть пустым.
    pub fn single_input(
        identity: &PublicIdentity,
        app_name: &str,
        aspects: &[&str],
    ) -> Result<Self, DestinationError> {
        if app_name.contains('.') {
            return Err(DestinationError::DotInAppName(app_name.to_string()));
        }
        for aspect in aspects {
            if aspect.contains('.') {
                return Err(DestinationError::DotInAspect((*aspect).to_string()));
            }
        }

        let identity_hash = identity.hash();
        let hashing_name = build_hashing_name(app_name, aspects);
        let display_name = build_display_name(app_name, &identity.hex_hash(), aspects);
        let name_hash = compute_name_hash(&hashing_name);
        let hash = compute_destination_hash_from_name_hash(&name_hash, &identity_hash);

        Ok(Self {
            destination_type: DestinationType::Single,
            identity_hash,
            hash,
            name_hash,
            display_name,
        })
    }

    /// GROUP destination — the broadcast address of a channel or group.
    ///
    /// The address is computed **exactly like SINGLE**: in the `python-rns`
    /// reference a GROUP IN destination is addressed by an ordinary identity
    /// (`Destination.hash`), and the symmetric secret plays no part in it. The
    /// secret lives apart (`min-crypto::GroupSecret`) and only keys the payload
    /// AEAD.
    ///
    /// It therefore reuses `single_input` with no hashing of its own; only the
    /// destination type changes.
    pub fn group_input(
        identity: &PublicIdentity,
        app_name: &str,
        aspects: &[&str],
    ) -> Result<Self, DestinationError> {
        let mut dest = Self::single_input(identity, app_name, aspects)?;
        dest.destination_type = DestinationType::Group;
        Ok(dest)
    }

    pub fn destination_type(&self) -> DestinationType {
        self.destination_type
    }

    pub fn hex_hash(&self) -> String {
        hex::encode(self.hash)
    }
}

/// Имя для хеширования destination — без identity hex.
/// Пример: app="min", aspects=["delivery", "v1"]  =>  "min.delivery.v1".
/// Учебный момент: пустые/whitespace aspects сейчас просто конкатенируются, мы НЕ panic'аем
/// и НЕ фильтруем — потому что это решение должен принять автор приложения, и менять
/// поведение позже легче, чем откатывать silent-фильтрацию из релизной wire-format.
fn build_hashing_name(app_name: &str, aspects: &[&str]) -> String {
    if aspects.is_empty() {
        app_name.to_string()
    } else {
        let mut s = String::with_capacity(
            app_name.len() + 1 + aspects.iter().map(|a| a.len() + 1).sum::<usize>(),
        );
        s.push_str(app_name);
        for aspect in aspects {
            s.push('.');
            s.push_str(aspect);
        }
        s
    }
}

/// Display name — для UI и логов. Включает hex-hash identity.
/// Пример: "min.5b1a…f0.delivery".
fn build_display_name(app_name: &str, identity_hex: &str, aspects: &[&str]) -> String {
    let mut s = String::new();
    s.push_str(app_name);
    s.push('.');
    s.push_str(identity_hex);
    for aspect in aspects {
        s.push('.');
        s.push_str(aspect);
    }
    s
}

/// `Identity.full_hash` — полный SHA-256 произвольных байт (32 байта).
///
/// Reference: `python-rns/RNS/Identity.py::full_hash` →
/// `RNS.Cryptography.sha256(data)`. Примитив нужен слою Resource
/// (`resource hash`, `expected_proof`, `get_map_hash`) поверх
/// произвольного потока, а не только ключей identity.
pub fn full_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// `full_hash(a ‖ b)` без промежуточного буфера — SHA-256 принимает
/// конкатенацию потоком.
///
/// Слой Resource считает все свои хеши над `payload ‖ random_hash` либо
/// `payload ‖ resource_hash`, и три его функции повторяли
/// «Vec::with_capacity → extend → extend → full_hash», аллоцируя полную
/// копию payload'а (до 1 МиБ) на каждый вызов.
pub fn full_hash_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

/// `Identity.truncated_hash` — усечённый SHA-256 (`full_hash[:16]`).
///
/// Reference: `python-rns/RNS/Identity.py::truncated_hash` →
/// `full_hash(data)[:TRUNCATED_HASHLENGTH//8]` (128/8 = 16).
pub fn truncated_hash(data: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&full_hash(data)[..TRUNCATED_HASH_LEN]);
    out
}

/// name_hash = `SHA-256(hashing_name)[:10]`. Используется как в destination hash, так и в announce payload.
fn compute_name_hash(hashing_name: &str) -> [u8; NAME_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(hashing_name.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; NAME_HASH_LEN];
    out.copy_from_slice(&digest[..NAME_HASH_LEN]);
    out
}

/// Destination hash = `SHA-256( name_hash || identity_hash )[:ADDRESS_LEN]`.
///
/// **Единственный источник этой деривации.** Её пересчитывают все, кто
/// проверяет адрес: `verify()` announce'а и проверка PQ-бандла
/// (`min-ratchet::pq_bundle`). Собственная копия у каждого потребителя —
/// прямой путь к тому, что они разойдутся молча (урок A1: одна величина
/// была объявлена в четырёх местах).
pub fn compute_destination_hash_from_name_hash(
    name_hash: &[u8; NAME_HASH_LEN],
    identity_hash: &[u8; ADDRESS_LEN],
) -> [u8; ADDRESS_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(name_hash);
    hasher.update(identity_hash);
    let digest = hasher.finalize();

    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(&digest[..ADDRESS_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_bytes() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        // 64B core roundtrip → unbound identity: те же core-ключи, но БЕЗ
        // ML-DSA pub ⇒ != bound pub_id и core-hash != binding-hash.
        let unbound = PublicIdentity::from_bytes(&pub_id.to_bytes()).expect("parse core");
        assert_eq!(unbound.to_bytes(), pub_id.to_bytes());
        assert!(unbound.mldsa_public().is_none());
        assert_ne!(unbound, pub_id);
        assert_ne!(unbound.hash(), pub_id.hash(), "core-hash != binding-hash");
    }

    #[test]
    fn core_public_split_and_join_follow_the_identity_layout() {
        let pub_id = PrivateIdentity::generate().public();
        let core = pub_id.to_bytes();
        let (x25519, ed25519) = split_core_public(&core);
        assert_eq!(x25519, pub_id.encryption_pub_bytes());
        assert_eq!(ed25519, pub_id.sign_pub_bytes());
        assert_eq!(join_core_public(&x25519, &ed25519), core);
    }

    /// S8c: hybrid-байты (2016B) восстанавливают bound identity байт-в-байт,
    /// binding-hash совпадает; адрес коммитит к ML-DSA pub.
    #[test]
    fn identity_hybrid_roundtrip_binds_mldsa() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let hybrid = pub_id.hybrid_bytes().expect("bound → Some");
        assert_eq!(hybrid.len(), 64 + ML_DSA_65_PUB_LEN);
        let parsed = PublicIdentity::from_hybrid_bytes(&hybrid).expect("parse hybrid");
        assert_eq!(parsed, pub_id);
        assert_eq!(parsed.hash(), pub_id.hash());
        assert_eq!(
            parsed.mldsa_public().expect("bound"),
            &priv_id.mldsa_public_bytes()
        );
        // binding-hash действительно зависит от ML-DSA pub: подменив ML-DSA
        // другой identity (тот же core), получаем другой адрес.
        let other_mldsa = PrivateIdentity::generate().mldsa_public_bytes();
        let core = pub_id.to_bytes();
        let spoofed =
            PublicIdentity::from_core_and_mldsa(&core, &other_mldsa).expect("spoof bound");
        assert_ne!(spoofed.hash(), pub_id.hash(), "подмена ML-DSA меняет адрес");
    }

    /// ANNOUNCE-A2: persist-представление читается обеими ширинами, и
    /// core-only честно сообщает, что PQ-ключа нет.
    #[test]
    fn stored_bytes_roundtrip_core_only_and_hybrid() {
        let priv_id = PrivateIdentity::generate();
        let bound = priv_id.public();
        let core_only = PublicIdentity::from_bytes(&bound.to_bytes()).expect("parse core");

        let bound_blob = bound.stored_bytes();
        assert_eq!(bound_blob.len(), HYBRID_PUBLIC_LEN);
        let parsed = PublicIdentity::from_stored_bytes(&bound_blob).expect("hybrid");
        assert_eq!(parsed, bound);
        assert!(parsed.is_pq_bound());

        let core_blob = core_only.stored_bytes();
        assert_eq!(core_blob.len(), CORE_PUBLIC_LEN);
        let parsed = PublicIdentity::from_stored_bytes(&core_blob).expect("core-only");
        assert_eq!(parsed, core_only);
        assert!(!parsed.is_pq_bound());
        // Core-ключи те же — шифровать и проверять подпись можно уже сейчас.
        assert_eq!(parsed.to_bytes(), bound.to_bytes());
        // …но адреса у неё нет: hash() core-only совпадает с core-хешем,
        // а не с адресом bound-identity.
        assert_ne!(parsed.hash(), bound.hash());
    }

    /// Любая иная длина persist-блоба — ошибка, а не «почти core».
    #[test]
    fn from_stored_bytes_rejects_other_lengths() {
        for len in [
            0usize,
            32,
            63,
            65,
            HYBRID_PUBLIC_LEN - 1,
            HYBRID_PUBLIC_LEN + 1,
        ] {
            let err = PublicIdentity::from_stored_bytes(&vec![0u8; len]).unwrap_err();
            assert!(
                matches!(err, IdentityError::InvalidStoredLength { got } if got == len),
                "len={len} → {err}"
            );
        }
    }

    #[test]
    fn identity_hash_is_address_wide_and_stable() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let h1 = pub_id.hash();
        let h2 = pub_id.hash();
        assert_eq!(h1.len(), ADDRESS_LEN);
        assert_eq!(h1, h2);
    }

    /// Ширины зафиксированы значениями: адрес — 24, RNS-truncated-hash — 16.
    /// Само их НЕРАВЕНСТВО проверяется на этапе компиляции
    /// ([`_ASSERT_ADDRESS_WIDER_THAN_TRUNCATED_HASH`]) — именно оно
    /// заставляет компилятор находить адресные сайты, и если константы
    /// сойдутся, сборка упадёт, а не тест.
    #[test]
    fn address_and_truncated_hash_widths_are_pinned() {
        assert_eq!(ADDRESS_LEN, 24);
        assert_eq!(TRUNCATED_HASH_LEN, 16);
        assert_eq!(truncated_hash(b"x").len(), TRUNCATED_HASH_LEN);
    }

    #[test]
    fn identity_signs_and_verifies() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let msg = b"hello reticulum";
        let sig = priv_id.sign(msg);
        assert!(pub_id.verify(msg, &sig));
        // tamper: should fail
        let mut bad = sig;
        bad[0] ^= 0x01;
        assert!(!pub_id.verify(msg, &bad));
    }

    #[test]
    fn destination_hash_is_deterministic() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        assert_eq!(d1.hash, d2.hash);
        assert_eq!(d1.identity_hash, pub_id.hash());
    }

    #[test]
    fn group_destination_address_equals_single() {
        // Якорь коррекции feasibility-дока (S-CH1, подтверждён golden vs
        // python-rns): GROUP-адрес ИДЕНТИЧЕН SINGLE; PSK ортогонален.
        // Если этот assert упадёт — кто-то reintroduce'нул неверную
        // identity_hash=SHA256(psk)-логику. Тип при этом = Group.
        let pub_id = PrivateIdentity::generate().public();
        let single = Destination::single_input(&pub_id, "min", &["channel"]).unwrap();
        let group = Destination::group_input(&pub_id, "min", &["channel"]).unwrap();
        assert_eq!(group.hash, single.hash, "GROUP-адрес обязан == SINGLE");
        assert_eq!(group.identity_hash, single.identity_hash);
        assert_eq!(group.name_hash, single.name_hash);
        assert_eq!(group.destination_type(), DestinationType::Group);
        assert_eq!(single.destination_type(), DestinationType::Single);
    }

    #[test]
    fn group_input_inherits_dot_validation() {
        let pub_id = PrivateIdentity::generate().public();
        assert!(matches!(
            Destination::group_input(&pub_id, "min.evil", &["c"]).unwrap_err(),
            DestinationError::DotInAppName(_)
        ));
        assert!(matches!(
            Destination::group_input(&pub_id, "min", &["a.b"]).unwrap_err(),
            DestinationError::DotInAspect(_)
        ));
    }

    #[test]
    fn destination_hashing_name_excludes_identity_hex() {
        // Учебный момент: hashing name НЕ должно содержать identity hex —
        // оно идёт в hash отдельным бинарным аргументом. Этот тест защищает
        // от регрессии, где кто-нибудь подмешает hex в hashing_name.
        let name_no_aspects = build_hashing_name("min", &[]);
        assert_eq!(name_no_aspects, "min");
        let name_with = build_hashing_name("min", &["delivery", "v1"]);
        assert_eq!(name_with, "min.delivery.v1");
    }

    #[test]
    fn destination_display_name_contains_identity_hex() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let dest = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        assert!(dest.display_name.starts_with("min."));
        assert!(dest.display_name.ends_with(".chat"));
        assert!(dest.display_name.contains(&pub_id.hex_hash()));
    }

    #[test]
    fn different_app_names_produce_different_destinations() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "lxmf", &["chat"]).unwrap();
        assert_ne!(d1.hash, d2.hash);
    }

    #[test]
    fn different_aspects_produce_different_destinations() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "min", &["delivery"]).unwrap();
        assert_ne!(d1.hash, d2.hash);
    }

    #[test]
    fn app_name_with_dot_is_rejected() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let err = Destination::single_input(&pub_id, "min.evil", &["chat"]).unwrap_err();
        assert!(matches!(err, DestinationError::DotInAppName(_)));
    }

    #[test]
    fn aspect_with_dot_is_rejected() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let err = Destination::single_input(&pub_id, "min", &["chat.v1"]).unwrap_err();
        assert!(matches!(err, DestinationError::DotInAspect(_)));
    }

    /// S8: ML-DSA-65 ключ детерминирован из sign-seed (один seed ⇒ один
    /// pubkey), sign/verify round-trip проходит, длины wire-точные.
    #[test]
    fn mldsa_deterministic_and_roundtrip() {
        let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let pk = id.mldsa_public_bytes();
        assert_eq!(pk.len(), ML_DSA_65_PUB_LEN);
        assert_eq!(
            pk,
            id_same.mldsa_public_bytes(),
            "тот же seed ⇒ тот же ML-DSA pubkey"
        );
        let msg = b"announce signed bytes";
        let sig = id.mldsa_sign(msg);
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert!(mldsa_verify(&pk, msg, &sig), "round-trip verify");
    }

    /// S8: fail-closed — tamper сообщения/подписи и чужой ключ отвергаются.
    #[test]
    fn mldsa_tamper_and_wrong_key_rejected() {
        let id = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
        let other = PrivateIdentity::from_seeds([3u8; 32], [4u8; 32]);
        let msg = b"hello pq world";
        let pk = id.mldsa_public_bytes();
        let mut sig = id.mldsa_sign(msg);
        assert!(mldsa_verify(&pk, msg, &sig));
        assert!(!mldsa_verify(&pk, b"hello pq w0rld", &sig), "tamper msg");
        assert!(
            !mldsa_verify(&other.mldsa_public_bytes(), msg, &sig),
            "чужой ключ"
        );
        sig[10] ^= 0xFF;
        assert!(!mldsa_verify(&pk, msg, &sig), "tamper sig");
    }

    /// P3-B.2: ML-KEM base-seed детерминирован из identity (тот же identity ⇒
    /// тот же seed), различается между identity, и доменно отделён от ML-DSA
    /// seed того же identity.
    #[test]
    fn mlkem_derivation_seed_deterministic_and_domain_separated() {
        let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let other = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
        let seed = id.mlkem_derivation_seed();
        assert_eq!(seed.len(), 32);
        assert_eq!(
            *seed,
            *id_same.mlkem_derivation_seed(),
            "тот же identity ⇒ тот же ML-KEM seed"
        );
        assert_ne!(
            *seed,
            *other.mlkem_derivation_seed(),
            "разные identity ⇒ разные seed"
        );
        // Доменная развязка: ML-KEM seed ≠ HKDF(sign_seed, MLDSA_SEED_INFO).
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &id.sign_key_bytes()[..])
            .expand(MLDSA_SEED_INFO, &mut mldsa_seed[..])
            .unwrap();
        assert_ne!(*seed, *mldsa_seed, "ML-KEM домен ≠ ML-DSA домен");
    }

    // ── `X25519-LOW-ORDER-UNCHECKED` ────────────────────────────────────────

    /// Канонические малопорядковые точки Curve25519 (порядки 1, 2, 4 и 8) —
    /// тот же набор, что чёрный список libsodium. Здесь они ВХОД теста, а не
    /// реализация: код проверяет выход DH, поэтому список не обязан быть
    /// полным, чтобы проверка работала.
    const LOW_ORDER_POINTS: [[u8; 32]; 4] = [
        // порядок 1 — нейтральный элемент
        [0u8; 32],
        // порядок 2
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        // порядок 8
        hex_point(b"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        // порядок 8 (вторая)
        hex_point(b"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ];

    /// const-hex: литерал точки читается глазами против опубликованного
    /// значения, а не собирается из десятичных байт.
    const fn hex_point(hex: &[u8; 64]) -> [u8; 32] {
        const fn nib(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => panic!("не hex"),
            }
        }
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]);
            i += 1;
        }
        out
    }

    #[test]
    fn low_order_points_collapse_the_shared_secret_to_zero() {
        // Механизм, ради которого стоит проверка: с такой точкой ЛЮБОЙ секрет
        // даёт один и тот же нулевой «общий секрет».
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let mut checked = 0usize;
        for point in LOW_ORDER_POINTS {
            assert_eq!(
                a.diffie_hellman(&point),
                [0u8; 32],
                "малопорядковая точка обязана дать нулевой secret"
            );
            assert_eq!(a.diffie_hellman(&point), b.diffie_hellman(&point));
            assert!(x25519_pub_is_degenerate(&point));
            checked += 1;
        }
        assert_eq!(checked, LOW_ORDER_POINTS.len(), "рассмотрено точек");
    }

    #[test]
    fn honest_key_is_contributory_and_not_degenerate() {
        // Контрольная рука: без неё «всё вырождено» неотличимо от «проверка
        // работает».
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let b_pub = b.public().encryption_pub_bytes();
        assert!(!x25519_pub_is_degenerate(&b_pub));
        let shared = a.diffie_hellman(&b_pub);
        assert!(x25519_shared_is_contributory(&shared));
        assert_ne!(shared, [0u8; 32]);
    }

    #[test]
    fn from_bytes_rejects_a_degenerate_x25519_half() {
        // Воронка типа: вырожденный получатель до `min_crypto::pair_envelope::seal` не
        // доходит, потому что `PublicIdentity` с ним не собирается.
        let good = PrivateIdentity::generate().public();
        let mut rejected = 0usize;
        for point in LOW_ORDER_POINTS {
            let mut raw = good.to_bytes();
            raw[..32].copy_from_slice(&point);
            match PublicIdentity::from_bytes(&raw) {
                Err(IdentityError::DegenerateX25519) => rejected += 1,
                other => panic!("ожидался DegenerateX25519, получено {other:?}"),
            }
        }
        assert_eq!(rejected, LOW_ORDER_POINTS.len(), "отвергнуто точек");
        // Контроль: честные байты той же формы принимаются.
        assert!(PublicIdentity::from_bytes(&good.to_bytes()).is_ok());
    }

    #[test]
    fn hybrid_and_stored_parsers_inherit_the_same_gate() {
        // `from_hybrid_bytes` / `from_stored_bytes` ходят через `from_bytes`,
        // и проверка обязана быть одна на все три входа.
        let good = PrivateIdentity::generate().public();
        let hybrid = good.hybrid_bytes().expect("своя identity — hybrid");
        let mut bad = hybrid.clone();
        bad[..32].copy_from_slice(&LOW_ORDER_POINTS[2]);
        assert!(matches!(
            PublicIdentity::from_hybrid_bytes(&bad),
            Err(IdentityError::DegenerateX25519)
        ));
        assert!(matches!(
            PublicIdentity::from_stored_bytes(&bad),
            Err(IdentityError::DegenerateX25519)
        ));
        assert!(PublicIdentity::from_hybrid_bytes(&hybrid).is_ok());
        assert!(PublicIdentity::from_stored_bytes(&hybrid).is_ok());
    }
}
