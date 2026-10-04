// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3: PQ-бандл — тяжёлый ключевой материал личности, доставляемый
//! адресно и по запросу вместо того, чтобы гонять его широковещанием.
//!
//! Сегодня announce несёт ML-DSA-65 pubkey (1952 Б), ML-DSA-подпись (3309 Б) и
//! статический ML-KEM-1024 пре-ключ (1568 Б) — 97% пакета в 7008 Б, то есть
//! 39 BLE-фрагментов, из которых достаточно потерять один. Этот материал нужен
//! РОВНО одному узлу и РОВНО один раз за жизнь контакта. Бандл вынимает его из
//! broadcast'а: визитка остаётся однофрагментной (A5), а PQ-ключи едут по
//! установленному Link'у через `min-resource` (чанки + ARQ).
//!
//! ## Wire-формат
//!
//! ```text
//! prefix (1)             = 0xC1
//! ver (1)                = 1
//! mldsa_public (1952)
//! mlkem_prekey (1568)
//! name_hash (10)
//! freshness (10)         = random bytes, or the asker's challenge when the
//!                          owner answers about itself (TASK-170 §3.0)
//! signature (64)         = Ed25519(bundle_signed)
//! mldsa_signature (3309) = ML-DSA-65(bundle_signed)
//! ```
//! где `bundle_signed = ver ‖ destination_hash ‖ mldsa_public ‖ mlkem_prekey ‖
//! name_hash ‖ freshness`.
//!
//! `destination_hash` подписывается, но НЕ передаётся: проверяющий обязан
//! назвать адрес, который он проверяет. Бандл, снятый с чужого обмена, к
//! другому адресу не подойдёт, и API не даёт «принять бандл вообще» — только
//! «принять бандл ДЛЯ вот этого адреса».
//!
//! `ver` входит в подписанный материал: иначе будущую версию можно было бы
//! склеить с подписью от старой.
//!
//! ## Почему это безопасно: адрес коммитит к PQ-ключу (S8c)
//!
//! `identity_hash = SHA-256(X25519_pub ‖ Ed25519_pub ‖ ML-DSA_pub)[:ADDRESS_LEN]`,
//! `destination_hash = SHA-256(name_hash ‖ identity_hash)[:ADDRESS_LEN]`.
//! Значит **сам адрес и есть аутентификация ML-DSA-ключа**: подставить чужой
//! `mldsa_public` и сохранить адрес нельзя, даже сломав Ed25519 — пересчёт
//! разойдётся. Поэтому [`PqBundlePartB::verify`] сначала пересчитывает адрес, и
//! только потом проверяет подписи.
//!
//! Подписи здесь не для ML-DSA-ключа, а для **пре-ключа**: `mlkem_prekey` в
//! адрес не входит, и его подлинность держит тот же AND-gate (Ed25519 И
//! ML-DSA), что и в announce. Стойкость пре-ключа не меняется — он просто
//! переезжает с broadcast-пути на адресный.
//!
//! `name_hash` лежит в бандле намеренно. Проверяющий знает адрес пира, но не
//! знает, из какого `name_hash` тот собран (path-table хранит адрес, не имя),
//! а без `name_hash` уравнение адреса не замыкается. Доверять присланному
//! значению не нужно: оно проверяется тем же равенством — подставить чужое
//! значит не сойтись с адресом.

use min_identity::{
    compute_destination_hash_from_name_hash, mldsa_verify, Destination, PrivateIdentity,
    PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN,
    NAME_HASH_LEN,
};
use thiserror::Error;

use crate::pqxdh::MLKEM1024_EK_LEN;
use crate::prekey_rotation::PrekeyPublic;

/// Префикс ЗАПРОСА бандла (A3b). Отличается и от ответа (`0xC1`), и от
/// офлайн-конверта (`0xC0`): запрос едет отдельным Link-контекстом
/// (`min_packet::CONTEXT_PQ_BUNDLE_REQ`), а ответ — Resource'ом, и обе
/// стороны должны различаться по ЯВНОМУ тегу, а не по длине.
pub const PQ_BUNDLE_REQUEST_PREFIX: u8 = 0xC2;

/// Length of the freshness field: random bytes, or the asker's challenge when
/// the owner answers about itself (TASK-170 §3.0). Same width as an
/// announce's `random_hash` (`min_packet::announce::RANDOM_HASH_LEN`).
pub const FRESHNESS_LEN: usize = 10;

/// Длина Ed25519-подписи.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqBundleError {
    #[error("PQ-бандл: неверная длина запроса (получено {got})")]
    BadLength { got: usize },
    #[error("PQ-бандл: неверный префикс {got:#04x}")]
    BadPrefix { got: u8 },
    #[error("PQ-бандл: неподдерживаемая версия {got} (поддерживается {PQ_BUNDLE_SPLIT_VER})")]
    UnsupportedVersion { got: u8 },
    /// The request has its own version (TASK-170 §3.0 S1): a request of
    /// another version carries no challenge and is refused by name.
    #[error(
        "PQ-бандл: неподдерживаемая версия запроса {got} (поддерживается {PQ_BUNDLE_REQUEST_VER})"
    )]
    UnsupportedRequestVersion { got: u8 },
    /// Пересчитанный из бандла адрес не совпал с запрошенным. **Основной
    /// отказ**: именно он ловит подмену ML-DSA-ключа, подстановку чужого
    /// `name_hash` и переигрывание бандла на другой адрес.
    #[error("PQ-бандл: пересчитанный destination_hash не совпал с запрошенным")]
    AddressMismatch,
    #[error("PQ-бандл: core-ключи пира невалидны")]
    InvalidPublicKey,
    #[error("PQ-бандл: Ed25519-подпись невалидна")]
    BadSignature,
    #[error("PQ-бандл: ML-DSA-65 подпись невалидна (AND-gate)")]
    BadMldsaSignature,
    /// S4: длина части А. Отдельно от [`PqBundleError::BadLength`] намеренно —
    /// «пришёл монолит вместо части» должно читаться в логе, а не выглядеть
    /// как битый байт.
    #[error(
        "PQ-бандл, часть А: неверная длина (ожидалось {PQ_BUNDLE_PART_A_WIRE_LEN}, получено {got})"
    )]
    BadPartALength { got: usize },
    #[error(
        "PQ-бандл, часть Б: неверная длина (ожидалось {PQ_BUNDLE_PART_B_WIRE_LEN}, получено {got})"
    )]
    BadPartBLength { got: usize },
    /// `PREKEY-ROTATION` S2: part B has its own version since the rotating SPK
    /// went on the wire (hard cutover `ver=2 -> 3`); part A and the request
    /// stay at [`PQ_BUNDLE_SPLIT_VER`], so one shared variant would name the
    /// wrong expected value for one of them.
    #[error("PQ bundle, part B: unsupported version {got} (supported {PQ_BUNDLE_PART_B_VER})")]
    UnsupportedPartBVersion { got: u8 },
    /// TASK-170 §3.0: length of a cache answer; both parts have fixed sizes.
    #[error(
        "PQ bundle, cache answer: bad length (expected {PQ_BUNDLE_CACHED_WIRE_LEN}, got {got})"
    )]
    BadCachedLength { got: usize },
    #[error("PQ-бандл: неизвестный код запрашиваемой части {got:#04x}")]
    UnknownWant { got: u8 },
    /// S4: часть Б пришла для пира, у которого ещё нет ML-DSA-ключа. Проверять
    /// подпись нечем — сперва часть А.
    #[error("PQ-бандл, часть Б: пир ещё не привязан (нет ML-DSA-ключа) — сперва часть А")]
    PeerNotBound,
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─────────── SIM-FIND-13 S4: бандл делится на «проверить» и «пре-ключ» ───────────
//
// Замер S3 (`min-sim/scenarios/ble_sparse.toml`): в плотной сцене две трети всего
// радио — парты этого бандла, а рука без первых контактов даёт доставку 0.287
// против 0.080 с ними. Делить его по назначению можно потому, что потребители
// у половин РАЗНЫЕ и это проверено по коду, а не выведено:
//
// - `is_pq_bound()` = `mldsa_public.is_some()` и только; пре-ключ в это условие
//   не входит и лежит отдельной колонкой `known_destinations.mlkem_prekey`;
// - онлайновый handshake несёт ML-KEM-материал в самих LR/LP (`pq_link.rs`), от
//   бандла ему нужен ровно `mldsa_public`;
// - единственный потребитель ХРАНИМОГО пре-ключа — офлайновый путь P3-C.2.
//
// **Порядок доставки задан этим, а не удобством.** Часть Б нужна ровно тогда,
// когда адресат УЖЕ недостижим, а тянуть её можно только у ПРИСУТСТВУЮЩЕГО
// пира — значит «Б по требованию» неисполнимо by construction, и правило
// звучит «А сразу, Б в фоне, пока пир ещё здесь» (решение автора 2026-07-31).
//
// ```text
// часть А:  prefix (1) = 0xC3 ‖ ver (1) = 2 ‖ mldsa_public (1952) ‖ name_hash (10)
// часть Б:  prefix (1) = 0xC4 ‖ ver (1) = 3 ‖ name_hash (10) ‖ freshness (10)
//                              ‖ valid_until (8, BE unix-s) ‖ spk_x25519 (32)
//                              ‖ spk_mlkem_ek (1568) ‖ signature (64) ‖ mldsa_signature (3309)
// ```
//
// PREKEY-ROTATION S2: part B carries the
// CURRENT signed prekey of a rotating store (`crate::prekey_rotation`), both
// halves, plus the moment it retires. `ver=2` (one static, seed-derived ML-KEM
// key) is refused — hard cutover, no grandfathering.
//
// `name_hash` есть в ОБЕИХ частях, и это осознанные 10 байт: он входит в
// подписанный материал, а хранить его нам негде (в `known_destinations` лежат
// адрес и identity, имени там нет). Без дубля часть Б, приехавшая после
// рестарта, стала бы непроверяемой — дефект найден при планировании проводки,
// до кода узла.
//
// Части различаются ЯВНЫМ префиксом, а не длиной: длина — свойство ключей, и
// при смене параметров PQ она перестанет различать (тот же довод, по которому
// запрос `0xC2` отделён от ответа `0xC1`).
//
// **Подписей у части А нет и не должно быть** — её аутентифицирует уравнение
// адреса (S8c). Часть Б подписана тем же AND-gate'ом, что и монолит, и её
// подпись коммитит к `mldsa_public` и `name_hash` ИЗ ЧАСТИ А ⇒ переиграть Б на
// другую личность нельзя, а проверить Б, не имея проверенной А, нельзя по
// сигнатуре типа: [`PqBundlePartB::verify`] требует `&PqBundlePartA`.

/// Версия разделённого бандла. Входит в подписанный материал части Б, поэтому
/// подпись монолита (`ver = 1`) частью Б не является.
pub const PQ_BUNDLE_SPLIT_VER: u8 = 2;

/// Префикс части А «проверить».
pub const PQ_BUNDLE_PART_A_PREFIX: u8 = 0xC3;

/// Префикс части Б «пре-ключ для офлайна».
pub const PQ_BUNDLE_PART_B_PREFIX: u8 = 0xC4;

/// 1964 Б — то, что едет при ПЕРВОМ контакте (было 6915).
pub const PQ_BUNDLE_PART_A_WIRE_LEN: usize = 1 + 1 + ML_DSA_65_PUB_LEN + NAME_HASH_LEN;

/// `PREKEY-ROTATION` S2: part B version. Separate from [`PQ_BUNDLE_SPLIT_VER`]
/// because only part B changed; it is the first byte of the signed material,
/// so a `ver=2` signature cannot be glued onto the `ver=3` layout.
pub const PQ_BUNDLE_PART_B_VER: u8 = 3;

/// `valid_until`: big-endian unix seconds at which the SPK stops being current.
pub const VALID_UNTIL_LEN: usize = 8;

/// The X25519 half of the SPK (the slot's own key, not the identity's).
pub const SPK_X25519_LEN: usize = 32;

/// 5003 Б — то, что едет в фоне, пока пир ещё на связи.
pub const PQ_BUNDLE_PART_B_WIRE_LEN: usize = 1
    + 1
    + NAME_HASH_LEN
    + FRESHNESS_LEN
    + VALID_UNTIL_LEN
    + SPK_X25519_LEN
    + MLKEM1024_EK_LEN
    + SIGNATURE_LEN
    + ML_DSA_65_SIG_LEN;

/// Какую часть просит запрос. На проводе — один байт; кодируется явно, потому
/// что «выведи из контекста» здесь означало бы «угадай по тому, что у тебя уже
/// есть», а у отвечающего этого знания нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqBundleWant {
    /// Часть А — ML-DSA-ключ, которым адрес становится проверяемым.
    Verify,
    /// Часть Б — статический ML-KEM пре-ключ для офлайн-пути.
    Prekey,
    /// TASK-170 §3.0: both parts plus the core key, answered by anyone who
    /// holds the bundle ([`PqBundleCached`]), the owner included.
    Cached,
}

impl PqBundleWant {
    const WIRE_VERIFY: u8 = 0x01;
    const WIRE_PREKEY: u8 = 0x02;
    const WIRE_CACHED: u8 = 0x03;

    pub fn to_wire(self) -> u8 {
        match self {
            Self::Verify => Self::WIRE_VERIFY,
            Self::Prekey => Self::WIRE_PREKEY,
            Self::Cached => Self::WIRE_CACHED,
        }
    }

    pub fn from_wire(byte: u8) -> Result<Self, PqBundleError> {
        match byte {
            Self::WIRE_VERIFY => Ok(Self::Verify),
            Self::WIRE_PREKEY => Ok(Self::Prekey),
            Self::WIRE_CACHED => Ok(Self::Cached),
            got => Err(PqBundleError::UnknownWant { got }),
        }
    }
}

/// Version of the bundle REQUEST, separate from the answer's
/// [`PQ_BUNDLE_SPLIT_VER`] (TASK-170 §3.0 S1). 3 — the request carries the
/// asker's challenge.
pub const PQ_BUNDLE_REQUEST_VER: u8 = 3;

/// Length of a split bundle request:
/// `prefix ‖ ver ‖ want ‖ destination_hash ‖ challenge`.
pub const PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN: usize = 1 + 1 + 1 + ADDRESS_LEN + FRESHNESS_LEN;

/// A decoded bundle request. `challenge` is fixed for the whole pull; the
/// owner answering about itself puts it into part B's `freshness`, which is
/// what lets the asker accept that part B past the forward-only rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqBundleRequest {
    pub wanted: [u8; ADDRESS_LEN],
    pub want: PqBundleWant,
    pub challenge: [u8; FRESHNESS_LEN],
}

/// Часть А: ML-DSA-ключ личности и её `name_hash`. Самопроверяема против
/// адреса, подписей не несёт.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundlePartA {
    pub mldsa_public: [u8; ML_DSA_65_PUB_LEN],
    pub name_hash: [u8; NAME_HASH_LEN],
}

impl std::fmt::Debug for PqBundlePartA {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundlePartA")
            .field("name_hash", &hex_short(&self.name_hash))
            .field("mldsa_public[..4]", &hex_short(&self.mldsa_public[..4]))
            .finish_non_exhaustive()
    }
}

impl PqBundlePartA {
    pub fn build(me: &PrivateIdentity, my_dest: &Destination) -> Self {
        Self {
            mldsa_public: me.mldsa_public_bytes(),
            name_hash: my_dest.name_hash,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_PART_A_WIRE_LEN);
        out.push(PQ_BUNDLE_PART_A_PREFIX);
        out.push(PQ_BUNDLE_SPLIT_VER);
        out.extend_from_slice(&self.mldsa_public);
        out.extend_from_slice(&self.name_hash);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_PART_A_WIRE_LEN {
            return Err(PqBundleError::BadPartALength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_PART_A_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        if bytes[1] != PQ_BUNDLE_SPLIT_VER {
            return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
        }
        let mut mldsa_public = [0u8; ML_DSA_65_PUB_LEN];
        mldsa_public.copy_from_slice(&bytes[2..2 + ML_DSA_65_PUB_LEN]);
        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(&bytes[2 + ML_DSA_65_PUB_LEN..]);
        Ok(Self {
            mldsa_public,
            name_hash,
        })
    }

    /// Проверить против адреса, для которого часть запрашивалась. Проверка та
    /// же, что первая в [`PqBundlePartB::verify`], и она же единственная нужная:
    /// подставить чужой `mldsa_public` и сохранить адрес нельзя даже сломав
    /// Ed25519.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        core: &PublicIdentity,
    ) -> Result<PublicIdentity, PqBundleError> {
        let bound = PublicIdentity::from_core_and_mldsa(&core.to_bytes(), &self.mldsa_public)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }
        Ok(bound)
    }
}

/// Часть Б: текущий SPK (обе половины) под тем же AND-gate'ом, что и монолит.
///
/// `name_hash` дублируется здесь намеренно, и это не забытая нормализация.
/// Подписанный материал включает `name_hash`, а хранить его нам негде: в
/// `known_destinations` лежит адрес и identity, имени там нет. Без этих 10 байт
/// часть Б, приехавшая ПОСЛЕ рестарта (или просто позже, чем часть А), стала бы
/// непроверяемой, и пришлось бы заново тянуть уже полученные 1964 Б.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundlePartB {
    pub name_hash: [u8; NAME_HASH_LEN],
    pub freshness: [u8; FRESHNESS_LEN],
    /// Unix seconds at which the SPK retires (`issued_at + T`).
    pub valid_until: u64,
    pub spk_x25519: [u8; SPK_X25519_LEN],
    pub spk_mlkem_ek: [u8; MLKEM1024_EK_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
}

impl std::fmt::Debug for PqBundlePartB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundlePartB")
            .field("freshness", &hex_short(&self.freshness))
            .field("valid_until", &self.valid_until)
            .field("spk_mlkem_ek[..4]", &hex_short(&self.spk_mlkem_ek[..4]))
            .finish_non_exhaustive()
    }
}

/// What a verified part B yields: the peer's signed prekey, both halves and
/// the moment it retires. The epoch number is not on the wire (plan §4 layout);
/// `valid_until` orders a peer's keys.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedPrekey {
    pub valid_until: u64,
    pub x25519_pub: [u8; SPK_X25519_LEN],
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl std::fmt::Debug for SignedPrekey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedPrekey")
            .field("valid_until", &self.valid_until)
            .field("mlkem_ek[..4]", &hex_short(&self.mlkem_ek[..4]))
            .finish_non_exhaustive()
    }
}

impl PqBundlePartB {
    /// `freshness` даёт вызывающий — крейт остаётся без часов и без RNG, как и
    /// [`PqBundlePartA::build`]. `spk` is the CURRENT public half of the local
    /// rotating store ([`crate::prekey_rotation::OfflinePrekeyStore::current`]).
    pub fn build(
        me: &PrivateIdentity,
        my_dest: &Destination,
        spk: &PrekeyPublic,
        freshness: [u8; FRESHNESS_LEN],
    ) -> Self {
        let signed = build_part_b_signed_data(
            PQ_BUNDLE_PART_B_VER,
            &my_dest.hash,
            &me.mldsa_public_bytes(),
            &my_dest.name_hash,
            &freshness,
            spk.valid_until,
            &spk.x25519_pub,
            &spk.mlkem_ek,
        );
        Self {
            name_hash: my_dest.name_hash,
            freshness,
            valid_until: spk.valid_until,
            spk_x25519: spk.x25519_pub,
            spk_mlkem_ek: spk.mlkem_ek,
            signature: me.sign(&signed),
            mldsa_signature: me.mldsa_sign(&signed),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_PART_B_WIRE_LEN);
        out.push(PQ_BUNDLE_PART_B_PREFIX);
        out.push(PQ_BUNDLE_PART_B_VER);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.freshness);
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.extend_from_slice(&self.spk_x25519);
        out.extend_from_slice(&self.spk_mlkem_ek);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.mldsa_signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_PART_B_WIRE_LEN {
            return Err(PqBundleError::BadPartBLength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_PART_B_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        if bytes[1] != PQ_BUNDLE_PART_B_VER {
            return Err(PqBundleError::UnsupportedPartBVersion { got: bytes[1] });
        }
        let mut cursor = 2;
        let mut take = |n: usize| {
            let s = &bytes[cursor..cursor + n];
            cursor += n;
            s
        };
        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(take(NAME_HASH_LEN));
        let mut freshness = [0u8; FRESHNESS_LEN];
        freshness.copy_from_slice(take(FRESHNESS_LEN));
        let mut valid_until = [0u8; VALID_UNTIL_LEN];
        valid_until.copy_from_slice(take(VALID_UNTIL_LEN));
        let mut spk_x25519 = [0u8; SPK_X25519_LEN];
        spk_x25519.copy_from_slice(take(SPK_X25519_LEN));
        let mut spk_mlkem_ek = [0u8; MLKEM1024_EK_LEN];
        spk_mlkem_ek.copy_from_slice(take(MLKEM1024_EK_LEN));
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(take(SIGNATURE_LEN));
        let mut mldsa_signature = [0u8; ML_DSA_65_SIG_LEN];
        mldsa_signature.copy_from_slice(take(ML_DSA_65_SIG_LEN));
        Ok(Self {
            name_hash,
            freshness,
            valid_until: u64::from_be_bytes(valid_until),
            spk_x25519,
            spk_mlkem_ek,
            signature,
            mldsa_signature,
        })
    }

    /// Проверить пре-ключ. Принимает **bound** identity пира — ту, что уже
    /// получилась из части А и лежит в `known_destinations`.
    ///
    /// «Только после А» тут не соглашение, а тип: у core-only identity нет
    /// ML-DSA-ключа, проверять подпись нечем, и это отдельный отказ
    /// [`PqBundleError::PeerNotBound`], а не «плохая подпись».
    ///
    /// Уравнение адреса пересчитывается здесь ЗАНОВО, из присланного
    /// `name_hash` и хранимого ML-DSA-ключа: пришедшее имя не доверяется — не
    /// сойдётся с адресом, значит часть Б не от этого пира.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        bound: &PublicIdentity,
    ) -> Result<SignedPrekey, PqBundleError> {
        let mldsa_public = *bound.mldsa_public().ok_or(PqBundleError::PeerNotBound)?;

        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }

        let signed = build_part_b_signed_data(
            PQ_BUNDLE_PART_B_VER,
            expected_dest_hash,
            &mldsa_public,
            &self.name_hash,
            &self.freshness,
            self.valid_until,
            &self.spk_x25519,
            &self.spk_mlkem_ek,
        );
        if !bound.verify(&signed, &self.signature) {
            return Err(PqBundleError::BadSignature);
        }
        if !mldsa_verify(&mldsa_public, &signed, &self.mldsa_signature) {
            return Err(PqBundleError::BadMldsaSignature);
        }
        Ok(SignedPrekey {
            valid_until: self.valid_until,
            x25519_pub: self.spk_x25519,
            mlkem_ek: self.spk_mlkem_ek,
        })
    }
}

/// TASK-170 §3.0: prefix of a cache answer (`want = Cached`).
pub const PQ_BUNDLE_CACHED_PREFIX: u8 = 0xC9;

/// Width of the `len_a` field of a cache answer.
const CACHED_LEN_A_LEN: usize = 2;

/// 7034 B: `prefix ‖ core_pub ‖ len_a ‖ part_a ‖ part_b`.
pub const PQ_BUNDLE_CACHED_WIRE_LEN: usize =
    1 + CORE_PUBLIC_LEN + CACHED_LEN_A_LEN + PQ_BUNDLE_PART_A_WIRE_LEN + PQ_BUNDLE_PART_B_WIRE_LEN;

/// A whole bundle as a cache hands it out (plan `pq-pair-envelope.md` §3.0):
///
/// ```text
/// 0xC9 ‖ core_pub (64) ‖ len_a (2, BE) ‖ part_a ‖ part_b
/// ```
///
/// Self-verifying, so the node that serves it needs no trust: part A closes
/// the address equation over `core_pub`, part B is signed by the identity
/// part A binds. The core key rides along because the asker may never have
/// heard the owner's announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqBundleCached {
    pub core_pub: [u8; CORE_PUBLIC_LEN],
    pub part_a: PqBundlePartA,
    pub part_b: PqBundlePartB,
}

impl PqBundleCached {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_CACHED_WIRE_LEN);
        out.push(PQ_BUNDLE_CACHED_PREFIX);
        out.extend_from_slice(&self.core_pub);
        out.extend_from_slice(&(PQ_BUNDLE_PART_A_WIRE_LEN as u16).to_be_bytes());
        out.extend_from_slice(&self.part_a.to_bytes());
        out.extend_from_slice(&self.part_b.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_CACHED_WIRE_LEN {
            return Err(PqBundleError::BadCachedLength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_CACHED_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        let (core, rest) = bytes[1..].split_at(CORE_PUBLIC_LEN);
        let (len_a, parts) = rest.split_at(CACHED_LEN_A_LEN);
        let len_a = usize::from(u16::from_be_bytes([len_a[0], len_a[1]]));
        if len_a != PQ_BUNDLE_PART_A_WIRE_LEN {
            return Err(PqBundleError::BadPartALength { got: len_a });
        }
        let (part_a, part_b) = parts.split_at(len_a);
        let mut core_pub = [0u8; CORE_PUBLIC_LEN];
        core_pub.copy_from_slice(core);
        Ok(Self {
            core_pub,
            part_a: PqBundlePartA::from_bytes(part_a)?,
            part_b: PqBundlePartB::from_bytes(part_b)?,
        })
    }

    /// The address this answer is for, derived from `core_pub` and part A.
    /// Only a key for the pull registry: [`Self::verify`] is what accepts.
    pub fn address(&self) -> Result<[u8; ADDRESS_LEN], PqBundleError> {
        let bound = PublicIdentity::from_core_and_mldsa(&self.core_pub, &self.part_a.mldsa_public)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        Ok(compute_destination_hash_from_name_hash(
            &self.part_a.name_hash,
            &bound.hash(),
        ))
    }

    /// Verify both parts for the address the asker requested: the bound
    /// identity part A yields, and the prekey part B carries.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
    ) -> Result<(PublicIdentity, SignedPrekey), PqBundleError> {
        let core = PublicIdentity::from_bytes(&self.core_pub)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        let bound = self.part_a.verify(expected_dest_hash, &core)?;
        let prekey = self.part_b.verify(expected_dest_hash, &bound)?;
        Ok((bound, prekey))
    }
}

/// TASK-170 §3.0: prefix of the "busy" answer — the request was within the
/// node's right but past its share of the serve window.
pub const PQ_BUNDLE_BUSY_PREFIX: u8 = 0xCA;

/// 3 B: `0xCA ‖ retry_after (2, BE seconds to the end of the window)`.
pub const PQ_BUNDLE_BUSY_WIRE_LEN: usize = 3;

/// The "busy" answer, carried as Link data in the request's own context.
pub fn encode_bundle_busy(retry_after_secs: u16) -> [u8; PQ_BUNDLE_BUSY_WIRE_LEN] {
    let [hi, lo] = retry_after_secs.to_be_bytes();
    [PQ_BUNDLE_BUSY_PREFIX, hi, lo]
}

/// The seconds a "busy" answer asks to wait.
pub fn decode_bundle_busy(bytes: &[u8]) -> Result<u16, PqBundleError> {
    if bytes.len() != PQ_BUNDLE_BUSY_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_BUSY_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    Ok(u16::from_be_bytes([bytes[1], bytes[2]]))
}

/// Split bundle request: the address, which part, and the asker's challenge.
pub fn encode_split_bundle_request(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    challenge: &[u8; FRESHNESS_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
    out.push(PQ_BUNDLE_REQUEST_PREFIX);
    out.push(PQ_BUNDLE_REQUEST_VER);
    out.push(want.to_wire());
    out.extend_from_slice(wanted);
    out.extend_from_slice(challenge);
    out
}

/// Decode a split bundle request.
pub fn decode_split_bundle_request(bytes: &[u8]) -> Result<PqBundleRequest, PqBundleError> {
    if bytes.len() != PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_REQUEST_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    if bytes[1] != PQ_BUNDLE_REQUEST_VER {
        return Err(PqBundleError::UnsupportedRequestVersion { got: bytes[1] });
    }
    let want = PqBundleWant::from_wire(bytes[2])?;
    let mut wanted = [0u8; ADDRESS_LEN];
    wanted.copy_from_slice(&bytes[3..3 + ADDRESS_LEN]);
    let mut challenge = [0u8; FRESHNESS_LEN];
    challenge.copy_from_slice(&bytes[3 + ADDRESS_LEN..]);
    Ok(PqBundleRequest {
        wanted,
        want,
        challenge,
    })
}

/// Signed material of part B with an EXPLICIT version, in plan §4 order:
/// `ver ‖ dest_hash ‖ mldsa_public ‖ name_hash ‖ freshness ‖ valid_until ‖
/// spk_x25519 ‖ spk_mlkem_ek`. The version is the first byte, so a signature of
/// another version (the monolith `ver=1`, the static-prekey split `ver=2`) does
/// not verify as `ver=3`.
#[allow(clippy::too_many_arguments)]
fn build_part_b_signed_data(
    ver: u8,
    destination_hash: &[u8; ADDRESS_LEN],
    mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    freshness: &[u8; FRESHNESS_LEN],
    valid_until: u64,
    spk_x25519: &[u8; SPK_X25519_LEN],
    spk_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        1 + ADDRESS_LEN
            + ML_DSA_65_PUB_LEN
            + NAME_HASH_LEN
            + FRESHNESS_LEN
            + VALID_UNTIL_LEN
            + SPK_X25519_LEN
            + MLKEM1024_EK_LEN,
    );
    signed.push(ver);
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(mldsa_public);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(freshness);
    signed.extend_from_slice(&valid_until.to_be_bytes());
    signed.extend_from_slice(spk_x25519);
    signed.extend_from_slice(spk_mlkem_ek);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekey_rotation::{OfflinePrekeyStore, PrekeyPublic};

    /// Unix seconds the test slots are issued at.
    const T0: u64 = 1_800_000_000;

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        /// The current SPK of a rotating store — what part B `ver=3` carries.
        spk: PrekeyPublic,
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let spk = OfflinePrekeyStore::new(T0).current();
        Peer { priv_id, dest, spk }
    }

    impl Peer {
        /// То, что знает о пире получатель слим-announce: адрес + core-ключи.
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    // ─────────── S4: деление на части А и Б ───────────

    impl Peer {
        fn part_a(&self) -> PqBundlePartA {
            PqBundlePartA::build(&self.priv_id, &self.dest)
        }
        /// То, что мы знаем о пире ПОСЛЕ части А: bound identity — ровно она и
        /// ложится в `known_destinations`, и ровно её потом получает часть Б.
        fn bound(&self) -> PublicIdentity {
            self.part_a().verify(&self.dest.hash, &self.core()).unwrap()
        }
        fn part_b(&self) -> PqBundlePartB {
            PqBundlePartB::build(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
        }
    }

    /// Ради чего слайс: первый контакт весит 1964 Б вместо 6915 (×3.5).
    #[test]
    fn split_sizes_are_the_point_of_the_slice() {
        let p = peer();
        let a = p.part_a().to_bytes();
        let b = p.part_b().to_bytes();

        assert_eq!(a.len(), PQ_BUNDLE_PART_A_WIRE_LEN);
        assert_eq!(PQ_BUNDLE_PART_A_WIRE_LEN, 1964);
        assert_eq!(b.len(), PQ_BUNDLE_PART_B_WIRE_LEN);
        // PREKEY-ROTATION S2: 4963 -> 5003 = +8 `valid_until` +32 `spk_x25519`.
        assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

        // Первый контакт — то, ради чего слайс: 1964 Б вместо 6915 у прежнего
        // монолита (×3.5). Цена деления названа, а не спрятана: сумма частей
        // 6927 Б = 6915 + лишняя пара `prefix ‖ ver` (2 Б) + дублированный
        // `name_hash` (10 Б), без которого часть Б после рестарта нечем
        // проверить. S2 adds the 40 B of the rotating SPK on top: 6967.
        assert_eq!(a.len() + b.len(), 6967);
    }

    #[test]
    fn part_a_roundtrip_and_verify_yields_bound_identity() {
        let p = peer();
        let wire = p.part_a().to_bytes();
        let parsed = PqBundlePartA::from_bytes(&wire).expect("parse");
        assert_eq!(parsed, p.part_a());

        let bound = parsed.verify(&p.dest.hash, &p.core()).expect("verify");
        assert!(bound.is_pq_bound());
        assert_eq!(
            bound.mldsa_public().unwrap(),
            &p.priv_id.mldsa_public_bytes()
        );
    }

    /// Подписей у части А нет — значит вся её защита держится на уравнении
    /// адреса. Этот тест и есть проверка того, что она держится.
    #[test]
    fn part_a_with_swapped_key_fails_on_address() {
        let p = peer();
        let other = peer();
        let mut forged = p.part_a();
        forged.mldsa_public = other.priv_id.mldsa_public_bytes();

        assert_eq!(
            forged.verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    #[test]
    fn part_b_roundtrip_yields_prekey_under_and_gate() {
        let p = peer();
        let wire = p.part_b().to_bytes();
        let parsed = PqBundlePartB::from_bytes(&wire).expect("parse");

        let spk = parsed.verify(&p.dest.hash, &p.bound()).expect("verify");
        assert_eq!(spk.mlkem_ek, p.spk.mlkem_ek);
        assert_eq!(spk.x25519_pub, p.spk.x25519_pub);
        assert_eq!(spk.valid_until, p.spk.valid_until);
    }

    #[test]
    fn tampered_prekey_in_part_b_is_rejected() {
        let p = peer();
        let mut b = p.part_b();
        b.spk_mlkem_ek[0] ^= 0xFF;

        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// Both S2 fields are signed: the X25519 half of the SPK (without it forward
    /// secrecy would rest on ML-KEM alone) and `valid_until` (a sender must not
    /// be talked into treating a retired key as current).
    #[test]
    fn tampered_spk_x25519_or_valid_until_in_part_b_is_rejected() {
        let p = peer();

        let mut x = p.part_b();
        x.spk_x25519[0] ^= 0xFF;
        assert_eq!(
            x.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );

        let mut until = p.part_b();
        until.valid_until += 1;
        assert_eq!(
            until.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// Часть Б чужого пира не приклеивается к нашей записи: подпись коммитит к
    /// ML-DSA-ключу, а он у нас хранимый — из части А.
    #[test]
    fn part_b_of_another_peer_does_not_stick_to_our_record() {
        let p = peer();
        let other = peer();

        assert_eq!(
            other.part_b().verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// «Сперва А, потом Б» — не соглашение, а тип: у core-only записи нет
    /// ML-DSA-ключа, проверять подпись нечем, и это ОТДЕЛЬНЫЙ отказ, а не
    /// «плохая подпись».
    #[test]
    fn part_b_without_part_a_is_a_named_refusal() {
        let p = peer();
        assert_eq!(
            p.part_b().verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::PeerNotBound),
        );
    }

    /// Присланное имя не доверяется: подменённый `name_hash` роняет уравнение
    /// адреса раньше, чем дело дойдёт до подписей.
    #[test]
    fn tampered_name_hash_in_part_b_breaks_the_address() {
        let p = peer();
        let mut b = p.part_b();
        b.name_hash[0] ^= 0xFF;

        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// The version is the FIRST byte of the signed material, so a signature
    /// made over the material of an older version is not a part B `ver=3`:
    /// neither the monolith (`ver=1`) nor the pre-rotation split (`ver=2`).
    /// The older material is assembled by hand, over the very same fields.
    #[test]
    fn signature_over_ver2_material_is_not_a_valid_ver3_part_b() {
        let p = peer();
        let freshness = [0x5A; FRESHNESS_LEN];
        for older in [1u8, PQ_BUNDLE_SPLIT_VER] {
            let signed_older = build_part_b_signed_data(
                older,
                &p.dest.hash,
                &p.priv_id.mldsa_public_bytes(),
                &p.dest.name_hash,
                &freshness,
                p.spk.valid_until,
                &p.spk.x25519_pub,
                &p.spk.mlkem_ek,
            );
            let smuggled = PqBundlePartB {
                name_hash: p.dest.name_hash,
                freshness,
                valid_until: p.spk.valid_until,
                spk_x25519: p.spk.x25519_pub,
                spk_mlkem_ek: p.spk.mlkem_ek,
                signature: p.priv_id.sign(&signed_older),
                mldsa_signature: p.priv_id.mldsa_sign(&signed_older),
            };

            assert_eq!(
                smuggled.verify(&p.dest.hash, &p.bound()),
                Err(PqBundleError::BadSignature),
                "a signature over ver={older} material verified as part B ver=3",
            );
        }
    }

    /// Hard cutover (plan §3 D1): a part B of the previous version is refused,
    /// not half-parsed. The 4963-byte `ver=2` layout fails on length before
    /// anything else; a blob of the new length carrying `ver=2` fails on the
    /// version byte — the length alone must not be what tells them apart.
    #[test]
    fn a_ver2_part_b_is_refused_after_cutover() {
        const LEGACY_V2_PART_B_WIRE_LEN: usize = 4963;
        let p = peer();

        let mut legacy = vec![0u8; LEGACY_V2_PART_B_WIRE_LEN];
        legacy[0] = PQ_BUNDLE_PART_B_PREFIX;
        legacy[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            PqBundlePartB::from_bytes(&legacy),
            Err(PqBundleError::BadPartBLength {
                got: LEGACY_V2_PART_B_WIRE_LEN
            }),
        );

        let mut relabelled = p.part_b().to_bytes();
        relabelled[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            PqBundlePartB::from_bytes(&relabelled),
            Err(PqBundleError::UnsupportedPartBVersion {
                got: PQ_BUNDLE_SPLIT_VER
            }),
        );
    }

    /// Golden: the `ver=3` layout is pinned by length, by field offsets and by a
    /// digest over a struct with fixed field values. Signatures are fixed bytes
    /// here on purpose — the pin is about WHERE each field sits, and ML-DSA
    /// signing is not byte-deterministic.
    #[test]
    fn part_b_v3_layout_is_pinned_by_length_and_digest() {
        use sha2::{Digest, Sha256};

        assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

        let b = PqBundlePartB {
            name_hash: [0x11; NAME_HASH_LEN],
            freshness: [0x22; FRESHNESS_LEN],
            valid_until: 0x0102_0304_0506_0708,
            spk_x25519: [0x33; SPK_X25519_LEN],
            spk_mlkem_ek: [0x44; MLKEM1024_EK_LEN],
            signature: [0x55; SIGNATURE_LEN],
            mldsa_signature: [0x66; ML_DSA_65_SIG_LEN],
        };
        let wire = b.to_bytes();
        assert_eq!(wire.len(), 5003);

        assert_eq!(wire[0], PQ_BUNDLE_PART_B_PREFIX);
        assert_eq!(wire[1], 3);
        assert_eq!(&wire[2..12], &[0x11; 10]);
        assert_eq!(&wire[12..22], &[0x22; 10]);
        assert_eq!(&wire[22..30], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&wire[30..62], &[0x33; 32]);
        assert_eq!(&wire[62..1630], &[0x44; 1568][..]);
        assert_eq!(&wire[1630..1694], &[0x55; 64][..]);
        assert_eq!(&wire[1694..], &[0x66; 3309][..]);

        // Cross-checked outside the codec: the same bytes assembled by hand from
        // the plan §4 layout in Python give the same digest prefix.
        let digest = Sha256::digest(&wire);
        assert_eq!(
            hex_short(&digest[..8]),
            "7a585fa8dfa4b32d",
            "part B v3 layout changed — this is a wire break, not a refactor",
        );

        assert_eq!(PqBundlePartB::from_bytes(&wire), Ok(b));
    }

    /// Части различаются ЯВНЫМ тегом. Тест ловит и обратное: монолит, поданный
    /// как часть, отвергается по длине, а не разбирается наполовину.
    #[test]
    fn parts_are_told_apart_by_prefix_not_by_length() {
        let p = peer();
        let prefixes = [
            PQ_BUNDLE_REQUEST_PREFIX,
            PQ_BUNDLE_PART_A_PREFIX,
            PQ_BUNDLE_PART_B_PREFIX,
            PQ_BUNDLE_CACHED_PREFIX,
        ];
        for (i, a) in prefixes.iter().enumerate() {
            for b in &prefixes[i + 1..] {
                assert_ne!(a, b, "префиксы бандла обязаны быть различны");
            }
        }

        // Чужая длина (столько весил монолит `ver = 1`) отвергается ОБЕИМИ
        // частями по длине, а не разбирается наполовину.
        let alien = vec![PQ_BUNDLE_PART_A_PREFIX; 6915];
        assert_eq!(
            PqBundlePartA::from_bytes(&alien),
            Err(PqBundleError::BadPartALength { got: 6915 }),
        );
        assert_eq!(
            PqBundlePartB::from_bytes(&alien),
            Err(PqBundleError::BadPartBLength { got: 6915 }),
        );

        // Часть А, поданная как часть Б: длина не сойдётся раньше префикса.
        let mut a_wire = p.part_a().to_bytes();
        assert!(matches!(
            PqBundlePartB::from_bytes(&a_wire),
            Err(PqBundleError::BadPartBLength { .. })
        ));

        // А вот с верной длиной решает именно префикс.
        a_wire[0] = PQ_BUNDLE_PART_B_PREFIX;
        assert_eq!(
            PqBundlePartA::from_bytes(&a_wire),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_B_PREFIX
            }),
        );
    }

    #[test]
    fn split_request_carries_address_which_part_and_challenge() {
        let p = peer();
        let challenge = [0x3C; FRESHNESS_LEN];
        for want in [
            PqBundleWant::Verify,
            PqBundleWant::Prekey,
            PqBundleWant::Cached,
        ] {
            let wire = encode_split_bundle_request(&p.dest.hash, want, &challenge);
            assert_eq!(wire.len(), PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
            assert_eq!(
                decode_split_bundle_request(&wire).expect("decode"),
                PqBundleRequest {
                    wanted: p.dest.hash,
                    want,
                    challenge,
                },
            );
        }

        // The want byte is wire: pinned, not derived from the enum order.
        assert_eq!(PqBundleWant::Cached.to_wire(), 0x03);

        let mut bad = encode_split_bundle_request(&p.dest.hash, PqBundleWant::Verify, &challenge);
        bad[2] = 0x09;
        assert_eq!(
            decode_split_bundle_request(&bad),
            Err(PqBundleError::UnknownWant { got: 0x09 }),
        );

        // «Какая часть» — поле, а не догадка по длине; вызов идёт хвостом.
        assert_eq!(
            PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN,
            3 + ADDRESS_LEN + FRESHNESS_LEN
        );
        assert_eq!(PQ_BUNDLE_REQUEST_VER, 3);
    }

    /// TASK-170 §3.0 S1: the request has its own version, so a request
    /// without a challenge (the split-era `ver = 2`) is refused by name
    /// rather than read as a shorter request.
    #[test]
    fn request_of_the_split_version_is_refused() {
        let p = peer();
        let mut old =
            encode_split_bundle_request(&p.dest.hash, PqBundleWant::Prekey, &[0; FRESHNESS_LEN]);
        old[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            decode_split_bundle_request(&old),
            Err(PqBundleError::UnsupportedRequestVersion {
                got: PQ_BUNDLE_SPLIT_VER
            }),
        );
    }

    /// Golden: раскладка части А пинится дайджестом при фиксированных сидах.
    /// Не-циркулярно: адрес считается независимо от кодека, через
    /// `compute_destination_hash_from_name_hash`, и части А достаточно, чтобы
    /// он сошёлся.
    #[test]
    fn golden_part_a_layout_is_pinned() {
        use sha2::{Digest, Sha256};

        let priv_id = PrivateIdentity::from_seeds([0x11; 32], [0x22; 32]);
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let wire = PqBundlePartA::build(&priv_id, &dest).to_bytes();

        assert_eq!(wire[0], PQ_BUNDLE_PART_A_PREFIX);
        assert_eq!(wire[1], PQ_BUNDLE_SPLIT_VER);
        assert_eq!(
            &wire[2..2 + ML_DSA_65_PUB_LEN],
            &priv_id.mldsa_public_bytes()[..]
        );
        assert_eq!(&wire[2 + ML_DSA_65_PUB_LEN..], &dest.name_hash[..]);

        let digest = Sha256::digest(&wire);
        assert_eq!(
            hex_short(&digest[..8]),
            "2b476b38c4ce9dae",
            "раскладка части А изменилась — это wire-break, а не рефактор",
        );

        // Не-циркулярная половина: адрес считается МИМО кодека бандла, и части
        // А хватает, чтобы он сошёлся. Если бы деление уносило из А что-то
        // нужное для уравнения, ломалось бы именно здесь.
        assert_eq!(
            compute_destination_hash_from_name_hash(&dest.name_hash, &priv_id.public().hash()),
            dest.hash,
        );
    }
    // ─────────── TASK-170 §3.0: the bundle from a cache ───────────

    impl Peer {
        fn cached(&self) -> PqBundleCached {
            PqBundleCached {
                core_pub: self.priv_id.public().to_bytes(),
                part_a: self.part_a(),
                part_b: self.part_b(),
            }
        }
    }

    /// The answer carries the core key, so a node that never heard the
    /// owner's announce verifies it and ends up where parts A and B lead.
    #[test]
    fn cached_answer_roundtrips_and_verifies_to_the_bound_identity_and_prekey() {
        let p = peer();
        let wire = p.cached().to_bytes();
        assert_eq!(wire.len(), PQ_BUNDLE_CACHED_WIRE_LEN);
        assert_eq!(PQ_BUNDLE_CACHED_WIRE_LEN, 7034);
        assert_eq!(wire[0], PQ_BUNDLE_CACHED_PREFIX);
        assert_eq!(&wire[1..1 + CORE_PUBLIC_LEN], &p.core().to_bytes()[..]);
        assert_eq!(
            &wire[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN],
            &(PQ_BUNDLE_PART_A_WIRE_LEN as u16).to_be_bytes()[..],
        );

        let parsed = PqBundleCached::from_bytes(&wire).expect("parse");
        assert_eq!(parsed, p.cached());
        let (bound, prekey) = parsed.verify(&p.dest.hash).expect("verify");
        assert_eq!(bound, p.bound());
        assert_eq!(prekey, p.part_b().verify(&p.dest.hash, &p.bound()).unwrap());
    }

    /// The answer names its own address; the pull registry keys on it.
    #[test]
    fn cached_answer_names_its_address_and_refuses_another() {
        let p = peer();
        let other = peer();
        assert_eq!(p.cached().address(), Ok(p.dest.hash));
        assert_eq!(
            p.cached().verify(&other.dest.hash),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// A cache cannot glue parts of two identities: a foreign core key breaks
    /// the address equation, a foreign part B breaks the signature.
    #[test]
    fn cached_answer_does_not_verify_with_foreign_parts() {
        let p = peer();
        let other = peer();

        let mut foreign_core = p.cached();
        foreign_core.core_pub = other.priv_id.public().to_bytes();
        assert_eq!(
            foreign_core.verify(&p.dest.hash),
            Err(PqBundleError::AddressMismatch),
        );

        let mut foreign_b = p.cached();
        foreign_b.part_b = other.part_b();
        assert_eq!(
            foreign_b.verify(&p.dest.hash),
            Err(PqBundleError::BadSignature),
        );
    }

    #[test]
    fn malformed_cached_answers_are_refused_by_field() {
        let wire = peer().cached().to_bytes();

        assert_eq!(
            PqBundleCached::from_bytes(&wire[..wire.len() - 1]),
            Err(PqBundleError::BadCachedLength {
                got: PQ_BUNDLE_CACHED_WIRE_LEN - 1
            }),
        );

        let mut bad = wire.clone();
        bad[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_A_PREFIX
            }),
        );

        let mut bad = wire.clone();
        bad[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPartALength { got: 7 }),
        );

        let mut bad = wire.clone();
        bad[3 + CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN] = PQ_BUNDLE_PART_A_PREFIX;
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_A_PREFIX
            }),
        );
    }

    #[test]
    fn busy_answer_is_pinned_and_refuses_a_request() {
        let wire = encode_bundle_busy(0x0102);
        assert_eq!(wire, [0xCA, 0x01, 0x02]);
        assert_eq!(decode_bundle_busy(&wire), Ok(0x0102));
        assert_eq!(
            decode_bundle_busy(&wire[..2]),
            Err(PqBundleError::BadLength { got: 2 })
        );
        let request =
            encode_split_bundle_request(&[1; ADDRESS_LEN], PqBundleWant::Cached, &[2; 10]);
        assert_eq!(
            decode_bundle_busy(&request),
            Err(PqBundleError::BadLength { got: request.len() })
        );
        assert_eq!(
            decode_split_bundle_request(&wire),
            Err(PqBundleError::BadLength { got: 3 }),
            "a busy answer is not read as a request"
        );
    }

    /// Пережившее удаление монолита покрытие №1: подмена CORE-ключей.
    /// Уравнение адреса замыкается на всю тройку, поэтому чужой X25519/Ed25519
    /// с верным ML-DSA не сходится так же, как и обратная подмена.
    #[test]
    fn part_a_does_not_verify_against_another_peers_core_keys() {
        let p = peer();
        let other = peer();
        assert_eq!(
            p.part_a().verify(&p.dest.hash, &other.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// Покрытие №2: часть А, снятая с чужого обмена, к другому адресу не
    /// подходит — API не даёт «принять часть вообще».
    #[test]
    fn part_a_does_not_verify_against_another_address() {
        let p = peer();
        let other = peer();
        assert_eq!(
            p.part_a().verify(&other.dest.hash, &p.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// Покрытие №3: `freshness` входит в подписанный материал, и подмена
    /// ловится подписью (адрес к нему не коммитит).
    #[test]
    fn tampered_freshness_in_part_b_is_rejected() {
        let p = peer();
        let mut b = p.part_b();
        b.freshness[0] ^= 0xFF;
        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }
}
