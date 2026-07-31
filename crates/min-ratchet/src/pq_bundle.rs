//! ANNOUNCE-A3: PQ-бандл — тяжёлый ключевой материал личности, доставляемый
//! адресно и по запросу вместо того, чтобы гонять его широковещанием.
//!
//! Сегодня announce несёт ML-DSA-65 pubkey (1952 Б), ML-DSA-подпись (3309 Б) и
//! статический ML-KEM-1024 пре-ключ (1568 Б) — 97% пакета в 7008 Б, то есть
//! 39 BLE-фрагментов, из которых достаточно потерять один. Этот материал нужен
//! РОВНО одному узлу и РОВНО один раз за жизнь контакта. Бандл вынимает его из
//! broadcast'а: визитка остаётся однофрагментной (A5), а PQ-ключи едут по
//! установленному Link'у через `min-resource` (чанки + ARQ). Разбор —
//! `plans/announce-redesign.md` §6.2.
//!
//! ## Wire-формат
//!
//! ```text
//! prefix (1)             = 0xC1
//! ver (1)                = 1
//! mldsa_public (1952)
//! mlkem_prekey (1568)
//! name_hash (10)
//! freshness (10)         = 5 random + 5 BE unix-seconds (как random_hash announce'а)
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
//! разойдётся. Поэтому [`PqBundle::verify`] сначала пересчитывает адрес, и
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
    PublicIdentity, ADDRESS_LEN, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN, NAME_HASH_LEN,
};
use thiserror::Error;

use crate::pqxdh::MLKEM1024_EK_LEN;

/// Префикс ЗАПРОСА бандла (A3b). Отличается и от ответа (`0xC1`), и от
/// офлайн-конверта (`0xC0`): запрос едет отдельным Link-контекстом
/// (`min_packet::CONTEXT_PQ_BUNDLE_REQ`), а ответ — Resource'ом, и обе
/// стороны должны различаться по ЯВНОМУ тегу, а не по длине.
pub const PQ_BUNDLE_REQUEST_PREFIX: u8 = 0xC2;

/// Длина freshness-поля: 5 random + 5 BE unix-seconds, как `random_hash`
/// announce'а (`min_packet::announce::RANDOM_HASH_LEN`).
pub const FRESHNESS_LEN: usize = 10;

/// Длина Ed25519-подписи.
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqBundleError {
    #[error("PQ-бандл: неверная длина запроса (получено {got})")]
    BadLength { got: usize },
    #[error("PQ-бандл: неверный префикс {got:#04x}")]
    BadPrefix { got: u8 },
    #[error("PQ-бандл: неподдерживаемая версия {got} (поддерживается {PQ_BUNDLE_SPLIT_VER})")]
    UnsupportedVersion { got: u8 },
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
// Замер S3 (`plans/announce-redesign.md`): в плотной сцене две трети всего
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
// часть Б:  prefix (1) = 0xC4 ‖ ver (1) = 2 ‖ mlkem_prekey (1568) ‖ name_hash (10)
//                              ‖ freshness (10) ‖ signature (64) ‖ mldsa_signature (3309)
// ```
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

/// 4963 Б — то, что едет в фоне, пока пир ещё на связи.
pub const PQ_BUNDLE_PART_B_WIRE_LEN: usize =
    1 + 1 + MLKEM1024_EK_LEN + NAME_HASH_LEN + FRESHNESS_LEN + SIGNATURE_LEN + ML_DSA_65_SIG_LEN;

/// Какую часть просит запрос. На проводе — один байт; кодируется явно, потому
/// что «выведи из контекста» здесь означало бы «угадай по тому, что у тебя уже
/// есть», а у отвечающего этого знания нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqBundleWant {
    /// Часть А — ML-DSA-ключ, которым адрес становится проверяемым.
    Verify,
    /// Часть Б — статический ML-KEM пре-ключ для офлайн-пути.
    Prekey,
}

impl PqBundleWant {
    const WIRE_VERIFY: u8 = 0x01;
    const WIRE_PREKEY: u8 = 0x02;

    pub fn to_wire(self) -> u8 {
        match self {
            Self::Verify => Self::WIRE_VERIFY,
            Self::Prekey => Self::WIRE_PREKEY,
        }
    }

    pub fn from_wire(byte: u8) -> Result<Self, PqBundleError> {
        match byte {
            Self::WIRE_VERIFY => Ok(Self::Verify),
            Self::WIRE_PREKEY => Ok(Self::Prekey),
            got => Err(PqBundleError::UnknownWant { got }),
        }
    }
}

/// Длина запроса разделённого бандла: `prefix ‖ ver ‖ want ‖ destination_hash`.
pub const PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN: usize = 1 + 1 + 1 + ADDRESS_LEN;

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
    /// же, что первая в [`PqBundle::verify`], и она же единственная нужная:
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

/// Часть Б: статический ML-KEM пре-ключ под тем же AND-gate'ом, что и монолит.
///
/// `name_hash` дублируется здесь намеренно, и это не забытая нормализация.
/// Подписанный материал включает `name_hash`, а хранить его нам негде: в
/// `known_destinations` лежит адрес и identity, имени там нет. Без этих 10 байт
/// часть Б, приехавшая ПОСЛЕ рестарта (или просто позже, чем часть А), стала бы
/// непроверяемой, и пришлось бы заново тянуть уже полученные 1964 Б.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundlePartB {
    pub mlkem_prekey: [u8; MLKEM1024_EK_LEN],
    pub name_hash: [u8; NAME_HASH_LEN],
    pub freshness: [u8; FRESHNESS_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
}

impl std::fmt::Debug for PqBundlePartB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundlePartB")
            .field("freshness", &hex_short(&self.freshness))
            .field("mlkem_prekey[..4]", &hex_short(&self.mlkem_prekey[..4]))
            .finish_non_exhaustive()
    }
}

impl PqBundlePartB {
    /// `freshness` даёт вызывающий — крейт остаётся без часов и без RNG, как и
    /// [`PqBundle::build`].
    pub fn build(
        me: &PrivateIdentity,
        my_dest: &Destination,
        mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
        freshness: [u8; FRESHNESS_LEN],
    ) -> Self {
        let signed = build_signed_data_ver(
            PQ_BUNDLE_SPLIT_VER,
            &my_dest.hash,
            &me.mldsa_public_bytes(),
            mlkem_prekey,
            &my_dest.name_hash,
            &freshness,
        );
        Self {
            mlkem_prekey: *mlkem_prekey,
            name_hash: my_dest.name_hash,
            freshness,
            signature: me.sign(&signed),
            mldsa_signature: me.mldsa_sign(&signed),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_PART_B_WIRE_LEN);
        out.push(PQ_BUNDLE_PART_B_PREFIX);
        out.push(PQ_BUNDLE_SPLIT_VER);
        out.extend_from_slice(&self.mlkem_prekey);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.freshness);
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
        if bytes[1] != PQ_BUNDLE_SPLIT_VER {
            return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
        }
        let mut cursor = 2;
        let mut take = |n: usize| {
            let s = &bytes[cursor..cursor + n];
            cursor += n;
            s
        };
        let mut mlkem_prekey = [0u8; MLKEM1024_EK_LEN];
        mlkem_prekey.copy_from_slice(take(MLKEM1024_EK_LEN));
        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(take(NAME_HASH_LEN));
        let mut freshness = [0u8; FRESHNESS_LEN];
        freshness.copy_from_slice(take(FRESHNESS_LEN));
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(take(SIGNATURE_LEN));
        let mut mldsa_signature = [0u8; ML_DSA_65_SIG_LEN];
        mldsa_signature.copy_from_slice(take(ML_DSA_65_SIG_LEN));
        Ok(Self {
            mlkem_prekey,
            name_hash,
            freshness,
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
    ) -> Result<[u8; MLKEM1024_EK_LEN], PqBundleError> {
        let mldsa_public = *bound.mldsa_public().ok_or(PqBundleError::PeerNotBound)?;

        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }

        let signed = build_signed_data_ver(
            PQ_BUNDLE_SPLIT_VER,
            expected_dest_hash,
            &mldsa_public,
            &self.mlkem_prekey,
            &self.name_hash,
            &self.freshness,
        );
        if !bound.verify(&signed, &self.signature) {
            return Err(PqBundleError::BadSignature);
        }
        if !mldsa_verify(&mldsa_public, &signed, &self.mldsa_signature) {
            return Err(PqBundleError::BadMldsaSignature);
        }
        Ok(self.mlkem_prekey)
    }
}

/// Запрос разделённого бандла: адрес И какая часть нужна.
pub fn encode_split_bundle_request(wanted: &[u8; ADDRESS_LEN], want: PqBundleWant) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
    out.push(PQ_BUNDLE_REQUEST_PREFIX);
    out.push(PQ_BUNDLE_SPLIT_VER);
    out.push(want.to_wire());
    out.extend_from_slice(wanted);
    out
}

/// Разобрать запрос → (адрес, какая часть).
pub fn decode_split_bundle_request(
    bytes: &[u8],
) -> Result<([u8; ADDRESS_LEN], PqBundleWant), PqBundleError> {
    if bytes.len() != PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_REQUEST_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    if bytes[1] != PQ_BUNDLE_SPLIT_VER {
        return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
    }
    let want = PqBundleWant::from_wire(bytes[2])?;
    let mut wanted = [0u8; ADDRESS_LEN];
    wanted.copy_from_slice(&bytes[3..]);
    Ok((wanted, want))
}

/// Тот же материал с ЯВНОЙ версией. Версия входит в подпись первым байтом,
/// поэтому подпись монолита (`ver = 1`) не годится для части Б (`ver = 2`) и
/// наоборот — склеить формат со старой подписью нельзя.
fn build_signed_data_ver(
    ver: u8,
    destination_hash: &[u8; ADDRESS_LEN],
    mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    freshness: &[u8; FRESHNESS_LEN],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        1 + ADDRESS_LEN + ML_DSA_65_PUB_LEN + MLKEM1024_EK_LEN + NAME_HASH_LEN + FRESHNESS_LEN,
    );
    signed.push(ver);
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(mldsa_public);
    signed.extend_from_slice(mlkem_prekey);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(freshness);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqxdh::derive_static_mlkem_from_seed;

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        prekey: [u8; MLKEM1024_EK_LEN],
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let (_dk, prekey) = derive_static_mlkem_from_seed(&priv_id.mlkem_derivation_seed());
        Peer {
            priv_id,
            dest,
            prekey,
        }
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
            PqBundlePartB::build(
                &self.priv_id,
                &self.dest,
                &self.prekey,
                [0x5A; FRESHNESS_LEN],
            )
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
        assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 4963);

        // Первый контакт — то, ради чего слайс: 1964 Б вместо 6915 у прежнего
        // монолита (×3.5). Цена деления названа, а не спрятана: сумма частей
        // 6927 Б = 6915 + лишняя пара `prefix ‖ ver` (2 Б) + дублированный
        // `name_hash` (10 Б), без которого часть Б после рестарта нечем
        // проверить.
        assert_eq!(a.len() + b.len(), 6927);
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

        let prekey = parsed.verify(&p.dest.hash, &p.bound()).expect("verify");
        assert_eq!(prekey, p.prekey);
    }

    #[test]
    fn tampered_prekey_in_part_b_is_rejected() {
        let p = peer();
        let mut b = p.part_b();
        b.mlkem_prekey[0] ^= 0xFF;

        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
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

    /// Версия входит в подписанный материал ПЕРВЫМ байтом, поэтому подпись,
    /// сделанная над материалом старой версии (`ver = 1`, монолит), частью Б не
    /// становится. Монолита в коде больше нет — материал собираем руками, иначе
    /// проверять было бы нечего.
    #[test]
    fn signature_over_an_older_version_is_not_a_valid_part_b() {
        let p = peer();
        let freshness = [0x5A; FRESHNESS_LEN];
        let signed_v1 = build_signed_data_ver(
            1,
            &p.dest.hash,
            &p.priv_id.mldsa_public_bytes(),
            &p.prekey,
            &p.dest.name_hash,
            &freshness,
        );
        let smuggled = PqBundlePartB {
            mlkem_prekey: p.prekey,
            name_hash: p.dest.name_hash,
            freshness,
            signature: p.priv_id.sign(&signed_v1),
            mldsa_signature: p.priv_id.mldsa_sign(&signed_v1),
        };

        assert_eq!(
            smuggled.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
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
    fn split_request_carries_address_and_which_part() {
        let p = peer();
        for want in [PqBundleWant::Verify, PqBundleWant::Prekey] {
            let wire = encode_split_bundle_request(&p.dest.hash, want);
            assert_eq!(wire.len(), PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
            assert_eq!(
                decode_split_bundle_request(&wire).expect("decode"),
                (p.dest.hash, want),
            );
        }

        let mut bad = encode_split_bundle_request(&p.dest.hash, PqBundleWant::Verify);
        bad[2] = 0x09;
        assert_eq!(
            decode_split_bundle_request(&bad),
            Err(PqBundleError::UnknownWant { got: 0x09 }),
        );

        // «Какая часть» — поле, а не догадка по длине: запрос ровно на байт
        // длиннее пары `prefix ‖ ver` с адресом.
        assert_eq!(PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN, 3 + ADDRESS_LEN);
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
