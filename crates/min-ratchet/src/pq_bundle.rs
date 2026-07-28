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

/// Префикс PQ-бандла. Отличается от `0xC0` (propagation/offline-конверт,
/// `min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX`) — payload Resource'а
/// на приёме различается ЯВНЫМ тегом, а не угадыванием по содержимому.
pub const PQ_BUNDLE_PREFIX: u8 = 0xC1;

/// Версия формата бандла. Входит в подписанный материал.
pub const PQ_BUNDLE_VER: u8 = 1;

/// Префикс ЗАПРОСА бандла (A3b). Отличается и от ответа (`0xC1`), и от
/// офлайн-конверта (`0xC0`): запрос едет отдельным Link-контекстом
/// (`min_packet::CONTEXT_PQ_BUNDLE_REQ`), а ответ — Resource'ом, и обе
/// стороны должны различаться по ЯВНОМУ тегу, а не по длине.
pub const PQ_BUNDLE_REQUEST_PREFIX: u8 = 0xC2;

/// Длина запроса на проводе: `prefix ‖ ver ‖ destination_hash`.
pub const PQ_BUNDLE_REQUEST_WIRE_LEN: usize = 1 + 1 + ADDRESS_LEN;

/// Длина freshness-поля: 5 random + 5 BE unix-seconds, как `random_hash`
/// announce'а (`min_packet::announce::RANDOM_HASH_LEN`).
pub const FRESHNESS_LEN: usize = 10;

/// Длина Ed25519-подписи.
pub const SIGNATURE_LEN: usize = 64;

/// Полная длина сериализованного бандла — 6915 Б.
pub const PQ_BUNDLE_WIRE_LEN: usize = 1
    + 1
    + ML_DSA_65_PUB_LEN
    + MLKEM1024_EK_LEN
    + NAME_HASH_LEN
    + FRESHNESS_LEN
    + SIGNATURE_LEN
    + ML_DSA_65_SIG_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqBundleError {
    #[error("PQ-бандл: неверная длина (ожидалось {PQ_BUNDLE_WIRE_LEN}, получено {got})")]
    BadLength { got: usize },
    #[error("PQ-бандл: неверный префикс (ожидался {PQ_BUNDLE_PREFIX:#04x}, получен {got:#04x})")]
    BadPrefix { got: u8 },
    #[error("PQ-бандл: неподдерживаемая версия {got} (поддерживается {PQ_BUNDLE_VER})")]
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
}

/// PQ-ключевой материал личности, самопроверяемый против её адреса.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundle {
    pub mldsa_public: [u8; ML_DSA_65_PUB_LEN],
    pub mlkem_prekey: [u8; MLKEM1024_EK_LEN],
    pub name_hash: [u8; NAME_HASH_LEN],
    pub freshness: [u8; FRESHNESS_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
}

/// Компактный Debug: производный вывалил бы ~6.9 КБ байтов в лог/падение
/// теста. Печатаем только то, по чему бандл опознаётся.
impl std::fmt::Debug for PqBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundle")
            .field("name_hash", &hex_short(&self.name_hash))
            .field("freshness", &hex_short(&self.freshness))
            .field("mldsa_public[..4]", &hex_short(&self.mldsa_public[..4]))
            .field("mlkem_prekey[..4]", &hex_short(&self.mlkem_prekey[..4]))
            .finish_non_exhaustive()
    }
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl PqBundle {
    /// Собрать бандл о СЕБЕ. `my_dest` — собственный destination (даёт и
    /// адрес для подписи, и `name_hash`); `mlkem_prekey` — статический
    /// офлайн пре-ключ ([`crate::pqxdh::derive_static_mlkem_from_seed`] над
    /// `me.mlkem_derivation_seed()`), тот же, что публикуется в профиле.
    ///
    /// `freshness` даёт вызывающий (min-node: `generate_random_hash()`) —
    /// крейт остаётся без часов и без RNG на этом пути, как
    /// `AnnouncePacket::build` с `random_hash`.
    pub fn build(
        me: &PrivateIdentity,
        my_dest: &Destination,
        mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
        freshness: [u8; FRESHNESS_LEN],
    ) -> Self {
        let mldsa_public = me.mldsa_public_bytes();
        let signed = build_signed_data(
            &my_dest.hash,
            &mldsa_public,
            mlkem_prekey,
            &my_dest.name_hash,
            &freshness,
        );
        Self {
            mldsa_public,
            mlkem_prekey: *mlkem_prekey,
            name_hash: my_dest.name_hash,
            freshness,
            signature: me.sign(&signed),
            mldsa_signature: me.mldsa_sign(&signed),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_WIRE_LEN);
        out.push(PQ_BUNDLE_PREFIX);
        out.push(PQ_BUNDLE_VER);
        out.extend_from_slice(&self.mldsa_public);
        out.extend_from_slice(&self.mlkem_prekey);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.freshness);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.mldsa_signature);
        out
    }

    /// Разобрать байты. Ничего не проверяет кроме формата — подлинность даёт
    /// [`PqBundle::verify`], и без неё бандл использовать нельзя.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_WIRE_LEN {
            return Err(PqBundleError::BadLength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        if bytes[1] != PQ_BUNDLE_VER {
            return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
        }
        let mut cursor = 2;
        let mut take = |n: usize| {
            let s = &bytes[cursor..cursor + n];
            cursor += n;
            s
        };
        let mut mldsa_public = [0u8; ML_DSA_65_PUB_LEN];
        mldsa_public.copy_from_slice(take(ML_DSA_65_PUB_LEN));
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
            mldsa_public,
            mlkem_prekey,
            name_hash,
            freshness,
            signature,
            mldsa_signature,
        })
    }

    /// Проверить бандл против адреса, для которого он запрашивался.
    ///
    /// `expected_dest_hash` — адрес, бандл которого мы просили (у нас он уже
    /// есть: из announce либо из `known_destinations`). `core` — core-identity
    /// того же пира (X25519 ‖ Ed25519), известная оттуда же.
    ///
    /// Возвращает **bound** [`PublicIdentity`]: core + проверенный ML-DSA pub.
    /// Её `stored_bytes()` можно класть в `known_destinations` — с этого
    /// момента пир перестаёт быть core-only (ANNOUNCE-A2).
    ///
    /// Порядок проверок не случаен. Сперва пересчёт адреса: он и есть
    /// аутентификация, он же дешевле — противник без подходящего адреса не
    /// заставит нас считать ML-DSA-verify. Потом AND-gate, который защищает
    /// пре-ключ (тот в адрес не входит).
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        core: &PublicIdentity,
    ) -> Result<PublicIdentity, PqBundleError> {
        let bound = PublicIdentity::from_core_and_mldsa(&core.to_bytes(), &self.mldsa_public)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;

        // S8c: адрес коммитит к ML-DSA-ключу ⇒ совпадение адреса доказывает,
        // что ключ именно этого пира. Подмена ML-DSA, подстановка чужого
        // name_hash и переигрывание бандла на другой адрес — всё сюда.
        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }

        let signed = build_signed_data(
            expected_dest_hash,
            &self.mldsa_public,
            &self.mlkem_prekey,
            &self.name_hash,
            &self.freshness,
        );
        if !bound.verify(&signed, &self.signature) {
            return Err(PqBundleError::BadSignature);
        }
        if !mldsa_verify(&self.mldsa_public, &signed, &self.mldsa_signature) {
            return Err(PqBundleError::BadMldsaSignature);
        }

        Ok(bound)
    }
}

/// A3b: запрос бандла — «дай PQ-ключи вот этого адреса».
///
/// `wanted` называется ЯВНО, хотя Link уже установлен к конкретному
/// destination'у: узел держит несколько адресов (delivery, propagation), и
/// отвечающий обязан проверить, что просят именно его адрес, а не выводить это
/// из контекста. Симметрично [`PqBundle::verify`], где адрес называет уже
/// проверяющий.
///
/// Подписи нет намеренно: запрос едет внутри установленного Link'а (AEAD под
/// session-key, `min_crypto::seal_link`), а ответ самопроверяем против адреса.
/// Подделать запрос — значит уже иметь Link; ничего сверх этого подпись не
/// добавит.
pub fn encode_bundle_request(wanted: &[u8; ADDRESS_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQ_BUNDLE_REQUEST_WIRE_LEN);
    out.push(PQ_BUNDLE_REQUEST_PREFIX);
    out.push(PQ_BUNDLE_VER);
    out.extend_from_slice(wanted);
    out
}

/// Разобрать запрос → адрес, бандл которого просят.
pub fn decode_bundle_request(bytes: &[u8]) -> Result<[u8; ADDRESS_LEN], PqBundleError> {
    if bytes.len() != PQ_BUNDLE_REQUEST_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_REQUEST_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    if bytes[1] != PQ_BUNDLE_VER {
        return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
    }
    let mut wanted = [0u8; ADDRESS_LEN];
    wanted.copy_from_slice(&bytes[2..]);
    Ok(wanted)
}

/// Подписываемый материал (DRY между `build` и `verify`).
fn build_signed_data(
    destination_hash: &[u8; ADDRESS_LEN],
    mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    freshness: &[u8; FRESHNESS_LEN],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        1 + ADDRESS_LEN + ML_DSA_65_PUB_LEN + MLKEM1024_EK_LEN + NAME_HASH_LEN + FRESHNESS_LEN,
    );
    signed.push(PQ_BUNDLE_VER);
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
        fn bundle(&self) -> PqBundle {
            PqBundle::build(
                &self.priv_id,
                &self.dest,
                &self.prekey,
                [0x5A; FRESHNESS_LEN],
            )
        }
        /// То, что знает о пире получатель слим-announce: адрес + core-ключи.
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    #[test]
    fn roundtrip_and_verify_yields_bound_identity() {
        let p = peer();
        let wire = p.bundle().to_bytes();
        assert_eq!(wire.len(), PQ_BUNDLE_WIRE_LEN);
        assert_eq!(PQ_BUNDLE_WIRE_LEN, 6915);

        let parsed = PqBundle::from_bytes(&wire).expect("parse");
        let bound = parsed.verify(&p.dest.hash, &p.core()).expect("verify");

        // Ровно то, ради чего всё: пир перестал быть core-only.
        assert!(bound.is_pq_bound());
        assert_eq!(bound.mldsa_public(), Some(&p.priv_id.mldsa_public_bytes()));
        assert_eq!(bound.hash(), p.dest.identity_hash);
        assert_eq!(bound.stored_bytes().len(), min_identity::HYBRID_PUBLIC_LEN);
        assert_eq!(parsed.mlkem_prekey, p.prekey);
    }

    /// Несущая гарантия: подменить ML-DSA-ключ, сохранив адрес, нельзя —
    /// и это ловится ДО подписей, одним пересчётом адреса.
    #[test]
    fn swapped_mldsa_key_fails_on_address_not_on_signature() {
        let victim = peer();
        let attacker = peer();
        let mut forged = victim.bundle();
        forged.mldsa_public = attacker.priv_id.mldsa_public_bytes();

        assert_eq!(
            forged.verify(&victim.dest.hash, &victim.core()),
            Err(PqBundleError::AddressMismatch)
        );
    }

    /// Сильная форма того же: противник владеет ML-DSA-ключом, который
    /// подставляет, и переподписывает ОБЕ подписи — AND-gate проходит
    /// целиком, отвергает только адресная привязка. Ровно тот сценарий, что
    /// закреплён для announce (`s8c_address_binding_rejects_forgery_...`):
    /// гибрид защищает не пакет, а установленный адрес.
    #[test]
    fn address_binding_rejects_forgery_with_valid_signatures() {
        let victim = peer();
        let attacker = peer();
        // Бандл, целиком собранный атакующим, но выданный за адрес жертвы.
        let forged = PqBundle::build(
            &attacker.priv_id,
            &attacker.dest,
            &attacker.prekey,
            [0x11; FRESHNESS_LEN],
        );
        // Подписи в нём безупречны — но адрес не сойдётся.
        assert!(forged.verify(&attacker.dest.hash, &attacker.core()).is_ok());
        assert_eq!(
            forged.verify(&victim.dest.hash, &victim.core()),
            Err(PqBundleError::AddressMismatch)
        );
    }

    /// Пре-ключ в адрес НЕ входит — его защищает только AND-gate. Проверяем
    /// обе половины отдельно: подделать одну подпись недостаточно.
    #[test]
    fn tampered_prekey_is_caught_by_both_signatures() {
        let p = peer();

        // Только порча пре-ключа: адрес сходится, обе подписи ломаются.
        let mut tampered = p.bundle();
        tampered.mlkem_prekey[0] ^= 0x01;
        assert_eq!(
            tampered.verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::BadSignature)
        );

        // Противник со сломанным Ed25519 (умеет переподписать классику, но
        // не ML-DSA): классическая половина проходит, PQ-половина держит.
        let mut tampered = p.bundle();
        tampered.mlkem_prekey[0] ^= 0x01;
        let signed = build_signed_data(
            &p.dest.hash,
            &tampered.mldsa_public,
            &tampered.mlkem_prekey,
            &tampered.name_hash,
            &tampered.freshness,
        );
        tampered.signature = p.priv_id.sign(&signed);
        assert_eq!(
            tampered.verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::BadMldsaSignature)
        );
    }

    /// Бандл привязан к адресу подписью, а не только пересчётом: даже если
    /// два пира разделяют core-ключи, бандл одного не примет за другого.
    /// Здесь же — «бандл не для того адреса» из чужого обмена.
    #[test]
    fn bundle_does_not_verify_against_another_address() {
        let a = peer();
        let b = peer();
        assert_eq!(
            a.bundle().verify(&b.dest.hash, &b.core()),
            Err(PqBundleError::AddressMismatch)
        );
    }

    /// Core-ключи должны быть ТЕМИ ЖЕ, иначе адрес не сойдётся: бандл не
    /// авторизует смену X25519/Ed25519 пира.
    #[test]
    fn bundle_cannot_swap_core_keys() {
        let victim = peer();
        let attacker = peer();
        assert_eq!(
            victim.bundle().verify(&victim.dest.hash, &attacker.core()),
            Err(PqBundleError::AddressMismatch)
        );
    }

    /// Freshness подписана: подкрутить её, не имея ключа, нельзя.
    #[test]
    fn tampered_freshness_is_rejected() {
        let p = peer();
        let mut tampered = p.bundle();
        tampered.freshness[9] ^= 0xFF;
        assert_eq!(
            tampered.verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::BadSignature)
        );
    }

    #[test]
    fn malformed_wire_is_rejected_by_shape() {
        let p = peer();
        let wire = p.bundle().to_bytes();

        assert_eq!(
            PqBundle::from_bytes(&wire[..wire.len() - 1]),
            Err(PqBundleError::BadLength {
                got: PQ_BUNDLE_WIRE_LEN - 1
            })
        );

        let mut bad_prefix = wire.clone();
        bad_prefix[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
        assert_eq!(
            PqBundle::from_bytes(&bad_prefix),
            Err(PqBundleError::BadPrefix { got: 0xC0 })
        );

        let mut bad_ver = wire.clone();
        bad_ver[1] = PQ_BUNDLE_VER + 1;
        assert_eq!(
            PqBundle::from_bytes(&bad_ver),
            Err(PqBundleError::UnsupportedVersion {
                got: PQ_BUNDLE_VER + 1
            })
        );
    }

    /// A3b: запрос — round-trip + отказы по форме. Ключевое: запрос НЕ
    /// перепутается ни с ответом, ни с офлайн-конвертом — префиксы разные.
    #[test]
    fn bundle_request_roundtrip_and_distinct_prefixes() {
        let p = peer();
        let wire = encode_bundle_request(&p.dest.hash);
        assert_eq!(wire.len(), PQ_BUNDLE_REQUEST_WIRE_LEN);
        assert_eq!(decode_bundle_request(&wire), Ok(p.dest.hash));

        // Три тега на одном Link'е должны различаться ЯВНО.
        assert_ne!(PQ_BUNDLE_REQUEST_PREFIX, PQ_BUNDLE_PREFIX);
        assert_ne!(
            PQ_BUNDLE_REQUEST_PREFIX,
            min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX
        );

        assert_eq!(
            decode_bundle_request(&wire[..wire.len() - 1]),
            Err(PqBundleError::BadLength {
                got: PQ_BUNDLE_REQUEST_WIRE_LEN - 1
            })
        );
        let mut bad_prefix = wire.clone();
        bad_prefix[0] = PQ_BUNDLE_PREFIX;
        assert_eq!(
            decode_bundle_request(&bad_prefix),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PREFIX
            })
        );
        let mut bad_ver = wire.clone();
        bad_ver[1] = PQ_BUNDLE_VER + 1;
        assert_eq!(
            decode_bundle_request(&bad_ver),
            Err(PqBundleError::UnsupportedVersion {
                got: PQ_BUNDLE_VER + 1
            })
        );
    }

    /// Версия входит в подписанный материал: перештамповать байт версии,
    /// не имея ключа, нельзя (защита от склейки будущего формата со старой
    /// подписью). Проверяем через сам `build_signed_data` — на wire такой
    /// бандл отсечёт `UnsupportedVersion` раньше.
    #[test]
    fn version_is_covered_by_signature() {
        let p = peer();
        let b = p.bundle();
        let signed_v1 = build_signed_data(
            &p.dest.hash,
            &b.mldsa_public,
            &b.mlkem_prekey,
            &b.name_hash,
            &b.freshness,
        );
        assert_eq!(signed_v1[0], PQ_BUNDLE_VER);
        let mut signed_v2 = signed_v1.clone();
        signed_v2[0] = PQ_BUNDLE_VER + 1;
        assert!(p.priv_id.public().verify(&signed_v1, &b.signature));
        assert!(!p.priv_id.public().verify(&signed_v2, &b.signature));
    }
}
