//! Forward-secrecy ratchet (A-track, slice A-S1).
//!
//! Тонкий sans-io фасад над [`openmls`] 0.8: 1:1 (MLS-of-2) и групповые
//! сессии с TreeKEM-ratchet'ом, прямой/обратной секретностью. Внешние API
//! принимают только сериализованные байты — openmls-типы НЕ протекают из
//! публичной поверхности (легче переехать на другую библиотеку при нужде).
//!
//! Baseline ciphersuite — [`BASELINE_CIPHERSUITE`]
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`). Выбор обусловлен:
//! - X25519/Ed25519 совпадают с примитивами `min-identity` ⇒ identity-binding
//!   через `BasicCredential` поверх raw Ed25519-pubkey (A-S4) без новых ключей;
//! - ChaCha20-Poly1305 — 256-битный AEAD (TLS 1.3 / Signal / IETF), полностью
//!   укладывается в «AES-256-эквивалент»-принцип `feedback_crypto_aes256_pq`
//!   на inner-уровне ratchet'а (outer Token остаётся AES-256-CBC);
//! - метка «128» в имени ciphersuite относится к классической security-strength
//!   X25519/SHA-256, не к длине AEAD-ключа (см. RFC 9420 §17.1).
//!
//! Альтернатива `MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448` потребовала бы новой
//! identity-пары X448/Ed448 — ломает binding к существующему `min-identity`
//! и не несёт выгоды (X25519 ≥128-bit classical security достаточно до PQ-S2).
//!
//! A-S1 scope (advisor-cap):
//! - in-process round-trip (Alice/Bob, app-сообщение);
//! - in-memory provider (тест-каркас; биндинг к `min-store` отложен до A-S3+);
//! - НЕТ `min-node`-интеграции, НЕТ `ml-kem` (PQXDH = A-S2).

pub mod handshake;
pub mod offline_envelope;
pub mod pq_bundle;
pub mod pqxdh;

mod state;

use openmls::group::{GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, StagedWelcome};
use openmls::prelude::{
    BasicCredential, Ciphersuite, Credential, CredentialWithKey, KeyPackage, KeyPackageIn,
    LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessageContent,
    ProtocolMessage, ProtocolVersion,
};
use openmls::schedule::{ExternalPsk, PreSharedKeyId, Psk};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

/// Базовый ciphersuite для A-S1: ChaCha20-Poly1305 + X25519 + Ed25519 + SHA-256.
/// PQ-варианты (A-S2) добавляются как альтернативные ciphersuites.
pub const BASELINE_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

#[derive(Debug, Error)]
pub enum RatchetError {
    #[error("openmls error: {0}")]
    Library(String),
    #[error("tls codec error: {0}")]
    Codec(String),
    #[error("unexpected MLS message body (ожидался {expected})")]
    UnexpectedBody { expected: &'static str },
    #[error("неподдерживаемый processed-content")]
    UnsupportedContent,
    /// HUNT-C2: `authorize`-замыкание [`Session::apply_commit_gated`] отклонило
    /// commit (автор не имеет прав на содержащееся Add/Remove-действие). Состояние
    /// группы НЕ мутировано — staged-commit отброшен до merge.
    #[error("commit не авторизован (актор не имеет прав на действие)")]
    Unauthorized,
    /// PQ-BODY-1 P3-B.4: офлайн PQ-конверт (ver=3) не разобран / не открылся
    /// (битый формат, неизвестный prefix/version, либо AEAD-tag не сошёлся —
    /// tamper / чужой ключ / неверный пре-ключ).
    #[error("offline envelope: {0}")]
    OfflineEnvelope(String),
}

/// HUNT-C2: сводка того, ЧТО входящий commit сделает с составом группы, для
/// app-layer authz ДО merge. Извлекается из `StagedCommit` после того, как
/// openmls `process_message` уже проверил подпись/epoch/позицию коммиттера, но
/// ПЕРЕД тем как изменение применено к дереву.
///
/// Идентичности — `Credential::serialized_content()` (в нашей конвенции
/// `from_min_identity` = raw Ed25519-pubkey члена). Caller мапит их в LXMF
/// dest_hash / роли своим носителем (`GroupEntry`).
pub struct CommitAuthInfo {
    /// Коммиттер (кто подписал commit) — `serialized_content()` его credential.
    pub committer: Vec<u8>,
    /// Credentials добавляемых членов (Add-proposals). Непусто ⇒ нужен `Invite`.
    pub added: Vec<Vec<u8>>,
    /// Credentials удаляемых членов (Remove-proposals), включая self-leave
    /// (когда единственный removed == committer).
    pub removed: Vec<Vec<u8>>,
}

impl CommitAuthInfo {
    /// Commit добавляет хотя бы одного члена ⇒ требует `Invite`-права.
    pub fn has_add(&self) -> bool {
        !self.added.is_empty()
    }

    /// Удаляемые члены, КРОМЕ самого коммиттера (self-leave не требует `Kick`).
    /// Каждый такой removed требует `can(actor, Kick, target_role)`.
    pub fn removed_others(&self) -> impl Iterator<Item = &[u8]> {
        self.removed
            .iter()
            .filter(move |c| c.as_slice() != self.committer.as_slice())
            .map(Vec::as_slice)
    }
}

fn lib_err<E: std::fmt::Display>(e: E) -> RatchetError {
    RatchetError::Library(e.to_string())
}

/// A-S1-persist-startup-wiring S1: shared-state fingerprint для restore-LR
/// drift-detection. `epoch` идёт на wire как u64 BE; `fingerprint` — 16 байт
/// (SHA-256 truncated от `epoch_authenticator` с domain-separator'ом — НЕ
/// сырой secret). См. [`Session::state_fingerprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateFingerprint {
    /// `MlsGroup::epoch().as_u64()` — increments на каждом Commit.
    pub epoch: u64,
    /// `SHA-256(domain-sep ‖ epoch_authenticator)[:16]`. Identical между
    /// двумя пирами с синхронизированным state'ом, диверг при любом drift'е.
    pub fingerprint: [u8; 16],
}

pub(crate) fn codec_err<E: std::fmt::Display>(e: E) -> RatchetError {
    RatchetError::Codec(e.to_string())
}

/// Криптографическая identity участника ratchet'а.
///
/// Хранит provider (= storage для приватных частей), signer (Ed25519) и
/// credential-with-key. Привязка к существующему `min-identity` (A-S4)
/// будет через подмену signer'а на ключ из `PrivateIdentity` — сейчас
/// scaffold генерит свежий Ed25519 для теста.
pub struct Identity {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
}

/// Дескриптор external PSK, зарегистрированного в provider'е identity.
/// Содержит сериализованный `PreSharedKeyId` (publishable) — передаётся
/// второй стороне для регистрации тем же id (с тем же hybrid-секретом).
pub struct ExternalPskHandle {
    psk_id: PreSharedKeyId,
}

impl ExternalPskHandle {
    /// Сериализует id (publishable). Secret-материал НЕ включён.
    pub fn id_bytes(&self) -> Result<Vec<u8>, RatchetError> {
        self.psk_id.tls_serialize_detached().map_err(codec_err)
    }
}

impl Identity {
    /// Создаёт новую identity с произвольной меткой (попадёт в credential).
    ///
    /// **TEST/SCAFFOLD only.** Генерит свежий Ed25519 ⇒ MLS-credential НЕ
    /// привязан к существующему `min-identity`. Для production используйте
    /// [`Identity::from_min_identity`] — иначе wire-MITM не детектируется
    /// (атакующий подменяет KeyPackage своим свежим Ed25519, lock-иконка
    /// горит, безопасность=0).
    pub fn new(label: &[u8]) -> Result<Self, RatchetError> {
        let provider = OpenMlsRustCrypto::default();
        let credential: Credential = BasicCredential::new(label.to_vec()).into();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(lib_err)?;
        signer.store(provider.storage()).map_err(lib_err)?;
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
        })
    }

    /// A-S4a: создаёт identity, переиспользуя Ed25519 из существующего
    /// [`min_identity::PrivateIdentity`]. Это обязательная привязка для
    /// production — без неё handshake MITM-able (см. docstring `new`).
    ///
    /// Внутренний `BasicCredential` хранит **байты Ed25519-pubkey** в
    /// `serialized_content()` — те же байты, что попадают в `min-identity::
    /// PublicIdentity::sign_pub`. Это инвариант, на котором держится
    /// identity-binding: получатель сверяет KeyPackage.signature_key с
    /// известным Ed25519 пира (announce/contact-book) — несовпадение =
    /// отвергаем handshake.
    pub fn from_min_identity(
        identity: &min_identity::PrivateIdentity,
    ) -> Result<Self, RatchetError> {
        let sign_key_bytes = identity.sign_key_bytes();
        let pub_key_bytes = identity.public().sign_pub_bytes().to_vec();

        let provider = OpenMlsRustCrypto::default();
        // BasicCredential = байты Ed25519-pubkey (инвариант идентификации).
        let credential: Credential = BasicCredential::new(pub_key_bytes.clone()).into();
        let signer = SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            sign_key_bytes.to_vec(),
            pub_key_bytes.clone(),
        );
        signer.store(provider.storage()).map_err(lib_err)?;
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: pub_key_bytes.into(),
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
        })
    }

    /// Возвращает байты Ed25519-pubkey, использованного в credential. Для
    /// `from_min_identity` это совпадает с `PrivateIdentity::public().sign_pub`.
    /// Используется для матчинга peer→session в A-S4c и для проверки
    /// identity-binding на принимающей стороне.
    pub fn credential_pubkey(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }

    /// Глубокая копия identity вместе со ВСЕМ приватным материалом в
    /// storage'е (`F4-MULTI-GROUP-IDENTITY`).
    ///
    /// Зачем нужно: [`Session::join_from_welcome`] берёт `Identity` **по
    /// значению** — иначе openmls не может отдать провайдер группе во
    /// владение. Пока pre-join identity одна на узел, первый же Welcome
    /// уносил её целиком вместе с приватными init-key всех остальных
    /// выданных KeyPackage'ей. Вызывающий отдаёт join'у копию и оставляет
    /// оригинал себе.
    ///
    /// `#[derive(Clone)]` тут не годится: `OpenMlsRustCrypto` реализует
    /// `Clone` только под фичей `test-utils`, включать которую в
    /// production-сборке нельзя. Копируем через уже существующий и
    /// покрытый тестами round-trip snapshot'а — ноль новых зависимостей.
    /// Отсюда и `try_`: сериализация fallible.
    pub fn try_clone(&self) -> Result<Self, RatchetError> {
        Self::restore_state(&self.serialize_state()?)
    }

    /// A-S1-persistence-shim: сериализует MLS-state (credential label +
    /// signer pubkey + storage map) в opaque-bytes. Caller обязан передать
    /// результат в Tier-2 sealed slot + monotonic version counter (см.
    /// min-store `mls_state`). Magic = `b"mls-snap-v1\0"`.
    pub fn serialize_state(&self) -> Result<Vec<u8>, RatchetError> {
        let label = self
            .credential_with_key
            .credential
            .serialized_content()
            .to_vec();
        let pub_key = self.signer.to_public_vec();
        let map = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| lib_err("storage RwLock poisoned"))?
            .clone();
        let snap = state::Snapshot {
            label,
            pub_key,
            map,
        };
        state::encode(&snap)
    }

    /// A-S1-persistence-shim: восстанавливает Identity из snapshot-bytes.
    /// Magic mismatch / truncated / trailing bytes → `RatchetError::Codec`.
    /// Signer читается из восстановленного storage по pubkey — приватный
    /// материал НЕ хранится отдельно в snapshot.
    pub fn restore_state(bytes: &[u8]) -> Result<Self, RatchetError> {
        let snap = state::decode(bytes)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| lib_err("storage RwLock poisoned"))?;
            *values = snap.map;
        }
        let signer =
            SignatureKeyPair::read(provider.storage(), &snap.pub_key, SignatureScheme::ED25519)
                .ok_or_else(|| {
                    lib_err("snapshot: signer pubkey не найден в восстановленном storage")
                })?;
        let credential: Credential = BasicCredential::new(snap.label.clone()).into();
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: snap.pub_key.into(),
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
        })
    }

    /// Регистрирует новый external PSK (например, hybrid-секрет PQXDH) в
    /// provider'е identity. `psk_id_bytes` — публичный идентификатор (попадёт
    /// в wire); `psk_secret` — общий секретный материал, который ДОЛЖЕН быть
    /// идентичен у второй стороны.
    pub fn register_new_external_psk(
        &self,
        psk_id_bytes: Vec<u8>,
        psk_secret: &[u8],
    ) -> Result<ExternalPskHandle, RatchetError> {
        let psk = Psk::External(ExternalPsk::new(psk_id_bytes));
        let psk_id = PreSharedKeyId::new(BASELINE_CIPHERSUITE, self.provider.rand(), psk)
            .map_err(lib_err)?;
        psk_id.store(&self.provider, psk_secret).map_err(lib_err)?;
        Ok(ExternalPskHandle { psk_id })
    }

    /// Регистрирует ту же external-PSK на второй стороне по сериализованному
    /// id, полученному из [`ExternalPskHandle::id_bytes`]. `psk_secret`
    /// обязан совпадать с зарегистрированным инициатором.
    pub fn import_external_psk(
        &self,
        id_bytes: &[u8],
        psk_secret: &[u8],
    ) -> Result<ExternalPskHandle, RatchetError> {
        let psk_id = PreSharedKeyId::tls_deserialize_exact(id_bytes).map_err(codec_err)?;
        psk_id.store(&self.provider, psk_secret).map_err(lib_err)?;
        Ok(ExternalPskHandle { psk_id })
    }

    /// Создаёт свежий KeyPackage и кладёт приватные части в собственный
    /// storage. Возвращает сериализованную публичную часть для отправки.
    pub fn keypackage(&self) -> Result<Vec<u8>, RatchetError> {
        let kp_bundle = KeyPackage::builder()
            .build(
                BASELINE_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(lib_err)?;
        let kp: KeyPackage = kp_bundle.key_package().clone();
        kp.tls_serialize_detached().map_err(codec_err)
    }
}

/// Артефакты приглашения нового участника.
pub struct WelcomeArtifacts {
    /// `Welcome`-сообщение для приглашаемого (содержит ключи к группе).
    pub welcome: Vec<u8>,
    /// `Commit`-сообщение для уже существующих участников (fan-out).
    pub commit: Vec<u8>,
}

/// Активная ratchet-сессия (MLS-группа).
pub struct Session {
    identity: Identity,
    group: MlsGroup,
}

impl Session {
    /// Создаёт пустую группу-инициатора.
    pub fn create_group(identity: Identity) -> Result<Self, RatchetError> {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BASELINE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new(
            &identity.provider,
            &identity.signer,
            &cfg,
            identity.credential_with_key.clone(),
        )
        .map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// A-S1-persistence-shim: байты `GroupId` (opaque). Передаются в S2
    /// upsert рядом с blob — на restore caller знает, какую группу грузить
    /// из восстановленного storage.
    pub fn group_id_bytes(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    /// GROUP-FS F6: текущий MLS epoch группы (`GroupEpoch::as_u64`).
    /// Owner после `add_member` инкрементируется до 1, после ещё одного
    /// add — 2, и т.д. Receiver после `apply_commit` подтягивается к
    /// той же epoch. Используется для event-эмита `GroupCommitApplied`.
    pub fn current_epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// A-S1-persist-startup-wiring S1: shared-state fingerprint для
    /// restore-LR drift-detection. Identical для двух пиров с
    /// синхронизированным MLS-state'ом (same epoch + same Commit-цепочка).
    ///
    /// Источник: `MlsGroup::epoch_authenticator()` (RFC 9420 §8.5.1 —
    /// HKDF-derived secret из epoch_secret c label "authentication",
    /// детерминистичен между members). Сырой authenticator НЕ кладём на
    /// wire (privacy-leak — позволил бы eavesdropper'у подтвердить «эти
    /// два узла в одной группе на этом epoch»): hashим SHA-256 с
    /// domain-separator'ом, truncate до 16B.
    pub fn state_fingerprint(&self) -> StateFingerprint {
        use sha2::{Digest, Sha256};
        const DOMAIN_SEP: &[u8] = b"min-a-s1-restore-fingerprint-v1";
        let auth = self.group.epoch_authenticator().as_slice();
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_SEP);
        hasher.update(auth);
        let digest = hasher.finalize();
        let mut fingerprint = [0u8; 16];
        fingerprint.copy_from_slice(&digest[..16]);
        StateFingerprint {
            epoch: self.group.epoch().as_u64(),
            fingerprint,
        }
    }

    /// A-S1-persistence-shim: snapshot identity-state. Прокси к
    /// [`Identity::serialize_state`] — Session-API не выставляет Identity
    /// наружу, поэтому caller получает snapshot через session.
    pub fn identity_state(&self) -> Result<Vec<u8>, RatchetError> {
        self.identity.serialize_state()
    }

    /// A-S1-persistence-shim: восстанавливает Session, грузя MlsGroup из
    /// `identity.provider.storage` по `group_id_bytes`. `identity` обязан
    /// быть восстановлен через [`Identity::restore_state`] до этого вызова.
    pub fn reload(identity: Identity, group_id_bytes: &[u8]) -> Result<Self, RatchetError> {
        let gid = GroupId::from_slice(group_id_bytes);
        let group = MlsGroup::load(identity.provider.storage(), &gid)
            .map_err(lib_err)?
            .ok_or_else(|| lib_err("reload: MlsGroup не найдена в восстановленном storage"))?;
        Ok(Self { identity, group })
    }

    /// A-S1-persistence-shim: self-contained snapshot Session'а
    /// (`identity_state` + `group_id` в одном blob'е). Caller передаёт
    /// результат в Tier-2 sealed slot без знания внутреннего формата.
    /// Magic = `b"mls-sess-v1\0"`.
    pub fn snapshot(&self) -> Result<Vec<u8>, RatchetError> {
        let gid = self.group.group_id().as_slice();
        let identity_bytes = self.identity.serialize_state()?;
        let gid_len = u32::try_from(gid.len()).map_err(|_| codec_err("group_id > u32"))?;
        let mut out =
            Vec::with_capacity(state::SESSION_MAGIC.len() + 4 + gid.len() + identity_bytes.len());
        out.extend_from_slice(state::SESSION_MAGIC);
        out.extend_from_slice(&gid_len.to_be_bytes());
        out.extend_from_slice(gid);
        out.extend_from_slice(&identity_bytes);
        Ok(out)
    }

    /// A-S1-persistence-shim: восстанавливает Session из self-contained
    /// snapshot'а ([`Session::snapshot`]). Magic mismatch / truncated → Err.
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, RatchetError> {
        if bytes.len() < state::SESSION_MAGIC.len() + 4 {
            return Err(codec_err("session-snapshot: truncated header"));
        }
        let (magic, rest) = bytes.split_at(state::SESSION_MAGIC.len());
        if magic != state::SESSION_MAGIC {
            return Err(codec_err("session-snapshot: magic mismatch"));
        }
        let (gid_len_bytes, rest) = rest.split_at(4);
        let gid_len = u32::from_be_bytes([
            gid_len_bytes[0],
            gid_len_bytes[1],
            gid_len_bytes[2],
            gid_len_bytes[3],
        ]) as usize;
        if rest.len() < gid_len {
            return Err(codec_err("session-snapshot: truncated group_id"));
        }
        let (group_id, identity_bytes) = rest.split_at(gid_len);
        let identity = Identity::restore_state(identity_bytes)?;
        Session::reload(identity, group_id)
    }

    /// Присоединяется к группе по полученному `Welcome`-сообщению.
    pub fn join_from_welcome(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<Self, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(codec_err)?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Welcome",
                })
            }
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&identity.provider, &join_cfg, welcome, None)
            .map_err(lib_err)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// A-S2: добавляет PSK proposal в pending-список группы. При следующем
    /// [`Session::add_member`] этот proposal войдёт в commit и `Welcome`-
    /// сообщение, замешивая PSK-секрет в epoch-1 key-schedule.
    pub fn propose_external_psk(&mut self, handle: &ExternalPskHandle) -> Result<(), RatchetError> {
        self.group
            .propose_external_psk(
                &self.identity.provider,
                &self.identity.signer,
                handle.psk_id.clone(),
            )
            .map_err(lib_err)?;
        Ok(())
    }

    /// Добавляет участника по его сериализованному KeyPackage.
    /// Локальный commit мерджится сразу (1:1 случай: единственный участник).
    pub fn add_member(
        &mut self,
        keypackage_bytes: &[u8],
    ) -> Result<WelcomeArtifacts, RatchetError> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(keypackage_bytes).map_err(codec_err)?;
        let kp = kp_in
            .validate(self.identity.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(lib_err)?;
        let (commit_out, welcome_out, _group_info) = self
            .group
            .add_members(
                &self.identity.provider,
                &self.identity.signer,
                core::slice::from_ref(&kp),
            )
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(WelcomeArtifacts {
            welcome: serialize_out(&welcome_out)?,
            commit: serialize_out(&commit_out)?,
        })
    }

    /// A-S3: применяет полученный commit (Add/Remove/Update) к локальной
    /// группе и продвигает epoch. Существующие участники ОБЯЗАНЫ вызвать это
    /// на каждый commit от других, иначе застрянут в старой эпохе и потеряют
    /// ключи декодирования. Создатель commit'а уже мёрджит его внутри
    /// `add_member`/`remove_member_by_identity` — повторно вызывать `apply_commit`
    /// у себя НЕ нужно (и нельзя — own-commit не приходит через
    /// `process_message`).
    pub fn apply_commit(&mut self, commit_bytes: &[u8]) -> Result<(), RatchetError> {
        // Ungated: применяет любой валидный commit (1:1-ratchet + тесты, где
        // authz не нужна). Групповой receive-путь идёт через
        // [`Session::apply_commit_gated`] (HUNT-C2 authz).
        self.apply_commit_gated(commit_bytes, |_| true)
    }

    /// HUNT-C2: применяет commit, но лишь если `authorize(&CommitAuthInfo)` →
    /// `true`. `process_message` уже проверил подпись/epoch/позицию коммиттера;
    /// `authorize` добавляет app-layer проверку **авторитета** (роль автора
    /// против Add/Remove-действия) — MLS сам ролей не несёт (RFC 9750),
    /// поэтому без этого гейта ЛЮБОЙ член мог бы добавить/удалить кого угодно.
    ///
    /// `authorize` вызывается ПОСЛЕ построения `StagedCommit`, но ДО merge:
    /// при отказе состояние группы остаётся нетронутым и возвращается
    /// [`RatchetError::Unauthorized`]. Self-действия (rotate own key = update-
    /// only commit; self-leave = removed == committer) caller обязан всегда
    /// пропускать — они не несут `added`/`removed_others`.
    pub fn apply_commit_gated<F>(
        &mut self,
        commit_bytes: &[u8],
        authorize: F,
    ) -> Result<(), RatchetError>
    where
        F: FnOnce(&CommitAuthInfo) -> bool,
    {
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Commit (Public/Private)",
                })
            }
        };
        // SEC-1 P0: openmls 0.8.1 содержит `debug_assert!(false, ...)` в
        // `private_message_in.rs:136` на путь AEAD-decrypt fail (crafted
        // ciphertext с битым тегом панику­ет debug-сборку). Оборачиваем
        // `process_message` в catch_unwind: panic → `RatchetError::Library`,
        // caller (handler) тихо дропает событие через существующий `match`.
        // `AssertUnwindSafe` нужен: `&mut MlsGroup` не реализует UnwindSafe.
        // Безопасно: panic происходит ДО мутации MLS-state (внутри AEAD-
        // verify), поэтому состояние группы остаётся консистентным.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_commit)".into())
        })?
        .map_err(lib_err)?;
        // Коммиттер — до `into_content` (оно поглощает `processed`).
        let committer = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Add-цели: credential каждого добавляемого key-package.
                let added: Vec<Vec<u8>> = staged
                    .add_proposals()
                    .map(|p| {
                        p.add_proposal()
                            .key_package()
                            .leaf_node()
                            .credential()
                            .serialized_content()
                            .to_vec()
                    })
                    .collect();
                // Remove-цели: credential leaf'а по индексу (ещё в дереве до merge).
                let removed: Vec<Vec<u8>> = staged
                    .remove_proposals()
                    .filter_map(|p| {
                        let idx = p.remove_proposal().removed();
                        self.group
                            .member(idx)
                            .map(|c| c.serialized_content().to_vec())
                    })
                    .collect();
                let info = CommitAuthInfo {
                    committer,
                    added,
                    removed,
                };
                if !authorize(&info) {
                    // Отказ ДО merge ⇒ группа не мутирована.
                    return Err(RatchetError::Unauthorized);
                }
                self.group
                    .merge_staged_commit(&self.identity.provider, *staged)
                    .map_err(lib_err)?;
                Ok(())
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// A-S3: удаляет участника по байтам identity-label (то, что было
    /// передано в `Identity::new`). Возвращает commit для рассылки оставшимся —
    /// каждый из них обязан вызвать [`Session::apply_commit`]. Локальный
    /// pending commit мёрджится сразу.
    ///
    /// Forward-secrecy: после rotate epoch удалённый участник теряет
    /// application-secret следующей эпохи (своих senders-keys у него нет в
    /// новом TreeKEM-секрете) ⇒ сообщения после remove он расшифровать НЕ
    /// сможет, даже если перехватит wire.
    pub fn remove_member_by_identity(&mut self, label: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let target_index = self.find_member_index(label)?;
        let (commit_out, _welcome, _group_info) = self
            .group
            .remove_members(
                &self.identity.provider,
                &self.identity.signer,
                &[target_index],
            )
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// A-S4c2: возвращает байты `serialized_content()` ЕДИНСТВЕННОГО другого
    /// члена 1:1-группы (т.е. credential = Ed25519-pubkey пира в нашей
    /// конвенции `from_min_identity`). Используется для identity-binding
    /// после `on_response`/`on_welcome`: caller сравнивает результат с
    /// long-term Ed25519 пира из path_table; несовпадение ⇒ MITM-reject.
    ///
    /// GROUP-FS F5: список credential.serialized_content() всех членов
    /// группы кроме себя. Используется для fan-out application-сообщений
    /// (отправитель должен превратить каждый pub-key в LXMF dest_hash
    /// и broadcast'нуть по одному ciphertext'у на члена). Pre-Welcome
    /// группы (только owner) дают пустой Vec.
    pub fn other_members_credentials(&self) -> Vec<Vec<u8>> {
        let me = self.identity.credential_pubkey();
        self.group
            .members()
            .filter(|m| m.credential.serialized_content() != me)
            .map(|m| m.credential.serialized_content().to_vec())
            .collect()
    }

    /// 1:1 модель ⇒ ожидается ровно 2 члена (свой + чужой). Любое другое
    /// число членов = ошибка контракта (group N>2 вне scope A-S4).
    pub fn other_member_credential(&self) -> Result<Vec<u8>, RatchetError> {
        let mut others = self
            .group
            .members()
            .filter(|m| m.credential.serialized_content() != self.identity.credential_pubkey());
        let first = others.next().ok_or_else(|| {
            RatchetError::Library("other_member_credential: в группе только свой член".into())
        })?;
        if others.next().is_some() {
            return Err(RatchetError::Library(
                "other_member_credential: ожидалась 1:1-группа, найдено N>2".into(),
            ));
        }
        Ok(first.credential.serialized_content().to_vec())
    }

    fn find_member_index(&self, label: &[u8]) -> Result<LeafNodeIndex, RatchetError> {
        self.group
            .members()
            .find(|m| m.credential.serialized_content() == label)
            .map(|m| m.index)
            .ok_or_else(|| {
                RatchetError::Library(format!(
                    "member с label {:?} не найден в группе",
                    String::from_utf8_lossy(label)
                ))
            })
    }

    /// Шифрует прикладное сообщение.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let out = self
            .group
            .create_message(&self.identity.provider, &self.identity.signer, plaintext)
            .map_err(lib_err)?;
        serialize_out(&out)
    }

    /// Расшифровывает прикладное сообщение.
    /// Поддерживает только `PrivateMessage` (app-сообщения).
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "PrivateMessage",
                })
            }
        };
        // SEC-1 P0: см. комментарий в `apply_commit` — тот же panic-point
        // в `process_message` на crafted PrivateMessage с битым AEAD-тегом.
        // catch_unwind конвертирует panic в Err; node-handler (group_session
        // F5 path) ловит Err и буферизует ct для retry после следующего
        // Commit'а (existing flow), поэтому каскадного эффекта нет.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| RatchetError::Library("openmls panic in process_message (decrypt)".into()))?
        .map_err(lib_err)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(app.into_bytes()),
            _ => Err(RatchetError::UnsupportedContent),
        }
    }
}

fn serialize_out(out: &MlsMessageOut) -> Result<Vec<u8>, RatchetError> {
    out.tls_serialize_detached().map_err(codec_err)
}

/// GROUP-FS F6: pre-parse `group_id` из commit/application MLS-сообщения
/// **без** provider state. Используется receiver-side router'ом, чтобы
/// направить incoming `min:mls_commit` в правильную `Session` среди
/// нескольких групп. Provider-state требуется только для `process_message`/
/// `apply_commit` — а `group_id` живёт в plaintext-headers (TLS-codec
/// `FramedContent.group_id`) и достижим через простой `tls_deserialize`.
///
/// Чистая функция: один parse шаг, ноль side-effects, ноль аллокаций
/// (помимо возвращаемого `Vec<u8>`). Возвращает `RatchetError::Codec`
/// для невалидных/неполных bytes — caller трактует как drop.
pub fn peek_group_id(commit_bytes: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).map_err(codec_err)?;
    let protocol_message: ProtocolMessage = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
        MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
        _ => {
            return Err(RatchetError::UnexpectedBody {
                expected: "PublicMessage/PrivateMessage with group_id",
            })
        }
    };
    Ok(protocol_message.group_id().as_slice().to_vec())
}
