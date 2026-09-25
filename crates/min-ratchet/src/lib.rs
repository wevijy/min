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
//!   укладывается в принцип «симметрика не слабее AES-256»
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
pub mod link_upgrade;
pub mod offline_envelope;
pub mod owner_binding;
pub mod pq_bundle;
pub mod pqxdh;
pub mod prekey_rotation;
pub mod role_cert;
pub mod role_registry;

mod state;

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Mutex;

use openmls::group::{
    GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, StagedCommit, StagedWelcome,
};
use openmls::prelude::GroupContext;
use openmls::prelude::{
    BasicCredential, Ciphersuite, Credential, CredentialWithKey, Extension, Extensions, KeyPackage,
    KeyPackageIn, LeafNode, LeafNodeIndex, LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, ProcessedMessageContent, Proposal, ProposalOrRefType, ProtocolMessage,
    ProtocolVersion, QueuedProposal, Sender, UnknownExtension,
};
use openmls::schedule::{ExternalPsk, PreSharedKeyId, Psk};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider as _;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use role_registry::{CommitFacts, GceFacts, Registry, Roles, SigningKey};
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

/// Базовый ciphersuite для A-S1: ChaCha20-Poly1305 + X25519 + Ed25519 + SHA-256.
/// PQ-варианты (A-S2) добавляются как альтернативные ciphersuites.
pub const BASELINE_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// `KP-MINT-UNBOUNDED`: сколько выданных и ещё не востребованных
/// KeyPackage'ей узел держит в pre-join storage'е.
///
/// Каждый входящий `min:kp_req` чеканит новый KeyPackage, и его приватный
/// init-key оседает в storage'е до тех пор, пока не приедет Welcome. Замерено:
/// **1996 Б на KeyPackage** в сериализованном виде (`KeyPackage`-запись
/// провайдера, ровно одна на выдачу; ничего другого выдача не пишет — база
/// identity 603 Б, `SignatureKeyPair`). Без предела это линейный рост от
/// количества чужих запросов: 200 запросов = 404 КБ, миллион = ~2 ГБ.
///
/// 64 — не «сколько влезет в память» (64 × 2 КБ = 128 КБ, влезло бы и на два
/// порядка больше), а «сколько приглашений может честно висеть in-flight
/// одновременно». Порядок величины у легитимного сценария — единицы:
/// приглашение живёт `PENDING_INVITE_TTL_MS` и гасится Welcome'ом.
/// Десятикратный запас берём затем, что вытеснение здесь **невосстановимо**:
/// у вытесненного KeyPackage'а Welcome уже не расшифруется, а перезапросить
/// его приглашающий не догадается.
///
/// Оценка «единицы» верна с тех пор, как повтор от одного источника перестал
/// чеканить новое (`KP-REQ-NO-RATE-LIMIT`, `GroupRegistry::handle_kp_request`).
/// **До этого она была неверна**: приглашающий повторяет `kp_req` раз в 5 с,
/// и один зависший инвайт прокручивал весь кап примерно за пять минут — сам,
/// без чужого трафика.
///
/// Остаточная цена, принятая осознанно: поток с 64+ РАЗНЫХ адресов, успевший
/// уложиться в окно «выдали KeyPackage → приехал Welcome», всё ещё вытеснит
/// приглашение. Per-source лимит здесь не помогает по построению — каждый
/// источник под своим капом; бороться пришлось бы с числом источников.
pub const MAX_PENDING_KEY_PACKAGES: usize = 64;

/// Storage-label, под которым `openmls_memory_storage` держит выданные
/// KeyPackage-бандлы (`KEY_PACKAGE_LABEL` в провайдере — приватная
/// константа, поэтому дублируется здесь).
///
/// Значение не проверяет само себя, и проверка нужна: ошибись здесь буквой —
/// фильтр перестанет находить записи, очередь останется пустой, вытеснять
/// будет нечего, и cap отключится **молча**. Поэтому пин не на константу, а на
/// наблюдаемое следствие: `minting_is_bounded`
/// (`tests/keypackage_cap.rs`) чеканит 200 KeyPackage'ей и требует, чтобы
/// storage не вырос сверх капа. Неверный label уронит его.
const KEY_PACKAGE_STORAGE_LABEL: &[u8] = b"KeyPackage";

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
    /// `X25519-LOW-ORDER-UNCHECKED`: X25519-половина гибрида дала нулевой
    /// общий секрет — точка пира малопорядковая (RFC 7748 §6.1). ML-KEM-половина
    /// сама по себе устояла бы, но гибрид по определению требует ОБЕИХ, и
    /// молчаливое вырождение до KEM-only — это тихое понижение класса.
    #[error("X25519-половина гибрида вырождена (малопорядковая точка пира)")]
    DegenerateX25519,
    /// PQ-BODY-1 P3-B.4: офлайн PQ-конверт (ver=3) не разобран / не открылся
    /// (битый формат, неизвестный prefix/version, либо AEAD-tag не сошёлся —
    /// tamper / чужой ключ / неверный пре-ключ).
    #[error("offline envelope: {0}")]
    OfflineEnvelope(String),
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: the Welcome's GroupContext
    /// carries no owner binding; an owned-group join fails closed.
    #[error("group context carries no owner binding")]
    MissingOwnerBinding,
    /// The owner binding payload is not a v1 binding of the exact length.
    #[error("malformed owner binding: {0}")]
    MalformedOwnerBinding(&'static str),
    /// A leaf of an owned group carries a credential that is not its own
    /// signature key (design R6): the gate matches members by credential
    /// bytes, so such a leaf would read as whoever's key it claims.
    #[error("leaf credential is not its signature key")]
    CredentialNotSignatureKey,
    /// A role certificate payload is not a v1 certificate of the exact
    /// length, or carries a role or timestamp a certificate cannot hold.
    #[error("malformed role certificate: {0}")]
    MalformedRoleCert(&'static str),
    /// A role certificate is not signed by the owner binding's key for this
    /// group and this leaf key.
    #[error("role certificate does not verify")]
    InvalidRoleCert,
    /// Only the owner the binding names signs an owner-issued role
    /// certificate. `GROUP-OWNERSHIP-CONTINUITY`: a delegated (co-owner→
    /// admin) certificate is signed by a co-owner instead
    /// ([`Session::sign_delegated_role_cert`]), but only when the caller
    /// presents its own currently-valid `Owner`-role certificate — this
    /// error also covers that proof failing.
    #[error("not the owner named by the owner binding")]
    NotGroupOwner,
    /// Design R7b: a leaf of an owned group carries an extension other than
    /// a role certificate.
    #[error("leaf carries a forbidden extension type {0:#06x}")]
    ForbiddenLeafExtension(u16),
    /// `V` refused the commit (design §5.2). Its own variant rather than
    /// [`RatchetError::Unauthorized`], because the two verdicts differ in
    /// what a node may do next: the node's gate reads records that can still
    /// arrive, while a registry denial is a property of the bytes and is
    /// final — the same commit refused now is refused on every later read.
    #[error("role registry: {0}")]
    RegistryDenied(#[from] role_registry::Denial),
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
    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: подмножество [`Self::removed`] —
    /// те, кого удаляет их СОБСТВЕННЫЙ Remove-proposal
    /// ([`Session::propose_self_leave`]), а commit лишь накрывает выход.
    ///
    /// Отдельно от «removed == committer» потому, что коммиттер здесь —
    /// другой участник: без этого поля добровольный выход читался бы как
    /// `Kick` и требовал бы прав, которых у накрывающего может не быть.
    pub self_removed: Vec<Vec<u8>>,
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: the committer's leaf signature
    /// key — what the owner binding and role certificates name.
    pub committer_signature_key: Vec<u8>,
    /// The commit carries a GroupContextExtensions proposal, i.e. it can
    /// rewrite the owner binding.
    pub touches_gce: bool,
    /// M2: the verified role certificate in the committer's leaf as this
    /// commit leaves it — the UpdatePath leaf when the commit has a path,
    /// the committer's current leaf otherwise. `None` without a certificate
    /// and outside an owned group.
    pub committer_cert: Option<role_cert::RoleCert>,
    /// TASK-122: the commit's signer is a member (`Sender::Member`). `false`
    /// is an external commit (`Sender::NewMemberCommit`): its signer joins
    /// through his own ExternalInit and UpdatePath, with no Add proposal for
    /// an Invite check to read. Min builds no external commit.
    pub sender_is_member: bool,
    /// TASK-122: every proposal the commit carries is an Add, a Remove or a
    /// GroupContextExtensions proposal, and a member sent each one. An honest
    /// Min node sends a group nothing else; openmls leaves some of the rest
    /// to the application (`ProposalQueue::filter_proposals`: a Custom
    /// proposal is "checked by the application instead").
    pub proposals_on_allow_list: bool,
    /// C2: the same commit as the role registry reads it — dead keys, the
    /// keys the tree is left with, the GroupContextExtensions proposal and
    /// whether the committer rotated his own leaf key. `None` outside an
    /// owned group, where there is no registry to judge against.
    ///
    /// The node's gate is handed this so that C3 can read roles off it; in
    /// C2 `V` has already run over it by the time the gate sees it.
    pub facts: Option<CommitFacts>,
}

impl CommitAuthInfo {
    /// Commit добавляет хотя бы одного члена ⇒ требует `Invite`-права.
    pub fn has_add(&self) -> bool {
        !self.added.is_empty()
    }

    /// Удаляемые члены, КРОМЕ ушедших по своей воле: самого коммиттера
    /// (self-leave одним commit'ом) и тех, чей выход накрыт по их
    /// собственному proposal'у ([`Self::self_removed`]). Каждый оставшийся
    /// требует `can(actor, Kick, target_role)`.
    pub fn removed_others(&self) -> impl Iterator<Item = &[u8]> {
        self.removed
            .iter()
            .filter(move |c| c.as_slice() != self.committer.as_slice())
            .filter(move |c| !self.self_removed.contains(c))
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
    /// `KP-MINT-UNBOUNDED`: storage-ключи выданных KeyPackage'ей в порядке
    /// выдачи. Переполнение [`MAX_PENDING_KEY_PACKAGES`] вытесняет с головы.
    ///
    /// Порядок = порядок выдачи, и он же LRU: KeyPackage одноразовый, его
    /// единственное «использование» — приезд Welcome'а, который запись
    /// удаляет. Обращений, обновляющих давность, у записи не бывает.
    ///
    /// `Mutex`, а не `&mut self`: [`Identity::keypackage`] берёт `&self`
    /// (так её зовут ~30 сайтов, включая крейты вне этой правки), а сам
    /// storage провайдера и без того за `RwLock`.
    issued_keypackages: Mutex<KeyPackageLedger>,
}

/// Учёт выданных KeyPackage'ей: очередь storage-ключей + счётчик вытеснений.
#[derive(Debug, Default)]
struct KeyPackageLedger {
    /// Storage-ключи живых KeyPackage-записей, голова = самая старая.
    queue: VecDeque<Vec<u8>>,
    /// Сколько записей вытеснено капом за время жизни identity. Ненулевое
    /// значение = узел получает `kp_req` быстрее, чем успевает вступать;
    /// ключевой сигнал спама (зеркало `PathTable::evictions`).
    evicted: u64,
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
            issued_keypackages: Mutex::default(),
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
            issued_keypackages: Mutex::default(),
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
        // `KP-MINT-UNBOUNDED`: очередь восстанавливается из самого storage'а, а
        // не заводится пустой. Иначе cap считал бы 0 при непустой карте —
        // ровно та дыра, ради которой cap и вводится. Порядок выдачи snapshot
        // не хранит, поэтому берём детерминированный (по ключу): для
        // одноразовых записей это лишь выбор жертвы вытеснения, а не
        // корректность.
        let issued = Self::keypackage_storage_keys(&provider)?;
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            issued_keypackages: Mutex::new(KeyPackageLedger {
                queue: issued.into_iter().collect(),
                evicted: 0,
            }),
        })
    }

    /// Storage-ключи всех живых KeyPackage-записей провайдера, отсортированные
    /// (детерминизм — снимок берётся из `HashMap`).
    fn keypackage_storage_keys(provider: &OpenMlsRustCrypto) -> Result<Vec<Vec<u8>>, RatchetError> {
        let values = provider
            .storage()
            .values
            .read()
            .map_err(|_| lib_err("storage RwLock poisoned"))?;
        let mut keys: Vec<Vec<u8>> = values
            .keys()
            .filter(|k| k.starts_with(KEY_PACKAGE_STORAGE_LABEL))
            .cloned()
            .collect();
        keys.sort_unstable();
        Ok(keys)
    }

    /// Сколько выданных KeyPackage'ей ещё лежит в storage'е (тесты +
    /// диагностика). Потолок — [`MAX_PENDING_KEY_PACKAGES`].
    pub fn pending_keypackage_count(&self) -> usize {
        self.issued_keypackages
            .lock()
            .map(|l| l.queue.len())
            .unwrap_or(0)
    }

    /// Сколько KeyPackage'ей вытеснено капом за время жизни identity.
    /// `> 0` ⇒ входящих `kp_req` больше, чем узел способен держать.
    pub fn evicted_keypackage_count(&self) -> u64 {
        self.issued_keypackages
            .lock()
            .map(|l| l.evicted)
            .unwrap_or(0)
    }

    /// `KP-MINT-UNBOUNDED`: снять с головы очереди всё, что не помещается в
    /// [`MAX_PENDING_KEY_PACKAGES`], удалив приватный материал из storage'а.
    fn evict_keypackages_over_cap(&self) -> Result<(), RatchetError> {
        let mut ledger = self
            .issued_keypackages
            .lock()
            .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?;
        while ledger.queue.len() > MAX_PENDING_KEY_PACKAGES {
            let Some(oldest) = ledger.queue.pop_front() else {
                break;
            };
            self.provider
                .storage()
                .values
                .write()
                .map_err(|_| lib_err("storage RwLock poisoned"))?
                .remove(&oldest);
            ledger.evicted += 1;
        }
        Ok(())
    }

    /// `KP-MINT-UNBOUNDED`: выбросить из storage'а KeyPackage'и, которые
    /// потратил этот Welcome, и подравнять по нему очередь.
    ///
    /// openmls удаляет востребованный KeyPackage сам
    /// (`keys_for_welcome` → `delete_key_package`) — но делает это в том
    /// провайдере, который получил join, а join после `4e8e8bb` получает
    /// **копию**. В singleton'е потраченный init-key поэтому остаётся жить, и
    /// естественный GC, на который прежняя редакция бэклога неявно опиралась,
    /// исчез вместе с `take()`. Возвращаем его явно.
    ///
    /// Возвращает число удалённых записей. Ошибка разбора Welcome'а — не
    /// ошибка вызова: если Welcome не разобрался, то и join по нему не
    /// состоялся, удалять нечего.
    pub fn forget_welcome_keypackages(&self, welcome_bytes: &[u8]) -> Result<usize, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(codec_err)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(RatchetError::UnexpectedBody {
                expected: "Welcome",
            });
        };
        for secrets in welcome.secrets() {
            self.provider
                .storage()
                .delete_key_package(&secrets.new_member())
                .map_err(lib_err)?;
        }
        // Очередь держит storage-ключи, а удаляли мы по hash-ref'у ⇒
        // сверяемся с картой, а не пересчитываем ключ руками (формат ключа —
        // приватная деталь провайдера).
        let live: HashSet<Vec<u8>> = Self::keypackage_storage_keys(&self.provider)?
            .into_iter()
            .collect();
        let mut ledger = self
            .issued_keypackages
            .lock()
            .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?;
        let before = ledger.queue.len();
        ledger.queue.retain(|k| live.contains(k));
        Ok(before - ledger.queue.len())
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
    ///
    /// `KP-MINT-UNBOUNDED`: выдача учитывается в очереди, и при переполнении
    /// [`MAX_PENDING_KEY_PACKAGES`] самая старая запись вытесняется вместе с
    /// приватным init-key'ем. Без этого каждый входящий `min:kp_req` добавлял
    /// в память ~2 КБ навсегда.
    pub fn keypackage(&self) -> Result<Vec<u8>, RatchetError> {
        // Storage-ключ новой записи узнаём разностью «до/после», а не сборкой
        // ключа по формуле: формат ключа — приватная деталь провайдера, и
        // повторять её значило бы завести вторую точку правды.
        let before: HashSet<Vec<u8>> = Self::keypackage_storage_keys(&self.provider)?
            .into_iter()
            .collect();
        let kp_bundle = KeyPackage::builder()
            .leaf_node_capabilities(owner_binding::leaf_capabilities())
            .build(
                BASELINE_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(lib_err)?;
        for key in Self::keypackage_storage_keys(&self.provider)? {
            if !before.contains(&key) {
                self.issued_keypackages
                    .lock()
                    .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?
                    .queue
                    .push_back(key);
            }
        }
        self.evict_keypackages_over_cap()?;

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

/// What an unopened Welcome says about itself, read without joining.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a node that has no QR pin for
/// the sender must ask its user before it joins, and the question needs the
/// three things below. Reading them costs key material (see
/// [`Session::peek_owned_welcome`]), so the group this preview describes may
/// still be joined afterwards only from the identity that did **not** pay.
#[derive(Debug, Clone, PartialEq)]
pub struct WelcomePreview {
    /// Signature key of the leaf that signed the GroupInfo.
    pub signer_signature_key: Vec<u8>,
    /// `group_id` of the group the Welcome invites into.
    pub group_id: Vec<u8>,
    /// LXMF dest the owner binding claims. It is a claim, not a proof: the
    /// address in a binding is not tied to the key beside it, which is why
    /// a group entered this way is shown with an unverified owner.
    pub owner_dest: [u8; min_identity::ADDRESS_LEN],
}

/// What a joiner learns from the verified Welcome of an owned group.
#[derive(Debug, Clone, PartialEq)]
pub struct WelcomeProvenance {
    /// Signature key of the leaf that signed the GroupInfo — the committer
    /// that produced the Welcome, not necessarily the owner.
    pub signer_signature_key: Vec<u8>,
    /// The owner binding from the GroupContext.
    pub binding: owner_binding::OwnerBinding,
    /// M2: every role certificate in the joined tree, each verified for the
    /// leaf that carries it.
    pub leaf_certs: Vec<LeafRoleCert>,
}

/// A verified role certificate and the leaf that carries it.
#[derive(Debug, Clone, PartialEq)]
pub struct LeafRoleCert {
    /// Signature key of the carrying leaf.
    pub signature_key: Vec<u8>,
    /// The certificate, verified for that key.
    pub cert: role_cert::RoleCert,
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

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: creates a group whose
    /// GroupContext binds the creator's signature key to `owner_dest`.
    pub fn create_owned_group(
        identity: Identity,
        owner_dest: [u8; min_identity::ADDRESS_LEN],
    ) -> Result<Self, RatchetError> {
        let binding = owner_binding::OwnerBinding {
            sign_pub: identity
                .signer
                .to_public_vec()
                .try_into()
                .map_err(|_| lib_err("owner signature key is not Ed25519"))?,
            owner_dest,
        };
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BASELINE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .capabilities(owner_binding::leaf_capabilities())
            .with_group_context_extensions(binding.group_context_extensions(&Registry::default())?)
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

    /// The owner binding in the current GroupContext, if any.
    pub fn owner_binding(&self) -> Option<owner_binding::OwnerBinding> {
        owner_binding::OwnerBinding::from_extensions(self.group.extensions())
            .ok()
            .flatten()
    }

    /// C2: the role registry in the current GroupContext. An owned group
    /// always carries the extension (`create_owned_group` installs an empty
    /// one), so `None` means "not an owned group", never "no roles".
    ///
    /// A payload that is not a registry decodes as empty, deliberately: the
    /// syntax of one entry is not a reason to take everyone's role away
    /// (design §4.2), and `V` refuses a commit that would install such bytes
    /// in the first place.
    pub fn role_registry(&self) -> Option<Registry> {
        let payload = self
            .group
            .extensions()
            .unknown(role_registry::ROLE_REGISTRY_EXTENSION_TYPE)?;
        Some(Registry::decode_or_empty(Some(&payload.0)))
    }

    /// C2: `F` over the current state — who holds which role right now.
    /// `None` outside an owned group.
    pub fn group_roles(&self) -> Option<Roles> {
        let binding = self.owner_binding()?;
        let registry = self.role_registry()?;
        Some(role_registry::roles(&role_registry::GroupState {
            group_id: self.group.group_id().as_slice(),
            binding: &binding,
            registry: &registry,
            leaf_keys: &self.leaf_signature_keys(),
            epoch: self.group.epoch().as_u64(),
        }))
    }

    /// Signature key of every leaf in the tree — the `keys` of design §5.1.
    pub fn leaf_signature_keys(&self) -> BTreeSet<SigningKey> {
        self.group
            .members()
            .filter_map(|m| SigningKey::try_from(m.signature_key.as_slice()).ok())
            .collect()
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
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// Reads an owned Welcome **without joining**: who signed its GroupInfo,
    /// the group it names and the owner its binding claims.
    ///
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the question put to the user
    /// is about the contents of the Welcome, and openmls 0.8 has no API that
    /// reads those contents without a provider —
    /// `StagedWelcome::new_from_welcome` "will consume the key material for
    /// decrypting the Welcome message, even if the caller does not turn the
    /// StagedWelcome into an MlsGroup". So the choice is not whether to spend
    /// the private init key but **whose** copy of it to spend: this reads the
    /// Welcome on a throwaway [`Identity::try_clone`] and drops it, leaving
    /// the caller's own key material untouched for the join that a "yes"
    /// will start. Staging on the node's own identity instead would consume
    /// exactly the key that join needs, and the question would become a
    /// button that cannot work (measured; see `plans/group-role-certs-v2.md`
    /// §5.5 and arm D2).
    ///
    /// The cost is one `serialize_state`/`restore_state` pair per Welcome
    /// that has no pin — that is, per Welcome that leads to a question.
    pub fn peek_owned_welcome(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let copy = identity.try_clone()?;
        Self::preview_welcome_on(&copy, welcome_bytes)
    }

    /// Counterfactual instrument for arm D2: the same read, but on the
    /// identity handed in, whose private init key it consumes. Test-only —
    /// `test_only_api_stays_test_only` fails if production ever calls it,
    /// and that gate is the third proof that the copy is real.
    pub fn peek_owned_welcome_on_this_identity_for_test(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        Self::preview_welcome_on(identity, welcome_bytes)
    }

    fn preview_welcome_on(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let staged = stage_welcome(identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        Ok(WelcomePreview {
            signer_signature_key,
            group_id: staged.group_context().group_id().as_slice().to_vec(),
            owner_dest: binding.owner_dest,
        })
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: joins an owned group and
    /// returns who signed the Welcome and whom the GroupContext names as
    /// owner. Fails closed without a binding.
    pub fn join_owned_group(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<(Self, WelcomeProvenance), RatchetError> {
        // Everything is read from the staged Welcome: openmls has verified
        // the GroupInfo signature with the signer's leaf key and the tree
        // hash against the GroupContext by now.
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        for member in staged.members() {
            owner_binding::require_credential_is_signature_key(
                &member.credential,
                &member.signature_key,
            )?;
        }
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        // Design R7b over the whole tree. Only the joined group exposes it;
        // a refusal here drops the group before anyone persists it.
        let leaf_certs = role_cert::tree_role_certs(&group, &binding)?;
        let provenance = WelcomeProvenance {
            signer_signature_key,
            binding,
            leaf_certs,
        };
        Ok((Self { identity, group }, provenance))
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
        let kp = self.validated_keypackage(keypackage_bytes)?;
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

    /// A KeyPackage about to be added: validated by openmls and, in an owned
    /// group, bound (R6) and carrying nothing but a valid certificate (R7b).
    fn validated_keypackage(&self, keypackage_bytes: &[u8]) -> Result<KeyPackage, RatchetError> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(keypackage_bytes).map_err(codec_err)?;
        let kp = kp_in
            .validate(self.identity.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(lib_err)?;
        if let Some(binding) = self.required_binding()? {
            let co_owner_keys = role_cert::tree_co_owner_keys(&self.group, &binding)?;
            require_leaf_valid(
                kp.leaf_node(),
                self.group.group_id().as_slice(),
                &binding,
                &co_owner_keys,
            )?;
        }
        Ok(kp)
    }

    /// The binding of an owned group; `None` for a group without one. A
    /// group that carries the extension but cannot decode it is an error, so
    /// a garbled binding cannot switch the owned-group checks off.
    fn required_binding(&self) -> Result<Option<owner_binding::OwnerBinding>, RatchetError> {
        if !owner_binding::is_owned(self.group.extensions()) {
            return Ok(None);
        }
        owner_binding::OwnerBinding::from_extensions(self.group.extensions())?
            .ok_or(RatchetError::MissingOwnerBinding)
            .map(Some)
    }

    /// M2: signs a role certificate for the leaf `subject_signature_key` of
    /// this group. Only the owner the binding names may sign; the
    /// certificate never expires ([`role_cert::ROLE_CERT_NO_EXPIRY`]).
    pub fn sign_role_cert(
        &self,
        subject_signature_key: &[u8],
        subject_dest: [u8; min_identity::ADDRESS_LEN],
        role: role_cert::CertRole,
        role_ts: f64,
    ) -> Result<role_cert::RoleCert, RatchetError> {
        use openmls_traits::signatures::Signer as _;
        let binding = self.owner_binding().ok_or(RatchetError::NotGroupOwner)?;
        if self.identity.signer.to_public_vec() != binding.sign_pub {
            return Err(RatchetError::NotGroupOwner);
        }
        let mut cert = role_cert::RoleCert {
            subject_dest,
            role,
            role_ts,
            not_after: role_cert::ROLE_CERT_NO_EXPIRY,
            signature: [0u8; min_identity::ED25519_SIG_LEN],
        };
        let message = cert.signed_message(&self.group_id_bytes(), subject_signature_key);
        let signature = self
            .identity
            .signer
            .sign(&message)
            .map_err(|e| lib_err(format!("role certificate signing: {e:?}")))?;
        cert.signature = signature
            .try_into()
            .map_err(|_| lib_err("role certificate signature is not Ed25519"))?;
        Ok(cert)
    }

    /// `GROUP-OWNERSHIP-CONTINUITY`: a verified co-owner signs a delegated
    /// Admin certificate for `subject_signature_key`/`subject_dest`. `own_cert`
    /// is the caller's own `RoleCert{role: Owner}`, accepted earlier from the
    /// real owner — the caller proves its authority by presenting it, checked
    /// here against the binding, so a caller cannot claim co-ownership it does
    /// not hold. Always signs `role: Admin`; the depth rule (a co-owner cannot
    /// mint another co-owner) is structural here, not a runtime branch.
    pub fn sign_delegated_role_cert(
        &self,
        own_cert: &role_cert::RoleCert,
        subject_signature_key: &[u8],
        subject_dest: [u8; min_identity::ADDRESS_LEN],
        role_ts: f64,
        not_after: u64,
    ) -> Result<role_cert::RoleCert, RatchetError> {
        use openmls_traits::signatures::Signer as _;
        let binding = self.owner_binding().ok_or(RatchetError::NotGroupOwner)?;
        let my_signer_pub = self.identity.signer.to_public_vec();
        if own_cert.role != role_cert::CertRole::Owner
            || own_cert
                .verify_against_key(&self.group_id_bytes(), &my_signer_pub, &binding.sign_pub)
                .is_err()
        {
            return Err(RatchetError::NotGroupOwner);
        }
        let mut cert = role_cert::RoleCert {
            subject_dest,
            role: role_cert::CertRole::Admin,
            role_ts,
            not_after,
            signature: [0u8; min_identity::ED25519_SIG_LEN],
        };
        let message = cert.signed_message(&self.group_id_bytes(), subject_signature_key);
        let signature = self
            .identity
            .signer
            .sign(&message)
            .map_err(|e| lib_err(format!("delegated role certificate signing: {e:?}")))?;
        cert.signature = signature
            .try_into()
            .map_err(|_| lib_err("delegated role certificate signature is not Ed25519"))?;
        Ok(cert)
    }

    /// `GROUP-OWNERSHIP-CONTINUITY`: signing keys of every co-owner currently
    /// verified in the tree (pass A) — the trust root a delegated (co-owner→
    /// admin) certificate must check against when the owner binding alone
    /// does not verify it.
    pub fn co_owner_signing_keys(&self) -> Result<Vec<Vec<u8>>, RatchetError> {
        let binding = self
            .owner_binding()
            .ok_or(RatchetError::MissingOwnerBinding)?;
        role_cert::tree_co_owner_keys(&self.group, &binding)
    }

    /// M2: adds a member with a commit whose UpdatePath leaf carries `cert`,
    /// this member's own role certificate. Members applying the commit and
    /// the newcomer reading the Welcome's tree find it in the committer's
    /// leaf ([`CommitAuthInfo::committer_cert`],
    /// [`WelcomeProvenance::leaf_certs`]).
    pub fn add_member_with_role_cert(
        &mut self,
        keypackage_bytes: &[u8],
        cert: &role_cert::RoleCert,
    ) -> Result<WelcomeArtifacts, RatchetError> {
        let binding = self
            .owner_binding()
            .ok_or(RatchetError::MissingOwnerBinding)?;
        // Our own certificate first: a certificate for another leaf would be
        // refused by every receiver, after our epoch had already moved.
        // `GROUP-OWNERSHIP-CONTINUITY`: `verify_delegatable` also accepts our
        // own certificate when it is a co-owner's delegated Admin cert, not
        // just an owner-issued one — the co-owner key it needs comes from
        // the tree as it stands before this commit.
        let co_owner_keys = role_cert::tree_co_owner_keys(&self.group, &binding)?;
        cert.verify_delegatable(
            &self.group_id_bytes(),
            &self.identity.signer.to_public_vec(),
            &binding,
            &co_owner_keys,
        )?;
        let kp = self.validated_keypackage(keypackage_bytes)?;
        let extensions = Extensions::single(Extension::Unknown(
            owner_binding::ROLE_CERT_EXTENSION_TYPE,
            UnknownExtension(cert.encode().to_vec()),
        ))
        .map_err(lib_err)?;
        // `add_members` with leaf parameters: openmls builds the UpdatePath
        // leaf from them and keeps them in later path leaves.
        let bundle = self
            .group
            .commit_builder()
            .propose_adds(Some(kp))
            .force_self_update(true)
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_extensions(extensions)
                    .build(),
            )
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let welcome_out = bundle
            .to_welcome_msg()
            .ok_or_else(|| lib_err("add commit produced no Welcome"))?;
        let (commit_out, _, _) = bundle.into_contents();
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
        // The key that verified the commit: the sender's leaf before merge.
        let sender_index = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        let committer_signature_key = sender_index
            .and_then(|index| self.group.members().find(|m| m.index == index))
            .map(|m| m.signature_key)
            .unwrap_or_default();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let owned = self.required_binding()?;
                let committer_cert = match &owned {
                    Some(binding) => {
                        let co_owner_keys = role_cert::tree_co_owner_keys(&self.group, binding)?;
                        require_commit_leaves_valid(
                            &staged,
                            self.group.group_id().as_slice(),
                            binding,
                            &co_owner_keys,
                        )?;
                        self.committer_cert(&staged, sender_index, binding, &co_owner_keys)?
                    }
                    None => None,
                };
                // C2: the summary the registry rules read. It is built
                // before the gate so the caller sees the same commit `V`
                // will judge; `V` itself runs after the gate, below.
                let registry = self.role_registry();
                let facts = match (&owned, &registry) {
                    (Some(_), Some(_)) => {
                        // An external commit has no member leaf, so there is
                        // no key to read. Zero stands in, and VS1 refuses the
                        // commit before anything reads it.
                        let committer_key =
                            SigningKey::try_from(committer_signature_key.as_slice())
                                .unwrap_or([0u8; min_identity::ED25519_PUB_LEN]);
                        Some(self.commit_facts(&staged, committer_key, sender_index)?)
                    }
                    _ => None,
                };
                let touches_gce = staged
                    .queued_proposals()
                    .any(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)));
                let proposals_on_allow_list = proposals_on_allow_list(&staged);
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
                // Remove-цели: credential leaf'а по индексу (ещё в дереве до
                // merge). `GROUP-SELF-REMOVE-NO-PROPOSAL`: отправитель
                // Remove-proposal'а, совпадающий с удаляемым листом, —
                // добровольный выход, а не Kick.
                let mut removed: Vec<Vec<u8>> = Vec::new();
                let mut self_removed: Vec<Vec<u8>> = Vec::new();
                for p in staged.remove_proposals() {
                    let idx = p.remove_proposal().removed();
                    let Some(cred) = self.group.member(idx) else {
                        continue;
                    };
                    let cred = cred.serialized_content().to_vec();
                    if matches!(p.sender(), Sender::Member(from) if *from == idx) {
                        self_removed.push(cred.clone());
                    }
                    removed.push(cred);
                }
                let info = CommitAuthInfo {
                    committer,
                    added,
                    removed,
                    self_removed,
                    committer_signature_key,
                    touches_gce,
                    committer_cert,
                    sender_is_member: sender_index.is_some(),
                    proposals_on_allow_list,
                    facts,
                };
                if !authorize(&info) {
                    // Отказ ДО merge ⇒ группа не мутирована.
                    return Err(RatchetError::Unauthorized);
                }
                // C2: `V` (design §5.2). It decides on the bytes alone, so a
                // refusal here is final and travels as its own error — the
                // node must not queue it for a later read, the way it queues
                // a gate refusal that a missing record caused.
                if let (Some(binding), Some(registry), Some(facts)) =
                    (&owned, &registry, &info.facts)
                {
                    let state = role_registry::GroupState {
                        group_id: self.group.group_id().as_slice(),
                        binding,
                        registry,
                        leaf_keys: &self.leaf_signature_keys(),
                        epoch: self.group.epoch().as_u64(),
                    };
                    role_registry::validate_commit(&state, facts)?;
                }
                self.group
                    .merge_staged_commit(&self.identity.provider, *staged)
                    .map_err(lib_err)?;
                Ok(())
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// C2: what this commit does, as the role registry rules read it
    /// (design §5.2), off the `StagedCommit` openmls has already verified and
    /// before anything is merged.
    ///
    /// **This is the one place the design could not settle by reading.** C1
    /// built `V` against facts handed to it directly, so nothing until now
    /// witnessed that openmls actually yields these fields — `keys_post` and
    /// `committer_key_changed` above all. Both are read off the tree the
    /// commit leaves behind rather than deduced from the proposal list, and
    /// `commit_facts_match_the_merged_tree` (tests/role_registry_mls.rs) is
    /// the instrument: it applies the commit and compares this `keys_post`
    /// with the keys of the merged tree.
    fn commit_facts(
        &self,
        staged: &StagedCommit,
        committer_key: SigningKey,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<CommitFacts, RatchetError> {
        // Index → key, because that is how the tree changes: an Update or an
        // UpdatePath replaces the key AT a leaf, and a Remove empties one.
        // Set arithmetic over "added" and "removed" alone gets a rotation
        // wrong.
        let mut leaves: std::collections::BTreeMap<u32, SigningKey> = self
            .group
            .members()
            .filter_map(|m| {
                SigningKey::try_from(m.signature_key.as_slice())
                    .ok()
                    .map(|key| (m.index.u32(), key))
            })
            .collect();
        let key_at =
            |index: LeafNodeIndex| -> Option<SigningKey> { leaves.get(&index.u32()).copied() };

        let mut added: Vec<SigningKey> = Vec::new();
        let mut removed: Vec<SigningKey> = Vec::new();
        let mut self_removed: Vec<SigningKey> = Vec::new();
        let mut new_leaf_extensions: Vec<u16> = Vec::new();
        let mut updates: Vec<(u32, SigningKey)> = Vec::new();
        let mut removed_indices: Vec<u32> = Vec::new();

        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            added.push(signing_key(leaf.signature_key().as_slice())?);
        }
        for update in staged.update_proposals() {
            let leaf = update.update_proposal().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            if let Sender::Member(index) = update.sender() {
                updates.push((index.u32(), signing_key(leaf.signature_key().as_slice())?));
            }
        }
        for remove in staged.remove_proposals() {
            let index = remove.remove_proposal().removed();
            let Some(key) = key_at(index) else { continue };
            // `GROUP-SELF-REMOVE-NO-PROPOSAL`: a Remove whose sender is the
            // removed leaf is a voluntary exit, not a kick.
            if matches!(remove.sender(), Sender::Member(from) if *from == index) {
                self_removed.push(key);
            }
            removed.push(key);
            removed_indices.push(index.u32());
        }

        let mut committer_key_changed = false;
        if let Some(leaf) = staged.update_path_leaf_node() {
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            let fresh = signing_key(leaf.signature_key().as_slice())?;
            committer_key_changed = fresh != committer_key;
            if let Some(index) = sender_index {
                updates.push((index.u32(), fresh));
            }
        }

        for (index, key) in updates {
            leaves.insert(index, key);
        }
        for index in removed_indices {
            leaves.remove(&index);
        }
        let mut keys_post: BTreeSet<SigningKey> = leaves.into_values().collect();
        keys_post.extend(added.iter().copied());

        // V0 is "as today" until C4: the node still places v1 certificates,
        // so `0xFF4E` is the one type a leaf may carry. Everything else is
        // already refused by `require_commit_leaves_valid` before this runs;
        // C4 deletes the filter and the allowed list is then empty, as
        // design §5.2 states it.
        new_leaf_extensions.retain(|kind| *kind != owner_binding::ROLE_CERT_EXTENSION_TYPE);

        let gce = self.gce_facts(staged, sender_index)?;
        Ok(CommitFacts {
            sender_is_member: sender_index.is_some(),
            proposals_on_allow_list: proposals_on_allow_list(staged),
            committer_key,
            committer_key_changed,
            added,
            removed,
            self_removed,
            new_leaf_extensions,
            keys_post,
            gce,
        })
    }

    /// The GroupContextExtensions proposal a commit carries, if it carries
    /// one: the extension list before it, the list it installs, and whether
    /// the committer proposed it himself by value (design §5.2, V1).
    fn gce_facts(
        &self,
        staged: &StagedCommit,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<Option<GceFacts>, RatchetError> {
        let Some(queued) = staged
            .queued_proposals()
            .find(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)))
        else {
            return Ok(None);
        };
        let Proposal::GroupContextExtensions(proposal) = queued.proposal() else {
            return Ok(None);
        };
        let by_committer = matches!(queued.proposal_or_ref_type(), ProposalOrRefType::Proposal)
            && matches!((queued.sender(), sender_index), (Sender::Member(from), Some(index)) if *from == index);
        Ok(Some(GceFacts {
            extensions_pre: extension_pairs(self.group.extensions())?,
            extensions_new: extension_pairs(proposal.extensions())?,
            proposed_by_committer: by_committer,
        }))
    }

    /// C2: `V` over a commit this session is about to send, before it is
    /// merged and before the bytes leave. Without this the committer would
    /// move an epoch alone while every honest member refuses the same bytes
    /// — the argument that already guards the v1 certificate path.
    fn validate_own_pending_commit(&mut self) -> Result<(), RatchetError> {
        let Some(binding) = self.required_binding()? else {
            return Ok(());
        };
        let Some(registry) = self.role_registry() else {
            return Ok(());
        };
        let own_key = signing_key(&self.identity.signer.to_public_vec())?;
        let own_index = self.group.own_leaf_index();
        let staged = self
            .group
            .pending_commit()
            .ok_or_else(|| lib_err("no pending commit to validate"))?;
        let facts = self.commit_facts(staged, own_key, Some(own_index))?;
        let state = role_registry::GroupState {
            group_id: self.group.group_id().as_slice(),
            binding: &binding,
            registry: &registry,
            leaf_keys: &self.leaf_signature_keys(),
            epoch: self.group.epoch().as_u64(),
        };
        role_registry::validate_commit(&state, &facts)?;
        Ok(())
    }

    /// C2: a GroupContextExtensions commit that installs `new` as the group's
    /// role registry, leaving every other extension byte for byte.
    ///
    /// MLS requires a path on a GroupContextExtensions commit
    /// (`O/messages/proposals.rs:160-170`), so the epoch moves whether or not
    /// the registry changed. The commit is checked by `V` here before it is
    /// merged: a commit no member would accept must not move the committer's
    /// own epoch.
    pub fn commit_role_registry(&mut self, new: &Registry) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(new)?;
        let (commit_out, _welcome, _group_info) = self
            .group
            .update_group_context_extensions(
                &self.identity.provider,
                extensions,
                &self.identity.signer,
            )
            .map_err(lib_err)?;
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// M2: the certificate in the committer's leaf as `staged` leaves it. A
    /// newcomer reads the signer's leaf from the tree whether or not the
    /// commit had a path, so without a path the committer's current leaf
    /// answers, not "no certificate".
    fn committer_cert(
        &self,
        staged: &StagedCommit,
        sender_index: Option<LeafNodeIndex>,
        binding: &owner_binding::OwnerBinding,
        co_owner_keys: &[Vec<u8>],
    ) -> Result<Option<role_cert::RoleCert>, RatchetError> {
        let group_id = self.group.group_id().as_slice();
        match (staged.update_path_leaf_node(), sender_index) {
            (Some(leaf), _) => role_cert::leaf_role_cert(
                leaf.extensions(),
                group_id,
                leaf.signature_key().as_slice(),
                binding,
                co_owner_keys,
            ),
            (None, Some(index)) => role_cert::tree_leaf_role_cert(&self.group, index, binding),
            (None, None) => Ok(None),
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
        // C2, V3 and V4: taking a role holder out without cleaning the
        // registry after him is a commit no member accepts, so the cleanup
        // rides in the same commit rather than a second one. The cascade —
        // the admins a dropped co-owner issued — is part of `cleanup`.
        if let Some(cleaned) = self.cleanup_for_removal(target_index)? {
            return self.remove_with_cleanup(target_index, &cleaned);
        }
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

    /// The registry this removal leaves behind, or `None` when the removal
    /// changes nothing — an unowned group, or a leaf that holds no role and
    /// issued none.
    fn cleanup_for_removal(
        &self,
        target_index: LeafNodeIndex,
    ) -> Result<Option<Registry>, RatchetError> {
        let Some(registry) = self.role_registry() else {
            return Ok(None);
        };
        let Some(key) = self
            .group
            .members()
            .find(|m| m.index == target_index)
            .and_then(|m| SigningKey::try_from(m.signature_key.as_slice()).ok())
        else {
            return Ok(None);
        };
        let cleaned = role_registry::cleanup(&registry, &BTreeSet::from([key]));
        Ok((cleaned != registry).then_some(cleaned))
    }

    /// One commit carrying the Remove and the GroupContextExtensions proposal
    /// that cleans the registry after it.
    fn remove_with_cleanup(
        &mut self,
        target_index: LeafNodeIndex,
        cleaned: &Registry,
    ) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(cleaned)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_removals([target_index])
            .propose_group_context_extensions(extensions)
            .map_err(lib_err)?
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let commit_out = bundle.commit().clone();
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: добровольный выход из группы —
    /// Remove-proposal на СВОЙ собственный leaf (RFC 9420 §12.1.3).
    /// Возвращает сериализованный `MlsMessageOut` для рассылки.
    ///
    /// Epoch здесь НЕ продвигается: proposal обязан накрыть commit'ом
    /// кто-то другой ([`Session::commit_pending_proposals`]), и до его
    /// прихода группа у нас остаётся рабочей. Рассылать proposal нужно
    /// **всем** оставшимся, а не только тому, кто будет коммитить:
    /// принятый по сети proposal входит в commit по ссылке
    /// (`ProposalOrRefType::Reference`), и член, не видевший оригинала,
    /// такой commit не проверит.
    pub fn propose_self_leave(&mut self) -> Result<Vec<u8>, RatchetError> {
        let proposal_out = self
            .group
            .leave_group(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        serialize_out(&proposal_out)
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: принимает standalone Remove-proposal
    /// уходящего и ставит его в очередь pending-proposal'ов. Возвращает
    /// `serialized_content()` credential'а уходящего (caller мапит его в
    /// LXMF dest_hash своим носителем).
    ///
    /// **Fail-closed**: принимается ТОЛЬКО self-remove — Remove, чей
    /// отправитель совпадает с удаляемым листом. Любой другой proposal
    /// (Add / Update / PSK / Remove чужого листа) отдаёт
    /// [`RatchetError::Unauthorized`] и в очередь НЕ попадает. Иначе никак:
    /// очередь коммитится целиком и вслепую
    /// ([`Session::commit_pending_proposals`]), поэтому всё, что в неё
    /// пустили, будет применено к дереву.
    pub fn apply_self_leave_proposal(
        &mut self,
        proposal_bytes: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(proposal_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Proposal (Public/Private)",
                })
            }
        };
        // SEC-1 P0: тот же `debug_assert!(false, ...)` на AEAD-decrypt fail,
        // что и в `apply_commit_gated` — proposal при дефолтной политике
        // тоже едет PrivateMessage'ем.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_proposal)".into())
        })?
        .map_err(lib_err)?;
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(queued) => {
                let leaver = self.self_leave_credential(&queued)?;
                self.group
                    .store_pending_proposal(self.identity.provider.storage(), *queued)
                    .map_err(lib_err)?;
                Ok(leaver)
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// Credential уходящего, если `queued` — именно self-remove; иначе
    /// [`RatchetError::Unauthorized`]. См. [`Session::apply_self_leave_proposal`].
    fn self_leave_credential(&self, queued: &QueuedProposal) -> Result<Vec<u8>, RatchetError> {
        let Proposal::Remove(remove) = queued.proposal() else {
            return Err(RatchetError::Unauthorized);
        };
        let removed = remove.removed();
        let Sender::Member(from) = queued.sender() else {
            return Err(RatchetError::Unauthorized);
        };
        if *from != removed {
            return Err(RatchetError::Unauthorized);
        }
        self.group
            .member(removed)
            .map(|c| c.serialized_content().to_vec())
            .ok_or_else(|| lib_err("self-leave: удаляемый leaf не найден в дереве"))
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: накрывает очередь pending-proposal'ов
    /// одним commit'ом, мёрджит его локально и отдаёт байты для fan-out'а
    /// оставшимся (каждый обязан вызвать [`Session::apply_commit`]).
    ///
    /// `None` ⇒ очередь пуста: пустой commit не создаём, он продвинул бы
    /// epoch без причины и заставил всех перешифроваться зря.
    pub fn commit_pending_proposals(&mut self) -> Result<Option<Vec<u8>>, RatchetError> {
        if !self.group.has_pending_proposals() {
            return Ok(None);
        }
        let (commit_out, _welcome, _group_info) = self
            .group
            .commit_to_pending_proposals(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(Some(serialize_out(&commit_out)?))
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
    ///
    /// `RATCHET-IDENTITY-NEW-SELF-IN-ROSTER`: «себя» определяет ИНДЕКС
    /// собственного листа в дереве группы, а не сравнение credential'а с
    /// [`Identity::credential_pubkey`]. Прежнее сравнение держалось на
    /// конвенции `from_min_identity` («в credential лежат байты
    /// Ed25519-pubkey») и молча ломалось у [`Identity::new`], который кладёт
    /// туда произвольную метку: self-фильтр себя не узнавал и отдавал
    /// собственную запись как чужую — то есть узел рассылал групповое
    /// сообщение сам себе. Индекс листа этой конвенции не требует вовсе.
    pub fn other_members_credentials(&self) -> Vec<Vec<u8>> {
        let me = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != me)
            .map(|m| m.credential.serialized_content().to_vec())
            .collect()
    }

    /// 1:1 модель ⇒ ожидается ровно 2 члена (свой + чужой). Любое другое
    /// число членов = ошибка контракта (group N>2 вне scope A-S4).
    ///
    /// «Себя» определяет индекс листа — см. [`Session::other_members_credentials`].
    pub fn other_member_credential(&self) -> Result<Vec<u8>, RatchetError> {
        let me = self.group.own_leaf_index();
        let mut others = self.group.members().filter(|m| m.index != me);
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
        self.decrypt_with_sender(ciphertext).map(|(pt, _)| pt)
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK` S4: mirror [`Session::decrypt`], additionally
    /// returning the MLS credential of the application message's sender —
    /// captured from `processed` BEFORE `.into_content()` consumes it (same
    /// pattern `apply_commit_gated` uses for `committer`). The node-side
    /// caller uses this to narrow which target's outstanding fan-out an
    /// observed decrypt is allowed to ack, instead of the group-wide "any
    /// member reached this epoch" heuristic.
    pub fn decrypt_with_sender(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), RatchetError> {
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
        // Отправитель — до `into_content` (оно поглощает `processed`), mirror
        // `apply_commit_gated`'s `committer`.
        let sender_credential = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok((app.into_bytes(), sender_credential))
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }
}

/// Parses and stages a Welcome for `identity` without creating the group.
fn stage_welcome(identity: &Identity, welcome_bytes: &[u8]) -> Result<StagedWelcome, RatchetError> {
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
    StagedWelcome::new_from_welcome(&identity.provider, &join_cfg, welcome, None).map_err(lib_err)
}

/// Designs R6 and R7b for one leaf of an owned group: its credential is its
/// signature key, and it carries nothing but a certificate valid for it.
/// `GROUP-OWNERSHIP-CONTINUITY`: `co_owner_keys` extends the certificate
/// check to a two-pass trust walk (see [`role_cert::leaf_role_cert`]).
fn require_leaf_valid(
    leaf: &LeafNode,
    group_id: &[u8],
    binding: &owner_binding::OwnerBinding,
    co_owner_keys: &[Vec<u8>],
) -> Result<(), RatchetError> {
    owner_binding::require_credential_is_signature_key(
        leaf.credential(),
        leaf.signature_key().as_slice(),
    )?;
    role_cert::leaf_role_cert(
        leaf.extensions(),
        group_id,
        leaf.signature_key().as_slice(),
        binding,
        co_owner_keys,
    )?;
    Ok(())
}

/// R6 and R7b for every leaf a commit brings into the tree — the same three
/// sources `StagedCommit::credentials_to_verify` lists: the UpdatePath leaf,
/// Update proposals, and added KeyPackages.
fn require_commit_leaves_valid(
    staged: &StagedCommit,
    group_id: &[u8],
    binding: &owner_binding::OwnerBinding,
    co_owner_keys: &[Vec<u8>],
) -> Result<(), RatchetError> {
    if let Some(leaf) = staged.update_path_leaf_node() {
        require_leaf_valid(leaf, group_id, binding, co_owner_keys)?;
    }
    for update in staged.update_proposals() {
        require_leaf_valid(
            update.update_proposal().leaf_node(),
            group_id,
            binding,
            co_owner_keys,
        )?;
    }
    for add in staged.add_proposals() {
        require_leaf_valid(
            add.add_proposal().key_package().leaf_node(),
            group_id,
            binding,
            co_owner_keys,
        )?;
    }
    Ok(())
}

/// An Ed25519 signature key as the registry holds it.
fn signing_key(bytes: &[u8]) -> Result<SigningKey, RatchetError> {
    SigningKey::try_from(bytes).map_err(|_| lib_err("leaf signature key is not Ed25519"))
}

/// Extension types carried by a leaf the commit brings in (design §5.2, V0).
fn collect_leaf_extension_types(leaf: &LeafNode, out: &mut Vec<u16>) {
    for extension in leaf.extensions().iter() {
        out.push(u16::from(extension.extension_type()));
    }
}

/// A GroupContext extension list as `(type, payload)` pairs — what V1
/// compares.
///
/// An unknown extension hands over its raw payload, because the registry has
/// to be decoded out of it. A known one hands over its own serialization
/// instead: V1 only ever compares those byte for byte, and re-encoding the
/// whole extension is the comparison that cannot drift from what openmls put
/// in the GroupContext.
fn extension_pairs(
    extensions: &Extensions<GroupContext>,
) -> Result<Vec<(u16, Vec<u8>)>, RatchetError> {
    extensions
        .iter()
        .map(|extension| {
            let kind = u16::from(extension.extension_type());
            let payload = match extension {
                Extension::Unknown(_, UnknownExtension(bytes)) => bytes.clone(),
                other => other.tls_serialize_detached().map_err(codec_err)?,
            };
            Ok((kind, payload))
        })
        .collect()
}

/// TASK-122 (VS2): every proposal is an Add, a Remove or a
/// GroupContextExtensions, and a member sent each one.
fn proposals_on_allow_list(staged: &StagedCommit) -> bool {
    staged.queued_proposals().all(|p| {
        matches!(p.sender(), Sender::Member(_))
            && matches!(
                p.proposal(),
                Proposal::Add(_) | Proposal::Remove(_) | Proposal::GroupContextExtensions(_)
            )
    })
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

/// `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: credential из присланного
/// KeyPackage'а — **без** добавления его в группу и без provider-state.
///
/// Нужен там, где решение «вклеивать этот лист или нет» принимается ДО
/// [`Session::add_member`]: сам `add_member` проверяет лишь самоподпись KP,
/// то есть «этот KeyPackage подлинный», а не «он принадлежит тому, кто его
/// прислал». Байты, которые здесь возвращаются, — ровно те же, что потом
/// отдадут [`Session::other_members_credentials`] и
/// [`Session::other_member_credential`] (`credential.serialized_content()`),
/// и по конвенции [`Identity::from_min_identity`] это байты Ed25519-pubkey.
/// Значит сверять их можно прямо с announce-проверенным `sign_pub` источника.
///
/// Валидация KP та же, что в `add_member` (`KeyPackageIn::validate`), поэтому
/// мусор и просроченный KP отсеиваются здесь же. Зеркало [`peek_group_id`]:
/// ноль side-effects, `Codec`/`Library` для непригодных байт.
pub fn peek_keypackage_credential(keypackage_bytes: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(keypackage_bytes).map_err(codec_err)?;
    let provider = OpenMlsRustCrypto::default();
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(lib_err)?;
    Ok(kp.leaf_node().credential().serialized_content().to_vec())
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: epoch из **публичной** шапки сообщения,
/// без расшифровки и без доступа к состоянию группы.
///
/// Нужен ровно там, где расшифровка уже провалилась: назвать эпоху
/// отправителя иначе нечем, а без неё расхождение «мы на N, он на M»
/// неотличимо от «мы на N, он тоже на N, но состояние разъехалось» — а это
/// разные диагнозы. Зеркало [`peek_group_id`]: один `tls_deserialize`, ноль
/// side-effects, `Codec` для мусора (caller трактует как drop).
pub fn peek_epoch(ciphertext: &[u8]) -> Result<u64, RatchetError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).map_err(codec_err)?;
    let protocol_message: ProtocolMessage = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
        MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
        _ => {
            return Err(RatchetError::UnexpectedBody {
                expected: "PublicMessage/PrivateMessage with epoch",
            })
        }
    };
    Ok(protocol_message.epoch().as_u64())
}

/// TASK-122 test instruments: a modified client. Min exports no GroupInfo
/// and builds no external commit; these model a member who does export one
/// and an outsider who joins from it. Behind `test-utils`, like `min-lxmf`'s
/// test-only builders, and listed in `min-node`'s
/// `tests/test_only_api_stays_test_only.rs`.
#[cfg(any(test, feature = "test-utils"))]
impl Session {
    /// A GroupInfo with the ratchet tree and `external_pub`.
    pub fn export_group_info_for_test(&self) -> Result<Vec<u8>, RatchetError> {
        let out = self
            .group
            .export_group_info(self.identity.provider.crypto(), &self.identity.signer, true)
            .map_err(lib_err)?;
        serialize_out(&out)
    }

    /// TASK-139 arm T11c: an Add and a role-registry rewrite in one commit,
    /// merged without `V` — the commit a modified client builds and no
    /// member accepts (V6 forbids a GCE beside an Add).
    pub fn add_member_with_registry_for_test(
        &mut self,
        keypackage_bytes: &[u8],
        registry: &Registry,
    ) -> Result<WelcomeArtifacts, RatchetError> {
        let kp = self.validated_keypackage(keypackage_bytes)?;
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(registry)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_adds([kp])
            .propose_group_context_extensions(extensions)
            .map_err(lib_err)?
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let welcome = bundle
            .to_welcome_msg()
            .ok_or(RatchetError::UnexpectedBody {
                expected: "Welcome",
            })?;
        let commit = serialize_out(bundle.commit())?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(WelcomeArtifacts {
            welcome: serialize_out(&welcome)?,
            commit,
        })
    }

    /// Joins by an external commit (`Sender::NewMemberCommit`) built from
    /// `group_info_bytes`; returns the joiner's session and the commit bytes
    /// the existing members receive.
    pub fn join_by_external_commit_for_test(
        identity: Identity,
        group_info_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>), RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(group_info_bytes).map_err(codec_err)?;
        let verifiable = match msg_in.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "GroupInfo",
                })
            }
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_cfg)
            .build_group(
                &identity.provider,
                verifiable,
                identity.credential_with_key.clone(),
            )
            .map_err(lib_err)?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_credential_with_key(identity.credential_with_key.clone())
                    .with_capabilities(owner_binding::leaf_capabilities())
                    .build(),
            )
            .load_psks(identity.provider.storage())
            .map_err(lib_err)?
            .build(
                identity.provider.rand(),
                identity.provider.crypto(),
                &identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .finalize(&identity.provider)
            .map_err(lib_err)?;
        let commit = serialize_out(bundle.commit())?;
        Ok((Self { identity, group }, commit))
    }
}
