//! GROUP-FS F4: per-узел registry MLS-групп + pending-invite state-machine.
//!
//! В отличие от [`crate::ratchet_session::RatchetRegistry`] (1:1 PQXDH/MLS
//! handshake-сессии), `GroupRegistry` хранит **группы N≥2 членов** и
//! **долго-живущий singleton-Identity** на узел — это load-bearing для
//! Welcome-decode (private init-key KeyPackage'а живёт в
//! `Identity.provider.storage()`; per-handshake Identity сломал бы Bob'а,
//! который генерирует KP сейчас, а Welcome от Alice получает позже).
//!
//! Provider OpenMls не переживает рестарт процесса; in-flight pending-invite
//! на момент рестарта становятся мёртвыми (user повторяет приглашение
//! руками). Carry `[F4-provider-persist]` — future-work.
//!
//! Scope F4 (advisor 2026-05-27):
//! - `create_group` (Identity-per-group, Session::create_group + save).
//! - `handle_kp_request` (singleton pre-join Identity, `keypackage()`).
//! - `handle_kp_response` (lookup pending, add_member, save_cas, выдать Welcome).
//! - `handle_welcome` (join_from_welcome через singleton, save).
//! - `gc_expired_pending` (1h TTL, mirror handshake gc_expired pattern).
//!
//! Send-path для kp_req/kp_resp/welcome в F4 = **clear LXMF (signed only,
//! без PQXDH-обёртки)**. PQXDH-protected Welcome поверх Link-tunnel —
//! carry `[F4-welcome-over-link]`.
//!
//! Commit fan-out существующим членам — НЕ F4 (в 2-node first-invite
//! «существующих» нет). Это F6 (multi-recipient distribution).

use std::collections::HashMap;

use min_identity::PrivateIdentity;
use min_ratchet::{Identity, RatchetError, Session, WelcomeArtifacts};
use thiserror::Error;

/// TTL pending-invite: 1 час. Owner перенаправляет KP-запросы; если за
/// час Bob не ответил — UI получает `GroupMemberInviteFailed{reason=
/// "timeout"}`. Carry `[F4-pending-invite-retry]` — auto-retry на
/// path-update = future-work.
pub const PENDING_INVITE_TTL_MS: i64 = 3_600_000;

#[derive(Debug, Error)]
pub enum GroupRegistryError {
    #[error("min-ratchet error: {0}")]
    Ratchet(#[from] RatchetError),
    #[error("min-store error: {0}")]
    Store(String),
    #[error("registry: {0}")]
    Registry(String),
}

/// Результат обработки incoming `min:kp_resp`. На success — caller строит
/// `build_mls_welcome` поверх `welcome_bytes` и шлёт к новому члену
/// (source_hash из kp_resp). `commit_bytes` рассылается existing-членам
/// (F6 S2): caller fan-out'ит HIT-only через path_table, используя
/// credentials из [`HandleKpRespOut::existing_members_credentials`].
#[derive(Debug, Clone)]
pub struct HandleKpRespOut {
    pub group_id: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
    pub commit_bytes: Vec<u8>,
    /// GROUP-FS F6 S2: snapshot existing-членов **ДО** `add_member`
    /// (т.е. self + все прежние члены, ИСКЛЮЧАЯ нового). Для F4-кейса
    /// (initial add) — пустой (в группе был только owner). Caller
    /// fan-out'ит `commit_bytes` per-cred через path_table (mirror F5
    /// `SendGroupMessage` resolution: iterate + match `sign_pub_bytes`).
    pub existing_members_credentials: Vec<Vec<u8>>,
    /// GROUP-FS F6 S2: epoch группы ПОСЛЕ `add_member` (owner merge'ит
    /// pending commit сразу ⇒ инкрементируется). Эмитится в
    /// `GroupMemberAdded.new_epoch`.
    pub new_epoch: u64,
}

/// GROUP-FS F6 S2: результат обработки incoming `min:mls_commit`. На
/// success caller'у достаточно `group_id` (опционально new_epoch для
/// event-эмита). `None` ⇒ unknown group (silent drop, не для нас или
/// stale).
#[derive(Debug, Clone)]
pub struct HandleCommitOut {
    pub group_id: Vec<u8>,
    /// Новая epoch'а группы после `apply_commit`. UI может показать
    /// «состав группы обновлён», но в F6 S2 это эмитится event'ом и
    /// тратится только на лог/диагностику.
    pub new_epoch: u64,
}

/// Результат обработки incoming `min:mls_welcome`. На success — caller
/// эмитит `NodeEvent::GroupCreated{group_id, members=…}`.
#[derive(Debug, Clone)]
pub struct HandleWelcomeOut {
    pub group_id: Vec<u8>,
}

struct GroupEntry {
    session: Session,
    /// `credential.serialized_content()` для save_cas. Запоминаем при
    /// создании/join'е, чтобы не peek'ать внутрь session.
    credential_pk: Vec<u8>,
    /// Monotonic CAS counter из `mls_groups.version` — защита от rollback.
    persisted_version: u64,
}

#[derive(Debug, Clone)]
struct PendingInvite {
    group_id: Vec<u8>,
    expires_at_ms: i64,
}

pub struct GroupRegistry {
    /// Pre-join singleton-Identity на узел. Используется для:
    /// (1) `handle_kp_request` — генерация свежего KP через `keypackage()`;
    /// (2) `handle_welcome` — decode (private init-key в этом provider).
    /// Lazy init. После `join_from_welcome` consume'ится; для следующей
    /// группы re-creates через `ensure_identity`. Carry
    /// `[F4-multi-group-identity]` — Identity::clone() нужен для multi-
    /// group без re-генерации (на сейчас Identity не Clone).
    identity: Option<Identity>,
    /// `group_id` (raw bytes из `Session::group_id_bytes()`) → entry.
    groups: HashMap<Vec<u8>, GroupEntry>,
    /// `source_hash` будущего члена → `(group_id, expires_at_ms)`. На
    /// incoming kp_resp lookup по `source_hash` (атомарный match: только
    /// тот, кого мы реально ждём, может вызвать add_member).
    pending_invites: HashMap<[u8; 16], PendingInvite>,
}

impl Default for GroupRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupRegistry {
    pub fn new() -> Self {
        Self {
            identity: None,
            groups: HashMap::new(),
            pending_invites: HashMap::new(),
        }
    }

    /// Lazy-init pre-join singleton-Identity.
    fn ensure_identity(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&mut Identity, GroupRegistryError> {
        if self.identity.is_none() {
            self.identity = Some(Identity::from_min_identity(me)?);
        }
        Ok(self.identity.as_mut().expect("identity just set"))
    }

    /// Number of active groups (для тестов + диагностики).
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Number of pending-invites (для тестов + диагностики).
    pub fn pending_count(&self) -> usize {
        self.pending_invites.len()
    }

    /// CreateGroup: создаёт MLS-группу с собой как owner'ом + save
    /// snapshot atomic'но + регистрирует pending_invites. Caller получает
    /// `group_id` и потом сам шлёт `build_kp_request` к каждому
    /// initial_member. Каждая группа имеет **свой** Identity (отдельный
    /// provider) — group-state живёт в `Session.identity`, не использует
    /// pre-join singleton.
    pub fn create_group(
        &mut self,
        me: &PrivateIdentity,
        initial_members: &[[u8; 16]],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        let group_identity = Identity::from_min_identity(me)?;
        let credential_pk = group_identity.credential_pubkey();
        let session = Session::create_group(group_identity)?;
        let group_id = session.group_id_bytes();

        // Save-before-emit invariant: blob → mls_groups CAS expected=0.
        let blob = session.snapshot()?;
        let new_version = store
            .mls_group_save_cas(
                &group_id,
                &credential_pk,
                &blob,
                /* epoch = */ 0,
                /* previous_membership = */ false,
                /* expected_version = */ 0,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas: {e}")))?;

        self.groups.insert(
            group_id.clone(),
            GroupEntry {
                session,
                credential_pk,
                persisted_version: new_version,
            },
        );

        // Регистрируем pending-invite для каждого initial_member.
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        for member in initial_members {
            self.pending_invites.insert(
                *member,
                PendingInvite {
                    group_id: group_id.clone(),
                    expires_at_ms,
                },
            );
        }

        let _ = now_ms; // mls_group_save_cas сам выставляет updated_at_ms

        Ok(group_id)
    }

    /// Incoming `min:kp_req`: вернуть свежий KeyPackage поверх singleton-
    /// Identity. Каждый вызов = новый KP (one-shot, anti-replay по
    /// `[A-S4c-replay-kp]`). Private init-key оседает в
    /// `identity.provider.storage()` — будет нужен в `handle_welcome`.
    pub fn handle_kp_request(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        Ok(identity.keypackage()?)
    }

    /// Incoming `min:kp_resp` от source_hash. Lookup pending-invite (если
    /// нет — silent drop, forge-protection: атакер не может форс'ить
    /// add_member без существующего pending). Match → add_member → save_cas
    /// новой epoch'и → выдать Welcome.
    pub fn handle_kp_response(
        &mut self,
        source: [u8; 16],
        kp_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Option<HandleKpRespOut>, GroupRegistryError> {
        let Some(pending) = self.pending_invites.remove(&source) else {
            return Ok(None);
        };
        let entry = self.groups.get_mut(&pending.group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "kp_resp matched pending для group_id={} но group отсутствует",
                hex::encode(&pending.group_id)
            ))
        })?;

        // F6 S2: snapshot existing-членов ДО add_member (исключает self
        // и ещё-не-добавленного нового — это и есть аудитория Commit
        // fan-out'а). Для F4 (initial add) список пустой.
        let existing_members_credentials = entry.session.other_members_credentials();

        // add_member сам merge'ит pending commit (min_ratchet:412-414) ⇒
        // epoch инкрементируется (F4 initial → 1; F6 S2 add-to-existing
        // → N+1 от текущей epoch'и).
        let WelcomeArtifacts { welcome, commit } = entry.session.add_member(kp_bytes)?;
        let new_epoch = entry.session.current_epoch();

        let blob = entry.session.snapshot()?;
        let new_version = store
            .mls_group_save_cas(
                &pending.group_id,
                &entry.credential_pk,
                &blob,
                new_epoch,
                /* previous_membership = */ false,
                /* expected_version = */ entry.persisted_version,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas: {e}")))?;
        entry.persisted_version = new_version;

        Ok(Some(HandleKpRespOut {
            group_id: pending.group_id,
            welcome_bytes: welcome,
            commit_bytes: commit,
            existing_members_credentials,
            new_epoch,
        }))
    }

    /// Incoming `min:mls_welcome`: распарсить через singleton-Identity (где
    /// лежит private init-key) → `Session::join_from_welcome` → save_cas.
    /// `join_from_welcome` CONSUME'ит Identity (нужно для openmls
    /// invariants); singleton vacate'нется, для следующей группы будет
    /// re-created при `ensure_identity`.
    pub fn handle_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        self.ensure_identity(me)?;
        let identity = self
            .identity
            .take()
            .ok_or_else(|| GroupRegistryError::Registry("identity missing".into()))?;
        let credential_pk = identity.credential_pubkey();

        let session = Session::join_from_welcome(identity, welcome_bytes)?;
        let group_id = session.group_id_bytes();
        let blob = session.snapshot()?;
        // F4 initial join → epoch 1. F6 add-to-existing → epoch N (Carol
        // joins на текущей epoch'е Alice'а после её add_member). НЕ
        // hard-code 1 — берём из session.
        let joined_epoch = session.current_epoch();

        // Save-before-emit. У нас для этой группы prior row нет ⇒ expected=0.
        let new_version = store
            .mls_group_save_cas(
                &group_id,
                &credential_pk,
                &blob,
                joined_epoch,
                /* previous_membership = */ false,
                /* expected_version = */ 0,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas: {e}")))?;

        self.groups.insert(
            group_id.clone(),
            GroupEntry {
                session,
                credential_pk,
                persisted_version: new_version,
            },
        );

        Ok(HandleWelcomeOut { group_id })
    }

    /// GROUP-FS F6 S2: зарегистрировать pending-invite для add-to-existing-
    /// group flow. Caller (node_loop on `NodeCommand::AddGroupMember`) уже
    /// проверил что мы owner/admin группы; здесь только bookkeeping.
    /// `Err` ⇒ unknown group_id (UI получит `Failed`).
    pub fn register_pending_invite(
        &mut self,
        group_id: &[u8],
        target_hash: [u8; 16],
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        if !self.groups.contains_key(group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        }
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_invites.insert(
            target_hash,
            PendingInvite {
                group_id: group_id.to_vec(),
                expires_at_ms,
            },
        );
        Ok(())
    }

    /// GROUP-FS F6 S2: incoming `min:mls_commit`. Pre-parse group_id из
    /// commit-bytes (без provider state) → lookup сессии. Если нет —
    /// `Ok(None)` (silent drop: либо для другой группы, либо stale).
    /// Если есть — `Session::apply_commit` (продвинуть epoch) + save_cas
    /// нового snapshot'а.
    ///
    /// Forge-protection: SEC-5 strip уже отбросил unverified commit на
    /// уровне `LxmfOutcome::from_parsed`. OpenMLS `process_message`
    /// внутренне проверяет sender-signature (Ed25519 credential)
    /// + epoch + position.
    pub fn apply_commit_for_group(
        &mut self,
        commit_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Option<HandleCommitOut>, GroupRegistryError> {
        let group_id = match min_ratchet::peek_group_id(commit_bytes) {
            Ok(g) => g,
            Err(_) => return Ok(None), // malformed → silent drop
        };
        let Some(entry) = self.groups.get_mut(&group_id) else {
            return Ok(None); // не наша группа / stale
        };

        entry.session.apply_commit(commit_bytes)?;
        let new_epoch = entry.session.current_epoch();

        let blob = entry.session.snapshot()?;
        let new_version = store
            .mls_group_save_cas(
                &group_id,
                &entry.credential_pk,
                &blob,
                new_epoch,
                /* previous_membership = */ false,
                /* expected_version = */ entry.persisted_version,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas: {e}")))?;
        entry.persisted_version = new_version;

        Ok(Some(HandleCommitOut {
            group_id,
            new_epoch,
        }))
    }

    /// Tick prune expired pending-invites. Возвращает `[(source_hash,
    /// group_id), …]` для эмита `GroupMemberInviteFailed{reason="timeout"}`.
    /// Mirror handshake `gc_expired` pattern.
    pub fn gc_expired_pending(&mut self, now_ms: i64) -> Vec<([u8; 16], Vec<u8>)> {
        let mut expired = Vec::new();
        self.pending_invites.retain(|source, invite| {
            if now_ms >= invite.expires_at_ms {
                expired.push((*source, invite.group_id.clone()));
                false
            } else {
                true
            }
        });
        expired
    }

    /// Test/diagnostic: получить mutable Session для group_id (для encrypt/
    /// decrypt capability-check). Возвращает None если такой группы нет.
    pub fn session_mut(&mut self, group_id: &[u8]) -> Option<&mut Session> {
        self.groups.get_mut(group_id).map(|e| &mut e.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_group_persists_and_registers_pending_invites() {
        let me = PrivateIdentity::generate();
        let bob_dest = [1u8; 16];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let group_id = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        assert_eq!(reg.group_count(), 1);
        assert_eq!(reg.pending_count(), 1);
        let loaded = store.mls_group_load(&group_id).expect("load");
        assert!(loaded.is_some(), "group persisted to mls_groups");
    }

    #[test]
    fn handle_kp_request_returns_keypackage() {
        let me = PrivateIdentity::generate();
        let mut reg = GroupRegistry::new();
        let kp = reg.handle_kp_request(&me).expect("kp_req");
        assert!(!kp.is_empty(), "non-empty KP bytes");
    }

    #[test]
    fn kp_response_without_pending_returns_none() {
        // Forge-protection: атакер шлёт kp_resp без существующего
        // pending-invite — мы НЕ делаем add_member.
        let bob_dest = [2u8; 16];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let out = reg
            .handle_kp_response(bob_dest, b"opaque-kp-bytes", &mut store)
            .expect("handle kp_resp");
        assert!(out.is_none(), "silent drop без pending");
    }

    #[test]
    fn full_2node_create_kp_welcome_flow() {
        // Alice создаёт группу с Bob как initial_member; обменивается
        // kp_req/kp_resp; Bob join_from_welcome; обе стороны имеют group
        // с одинаковым group_id и могут encrypt/decrypt application msg.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_source: [u8; 16] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        // 1. Alice: create_group → group_id, pending-invite для bob.
        let gid = alice_reg
            .create_group(&alice, &[bob_source], &mut alice_store, 1_000)
            .expect("create_group");
        assert_eq!(alice_reg.pending_count(), 1);

        // 2. Bob: handle_kp_request → свежий KP.
        let bob_kp = bob_reg.handle_kp_request(&bob).expect("kp_req");

        // 3. Alice: handle_kp_response → add_member + save + Welcome.
        let out = alice_reg
            .handle_kp_response(bob_source, &bob_kp, &mut alice_store)
            .expect("kp_resp")
            .expect("Some(HandleKpRespOut)");
        assert_eq!(out.group_id, gid, "тот же group_id, что Alice создала");
        assert_eq!(alice_reg.pending_count(), 0, "pending consumed");
        assert!(!out.welcome_bytes.is_empty());

        // 4. Bob: handle_welcome → join + save → одинаковый group_id.
        let welc = bob_reg
            .handle_welcome(&bob, &out.welcome_bytes, &mut bob_store)
            .expect("handle_welcome");
        assert_eq!(welc.group_id, gid, "byte-equal group_id");

        // 5. Capability proof: Alice.encrypt → Bob.decrypt (direct Session
        // API, без LXMF wire — это F5 scope).
        let alice_session = alice_reg.session_mut(&gid).expect("alice session");
        let ct = alice_session.encrypt(b"hello, bob").expect("encrypt");
        let bob_session = bob_reg.session_mut(&gid).expect("bob session");
        let pt = bob_session.decrypt(&ct).expect("decrypt");
        assert_eq!(pt, b"hello, bob");
    }

    #[test]
    fn gc_expired_pending_returns_expired_entries() {
        let me = PrivateIdentity::generate();
        let bob_dest = [3u8; 16];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        // До TTL expired — pending присутствует.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
        assert!(expired.is_empty());
        assert_eq!(reg.pending_count(), 1);
        // После TTL expired — pending удаляется + возвращается.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, bob_dest);
        assert_eq!(expired[0].1, gid);
        assert_eq!(reg.pending_count(), 0);
    }
}
