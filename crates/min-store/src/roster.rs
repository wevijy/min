//! ROSTER R-S1 — owner-managed roster primitive (под MSGR-CHANNEL/GROUP collapse).
//!
//! Хранит roster'ы (owned + joined) и их членов. Policy решает кто может
//! постить (channel = owner-only fan-out, group = members_can_post через MLS).
//!
//! Identity = полный 64B `PublicIdentity::to_bytes()` (X25519 pub || Ed25519 pub).
//! Обе половины load-bearing: Ed25519 для invite-sig / MSGR-VERIFY, X25519 для
//! per-member encryption в C-S1 fan-out. Только-Ed25519 не годится — кривые разные.
//!
//! Sealing: `name` запечатывается под Tier-2 DEK (SEC-1) — имя группы это PII.
//! `member_identity` / `role` / `policy` plaintext (нужны для filter без unlock).
//!
//! Role/policy maps в SQL через явный match (`as_sql`/`from_sql`) — injection
//! невозможен; CHECK в schema = second-line defence.

use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::{open_with, seal_with, Result, Store, StoreError};

/// Что может делать roster: канал (broadcast) vs группа (peer-to-peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterPolicy {
    /// Только owner постит; членам приходит fan-out (per-member LXMF).
    Channel,
    /// Любой member постит; всем приходит через MLS group-ratchet (A-track).
    Group,
}

impl RosterPolicy {
    fn as_sql(self) -> &'static str {
        match self {
            RosterPolicy::Channel => "channel",
            RosterPolicy::Group => "group",
        }
    }
    fn from_sql(s: &str) -> Result<Self> {
        match s {
            "channel" => Ok(RosterPolicy::Channel),
            "group" => Ok(RosterPolicy::Group),
            other => Err(StoreError::Migration(format!(
                "unknown roster.policy {other:?}"
            ))),
        }
    }
}

/// Роль участника в roster'е (включая текущее устройство — `rosters.my_role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterRole {
    Owner,
    Admin,
    Member,
}

impl RosterRole {
    fn as_sql(self) -> &'static str {
        match self {
            RosterRole::Owner => "owner",
            RosterRole::Admin => "admin",
            RosterRole::Member => "member",
        }
    }
    fn from_sql(s: &str) -> Result<Self> {
        match s {
            "owner" => Ok(RosterRole::Owner),
            "admin" => Ok(RosterRole::Admin),
            "member" => Ok(RosterRole::Member),
            other => Err(StoreError::Migration(format!(
                "unknown roster.role {other:?}"
            ))),
        }
    }
}

/// Строка `rosters` для caller'а (name уже расшифрован).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterRow {
    pub roster_id: [u8; 16],
    /// 64B = X25519 pub (32) || Ed25519 pub (32) = `PublicIdentity::to_bytes()`.
    pub owner_identity: [u8; 64],
    pub name: String,
    pub policy: RosterPolicy,
    pub my_role: RosterRole,
    pub created_at_ms: i64,
    pub joined_at_ms: i64,
}

/// Строка `roster_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// 64B `PublicIdentity::to_bytes()` (X25519 pub || Ed25519 pub).
    pub member_identity: [u8; 64],
    pub role: RosterRole,
    pub added_at_ms: i64,
}

/// `roster_id = sha256(owner_identity[..32] || created_at_ms_be8)[..16]`.
/// Контент-адресуемо: тот же owner+момент даёт одинаковый id (важно для
/// invite-uri, чтобы receiver мог сверить id с пересчётом). Берём первые 32B
/// (X25519 pub) — стабильно и достаточно (Ed25519 половина тоже стабильна, но
/// fix на X25519 однозначно).
pub fn derive_roster_id(owner_identity: &[u8; 64], created_at_ms: i64) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(&owner_identity[..32]);
    h.update(created_at_ms.to_be_bytes());
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

impl Store {
    /// Создать новый roster (owned-сторона: я владелец). `name` будет
    /// запечатан под device-DEK если он есть.
    pub fn roster_create(
        &self,
        owner_identity: &[u8; 64],
        name: &str,
        policy: RosterPolicy,
        created_at_ms: i64,
    ) -> Result<[u8; 16]> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let roster_id = derive_roster_id(owner_identity, created_at_ms);
        let sealed_name = seal_with(self.dek.as_deref(), name.as_bytes());
        self.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'owner', ?5, ?5)",
            params![
                &roster_id[..],
                &owner_identity[..],
                &sealed_name,
                policy.as_sql(),
                created_at_ms,
            ],
        )?;
        // Owner — всегда первый member (для consistency fan-out / MLS state).
        self.conn.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], &owner_identity[..], created_at_ms],
        )?;
        Ok(roster_id)
    }

    /// Join (accept invite): я добавляю чужой roster в свою БД как member.
    /// `roster_id` берётся из invite-uri (R-S2), не пересчитывается caller'ом.
    pub fn roster_join(
        &self,
        roster_id: [u8; 16],
        owner_identity: &[u8; 64],
        name: &str,
        policy: RosterPolicy,
        created_at_ms: i64,
        joined_at_ms: i64,
    ) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed_name = seal_with(self.dek.as_deref(), name.as_bytes());
        self.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'member', ?5, ?6)",
            params![
                &roster_id[..],
                &owner_identity[..],
                &sealed_name,
                policy.as_sql(),
                created_at_ms,
                joined_at_ms,
            ],
        )?;
        // Owner-side ⇒ owner-row в members (как и в roster_create).
        self.conn.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], &owner_identity[..], created_at_ms],
        )?;
        Ok(())
    }

    /// Список всех roster'ов (owned + joined), отсортирован по joined_at desc.
    pub fn roster_list(&self) -> Result<Vec<RosterRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms FROM rosters ORDER BY joined_at_ms DESC",
        )?;
        let dek_ref = self.dek.as_deref();
        let rows = stmt
            .query_map([], |r| {
                let rid: Vec<u8> = r.get(0)?;
                let oid: Vec<u8> = r.get(1)?;
                let sealed: Vec<u8> = r.get(2)?;
                let policy_s: String = r.get(3)?;
                let role_s: String = r.get(4)?;
                let created: i64 = r.get(5)?;
                let joined: i64 = r.get(6)?;
                Ok((rid, oid, sealed, policy_s, role_s, created, joined))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for (rid, oid, sealed, policy_s, role_s, created, joined) in rows {
            let roster_id = bytes_to_array16(&rid)?;
            let owner_identity = bytes_to_array64(&oid)?;
            let (plain, _was_legacy) = open_with(dek_ref, &sealed)?;
            let name = String::from_utf8(plain)
                .map_err(|e| StoreError::Migration(format!("roster.name utf8: {e}")))?;
            out.push(RosterRow {
                roster_id,
                owner_identity,
                name,
                policy: RosterPolicy::from_sql(&policy_s)?,
                my_role: RosterRole::from_sql(&role_s)?,
                created_at_ms: created,
                joined_at_ms: joined,
            });
        }
        Ok(out)
    }

    /// Найти roster по id; None если нет такого.
    pub fn roster_get(&self, roster_id: &[u8; 16]) -> Result<Option<RosterRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT owner_identity, name, policy, my_role, created_at_ms, joined_at_ms \
             FROM rosters WHERE roster_id = ?1",
        )?;
        let dek_ref = self.dek.as_deref();
        let mut rows = stmt.query(params![&roster_id[..]])?;
        let Some(r) = rows.next()? else { return Ok(None) };
        let oid: Vec<u8> = r.get(0)?;
        let sealed: Vec<u8> = r.get(1)?;
        let policy_s: String = r.get(2)?;
        let role_s: String = r.get(3)?;
        let created: i64 = r.get(4)?;
        let joined: i64 = r.get(5)?;
        let (plain, _) = open_with(dek_ref, &sealed)?;
        let name = String::from_utf8(plain)
            .map_err(|e| StoreError::Migration(format!("roster.name utf8: {e}")))?;
        Ok(Some(RosterRow {
            roster_id: *roster_id,
            owner_identity: bytes_to_array64(&oid)?,
            name,
            policy: RosterPolicy::from_sql(&policy_s)?,
            my_role: RosterRole::from_sql(&role_s)?,
            created_at_ms: created,
            joined_at_ms: joined,
        }))
    }

    /// Удалить roster — каскадно снимает всех members через FK.
    pub fn roster_delete(&self, roster_id: &[u8; 16]) -> Result<u64> {
        let n = self
            .conn
            .execute("DELETE FROM rosters WHERE roster_id = ?1", params![&roster_id[..]])?;
        Ok(n as u64)
    }

    /// Добавить нового члена. Caller проверяет permission (только owner/admin).
    /// Дубликат `(roster_id, member_identity)` → no-op через `INSERT OR IGNORE`.
    pub fn roster_add_member(
        &self,
        roster_id: &[u8; 16],
        member_identity: &[u8; 64],
        role: RosterRole,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&roster_id[..], &member_identity[..], role.as_sql(), now_ms],
        )?;
        Ok(())
    }

    /// Снять member'а.
    pub fn roster_remove_member(
        &self,
        roster_id: &[u8; 16],
        member_identity: &[u8; 64],
    ) -> Result<u64> {
        let n = self.conn.execute(
            "DELETE FROM roster_members WHERE roster_id = ?1 AND member_identity = ?2",
            params![&roster_id[..], &member_identity[..]],
        )?;
        Ok(n as u64)
    }

    /// Все члены roster'а, отсортированы по `added_at_ms` asc (owner первый).
    pub fn roster_list_members(&self, roster_id: &[u8; 16]) -> Result<Vec<MemberRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_identity, role, added_at_ms FROM roster_members \
             WHERE roster_id = ?1 ORDER BY added_at_ms ASC",
        )?;
        let rows = stmt
            .query_map(params![&roster_id[..]], |r| {
                let id: Vec<u8> = r.get(0)?;
                let role_s: String = r.get(1)?;
                let added: i64 = r.get(2)?;
                Ok((id, role_s, added))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, role_s, added) in rows {
            out.push(MemberRow {
                member_identity: bytes_to_array64(&id)?,
                role: RosterRole::from_sql(&role_s)?,
                added_at_ms: added,
            });
        }
        Ok(out)
    }
}

fn bytes_to_array16(v: &[u8]) -> Result<[u8; 16]> {
    v.try_into().map_err(|_| {
        StoreError::Migration(format!("expected 16B blob, got {}", v.len()))
    })
}

fn bytes_to_array64(v: &[u8]) -> Result<[u8; 64]> {
    v.try_into().map_err(|_| {
        StoreError::Migration(format!("expected 64B blob, got {}", v.len()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dek() -> [u8; 32] {
        [0x66; 32]
    }
    /// Заглушка identity: 64B с младшей половиной (X25519) и старшей (Ed25519).
    fn ident(b: u8) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].fill(b);
        out[32..].fill(b ^ 0xFF);
        out
    }

    #[test]
    fn create_and_get_owned_channel_roundtrips() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x11);
        let id = s
            .roster_create(&owner, "тест-канал", RosterPolicy::Channel, 1_000)
            .unwrap();
        let got = s.roster_get(&id).unwrap().unwrap();
        assert_eq!(got.roster_id, id);
        assert_eq!(got.owner_identity, owner);
        assert_eq!(got.name, "тест-канал");
        assert_eq!(got.policy, RosterPolicy::Channel);
        assert_eq!(got.my_role, RosterRole::Owner);
        assert_eq!(got.created_at_ms, 1_000);
        // Owner добавлен members'ом автоматически.
        let members = s.roster_list_members(&id).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].member_identity, owner);
        assert_eq!(members[0].role, RosterRole::Owner);
    }

    #[test]
    fn derive_roster_id_is_content_addressed_and_collision_resistant() {
        let owner = ident(0x22);
        let id1 = derive_roster_id(&owner, 12345);
        let id2 = derive_roster_id(&owner, 12345);
        assert_eq!(id1, id2, "тот же owner+момент → тот же id");
        let id3 = derive_roster_id(&owner, 12346);
        assert_ne!(id1, id3, "разный момент → разный id");
        let id4 = derive_roster_id(&ident(0x23), 12345);
        assert_ne!(id1, id4, "разный owner → разный id");
    }

    #[test]
    fn join_inserts_with_member_role_and_owner_in_members() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x33);
        let rid = derive_roster_id(&owner, 500);
        s.roster_join(rid, &owner, "joined-grp", RosterPolicy::Group, 500, 2_000)
            .unwrap();
        let got = s.roster_get(&rid).unwrap().unwrap();
        assert_eq!(got.my_role, RosterRole::Member);
        assert_eq!(got.policy, RosterPolicy::Group);
        assert_eq!(got.created_at_ms, 500);
        assert_eq!(got.joined_at_ms, 2_000);
        let members = s.roster_list_members(&rid).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].role, RosterRole::Owner);
    }

    #[test]
    fn list_orders_by_joined_desc() {
        let s = Store::open_in_memory().unwrap();
        s.roster_create(&ident(1), "first", RosterPolicy::Channel, 100)
            .unwrap();
        s.roster_create(&ident(2), "second", RosterPolicy::Group, 200)
            .unwrap();
        s.roster_create(&ident(3), "third", RosterPolicy::Channel, 300)
            .unwrap();
        let list = s.roster_list().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name, "third");
        assert_eq!(list[1].name, "second");
        assert_eq!(list[2].name, "first");
    }

    #[test]
    fn add_member_idempotent_and_removable() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x55);
        let rid = s
            .roster_create(&owner, "g", RosterPolicy::Group, 10)
            .unwrap();
        let m1 = ident(0xAA);
        s.roster_add_member(&rid, &m1, RosterRole::Member, 20).unwrap();
        s.roster_add_member(&rid, &m1, RosterRole::Admin, 30).unwrap(); // OR IGNORE
        let members = s.roster_list_members(&rid).unwrap();
        assert_eq!(members.len(), 2, "owner + m1, дубликат проигнорирован");
        assert!(members.iter().any(|m| m.member_identity == owner));
        assert_eq!(
            members.iter().find(|m| m.member_identity == m1).unwrap().role,
            RosterRole::Member,
            "первая вставка зафиксировала role; OR IGNORE НЕ обновляет"
        );
        // Remove → 1 deleted; повторный — 0.
        assert_eq!(s.roster_remove_member(&rid, &m1).unwrap(), 1);
        assert_eq!(s.roster_remove_member(&rid, &m1).unwrap(), 0);
        let after = s.roster_list_members(&rid).unwrap();
        assert_eq!(after.len(), 1);
    }

    #[test]
    fn delete_roster_cascades_to_members() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x66);
        let rid = s
            .roster_create(&owner, "g", RosterPolicy::Group, 10)
            .unwrap();
        s.roster_add_member(&rid, &ident(0xAB), RosterRole::Member, 20)
            .unwrap();
        s.roster_add_member(&rid, &ident(0xAC), RosterRole::Member, 30)
            .unwrap();
        assert_eq!(s.roster_list_members(&rid).unwrap().len(), 3);
        assert_eq!(s.roster_delete(&rid).unwrap(), 1);
        assert!(s.roster_get(&rid).unwrap().is_none());
        assert_eq!(
            s.roster_list_members(&rid).unwrap().len(),
            0,
            "FK CASCADE снёс members"
        );
    }

    #[test]
    fn name_is_sealed_under_dek_when_present() {
        // С DEK → ciphertext на диске; без DEK → plaintext (legacy).
        let path = std::env::temp_dir().join(format!(
            "min-store-roster-seal-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let s = Store::open(&path, Some(dek())).unwrap();
        s.roster_create(&ident(0x77), "секрет", RosterPolicy::Channel, 1)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT name FROM rosters LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_ne!(raw, b"\xd1\x81\xd0\xb5\xd0\xba\xd1\x80\xd0\xb5\xd1\x82".to_vec());
        assert!(min_crypto::at_rest::is_sealed(&raw), "должно быть sealed");
        // Read через API расшифровывает.
        let got = s.roster_list().unwrap();
        assert_eq!(got[0].name, "секрет");
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn locked_store_refuses_create_and_list() {
        let path = std::env::temp_dir().join(format!(
            "min-store-roster-lock-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut s = Store::open(&path, Some(dek())).unwrap();
        s.roster_create(&ident(1), "ok", RosterPolicy::Channel, 1).unwrap();
        s.lock();
        let e = s.roster_create(&ident(2), "ng", RosterPolicy::Group, 2).unwrap_err();
        assert!(matches!(e, StoreError::Locked));
        let e2 = s.roster_list().unwrap_err();
        assert!(matches!(e2, StoreError::Locked));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn policy_and_role_check_constraints_reject_garbage() {
        // CHECK = second-line defence (Rust enum ⇒ valid). Прямая запись «мусор»
        // должна валиться на SQL-уровне.
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x88);
        let rid = derive_roster_id(&owner, 1);
        let err = s.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'wat', 'owner', 1, 1)",
            params![&rid[..], &owner[..], b"x".as_ref()],
        );
        assert!(err.is_err(), "policy='wat' должна упасть CHECK");
        let err2 = s.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'channel', 'god', 1, 1)",
            params![&rid[..], &owner[..], b"x".as_ref()],
        );
        assert!(err2.is_err(), "my_role='god' должна упасть CHECK");
    }
}
