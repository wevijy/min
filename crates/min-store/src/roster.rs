// SPDX-License-Identifier: Apache-2.0
//! ROSTER R-S1 — owner-managed roster primitive (под MSGR-CHANNEL/GROUP collapse).
//!
//! Хранит roster'ы (owned + joined) и их членов. Policy одна — group: постит
//! любой участник. Owner-only канал снят, каналы живут в
//! `min.channel`.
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

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{cells, open_with, seal_with, Result, Store, StoreError};

/// Запись одного channel-поста (R-S4 persisted). НЕ `Eq` — содержит f64
/// (`lxmf_timestamp_f64`); `PartialEq` достаточно для тестов и UI.
#[derive(Debug, Clone, PartialEq)]
pub struct RosterPostRow {
    pub id: i64,
    pub roster_id: [u8; 16],
    pub source_hash: [u8; ADDRESS_LEN],
    pub content: Vec<u8>,
    pub lxmf_timestamp_f64: f64,
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: не-`None` ⇒ пост написан
    /// при выключенных транспортах и в сеть ещё не уходил. Значение —
    /// идентификатор самой ждущей строки, по которому startup-drain снимает
    /// пометку. `None` ⇒ обычный пост (принятый от автора либо уже
    /// разосланный).
    pub pending_send_id: Option<String>,
}

/// Что может делать roster. Owner-only `channel` снят: его
/// строки удаляет миграция 0038, и `from_sql` его больше не читает.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterPolicy {
    /// Любой member постит; всем приходит через MLS group-ratchet (A-track).
    Group,
}

impl RosterPolicy {
    fn as_sql(self) -> &'static str {
        match self {
            RosterPolicy::Group => "group",
        }
    }
    fn from_sql(s: &str) -> Result<Self> {
        match s {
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
    /// S8c: hybrid bytes (2016B = 64B core || 1952B ML-DSA pub =
    /// `PublicIdentity::hybrid_bytes()`). Адресуем owner'а binding-хешем;
    /// первые 64B = core (X25519 pub || Ed25519 pub). Store length-agnostic.
    pub owner_identity: Vec<u8>,
    pub name: String,
    pub policy: RosterPolicy,
    pub my_role: RosterRole,
    pub created_at_ms: i64,
    pub joined_at_ms: i64,
}

/// Строка `roster_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// S8c: hybrid bytes (2016B = core || ML-DSA pub). Первые 64B = core.
    /// Адресуем члена binding-хешем. Store length-agnostic.
    pub member_identity: Vec<u8>,
    pub role: RosterRole,
    pub added_at_ms: i64,
}

/// `roster_id = sha256(owner_identity || created_at_ms_be8)[..16]`.
/// Контент-адресуемо: тот же owner+момент даёт одинаковый id (важно для
/// invite-uri, чтобы receiver мог сверить id с пересчётом).
///
/// TASK-199: хешируется вся identity владельца. Прежде брались только первые
/// 32 Б (X25519), а invite подписан Ed25519: знающий X25519-pub и
/// `created_at` владельца выпускал под своей подписью invite с тем же
/// `roster_id`, и принявший его первым держал ростер с чужим владельцем.
pub fn derive_roster_id(owner_identity: &[u8], created_at_ms: i64) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(owner_identity);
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
        owner_identity: &[u8],
        name: &str,
        policy: RosterPolicy,
        created_at_ms: i64,
    ) -> Result<[u8; 16]> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let roster_id = derive_roster_id(owner_identity, created_at_ms);
        let sealed_name = seal_with(self.dek.as_deref(), cells::ROSTER_NAME, name.as_bytes());
        // PROD-STORE-TX: rosters + roster_members = 2 INSERT в разные таблицы ⇒
        // транзакция (краш между ними оставил бы roster без owner-member-строки).
        // `unchecked_transaction` — методы Store на `&self`.
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'owner', ?5, ?5)",
            params![
                &roster_id[..],
                owner_identity,
                &sealed_name,
                policy.as_sql(),
                created_at_ms,
            ],
        )?;
        // Owner — всегда первый member (для consistency fan-out / MLS state).
        tx.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], owner_identity, created_at_ms],
        )?;
        tx.commit()?;
        Ok(roster_id)
    }

    /// Join (accept invite): я добавляю чужой roster в свою БД как member.
    /// `roster_id` берётся из invite-uri (R-S2), не пересчитывается caller'ом.
    pub fn roster_join(
        &self,
        roster_id: [u8; 16],
        owner_identity: &[u8],
        name: &str,
        policy: RosterPolicy,
        created_at_ms: i64,
        joined_at_ms: i64,
    ) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed_name = seal_with(self.dek.as_deref(), cells::ROSTER_NAME, name.as_bytes());
        // PROD-STORE-TX: rosters + roster_members в одной транзакции (см.
        // roster_create) — иначе краш между INSERT'ами оставит roster без
        // owner-member-строки.
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'member', ?5, ?6)",
            params![
                &roster_id[..],
                owner_identity,
                &sealed_name,
                policy.as_sql(),
                created_at_ms,
                joined_at_ms,
            ],
        )?;
        // Owner-side ⇒ owner-row в members (как и в roster_create).
        tx.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], owner_identity, created_at_ms],
        )?;
        tx.commit()?;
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
            let owner_identity = oid; // S8c: raw hybrid bytes (store length-agnostic)
            let (plain, _was_legacy) = open_with(dek_ref, cells::ROSTER_NAME, &sealed)?;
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
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        let oid: Vec<u8> = r.get(0)?;
        let sealed: Vec<u8> = r.get(1)?;
        let policy_s: String = r.get(2)?;
        let role_s: String = r.get(3)?;
        let created: i64 = r.get(4)?;
        let joined: i64 = r.get(5)?;
        let (plain, _) = open_with(dek_ref, cells::ROSTER_NAME, &sealed)?;
        let name = String::from_utf8(plain)
            .map_err(|e| StoreError::Migration(format!("roster.name utf8: {e}")))?;
        Ok(Some(RosterRow {
            roster_id: *roster_id,
            owner_identity: oid,
            name,
            policy: RosterPolicy::from_sql(&policy_s)?,
            my_role: RosterRole::from_sql(&role_s)?,
            created_at_ms: created,
            joined_at_ms: joined,
        }))
    }

    /// Удалить roster — каскадно снимает всех members через FK.
    pub fn roster_delete(&self, roster_id: &[u8; 16]) -> Result<u64> {
        let n = self.conn.execute(
            "DELETE FROM rosters WHERE roster_id = ?1",
            params![&roster_id[..]],
        )?;
        Ok(n as u64)
    }

    /// Добавить нового члена. Caller проверяет permission (только owner/admin).
    /// Дубликат `(roster_id, member_identity)` → no-op через `INSERT OR IGNORE`.
    pub fn roster_add_member(
        &self,
        roster_id: &[u8; 16],
        member_identity: &[u8],
        role: RosterRole,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&roster_id[..], member_identity, role.as_sql(), now_ms],
        )?;
        Ok(())
    }

    /// Снять member'а.
    pub fn roster_remove_member(
        &self,
        roster_id: &[u8; 16],
        member_identity: &[u8],
    ) -> Result<u64> {
        let n = self.conn.execute(
            "DELETE FROM roster_members WHERE roster_id = ?1 AND member_identity = ?2",
            params![&roster_id[..], member_identity],
        )?;
        Ok(n as u64)
    }

    /// A-S4-group-wire S3: заблокировать автора в roster (owner-side
    /// модерация канала, D4). `blocked_identity` = 32B Ed25519 verifying-key
    /// (= канон `rel_from`, S2.5). `INSERT OR IGNORE` ⇒ повторный блок
    /// idempotent. Lock-независим — публичный ключ не sealed.
    pub fn roster_block_author(
        &self,
        roster_id: &[u8; 16],
        blocked_identity: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO roster_blocks (roster_id, blocked_identity, blocked_at_ms) \
             VALUES (?1, ?2, ?3)",
            params![&roster_id[..], blocked_identity, now_ms],
        )?;
        Ok(())
    }

    /// A-S4-group-wire S3: снять блок автора. Возврат — число снятых строк
    /// (0 если не был заблокирован).
    pub fn roster_unblock_author(
        &self,
        roster_id: &[u8; 16],
        blocked_identity: &[u8],
    ) -> Result<u64> {
        let n = self.conn.execute(
            "DELETE FROM roster_blocks WHERE roster_id = ?1 AND blocked_identity = ?2",
            params![&roster_id[..], blocked_identity],
        )?;
        Ok(n as u64)
    }

    /// A-S4-group-wire S3: заблокирован ли автор в roster. Hot-path в
    /// `prepare_relay_packets` ДО re-fan-out (PK-lookup).
    pub fn roster_is_blocked(&self, roster_id: &[u8; 16], blocked_identity: &[u8]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM roster_blocks WHERE roster_id = ?1 AND blocked_identity = ?2",
            params![&roster_id[..], blocked_identity],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// A-S4-group-wire S3: список заблокированных авторов (32B Ed25519),
    /// новые сверху — для UI-модерации канала.
    pub fn roster_blocked_list(&self, roster_id: &[u8; 16]) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT blocked_identity FROM roster_blocks WHERE roster_id = ?1 \
             ORDER BY blocked_at_ms DESC",
        )?;
        let rows = stmt
            .query_map(params![&roster_id[..]], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// ROSTER R-S4: вставить полученный channel-post (sender-verified C-S2).
    /// `INSERT OR IGNORE` через `UNIQUE(roster_id, source_hash, lxmf_ts)` —
    /// дубликат (fan-out по двум путям) silently no-op. `content` sealed
    /// под device-DEK если есть. Возврат — id строки (0 при ignored).
    pub fn roster_post_insert(
        &self,
        roster_id: &[u8; 16],
        source_hash: &[u8; ADDRESS_LEN],
        content: &[u8],
        lxmf_timestamp_f64: f64,
        received_at_ms: i64,
    ) -> Result<i64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_with(self.dek.as_deref(), cells::ROSTER_POST_CONTENT, content);
        let changes = self.conn.execute(
            "INSERT OR IGNORE INTO roster_posts \
             (roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                &roster_id[..],
                &source_hash[..],
                &sealed,
                lxmf_timestamp_f64,
                received_at_ms,
            ],
        )?;
        if changes == 0 {
            return Ok(0);
        }
        Ok(self.conn.last_insert_rowid())
    }

    /// Загрузить N последних постов roster'а (oldest-first для UI feed:
    /// limit применяется к последним по lxmf_timestamp, потом разворот).
    pub fn roster_posts_list(
        &self,
        roster_id: &[u8; 16],
        limit: usize,
    ) -> Result<Vec<RosterPostRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut out = self.roster_posts_query(
            "SELECT id, roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, \
                    pending_send_id \
             FROM roster_posts WHERE roster_id = ?1 \
             ORDER BY lxmf_timestamp_f64 DESC LIMIT ?2",
            params![&roster_id[..], limit as i64],
        )?;
        // ORDER BY DESC + LIMIT даёт N последних; разворот в ASC для UI.
        out.reverse();
        Ok(out)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: посты, написанные при
    /// выключенных транспортах и ещё не ушедшие в сеть — по всем roster'ам
    /// сразу. Разбирает их startup-drain на стороне FFI.
    ///
    /// Порядок — по возрастанию `lxmf_timestamp_f64`: посты уедут в том
    /// порядке, в каком их писали.
    pub fn roster_posts_list_pending(&self, limit: usize) -> Result<Vec<RosterPostRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.roster_posts_query(
            "SELECT id, roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, \
                    pending_send_id \
             FROM roster_posts WHERE pending_send_id IS NOT NULL \
             ORDER BY lxmf_timestamp_f64 ASC, id ASC LIMIT ?1",
            params![limit as i64],
        )
    }

    /// Общий разбор выборки `roster_posts` (колонки в порядке SELECT'а выше).
    fn roster_posts_query(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<RosterPostRow>> {
        let mut stmt = self.conn.prepare(sql)?;
        let dek_ref = self.dek.as_deref();
        let rows = stmt
            .query_map(args, |r| {
                let id: i64 = r.get(0)?;
                let rid: Vec<u8> = r.get(1)?;
                let sh: Vec<u8> = r.get(2)?;
                let sealed: Vec<u8> = r.get(3)?;
                let ts: f64 = r.get(4)?;
                let ra: i64 = r.get(5)?;
                let pending: Option<String> = r.get(6)?;
                Ok((id, rid, sh, sealed, ts, ra, pending))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, rid, sh, sealed, ts, ra, pending) in rows {
            let (plain, _) = open_with(dek_ref, cells::ROSTER_POST_CONTENT, &sealed)?;
            out.push(RosterPostRow {
                id,
                roster_id: bytes_to_roster_id(&rid)?,
                source_hash: bytes_to_address(&sh)?,
                content: plain,
                lxmf_timestamp_f64: ts,
                received_at_ms: ra,
                pending_send_id: pending,
            });
        }
        Ok(out)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: положить свой пост, который
    /// ещё не уходил в сеть (транспортов не было).
    ///
    /// В отличие от [`Self::roster_post_insert`] — обычный `INSERT`, а не
    /// `INSERT OR IGNORE`: dedup по `(roster_id, source_hash, lxmf_ts)` сторожит
    /// ретрансмиты ЧУЖОГО поста, а здесь автор мы, и молчаливое «уже есть»
    /// означало бы ровно ту потерю, которую строка лечит. Совпадение
    /// `lxmf_timestamp_f64` до микросекунды у двух своих постов подряд
    /// вернётся ошибкой уникальности, и caller об этом узнает.
    pub fn roster_post_insert_pending(
        &self,
        roster_id: &[u8; 16],
        source_hash: &[u8; ADDRESS_LEN],
        content: &[u8],
        lxmf_timestamp_f64: f64,
        received_at_ms: i64,
        send_id: &str,
    ) -> Result<i64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_with(self.dek.as_deref(), cells::ROSTER_POST_CONTENT, content);
        self.conn.execute(
            "INSERT INTO roster_posts \
             (roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, \
              pending_send_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &roster_id[..],
                &source_hash[..],
                &sealed,
                lxmf_timestamp_f64,
                received_at_ms,
                send_id,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Снять пометку «ждёт транспорта»: пост разослан, строка остаётся лентой.
    ///
    /// Здесь `UPDATE`, а не `DELETE` (как у `group_inbox`), и разница не
    /// косметическая: свою копию roster-поста узел не пишет — `roster_post_
    /// insert` вызывается только на ВХОДЯЩИЙ пост (`min-node/src/node.rs`).
    /// Удалив строку, мы стёрли бы единственный экземпляр написанного.
    ///
    /// Возвращает `true`, если пометка была и снята.
    pub fn roster_post_clear_pending(&self, send_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE roster_posts SET pending_send_id = NULL WHERE pending_send_id = ?1",
            params![send_id],
        )?;
        Ok(affected > 0)
    }

    /// Подсчёт постов roster'а (для UI badge / debug).
    pub fn roster_posts_count(&self, roster_id: &[u8; 16]) -> Result<i64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM roster_posts WHERE roster_id = ?1",
                params![&roster_id[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|c| c.unwrap_or(0))
            .map_err(Into::into)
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
                member_identity: id,
                role: RosterRole::from_sql(&role_s)?,
                added_at_ms: added,
            });
        }
        Ok(out)
    }
}

/// BLOB → `roster_id`. Локальный идентификатор ростера, **не адрес** —
/// остаётся 16-байтовым при расширении адреса.
fn bytes_to_array16(v: &[u8]) -> Result<[u8; 16]> {
    v.try_into()
        .map_err(|_| StoreError::Migration(format!("expected 16B blob, got {}", v.len())))
}

/// BLOB → адрес ([`ADDRESS_LEN`] байт). Отдельно от [`bytes_to_array16`]
/// именно потому, что ширины разные и путать их нельзя.
/// Тот же разбор, что [`bytes_to_address`], но для 16-байтового `roster_id`.
/// Нужен там, где `roster_id` приходит СТРОКОЙ (выборка по всем roster'ам),
/// а не задан caller'ом.
fn bytes_to_roster_id(v: &[u8]) -> Result<[u8; 16]> {
    v.try_into()
        .map_err(|_| StoreError::Migration(format!("expected 16B roster_id blob, got {}", v.len())))
}

fn bytes_to_address(v: &[u8]) -> Result<[u8; ADDRESS_LEN]> {
    v.try_into().map_err(|_| {
        StoreError::Migration(format!(
            "expected {ADDRESS_LEN}B address blob, got {}",
            v.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dek() -> [u8; 32] {
        [0x66; 32]
    }
    /// Заглушка identity: 64B core (X25519 || Ed25519). Store length-agnostic
    /// ⇒ 64B-заглушки достаточно (node-слой кладёт 2016B hybrid). Vec для S8c.
    fn ident(b: u8) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[..32].fill(b);
        out[32..].fill(b ^ 0xFF);
        out
    }

    #[test]
    fn create_and_get_owned_channel_roundtrips() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x11);
        let id = s
            .roster_create(&owner, "тест-канал", RosterPolicy::Group, 1_000)
            .unwrap();
        let got = s.roster_get(&id).unwrap().unwrap();
        assert_eq!(got.roster_id, id);
        assert_eq!(got.owner_identity, owner);
        assert_eq!(got.name, "тест-канал");
        assert_eq!(got.policy, RosterPolicy::Group);
        assert_eq!(got.my_role, RosterRole::Owner);
        assert_eq!(got.created_at_ms, 1_000);
        // Owner добавлен members'ом автоматически.
        let members = s.roster_list_members(&id).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].member_identity, owner);
        assert_eq!(members[0].role, RosterRole::Owner);
    }

    #[test]
    fn block_author_idempotent_query_and_unblock() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x11);
        let rid = s
            .roster_create(&owner, "ch", RosterPolicy::Group, 1_000)
            .unwrap();
        let author_ed = [0xABu8; 32]; // 32B Ed25519 verifying-key (канон rel_from)

        assert!(!s.roster_is_blocked(&rid, &author_ed).unwrap());
        s.roster_block_author(&rid, &author_ed, 5_000).unwrap();
        assert!(s.roster_is_blocked(&rid, &author_ed).unwrap());

        // idempotent: повторный блок не дублирует строку.
        s.roster_block_author(&rid, &author_ed, 6_000).unwrap();
        let list = s.roster_blocked_list(&rid).unwrap();
        assert_eq!(list.len(), 1, "повторный блок idempotent");
        assert_eq!(list[0], author_ed.to_vec());

        // unblock возвращает число снятых строк; повторный — 0.
        assert_eq!(s.roster_unblock_author(&rid, &author_ed).unwrap(), 1);
        assert!(!s.roster_is_blocked(&rid, &author_ed).unwrap());
        assert!(s.roster_blocked_list(&rid).unwrap().is_empty());
        assert_eq!(s.roster_unblock_author(&rid, &author_ed).unwrap(), 0);
    }

    #[test]
    fn block_list_cascades_on_roster_delete() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x44);
        let rid = s
            .roster_create(&owner, "ch", RosterPolicy::Group, 1)
            .unwrap();
        s.roster_block_author(&rid, &[0x01u8; 32], 2).unwrap();
        s.roster_delete(&rid).unwrap();
        // FK CASCADE снял блок-список вместе с roster'ом.
        assert!(s.roster_blocked_list(&rid).unwrap().is_empty());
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
        s.roster_create(&ident(1), "first", RosterPolicy::Group, 100)
            .unwrap();
        s.roster_create(&ident(2), "second", RosterPolicy::Group, 200)
            .unwrap();
        s.roster_create(&ident(3), "third", RosterPolicy::Group, 300)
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
        s.roster_add_member(&rid, &m1, RosterRole::Member, 20)
            .unwrap();
        s.roster_add_member(&rid, &m1, RosterRole::Admin, 30)
            .unwrap(); // OR IGNORE
        let members = s.roster_list_members(&rid).unwrap();
        assert_eq!(members.len(), 2, "owner + m1, дубликат проигнорирован");
        assert!(members.iter().any(|m| m.member_identity == owner));
        assert_eq!(
            members
                .iter()
                .find(|m| m.member_identity == m1)
                .unwrap()
                .role,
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
        s.roster_create(&ident(0x77), "секрет", RosterPolicy::Group, 1)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT name FROM rosters LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_ne!(
            raw,
            b"\xd1\x81\xd0\xb5\xd0\xba\xd1\x80\xd0\xb5\xd1\x82".to_vec()
        );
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
        s.roster_create(&ident(1), "ok", RosterPolicy::Group, 1)
            .unwrap();
        s.lock();
        let e = s
            .roster_create(&ident(2), "ng", RosterPolicy::Group, 2)
            .unwrap_err();
        assert!(matches!(e, StoreError::Locked));
        let e2 = s.roster_list().unwrap_err();
        assert!(matches!(e2, StoreError::Locked));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: ждущий пост виден в ленте
    /// СВОЕГО roster'а сразу и помечен ждущим, а обычные посты — нет.
    #[test]
    fn pending_post_shows_up_in_its_own_feed_and_only_pending_is_listed() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x21);
        let r1 = s
            .roster_create(&owner, "ch1", RosterPolicy::Group, 1)
            .unwrap();
        let r2 = s
            .roster_create(&owner, "gr2", RosterPolicy::Group, 2)
            .unwrap();
        let me = [0x31u8; ADDRESS_LEN];
        // Обычный (принятый) пост в выборку ждущих попасть не должен — иначе
        // дренаж разослал бы чужое.
        s.roster_post_insert(&r1, &[0x32u8; ADDRESS_LEN], "чужой".as_bytes(), 10.0, 100)
            .unwrap();
        s.roster_post_insert_pending(&r1, &me, "мой ждёт".as_bytes(), 20.0, 200, "pid-1")
            .unwrap();
        s.roster_post_insert_pending(&r2, &me, "и тут ждёт".as_bytes(), 30.0, 300, "pid-2")
            .unwrap();

        let feed = s.roster_posts_list(&r1, 50).unwrap();
        assert_eq!(feed.len(), 2, "ждущий пост стоит в ленте рядом с обычным");
        assert_eq!(feed[0].pending_send_id, None, "чужой пост не ждущий");
        assert_eq!(feed[1].content, "мой ждёт".as_bytes());
        assert_eq!(feed[1].pending_send_id.as_deref(), Some("pid-1"));

        let pending = s.roster_posts_list_pending(50).unwrap();
        assert_eq!(pending.len(), 2, "ровно два ждущих из трёх постов");
        assert_eq!(pending[0].roster_id, r1, "roster ждущего поста не потерян");
        assert_eq!(pending[1].roster_id, r2);
        assert_eq!(pending[1].content, "и тут ждёт".as_bytes());
    }

    /// Снятие пометки НЕ удаляет строку: своей копии roster-поста узел не
    /// пишет, поэтому удаление стёрло бы единственный экземпляр написанного.
    #[test]
    fn clearing_pending_keeps_the_post_in_the_feed() {
        let s = Store::open_in_memory().unwrap();
        let rid = s
            .roster_create(&ident(0x22), "ch", RosterPolicy::Group, 1)
            .unwrap();
        s.roster_post_insert_pending(
            &rid,
            &[0x33u8; ADDRESS_LEN],
            "ушёл".as_bytes(),
            40.0,
            400,
            "pid-x",
        )
        .unwrap();
        assert!(s.roster_post_clear_pending("pid-x").unwrap());
        assert!(
            !s.roster_post_clear_pending("pid-x").unwrap(),
            "повторное снятие — no-op"
        );
        assert!(s.roster_posts_list_pending(50).unwrap().is_empty());
        let feed = s.roster_posts_list(&rid, 50).unwrap();
        assert_eq!(feed.len(), 1, "строка осталась — она и есть пузырь в ленте");
        assert_eq!(feed[0].content, "ушёл".as_bytes());
        assert_eq!(feed[0].pending_send_id, None);
    }

    // ROSTER R-S4: channel-post persistence.

    #[test]
    fn roster_post_insert_and_list_roundtrips_in_order() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x44);
        let rid = s
            .roster_create(&owner, "ch", RosterPolicy::Group, 1)
            .unwrap();
        let src = [0x55u8; ADDRESS_LEN];
        let id1 = s
            .roster_post_insert(&rid, &src, b"first", 100.0, 1000)
            .unwrap();
        let id2 = s
            .roster_post_insert(&rid, &src, b"second", 200.0, 2000)
            .unwrap();
        assert!(id1 > 0 && id2 > id1, "incremental ids");
        let posts = s.roster_posts_list(&rid, 50).unwrap();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].content, b"first", "ASC по wire-ts (oldest-first)");
        assert_eq!(posts[1].content, b"second");
    }

    #[test]
    fn roster_post_dedup_via_unique_constraint() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x55);
        let rid = s
            .roster_create(&owner, "g", RosterPolicy::Group, 1)
            .unwrap();
        let src = [0x66u8; ADDRESS_LEN];
        let id1 = s.roster_post_insert(&rid, &src, b"x", 50.0, 100).unwrap();
        assert!(id1 > 0);
        // Тот же (roster, source, lxmf_ts) — fan-out по двум путям ⇒
        // INSERT OR IGNORE silently no-op (id=0).
        let id2 = s.roster_post_insert(&rid, &src, b"x", 50.0, 200).unwrap();
        assert_eq!(id2, 0, "dedup сработал");
        assert_eq!(s.roster_posts_count(&rid).unwrap(), 1);
    }

    #[test]
    fn roster_posts_limit_keeps_latest() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x66);
        let rid = s
            .roster_create(&owner, "g", RosterPolicy::Group, 1)
            .unwrap();
        for i in 1..=5 {
            s.roster_post_insert(
                &rid,
                &[i as u8; ADDRESS_LEN],
                format!("p{i}").as_bytes(),
                i as f64,
                i as i64 * 100,
            )
            .unwrap();
        }
        let posts = s.roster_posts_list(&rid, 3).unwrap();
        assert_eq!(posts.len(), 3, "limit=3 даёт 3 самых свежих");
        // ASC порядок после reverse: [p3, p4, p5].
        assert_eq!(posts[0].content, b"p3");
        assert_eq!(posts[2].content, b"p5");
    }

    #[test]
    fn roster_delete_cascades_posts() {
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x77);
        let rid = s
            .roster_create(&owner, "g", RosterPolicy::Group, 1)
            .unwrap();
        s.roster_post_insert(&rid, &[1u8; ADDRESS_LEN], b"x", 1.0, 1)
            .unwrap();
        s.roster_post_insert(&rid, &[2u8; ADDRESS_LEN], b"y", 2.0, 2)
            .unwrap();
        s.roster_delete(&rid).unwrap();
        assert_eq!(
            s.roster_posts_count(&rid).unwrap(),
            0,
            "FK CASCADE снёс посты"
        );
    }

    #[test]
    fn roster_post_content_sealed_under_dek() {
        let path = std::env::temp_dir().join(format!(
            "min-store-rp-seal-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let s = Store::open(&path, Some(dek())).unwrap();
        let owner = ident(0x88);
        let rid = s
            .roster_create(&owner, "c", RosterPolicy::Group, 1)
            .unwrap();
        s.roster_post_insert(&rid, &[1u8; ADDRESS_LEN], "секрет".as_bytes(), 1.0, 1)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT content FROM roster_posts LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert!(min_crypto::at_rest::is_sealed(&raw), "должно быть sealed");
        let plain = s.roster_posts_list(&rid, 10).unwrap();
        assert_eq!(plain[0].content, "секрет".as_bytes());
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
