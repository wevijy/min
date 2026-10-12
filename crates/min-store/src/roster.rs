// SPDX-License-Identifier: Apache-2.0
//! ROSTER R-S1 — owner-managed roster primitive (under the MSGR-CHANNEL/GROUP collapse).
//!
//! Stores rosters (owned + joined) and their members. One policy: group — posting by
//! any member. The owner-only channel is gone; channels live in
//! `min.channel`.
//!
//! Identity = the full 64B `PublicIdentity::to_bytes()` (X25519 pub || Ed25519 pub).
//! Both halves are load-bearing: Ed25519 for invite-sig / MSGR-VERIFY, X25519 for
//! per-member encryption in the C-S1 fan-out. Ed25519 alone does not work: the curves differ.
//!
//! Sealing: `name` is sealed under the Tier-2 DEK (SEC-1) — the group name is PII.
//! `member_identity` / `role` / `policy` are plaintext (needed for filtering without unlock).
//!
//! Role/policy maps in SQL go through an explicit match (`as_sql`/`from_sql`), so injection
//! is impossible; CHECK in the schema is the second-line defence.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{cells, open_with, seal_with, Result, Store, StoreError};

/// One channel post record (R-S4 persisted). NOT `Eq` — contains f64
/// (`lxmf_timestamp_f64`); `PartialEq` is enough for tests and UI.
#[derive(Debug, Clone, PartialEq)]
pub struct RosterPostRow {
    /// Row id in the `roster_posts` table.
    pub id: i64,
    /// Roster the post belongs to.
    pub roster_id: [u8; 16],
    /// Address of the post's author.
    pub source_hash: [u8; ADDRESS_LEN],
    /// Post content, already opened.
    pub content: Vec<u8>,
    /// Sender-set LXMF timestamp, seconds; with `roster_id` and `source_hash`
    /// it is the dedup key of received posts.
    pub lxmf_timestamp_f64: f64,
    /// Unix milliseconds the post was stored on this device.
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: non-`None` ⇒ the post was written
    /// while transports were off and has not yet gone out to the network. The value is
    /// the id of the waiting row itself, by which the startup drain clears the
    /// mark. `None` ⇒ an ordinary post (received from the author, or already
    /// sent out).
    pub pending_send_id: Option<String>,
}

/// What a roster may do. The owner-only `channel` is removed: its
/// rows are deleted by migration 0038, and `from_sql` no longer reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterPolicy {
    /// Any member posts; it reaches everyone via the MLS group ratchet (A-track).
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

/// A participant's role in the roster (including the current device — `rosters.my_role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterRole {
    /// The roster's creator, whose identity is the roster's `owner_identity`.
    Owner,
    /// A member ranked above `Member`.
    Admin,
    /// An ordinary member; the lowest rank.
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

/// `rosters` row for the caller (name already decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterRow {
    /// Local roster id, see [`derive_roster_id`].
    pub roster_id: [u8; 16],
    /// S8c: hybrid bytes (2016B = 64B core || 1952B ML-DSA pub =
    /// `PublicIdentity::hybrid_bytes()`). The owner is addressed by a binding hash;
    /// the first 64B = core (X25519 pub || Ed25519 pub). The store is length-agnostic.
    pub owner_identity: Vec<u8>,
    /// Roster name, already decrypted.
    pub name: String,
    /// What the roster allows.
    pub policy: RosterPolicy,
    /// This device's role: `Owner` for a roster created here, `Member` for
    /// one joined by invite.
    pub my_role: RosterRole,
    /// Unix milliseconds the owner created the roster; an input of
    /// [`derive_roster_id`].
    pub created_at_ms: i64,
    /// Unix milliseconds this device created or joined the roster; the list
    /// is ordered by it, newest first.
    pub joined_at_ms: i64,
}

/// `roster_members` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// S8c: hybrid bytes (2016B = core || ML-DSA pub). The first 64B = core.
    /// The member is addressed by a binding hash. The store is length-agnostic.
    pub member_identity: Vec<u8>,
    /// The member's role in the roster.
    pub role: RosterRole,
    /// Unix milliseconds the member was added; the member list is ordered by
    /// it, so the owner comes first.
    pub added_at_ms: i64,
}

/// `roster_id = sha256(owner_identity || created_at_ms_be8)[..16]`.
/// Content-addressed: the same owner and moment give the same id (important for
/// invite-uri, so the receiver can check the id by recomputing it).
///
/// TASK-199: the owner's whole identity is hashed. Previously only the first
/// 32 B (X25519) were taken, while the invite is signed with Ed25519: anyone who knew the
/// X25519 pub and `created_at` of the owner could issue, under their own signature, an invite
/// with the same `roster_id`, and the first to accept it would hold a roster with a foreign owner.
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
    /// Create a new roster (owner side: I am the owner). `name` will be
    /// sealed under the device DEK if there is one.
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
        // PROD-STORE-TX: rosters + roster_members = 2 INSERTs into different tables ⇒
        // a transaction (a crash between them would leave a roster without an owner-member row).
        // `unchecked_transaction` — Store methods on `&self`.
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
        // The owner is always the first member (for fan-out / MLS state consistency).
        tx.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], owner_identity, created_at_ms],
        )?;
        tx.commit()?;
        Ok(roster_id)
    }

    /// Join (accept invite): I add someone else's roster to my DB as a member.
    /// `roster_id` is taken from the invite-uri (R-S2), not recomputed by the caller.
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
        // PROD-STORE-TX: rosters + roster_members in one transaction (see
        // roster_create) — otherwise a crash between the INSERTs would leave a roster without an
        // owner-member row.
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
        // Owner side ⇒ owner row in members (as in roster_create).
        tx.execute(
            "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
             VALUES (?1, ?2, 'owner', ?3)",
            params![&roster_id[..], owner_identity, created_at_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// List all rosters (owned + joined), sorted by joined_at desc.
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

    /// Find a roster by id; None if there is no such one.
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

    /// Delete a roster — cascades to remove all members via FK.
    pub fn roster_delete(&self, roster_id: &[u8; 16]) -> Result<u64> {
        let n = self.conn.execute(
            "DELETE FROM rosters WHERE roster_id = ?1",
            params![&roster_id[..]],
        )?;
        Ok(n as u64)
    }

    /// Add a new member. The caller checks permission (owner/admin only).
    /// A duplicate `(roster_id, member_identity)` → no-op via `INSERT OR IGNORE`.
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

    /// TASK-268: add a member unless the roster already holds `cap` and this
    /// one is not among them. `true` — the identity is a member now.
    pub fn roster_add_member_capped(
        &self,
        roster_id: &[u8; 16],
        member_identity: &[u8],
        role: RosterRole,
        now_ms: i64,
        cap: usize,
    ) -> Result<bool> {
        let full: bool = self.conn.query_row(
            "SELECT COUNT(*) >= ?2 AND NOT EXISTS (
                 SELECT 1 FROM roster_members WHERE roster_id = ?1 AND member_identity = ?3
             ) FROM roster_members WHERE roster_id = ?1",
            params![
                &roster_id[..],
                i64::try_from(cap).unwrap_or(i64::MAX),
                member_identity
            ],
            |r| r.get(0),
        )?;
        if full {
            return Ok(false);
        }
        self.roster_add_member(roster_id, member_identity, role, now_ms)?;
        Ok(true)
    }

    /// Remove a member.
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

    /// A-S4-group-wire S3: block an author in the roster (owner-side
    /// channel moderation, D4). `blocked_identity` = 32B Ed25519 verifying key
    /// (= canonical `rel_from`, S2.5). `INSERT OR IGNORE` ⇒ a repeated block is
    /// idempotent. Lock-independent — the public key is not sealed.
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

    /// A-S4-group-wire S3: unblock an author. Returns the number of removed rows
    /// (0 if it was not blocked).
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

    /// A-S4-group-wire S3: whether the author is blocked in the roster. A hot path in
    /// `prepare_relay_packets` BEFORE the re-fan-out (PK lookup).
    pub fn roster_is_blocked(&self, roster_id: &[u8; 16], blocked_identity: &[u8]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM roster_blocks WHERE roster_id = ?1 AND blocked_identity = ?2",
            params![&roster_id[..], blocked_identity],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// A-S4-group-wire S3: list of blocked authors (32B Ed25519),
    /// newest first — for channel moderation UI.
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

    /// ROSTER R-S4: insert a received channel post (sender-verified C-S2).
    /// `INSERT OR IGNORE` via `UNIQUE(roster_id, source_hash, lxmf_ts)` —
    /// a duplicate (fan-out over two paths) is a silent no-op. `content` is sealed
    /// under the device DEK if there is one. Returns the row id (0 when ignored).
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

    /// Load the last N posts of a roster (oldest-first for the UI feed:
    /// the limit applies to the latest by lxmf_timestamp, then reversed).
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
        // ORDER BY DESC + LIMIT gives the last N; reverse to ASC for the UI.
        out.reverse();
        Ok(out)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: posts written while
    /// transports were off and not yet gone out to the network — across all rosters
    /// at once. Their startup drain on the FFI side picks them up.
    ///
    /// Order is ascending by `lxmf_timestamp_f64`: posts go out in the
    /// order in which they were written.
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

    /// Shared parsing of the `roster_posts` query (columns in the SELECT order above).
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

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: store our own post that
    /// has not yet gone out to the network (there were no transports).
    ///
    /// Unlike [`Self::roster_post_insert`], this is a plain `INSERT`, not
    /// `INSERT OR IGNORE`: dedup by `(roster_id, source_hash, lxmf_ts)` guards
    /// retransmissions of a FOREIGN post, while here the author is us, and a silent
    /// "already there" would mean exactly the loss this row cures. A match of
    /// `lxmf_timestamp_f64` to the microsecond between two of our own consecutive posts
    /// returns a uniqueness error, and the caller learns about it.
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

    /// Clear the "waiting for transport" mark: the post went out, the row stays as the feed.
    ///
    /// This is an `UPDATE`, not a `DELETE` (as in `group_inbox`), and the difference is
    /// not cosmetic: the node does not write its own copy of a roster post — `roster_post_
    /// insert` is called only for an INCOMING post (`min-node/src/node.rs`).
    /// Deleting the row would erase the only instance of what was written.
    ///
    /// Returns `true` if the mark was present and cleared.
    pub fn roster_post_clear_pending(&self, send_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE roster_posts SET pending_send_id = NULL WHERE pending_send_id = ?1",
            params![send_id],
        )?;
        Ok(affected > 0)
    }

    /// Count of a roster's posts (for UI badge / debug).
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

    /// All members of a roster, sorted by `added_at_ms` asc (owner first).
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

/// BLOB → `roster_id`. A local identifier of the roster, **not an address** —
/// it stays 16 bytes when the address is widened.
fn bytes_to_array16(v: &[u8]) -> Result<[u8; 16]> {
    v.try_into()
        .map_err(|_| StoreError::Migration(format!("expected 16B blob, got {}", v.len())))
}

/// BLOB → address ([`ADDRESS_LEN`] bytes). Kept separate from [`bytes_to_array16`]
/// precisely because the widths differ and must not be confused.
/// The same parsing as [`bytes_to_address`], but for the 16-byte `roster_id`.
/// Needed where `roster_id` arrives as a STRING (a query over all rosters),
/// rather than being set by the caller.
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
    /// Identity stub: 64B core (X25519 || Ed25519). The store is length-agnostic
    /// ⇒ 64B stubs are enough (the node layer stores 2016B hybrid). Vec for S8c.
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
        // The owner is added as a member automatically.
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
        let author_ed = [0xABu8; 32]; // 32B Ed25519 verifying key (canonical rel_from)

        assert!(!s.roster_is_blocked(&rid, &author_ed).unwrap());
        s.roster_block_author(&rid, &author_ed, 5_000).unwrap();
        assert!(s.roster_is_blocked(&rid, &author_ed).unwrap());

        // idempotent: a repeated block does not duplicate the row.
        s.roster_block_author(&rid, &author_ed, 6_000).unwrap();
        let list = s.roster_blocked_list(&rid).unwrap();
        assert_eq!(list.len(), 1, "repeated block idempotent");
        assert_eq!(list[0], author_ed.to_vec());

        // unblock returns the number of removed rows; a repeat gives 0.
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
        // FK CASCADE removed the block list together with the roster.
        assert!(s.roster_blocked_list(&rid).unwrap().is_empty());
    }

    #[test]
    fn derive_roster_id_is_content_addressed_and_collision_resistant() {
        let owner = ident(0x22);
        let id1 = derive_roster_id(&owner, 12345);
        let id2 = derive_roster_id(&owner, 12345);
        assert_eq!(id1, id2, "same owner+moment → same id");
        let id3 = derive_roster_id(&owner, 12346);
        assert_ne!(id1, id3, "different moment → different id");
        let id4 = derive_roster_id(&ident(0x23), 12345);
        assert_ne!(id1, id4, "different owner → different id");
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
        assert_eq!(members.len(), 2, "owner + m1, duplicate ignored");
        assert!(members.iter().any(|m| m.member_identity == owner));
        assert_eq!(
            members
                .iter()
                .find(|m| m.member_identity == m1)
                .unwrap()
                .role,
            RosterRole::Member,
            "the first insert recorded role; OR IGNORE does NOT update"
        );
        // Remove → 1 deleted; a repeat → 0.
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
            "FK CASCADE removed members"
        );
    }

    #[test]
    fn name_is_sealed_under_dek_when_present() {
        // With DEK → ciphertext on disk; without DEK → plaintext (legacy).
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
        assert!(min_crypto::at_rest::is_sealed(&raw), "must be sealed");
        // Reading via the API decrypts.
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

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the waiting post is visible in the feed of
    /// its OWN roster at once and marked as waiting; ordinary posts are not.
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
        // An ordinary (received) post must not get into the waiting query — otherwise
        // the drain would send out someone else's.
        s.roster_post_insert(&r1, &[0x32u8; ADDRESS_LEN], "чужой".as_bytes(), 10.0, 100)
            .unwrap();
        s.roster_post_insert_pending(&r1, &me, "мой ждёт".as_bytes(), 20.0, 200, "pid-1")
            .unwrap();
        s.roster_post_insert_pending(&r2, &me, "и тут ждёт".as_bytes(), 30.0, 300, "pid-2")
            .unwrap();

        let feed = s.roster_posts_list(&r1, 50).unwrap();
        assert_eq!(
            feed.len(),
            2,
            "the waiting post stands in the feed next to the ordinary one"
        );
        assert_eq!(
            feed[0].pending_send_id, None,
            "a foreign post is not waiting"
        );
        assert_eq!(feed[1].content, "мой ждёт".as_bytes());
        assert_eq!(feed[1].pending_send_id.as_deref(), Some("pid-1"));

        let pending = s.roster_posts_list_pending(50).unwrap();
        assert_eq!(pending.len(), 2, "exactly two waiting out of three posts");
        assert_eq!(
            pending[0].roster_id, r1,
            "roster of the waiting post not lost"
        );
        assert_eq!(pending[1].roster_id, r2);
        assert_eq!(pending[1].content, "и тут ждёт".as_bytes());
    }

    /// Clearing the mark does NOT delete the row: the node does not write its own copy of
    /// the roster post, so deleting would erase the only instance of what was written.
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
            "repeated clearing — no-op"
        );
        assert!(s.roster_posts_list_pending(50).unwrap().is_empty());
        let feed = s.roster_posts_list(&rid, 50).unwrap();
        assert_eq!(
            feed.len(),
            1,
            "the row remained — it is the bubble in the feed"
        );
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
        assert_eq!(posts[0].content, b"first", "ASC by wire-ts (oldest-first)");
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
        // The same (roster, source, lxmf_ts) — fan-out over two paths ⇒
        // INSERT OR IGNORE silently no-op (id=0).
        let id2 = s.roster_post_insert(&rid, &src, b"x", 50.0, 200).unwrap();
        assert_eq!(id2, 0, "dedup worked");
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
        assert_eq!(posts.len(), 3, "limit=3 gives the 3 freshest");
        // ASC order after reverse: [p3, p4, p5].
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
            "FK CASCADE removed posts"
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
        assert!(min_crypto::at_rest::is_sealed(&raw), "must be sealed");
        let plain = s.roster_posts_list(&rid, 10).unwrap();
        assert_eq!(plain[0].content, "секрет".as_bytes());
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn policy_and_role_check_constraints_reject_garbage() {
        // CHECK = second-line defence (Rust enum ⇒ valid). A direct write of "garbage"
        // must fail at the SQL level.
        let s = Store::open_in_memory().unwrap();
        let owner = ident(0x88);
        let rid = derive_roster_id(&owner, 1);
        let err = s.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'wat', 'owner', 1, 1)",
            params![&rid[..], &owner[..], b"x".as_ref()],
        );
        assert!(err.is_err(), "policy='wat' must fail CHECK");
        let err2 = s.conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'channel', 'god', 1, 1)",
            params![&rid[..], &owner[..], b"x".as_ref()],
        );
        assert!(err2.is_err(), "my_role='god' must fail CHECK");
    }
}
