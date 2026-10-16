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
    /// Sender-set LXMF timestamp, seconds; with `roster_id`, `source_hash`
    /// and `rel_from` it is the dedup key of received posts.
    pub lxmf_timestamp_f64: f64,
    /// Unix milliseconds the post was stored on this device.
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: non-`None` ⇒ the post was written
    /// while transports were off and has not yet gone out to the network. The value is
    /// the id of the waiting row itself, by which the startup drain clears the
    /// mark. `None` ⇒ an ordinary post (received from the author, or already
    /// sent out).
    pub pending_send_id: Option<String>,
    /// TASK-383: the author of a post the owner relayed, its 32 B Ed25519
    /// key as the copy names it; empty for a post the owner wrote.
    pub rel_from: Vec<u8>,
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
            let plain = open_with(dek_ref, cells::ROSTER_NAME, &sealed)?;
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
        let plain = open_with(dek_ref, cells::ROSTER_NAME, &sealed)?;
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
    /// `INSERT OR IGNORE` via `UNIQUE(roster_id, source_hash, lxmf_ts,
    /// rel_from)` — a duplicate (fan-out over two paths, a second relay of one
    /// post) is a silent no-op. `rel_from` is the relayed author's key, empty
    /// for the owner's own post (TASK-383). `content` is sealed under the
    /// device DEK if there is one. Returns the row id (0 when ignored).
    pub fn roster_post_insert(
        &self,
        roster_id: &[u8; 16],
        source_hash: &[u8; ADDRESS_LEN],
        rel_from: &[u8],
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
             (roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, rel_from) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &roster_id[..],
                &source_hash[..],
                &sealed,
                lxmf_timestamp_f64,
                received_at_ms,
                rel_from,
            ],
        )?;
        if changes == 0 {
            return Ok(0);
        }
        Ok(self.conn.last_insert_rowid())
    }

    /// Load the last N posts of a roster (oldest-first for the UI feed:
    /// the limit applies to the latest received, then reversed). TASK-383:
    /// the order is arrival on this device, as the live feed shows it; a
    /// relayed post carries its author's clock, not this one.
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
                    pending_send_id, rel_from \
             FROM roster_posts WHERE roster_id = ?1 \
             ORDER BY received_at_ms DESC, id DESC LIMIT ?2",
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
                    pending_send_id, rel_from \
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
                let rel_from: Vec<u8> = r.get(7)?;
                Ok((id, rid, sh, sealed, ts, ra, pending, rel_from))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, rid, sh, sealed, ts, ra, pending, rel_from) in rows {
            let plain = open_with(dek_ref, cells::ROSTER_POST_CONTENT, &sealed)?;
            out.push(RosterPostRow {
                id,
                roster_id: bytes_to_roster_id(&rid)?,
                source_hash: bytes_to_address(&sh)?,
                content: plain,
                lxmf_timestamp_f64: ts,
                received_at_ms: ra,
                pending_send_id: pending,
                rel_from,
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
mod tests;
