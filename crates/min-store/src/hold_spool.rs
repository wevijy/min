// SPDX-License-Identifier: Apache-2.0
//! `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: a durable mirror of the held
//! queues (migration 0027).
//!
//! Two node queues hold what cannot be sent or decoded yet:
//!
//! * **outbound** (`blocked_sends`): the peer is known from a slim card, but
//!   there is no PQ bundle, and `min_crypto::pair_envelope::seal` salts HKDF with the real hash
//!   of the recipient ⇒ the peer cannot physically open what is sent now;
//! * **inbound** (`HeldInbound`): the sender cannot be verified, its
//!   `lxmf_source_hash` is derived from a full identity that we do not have yet.
//!
//! Both lived only in RAM, and a restart dropped them without passing through any
//! loss counter. This is storage only; the expiry times, ceilings and
//! processing order stay in `min-node`, where they are already covered by tests. This
//! is a MIRROR, not a replacement: the working set is still in RAM.
//!
//! Bodies are sealed with `seal_col`: outbound holds group messages and
//! invitations, inbound holds decrypted LXMF. On a locked Store both writes and
//! reads honestly return `Err(Locked)` instead of storing plaintext.
//! TASK-542: an outbound row may instead hold the wire sealed by the node to
//! its own identity (`sealed_to_self`, migration 0062), which a locked store
//! writes and reads as an opaque blob; the store never opens it. TASK-552:
//! so may an inbound row (migration 0073).
//!
//! Order is restored by `id`, not by time: two sends in the same
//! millisecond must keep their order: a Welcome must be processed
//! before the message that it opens.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{cells, Result, Store};

/// Held items of one peer: the address, the queue in insertion order, and the mark of
/// the FIRST entry by wall clock.
///
/// The mark is returned together with the queue, not for reporting: the expiry of both
/// queues is measured from an `Instant`, which does not exist after a restart.
/// Without it, a restored queue would get its full expiry again
/// (`HeldInbound`), or would not get it at all (`blocked_sends`, where the TTL
/// lives in a separate map of marks); that is, "survived a restart" would become
/// indistinguishable from "lives forever if the node restarts more often than the TTL".
///
/// The mark of the FIRST entry is taken for the same reason `HeldInbound::since` takes it:
/// otherwise a stream from one sender would extend its own slot;
/// it would keep renewing itself.
#[derive(Debug, Clone)]
pub struct SpooledQueue {
    pub peer: [u8; ADDRESS_LEN],
    pub wires: Vec<Vec<u8>>,
    pub since_ms: i64,
}

/// Collect the queues from a flat sample, preserving the `id` order.
///
/// Grouping is done in Rust, not with `GROUP BY` in SQL: an aggregate would concatenate the
/// BLOBs, but we need separate entries, and the order within a peer is part of the contract.
fn group_rows(rows: Vec<([u8; ADDRESS_LEN], Vec<u8>, i64)>) -> Vec<SpooledQueue> {
    let mut out: Vec<SpooledQueue> = Vec::new();
    for (peer, wire, ts) in rows {
        match out.iter_mut().find(|q| q.peer == peer) {
            Some(q) => q.wires.push(wire),
            None => out.push(SpooledQueue {
                peer,
                wires: vec![wire],
                since_ms: ts,
            }),
        }
    }
    out
}

/// TASK-542: one mirror row as a reseal reads it: `(id, peer, stored
/// wire)`.
type MirrorRow = (i64, [u8; ADDRESS_LEN], Vec<u8>);

/// Read `[u8; ADDRESS_LEN]` from a BLOB column.
///
/// A row of the wrong width is SKIPPED, not fatal: the spool is a mirror, and a broken
/// entry must not stop the node from starting. The type, not an SQL literal, holds the
/// width; see the header of `0027_hold_spools.sql`.
fn addr_from_blob(blob: Vec<u8>) -> Option<[u8; ADDRESS_LEN]> {
    <[u8; ADDRESS_LEN]>::try_from(blob.as_slice()).ok()
}

/// TASK-552: one of the two mirrors — its table, the column naming the
/// peer, the column of the mark, and the cell its DEK rows are sealed in.
/// Both carry `sealed_to_self` (migrations 0062 and 0073) and are handled
/// by the same code, so the two cannot drift apart.
#[derive(Clone, Copy)]
struct Mirror {
    table: &'static str,
    peer: &'static str,
    mark: &'static str,
    cell: cells::Cell,
}

const SENDS: Mirror = Mirror {
    table: "blocked_sends_spool",
    peer: "dest_hash",
    mark: "queued_at",
    cell: cells::BLOCKED_SEND_WIRE,
};

const INBOUND: Mirror = Mirror {
    table: "held_inbound_spool",
    peer: "sender",
    mark: "held_at",
    cell: cells::HELD_INBOUND_WIRE,
};

impl Store {
    /// Record an outbound send held until `dest_hash` is bound.
    pub fn blocked_send_push(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        wire: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.mirror_push(SENDS, dest_hash, wire, now_ms)
    }

    /// TASK-542: record a held send whose wire the node sealed to its own
    /// identity, because the store is locked and has no DEK. `sealed` is
    /// opaque to the store and written without the DEK, so it works locked.
    pub fn blocked_send_push_sealed_to_self(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        sealed: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.mirror_push_sealed_to_self(SENDS, dest_hash, sealed, now_ms)
    }

    /// All held outbound items, grouped by peer, for a mirror with no row
    /// sealed to the identity (see [`Store::blocked_send_load_all_with`]).
    pub fn blocked_send_load_all(&self) -> Result<Vec<SpooledQueue>> {
        self.blocked_send_load_all_with(|_, _| None)
    }

    /// All held outbound items, grouped by peer. Used when the loop starts up.
    ///
    /// TASK-542: a row sealed to the node's identity is opened by
    /// `open_self(peer, sealed)`; a DEK row by the store. A locked store
    /// opens no DEK row, so a peer that has one is left out whole and its
    /// rows stay for an unlocked start: half a queue in memory would be
    /// released out of order.
    pub fn blocked_send_load_all_with(
        &self,
        open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<SpooledQueue>> {
        self.mirror_load_all_with(SENDS, open_self)
    }

    /// TASK-542: at the lock, while the DEK still opens them, reseal each
    /// DEK row to the node's identity with `seal_self(peer, wire)`, in
    /// place: its `id` (the order) and its mark stay. A row `seal_self`
    /// refuses stays as it was. Returns the number resealed.
    pub fn blocked_send_seal_to_self(
        &self,
        seal_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        self.mirror_seal_to_self(SENDS, seal_self)
    }

    /// TASK-542: where the store is unlocked, reseal each row sealed to the
    /// identity under the DEK, in place; `open_self(peer, sealed)` opens it.
    /// A row that does not open stays as it was. Returns the number resealed.
    pub fn blocked_send_seal_under_dek(
        &self,
        open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        self.mirror_seal_under_dek(SENDS, open_self)
    }

    /// Clear a peer's queue: on release, on expiry, and on path loss.
    /// Returns the number of deleted rows.
    ///
    /// TASK-552: a locked store clears only the rows sealed to the identity.
    /// Its DEK rows are the ones a locked start could not open, so they are
    /// not in the queue being cleared: deleting them lost sends no one had
    /// sent. They stay for the unlock, which takes them up.
    pub fn blocked_send_clear_peer(&self, dest_hash: &[u8; ADDRESS_LEN]) -> Result<usize> {
        self.mirror_clear_peer(SENDS, dest_hash)
    }

    /// Keep the FIRST `keep` entries by `id` in the peer's mirror, remove the rest.
    ///
    /// It is needed exactly at start-up: a queue from the mirror may not fit under the ceiling,
    /// and then its beginning is loaded into RAM. The queue cannot be removed as a whole: the
    /// survivors are NOT written back, and durability would be lost for exactly the queues the
    /// mirror exists for. Re-appending the survivors is not allowed either: `*_push` sets the mark
    /// to `now_ms`, which resets the age, so a truncated queue would get its full expiry again:
    /// the very outcome that the mark carry-over was designed against.
    ///
    /// `keep = 0` removes everything; this is the regular case "the peer did not fit by
    /// recipient count", not a degenerate one.
    pub fn blocked_send_trim_peer(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        keep: usize,
    ) -> Result<usize> {
        self.mirror_trim_peer(SENDS, dest_hash, keep)
    }

    /// How many held outbound items there are in total. For observability and tests.
    pub fn blocked_send_count(&self) -> Result<u64> {
        self.mirror_count(SENDS)
    }

    /// Record an inbound item held until `sender` is bound.
    pub fn held_inbound_push(
        &self,
        sender: &[u8; ADDRESS_LEN],
        wire: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.mirror_push(INBOUND, sender, wire, now_ms)
    }

    /// TASK-552: [`Store::blocked_send_push_sealed_to_self`] for the inbound
    /// mirror: a locked store writes the item the node sealed to itself.
    pub fn held_inbound_push_sealed_to_self(
        &self,
        sender: &[u8; ADDRESS_LEN],
        sealed: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.mirror_push_sealed_to_self(INBOUND, sender, sealed, now_ms)
    }

    /// All held inbound items, grouped by sender, for a mirror with no row
    /// sealed to the identity.
    pub fn held_inbound_load_all(&self) -> Result<Vec<SpooledQueue>> {
        self.held_inbound_load_all_with(|_, _| None)
    }

    /// TASK-552: [`Store::blocked_send_load_all_with`] for the inbound mirror.
    pub fn held_inbound_load_all_with(
        &self,
        open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<SpooledQueue>> {
        self.mirror_load_all_with(INBOUND, open_self)
    }

    /// TASK-552: [`Store::blocked_send_seal_to_self`] for the inbound mirror.
    pub fn held_inbound_seal_to_self(
        &self,
        seal_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        self.mirror_seal_to_self(INBOUND, seal_self)
    }

    /// TASK-552: [`Store::blocked_send_seal_under_dek`] for the inbound mirror.
    pub fn held_inbound_seal_under_dek(
        &self,
        open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        self.mirror_seal_under_dek(INBOUND, open_self)
    }

    /// Clear a held inbound item from a sender: on processing and on expiry.
    /// TASK-552: a locked store keeps the DEK rows, as
    /// [`Store::blocked_send_clear_peer`] does.
    pub fn held_inbound_clear_sender(&self, sender: &[u8; ADDRESS_LEN]) -> Result<usize> {
        self.mirror_clear_peer(INBOUND, sender)
    }

    /// Same for the inbound queue: see [`Store::blocked_send_trim_peer`].
    ///
    /// What survives in the inbound queue is also a PREFIX: `HeldInbound::restore` stops
    /// at the first entry that does not fit instead of skipping it. Otherwise the kept
    /// set would be a subset rather than a prefix, and deleting by `id` would have
    /// nothing left to delete.
    pub fn held_inbound_trim_sender(
        &self,
        sender: &[u8; ADDRESS_LEN],
        keep: usize,
    ) -> Result<usize> {
        self.mirror_trim_peer(INBOUND, sender, keep)
    }

    /// How many held inbound items there are in total.
    pub fn held_inbound_count(&self) -> Result<u64> {
        self.mirror_count(INBOUND)
    }

    fn mirror_push(
        &self,
        m: Mirror,
        peer: &[u8; ADDRESS_LEN],
        wire: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        let sealed = self.seal_col(m.cell, wire)?;
        self.conn.execute(
            &format!(
                "INSERT INTO {} ({}, wire, {}) VALUES (?1, ?2, ?3)",
                m.table, m.peer, m.mark
            ),
            params![peer.as_slice(), sealed, now_ms],
        )?;
        Ok(())
    }

    fn mirror_push_sealed_to_self(
        &self,
        m: Mirror,
        peer: &[u8; ADDRESS_LEN],
        sealed: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            &format!(
                "INSERT INTO {} ({}, wire, {}, sealed_to_self) VALUES (?1, ?2, ?3, 1)",
                m.table, m.peer, m.mark
            ),
            params![peer.as_slice(), sealed, now_ms],
        )?;
        Ok(())
    }

    fn mirror_load_all_with(
        &self,
        m: Mirror,
        mut open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<SpooledQueue>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {}, wire, {}, sealed_to_self FROM {} ORDER BY id ASC",
            m.peer, m.mark, m.table
        ))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let total = rows.len();
        let rows: Vec<_> = rows
            .into_iter()
            .filter_map(|(addr, sealed, ts, to_self)| {
                Some((addr_from_blob(addr)?, sealed, ts, to_self))
            })
            .collect();
        self.note_unreadable(total - rows.len());
        let locked_out: std::collections::HashSet<[u8; ADDRESS_LEN]> = match self.locked {
            true => rows.iter().filter(|r| !r.3).map(|r| r.0).collect(),
            false => Default::default(),
        };
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|r| !locked_out.contains(&r.0))
            .collect();
        // TASK-303: a row that does not decrypt is skipped ([`Store::keep_readable`]).
        let out = self.keep_readable(rows, |(addr, sealed, ts, to_self)| {
            let wire = match to_self {
                true => open_self(&addr, &sealed).ok_or(crate::StoreError::Decrypt)?,
                false => self.open_col(m.cell, &sealed)?,
            };
            Ok((addr, wire, ts))
        })?;
        Ok(group_rows(out))
    }

    fn mirror_seal_to_self(
        &self,
        m: Mirror,
        mut seal_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        let mut resealed = 0;
        for (id, peer, stored) in self.mirror_rows(m, false)? {
            let wire = self.open_col(m.cell, &stored)?;
            if let Some(sealed) = seal_self(&peer, &wire) {
                resealed += self.mirror_rewrite(m, id, &sealed, true)?;
            }
        }
        Ok(resealed)
    }

    fn mirror_seal_under_dek(
        &self,
        m: Mirror,
        mut open_self: impl FnMut(&[u8; ADDRESS_LEN], &[u8]) -> Option<Vec<u8>>,
    ) -> Result<usize> {
        let mut resealed = 0;
        for (id, peer, stored) in self.mirror_rows(m, true)? {
            if let Some(wire) = open_self(&peer, &stored) {
                let sealed = self.seal_col(m.cell, &wire)?;
                resealed += self.mirror_rewrite(m, id, &sealed, false)?;
            }
        }
        Ok(resealed)
    }

    /// The mirror rows of one seal.
    fn mirror_rows(&self, m: Mirror, to_self: bool) -> Result<Vec<MirrorRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, {}, wire FROM {} WHERE sealed_to_self = ?1 ORDER BY id ASC",
            m.peer, m.table
        ))?;
        let rows = stmt
            .query_map(params![to_self], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, addr, wire)| Some((id, addr_from_blob(addr)?, wire)))
            .collect())
    }

    fn mirror_rewrite(&self, m: Mirror, id: i64, stored: &[u8], to_self: bool) -> Result<usize> {
        Ok(self.conn.execute(
            &format!(
                "UPDATE {} SET wire = ?2, sealed_to_self = ?3 WHERE id = ?1",
                m.table
            ),
            params![id, stored, to_self],
        )?)
    }

    fn mirror_clear_peer(&self, m: Mirror, peer: &[u8; ADDRESS_LEN]) -> Result<usize> {
        let only_sealed_to_self = match self.locked {
            true => " AND sealed_to_self = 1",
            false => "",
        };
        Ok(self.conn.execute(
            &format!(
                "DELETE FROM {} WHERE {} = ?1{only_sealed_to_self}",
                m.table, m.peer
            ),
            params![peer.as_slice()],
        )?)
    }

    fn mirror_trim_peer(&self, m: Mirror, peer: &[u8; ADDRESS_LEN], keep: usize) -> Result<usize> {
        Ok(self.conn.execute(
            &format!(
                "DELETE FROM {t} WHERE {p} = ?1 AND id NOT IN ( \
                 SELECT id FROM {t} WHERE {p} = ?1 ORDER BY id ASC LIMIT ?2)",
                t = m.table,
                p = m.peer
            ),
            params![peer.as_slice(), keep as i64],
        )?)
    }

    fn mirror_count(&self, m: Mirror) -> Result<u64> {
        // COUNT(*) is never negative; rusqlite 0.40 reads no u64 directly.
        let count: i64 =
            self.conn
                .query_row(&format!("SELECT COUNT(*) FROM {}", m.table), [], |r| {
                    r.get(0)
                })?;
        Ok(count as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(":memory:", None).unwrap()
    }

    fn addr(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// The order within a peer is part of the contract: a Welcome must be processed
    /// before the message that it opens. The bodies are deliberately of different length
    /// and different content: identical ones would not distinguish a permutation from
    /// order preservation.
    #[test]
    fn queue_comes_back_in_the_order_it_went_in() {
        let s = store();
        let peer = addr(1);
        for i in 0..4u8 {
            s.blocked_send_push(&peer, &vec![i; (i as usize) + 1], 1_000 + i as i64)
                .unwrap();
        }
        let loaded = s.blocked_send_load_all();
        let loaded = loaded.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded[0].wires,
            vec![vec![0u8; 1], vec![1u8; 2], vec![2u8; 3], vec![3u8; 4]]
        );
        assert_eq!(
            loaded[0].since_ms, 1_000,
            "the mark must be on the FIRST record: otherwise a stream from one peer would extend its own validity period"
        );
    }

    /// Removal is by address. A control peer is required: a `DELETE` without `WHERE` in
    /// a one-peer test would look exactly the same.
    #[test]
    fn clearing_one_peer_leaves_the_other_alone() {
        let s = store();
        s.blocked_send_push(&addr(1), b"a", 1).unwrap();
        s.blocked_send_push(&addr(2), b"b", 2).unwrap();
        assert_eq!(s.blocked_send_clear_peer(&addr(1)).unwrap(), 1);
        let left = s.blocked_send_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].peer, addr(2));
        assert_eq!(s.blocked_send_count().unwrap(), 1);
    }

    /// Two queues, two tables, and this is checked rather than assumed: a single table with
    /// a marker column would give the same API, but removal by peer would hit the other
    /// queue.
    #[test]
    fn the_two_queues_do_not_share_a_table() {
        let s = store();
        let peer = addr(7);
        s.blocked_send_push(&peer, b"out", 1).unwrap();
        s.held_inbound_push(&peer, b"in", 2).unwrap();
        s.blocked_send_clear_peer(&peer).unwrap();
        assert_eq!(s.blocked_send_count().unwrap(), 0);
        assert_eq!(
            s.held_inbound_count().unwrap(),
            1,
            "clearing the outgoing queue removed the incoming one — the queues share a table"
        );
        let held = s.held_inbound_load_all().unwrap();
        assert_eq!(held[0].wires, vec![b"in".to_vec()]);
    }

    /// A partial receive at start-up: the beginning of the queue has landed in RAM, and the
    /// mirror must keep exactly it, with the ORIGINAL time marks. We check both: removing the
    /// whole peer would give zero rows, and rewriting the survivors would give fresh marks;
    /// both outcomes would look like success if only the number of rows were checked.
    #[test]
    fn trimming_keeps_the_first_rows_with_their_original_marks() {
        let s = store();
        let peer = addr(5);
        for i in 0..6u8 {
            s.blocked_send_push(&peer, &[i], 100 + i as i64).unwrap();
        }
        assert_eq!(s.blocked_send_trim_peer(&peer, 2).unwrap(), 4);
        let left = s.blocked_send_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].wires, vec![vec![0u8], vec![1u8]]);
        assert_eq!(
            left[0].since_ms, 100,
            "the mark on the surviving record must be ORIGINAL: a fresh one would mean an overwrite, and with it the full validity period again"
        );
    }

    /// TASK-542: the store's half of a held send under the lock. A row sealed to
    /// the identity is written and read locked; a locked store leaves out a
    /// peer with a DEK row whole; the reseals go both ways in place, keeping the
    /// order and the mark. The "seal" here is a byte flip: the store never
    /// opens such a row, the node does.
    #[test]
    fn rows_sealed_to_self_live_through_the_lock() {
        let flip = |_: &[u8; ADDRESS_LEN], b: &[u8]| Some(b.iter().map(|x| !x).collect());
        let mut s = Store::open(":memory:", Some([0x42; 32])).unwrap();
        s.blocked_send_push(&addr(1), b"dek", 10).unwrap();
        s.lock();
        assert!(
            s.blocked_send_push(&addr(2), b"x", 20).is_err(),
            "precondition: locked"
        );
        s.blocked_send_push_sealed_to_self(&addr(2), &[!b'a', !b'b'], 20)
            .unwrap();
        s.blocked_send_push_sealed_to_self(&addr(2), &[!b'c'], 21)
            .unwrap();
        let locked = s.blocked_send_load_all_with(flip).unwrap();
        assert_eq!(
            locked.iter().map(|q| q.peer).collect::<Vec<_>>(),
            vec![addr(2)],
            "locked: the DEK peer stays on disk, the sealed-to-self peer opens"
        );
        assert_eq!(locked[0].wires, vec![b"ab".to_vec(), b"c".to_vec()]);
        assert_eq!(locked[0].since_ms, 20);

        s.unlock([0x42; 32]);
        assert_eq!(s.blocked_send_seal_under_dek(flip).unwrap(), 2);
        let plain = s.blocked_send_load_all().unwrap();
        assert_eq!(
            plain
                .iter()
                .map(|q| (q.peer, q.wires.clone(), q.since_ms))
                .collect::<Vec<_>>(),
            vec![
                (addr(1), vec![b"dek".to_vec()], 10),
                (addr(2), vec![b"ab".to_vec(), b"c".to_vec()], 20)
            ],
            "unlocked: every row under the DEK, order and marks kept"
        );

        assert_eq!(s.blocked_send_seal_to_self(flip).unwrap(), 3);
        s.lock();
        let relocked = s.blocked_send_load_all_with(flip).unwrap();
        assert_eq!(
            relocked
                .iter()
                .map(|q| (q.peer, q.wires.clone()))
                .collect::<Vec<_>>(),
            vec![
                (addr(1), vec![b"dek".to_vec()]),
                (addr(2), vec![b"ab".to_vec(), b"c".to_vec()])
            ],
            "resealed to self at the lock: a locked load opens every row"
        );
    }

    /// `keep = 0` is the regular case "the peer did not fit by recipient count", and the
    /// control peer shows that the removal stayed address-specific.
    #[test]
    fn trimming_to_zero_clears_only_that_peer() {
        let s = store();
        s.blocked_send_push(&addr(1), b"a", 1).unwrap();
        s.blocked_send_push(&addr(1), b"b", 2).unwrap();
        s.held_inbound_push(&addr(1), b"in", 3).unwrap();
        s.blocked_send_push(&addr(2), b"c", 4).unwrap();
        assert_eq!(s.blocked_send_trim_peer(&addr(1), 0).unwrap(), 2);
        assert_eq!(s.blocked_send_count().unwrap(), 1);
        assert_eq!(
            s.held_inbound_count().unwrap(),
            1,
            "truncating the outgoing queue touched the incoming one"
        );
    }

    /// Trimming to a number that is not there anyway removes nothing: start-up calls it only
    /// when `got < want`, but a typo in that condition must not cost a queue.
    #[test]
    fn trimming_above_the_queue_length_is_a_no_op() {
        let s = store();
        let peer = addr(4);
        s.held_inbound_push(&peer, b"x", 1).unwrap();
        s.held_inbound_push(&peer, b"y", 2).unwrap();
        assert_eq!(s.held_inbound_trim_sender(&peer, 8).unwrap(), 0);
        assert_eq!(s.held_inbound_count().unwrap(), 2);
    }

    /// A row of the wrong width is skipped rather than fatal: the mirror must not stop the
    /// node from starting. The type, not an SQL literal, holds the width.
    #[test]
    fn a_row_of_the_wrong_width_is_skipped_not_fatal() {
        let s = store();
        s.blocked_send_push(&addr(3), b"good", 1).unwrap();
        let sealed = s.seal_col(crate::cells::BLOCKED_SEND_WIRE, b"bad").unwrap();
        s.conn
            .execute(
                "INSERT INTO blocked_sends_spool (dest_hash, wire, queued_at) VALUES (?1, ?2, ?3)",
                params![&[9u8; 8][..], sealed, 2],
            )
            .unwrap();
        let loaded = s.blocked_send_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].peer, addr(3));
    }
}
