// SPDX-License-Identifier: Apache-2.0
//! TASK-836: the service messages owed to peers, and the ones seen from
//! peers (migration 0080).
//!
//! Storage only. Which kinds exist, how a row's body is sealed and its tags
//! keyed, and when the rows go, live in `min-node`; the store keeps the
//! rows, replaces a slot's older row and holds the ceilings.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store};

/// One owed service message, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedRow {
    /// The row. A replaced slot gets a new one.
    pub id: i64,
    /// The sealed body.
    pub body: Vec<u8>,
    /// Where the row is on its ladder ([`OwedLadder`]).
    pub ladder: OwedLadder,
    /// When the row was owed, unix ms.
    pub owed_at_ms: i64,
    /// Whether the storage node answered for the row's envelope: accepted
    /// it, or refused it, which a repeat would be too.
    pub on_node: bool,
}

/// A row's retry ladder, without its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwedLadder {
    /// Attempts so far.
    pub tries: u32,
    /// Whether an attempt ever left on the wire.
    pub sent: bool,
    /// When the next attempt may go, unix ms.
    pub next_at_ms: i64,
}

/// A row to owe ([`Store::owed_service_put`]).
#[derive(Debug, Clone, Copy)]
pub struct OwedPutArgs<'a> {
    /// The peer it is owed to.
    pub peer: &'a [u8; ADDRESS_LEN],
    /// The replacement key: a row of the same peer and slot tag goes.
    pub slot_tag: &'a [u8],
    /// The peer and kind, for the kind's own ceiling.
    pub group_tag: &'a [u8],
    /// The sealed body.
    pub body: &'a [u8],
    /// When the row is given up, unix ms.
    pub expires_at_ms: i64,
    /// When the row is owed, unix ms.
    pub owed_at_ms: i64,
    /// `Some` for a kind that grows: the most rows its group and all such
    /// rows may hold. `None` for a state kind: one slot.
    pub counted: Option<Counted>,
}

/// The ceilings of a kind that grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// Rows its group (peer and kind) may hold; the oldest gives way.
    pub per_group: usize,
    /// Rows of growing kinds all peers together may hold.
    pub total: usize,
}

/// What [`Store::owed_service_put`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwedPut {
    /// Stored as this row.
    Stored(i64),
    /// Stored as this row; the oldest row of its group gave way.
    EvictedOldest(i64),
    /// Not stored: the growing kinds are at their total and the peer holds
    /// none, so taking one would mean taking another peer's (QUEUE-3).
    RefusedFull,
}

impl OwedPut {
    /// The row, when one was stored.
    pub fn id(self) -> Option<i64> {
        match self {
            Self::Stored(id) | Self::EvictedOldest(id) => Some(id),
            Self::RefusedFull => None,
        }
    }
}

impl Store {
    /// TASK-836: owe a service message. A row of the same peer and slot tag
    /// is replaced: deleted, and the new one gets a new id, so the proof of
    /// the older packet does not take the newer row. A growing kind keeps
    /// within its group's ceiling by dropping the group's oldest row, and a
    /// peer with no growing row is refused at the total.
    pub fn owed_service_put(&mut self, a: OwedPutArgs<'_>) -> Result<OwedPut> {
        let tx = self.conn.transaction()?;
        let replaced = tx.execute(
            "DELETE FROM owed_service WHERE peer = ?1 AND slot_tag = ?2",
            params![&a.peer[..], a.slot_tag],
        )? > 0;
        let mut evicted = false;
        if let (Some(c), false) = (a.counted, replaced) {
            let held: i64 = tx.query_row(
                "SELECT COUNT(*) FROM owed_service WHERE group_tag = ?1",
                params![a.group_tag],
                |r| r.get(0),
            )?;
            if held >= c.per_group as i64 {
                tx.execute(
                    "DELETE FROM owed_service WHERE id IN ( \
                     SELECT id FROM owed_service WHERE group_tag = ?1 ORDER BY id LIMIT ?2)",
                    params![a.group_tag, held - c.per_group as i64 + 1],
                )?;
                evicted = true;
            } else {
                let (total, mine): (i64, i64) = tx.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(peer = ?1), 0) FROM owed_service \
                     WHERE counted = 1",
                    params![&a.peer[..]],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                if mine == 0 && total >= c.total as i64 {
                    return Ok(OwedPut::RefusedFull);
                }
            }
        }
        tx.execute(
            "INSERT INTO owed_service \
             (peer, slot_tag, group_tag, body, counted, expires_at_ms, owed_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &a.peer[..],
                a.slot_tag,
                a.group_tag,
                a.body,
                a.counted.is_some(),
                a.expires_at_ms,
                a.owed_at_ms
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(if evicted {
            OwedPut::EvictedOldest(id)
        } else {
            OwedPut::Stored(id)
        })
    }

    /// TASK-836: the rows owed to `peer`, oldest first.
    pub fn owed_service_for(&self, peer: &[u8; ADDRESS_LEN]) -> Result<Vec<OwedRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, body, tries, sent, next_at_ms, owed_at_ms, on_node FROM owed_service \
             WHERE peer = ?1 ORDER BY id",
        )?;
        let rows = stmt
            .query_map(params![&peer[..]], |r| {
                Ok(OwedRow {
                    id: r.get(0)?,
                    body: r.get(1)?,
                    ladder: OwedLadder {
                        tries: r.get(2)?,
                        sent: r.get(3)?,
                        next_at_ms: r.get(4)?,
                    },
                    owed_at_ms: r.get(5)?,
                    on_node: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// TASK-836: the ladders of the rows owed to `peer`, oldest first, by
    /// id; no body, so nothing is unsealed to decide whether any is due.
    pub fn owed_service_ladders(&self, peer: &[u8; ADDRESS_LEN]) -> Result<Vec<(i64, OwedLadder)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, tries, sent, next_at_ms FROM owed_service WHERE peer = ?1 ORDER BY id",
        )?;
        let rows = stmt
            .query_map(params![&peer[..]], |r| {
                Ok((
                    r.get(0)?,
                    OwedLadder {
                        tries: r.get(1)?,
                        sent: r.get(2)?,
                        next_at_ms: r.get(3)?,
                    },
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// TASK-836: row `id` is now at `ladder`.
    pub fn owed_service_set_ladder(&self, id: i64, ladder: OwedLadder) -> Result<()> {
        self.conn.execute(
            "UPDATE owed_service SET tries = ?2, sent = ?3, next_at_ms = ?4 WHERE id = ?1",
            params![id, ladder.tries, ladder.sent, ladder.next_at_ms],
        )?;
        Ok(())
    }

    /// TASK-836, CB-9: the storage node answered for row `id`'s envelope
    /// (accepted or refused it); it is not uploaded again. `false` when the
    /// row is gone.
    pub fn owed_service_set_on_node(&self, id: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE owed_service SET on_node = 1 WHERE id = ?1",
            params![id],
        )? > 0)
    }

    /// TASK-836, CB-9: the rows owed to `peer` since `owed_by_ms` or before
    /// and not on the storage node, oldest first; bodies included, so only
    /// the rows the node leg takes are read whole.
    pub fn owed_service_for_node(
        &self,
        peer: &[u8; ADDRESS_LEN],
        owed_by_ms: i64,
    ) -> Result<Vec<OwedRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, body, tries, sent, next_at_ms, owed_at_ms, on_node FROM owed_service \
             WHERE peer = ?1 AND on_node = 0 AND owed_at_ms <= ?2 ORDER BY id",
        )?;
        let rows = stmt
            .query_map(params![&peer[..], owed_by_ms], |r| {
                Ok(OwedRow {
                    id: r.get(0)?,
                    body: r.get(1)?,
                    ladder: OwedLadder {
                        tries: r.get(2)?,
                        sent: r.get(3)?,
                        next_at_ms: r.get(4)?,
                    },
                    owed_at_ms: r.get(5)?,
                    on_node: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// TASK-836, CB-9: whether row `id` is on the storage node; `None` when
    /// the row is gone.
    pub fn owed_service_on_node(&self, id: i64) -> Result<Option<bool>> {
        Ok(self
            .conn
            .query_row(
                "SELECT on_node FROM owed_service WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// TASK-836: the peers owed anything, sorted.
    pub fn owed_service_peers(&self) -> Result<Vec<[u8; ADDRESS_LEN]>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT peer FROM owed_service ORDER BY peer")?;
        let peers = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(peers
            .into_iter()
            .filter_map(|p| p.as_slice().try_into().ok())
            .collect())
    }

    /// TASK-836: forget row `id`: its packet was proved, or it cannot go.
    pub fn owed_service_delete(&self, id: i64) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM owed_service WHERE id = ?1", params![id])?
            > 0)
    }

    /// TASK-836: forget all that is owed to `peer` (deleted or blocked).
    pub fn owed_service_clear(&self, peer: &[u8; ADDRESS_LEN]) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM owed_service WHERE peer = ?1",
            params![&peer[..]],
        )?)
    }

    /// TASK-836: forget the rows expired by `now_ms`; the number.
    pub fn owed_service_expire(&self, now_ms: i64) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM owed_service WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?)
    }

    /// TASK-836, the receiver's side: record `tag` in `bucket`, keeping the
    /// bucket's latest `keep`. `false` when `tag` was there already: the
    /// message is a repeat.
    pub fn service_seen_insert(&self, bucket: &[u8], tag: &[u8], keep: usize) -> Result<bool> {
        let new = self.conn.execute(
            "INSERT OR IGNORE INTO service_seen (bucket, tag) VALUES (?1, ?2)",
            params![bucket, tag],
        )? > 0;
        if new {
            self.conn.execute(
                "DELETE FROM service_seen WHERE bucket = ?1 AND id NOT IN ( \
                 SELECT id FROM service_seen WHERE bucket = ?1 ORDER BY id DESC LIMIT ?2)",
                params![bucket, keep as i64],
            )?;
        }
        Ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: [u8; ADDRESS_LEN] = [1; ADDRESS_LEN];
    const Q: [u8; ADDRESS_LEN] = [2; ADDRESS_LEN];
    const R: [u8; ADDRESS_LEN] = [3; ADDRESS_LEN];

    fn counted(per_group: usize, total: usize) -> Option<Counted> {
        Some(Counted { per_group, total })
    }

    fn put(
        s: &mut Store,
        peer: &[u8; ADDRESS_LEN],
        slot: &[u8],
        group: &[u8],
        body: &[u8],
        c: Option<Counted>,
    ) -> OwedPut {
        s.owed_service_put(OwedPutArgs {
            peer,
            slot_tag: slot,
            group_tag: group,
            body,
            expires_at_ms: if c.is_some() { 1_000 } else { 9_000 },
            owed_at_ms: 500,
            counted: c,
        })
        .unwrap()
    }

    fn bodies(s: &Store, peer: &[u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
        s.owed_service_for(peer)
            .unwrap()
            .into_iter()
            .map(|r| r.body)
            .collect()
    }

    #[test]
    fn a_row_keeps_when_it_was_owed_and_whether_the_node_took_it() {
        let mut s = Store::open_in_memory().unwrap();
        let id = put(&mut s, &P, b"policy", b"gp", b"a", None).id().unwrap();
        let row = &s.owed_service_for(&P).unwrap()[0];
        assert_eq!((row.owed_at_ms, row.on_node), (500, false));
        assert_eq!(s.owed_service_on_node(id).unwrap(), Some(false));
        assert_eq!(
            s.owed_service_for_node(&P, 499).unwrap().len(),
            0,
            "too new"
        );
        assert_eq!(s.owed_service_for_node(&P, 500).unwrap().len(), 1);
        assert!(s.owed_service_set_on_node(id).unwrap());
        assert!(s.owed_service_for(&P).unwrap()[0].on_node);
        assert_eq!(s.owed_service_on_node(id).unwrap(), Some(true));
        assert!(
            s.owed_service_for_node(&P, 500).unwrap().is_empty(),
            "on the node"
        );
        s.owed_service_delete(id).unwrap();
        assert_eq!(s.owed_service_on_node(id).unwrap(), None);
        assert!(!s.owed_service_set_on_node(id).unwrap(), "the row is gone");
    }

    #[test]
    fn a_slot_keeps_its_latest_under_a_new_id() {
        let mut s = Store::open_in_memory().unwrap();
        let first = put(&mut s, &P, b"policy", b"gp", b"a", None).id().unwrap();
        put(&mut s, &P, b"read", b"gr", b"c", None);
        let second = put(&mut s, &P, b"policy", b"gp", b"b", None).id().unwrap();
        assert_ne!(
            first, second,
            "the proof of the older packet must not take it"
        );
        assert_eq!(bodies(&s, &P), vec![b"c".to_vec(), b"b".to_vec()]);
        assert!(!s.owed_service_delete(first).unwrap());
    }

    #[test]
    fn a_growing_kind_gives_way_within_itself_and_never_a_state_row() {
        let mut s = Store::open_in_memory().unwrap();
        put(&mut s, &P, b"policy", b"gp", b"policy", None);
        for i in 0..3u8 {
            put(&mut s, &P, &[i], b"gx", &[b'r', i], counted(2, 100));
        }
        assert_eq!(
            bodies(&s, &P),
            vec![b"policy".to_vec(), vec![b'r', 1], vec![b'r', 2]],
            "the oldest reaction gave way, the policy did not"
        );
    }

    #[test]
    fn a_new_peer_is_refused_at_the_total_and_state_rows_are_not() {
        let mut s = Store::open_in_memory().unwrap();
        put(&mut s, &P, b"1", b"gp", b"", counted(8, 2));
        put(&mut s, &Q, b"1", b"gq", b"", counted(8, 2));
        assert_eq!(
            put(&mut s, &R, b"1", b"gr", b"", counted(8, 2)),
            OwedPut::RefusedFull
        );
        assert!(matches!(
            put(&mut s, &P, b"2", b"gp", b"", counted(8, 2)),
            OwedPut::Stored(_)
        ));
        assert!(put(&mut s, &R, b"read", b"gs", b"", None).id().is_some());
        assert_eq!(s.owed_service_peers().unwrap(), vec![P, Q, R]);
    }

    #[test]
    fn each_row_expires_at_its_own_time() {
        let mut s = Store::open_in_memory().unwrap();
        put(&mut s, &P, b"policy", b"gp", b"policy", None);
        put(&mut s, &P, b"1", b"gx", b"x", counted(8, 8));
        assert_eq!(s.owed_service_expire(999).unwrap(), 0);
        assert_eq!(s.owed_service_expire(1_000).unwrap(), 1);
        assert_eq!(bodies(&s, &P), vec![b"policy".to_vec()]);
        assert_eq!(s.owed_service_expire(9_000).unwrap(), 1);
        put(&mut s, &P, b"policy", b"gp", b"policy", None);
        assert_eq!(s.owed_service_clear(&P).unwrap(), 1);
        assert!(s.owed_service_peers().unwrap().is_empty());
    }

    #[test]
    fn the_ladder_is_kept_and_a_replaced_slot_starts_afresh() {
        let mut s = Store::open_in_memory().unwrap();
        let id = put(&mut s, &P, b"policy", b"gp", b"a", None).id().unwrap();
        let at = OwedLadder {
            tries: 3,
            sent: true,
            next_at_ms: 77,
        };
        s.owed_service_set_ladder(id, at).unwrap();
        assert_eq!(s.owed_service_ladders(&P).unwrap(), vec![(id, at)]);
        assert_eq!(s.owed_service_for(&P).unwrap()[0].ladder, at);
        let id2 = put(&mut s, &P, b"policy", b"gp", b"b", None).id().unwrap();
        assert_eq!(
            s.owed_service_ladders(&P).unwrap(),
            vec![(id2, OwedLadder::default())]
        );
    }

    #[test]
    fn a_seen_tag_is_a_repeat_whatever_the_order() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.service_seen_insert(b"b", b"t2", 2).unwrap());
        assert!(s.service_seen_insert(b"b", b"t1", 2).unwrap(), "older, new");
        assert!(!s.service_seen_insert(b"b", b"t2", 2).unwrap());
        assert!(s.service_seen_insert(b"b", b"t3", 2).unwrap());
        assert!(
            s.service_seen_insert(b"b", b"t2", 2).unwrap(),
            "past the bucket's keep, forgotten"
        );
    }
}
