// SPDX-License-Identifier: Apache-2.0
//! Verified PQ bundles of other nodes (`plans/pq-pair-envelope.md` §3.0,
//! TASK-170 stage 1).
//!
//! The store keeps the raw bytes the caller verified and hands them back;
//! it checks nothing about them. What it enforces is the order of arrival:
//! a bundle learnt second-hand never rolls `valid_until` back, while the
//! owner itself or an identified client push replaces whatever is held.
//! Public keys and signatures only, so the table is not sealed and works on
//! a locked store.

use min_identity::{ADDRESS_LEN, CORE_PUBLIC_LEN};
use rusqlite::{params, OptionalExtension};

use crate::propagation::MAILBOX_EPOCH_LEN;
use crate::{Result, Store};

/// A bundle as the caller verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedBundle {
    /// Address of the node the bundle belongs to; the cache key.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The owner's classic public key, X25519 ‖ Ed25519.
    pub core_pub: [u8; CORE_PUBLIC_LEN],
    /// Encoded part A of the bundle, as the caller verified it.
    pub part_a: Vec<u8>,
    /// Encoded part B of the bundle (the offline prekey), as the caller
    /// verified it.
    pub part_b: Vec<u8>,
    /// Unix seconds after which the owner stops vouching for part B's
    /// prekey.
    pub valid_until: u64,
}

/// Who handed the bundle over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleSource {
    /// A cache or a peer not proven to be the owner: only forward.
    Relayed,
    /// The owner, over a Link whose verified peer is the owner.
    Owner,
    /// An identified client pushing its own bundle (propagation role).
    ClientPush,
}

/// What [`Store::bundle_cache_put`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleCachePut {
    /// Inserted or replaced.
    Stored,
    /// A relayed bundle with the held `valid_until`: nothing changed.
    Unchanged,
    /// A relayed bundle older than the held one: refused.
    Rollback,
    /// The table is full of rows that may not be evicted: refused.
    Full,
}

/// TASK-827: what a client remembers of the own bundle a storage node took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnBundlePushed {
    /// The signed prekey (X25519 half) of the bundle the node proved.
    pub spk: [u8; 32],
    /// The node's numbering epoch as the client knew it; `None` until it
    /// hears one.
    pub epoch: Option<[u8; MAILBOX_EPOCH_LEN]>,
}

/// Bounds of one put.
#[derive(Debug, Clone, Copy)]
pub struct BundleCacheLimits {
    /// Rows kept in total.
    pub max_rows: usize,
    /// Rows a client pushed at or after this moment are not evicted.
    pub pushed_after: u64,
}

/// Evict the least recently used unshielded row while the table is at its
/// bound; `false` when nothing may be evicted.
fn bundle_cache_make_room(conn: &rusqlite::Connection, limits: BundleCacheLimits) -> Result<bool> {
    let rows: i64 = conn.query_row("SELECT count(*) FROM pq_bundle_cache", [], |row| row.get(0))?;
    let mut rows = usize::try_from(rows).unwrap_or(usize::MAX);
    while rows >= limits.max_rows {
        let evicted = conn.execute(
            "DELETE FROM pq_bundle_cache WHERE dest_hash = ( \
                 SELECT dest_hash FROM pq_bundle_cache \
                 WHERE pushed_at IS NULL OR pushed_at < ?1 \
                 ORDER BY last_used, dest_hash LIMIT 1)",
            params![to_sql(limits.pushed_after)],
        )?;
        if evicted == 0 {
            return Ok(false);
        }
        rows -= 1;
    }
    Ok(true)
}

fn to_sql(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}

fn from_sql(secs: i64) -> u64 {
    u64::try_from(secs).unwrap_or(0)
}

impl Store {
    /// Store `bundle` from `source` at `now` under `limits`.
    pub fn bundle_cache_put(
        &self,
        bundle: &CachedBundle,
        source: BundleSource,
        now: u64,
        limits: BundleCacheLimits,
    ) -> Result<BundleCachePut> {
        // TASK-303 STORE2-16: room is made and the row stored together; a
        // put that fails after the eviction must not lose the evicted row.
        // Every early return drops `tx`, which rolls back.
        let tx = self.conn.unchecked_transaction()?;
        let held: Option<i64> = tx
            .query_row(
                "SELECT valid_until FROM pq_bundle_cache WHERE dest_hash = ?1",
                params![&bundle.dest_hash[..]],
                |row| row.get(0),
            )
            .optional()?;
        let valid_until = to_sql(bundle.valid_until);
        match held {
            Some(held) if source == BundleSource::Relayed && valid_until < held => {
                return Ok(BundleCachePut::Rollback)
            }
            Some(held) if source == BundleSource::Relayed && valid_until == held => {
                return Ok(BundleCachePut::Unchanged)
            }
            Some(_) => {}
            None => {
                if !bundle_cache_make_room(&tx, limits)? {
                    return Ok(BundleCachePut::Full);
                }
            }
        }
        let pushed_at = (source == BundleSource::ClientPush).then(|| to_sql(now));
        tx.execute(
            "INSERT INTO pq_bundle_cache \
                 (dest_hash, core_pub, part_a, part_b, valid_until, last_used, pushed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (dest_hash) DO UPDATE SET \
                 core_pub = excluded.core_pub, part_a = excluded.part_a, \
                 part_b = excluded.part_b, valid_until = excluded.valid_until, \
                 last_used = max(last_used, excluded.last_used), \
                 pushed_at = coalesce(excluded.pushed_at, pushed_at)",
            params![
                &bundle.dest_hash[..],
                &bundle.core_pub[..],
                bundle.part_a,
                bundle.part_b,
                valid_until,
                to_sql(now),
                pushed_at,
            ],
        )?;
        tx.commit()?;
        Ok(BundleCachePut::Stored)
    }

    /// The bundle held for `dest_hash`, marking it used at `now`.
    pub fn bundle_cache_get(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        now: u64,
    ) -> Result<Option<CachedBundle>> {
        self.bundle_cache_select(dest_hash, now, false)
    }

    /// The bundle a client pushed for `dest_hash` — a row that a relayed
    /// update has since moved forward stays the client's — marking it used
    /// at `now`.
    pub fn bundle_cache_get_pushed(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        now: u64,
    ) -> Result<Option<CachedBundle>> {
        self.bundle_cache_select(dest_hash, now, true)
    }

    fn bundle_cache_select(
        &self,
        dest_hash: &[u8; ADDRESS_LEN],
        now: u64,
        pushed_only: bool,
    ) -> Result<Option<CachedBundle>> {
        let row = self
            .conn
            .query_row(
                "SELECT core_pub, part_a, part_b, valid_until FROM pq_bundle_cache \
                 WHERE dest_hash = ?1 AND (?2 = 0 OR pushed_at IS NOT NULL)",
                params![&dest_hash[..], pushed_only],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((core_pub, part_a, part_b, valid_until)) = row else {
            return Ok(None);
        };
        let Ok(core_pub) = <[u8; CORE_PUBLIC_LEN]>::try_from(core_pub.as_slice()) else {
            // TASK-303 STORE2-10: no writer produces this width. The row is
            // dropped and counted, so the miss is seen and does not repeat.
            self.conn.execute(
                "DELETE FROM pq_bundle_cache WHERE dest_hash = ?1",
                params![&dest_hash[..]],
            )?;
            self.note_unreadable(1);
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE pq_bundle_cache SET last_used = max(last_used, ?2) WHERE dest_hash = ?1",
            params![&dest_hash[..], to_sql(now)],
        )?;
        Ok(Some(CachedBundle {
            dest_hash: *dest_hash,
            core_pub,
            part_a,
            part_b,
            valid_until: from_sql(valid_until),
        }))
    }

    /// Rows held.
    pub fn bundle_cache_len(&self) -> Result<usize> {
        let rows: i64 = self
            .conn
            .query_row("SELECT count(*) FROM pq_bundle_cache", [], |row| row.get(0))?;
        Ok(usize::try_from(rows).unwrap_or(usize::MAX))
    }

    /// TASK-827, client side: what storage node `node` proved it took of
    /// the own bundle; `None` for a node never pushed to, or whose mark was
    /// voided. A row of the wrong width reads as none: the push goes again.
    pub fn own_bundle_pushed(&self, node: &[u8; ADDRESS_LEN]) -> Result<Option<OwnBundlePushed>> {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT spk, epoch FROM own_bundle_pushed WHERE node = ?1",
                params![&node[..]],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(spk, epoch)| {
            Some(OwnBundlePushed {
                spk: spk.as_slice().try_into().ok()?,
                epoch: match epoch {
                    Some(epoch) => Some(epoch.as_slice().try_into().ok()?),
                    None => None,
                },
            })
        }))
    }

    /// TASK-827, client side: remember [`Self::own_bundle_pushed`] of `node`.
    pub fn own_bundle_pushed_set(
        &self,
        node: &[u8; ADDRESS_LEN],
        mark: &OwnBundlePushed,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO own_bundle_pushed (node, spk, epoch) VALUES (?1, ?2, ?3) \
             ON CONFLICT(node) DO UPDATE SET spk = excluded.spk, epoch = excluded.epoch",
            params![
                &node[..],
                &mark.spk[..],
                mark.epoch.as_ref().map(|e| &e[..])
            ],
        )?;
        Ok(())
    }

    /// TASK-827, client side: forget the mark of `node`; `true` when there
    /// was one.
    pub fn own_bundle_pushed_forget(&self, node: &[u8; ADDRESS_LEN]) -> Result<bool> {
        Ok(self.conn.execute(
            "DELETE FROM own_bundle_pushed WHERE node = ?1",
            params![&node[..]],
        )? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const WIDE: BundleCacheLimits = BundleCacheLimits {
        max_rows: 1024,
        pushed_after: 0,
    };

    fn bundle(n: u8, valid_until: u64) -> CachedBundle {
        CachedBundle {
            dest_hash: [n; ADDRESS_LEN],
            core_pub: [n ^ 0x40; CORE_PUBLIC_LEN],
            part_a: vec![n; 3],
            part_b: vec![n, (valid_until & 0xFF) as u8],
            valid_until,
        }
    }

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    /// TASK-827: the pushed mark is per node, a later mark replaces it, and
    /// a forgotten one is gone.
    #[test]
    fn own_bundle_pushed_is_kept_per_node() {
        let s = store();
        let (node, other) = ([0x11; ADDRESS_LEN], [0x22; ADDRESS_LEN]);
        let first = OwnBundlePushed {
            spk: [1; 32],
            epoch: None,
        };
        let second = OwnBundlePushed {
            spk: [2; 32],
            epoch: Some([7; MAILBOX_EPOCH_LEN]),
        };
        assert_eq!(s.own_bundle_pushed(&node).unwrap(), None);
        s.own_bundle_pushed_set(&node, &first).unwrap();
        assert_eq!(s.own_bundle_pushed(&node).unwrap(), Some(first));
        assert_eq!(s.own_bundle_pushed(&other).unwrap(), None);
        s.own_bundle_pushed_set(&node, &second).unwrap();
        assert_eq!(s.own_bundle_pushed(&node).unwrap(), Some(second));
        assert!(s.own_bundle_pushed_forget(&node).unwrap());
        assert!(!s.own_bundle_pushed_forget(&node).unwrap());
        assert_eq!(s.own_bundle_pushed(&node).unwrap(), None);
    }

    fn last_used(store: &Store, n: u8) -> i64 {
        store
            .conn
            .query_row(
                "SELECT last_used FROM pq_bundle_cache WHERE dest_hash = ?1",
                params![&[n; ADDRESS_LEN][..]],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// TASK-303 STORE2-16: eviction and insert are one transaction. A put
    /// that fails after making room keeps the row it evicted; it used to
    /// lose it and store nothing in its place.
    #[test]
    fn a_failed_put_does_not_evict() {
        let store = store();
        let one_row = BundleCacheLimits {
            max_rows: 1,
            pushed_after: 0,
        };
        store
            .bundle_cache_put(&bundle(1, NOW), BundleSource::Relayed, NOW, one_row)
            .unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_insert BEFORE INSERT ON pq_bundle_cache \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .unwrap();

        let put = store.bundle_cache_put(&bundle(2, NOW), BundleSource::Relayed, NOW, one_row);

        assert!(put.is_err(), "the insert is refused: {put:?}");
        assert!(
            store
                .bundle_cache_get(&[1; ADDRESS_LEN], NOW)
                .unwrap()
                .is_some(),
            "the evicted row comes back with the rollback"
        );
    }

    /// TASK-303 STORE2-10: a held bundle whose key is the wrong width is
    /// dropped and counted, and the lookup is a miss. It used to read as a
    /// miss with the row kept and nothing counted.
    #[test]
    fn a_bundle_of_the_wrong_width_is_dropped_and_counted() {
        let store = store();
        store
            .bundle_cache_put(&bundle(1, NOW + 100), BundleSource::Relayed, NOW, WIDE)
            .unwrap();
        store
            .conn
            .execute("UPDATE pq_bundle_cache SET core_pub = x'00'", [])
            .unwrap();
        assert_eq!(
            store.bundle_cache_get(&[1; ADDRESS_LEN], NOW).unwrap(),
            None
        );
        assert_eq!(store.unreadable_rows_skipped(), 1);
        assert_eq!(store.bundle_cache_len().unwrap(), 0);
    }

    #[test]
    fn a_stored_bundle_comes_back_byte_for_byte_and_is_touched() {
        let store = store();
        let held = bundle(1, NOW + 100);
        assert_eq!(
            store
                .bundle_cache_put(&held, BundleSource::Relayed, NOW, WIDE)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert_eq!(
            store.bundle_cache_get(&[1; ADDRESS_LEN], NOW + 7).unwrap(),
            Some(held)
        );
        assert_eq!(last_used(&store, 1), (NOW + 7) as i64);
        assert_eq!(
            store.bundle_cache_get(&[2; ADDRESS_LEN], NOW).unwrap(),
            None
        );
    }

    #[test]
    fn a_relayed_bundle_only_moves_forward() {
        let store = store();
        store
            .bundle_cache_put(&bundle(1, NOW + 100), BundleSource::Relayed, NOW, WIDE)
            .unwrap();
        assert_eq!(
            store
                .bundle_cache_put(&bundle(1, NOW + 99), BundleSource::Relayed, NOW, WIDE)
                .unwrap(),
            BundleCachePut::Rollback
        );
        let mut same = bundle(1, NOW + 100);
        same.part_b = vec![0xEE];
        assert_eq!(
            store
                .bundle_cache_put(&same, BundleSource::Relayed, NOW, WIDE)
                .unwrap(),
            BundleCachePut::Unchanged
        );
        assert_eq!(
            store.bundle_cache_get(&[1; ADDRESS_LEN], NOW).unwrap(),
            Some(bundle(1, NOW + 100)),
            "held bytes kept"
        );
        assert_eq!(
            store
                .bundle_cache_put(&bundle(1, NOW + 101), BundleSource::Relayed, NOW, WIDE)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert_eq!(
            store.bundle_cache_get(&[1; ADDRESS_LEN], NOW).unwrap(),
            Some(bundle(1, NOW + 101))
        );
    }

    #[test]
    fn the_owner_and_a_client_push_replace_even_an_older_valid_until() {
        let store = store();
        for source in [BundleSource::Owner, BundleSource::ClientPush] {
            store
                .bundle_cache_put(&bundle(1, NOW + 1_000), BundleSource::Relayed, NOW, WIDE)
                .unwrap();
            assert_eq!(
                store
                    .bundle_cache_put(&bundle(1, NOW + 10), source, NOW, WIDE)
                    .unwrap(),
                BundleCachePut::Stored,
                "{source:?}"
            );
            assert_eq!(
                store.bundle_cache_get(&[1; ADDRESS_LEN], NOW).unwrap(),
                Some(bundle(1, NOW + 10)),
                "{source:?}"
            );
        }
    }

    #[test]
    fn a_full_table_evicts_the_least_recently_used_row() {
        let store = store();
        let limits = BundleCacheLimits {
            max_rows: 3,
            pushed_after: 0,
        };
        for n in 1..=3 {
            store
                .bundle_cache_put(&bundle(n, NOW), BundleSource::Relayed, NOW, limits)
                .unwrap();
        }
        store.bundle_cache_get(&[1; ADDRESS_LEN], NOW + 5).unwrap();
        store.bundle_cache_get(&[3; ADDRESS_LEN], NOW + 5).unwrap();
        // Replacing a held row needs no room.
        assert_eq!(
            store
                .bundle_cache_put(&bundle(3, NOW + 1), BundleSource::Relayed, NOW + 6, limits)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert_eq!(store.bundle_cache_len().unwrap(), 3);
        assert_eq!(
            store
                .bundle_cache_put(&bundle(4, NOW), BundleSource::Relayed, NOW + 6, limits)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert_eq!(store.bundle_cache_len().unwrap(), 3);
        assert_eq!(
            store.bundle_cache_get(&[2; ADDRESS_LEN], NOW).unwrap(),
            None
        );
        assert!(store
            .bundle_cache_get(&[1; ADDRESS_LEN], NOW)
            .unwrap()
            .is_some());
    }

    #[test]
    fn recently_pushed_rows_are_not_evicted() {
        let store = store();
        let limits = BundleCacheLimits {
            max_rows: 2,
            pushed_after: NOW - 10,
        };
        for n in 1..=2 {
            store
                .bundle_cache_put(&bundle(n, NOW), BundleSource::ClientPush, NOW, limits)
                .unwrap();
        }
        // A relayed update keeps the push mark.
        store
            .bundle_cache_put(&bundle(1, NOW + 1), BundleSource::Relayed, NOW + 1, limits)
            .unwrap();
        assert_eq!(
            store
                .bundle_cache_put(&bundle(3, NOW), BundleSource::ClientPush, NOW + 1, limits)
                .unwrap(),
            BundleCachePut::Full
        );
        assert_eq!(store.bundle_cache_len().unwrap(), 2);
        let later = BundleCacheLimits {
            max_rows: 2,
            pushed_after: NOW + 1,
        };
        assert_eq!(
            store
                .bundle_cache_put(&bundle(3, NOW), BundleSource::ClientPush, NOW + 2, later)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert_eq!(store.bundle_cache_len().unwrap(), 2);
    }

    #[test]
    fn only_a_pushed_row_is_a_clients_bundle() {
        let store = store();
        store
            .bundle_cache_put(&bundle(1, NOW), BundleSource::Relayed, NOW, WIDE)
            .unwrap();
        store
            .bundle_cache_put(&bundle(2, NOW), BundleSource::ClientPush, NOW, WIDE)
            .unwrap();
        assert_eq!(
            store
                .bundle_cache_get_pushed(&[1; ADDRESS_LEN], NOW)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .bundle_cache_get_pushed(&[2; ADDRESS_LEN], NOW + 3)
                .unwrap(),
            Some(bundle(2, NOW))
        );
        assert_eq!(last_used(&store, 2), (NOW + 3) as i64);
        // A relayed update of a pushed row keeps it the client's.
        store
            .bundle_cache_put(&bundle(2, NOW + 1), BundleSource::Relayed, NOW, WIDE)
            .unwrap();
        assert_eq!(
            store
                .bundle_cache_get_pushed(&[2; ADDRESS_LEN], NOW)
                .unwrap(),
            Some(bundle(2, NOW + 1))
        );
    }

    #[test]
    fn a_locked_store_still_caches_public_bundles() {
        let mut store = store();
        store.lock();
        assert_eq!(
            store
                .bundle_cache_put(&bundle(1, NOW), BundleSource::Relayed, NOW, WIDE)
                .unwrap(),
            BundleCachePut::Stored
        );
        assert!(store
            .bundle_cache_get(&[1; ADDRESS_LEN], NOW)
            .unwrap()
            .is_some());
    }
}
