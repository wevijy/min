// SPDX-License-Identifier: Apache-2.0
//! Disk-backed snapshot for `PathTable` (G16 from gap-analysis).
//!
//! On startup: load the whole snapshot into the in-RAM `PathTable`.
//! Periodically (or on announce receipt): upsert of a single record.
//! TTL GC is done in RAM by `PathTable::gc`; on disk the next snapshot rewrites it.

use min_identity::{ADDRESS_LEN, CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

/// One persisted path-table record: a destination this node heard of, with
/// the identity and route it was last heard with.
#[derive(Debug, Clone)]
pub struct KnownDest {
    /// Address of the destination; one row per destination.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The peer's public identity in persist form: [`HYBRID_PUBLIC_LEN`]
    /// bytes if the PQ key was received, or [`CORE_PUBLIC_LEN`] (core-only) if
    /// not yet. Parse only via `PublicIdentity::from_stored_bytes`.
    pub identity_pub: Vec<u8>,
    /// Transport id of the relay the announce arrived through; `None` when it
    /// carried none (heard directly).
    pub next_hop: Option<[u8; ADDRESS_LEN]>,
    /// Hop count of the announce the record was taken from.
    pub hops: u8,
    /// Unix milliseconds the destination was last heard.
    pub last_seen_ms: i64,
    /// PREKEY-ROTATION S2: the peer's current signed offline prekey, as
    /// verified from part B ver=3. `None` — not learnt yet (the lazy pull
    /// fetches it before an offline send).
    pub prekey: Option<PeerPrekey>,
}

/// Width of the X25519 half of a signed prekey.
pub const PREKEY_X25519_LEN: usize = 32;

/// PREKEY-ROTATION S2: a peer's signed offline prekey. Public keys only; the
/// private halves stay on the peer's device. The sender seals an offline
/// envelope to both halves (`seal_offline_envelope`).
#[derive(Clone, PartialEq, Eq)]
pub struct PeerPrekey {
    /// X25519 half of the prekey.
    pub x25519_pub: [u8; PREKEY_X25519_LEN],
    /// ML-KEM-1024 encapsulation key (1568 B; the store does not check width,
    /// `min-ratchet` does when it verifies part B).
    pub mlkem_ek: Vec<u8>,
    /// Unix seconds after which the peer no longer vouches for the key.
    pub valid_until: u64,
}

impl std::fmt::Debug for PeerPrekey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerPrekey")
            .field("x25519_pub", &self.x25519_pub)
            .field("mlkem_ek_len", &self.mlkem_ek.len())
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

/// Rebuild a prekey from its three columns: all unset is no prekey.
///
/// TASK-303 STORE2-12: the upsert writes the three together, an X25519 half
/// of [`PREKEY_X25519_LEN`] and an expiry clamped to `i64::MAX`. Anything
/// else is a damaged row and an error; it used to read as "no prekey", and
/// a negative expiry as 0.
fn prekey_from_columns(
    x25519: Option<Vec<u8>>,
    mlkem_ek: Option<Vec<u8>>,
    valid_until: Option<i64>,
) -> rusqlite::Result<Option<PeerPrekey>> {
    let damaged = |what: String| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, what.into())
    };
    match (x25519, mlkem_ek, valid_until) {
        (None, None, None) => Ok(None),
        (Some(x25519), Some(mlkem_ek), Some(valid_until)) => {
            let len = x25519.len();
            let x25519_pub: [u8; PREKEY_X25519_LEN] = x25519
                .try_into()
                .map_err(|_| damaged(format!("prekey_x25519: {len} bytes")))?;
            let valid_until = u64::try_from(valid_until)
                .map_err(|_| damaged(format!("prekey_valid_until: {valid_until}")))?;
            Ok(Some(PeerPrekey {
                x25519_pub,
                mlkem_ek,
                valid_until,
            }))
        }
        (x25519, mlkem_ek, valid_until) => Err(damaged(format!(
            "prekey columns set: x25519 {}, mlkem {}, valid_until {}",
            x25519.is_some(),
            mlkem_ek.is_some(),
            valid_until.is_some()
        ))),
    }
}

impl KnownDest {
    /// ANNOUNCE-A2: whether the peer's PQ key was received. `false` means a core-only record,
    /// i.e. "path known, PQ bundle not yet fetched" (A3/A4).
    pub fn is_pq_bound(&self) -> bool {
        self.identity_pub.len() == HYBRID_PUBLIC_LEN
    }
}

impl Store {
    /// Upsert one record by `dest_hash`.
    ///
    /// ANNOUNCE-A2: the semantics depend on whether `entry` carries a PQ key.
    ///
    /// - **hybrid** (`is_pq_bound`) — full row replacement. Such a record is
    ///   verifiable against the address (S8c: `dest_hash` commits to the ML-DSA pub),
    ///   so it may overwrite everything, including the prekey.
    /// - **core-only** — ONLY path fields are updated (`next_hop`, `hops`,
    ///   `last_seen_ms`); the existing row's `identity_pub` and `prekey`
    ///   stay untouched.
    ///
    /// The second rule is not an optimization but a working condition of slim-
    /// announce (A5): after slimming, EVERY announce becomes partial, and
    /// `INSERT OR REPLACE` would wipe the 6.9 KB PQ bundle obtained by A3 on every
    /// announce receipt, so the bundle would be re-requested forever. Side effect: core-only
    /// announce cannot overwrite a peer's known keys: a slim announce cannot be
    /// recomputed into an address, so it cannot be trusted to replace keys
    /// (TOFU stays with the first verifiable record, cf. SEC-15).
    pub fn known_dest_upsert(&self, entry: &KnownDest) -> Result<()> {
        let len = entry.identity_pub.len();
        if len != CORE_PUBLIC_LEN && len != HYBRID_PUBLIC_LEN {
            return Err(StoreError::InvalidIdentityPub { got: len });
        }
        let next_hop: Option<&[u8]> = entry.next_hop.as_ref().map(|h| &h[..]);
        let prekey = entry.prekey.as_ref();
        let prekey_x25519: Option<&[u8]> = prekey.map(|p| &p.x25519_pub[..]);
        let prekey_ek: Option<&[u8]> = prekey.map(|p| &p.mlkem_ek[..]);
        // SQLite INTEGER is i64; a `valid_until` past i64::MAX is "forever" anyway.
        let prekey_valid_until: Option<i64> =
            prekey.map(|p| i64::try_from(p.valid_until).unwrap_or(i64::MAX));
        let sql = if entry.is_pq_bound() {
            "INSERT OR REPLACE INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
              mlkem_prekey, prekey_x25519, prekey_valid_until) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        } else {
            "INSERT INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
              mlkem_prekey, prekey_x25519, prekey_valid_until) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(dest_hash) DO UPDATE SET \
             next_hop = excluded.next_hop, hops = excluded.hops, \
             last_seen_ms = excluded.last_seen_ms"
        };
        self.conn.execute(
            sql,
            params![
                &entry.dest_hash[..],
                &entry.identity_pub,
                next_hop,
                entry.hops as i64,
                entry.last_seen_ms,
                prekey_ek,
                prekey_x25519,
                prekey_valid_until,
            ],
        )?;
        Ok(())
    }

    /// ANNOUNCE-A6 S5 (`ANNOUNCE-A5-COREONLY-TOFU`): forget an **unverified**
    /// record about the address. Returns `true` if the row was deleted.
    ///
    /// # Why it was needed
    ///
    /// The A2 rule ("core-only upsert does not touch keys") protects a verified
    /// record — and also makes an UNVERIFIED one immutable. After slimming (A5),
    /// an announce does not prove the address, so any node may claim someone else's
    /// address with its own core keys; the first such announce took the slot, and
    /// there was nothing to replace it with — its bundle does not match the address, and each
    /// send hit `PqBundleFailed` until the path TTL expired. The A2 rule
    /// is correct and must not change: the cure is not in the codec but in the
    /// TOFU policy among unverified records.
    ///
    /// # Why it is safe
    ///
    /// The condition `length(identity_pub) = CORE_PUBLIC_LEN` is **in the SQL itself**,
    /// not in the caller: a verified (hybrid) record is never deleted by this method,
    /// whoever calls it. So a TOFU "first mover" can be replaced, but an identity
    /// proven by the bundle cannot.
    ///
    /// # Honest cost
    ///
    /// This may only be called on PROOF that the record is wrong —
    /// `PqBundleError::AddressMismatch`, i.e. "the bundle arrived but did not match the
    /// address". An attacker ON THE PATH can trigger this refusal even for a valid
    /// core-only record, i.e. force it to re-learn from the nearest announce.
    /// This is a deliberate trade-off: it could already drop packets, but now
    /// the network CONVERGES (an honest announce, after winning one round, is locked in
    /// by its bundle and becomes immutable), rather than sticking to the first
    /// forger.
    pub fn known_dest_forget_unverified(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM known_destinations \
             WHERE dest_hash = ?1 AND length(identity_pub) = ?2",
            params![&dest_hash[..], CORE_PUBLIC_LEN as i64],
        )?;
        Ok(removed > 0)
    }

    /// Load all records.
    ///
    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: for PathTable warm-up, call NOT
    /// this, but [`Self::known_dest_load_recent`] — there is no `ORDER BY` nor
    /// `LIMIT` here, so with a table larger than the RAM cap, the choice of "which paths
    /// survive startup" was left to SQLite's scan order.
    pub fn known_dest_load_all(&self) -> Result<Vec<KnownDest>> {
        self.known_dest_load_recent(usize::MAX)
    }

    /// Load at most `limit` MOST RECENT records (warm-up for PathTable
    /// at startup).
    ///
    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: the order and the cap here are not an
    /// optimization. PathTable has its own cap ([`min_path::MAX_KNOWN_
    /// DESTINATIONS`] at the caller), and when there are more rows on disk, the extras
    /// will be evicted anyway — the question is only which. Without `ORDER BY`,
    /// the `HashMap` scan order decided, i.e. the user's contacts might not be among
    /// the survivors of startup. Plus the whole set was loaded into a
    /// `Vec` before any filtering.
    ///
    /// The cap comes in as a parameter, not a constant: the number lives in PathTable,
    /// and `min-path` is not a dependency of `min-store` — a second copy of
    /// 4096 would drift apart silently.
    pub fn known_dest_load_recent(&self, limit: usize) -> Result<Vec<KnownDest>> {
        let limit: i64 = limit.try_into().unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
             prekey_x25519, mlkem_prekey, prekey_valid_until \
             FROM known_destinations ORDER BY last_seen_ms DESC LIMIT ?1",
        )?;
        // TASK-303: a damaged row is skipped and counted, not the warm-up.
        // `row_of` holds the per-row shape errors apart from the query's own.
        let row_of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<KnownDest> {
            let dest_blob: Vec<u8> = row.get(0)?;
            let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    format!("dest_hash: {} bytes", v.len()).into(),
                )
            })?;
            let next_hop_blob: Option<Vec<u8>> = row.get(2)?;
            let next_hop = match next_hop_blob {
                Some(b) => Some(b.try_into().map_err(|v: Vec<u8>| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Blob,
                        format!("next_hop: {} bytes", v.len()).into(),
                    )
                })?),
                None => None,
            };
            Ok(KnownDest {
                dest_hash,
                identity_pub: row.get(1)?,
                next_hop,
                hops: row.get::<_, i64>(3)? as u8,
                last_seen_ms: row.get(4)?,
                prekey: prekey_from_columns(row.get(5)?, row.get(6)?, row.get(7)?)?,
            })
        };
        let rows = stmt
            .query_map(params![limit], |row| Ok(row_of(row)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            match row {
                Ok(known) => out.push(known),
                Err(rusqlite::Error::FromSqlConversionFailure(..)) => self.note_unreadable(1),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    /// `KNOWN-DEST-NEVER-PURGED`: remove from disk what the table no longer has
    /// the right to store — expired rows and everything above the cap.
    ///
    /// Returns the number of deleted rows.
    ///
    /// # Why
    ///
    /// `known_destinations` was the only persistent table without TTL and
    /// without a cap: all its `DELETE`s are point deletes, and TTL was applied only as a
    /// filter ON READ during warm-up. It is written unconditionally for every
    /// announce that passed verify, and **before** the RAM cap kicks in —
    /// (`MAX_KNOWN_DESTINATIONS`), i.e. the disk grew even when memory was already evicting.
    /// At a rate of 128 announces per 60 s from one neighbour, that is
    /// 184 320 rows per day.
    ///
    /// # Bounds
    ///
    /// Both numbers come in as parameters for the same reason as in
    /// [`Self::known_dest_load_recent`]: their owner is PathTable, not this
    /// table. The eviction order is `last_seen_ms`, the same as the RAM-LRU.
    pub fn known_dest_prune(&self, max_rows: usize, ttl_ms: i64, now_ms: i64) -> Result<usize> {
        let expired = self.conn.execute(
            "DELETE FROM known_destinations WHERE ?1 - last_seen_ms > ?2",
            params![now_ms, ttl_ms],
        )?;
        let max_rows: i64 = max_rows.try_into().unwrap_or(i64::MAX);
        let over_cap = self.conn.execute(
            "DELETE FROM known_destinations WHERE dest_hash IN ( \
             SELECT dest_hash FROM known_destinations \
             ORDER BY last_seen_ms DESC LIMIT -1 OFFSET ?1)",
            params![max_rows],
        )?;
        Ok(expired + over_cap)
    }

    /// PREKEY-ROTATION S2: the peer's signed offline prekey by `dest_hash`.
    /// `None` — no row, or no prekey learnt from part B ver=3 yet (including
    /// every row that predates the v31 cutover). Consumer: the offline seal.
    pub fn known_dest_prekey(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<Option<PeerPrekey>> {
        let prekey = self
            .conn
            .query_row(
                "SELECT prekey_x25519, mlkem_prekey, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
                params![&dest_hash[..]],
                |row| prekey_from_columns(row.get(0)?, row.get(1)?, row.get(2)?),
            )
            .optional()?;
        // `optional()` strips "no row" → outer None; inner None —
        // the row exists, but there is no prekey. Both are collapsed into one None.
        Ok(prekey.flatten())
    }

    /// `BUNDLE-B-LAZY-PULL`: mark that this peer's offline prekey will be needed by us,
    /// i.e. we intend to write to it. Idempotent: a repeat mark
    /// only refreshes the time.
    ///
    /// The mark lives apart from the peer's row on purpose (see migration 0023):
    /// it is set at a moment when nothing may yet be known about the peer.
    pub fn prekey_wanted_mark(&self, dest_hash: [u8; ADDRESS_LEN], now_ms: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO prekey_wanted (dest_hash, marked_at_ms) VALUES (?1, ?2) \
             ON CONFLICT(dest_hash) DO UPDATE SET marked_at_ms = excluded.marked_at_ms",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(())
    }

    /// `BUNDLE-B-LAZY-PULL`: whether this peer has a **non-expired** mark
    /// "needs an offline prekey". The only gate that lets a part-B request
    /// onto the air.
    ///
    /// `PREKEY-WANTED-NEVER-EXPIRES`: the mark is refreshed only by a new
    /// deliberate action (`note_prekey_intent`), so an unlimited mark would mean that a peer
    /// we once wrote to keeps carrying part B with every new bundle binding — years later.
    /// The expiry is set by the caller: `ttl_ms` is node policy, not the store's
    /// (the same split as
    /// [`Store::propagation_gc`]).
    ///
    /// The boundary is inclusive: a mark exactly `ttl_ms` old still counts as an
    /// intent — otherwise it and [`Store::prekey_wanted_gc`] would diverge by
    /// one millisecond.
    pub fn prekey_wanted_is_set(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM prekey_wanted WHERE dest_hash = ?1 AND marked_at_ms >= ?2",
                params![&dest_hash[..], cutoff],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// `PREKEY-WANTED-NEVER-EXPIRES`: delete marks older than `ttl_ms`
    /// relative to `now_ms`. Returns the number of deleted rows.
    ///
    /// The gate decides without GC too ([`Store::prekey_wanted_is_set`] checks the age
    /// itself) — this cleanup is for the row's sake, not for the decision:
    /// "I intended to write to this address" is per-peer metadata, and
    /// there is no reason to keep it beyond its expiry.
    ///
    /// Removing the mark when a contact is deleted does NOT live here: `forget_contact`
    /// erases it with its own SQL inside the common wipe transaction (`contact.rs`).
    pub fn prekey_wanted_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let removed = self.conn.execute(
            "DELETE FROM prekey_wanted WHERE marked_at_ms < ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }

    /// ANNOUNCE-A3b: one record by `dest_hash`. Needed where the address is already
    /// known and loading the whole table (`known_dest_load_all`) is pointless: binding a
    /// PQ bundle happens for each new contact and must preserve the path
    /// fields of the existing row (hybrid upsert replaces the row whole).
    pub fn known_dest_get(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<Option<KnownDest>> {
        let row = self
            .conn
            .query_row(
                "SELECT identity_pub, next_hop, hops, last_seen_ms, \
                 prekey_x25519, mlkem_prekey, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
                params![&dest_hash[..]],
                |row| {
                    let next_hop_blob: Option<Vec<u8>> = row.get(1)?;
                    let next_hop = match next_hop_blob {
                        Some(b) => Some(b.try_into().map_err(|v: Vec<u8>| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                format!("next_hop: {} bytes", v.len()).into(),
                            )
                        })?),
                        None => None,
                    };
                    Ok(KnownDest {
                        dest_hash,
                        identity_pub: row.get(0)?,
                        next_hop,
                        hops: row.get::<_, i64>(2)? as u8,
                        last_seen_ms: row.get(3)?,
                        prekey: prekey_from_columns(row.get(4)?, row.get(5)?, row.get(6)?)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Delete the record of `dest_hash`; an unknown destination is a no-op.
    pub fn known_dest_remove(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM known_destinations WHERE dest_hash = ?1",
            params![&dest_hash[..]],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core-only record (PQ key not yet received).
    fn entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
        KnownDest {
            dest_hash: [h; ADDRESS_LEN],
            identity_pub: vec![h; CORE_PUBLIC_LEN],
            next_hop: next.map(|n| [n; ADDRESS_LEN]),
            hops,
            last_seen_ms: last_seen,
            prekey: None,
        }
    }

    /// A signed prekey whose three halves are all derived from `fill`.
    fn test_prekey(fill: u8) -> PeerPrekey {
        PeerPrekey {
            x25519_pub: [fill; PREKEY_X25519_LEN],
            mlkem_ek: vec![fill; 1568],
            valid_until: 1_800_000_000 + u64::from(fill),
        }
    }

    /// Bound record: the same peer, but with a PQ key. The store does not
    /// parse the blob — only its length matters here.
    fn hybrid_entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
        KnownDest {
            identity_pub: vec![h; HYBRID_PUBLIC_LEN],
            ..entry(h, hops, last_seen, next)
        }
    }

    /// TASK-303 STORE2-12: a prekey column that no writer produces — a
    /// half of the wrong width, or a negative expiry — is a damaged row, not
    /// "no prekey" and not "expired at 0".
    #[test]
    fn a_damaged_prekey_is_an_error_not_an_absence() {
        let store = Store::open_in_memory().unwrap();
        let mut row = entry(1, 1, 100, None);
        row.prekey = Some(test_prekey(7));
        store.known_dest_upsert(&row).unwrap();
        for damage in [
            "UPDATE known_destinations SET prekey_x25519 = x'0102'",
            "UPDATE known_destinations SET prekey_x25519 = zeroblob(32), prekey_valid_until = -5",
        ] {
            store.conn.execute(damage, []).unwrap();
            let read = store.known_dest_prekey([1; ADDRESS_LEN]);
            assert!(read.is_err(), "{damage}: {read:?}");
            assert!(store.known_dest_get([1; ADDRESS_LEN]).is_err(), "{damage}");
        }
    }

    /// TASK-303: a row of the wrong width is skipped and counted; the rest of
    /// the warm-up still loads. It used to fail the whole query, and the
    /// node skipped warming its path table.
    #[test]
    fn one_damaged_row_does_not_fail_the_warm_up() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 1, 100, None)).unwrap();
        store.known_dest_upsert(&entry(2, 1, 200, None)).unwrap();
        store
            .conn
            .execute(
                "UPDATE known_destinations SET next_hop = x'00' WHERE dest_hash = ?1",
                [&[2u8; ADDRESS_LEN][..]],
            )
            .unwrap();
        let loaded = store.known_dest_load_recent(10).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(store.unreadable_rows_skipped(), 1);
    }

    /// A6 S5: an unverified record is replaceable — otherwise an announce "first mover"
    /// for someone else's address would lock the peer until the path TTL expired.
    #[test]
    fn forget_unverified_removes_core_only_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 2, 100, Some(9))).unwrap();
        assert!(store
            .known_dest_forget_unverified([1; ADDRESS_LEN])
            .unwrap());
        assert!(store.known_dest_get([1; ADDRESS_LEN]).unwrap().is_none());
        // The slot is free: the next announce takes it as a new record.
        store.known_dest_upsert(&entry(1, 1, 200, Some(3))).unwrap();
        let back = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
        assert_eq!(back.hops, 1);
    }

    /// **Key property**: nobody deletes an identity proven by the bundle.
    /// The condition lives in SQL, so the property holds regardless of
    /// which code calls the method.
    #[test]
    fn forget_unverified_never_touches_a_bound_row() {
        let store = Store::open_in_memory().unwrap();
        store
            .known_dest_upsert(&hybrid_entry(1, 2, 100, Some(9)))
            .unwrap();
        assert!(!store
            .known_dest_forget_unverified([1; ADDRESS_LEN])
            .unwrap());
        let kept = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
        assert!(
            kept.is_pq_bound(),
            "PQ binding survived an attempt to forget it"
        );
    }

    #[test]
    fn forget_unverified_on_unknown_dest_is_noop() {
        let store = Store::open_in_memory().unwrap();
        assert!(!store
            .known_dest_forget_unverified([42; ADDRESS_LEN])
            .unwrap());
    }

    // ─── KNOWN-DEST-NEVER-PURGED ────────────────────────────────────────────

    /// The table was the only persistent one without TTL and without a cap: TTL
    /// was applied only as a filter ON READ, and rows stayed on disk
    /// forever. The instrument is the row count after cleanup, and it is also the execution
    /// proof: before cleanup there are exactly as many rows as expected.
    #[test]
    fn prune_drops_expired_rows() {
        let store = Store::open_in_memory().unwrap();
        let ttl_ms = 1_000i64;
        let now_ms = 10_000i64;
        // 1 fresh, 2 expired.
        store.known_dest_upsert(&entry(1, 0, now_ms, None)).unwrap();
        store.known_dest_upsert(&entry(2, 0, 8_000, None)).unwrap();
        store.known_dest_upsert(&entry(3, 0, 100, None)).unwrap();
        assert_eq!(store.known_dest_load_all().unwrap().len(), 3);

        let pruned = store.known_dest_prune(1024, ttl_ms, now_ms).unwrap();
        assert_eq!(pruned, 2, "both expired ones removed");
        let left = store.known_dest_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].dest_hash, [1; ADDRESS_LEN]);
    }

    /// The second half of the cleanup: the cap. Without it, a stream of announces grew the table
    /// on disk even when the RAM cap was already evicting.
    #[test]
    fn prune_enforces_the_row_cap_keeping_the_freshest() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=10u8 {
            store
                .known_dest_upsert(&entry(i, 0, 1_000 + i as i64, None))
                .unwrap();
        }
        assert_eq!(store.known_dest_load_all().unwrap().len(), 10);

        // TTL deliberately does not fire here — only the cap cuts.
        let pruned = store.known_dest_prune(4, i64::MAX / 4, 2_000).unwrap();
        assert_eq!(pruned, 6);
        let mut left = store.known_dest_load_all().unwrap();
        left.sort_by_key(|e| e.last_seen_ms);
        assert_eq!(left.len(), 4);
        assert_eq!(
            left.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
            vec![7, 8, 9, 10],
            "the freshest remained, not the first ones at random"
        );
    }

    #[test]
    fn prune_on_a_table_within_limits_removes_nothing() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 500, None)).unwrap();
        assert_eq!(store.known_dest_prune(4096, 1_000, 1_000).unwrap(), 0);
        assert_eq!(store.known_dest_load_all().unwrap().len(), 1);
    }

    // ─── PATH-WARMUP-UNORDERED-OVER-CAP ─────────────────────────────────────

    /// Warm-up must get the MOST RECENT rows, not arbitrary ones: PathTable has its own cap,
    /// and the extras will be evicted anyway — the question is
    /// which. Without `ORDER BY` SQLite's scan order decided it.
    #[test]
    fn load_recent_returns_the_freshest_in_order() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=6u8 {
            store
                .known_dest_upsert(&entry(i, 0, 100 * i as i64, None))
                .unwrap();
        }
        let recent = store.known_dest_load_recent(3).unwrap();
        assert_eq!(
            recent.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
            vec![6, 5, 4],
            "descending by last_seen_ms, exactly limit rows"
        );
        // Execution proof: without the cap all six are visible — that is, the truncation
        // was done by `LIMIT`, not by an empty table.
        assert_eq!(store.known_dest_load_all().unwrap().len(), 6);
    }

    #[test]
    fn upsert_and_load_all() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
        store.known_dest_upsert(&entry(2, 3, 200, Some(7))).unwrap();
        let mut loaded = store.known_dest_load_all().unwrap();
        loaded.sort_by_key(|e| e.dest_hash[0]);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(loaded[0].hops, 0);
        assert!(loaded[0].next_hop.is_none());
        assert_eq!(loaded[1].next_hop, Some([7; ADDRESS_LEN]));
        assert_eq!(loaded[1].hops, 3);
    }

    #[test]
    fn upsert_replaces_existing() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 5, 100, None)).unwrap();
        store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();
        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].hops, 2);
        assert_eq!(loaded[0].last_seen_ms, 200);
        assert_eq!(loaded[0].next_hop, Some([9; ADDRESS_LEN]));
    }

    /// A3b: a point read sees the same row as `load_all`, and honestly
    /// returns `None` for an unknown address.
    #[test]
    fn get_single_row() {
        let store = Store::open_in_memory().unwrap();
        let mut e = entry(1, 4, 300, Some(8));
        e.prekey = Some(test_prekey(0x33));
        store.known_dest_upsert(&e).unwrap();

        let got = store
            .known_dest_get([1; ADDRESS_LEN])
            .unwrap()
            .expect("row exists");
        assert_eq!(got.dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(got.identity_pub.len(), CORE_PUBLIC_LEN);
        assert_eq!(got.next_hop, Some([8; ADDRESS_LEN]));
        assert_eq!(got.hops, 4);
        assert_eq!(got.last_seen_ms, 300);
        assert_eq!(got.prekey, Some(test_prekey(0x33)));

        assert!(store.known_dest_get([2; ADDRESS_LEN]).unwrap().is_none());
    }

    #[test]
    fn remove() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 0, None)).unwrap();
        store.known_dest_remove([1; ADDRESS_LEN]).unwrap();
        assert!(store.known_dest_load_all().unwrap().is_empty());
    }

    #[test]
    fn prekey_roundtrip_and_lookup() {
        let store = Store::open_in_memory().unwrap();
        // A peer WITHOUT a prekey: both load_all and the point lookup give None.
        store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
        assert!(store.known_dest_load_all().unwrap()[0].prekey.is_none());
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());

        // A peer WITH a prekey: the value survives the round-trip and is fetched point-wise.
        let pk = test_prekey(0xAB);
        let mut e = entry(2, 0, 200, None);
        e.prekey = Some(pk.clone());
        store.known_dest_upsert(&e).unwrap();
        assert_eq!(
            store.known_dest_prekey([2; ADDRESS_LEN]).unwrap(),
            Some(pk.clone())
        );
        let loaded = store
            .known_dest_load_all()
            .unwrap()
            .into_iter()
            .find(|k| k.dest_hash == [2; ADDRESS_LEN])
            .unwrap();
        assert_eq!(loaded.prekey, Some(pk));

        // Unknown dest_hash — also None (no row).
        assert!(store.known_dest_prekey([9; ADDRESS_LEN]).unwrap().is_none());
    }

    /// TTL against which the mark's expiry is checked. The value is
    /// arbitrary and small: the node policy (`PREKEY_WANTED_TTL_MS`) has nothing to do with it —
    /// the store must compute with the number it was given.
    const TEST_TTL_MS: i64 = 1_000;

    #[test]
    fn prekey_wanted_survives_the_bundle_binding_that_replaces_the_row() {
        // `BUNDLE-B-LAZY-PULL`: the mark is set BEFORE anything is known about the peer
        // (the QR carries one dest_hash), and must survive the hybrid upsert —
        // which replaces the `known_destinations` row whole. The column in this
        // table would be zeroed on every bundle binding.
        let store = Store::open_in_memory().unwrap();
        let dest = [1u8; ADDRESS_LEN];
        assert!(!store
            .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
            .unwrap());

        store.prekey_wanted_mark(dest, 1_000).unwrap();
        assert!(store
            .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
            .unwrap());
        // The peer's row still does not exist — the intent does not depend on it.
        assert!(store.known_dest_get(dest).unwrap().is_none());

        // The peer became known: part A is bound, the row replaced whole.
        store
            .known_dest_upsert(&hybrid_entry(1, 0, 100, None))
            .unwrap();
        assert!(
            store
                .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
                .unwrap(),
            "bundle binding erased the intent — part B will never be requested"
        );
    }

    /// `PREKEY-WANTED-NEVER-EXPIRES`: the gate looks at the AGE of the mark, and
    /// the boundary is checked by an exact number — "roughly one TTL" would not tell a
    /// working expiry from one drifted by an order of magnitude.
    #[test]
    fn prekey_wanted_expires_exactly_at_the_ttl_edge() {
        let store = Store::open_in_memory().unwrap();
        let dest = [1u8; ADDRESS_LEN];
        store.prekey_wanted_mark(dest, 5_000).unwrap();

        // Exactly TTL old — still an intent (the boundary is inclusive).
        assert!(store
            .prekey_wanted_is_set(dest, 5_000 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());
        // One millisecond later — no longer.
        assert!(!store
            .prekey_wanted_is_set(dest, 5_001 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());

        // A new deliberate action renews the mark: the TTL measures time since the
        // LAST contact with the peer, not since the first.
        store.prekey_wanted_mark(dest, 9_000).unwrap();
        assert!(store
            .prekey_wanted_is_set(dest, 9_000 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());
        // And this is an UPDATE, not a second row: otherwise a "fresh" and an "expired"
        // mark of one peer would coexist, and GC would clear half of them.
        let rows: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM prekey_wanted", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// GC deletes EXACTLY the expired rows. The control arm inside the scene is
    /// a fresh mark of a neighbouring peer: without it, "deleted the expired one" is
    /// indistinguishable from "wiped the table entirely".
    #[test]
    fn prekey_wanted_gc_removes_exactly_the_stale_marks() {
        let store = Store::open_in_memory().unwrap();
        let stale = [1u8; ADDRESS_LEN];
        let edge = [2u8; ADDRESS_LEN];
        let fresh = [3u8; ADDRESS_LEN];
        let now = 10_000;
        store
            .prekey_wanted_mark(stale, now - TEST_TTL_MS - 1)
            .unwrap();
        store.prekey_wanted_mark(edge, now - TEST_TTL_MS).unwrap();
        store.prekey_wanted_mark(fresh, now).unwrap();

        assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 1);
        assert!(!store.prekey_wanted_is_set(stale, now, TEST_TTL_MS).unwrap());
        assert!(store.prekey_wanted_is_set(edge, now, TEST_TTL_MS).unwrap());
        assert!(store.prekey_wanted_is_set(fresh, now, TEST_TTL_MS).unwrap());

        // Idempotence: no expired ones remain, a second cleanup takes nothing.
        assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 0);
    }

    #[test]
    fn hybrid_upsert_clears_prekey_when_absent() {
        // A peer that earlier announced a prekey, then sent a VERIFIABLE (hybrid)
        // record without one — a downgrade/key rotation. Full row replacement,
        // lookup honestly returns None instead of the stale key.
        let store = Store::open_in_memory().unwrap();
        let mut e = hybrid_entry(1, 0, 100, None);
        e.prekey = Some(test_prekey(0x11));
        store.known_dest_upsert(&e).unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());

        store
            .known_dest_upsert(&hybrid_entry(1, 0, 200, None))
            .unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());
    }

    /// ANNOUNCE-A2, the main invariant: a core-only upsert updates the path and does NOT
    /// touch the PQ material. Without this, the slim announce (A5) would wipe the bundle
    /// obtained by A3 on every announce receipt — and the bundle would be fetched forever.
    #[test]
    fn core_only_upsert_refreshes_path_but_keeps_pq_material() {
        let store = Store::open_in_memory().unwrap();
        let mut bound = hybrid_entry(1, 5, 100, None);
        bound.prekey = Some(test_prekey(0x11));
        store.known_dest_upsert(&bound).unwrap();

        // A slim announce from the same peer arrived: another path, no PQ key.
        store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();

        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        let row = &loaded[0];
        // The path fields updated…
        assert_eq!(row.hops, 2);
        assert_eq!(row.last_seen_ms, 200);
        assert_eq!(row.next_hop, Some([9; ADDRESS_LEN]));
        // …and the PQ material is in place.
        assert!(row.is_pq_bound(), "identity_pub remained hybrid");
        assert_eq!(row.identity_pub, vec![1u8; HYBRID_PUBLIC_LEN]);
        assert_eq!(
            store.known_dest_prekey([1; ADDRESS_LEN]).unwrap(),
            Some(test_prekey(0x11))
        );
    }

    /// The first meeting with a peer via a slim announce: there is no row — core-only
    /// is inserted as is and honestly marked "PQ not received".
    #[test]
    fn core_only_insert_creates_unbound_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 3, 100, Some(4))).unwrap();
        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(!loaded[0].is_pq_bound());
        assert_eq!(loaded[0].identity_pub.len(), CORE_PUBLIC_LEN);
        assert_eq!(loaded[0].hops, 3);
    }

    /// A bound record over a core-only one is the normal completion of A3: the bundle is received,
    /// verified against the address, the row becomes full.
    #[test]
    fn hybrid_upsert_upgrades_core_only_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 3, 100, None)).unwrap();
        let mut bound = hybrid_entry(1, 1, 200, None);
        bound.prekey = Some(test_prekey(0x22));
        store.known_dest_upsert(&bound).unwrap();

        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].is_pq_bound());
        assert_eq!(loaded[0].hops, 1);
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());
    }

    /// A blob of another length is rejected at write time: warm-up would silently skip such a
    /// row, and the path to the peer would vanish without a trace.
    #[test]
    fn upsert_rejects_identity_pub_of_other_length() {
        let store = Store::open_in_memory().unwrap();
        for len in [0usize, 32, 63, 65, HYBRID_PUBLIC_LEN - 1] {
            let mut e = entry(1, 0, 100, None);
            e.identity_pub = vec![0u8; len];
            let err = store.known_dest_upsert(&e).unwrap_err();
            assert!(
                matches!(err, StoreError::InvalidIdentityPub { got } if got == len),
                "len={len} → {err}"
            );
        }
        assert!(store.known_dest_load_all().unwrap().is_empty());
    }
}
