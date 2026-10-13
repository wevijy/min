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
mod tests;
