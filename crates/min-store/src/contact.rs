// SPDX-License-Identifier: Apache-2.0
//! Contact-delete S1-Store: atomic hard-wipe of all per-peer 1:1
//! records by `peer_hash` (`ADDRESS_LEN` = 24B dest_hash).
//!
//! Scope (design-locked 2026-05-28):
//! - `inbox` rows WHERE from_hash = peer_hash (incoming)
//! - `outbox` rows WHERE dest_hash = peer_hash (outgoing)
//! - `proof_index` rows cascade automatically via FK ON DELETE CASCADE
//!   (`PRAGMA foreign_keys = ON` is set in `Store::open`)
//! - `known_destinations` row WHERE dest_hash = peer_hash (path metadata)
//! - `direct_held_edits` rows WHERE peer = peer_hash (TASK-436: edits that
//!   came before their message)
//! - `direct_held_reactions` rows WHERE peer = peer_hash (TASK-836:
//!   reactions that came before their message)
//! - the 1:1 `drafts` row of the peer (TASK-553)
//! - the `rendezvous_secrets` row of the peer (TASK-590)
//!
//! NOT in scope of this method (separate concern):
//! - `mls_state`: keyed by `credential_pk` (Ed25519 pubkey 32B), not
//!   peer_hash (24B). Reset is done by a separate command
//!   `ResetRatchet { peer_credential_pk }` (A-S1 S4a).
//! - `nonce_journal`: global replay protection, not per-peer.
//! - rosters/groups — group-level concern.
//! - Android `ContactStore` (alias/QR/verified) — Kotlin Keystore-sealed,
//!   wiped by the UI side.
//! - PathTable in-memory + RatchetRegistry sessions — running-node state;
//!   S2 is done; they are cleared by `NodeCommand::ForgetContact` in node.rs
//!   (`path_table.remove` + `ratchet_registry.remove` right after this call).

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::drafts::DraftKind;
use crate::{Result, Store, StoreError};

/// Count of affected rows, for UX telemetry / debug log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ForgetContactStats {
    pub inbox_deleted: usize,
    pub outbox_deleted: usize,
    pub known_dest_deleted: usize,
}

impl Store {
    /// Atomically wipe all per-peer 1:1 rows for `peer_hash`. Transaction:
    /// if any part fails → rollback (no partial wipe). `locked`
    /// Store → `Err(Locked)`. Idempotent: no rows → `Stats{0,0,0}`.
    ///
    /// `proof_index` cascades via FK from `outbox.id`. `mls_state` is NOT
    /// deleted (separate command, see the module doc).
    pub fn forget_contact(&mut self, peer_hash: &[u8; ADDRESS_LEN]) -> Result<ForgetContactStats> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let tx = self.conn.transaction()?;
        let inbox_deleted = tx.execute(
            "DELETE FROM inbox WHERE from_hash = ?",
            params![peer_hash.as_slice()],
        )?;
        let outbox_deleted = tx.execute(
            "DELETE FROM outbox WHERE dest_hash = ?",
            params![peer_hash.as_slice()],
        )?;
        let known_dest_deleted = tx.execute(
            "DELETE FROM known_destinations WHERE dest_hash = ?",
            params![peer_hash.as_slice()],
        )?;
        // `BUNDLE-B-LAZY-PULL`: the intent "we will need the peer's offline prekey"
        // is also per-peer state, and it must not survive deleting the contact.
        // The SQL is inline here, not a `Store` method, deliberately: the transaction holds
        // `&mut self.conn`, so a `&self` method cannot be called inside it, and the wipe must
        // be atomic. There is no `prekey_wanted_forget`; the only other route to this table is
        // the TTL cleanup
        // `prekey_wanted_gc`.
        tx.execute(
            "DELETE FROM prekey_wanted WHERE dest_hash = ?",
            params![peer_hash.as_slice()],
        )?;
        // TASK-436: the peer's edits held for messages not here yet.
        tx.execute(
            "DELETE FROM direct_held_edits WHERE peer = ?",
            params![peer_hash.as_slice()],
        )?;
        // TASK-836: and its reactions held the same way.
        tx.execute(
            "DELETE FROM direct_held_reactions WHERE peer = ?",
            params![peer_hash.as_slice()],
        )?;
        // TASK-553: what was typed to the peer and not sent.
        tx.execute(
            "DELETE FROM drafts WHERE kind = ? AND chat = ?",
            params![DraftKind::Direct.code(), peer_hash.as_slice()],
        )?;
        // TASK-590: without the pair's rendezvous secret the node no longer
        // listens for this peer, and the peer can no longer find it.
        tx.execute(
            "DELETE FROM rendezvous_secrets WHERE peer = ?",
            params![peer_hash.as_slice()],
        )?;
        // TASK-836: the service messages owed to the peer.
        tx.execute(
            "DELETE FROM owed_service WHERE peer = ?",
            params![peer_hash.as_slice()],
        )?;
        tx.commit()?;
        Ok(ForgetContactStats {
            inbox_deleted,
            outbox_deleted,
            known_dest_deleted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
    const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];

    fn seed_inbox(s: &Store, from: [u8; ADDRESS_LEN], n: usize) {
        for i in 0..n {
            s.inbox_insert(from, None, format!("msg-{i}").as_bytes(), 1_000 + i as i64)
                .unwrap();
        }
    }

    fn seed_outbox(s: &Store, to: [u8; ADDRESS_LEN], n: usize) {
        for i in 0..n {
            s.outbox_insert(to, format!("payload-{i}").as_bytes(), 2_000 + i as i64)
                .unwrap();
        }
    }

    fn seed_known_dest(s: &Store, dest: &[u8; ADDRESS_LEN]) {
        s.conn
            .execute(
                "INSERT INTO known_destinations \
                 (dest_hash, identity_pub, next_hop, hops, last_seen_ms) \
                 VALUES (?, ?, NULL, 0, 0)",
                params![dest.as_slice(), &[0u8; 32][..]],
            )
            .unwrap();
    }

    fn count(s: &Store, table: &str, key_col: &str, key: &[u8; ADDRESS_LEN]) -> i64 {
        s.conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE {key_col} = ?"),
                params![key.as_slice()],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn forget_contact_wipes_all_three_tables() {
        let mut s = Store::open_in_memory().unwrap();
        seed_inbox(&s, PEER, 3);
        seed_outbox(&s, PEER, 2);
        seed_known_dest(&s, &PEER);
        // Control: the "other" contact must not be affected.
        seed_inbox(&s, OTHER, 1);
        seed_outbox(&s, OTHER, 1);
        seed_known_dest(&s, &OTHER);

        let stats = s.forget_contact(&PEER).unwrap();
        assert_eq!(
            stats,
            ForgetContactStats {
                inbox_deleted: 3,
                outbox_deleted: 2,
                known_dest_deleted: 1,
            }
        );
        assert_eq!(count(&s, "inbox", "from_hash", &PEER), 0);
        assert_eq!(count(&s, "outbox", "dest_hash", &PEER), 0);
        assert_eq!(count(&s, "known_destinations", "dest_hash", &PEER), 0);
        // The other contact is untouched.
        assert_eq!(count(&s, "inbox", "from_hash", &OTHER), 1);
        assert_eq!(count(&s, "outbox", "dest_hash", &OTHER), 1);
        assert_eq!(count(&s, "known_destinations", "dest_hash", &OTHER), 1);
    }

    /// The "we need the peer's offline prekey" mark is the only row of the wipe that has
    /// no counter of its own in `ForgetContactStats`, so its deletion is not visible in the
    /// return value. We check it with a table; the "other" control contact keeps the
    /// assertion honest (otherwise `DELETE FROM prekey_wanted` without `WHERE` would pass
    /// this test).
    #[test]
    fn forget_contact_wipes_the_prekey_intent_of_that_peer_only() {
        let mut s = Store::open_in_memory().unwrap();
        s.prekey_wanted_mark(PEER, 1_000).unwrap();
        s.prekey_wanted_mark(OTHER, 1_000).unwrap();

        s.forget_contact(&PEER).unwrap();

        assert_eq!(count(&s, "prekey_wanted", "dest_hash", &PEER), 0);
        assert_eq!(count(&s, "prekey_wanted", "dest_hash", &OTHER), 1);
    }

    #[test]
    fn forget_contact_idempotent_when_nothing_to_wipe() {
        let mut s = Store::open_in_memory().unwrap();
        let stats = s.forget_contact(&PEER).unwrap();
        assert_eq!(stats, ForgetContactStats::default());
    }

    #[test]
    fn forget_contact_cascades_proof_index() {
        let mut s = Store::open_in_memory().unwrap();
        seed_outbox(&s, PEER, 1);
        // Outbox id=1 (AUTOINCREMENT starts at 1). Bind a proof to it.
        let packet_hash = [0xAAu8; 16];
        s.conn
            .execute(
                "INSERT INTO proof_index (packet_hash, outbox_id, dest_hash, sent_at_ms) \
                 VALUES (?, 1, ?, 0)",
                params![packet_hash.as_slice(), PEER.as_slice()],
            )
            .unwrap();
        let proof_count_before: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM proof_index", [], |r| r.get(0))
            .unwrap();
        assert_eq!(proof_count_before, 1);

        s.forget_contact(&PEER).unwrap();

        let proof_count_after: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM proof_index", [], |r| r.get(0))
            .unwrap();
        assert_eq!(proof_count_after, 0, "FK cascade must clean up proof_index");
    }

    #[test]
    fn forget_contact_locked_store_errs() {
        let dek = [0x55u8; 32];
        let tmp = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-forget-locked-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        seed_inbox(&s, PEER, 1);
        s.lock();
        assert!(matches!(
            s.forget_contact(&PEER).unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }
}
