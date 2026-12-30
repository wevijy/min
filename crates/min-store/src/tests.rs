// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn open_in_memory_creates_latest_schema() {
    let store = Store::open_in_memory().expect("open");
    let v: i64 = store
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
}

#[test]
fn file_store_sets_busy_timeout() {
    // PROD-POLISH: a file DB must have busy_timeout>0, otherwise the race
    // backup(VACUUM INTO)↔write fails with SQLITE_BUSY instead of retrying.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let store = Store::open(&tmp, None).expect("open");
    let ms: i64 = store
        .conn
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ms, 5000, "busy_timeout must be 5000ms");
    drop(store);
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-448: a second connection to the same file (an FFI call beside the
/// node) holds a write; it commits after a short while. A CAS save of a
/// ratchet or a group state waits it out under `busy_timeout`. It used to
/// fail at once with "database is locked": a deferred transaction that has
/// read already gets SQLITE_BUSY on its first write without the busy
/// handler, so the timeout never applied.
#[test]
fn cas_saves_wait_out_a_write_held_by_another_connection() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let mut store = Store::open(&tmp, None).expect("open");
    let v1 = store
        .mls_state_save_cas(b"pk", b"a", 0, None)
        .expect("first");
    let g1 = store
        .mls_group_save_cas(b"gid", b"pk", b"a", 0, false, 0)
        .expect("first group");
    let hold_write = || {
        let holder = rusqlite::Connection::open(&tmp).expect("second connection");
        holder
            .execute_batch("BEGIN IMMEDIATE; UPDATE schema_version SET version = version;")
            .expect("the second connection holds the write");
        std::thread::spawn(move || {
            // A plain OS thread, no runtime to block: it only holds the lock a while.
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(std::time::Duration::from_millis(200));
            holder.execute_batch("COMMIT;").expect("commit");
        })
    };

    let held = hold_write();
    let ratchet = store.mls_state_save_cas(b"pk", b"b", v1, None);
    held.join().unwrap();
    let held = hold_write();
    let group = store.mls_group_save_cas(b"gid", b"pk", b"b", 1, false, g1);
    held.join().unwrap();
    drop(store);
    let _ = std::fs::remove_file(&tmp);

    assert!(
        matches!((&ratchet, &group), (Ok(2), Ok(2))),
        "both states wait, then land: ratchet {ratchet:?}, group {group:?}"
    );
}

#[test]
fn sec6_journal_mode_delete_no_persistent_wal() {
    // SEC-6: mode = delete, and NO `messages.db-wal` sidecar
    // after write+close (otherwise a plaintext graph bypasses backup/DEK).
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let wal = {
        let mut w = tmp.clone().into_os_string();
        w.push("-wal");
        std::path::PathBuf::from(w)
    };
    {
        let store = Store::open(&tmp, None).expect("open");
        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete", "journal_mode must be DELETE");
        store
            .inbox_insert([1u8; ADDRESS_LEN], None, b"x", 1)
            .expect("write a row");
        assert!(!wal.exists(), "WAL sidecar must not exist in DELETE");
    }
    // After Drop there is no `-wal` either.
    assert!(!wal.exists(), "`-wal` must not remain after closing");
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migration_is_idempotent() {
    // Opened the DB (migrated to the current version), closed it, reopened it,
    // the migration must see the current version and not try to re-apply
    // the previous steps (otherwise CREATE TABLE / ADD COLUMN would fail).
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let _s = Store::open(&tmp, None).expect("first open");
    }
    let s2 = Store::open(&tmp, None).expect("re-open");
    let v: i64 = s2
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v1_to_v2() {
    // Simulate a DB left by the previous binary version: only v1.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        conn.execute_batch(include_str!("migrations/0001_init.sql"))
            .unwrap();
        conn.execute("INSERT INTO schema_version (version) VALUES (1)", [])
            .unwrap();
        // Old row without send_id — must survive under NULL.
        conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
            rusqlite::params![&[0x11u8; ADDRESS_LEN][..], b"legacy".as_ref(), 1000i64],
        )
        .unwrap();
    }
    // Open — the migration brings it to v2.
    let s = Store::open(&tmp, None).expect("re-open after v1");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // The send_id column must exist and be NULL for a legacy row.
    let send_id: Option<String> = s
        .conn
        .query_row("SELECT send_id FROM outbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert!(send_id.is_none());
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v2_to_v3() {
    // A DB left by the v2 binary (has send_id, no plaintext columns).
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        conn.execute_batch(include_str!("migrations/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
            .unwrap();
        conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2);")
            .unwrap();
        // Legacy v2 row without plaintext — must survive under NULL.
        conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
            rusqlite::params![&[0x22u8; ADDRESS_LEN][..], b"legacy".as_ref(), 2000i64],
        )
        .unwrap();
    }
    let s = Store::open(&tmp, None).expect("re-open after v2");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // The content/title columns exist and are NULL for a legacy row.
    let content: Option<Vec<u8>> = s
        .conn
        .query_row("SELECT content FROM outbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert!(content.is_none());
    let title: Option<Vec<u8>> = s
        .conn
        .query_row("SELECT title FROM outbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert!(title.is_none());
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v3_to_v4() {
    // DEBT-5: a DB left by the v3 binary (outbox+inbox with data).
    // After migrating to v4 the old rows must survive, and an
    // empty propagation_queue appears.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        conn.execute_batch(include_str!("migrations/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))
            .unwrap();
        conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2), (3);")
            .unwrap();
        conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
            rusqlite::params![&[0x33u8; ADDRESS_LEN][..], b"v3-payload".as_ref(), 3000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
            rusqlite::params![&[0x44u8; ADDRESS_LEN][..], b"v3-inbox".as_ref(), 3001i64],
        )
        .unwrap();
    }
    let s = Store::open(&tmp, None).expect("re-open after v3");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // The old v3 data survived.
    let payload: Vec<u8> = s
        .conn
        .query_row("SELECT payload FROM outbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(payload, b"v3-payload");
    let inbox_content: Vec<u8> = s
        .conn
        .query_row("SELECT content FROM inbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(inbox_content, b"v3-inbox");
    // The new table exists and is empty.
    let n: i64 = s
        .conn
        .query_row("SELECT COUNT(*) FROM propagation_queue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v4_to_v5() {
    // MSGR-EPHEMERAL: DB from the v4 binary. After migrating to v5 the old
    // rows survive, a nullable expires_at_ms appears (= NULL for
    // legacy = "does not expire").
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        conn.execute_batch(include_str!("migrations/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))
            .unwrap();
        conn.execute_batch(include_str!("migrations/0004_propagation_queue.sql"))
            .unwrap();
        conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2), (3), (4);")
            .unwrap();
        conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
            rusqlite::params![&[0x33u8; ADDRESS_LEN][..], b"v4-payload".as_ref(), 4000i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
            rusqlite::params![&[0x44u8; ADDRESS_LEN][..], b"v4-inbox".as_ref(), 4001i64],
        )
        .unwrap();
    }
    let s = Store::open(&tmp, None).expect("re-open after v4");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // The old v4 rows survived.
    let payload: Vec<u8> = s
        .conn
        .query_row("SELECT payload FROM outbox WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(payload, b"v4-payload");
    // The new column exists and is NULL for legacy (= does not expire).
    let oexp: Option<i64> = s
        .conn
        .query_row("SELECT expires_at_ms FROM outbox WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(oexp, None);
    let iexp: Option<i64> = s
        .conn
        .query_row("SELECT expires_at_ms FROM inbox WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(iexp, None);
    // The sweep does not touch NULL-TTL legacy rows.
    assert_eq!(s.purge_expired(now_ms()).unwrap(), 0);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v13_to_v14() {
    // GROUP-FS F0.5: DB left by the v13 binary (mls_state with data).
    // After migrating to v14 the mls_state rows survive, and an empty
    // mls_groups table with an index on credential_pk appears.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        // Run all migrations up to v13 by hand.
        for (n, sql) in [
            (1, include_str!("migrations/0001_init.sql")),
            (2, include_str!("migrations/0002_send_id.sql")),
            (3, include_str!("migrations/0003_outbox_plaintext.sql")),
            (4, include_str!("migrations/0004_propagation_queue.sql")),
            (5, include_str!("migrations/0005_ephemeral_ttl.sql")),
            (6, include_str!("migrations/0006_nonce_journal.sql")),
            (7, include_str!("migrations/0007_reply_quote.sql")),
            (8, include_str!("migrations/0008_read_receipts.sql")),
            (9, include_str!("migrations/0009_reactions.sql")),
            (10, include_str!("migrations/0010_rosters.sql")),
            (11, include_str!("migrations/0011_roster_posts.sql")),
            (12, include_str!("migrations/0012_edit_delete.sql")),
            (13, include_str!("migrations/0013_mls_state.sql")),
        ] {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        // v13 data: one mls_state row will survive the migration.
        conn.execute(
            "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 1, 13000)",
            rusqlite::params![&[0x11u8; 32][..], b"v13-snap".as_ref()],
        )
        .unwrap();
    }
    let s = Store::open(&tmp, None).expect("re-open after v13");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // A v13 mls_state row does NOT survive: migration 21 (address widening)
    // clears mls_state entirely — the group's entry blob carries the dest_hashes of
    // the members, and with the old width it does not decode. The session
    // is recreated by handshake, so the loss is expected.
    let mls_rows: i64 = s
        .conn
        .query_row("SELECT COUNT(*) FROM mls_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mls_rows, 0, "migration 21 clears mls_state");
    // The new mls_groups table exists and is empty.
    let n: i64 = s
        .conn
        .query_row("SELECT COUNT(*) FROM mls_groups", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    // The index on credential_pk is created.
    let idx_count: i64 = s
        .conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'index' AND name = 'idx_mls_groups_cred'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx_count, 1);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v18_to_v19() {
    // PQ-BODY-1 P3-C: DB left by the v18 binary with a row in
    // known_destinations (before the pre-key column). After migrating to v19 the
    // row survives, the new column mlkem_prekey = NULL (the peer announced
    // before the upgrade ⇒ the offline PQ path is unavailable, an honest None).
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for (n, sql) in [
            (1, include_str!("migrations/0001_init.sql")),
            (2, include_str!("migrations/0002_send_id.sql")),
            (3, include_str!("migrations/0003_outbox_plaintext.sql")),
            (4, include_str!("migrations/0004_propagation_queue.sql")),
            (5, include_str!("migrations/0005_ephemeral_ttl.sql")),
            (6, include_str!("migrations/0006_nonce_journal.sql")),
            (7, include_str!("migrations/0007_reply_quote.sql")),
            (8, include_str!("migrations/0008_read_receipts.sql")),
            (9, include_str!("migrations/0009_reactions.sql")),
            (10, include_str!("migrations/0010_rosters.sql")),
            (11, include_str!("migrations/0011_roster_posts.sql")),
            (12, include_str!("migrations/0012_edit_delete.sql")),
            (13, include_str!("migrations/0013_mls_state.sql")),
            (14, include_str!("migrations/0014_mls_groups.sql")),
            (15, include_str!("migrations/0015_group_inbox.sql")),
            (16, include_str!("migrations/0016_inbound_spool.sql")),
            (17, include_str!("migrations/0017_attachments.sql")),
            (18, include_str!("migrations/0018_roster_blocks.sql")),
        ] {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO known_destinations \
                 (dest_hash, identity_pub, next_hop, hops, last_seen_ms) \
                 VALUES (?1, ?2, NULL, 0, 18000)",
            rusqlite::params![&[0x22u8; ADDRESS_LEN][..], &[0x33u8; 64][..]],
        )
        .unwrap();
    }
    let s = Store::open(&tmp, None).expect("re-open after v18");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    // The old row survived, the new column = NULL (point lookup + load_all).
    assert!(s
        .known_dest_prekey([0x22u8; ADDRESS_LEN])
        .unwrap()
        .is_none());
    let loaded = s.known_dest_load_all().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].dest_hash, [0x22u8; ADDRESS_LEN]);
    assert_eq!(loaded[0].identity_pub, vec![0x33u8; 64]);
    assert!(loaded[0].prekey.is_none());
    let _ = std::fs::remove_file(&tmp);
}

/// `PREKEY-ROTATION` S2, hard cutover: a v30 database holding a
/// static, seed-derived prekey of a peer. After the upgrade the old key is
/// gone from the raw column — checked by SQL, not through the API, because
/// the API would return `None` anyway for a row without the X25519 half —
/// and the two new columns exist and are empty, so the peer's part B
/// `ver=3` is pulled again.
#[test]
fn migrate_v30_to_v31_clears_the_static_prekey_and_adds_spk_columns() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let dest = [0x31u8; ADDRESS_LEN];
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 30) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        // The v30 INSERT shape: a bound peer with a static prekey.
        conn.execute(
            "INSERT INTO known_destinations \
                 (dest_hash, identity_pub, next_hop, hops, last_seen_ms, mlkem_prekey) \
                 VALUES (?1, ?2, NULL, 1, 30000, ?3)",
            rusqlite::params![
                &dest[..],
                &[0x44u8; min_identity::HYBRID_PUBLIC_LEN][..],
                &[0x55u8; 1568][..]
            ],
        )
        .unwrap();
    }

    let s = Store::open(&tmp, None).expect("re-open after v30");
    let (static_prekey, spk_x25519, spk_valid_until): (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i64>,
    ) = s
        .conn
        .query_row(
            "SELECT mlkem_prekey, prekey_x25519, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
            rusqlite::params![&dest[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row survives and the new columns exist");
    assert_eq!(
        static_prekey, None,
        "cutover left the static prekey in place"
    );
    assert_eq!(spk_x25519, None);
    assert_eq!(spk_valid_until, None);
    assert!(s.known_dest_prekey(dest).unwrap().is_none());

    // The rest of the row is untouched: the peer stays verified.
    let row = s.known_dest_get(dest).unwrap().expect("row survives");
    assert!(row.is_pq_bound());
    assert_eq!(row.hops, 1);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_v37_to_v38_drops_channel_rosters_and_keeps_groups() {
    // The old owner-only channel is gone as a roster policy;
    // a group roster and everything under it must survive.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let channel = [0xC1u8; 16];
    let group = [0x61u8; 16];
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 37) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        for (roster, policy) in [(channel, "channel"), (group, "group")] {
            conn.execute(
                "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
                     created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'owner', 1, 1)",
                rusqlite::params![&roster[..], &[1u8; 4][..], b"n".as_ref(), policy],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
                     VALUES (?1, ?2, 'member', 1)",
                rusqlite::params![&roster[..], &[2u8; 4][..]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO roster_posts (roster_id, source_hash, content, \
                     lxmf_timestamp_f64, received_at_ms) VALUES (?1, ?2, ?3, 1.0, 1)",
                rusqlite::params![&roster[..], &[3u8; 4][..], b"post".as_ref()],
            )
            .unwrap();
        }
    }

    let s = Store::open(&tmp, None).expect("re-open after v37");
    let rows_of = |table: &str, roster: &[u8; 16]| -> i64 {
        s.conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE roster_id = ?1"),
                rusqlite::params![&roster[..]],
                |r| r.get(0),
            )
            .unwrap()
    };
    for table in ["rosters", "roster_members", "roster_posts"] {
        assert_eq!(rows_of(table, &channel), 0, "{table}: channel row left");
        assert_eq!(rows_of(table, &group), 1, "{table}: group row lost");
    }
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-436: a row edited before v59 keeps its edit against an edit made
/// earlier than it was applied here, and gives way to a later one.
#[test]
fn migrate_v58_to_v59_orders_a_new_edit_after_an_old_one() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let peer = [0x5Au8; min_identity::ADDRESS_LEN];
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 58) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO inbox (from_hash, content, received_at_ms, read, \
                 lxmf_timestamp_f64, edit_content, edit_at_ms) \
                 VALUES (?1, ?2, 1, 0, 5.0, ?3, 2000000)",
            rusqlite::params![&peer[..], b"original".as_ref(), b"kept".as_ref()],
        )
        .unwrap();
    }

    let s = Store::open(&tmp, None).expect("re-open after v58");
    assert_eq!(
        s.inbox_set_edit(peer, 5.0, b"stale", 1500.0, 3_000_000)
            .unwrap(),
        0,
        "an edit made before the applied one loses"
    );
    assert_eq!(
        s.inbox_set_edit(peer, 5.0, b"later", 2500.0, 3_000_000)
            .unwrap(),
        1
    );
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-935: an upgraded node keeps no address of a file's correspondents:
/// the rows that hold them are dropped, and the table has no column for one.
/// An upload the sender recorded before has no key to show, so an unfinished
/// one is refused and a finished one keeps its state.
#[test]
fn migrate_v84_to_v85_forgets_who_sent_a_held_file_to_whom() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let (waiting, pending, held) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 84) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO pn_files (file_id, recipient, uploader, size, chunk_len, sealed_len, \
             created_at_ms) VALUES (?1, ?2, ?3, 10, 65536, 26, 1)",
            rusqlite::params![&waiting[..], &[0xB0u8; 24][..], &[0xA1u8; 24][..]],
        )
        .unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        for (id, state) in [(waiting, 4), (pending, 0), (held, 1)] {
            conn.execute(
                "INSERT INTO file_uploads (file_id, recipient, node, state, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, 1)",
                rusqlite::params![&id[..], &[0xB0u8; 24][..], &[0x9Au8; 24][..], state],
            )
            .unwrap();
        }
    }
    let store = Store::open(&tmp, None).expect("re-open after v84");
    assert_eq!(store.pn_files_bytes().unwrap(), 0, "the old rows are gone");
    let columns: Vec<String> = store
        .conn
        .prepare("SELECT name FROM pragma_table_info('pn_files')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(columns.contains(&"pull_commit".to_string()), "{columns:?}");
    for gone in ["recipient", "uploader"] {
        assert!(!columns.contains(&gone.to_string()), "{columns:?}");
    }
    let state = |id: [u8; 32]| -> (i64, bool) {
        store
            .conn
            .query_row(
                "SELECT state, put_key IS NULL FROM file_uploads WHERE file_id = ?1",
                rusqlite::params![&id[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(state(waiting), (2, true));
    assert_eq!(state(pending), (2, true));
    assert_eq!(state(held), (1, true));
    drop(store);
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-935: a pull recorded before v86 names a node and nothing to show it:
/// the node is forgotten and the file comes from the sender. The pull itself
/// stays where it stood.
#[test]
fn migrate_v85_to_v86_sends_an_old_pull_to_the_sender() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let (id, peer) = ([1u8; 32], [0xA1u8; 24]);
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 85) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO file_transfers (file_id, peer, state, next_segment, updated_at_ms, \
             holder) VALUES (?1, ?2, 2, 5, 1, ?3)",
            rusqlite::params![&id[..], &peer[..], &[0x9Au8; 24][..]],
        )
        .unwrap();
    }
    let store = Store::open(&tmp, None).expect("re-open after v85");
    let row: (i64, i64, bool, bool) = store
        .conn
        .query_row(
            "SELECT state, next_segment, holder IS NULL, pull_key IS NULL \
             FROM file_transfers WHERE file_id = ?1",
            rusqlite::params![&id[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row, (2, 5, true, true));
    drop(store);
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-426: a voice note of ours sent before v60 had no way to be reported
/// heard; NULL would put the "not heard" dot on every old voice of the
/// history. Unknown is not "not heard": the migration marks the old ones,
/// and a voice sent after it starts unheard.
#[test]
fn migrate_v59_to_v60_does_not_flag_old_voices_unheard() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let peer = [0x6Bu8; min_identity::ADDRESS_LEN];
    let insert = "INSERT INTO outbox (dest_hash, payload, created_at_ms, \
                  next_attempt_at_ms, voice) VALUES (?1, x'00', ?2, ?2, ?3)";
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 59) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        conn.execute(insert, rusqlite::params![&peer[..], 1_000i64, 1])
            .unwrap();
        conn.execute(insert, rusqlite::params![&peer[..], 2_000i64, 0])
            .unwrap();
        conn.execute(
            "INSERT INTO inbox (from_hash, content, received_at_ms, read, \
                 lxmf_timestamp_f64, voice) VALUES (?1, x'00', 4000, 1, 4.0, 1)",
            rusqlite::params![&peer[..]],
        )
        .unwrap();
    }

    let s = Store::open(&tmp, None).expect("re-open after v59");
    assert!(
        !s.inbox_mark_heard(peer, 4.0, 9_000, true).unwrap(),
        "an incoming voice from before v60 counts as reported: no receipt on its replay"
    );
    s.conn
        .execute(insert, rusqlite::params![&peer[..], 3_000i64, 1])
        .unwrap();
    let heard: Vec<(i64, Option<i64>)> = s
        .conn
        .prepare("SELECT created_at_ms, heard_at_ms FROM outbox ORDER BY created_at_ms")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        heard,
        vec![(1_000, Some(1_000)), (2_000, None), (3_000, None)],
        "the old voice is not flagged unheard; a plain message and a new voice stay NULL"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn migrate_upgrades_v23_to_v24_with_existing_mls_state_row() {
    // A-S1-RESTORE-SCAN-PREAUTH: DB left by the v23 binary with a row
    // in mls_state (before the epoch/fingerprint columns). The upgrade must neither
    // lose the snapshot nor start matching it with a random marker.
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    const OLD_PK: &[u8] = &[0x5Au8; 32];
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 23) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        // Exactly the INSERT shape that v23 had — without the new columns.
        conn.execute(
            "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 3, 23000)",
            rusqlite::params![OLD_PK, &b"pre-v24-snapshot"[..]],
        )
        .unwrap();
    }

    let mut s = Store::open(&tmp, None).expect("re-open after v23");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);

    // The snapshot and its CAS counter survived the migration.
    let row = s.mls_state_load(OLD_PK).unwrap().expect("row survived");
    assert_eq!(row.blob, b"pre-v24-snapshot");
    assert_eq!(row.version, 3);

    // A NULL index ⇒ the row matches nothing (fail-closed); the values
    // salt/blinded are not load-bearing here — a NULL index yields no candidates
    // regardless of them (RESTORE-MARKER-UNLINKABLE, wave 4 arm N).
    assert!(s
        .mls_state_find_by_marker(
            0,
            &[0x00; mls_state::MLS_RESTORE_SALT_LEN],
            &[0x00; mls_state::MLS_FINGERPRINT_LEN]
        )
        .unwrap()
        .is_none());
    assert!(s
        .mls_state_find_by_marker(
            3,
            &[0xFF; mls_state::MLS_RESTORE_SALT_LEN],
            &[0xFF; mls_state::MLS_FINGERPRINT_LEN]
        )
        .unwrap()
        .is_none());

    // The first write-through after the upgrade fills the index; the CAS chain
    // continues with the preserved version=3.
    let new_v = s
        .mls_state_save_cas(
            OLD_PK,
            b"post-v24-snapshot",
            3,
            Some(mls_state::MlsStateIndex {
                epoch: 9,
                fingerprint: [0x77; mls_state::MLS_FINGERPRINT_LEN],
            }),
        )
        .unwrap();
    assert_eq!(new_v, 4);
    // Load-bearing: blinded must be computed from the REAL fingerprint
    // (0x77) with the same salt — otherwise the test would stop checking that
    // the index write-through is actually found by the marker.
    let salt = [0x88u8; mls_state::MLS_RESTORE_SALT_LEN];
    let blinded = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update([0x77u8; mls_state::MLS_FINGERPRINT_LEN]);
        hasher.update(salt);
        let digest = hasher.finalize();
        let mut out = [0u8; mls_state::MLS_FINGERPRINT_LEN];
        out.copy_from_slice(&digest[..mls_state::MLS_FINGERPRINT_LEN]);
        out
    };
    assert_eq!(
        s.mls_state_find_by_marker(9, &salt, &blinded).unwrap(),
        Some(OLD_PK.to_vec())
    );
    let _ = std::fs::remove_file(&tmp);
}

/// `OUTBOX-PAYLOAD-KIND`: the v30 backfill classifies rows a v29 binary
/// left behind by the SAME rules `process_outbox_row` sniffed with before
/// the column existed.
///
/// `retired_sniff` below is that sniff, copied from `min-node` at the
/// commit that removed it, with the envelope half going through the real
/// `parse_envelope_outer`. Every plaintext row is checked three ways: the
/// label the corpus was built for, the retired sniff, and what the SQL
/// wrote — so a vacuous reference sniff cannot make the comparison pass.
/// The corpus sits on the boundaries the sniff draws (header length exact
/// and one short, stamp tail exact and one short, unknown version, foreign
/// dest, a prefix shorter than the address, both rules matching at once).
///
/// Sealed rows are the documented loss: SQL sees ciphertext, so the
/// backfill cannot read what they hold and marks them `Empty` (replay
/// kills them fail-closed). The sealed row here really is a raw LXMF wire
/// once decrypted — the scene check proves the loss is the rule, not an
/// accident of the corpus.
#[test]
fn migration_backfills_payload_kind_like_the_retired_sniff() {
    use crate::outbox::PayloadKind;
    use min_crypto::propagation::{
        parse_envelope_outer, ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN,
        PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED,
        PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
    };

    fn retired_sniff(dest: &[u8; ADDRESS_LEN], payload: &[u8]) -> PayloadKind {
        if payload.is_empty() {
            return PayloadKind::Empty;
        }
        if payload.get(..dest.len()) == Some(&dest[..]) {
            return PayloadKind::RawLxmf;
        }
        if parse_envelope_outer(payload)
            .map(|outer| outer.dest_hash == *dest)
            .unwrap_or(false)
        {
            return PayloadKind::PropagationEnvelope;
        }
        PayloadKind::DataPacket
    }
    fn envelope(version: u8, dest: &[u8; ADDRESS_LEN], len: usize) -> Vec<u8> {
        let mut out = vec![PROPAGATION_ENVELOPE_PREFIX, version];
        out.extend_from_slice(dest);
        out.resize(len, 0xE7);
        out
    }

    let dest: [u8; ADDRESS_LEN] = std::array::from_fn(|i| 0x10 + i as u8);
    let other: [u8; ADDRESS_LEN] = std::array::from_fn(|i| 0x80 + i as u8);
    // Both rules match: the payload starts with this dest AND parses as an
    // envelope addressed to it. The sniff checked raw LXMF first.
    let both: [u8; ADDRESS_LEN] =
        std::array::from_fn(|i| [PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ][i % 2]);
    let header = PROPAGATION_ENVELOPE_HEADER_LEN;
    let stamped = header + ENVELOPE_STAMP_LEN;
    let data_packet = [&[0x00, 0x00][..], &dest[..], &[0x00], &[0xD5; 40]].concat();
    let raw_lxmf = [&dest[..], &[0xA1; 64][..]].concat();

    let corpus: Vec<(&str, [u8; ADDRESS_LEN], Vec<u8>, PayloadKind)> = vec![
        ("empty", dest, Vec::new(), PayloadKind::Empty),
        (
            "data-packet",
            dest,
            data_packet.clone(),
            PayloadKind::DataPacket,
        ),
        ("raw-lxmf", dest, raw_lxmf.clone(), PayloadKind::RawLxmf),
        (
            "envelope-v3-header-exact",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_PQ, &dest, header),
            PayloadKind::PropagationEnvelope,
        ),
        (
            "envelope-v3-one-short",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_PQ, &dest, header - 1),
            PayloadKind::DataPacket,
        ),
        (
            "envelope-v4-stamp-exact",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, &dest, stamped),
            PayloadKind::PropagationEnvelope,
        ),
        (
            "envelope-v4-stamp-one-short",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, &dest, stamped - 1),
            PayloadKind::DataPacket,
        ),
        (
            "envelope-unknown-version",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED + 1, &dest, stamped),
            PayloadKind::DataPacket,
        ),
        (
            "envelope-foreign-dest",
            dest,
            envelope(PROPAGATION_ENVELOPE_VER_PQ, &other, header + 8),
            PayloadKind::DataPacket,
        ),
        (
            "prefix-shorter-than-address",
            dest,
            dest[..ADDRESS_LEN / 2].to_vec(),
            PayloadKind::DataPacket,
        ),
        (
            "both-rules-match",
            both,
            envelope(PROPAGATION_ENVELOPE_VER_PQ, &both, header + 8),
            PayloadKind::RawLxmf,
        ),
    ];
    // Scene: the "both" payload really satisfies both rules.
    let (_, both_dest, both_payload, _) = &corpus[corpus.len() - 1];
    assert_eq!(&both_payload[..ADDRESS_LEN], &both_dest[..]);
    assert!(parse_envelope_outer(both_payload).is_ok_and(|o| o.dest_hash == *both_dest));
    for (name, row_dest, payload, label) in &corpus {
        assert_eq!(
            retired_sniff(row_dest, payload),
            *label,
            "corpus '{name}' is not where it was meant to be"
        );
    }

    const DEK: [u8; 32] = [0x3D; 32];
    let sealed_raw_lxmf = seal_with(Some(&DEK), cells::OUTBOX_PAYLOAD, &raw_lxmf);
    assert!(min_crypto::at_rest::is_sealed(&sealed_raw_lxmf));

    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let mut ids = Vec::new();
    let sealed_id;
    {
        let conn = Connection::open(&tmp).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 29) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![n],
            )
            .unwrap();
        }
        // The v29 INSERT shape — no payload_kind column yet.
        let insert = |row_dest: &[u8; ADDRESS_LEN], payload: &[u8], status: &str| {
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
                     next_attempt_at_ms) VALUES (?1, ?2, ?3, 1, 1000, 1000)",
                rusqlite::params![&row_dest[..], payload, status],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        for (i, (_, row_dest, payload, _)) in corpus.iter().enumerate() {
            // Status must not matter to the classification.
            let status = ["pending", "in_flight", "dead"][i % 3];
            ids.push(insert(row_dest, payload, status));
        }
        sealed_id = insert(&dest, &sealed_raw_lxmf, "in_flight");
    }

    // Unsealed payloads live only in a store without a DEK
    // (`DekState::Absent`); under a DEK they are refused (TASK-174).
    let s = Store::open(&tmp, None).expect("re-open after v29");
    let v: i64 = s
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);

    let mut checked = 0;
    for ((name, row_dest, payload, _), id) in corpus.iter().zip(&ids) {
        let row = s
            .outbox_get(*id)
            .unwrap()
            .expect("row survived the migration");
        assert_eq!(&row.payload, payload, "'{name}': payload changed");
        assert_eq!(
            row.payload_kind,
            retired_sniff(row_dest, payload),
            "'{name}': backfill diverged from the captured sniff"
        );
        checked += 1;
    }
    assert_eq!(
        checked,
        corpus.len(),
        "execution note: not all rows were checked"
    );

    let sealed = s.outbox_get(sealed_id).unwrap().unwrap();
    assert_eq!(
        open_with(Some(&DEK), cells::OUTBOX_PAYLOAD, &sealed.payload).unwrap(),
        raw_lxmf,
        "scene: exactly the raw LXMF was sealed"
    );
    assert_eq!(
        sealed.payload_kind,
        PayloadKind::Empty,
        "cannot read the sealed SQL row — fail-closed Empty"
    );
    drop(s);
    let _ = std::fs::remove_file(&tmp);
}

/// `FFI-STORE-OPEN-IS-A-WRITE-TX`: opening a DB whose schema is already current
/// must not take the write lock. The instrument is a second connection
/// holding RESERVED (`BEGIN IMMEDIATE`): before the fix `migrate()`
/// unconditionally wrote `PRAGMA user_version`, and the open hung for the whole
/// `busy_timeout` (5000 ms) and then failed with `SQLITE_BUSY`.
#[test]
fn open_on_current_schema_takes_no_write_lock() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    // The first open creates the schema (a write is legitimate here).
    drop(Store::open(&tmp, None).expect("create"));

    let writer = Connection::open(&tmp).unwrap();
    writer.execute_batch("PRAGMA busy_timeout = 0;").unwrap();
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap(); // RESERVED-lock

    let t0 = std::time::Instant::now();
    let opened = Store::open(&tmp, None);
    let waited = t0.elapsed();

    writer.execute_batch("ROLLBACK;").unwrap();
    drop(writer);

    assert!(
        opened.is_ok(),
        "opening under someone else's write-lock must pass, got {:?}",
        opened.err()
    );
    assert!(
        waited < std::time::Duration::from_millis(500),
        "opening waited for the write-lock: {waited:?} (busy_timeout = 5000 ms)"
    );
    // Evidence of execution: the schema is in place, not "an empty DB opened".
    let store = opened.unwrap();
    let v: i64 = store
        .conn
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, LATEST_SCHEMA_VERSION);
    drop(store);
    let _ = std::fs::remove_file(&tmp);
}

/// TASK-303 STORE1-6: a DB written by a newer build (an APK rolled back)
/// is refused, not opened. `migrate()` used to run no migration, write
/// the older version into `user_version` and hand the schema to code that
/// does not know it.
#[test]
fn a_schema_newer_than_this_build_is_refused() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    drop(Store::open(&tmp, None).expect("create"));
    let newer = LATEST_SCHEMA_VERSION + 1;
    let conn = Connection::open(&tmp).unwrap();
    conn.execute("INSERT INTO schema_version (version) VALUES (?1)", [newer])
        .unwrap();
    conn.pragma_update(None, "user_version", newer).unwrap();
    drop(conn);

    let reopened = Store::open(&tmp, None);
    assert!(
        matches!(reopened, Err(StoreError::NewerSchema { found, .. }) if found == newer),
        "{:?}",
        reopened.as_ref().err()
    );
    let conn = Connection::open(&tmp).unwrap();
    let uv: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, newer, "the newer version must stay recorded");
    drop(conn);
    let _ = std::fs::remove_file(&tmp);
}

/// The fast path must not swallow a real migration: a DB with a
/// lagging `user_version` under a full `schema_version` gets repaired.
#[test]
fn stale_user_version_is_still_repaired_on_open() {
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    drop(Store::open(&tmp, None).expect("create"));

    let conn = Connection::open(&tmp).unwrap();
    conn.pragma_update(None, "user_version", 0i64).unwrap();
    drop(conn);

    let store = Store::open(&tmp, None).expect("reopen");
    let uv: i64 = store
        .conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(
        uv, LATEST_SCHEMA_VERSION,
        "the fast path skipped the user_version recovery"
    );
    drop(store);
    let _ = std::fs::remove_file(&tmp);
}

/// `CLI-STORE-DIR-AND-DB-WORLD-READABLE` (the "DB file" half):
/// `Connection::open` creates the file per umask — usually `0644`, i.e.
/// anyone on the machine can read message bodies when `dek=None`.
#[cfg(unix)]
#[test]
fn created_db_file_is_not_world_readable() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);

    let store = Store::open(&tmp, None).expect("open");
    // Evidence of execution: the file was actually created by this call.
    assert!(tmp.exists(), "DB not created — the scene is wrong");
    let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "DB mode {mode:o}, expected 600");

    // A second open of an existing file does not reset the mode.
    drop(store);
    let _ = Store::open(&tmp, None).expect("reopen");
    let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "reopening reset the mode: {mode:o}");

    let _ = std::fs::remove_file(&tmp);
}

/// Counterfactual of the mode: foreign `0644` set before us gets fixed.
#[cfg(unix)]
#[test]
fn preexisting_world_readable_db_is_hardened_on_open() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    drop(Store::open(&tmp, None).expect("create"));

    let mut perms = std::fs::metadata(&tmp).unwrap().permissions();
    perms.set_mode(0o644);
    std::fs::set_permissions(&tmp, perms).unwrap();
    assert_eq!(
        std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
        0o644,
        "scene: the file really became world-readable"
    );

    let _ = Store::open(&tmp, None).expect("reopen");
    assert_eq!(
        std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = std::fs::remove_file(&tmp);
}

/// A version-1 blob as the v1 writer left it on disk, sealed under
/// `[0x3D; 32]`. Nothing reads that format any more (TASK-174).
const V1_STORE_BLOB: &str = "4d4e4b3101c95b341fbde8fcd7872cbc61018a9c9e4576c7e5307153b1d6c5f3b190d86f5c8585568e91763f64b83e45787407348d224bce69a74822db3d71667b6395f9c314996f00c90c8d42ada2d204f7bd631b";

/// A v1 value under its own key does not open: the store reads v2 only.
#[test]
fn version_1_value_is_refused() {
    const DEK: [u8; 32] = [0x3D; 32];
    let tmp = tempdir_path();
    let _ = std::fs::remove_file(&tmp);
    let s = Store::open(&tmp, Some(DEK)).expect("keyed open");
    s.inbox_insert([7u8; ADDRESS_LEN], None, b"v2 inbox content", 1_000)
        .unwrap();
    assert_eq!(
        s.inbox_list(10).unwrap()[0].content,
        b"v2 inbox content",
        "control: a v2 value opens"
    );
    s.conn
        .execute(
            "UPDATE inbox SET content = ?1",
            rusqlite::params![hex::decode(V1_STORE_BLOB).unwrap()],
        )
        .unwrap();
    assert!(
        matches!(s.inbox_list(10), Err(StoreError::Decrypt)),
        "a v1 value must not open"
    );
    drop(s);
    let _ = std::fs::remove_file(&tmp);
}

fn tempdir_path() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-store-test-{}-{}-{}.db",
        std::process::id(),
        now_ms(),
        n
    ));
    p
}
