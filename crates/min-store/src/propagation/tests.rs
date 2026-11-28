// SPDX-License-Identifier: Apache-2.0
use crate::Store;
use min_identity::ADDRESS_LEN;

const D1: &[u8] = &[0xA1; 16];
const D2: &[u8] = &[0xB2; 16];

fn tid(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

/// Width of the live ingest (`ingest_propagation_envelope` — the first 16 bytes of
/// `SHA-256(envelope)`); the sync protocol also addresses that width.
fn tid16(byte: u8) -> Vec<u8> {
    vec![byte; 16]
}

/// TASK-303 STORE1-5: an envelope that does not decrypt no longer blocks
/// its recipient's queue. It sat at the FIFO head, the listing failed,
/// and the delivery tick gave up on the whole queue every time.
#[test]
fn an_unreadable_envelope_does_not_block_the_queue() {
    let path = std::env::temp_dir().join(format!(
        "min-store-t303-prop-{}-{:?}.db",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&path);
    let s = Store::open(&path, Some([0x3C; 32])).unwrap();
    assert!(s.propagation_store(&tid16(1), D1, b"bad", 1, None).unwrap());
    assert!(s
        .propagation_store(&tid16(2), D1, b"good", 2, None)
        .unwrap());
    s.conn
        .execute(
            "UPDATE propagation_queue SET payload = x'00' WHERE transient_id = ?1",
            [tid16(1)],
        )
        .unwrap();

    let head = s.propagation_list_for_dest_limited(D1, 2).unwrap();
    assert_eq!(head.len(), 1);
    assert_eq!(head[0].payload, b"good");
    assert_eq!(s.unreadable_rows_skipped(), 1);
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: the instrument is **a counter of bytes
/// lifted across the API boundary**, not time.
///
/// These are the very bytes the caller (`deliver_propagation_queue`, 500 ms tick)
/// allocates and decrypts synchronously in `node_loop`; how many of them it then uses
/// shows against the cap `max_concurrent_deliveries` = 4.
/// The instrument boundary is stated: these are bytes leaving `Store`, not physical
/// SQLite reads (pages may be in the page cache), but allocations and
/// decryption are paid exactly here.
#[test]
fn limited_list_reads_only_the_head_of_the_queue() {
    const ENVELOPE_BYTES: usize = 256 * 1024;
    const QUEUED: usize = 5;
    const CAP: usize = 4;

    let s = Store::open_in_memory().unwrap();
    let body = vec![0x5A; ENVELOPE_BYTES];
    for i in 0..QUEUED {
        assert!(
            s.propagation_store(&tid16(i as u8), D1, &body, 1000 + i as i64, None)
                .unwrap(),
            "scene: row {i} really landed in the queue"
        );
    }

    let whole = s.propagation_list_for_dest(D1).unwrap();
    let head = s.propagation_list_for_dest_limited(D1, CAP).unwrap();

    // Execution proof: both arms went through the query, not returned empty.
    assert_eq!(
        whole.len(),
        QUEUED,
        "without a limit the whole queue is read"
    );
    assert_eq!(head.len(), CAP, "with a limit — exactly the ceiling");

    let whole_bytes: usize = whole.iter().map(|e| e.payload.len()).sum();
    let head_bytes: usize = head.iter().map(|e| e.payload.len()).sum();
    assert_eq!(whole_bytes, QUEUED * ENVELOPE_BYTES);
    assert_eq!(head_bytes, CAP * ENVELOPE_BYTES);
    assert!(
        head_bytes < whole_bytes,
        "the limit must cut bytes, not only rows"
    );

    // The TAIL is cut: the FIFO head is taken whole and in the same order.
    assert_eq!(
        head.iter()
            .map(|e| e.transient_id.clone())
            .collect::<Vec<_>>(),
        whole
            .iter()
            .take(CAP)
            .map(|e| e.transient_id.clone())
            .collect::<Vec<_>>(),
        "the limited selection is a prefix of the full one, not another part of it"
    );

    // `0` stays "no limit" — the old caller relies on it.
    assert_eq!(
        s.propagation_list_for_dest_limited(D1, 0).unwrap().len(),
        QUEUED
    );
}

#[test]
fn store_is_idempotent_by_transient_id() {
    let s = Store::open_in_memory().unwrap();
    assert!(s
        .propagation_store(&tid(1), D1, b"msg-1", 1000, Some(16))
        .unwrap());
    // Same transient_id — a duplicate, no-op.
    assert!(!s
        .propagation_store(&tid(1), D1, b"msg-1-dup", 2000, None)
        .unwrap());
    let list = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].payload, b"msg-1");
    assert_eq!(list[0].msg_size, 5);
    assert_eq!(list[0].stamp_value, Some(16));
}

#[test]
fn list_for_dest_is_fifo_and_isolated() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid(2), D1, b"second", 2000, None)
        .unwrap();
    s.propagation_store(&tid(1), D1, b"first", 1000, None)
        .unwrap();
    s.propagation_store(&tid(9), D2, b"other-dest", 1500, None)
        .unwrap();
    let list = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(list.len(), 2);
    // FIFO by received_at_ms.
    assert_eq!(list[0].payload, b"first");
    assert_eq!(list[1].payload, b"second");
    // D2 did not leak into D1's query result.
    assert_eq!(s.propagation_list_for_dest(D2).unwrap().len(), 1);
}

/// G1: the index returns the smallest first (port of LXMF's sort) and is cut
/// by the limit. Bodies are not read — otherwise listing one queue would cost
/// decryption of the whole queue.
#[test]
fn index_is_size_ascending_and_capped() {
    let s = Store::open_in_memory().unwrap();
    let big = vec![0u8; 3000];
    let mid = vec![0u8; 900];
    let small = vec![0u8; 50];
    s.propagation_store(&tid16(1), D1, &big, 1000, None)
        .unwrap();
    s.propagation_store(&tid16(2), D1, &small, 1001, None)
        .unwrap();
    s.propagation_store(&tid16(3), D1, &mid, 1002, None)
        .unwrap();
    s.propagation_store(&tid16(9), D2, &small, 1003, None)
        .unwrap();

    let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
    assert_eq!(
        idx.entries.iter().map(|(_, sz)| *sz).collect::<Vec<_>>(),
        vec![50, 900, 3000],
        "small first"
    );
    assert_eq!(idx.entries[0].0, tid16(2));
    assert_eq!(idx.skipped_foreign_width, 0);
    // The other recipient's queue did not leak in.
    assert!(idx.entries.iter().all(|(t, _)| *t != tid16(9)));

    let capped = s.propagation_index_for_dest(D1, 16, 2).unwrap();
    assert_eq!(capped.entries.len(), 2);
    assert_eq!(capped.entries[0].0, tid16(2));
}

/// A row with a foreign `transient_id` width (the dead batch path wrote 32 bytes)
/// does not reach sync: the protocol encodes ids at a fixed width.
#[test]
fn index_skips_foreign_transient_id_width() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid(1), D1, b"legacy-32b-id", 1000, None)
        .unwrap();
    s.propagation_store(&tid16(2), D1, b"live-16b-id", 1001, None)
        .unwrap();
    let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
    assert_eq!(idx.entries.len(), 1);
    assert_eq!(idx.entries[0].0, tid16(2));
    assert_eq!(
        idx.skipped_foreign_width, 1,
        "the skip is visible as a number, not as silence"
    );
}

/// `PROP-SYNC-LEGACY-TID`: migration 0026 recomputes the 32-byte
/// `transient_id` of the dead batch path into the live 16 bytes, and the row becomes
/// visible to sync.
///
/// The expected id is computed HERE from the stored bytes by the live rule
/// (`SHA-256(payload)[..16]`), not taken by truncating what was written —
/// otherwise the check would be circular: it would only confirm that
/// `substr` can cut. A match proves the migration's premise itself:
/// the 32-byte id was the FULL hash of the same bytes, and the 16-byte one is its prefix.
///
/// The control arm is [`index_skips_foreign_transient_id_width`] above: the same
/// row placed into an already migrated DB (the migration is one-shot and is not
/// re-run) stays invisible — `skipped_foreign_width = 1`,
/// `entries = 1`. Here, after the recompute — `0` and `2`.
#[test]
fn migration_0026_recovers_legacy_transient_id_width() {
    use sha2::{Digest, Sha256};

    // Address of the post-0021 width: rows of another width were already removed
    // by the cutover 16→24.
    let dest = [0xC3u8; 24];
    let legacy_payload = b"legacy-batch-lxmf-wire".as_slice();
    let live_payload = b"live-envelope".as_slice();
    let legacy_tid_32 = Sha256::digest(legacy_payload).to_vec(); // min_lxmf::transient_id
    let live_tid_16 = Sha256::digest(live_payload)[..16].to_vec(); // live ingest
    let recovered_tid_16 = Sha256::digest(legacy_payload)[..16].to_vec();
    assert_eq!(legacy_tid_32.len(), 32);

    let path = {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-prop0026-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    };
    let _ = std::fs::remove_file(&path);

    // A DB left by the previous binary: schema is exactly v25, and the queue holds both
    // widths. The old schema is built from `MIGRATIONS`, not from a copy of the SQL —
    // a copy would silently drift from reality.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 25) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [version],
            )
            .unwrap();
        }
        for (tid, payload) in [
            (&legacy_tid_32, legacy_payload),
            (&live_tid_16, live_payload),
        ] {
            conn.execute(
                "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, 1000, ?4, NULL)",
                rusqlite::params![tid, dest, payload, payload.len() as i64],
            )
            .unwrap();
        }
    }

    // Opening with live code = running migration 0026.
    let store = Store::open(&path, None).unwrap();
    let idx = store.propagation_index_for_dest(&dest, 16, 0).unwrap();
    assert_eq!(
        idx.skipped_foreign_width, 0,
        "after recount no invisible rows remain in sync"
    );
    assert_eq!(
        idx.entries.len(),
        2,
        "BOTH records are visible, not only the live one"
    );
    let ids: Vec<Vec<u8>> = idx.entries.iter().map(|(t, _)| t.clone()).collect();
    assert!(
        ids.contains(&recovered_tid_16),
        "the restored id = SHA-256(stored bytes)[..16], as in the live ingest"
    );
    assert!(ids.contains(&live_tid_16));
    // The envelope is fetched by the recovered id — the id is not merely "the right
    // length"; it addresses the same row.
    assert_eq!(
        store
            .propagation_get_for_dest(&recovered_tid_16, &dest)
            .unwrap()
            .as_deref(),
        Some(legacy_payload)
    );
    let _ = std::fs::remove_file(&path);
}

/// The envelope can only be fetched by YOUR OWN address: naming a foreign
/// `transient_id` is not enough (the check is in SQL).
#[test]
fn get_for_dest_refuses_someone_elses_envelope() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid16(1), D1, b"for-d1", 1000, None)
        .unwrap();
    assert_eq!(
        s.propagation_get_for_dest(&tid16(1), D1)
            .unwrap()
            .as_deref(),
        Some(&b"for-d1"[..])
    );
    assert!(
        s.propagation_get_for_dest(&tid16(1), D2).unwrap().is_none(),
        "a foreign address does not open the envelope"
    );
    assert!(s.propagation_get_for_dest(&tid16(7), D1).unwrap().is_none());
}

/// SEC-14: a single fetch decrypts the same way as a list fetch —
/// otherwise sync would hand the recipient a sealed blob instead of the envelope.
#[test]
fn get_for_dest_opens_sealed_payload() {
    let path = {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-propget-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    };
    let store = Store::open(&path, Some([0x5A; 32])).unwrap();
    store
        .propagation_store(&tid16(1), D1, b"sealed-envelope", 1000, None)
        .unwrap();
    assert_eq!(
        store
            .propagation_get_for_dest(&tid16(1), D1)
            .unwrap()
            .as_deref(),
        Some(&b"sealed-envelope"[..])
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delete_acks_one_and_reports_presence() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid(1), D1, b"x", 1000, None).unwrap();
    assert!(s.propagation_delete(&tid(1), 2000).unwrap());
    assert!(s.propagation_list_for_dest(D1).unwrap().is_empty());
    // Repeated delete — nothing to delete.
    assert!(!s.propagation_delete(&tid(1), 3000).unwrap());
}

/// SEC-14: payload is sealed at rest when a DEK is present. Check that
/// the raw SELECT returns the MNK1 marker (sealed format), while
/// `propagation_list_for_dest` still returns the open plaintext.
#[test]
fn sec14_payload_sealed_at_rest_with_dek() {
    let path = {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec14-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    };
    let store = Store::open(&path, Some([0x88; 32])).unwrap();
    store
        .propagation_store(&tid(1), D1, b"secret-lxmf-bytes", 1000, None)
        .unwrap();
    // Read-back via the API — open.
    let list = store.propagation_list_for_dest(D1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].payload, b"secret-lxmf-bytes");
    // Raw read-back from the DB — sealed (MNK1 marker).
    let raw_blob: Vec<u8> = store
        .conn
        .query_row(
            "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
            [tid(1)],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        min_crypto::at_rest::is_sealed(&raw_blob),
        "payload must be sealed (MNK1 marker), got {:?}",
        &raw_blob[..raw_blob.len().min(8)]
    );
    // msg_size — the size of the OPEN payload, not of the sealed blob.
    assert_eq!(list[0].msg_size, b"secret-lxmf-bytes".len() as i64);
    let _ = std::fs::remove_file(&path);
}

/// SEC-14: an unsealed payload under a DEK is refused, not migrated
/// (TASK-174).
#[test]
fn sec14_unsealed_payload_under_a_dek_is_refused() {
    let path = {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec14-unsealed-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    };
    let store = Store::open(&path, Some([0x77; 32])).unwrap();
    store
        .propagation_store(&tid(1), D1, b"payload", 1000, None)
        .unwrap();
    assert_eq!(
        store.propagation_list_for_dest(D1).unwrap()[0].payload,
        b"payload",
        "control"
    );
    store
        .conn
        .execute(
            "UPDATE propagation_queue SET payload = ?1 WHERE transient_id = ?2",
            rusqlite::params![b"planted".to_vec(), tid(1)],
        )
        .unwrap();
    assert!(matches!(
        store.propagation_list_for_dest(D1),
        Err(crate::StoreError::Decrypt)
    ));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gc_evicts_only_expired() {
    let s = Store::open_in_memory().unwrap();
    let now = 1_000_000i64;
    let ttl = 30 * 24 * 60 * 60 * 1000i64; // 30 days in ms
    s.propagation_store(&tid(1), D1, b"old", now - ttl - 1, None)
        .unwrap();
    s.propagation_store(&tid(2), D1, b"fresh", now - 1000, None)
        .unwrap();
    let removed = s.propagation_gc(now, ttl).unwrap();
    assert_eq!(removed, 1);
    let list = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].payload, b"fresh");
}

#[test]
fn caps_disabled_by_zero_keep_everything() {
    let s = Store::open_in_memory().unwrap();
    for i in 0..5u8 {
        s.propagation_store(&tid(i), D1, &vec![i; 1000], 1000 + i as i64, None)
            .unwrap();
    }
    assert_eq!(s.propagation_total_bytes().unwrap(), 5000);
    assert_eq!(s.propagation_evict_to_fit(2000, 0, 0).unwrap(), 0);
    assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 5);
}

#[test]
fn total_cap_evicts_heaviest_first() {
    // Same size ⇒ the weight decides: the oldest goes first
    // (port of `LXMRouter.get_weight` — age × size).
    let s = Store::open_in_memory().unwrap();
    let day = 24 * 60 * 60 * 1000i64;
    let now = 100 * day;
    s.propagation_store(&tid(1), D1, &vec![1; 1000], now - 40 * day, None)
        .unwrap(); // oldest
    s.propagation_store(&tid(2), D1, &vec![2; 1000], now - 20 * day, None)
        .unwrap();
    s.propagation_store(&tid(3), D1, &vec![3; 1000], now - day, None)
        .unwrap(); // newest

    let removed = s.propagation_evict_to_fit(now, 2000, 0).unwrap();
    assert_eq!(removed, 1, "one row was enough to fit under the ceiling");
    let left: Vec<_> = s
        .propagation_list_for_dest(D1)
        .unwrap()
        .into_iter()
        .map(|e| e.transient_id)
        .collect();
    assert!(!left.contains(&tid(1)), "the oldest was evicted");
    assert!(left.contains(&tid(2)) && left.contains(&tid(3)));
    assert!(s.propagation_total_bytes().unwrap() <= 2000);
}

#[test]
fn size_outweighs_age_at_equal_age() {
    // With equal age the weight = size ⇒ the large one goes.
    let s = Store::open_in_memory().unwrap();
    let now = 10_000_000i64;
    s.propagation_store(&tid(1), D1, &vec![1; 5000], now - 1000, None)
        .unwrap();
    s.propagation_store(&tid(2), D1, &vec![2; 500], now - 1000, None)
        .unwrap();

    assert_eq!(s.propagation_evict_to_fit(now, 1000, 0).unwrap(), 1);
    let left = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        left[0].transient_id,
        tid(2),
        "the large one evicted, the small one alive"
    );
}

#[test]
fn age_counts_in_four_day_units() {
    // TASK-263: LXMF weighs age in units of four days. A three-day-old
    // message is still at the floor weight 1, so a fresh one twice its
    // size is heavier; counted in days, the old one would be.
    let s = Store::open_in_memory().unwrap();
    let day = 24 * 60 * 60 * 1000i64;
    let now = 100 * day;
    s.propagation_store(&tid(1), D1, &vec![1; 1000], now - 3 * day, None)
        .unwrap();
    s.propagation_store(&tid(2), D1, &vec![2; 2000], now, None)
        .unwrap();

    assert_eq!(s.propagation_evict_to_fit(now, 2000, 0).unwrap(), 1);
    let left = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].transient_id, tid(1), "the fresh, larger one goes");
}

#[test]
fn per_dest_cap_does_not_touch_other_recipients() {
    // A flood to ONE address must not evict another queue — exactly what
    // is absent in LXMF (there is only a global cap).
    let s = Store::open_in_memory().unwrap();
    let now = 10_000_000i64;
    for i in 0..4u8 {
        s.propagation_store(
            &tid(i),
            D1,
            &vec![i; 1000],
            now - 1000 * (i as i64 + 1),
            None,
        )
        .unwrap();
    }
    s.propagation_store(&tid(200), D2, b"victim", now - 500, None)
        .unwrap();

    let removed = s.propagation_evict_to_fit(now, 0, 2000).unwrap();
    assert_eq!(removed, 2, "the overfull address squeezed to the ceiling");
    assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 2);
    assert_eq!(
        s.propagation_list_for_dest(D2).unwrap().len(),
        1,
        "a foreign queue untouched"
    );
}

/// `PROP-NODE-STATS-ABSENT`: the snapshot answers "how much is stored" and
/// distinguishes an empty queue from a queue with epoch 0.
#[test]
fn stats_answer_how_much_is_queued() {
    use crate::propagation::PropagationStats;
    let store = Store::open_in_memory().unwrap();
    assert_eq!(
        store.propagation_stats().unwrap(),
        PropagationStats {
            rows: 0,
            bytes: 0,
            dests: 0,
            oldest_received_at_ms: None,
        },
        "on an empty queue `oldest` = None, not 0"
    );

    store
        .propagation_store(&tid16(1), D1, &[0u8; 100], 5_000, None)
        .unwrap();
    store
        .propagation_store(&tid16(2), D1, &[0u8; 30], 7_000, None)
        .unwrap();
    store
        .propagation_store(&tid16(3), D2, &[0u8; 7], 3_000, None)
        .unwrap();
    // A duplicate by transient_id is not counted twice.
    store
        .propagation_store(&tid16(3), D2, &[0u8; 7], 9_000, None)
        .unwrap();

    // Four quantities that are certainly different numbers — swapped
    // columns are visible, not masking each other.
    assert_eq!(
        store.propagation_stats().unwrap(),
        PropagationStats {
            rows: 3,
            bytes: 137,
            dests: 2,
            oldest_received_at_ms: Some(3_000),
        }
    );
}

/// `seen_at_ms` of one seen row, read by SQL: the API answers only
/// "is it there", and these tests also check WHEN it was recorded.
fn seen_at(s: &Store, transient_id: &[u8]) -> Option<i64> {
    use rusqlite::OptionalExtension;
    s.conn
        .query_row(
            "SELECT seen_at_ms FROM propagation_seen WHERE transient_id = ?1",
            [transient_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

fn temp_db_path(tag: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-store-{tag}-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    p
}

/// `PROP-SEEN-TABLE` risk R5: the table stores the id and a time, and
/// nothing that says who sent it, to whom, or from which peer.
#[test]
fn seen_table_has_exactly_two_columns() {
    let s = Store::open_in_memory().unwrap();
    let columns: Vec<String> = {
        let mut stmt = s
            .conn
            .prepare("SELECT name FROM pragma_table_info('propagation_seen') ORDER BY cid")
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
    };
    assert_eq!(
        columns,
        vec!["transient_id".to_string(), "seen_at_ms".to_string()],
        "a new column here is provenance on disk — see risk R5 of the plan"
    );
}

#[test]
fn delete_records_the_deleted_id_as_seen() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid16(1), D1, b"x", 1000, None)
        .unwrap();
    assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());

    assert!(s.propagation_delete(&tid16(1), 5_000).unwrap());
    assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
    assert_eq!(seen_at(&s, &tid16(1)), Some(5_000));

    // An id the queue never held is not recorded: seen means "left THIS
    // queue", not "someone mentioned it".
    assert!(!s.propagation_delete(&tid16(2), 6_000).unwrap());
    assert!(!s.propagation_seen_contains(&tid16(2)).unwrap());
}

#[test]
fn gc_records_expired_ids_as_seen_and_leaves_fresh_ones_alone() {
    let s = Store::open_in_memory().unwrap();
    let now = 100_000_000i64;
    let ttl = 1_000_000i64;
    s.propagation_store(&tid16(1), D1, b"old", now - ttl - 1, None)
        .unwrap();
    s.propagation_store(&tid16(2), D1, b"fresh", now - 1, None)
        .unwrap();

    assert_eq!(s.propagation_gc(now, ttl).unwrap(), 1);
    assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
    assert_eq!(
        seen_at(&s, &tid16(1)),
        Some(now),
        "seen time is the moment the row left, not when it arrived"
    );
    assert!(
        !s.propagation_seen_contains(&tid16(2)).unwrap(),
        "a row still in the queue is not seen"
    );
}

/// The deviation from LXMF: the caps push a row out without recording it.
#[test]
fn eviction_records_nothing() {
    let s = Store::open_in_memory().unwrap();
    s.propagation_store(&tid16(1), D1, &[0u8; 100], 1000, None)
        .unwrap();
    assert_eq!(s.propagation_evict_to_fit(2000, 1, 0).unwrap(), 1);
    assert!(!s.propagation_contains(&tid16(1)).unwrap());
    assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
}

#[test]
fn seen_gc_forgets_older_than_ttl_and_keeps_younger() {
    let s = Store::open_in_memory().unwrap();
    let now = 100_000_000i64;
    let ttl = 1_000_000i64;
    for (byte, seen_at_ms) in [(1u8, now - ttl - 1), (2, now - ttl), (3, now - 1)] {
        s.propagation_store(&tid16(byte), D1, b"x", 1000, None)
            .unwrap();
        assert!(s.propagation_delete(&tid16(byte), seen_at_ms).unwrap());
    }

    assert_eq!(s.propagation_seen_gc(now, ttl).unwrap(), 1);
    assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
    assert!(
        s.propagation_seen_contains(&tid16(2)).unwrap(),
        "exactly TTL old is kept, same boundary as the queue GC"
    );
    assert!(s.propagation_seen_contains(&tid16(3)).unwrap());
}

/// The reason for a durable table (decision 2026-09-08): an in-memory
/// set would forget everything on restart.
#[test]
fn seen_survives_reopening_the_database() {
    let path = temp_db_path("prop-seen-reopen");
    {
        let s = Store::open(&path, None).unwrap();
        s.propagation_store(&tid16(1), D1, b"x", 1000, None)
            .unwrap();
        assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
    }
    let s = Store::open(&path, None).unwrap();
    assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
    assert_eq!(seen_at(&s, &tid16(1)), Some(2000));
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// Upgrade from v31: queued rows survive, the seen table starts empty.
#[test]
fn migration_0032_keeps_the_queue_and_starts_seen_empty() {
    let path = temp_db_path("prop0032");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 31) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [version],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO propagation_queue \
                 (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                 VALUES (?1, ?2, ?3, 1000, 3, NULL)",
            rusqlite::params![tid16(1), D1, b"old"],
        )
        .unwrap();
    }

    let s = Store::open(&path, None).unwrap();
    let list = s.propagation_list_for_dest(D1).unwrap();
    assert_eq!(list.len(), 1, "the queued row survived the upgrade");
    assert_eq!(list[0].payload, b"old");
    let seen_rows: i64 = s
        .conn
        .query_row("SELECT COUNT(*) FROM propagation_seen", [], |r| r.get(0))
        .unwrap();
    assert_eq!(seen_rows, 0);
    drop(s);
    let _ = std::fs::remove_file(&path);
}

const PEER: [u8; min_identity::ADDRESS_LEN] = [0xE1; min_identity::ADDRESS_LEN];

fn rowid_of(s: &Store, transient_id: &[u8]) -> i64 {
    s.conn
        .query_row(
            "SELECT rowid FROM propagation_queue WHERE transient_id = ?1",
            [transient_id],
            |r| r.get(0),
        )
        .unwrap()
}

fn page_ids(page: &[(i64, Vec<u8>)]) -> Vec<Vec<u8>> {
    page.iter().map(|(_, t)| t.clone()).collect()
}

/// `PROP-PEER-CURSOR` (plan step 4, arm a): SQLite hands a new row the
/// rowid of a deleted maximum row, so a rowid cursor would never offer it.
/// The receipt sequence does not go back.
#[test]
fn a_row_inserted_after_the_maximum_is_deleted_is_after_the_cursor() {
    let s = Store::open_in_memory().unwrap();
    for byte in 1..=3u8 {
        assert!(s
            .propagation_store(&tid16(byte), D1, b"x", 1000 + byte as i64, None)
            .unwrap());
    }
    let page = s.propagation_page_after(0, 0).unwrap();
    assert_eq!(page_ids(&page), vec![tid16(1), tid16(2), tid16(3)]);
    let through = page.last().unwrap().0;
    s.propagation_peer_cursor_advance(&PEER, through).unwrap();

    let max_rowid = rowid_of(&s, &tid16(3));
    assert!(s.propagation_delete(&tid16(3), 2000).unwrap());
    assert!(s
        .propagation_store(&tid16(4), D1, b"y", 3000, None)
        .unwrap());
    assert_eq!(
        rowid_of(&s, &tid16(4)),
        max_rowid,
        "control: SQLite reused the deleted maximum's rowid — a rowid \
             cursor would skip this row"
    );

    let cursor = s.propagation_peer_cursor(&PEER).unwrap();
    assert_eq!(cursor, through);
    let after = s.propagation_page_after(cursor, 0).unwrap();
    assert_eq!(page_ids(&after), vec![tid16(4)]);
    assert!(after[0].0 > cursor);
}

/// Receipt order, not wall-clock order: a row stamped "in the past" (the
/// clock jumped back) still comes after the rows received before it.
#[test]
fn page_after_follows_receipt_order_and_honours_the_limit() {
    let s = Store::open_in_memory().unwrap();
    for (byte, received_at_ms) in [(1u8, 5000i64), (2, 3000), (3, 1000)] {
        s.propagation_store(&tid16(byte), D1, b"x", received_at_ms, None)
            .unwrap();
    }
    // A repeat of a queued id is not a new receipt.
    assert!(!s
        .propagation_store(&tid16(1), D1, b"x", 6000, None)
        .unwrap());

    let all = s.propagation_page_after(0, 0).unwrap();
    assert_eq!(page_ids(&all), vec![tid16(1), tid16(2), tid16(3)]);
    assert!(all.windows(2).all(|w| w[0].0 < w[1].0));

    let head = s.propagation_page_after(0, 2).unwrap();
    assert_eq!(page_ids(&head), vec![tid16(1), tid16(2)]);
    let rest = s.propagation_page_after(head[1].0, 0).unwrap();
    assert_eq!(page_ids(&rest), vec![tid16(3)]);
}

#[test]
fn cursor_starts_at_zero_and_never_moves_backwards() {
    let s = Store::open_in_memory().unwrap();
    assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 0);
    s.propagation_peer_cursor_advance(&PEER, 5).unwrap();
    s.propagation_peer_cursor_advance(&PEER, 3).unwrap();
    assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 5);
    s.propagation_peer_cursor_advance(&PEER, 9).unwrap();
    assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 9);
    let other = [0xE2; min_identity::ADDRESS_LEN];
    assert_eq!(
        s.propagation_peer_cursor(&other).unwrap(),
        0,
        "cursors are per peer"
    );
}

/// Plan step 4, arm b: the cursor and the counter are on disk.
#[test]
fn cursor_and_sequence_survive_reopening_the_database() {
    let path = temp_db_path("prop-cursor-reopen");
    let through = {
        let s = Store::open(&path, None).unwrap();
        s.propagation_store(&tid16(1), D1, b"x", 1000, None)
            .unwrap();
        let seq = s.propagation_page_after(0, 0).unwrap()[0].0;
        s.propagation_peer_cursor_advance(&PEER, seq).unwrap();
        // Delete the only row: after reopening, only the counter knows
        // which numbers were already handed out.
        assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
        seq
    };
    let s = Store::open(&path, None).unwrap();
    assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), through);
    s.propagation_store(&tid16(2), D1, b"y", 3000, None)
        .unwrap();
    let after = s.propagation_page_after(through, 0).unwrap();
    assert_eq!(page_ids(&after), vec![tid16(2)]);
    assert!(after[0].0 > through);
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// Plan step 4, arm c: upgrade from v32 numbers the rows already queued,
/// uniquely and in rowid order, and new rows continue after them.
#[test]
fn migration_0033_backfills_unique_increasing_sequence_numbers() {
    let path = temp_db_path("prop0033");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 32) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [version],
            )
            .unwrap();
        }
        for byte in 1..=3u8 {
            conn.execute(
                "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, ?4, 1, NULL)",
                rusqlite::params![tid16(byte), D1, b"x", 5000 - byte as i64],
            )
            .unwrap();
        }
        // A gap in the rowids, as a delivered row leaves behind.
        conn.execute(
            "DELETE FROM propagation_queue WHERE transient_id = ?1",
            [tid16(2)],
        )
        .unwrap();
    }

    let s = Store::open(&path, None).unwrap();
    let null_seq: i64 = s
        .conn
        .query_row(
            "SELECT COUNT(*) FROM propagation_queue WHERE ingest_seq IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(null_seq, 0, "every queued row got a number");
    let all = s.propagation_page_after(0, 0).unwrap();
    assert_eq!(page_ids(&all), vec![tid16(1), tid16(3)], "rowid order");
    assert!(all[0].0 < all[1].0, "unique and increasing");

    s.propagation_store(&tid16(4), D1, b"y", 1, None).unwrap();
    let after = s.propagation_page_after(all[1].0, 0).unwrap();
    assert_eq!(
        page_ids(&after),
        vec![tid16(4)],
        "a new row continues after the backfilled numbers"
    );
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// `PROP-PEER-SYNC-DRIVER`: the page gives ids, and the push needs the
/// bytes those ids name — the same bytes that were stored, whatever the
/// payload is sealed with at rest.
#[test]
fn a_body_comes_back_by_id_alone_and_vanishes_with_its_row() {
    let s = Store::open_in_memory().unwrap();
    let envelope = b"\xc0 an opaque envelope, byte for byte";
    s.propagation_store(&tid16(1), D1, envelope, 1000, None)
        .unwrap();
    s.propagation_store(&tid16(2), D2, b"another", 1001, None)
        .unwrap();

    assert_eq!(
        s.propagation_body(&tid16(1)).unwrap().as_deref(),
        Some(&envelope[..]),
        "the body of a queued row comes back whole"
    );
    assert_eq!(
        s.propagation_body(&tid16(2)).unwrap().as_deref(),
        Some(&b"another"[..]),
        "control: the other row answers too, so the miss below is the row \
             and not the method"
    );
    assert_eq!(
        s.propagation_body(&tid16(9)).unwrap(),
        None,
        "an id that was never queued has no body"
    );

    assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
    assert_eq!(
        s.propagation_body(&tid16(1)).unwrap(),
        None,
        "a row deleted between the page and the send has no body to push"
    );
}

/// TASK-262 (STORE1-3): a failed read of the queue size is an error, not
/// an empty queue — the eviction budget is checked against this number.
#[test]
fn total_bytes_read_error_is_an_error_not_zero() {
    let s = Store::open_in_memory().unwrap();
    assert_eq!(s.propagation_total_bytes().unwrap(), 0);
    s.conn.execute("DROP TABLE propagation_queue", []).unwrap();
    assert!(s.propagation_total_bytes().is_err());
}

// ───────────────────────────── TASK-594: mailboxes ─────────────────────────────

fn mailbox(byte: u8) -> [u8; ADDRESS_LEN] {
    let mut addr = [byte; ADDRESS_LEN];
    addr[ADDRESS_LEN - 1] = 0xEE;
    addr
}

/// A page lists mailbox rows only, in receipt order, by a prefix, and says
/// where it stopped and whether more lie after.
#[test]
fn a_mailbox_page_lists_prefixes_after_the_cursor() {
    let store = Store::open_in_memory().unwrap();
    let person = [0x11u8; ADDRESS_LEN];
    store
        .propagation_store(b"tid-addr-0000001", &person, b"a", 1, None)
        .unwrap();
    for i in 0..5u8 {
        let tid = [i; 16];
        store
            .propagation_store_mailbox(&tid, &mailbox(0x40 + i), b"m", 2, None, &[i; 16])
            .unwrap();
    }
    store
        .propagation_store(b"tid-addr-0000002", &person, b"a", 3, None)
        .unwrap();

    let first = store.propagation_mailbox_page(0, 8, 3).unwrap();
    assert_eq!(
        first.prefixes,
        vec![vec![0x40; 8], vec![0x41; 8], vec![0x42; 8]]
    );
    assert!(first.more);
    assert_eq!(first.through_seq, 4, "the addressed row took number 1");

    let rest = store
        .propagation_mailbox_page(first.through_seq, 8, 3)
        .unwrap();
    assert_eq!(rest.prefixes, vec![vec![0x43; 8], vec![0x44; 8]]);
    assert!(!rest.more);
    assert_eq!(
        rest.through_seq, 7,
        "a finished page has seen the whole queue"
    );

    let none = store
        .propagation_mailbox_page(rest.through_seq, 8, 3)
        .unwrap();
    assert!(none.prefixes.is_empty() && !none.more);
    assert_eq!(none.through_seq, 7);
}

/// A cursor from another numbering — past the counter — reads from the start.
#[test]
fn a_cursor_past_the_counter_reads_from_the_start() {
    let store = Store::open_in_memory().unwrap();
    store
        .propagation_store_mailbox(&[1; 16], &mailbox(0x40), b"m", 1, None, &[1; 16])
        .unwrap();
    let page = store.propagation_mailbox_page(1_000, 8, 10).unwrap();
    assert_eq!(page.prefixes, vec![vec![0x40; 8]]);
    assert_eq!(page.through_seq, 1);
}

/// Knowing an address opens a mailbox and nothing else: a mailbox envelope
/// filed under a person's real address does not hand that person's
/// addressed mail to whoever names the address.
#[test]
fn naming_an_address_opens_only_its_mailbox_rows() {
    let store = Store::open_in_memory().unwrap();
    let person = [0x11u8; ADDRESS_LEN];
    let addressed = [0xA0u8; 16];
    let planted = [0xB0u8; 16];
    store
        .propagation_store(&addressed, &person, b"private", 1, None)
        .unwrap();
    store
        .propagation_store_mailbox(&planted, &person, b"planted", 2, None, &[2; 16])
        .unwrap();

    let index = store.propagation_index_for_mailbox(&person, 16, 0).unwrap();
    assert_eq!(index, vec![(planted.to_vec(), 7)]);
    assert_eq!(
        store
            .propagation_get_for_mailbox(&addressed, &person)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .propagation_get_for_mailbox(&planted, &person)
            .unwrap()
            .as_deref(),
        Some(&b"planted"[..])
    );
    // Control: the owner's own queries still see the addressed row.
    assert_eq!(
        store
            .propagation_get_for_dest(&addressed, &person)
            .unwrap()
            .as_deref(),
        Some(&b"private"[..])
    );
}

/// Each database names its numbering, and the client's cursor is kept with
/// that name.
#[test]
fn the_epoch_names_a_database_and_the_cursor_keeps_it() {
    let a = Store::open_in_memory().unwrap();
    let b = Store::open_in_memory().unwrap();
    let epoch = a.propagation_epoch().unwrap();
    assert_eq!(epoch, a.propagation_epoch().unwrap());
    assert_ne!(epoch, b.propagation_epoch().unwrap());

    let node = [0x77u8; ADDRESS_LEN];
    assert_eq!(a.mailbox_cursor(&node).unwrap(), None);
    a.mailbox_cursor_set(&node, &epoch, 41).unwrap();
    a.mailbox_cursor_set(&node, &epoch, 42).unwrap();
    assert_eq!(a.mailbox_cursor(&node).unwrap(), Some((epoch, 42)));
}

/// TASK-618: a download proof erases an addressed row and leaves a mailbox
/// row; the mailbox row goes for its own commitment in its own mailbox, and
/// for nothing else. The erased id is recorded as seen.
#[test]
fn a_mailbox_row_goes_only_for_its_commitment() {
    let store = Store::open_in_memory().unwrap();
    let person = [0x11u8; ADDRESS_LEN];
    let addressed = [0xA0u8; 16];
    let boxed = [0xB0u8; 16];
    let commit = [0xC0u8; 16];
    store
        .propagation_store(&addressed, &person, b"a", 1, None)
        .unwrap();
    store
        .propagation_store_mailbox(&boxed, &mailbox(0x40), b"m", 2, None, &commit)
        .unwrap();

    assert!(store.propagation_delete_delivered(&addressed, 10).unwrap());
    assert!(!store.propagation_delete_delivered(&boxed, 10).unwrap());
    assert!(
        store.propagation_contains(&boxed).unwrap(),
        "a proof erased a mailbox row"
    );

    let wrong = [0xC1u8; 16];
    assert_eq!(
        store
            .propagation_delete_mailbox(&mailbox(0x40), &wrong, 11)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .propagation_delete_mailbox(&mailbox(0x41), &commit, 11)
            .unwrap(),
        None,
        "another mailbox"
    );
    assert!(store.propagation_contains(&boxed).unwrap());
    assert_eq!(
        store
            .propagation_delete_mailbox(&mailbox(0x40), &commit, 12)
            .unwrap(),
        Some(boxed.to_vec())
    );
    assert!(!store.propagation_contains(&boxed).unwrap());
    assert!(store.propagation_seen_contains(&boxed).unwrap());
}
