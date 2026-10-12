// SPDX-License-Identifier: Apache-2.0
//! `min-store` — disk persistence for Outbox, Inbox, PROOF reverse-index and
//! `known_destinations` cache (Step 3f).
//!
//! Storage is SQLite (rusqlite + bundled libsqlite). Per-identity DB:
//! `~/.config/min/<identity_hex>/messages.db`.
//!
//! Architecture decisions:
//! - **journal_mode=DELETE** (SEC-6) — no persistent `-wal` file
//!   (plaintext metadata before checkpoint, and not picked up by the #3 backup);
//!   `messages.db` self-contained.
//! - **foreign_keys = ON** — `proof_index.outbox_id` cascades on outbox row deletion.
//! - **Schema versioning** — `schema_version` table, migrations via
//!   `include_str!("migrations/000X_*.sql")`. Current version is
//!   [`LATEST_SCHEMA_VERSION`] (not duplicated as a number here: it drifts).

#![warn(missing_docs)]

// Used only by the tests in this file (several test modules).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use std::path::Path;

use cells::Cell;
use rusqlite::Connection;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod bundle_cache;
pub(crate) mod cells;
pub mod channel_archive;
pub mod channel_discovered;
pub mod channel_hosted;
pub mod channel_readers;
mod cipher;
pub(crate) mod contact;
pub(crate) mod editdel;
pub(crate) mod ephemeral;
pub(crate) mod group_inbox;
pub(crate) mod group_prejoin;
pub(crate) mod hold_spool;
pub mod inbox;
pub mod known_dest;
pub(crate) mod mls_groups;
pub mod mls_state;
pub(crate) mod nonce_journal;
pub mod outbox;
pub mod own_prekeys;
pub mod pair_secrets;
pub(crate) mod pair_seen;
pub(crate) mod proof;
pub mod propagation;
pub mod retry;
pub mod rollback_anchor;
pub mod roster;
pub mod roster_invite;
pub(crate) mod search;

/// Error returned by every fallible [`Store`] operation.
#[derive(Debug, Error)]
pub enum StoreError {
    /// An SQLite call failed (open, query, constraint, transaction).
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored value failed validation on read (unknown enum text, invalid
    /// UTF-8, wrong blob length), or the linked SQLite is not SQLCipher when
    /// a DEK is given. The string describes the offending value.
    #[error("migration: {0}")]
    Migration(String),
    /// An at-rest sealed value or the SQLCipher database did not open under
    /// the DEK: wrong key or corrupted bytes.
    #[error("at-rest decrypt failed (wrong DEK or corruption)")]
    Decrypt,
    /// SEC-9: Store was opened with a DEK, then `lock()` zeroed it. Write/read of
    /// encrypted columns is rejected — otherwise passthrough would write plaintext
    /// to disk (silent at-rest downgrade). Higher-layer retransmit covers the loss
    /// (LXMF stamps, propagation re-pull). Reactive caller: warn+drop.
    #[error("store locked (DEK cleared by APPLOCK)")]
    Locked,
    /// A-S1-persist S2: CAS-save rejected — a newer version is already on disk,
    /// or expected mismatch. Indicates either a rollback attempt or a race
    /// between concurrent saves. The caller must re-read the current state.
    #[error("mls-state rollback (stored version {stored}, expected {expected})")]
    RollbackDetected {
        /// Version currently on disk (0 when no row exists).
        stored: u64,
        /// Version the caller passed as the CAS precondition.
        expected: u64,
    },
    /// SEC (backup_export): I/O error around the DB snapshot (`db_snapshot_bytes`).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// PROD-STORE-RETENTION: an attachment (`image_bytes`/`file_bytes`) exceeds
    /// [`MAX_ATTACH_BYTES`]. The write is rejected before seal/INSERT, so an oversized
    /// blob never reaches disk (guard against unbounded growth / OOM). The caller (node)
    /// warns and skips the attachment; the message text/title is kept.
    #[error("attachment too large: {size} bytes (max {max})")]
    AttachmentTooLarge {
        /// Length of the rejected blob, in bytes.
        size: usize,
        /// The limit it exceeded, [`MAX_ATTACH_BYTES`].
        max: usize,
    },
    /// ANNOUNCE-A2: `known_destinations.identity_pub` allows exactly two
    /// lengths — 64 (core-only, PQ key not yet received) and 2016 (hybrid).
    /// We reject on write: a blob of any other length would be silently skipped
    /// by warm-up, and the path to the peer would be lost without a trace.
    #[error("known_dest.identity_pub: unexpected length {got}")]
    InvalidIdentityPub {
        /// Length of the rejected blob, in bytes.
        got: usize,
    },
}

/// `Result` with [`StoreError`] as the error type.
pub type Result<T> = std::result::Result<T, StoreError>;

/// PROD-STORE-RETENTION: upper bound on the size of a single attachment
/// (`image_bytes` or `file_bytes`) before sealing/INSERT. 8 MiB is a
/// compromise: it comfortably covers practical images and documents of a mobile
/// messenger, but cuts off abnormally large BLOBs that would bloat `messages.db`
/// and risk OOM on unseal into RAM. The limit applies to one blob (not to the
/// row total): the "one at a time" semantics is already part of the UX.
pub const MAX_ATTACH_BYTES: usize = 8 * 1024 * 1024;

/// PROD-STORE-RETENTION: return `Err(AttachmentTooLarge)` if the blob
/// exceeds [`MAX_ATTACH_BYTES`]. `None` or within the limit → `Ok`.
/// Called from `{inbox,outbox}_set_attachment` BEFORE any seal/INSERT.
pub(crate) fn check_attach_size(blob: Option<&[u8]>) -> Result<()> {
    if let Some(b) = blob {
        if b.len() > MAX_ATTACH_BYTES {
            return Err(StoreError::AttachmentTooLarge {
                size: b.len(),
                max: MAX_ATTACH_BYTES,
            });
        }
    }
    Ok(())
}

/// Consistent byte snapshot of the SQLite database for `backup_export`.
///
/// `VACUUM INTO` respects SQLite locks ⇒ it is correct with a live writer
/// (a direct `fs::read` could capture a torn state mid-transaction on the node —
/// a backup of a broken DB). The temporary file goes next to it and is deleted at once.
///
/// META-1: `dek` keys the SQLCipher connection. A database the node has not
/// opened since the upgrade is still plaintext and is read without a key;
/// [`Store::open`] encrypts it on restore.
pub fn db_snapshot_bytes(db_path: &Path, dek: Option<&[u8; 32]>) -> Result<Vec<u8>> {
    let plaintext = cipher::is_plaintext_db(db_path)?;
    let conn = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    if let (Some(d), false) = (dek, plaintext) {
        cipher::apply_key(&conn, d)?;
    }
    let tmp = db_path.with_extension("export-tmp");
    let _ = std::fs::remove_file(&tmp);
    conn.execute("VACUUM INTO ?1", rusqlite::params![tmp.to_string_lossy()])?;
    let bytes = std::fs::read(&tmp);
    let _ = std::fs::remove_file(&tmp);
    Ok(bytes?)
}

/// MSGR-REACT (v9): which of the two reaction slots in a row (mine/theirs).
/// Direction-relative: "mine" is the reaction of the current device, "theirs" is
/// the reaction of the other side. Passed to `{inbox,outbox}_set_reaction`,
/// which maps it to the column pair `reaction_{mine|theirs}_{emoji,at_ms}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactionSide {
    /// The reaction set on this device.
    Mine,
    /// The reaction set by the other side of the conversation.
    Theirs,
}

/// Seal `plain` into `cell` under `dek` (a free fn: `outbox_claim_due` calls
/// it inside an open transaction, where `&self` methods are unavailable
/// because the transaction borrows `self.conn`). `None` → passthrough.
pub(crate) fn seal_with(dek: Option<&[u8; 32]>, cell: Cell, plain: &[u8]) -> Vec<u8> {
    match dek {
        Some(d) => min_crypto::at_rest::seal(plain, d, cell.domain, cell.place()),
        None => plain.to_vec(),
    }
}

/// Open a value of `cell` → `(plaintext, was_legacy)`. A sealed blob that
/// fails to open → `StoreError::Decrypt` (loud). Unsealed bytes under a DEK
/// are legacy plaintext the caller migrates. See [`seal_with`].
pub(crate) fn open_with(
    dek: Option<&[u8; 32]>,
    cell: Cell,
    stored: &[u8],
) -> Result<(Vec<u8>, bool)> {
    match dek {
        Some(d) => {
            if min_crypto::at_rest::is_sealed(stored) {
                let pt = min_crypto::at_rest::unseal(stored, d, cell.domain, cell.place())
                    .map_err(|_| StoreError::Decrypt)?;
                Ok((pt, false))
            } else {
                Ok((stored.to_vec(), true)) // legacy plaintext → migrate
            }
        }
        None => Ok((stored.to_vec(), false)), // legacy mode, no DEK
    }
}

/// Connection wrapper. Each Store serves one file / in-memory DB.
pub struct Store {
    pub(crate) conn: Connection,
    /// SEC-1 Tier-2 device-DEK (32B). `Some` → sensitive BLOB columns
    /// (`inbox.title/content`, `outbox.title/content/payload`) sealed
    /// at-rest; `None` → legacy plaintext (backward-compat / in-memory) OR
    /// a locked mode (see `locked`).
    /// SEC-4: `Zeroizing` zeroes the key on Store drop — the DEK does not outlive
    /// the process in swap/crash dumps; the hardware boundary of Keystore is not bypassed
    /// by "naked" heap copying.
    pub(crate) dek: Option<Zeroizing<[u8; 32]>>,
    /// SEC-9: `true` after `Store::lock()` — the Store was opened with a DEK, but the DEK
    /// is now zeroed by APPLOCK. Distinguishes a "legacy plaintext install"
    /// (`dek=None, locked=false`) from a "temporarily locked" one (`dek=None,
    /// locked=true`). The first: passthrough works; the second: `seal_col`/
    /// `open_col` return `Err(Locked)` (NOT silent plaintext, advisor).
    pub(crate) locked: bool,
    /// The sidecars of an in-memory database, kept in memory for the store's
    /// life as its rows are; a file database keeps them in files.
    pub(crate) memory_sidecars: MemorySidecars,
}

/// TASK-170 step 6: what the sidecar files hold, for a store with no file
/// (`own_prekeys`, `pair_secrets`). The simulator boots its nodes on such
/// stores and seeds their slots and pairs here.
#[derive(Default)]
pub(crate) struct MemorySidecars {
    pub(crate) own_prekeys: std::cell::RefCell<Option<Zeroizing<Vec<u8>>>>,
    pub(crate) pair_secrets: std::cell::RefCell<Option<Zeroizing<Vec<u8>>>>,
}

/// Last migration number. Tests check against it rather than a literal —
/// otherwise every new migration would edit a dozen `assert_eq!(v, N)`.
pub const LATEST_SCHEMA_VERSION: i64 = 45;

/// Address width that `0021_address_width_cutover.sql` was written for.
///
/// The literals `length(...) <> 24` inside that migration are a **historical fact**
/// of the 16→24 cutover, and they must not track `min_identity::ADDRESS_LEN`:
/// the migration describes the past, not the current convention.
///
/// The danger is elsewhere: the SQL compiler does not read it. On the next width change
/// the same migration on a fresh DB would delete rows that are already CORRECT (their
/// length is again `<> 24`), and this could only be noticed by an empty history for a user.
/// So a width change must break the build here: add a new cutover migration for the new
/// width and update this value.
const ADDRESS_LEN_AT_MIGRATION_0021: usize = 24;
const _: () = assert!(
    ADDRESS_LEN_AT_MIGRATION_0021 == min_identity::ADDRESS_LEN,
    "address width changed: `0021_address_width_cutover.sql` was written for the old one and will delete correct rows — add a new cutover migration"
);

/// Width of `transient_id` that `0026_propagation_transient_id_cutover.sql` was written for,
/// the same as what live ingest writes (`SHA-256(envelope)[..16]`) and what the client
/// sync addresses
/// (`min_node::propagation_sync::TRANSIENT_ID_LEN`).
///
/// The trap is the same as for [`ADDRESS_LEN_AT_MIGRATION_0021`]: the literal `16` inside
/// SQL is a historical fact of the 32→16 cutover, and on the next width change
/// `DELETE … WHERE length(transient_id) <> 16` would wipe already
/// CORRECT rows on a fresh DB. The SQL compiler does not read it, so a width change must
/// break the build — but the constant lives in `min-node` (where the protocol is),
/// and the dependency points the other way for us. So equality is asserted on the
/// `min-node` side (`propagation_sync.rs`, `const _: () = assert!(…)`), and here stands
/// a **number anchor** that that check refers to.
pub const TRANSIENT_ID_LEN_AT_MIGRATION_0026: usize = 16;

/// Guard on width literals INSIDE the SQL — the second half of the pair.
///
/// The compile-time `const _: () = assert!(…)` above ties the constant to
/// `min_identity::ADDRESS_LEN`, i.e. it catches a width change. But it does not tie the
/// constant to the SQL itself: editing the literal `<> 24` in a migration (or a new
/// cutover migration for another number) would pass both checks, because
/// each guards ITS OWN pair, and the third party — the SQL text — was not
/// checked against anything.
#[cfg(test)]
mod migration_width_literal_tests {
    use super::{ADDRESS_LEN_AT_MIGRATION_0021, TRANSIENT_ID_LEN_AT_MIGRATION_0026};

    const SQL_0021: &str = include_str!("migrations/0021_address_width_cutover.sql");
    const SQL_0026: &str = include_str!("migrations/0026_propagation_transient_id_cutover.sql");

    /// All numbers from comparisons of the form `length(<column>) <op> <N>`.
    fn width_literals(sql: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut rest = sql;
        while let Some(i) = rest.find("length(") {
            rest = &rest[i + "length(".len()..];
            let Some(close) = rest.find(')') else { break };
            let after = rest[close + 1..].trim_start();
            let cmp = after
                .strip_prefix("<>")
                .or_else(|| after.strip_prefix("!="))
                .or_else(|| after.strip_prefix('='));
            if let Some(tail) = cmp {
                let digits: String = tail
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = digits.parse() {
                    out.push(n);
                }
            }
        }
        out
    }

    /// First the instrument, then the measurement: a parser that finds NOTHING
    /// would make both tests below forever green.
    #[test]
    fn the_parser_itself_finds_what_is_there_and_nothing_where_there_is_none() {
        assert_eq!(
            width_literals("DELETE FROM t WHERE length(a) <> 24 OR length(b) = 7;"),
            vec![24, 7]
        );
        assert!(width_literals("DELETE FROM t WHERE a IS NULL;").is_empty());
        // Comparison with a column rather than a number must not pass as a number.
        assert!(width_literals("WHERE length(a) <> length(b)").is_empty());
    }

    #[test]
    fn address_cutover_sql_says_the_same_width_as_the_constant() {
        let found = width_literals(SQL_0021);
        assert!(
            found.len() >= 7,
            "the parser found {} literals in 0021 — the migration changed or the parse is broken",
            found.len()
        );
        for n in found {
            assert_eq!(
                n, ADDRESS_LEN_AT_MIGRATION_0021,
                "width literal in 0021 diverged from ADDRESS_LEN_AT_MIGRATION_0021"
            );
        }
    }

    #[test]
    fn transient_id_cutover_sql_says_the_same_width_as_the_constant() {
        // 32 is the old width: rows with it are REWRITTEN by the migration; 16 is the new one,
        // everything else is deleted. No other numbers may appear there.
        const OLD_WIDTH: usize = 32;
        let found = width_literals(SQL_0026);
        assert!(!found.is_empty(), "no width literal found in 0026");
        assert!(
            found.contains(&TRANSIENT_ID_LEN_AT_MIGRATION_0026),
            "0026 lacks the literal of the new width {TRANSIENT_ID_LEN_AT_MIGRATION_0026}"
        );
        for n in found {
            assert!(
                n == OLD_WIDTH || n == TRANSIENT_ID_LEN_AT_MIGRATION_0026,
                "unexpected width literal {n} in 0026"
            );
        }
    }
    /// Migration versions whose width literals are checked against the constant by a NAMED
    /// test above. The list is manual on purpose: extending it is exactly the action
    /// that the sweep below forces on the author of a new migration.
    const GUARDED_VERSIONS: &[i64] = &[21, 26];

    /// `MIGRATION-WIDTH-GUARD-COVERS-TWO`: a sweep over ALL migrations.
    ///
    /// The two tests above guard one pair each — and exactly their own. A new
    /// cutover migration with a literal `length(x) = N` would be covered by neither
    /// of them, yet it would read as covered: the guards exist in the file, the class has
    /// a name, but they do not reach it. The sweep closes the CLASS
    /// instead of two sites.
    ///
    /// It deliberately does not check values: only the migration author knows the number.
    /// It requires something else: that every migration with a width literal has
    /// its OWN test, checking its literals against its
    /// constant.
    ///
    /// Today the sweep is green and finds exactly 21 and 26. It does not make it
    /// a decoration: its work starts with the next such migration.
    ///
    /// ⚠️ The parser also reads comments — in 0021 the eighth literal comes from a
    /// line `-- ... (`length(...) <> 24`) ...`, not from SQL. For the sweep that is
    /// exactly right: a comment that looks like a width check is also a reason to
    /// give the migration a named test.
    #[test]
    fn every_migration_with_a_width_literal_has_a_guard_of_its_own() {
        let unguarded: Vec<i64> = super::MIGRATIONS
            .iter()
            .filter(|(_, sql)| !width_literals(sql).is_empty())
            .map(|(version, _)| *version)
            .filter(|version| !GUARDED_VERSIONS.contains(version))
            .collect();
        assert!(
            unguarded.is_empty(),
            "migrations {unguarded:?} introduce a width literal and are not covered by a named test: add a literal check against the *_AT_MIGRATION_* constant and list the version in GUARDED_VERSIONS"
        );
    }

    /// First the instrument, then the measurement — the same reason as the parser test.
    /// A sweep that finds NO migration is forever green: it would be
    /// green on a new cutover migration too. We check that it sees the two it
    /// must see.
    ///
    /// The assertion deliberately means "contains", not "equals": a third migration with
    /// a width literal must turn the sweep above red, not this test —
    /// otherwise both reds would say the same thing and could not be told apart.
    #[test]
    fn the_sweep_itself_finds_the_two_migrations_it_is_meant_to_find() {
        let with_literals: Vec<i64> = super::MIGRATIONS
            .iter()
            .filter(|(_, sql)| !width_literals(sql).is_empty())
            .map(|(version, _)| *version)
            .collect();
        for version in GUARDED_VERSIONS {
            assert!(
                with_literals.contains(version),
                "the survey found no width literals in migration {version} — parse broken or migration changed"
            );
        }
    }
}

/// (version, SQL) in ascending order. A new migration = one line here
/// (PROD-POLISH: was an if-chain `if current < N { … }` per migration).
const MIGRATIONS: &[(i64, &str)] = &[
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
    (19, include_str!("migrations/0019_known_dest_prekey.sql")),
    (20, include_str!("migrations/0020_delivery_retry.sql")),
    (
        21,
        include_str!("migrations/0021_address_width_cutover.sql"),
    ),
    (22, include_str!("migrations/0022_inbox_msg_hash.sql")),
    (23, include_str!("migrations/0023_prekey_wanted.sql")),
    (
        24,
        include_str!("migrations/0024_mls_state_marker_index.sql"),
    ),
    (25, include_str!("migrations/0025_group_prejoin.sql")),
    (
        26,
        include_str!("migrations/0026_propagation_transient_id_cutover.sql"),
    ),
    (27, include_str!("migrations/0027_hold_spools.sql")),
    (28, include_str!("migrations/0028_outbox_waiting_peer.sql")),
    (29, include_str!("migrations/0029_pending_send.sql")),
    (30, include_str!("migrations/0030_outbox_payload_kind.sql")),
    (
        31,
        include_str!("migrations/0031_known_dest_signed_prekey.sql"),
    ),
    (32, include_str!("migrations/0032_propagation_seen.sql")),
    (
        33,
        include_str!("migrations/0033_propagation_peer_cursor.sql"),
    ),
    (34, include_str!("migrations/0034_channel_archive.sql")),
    (35, include_str!("migrations/0035_channel_discovered.sql")),
    (36, include_str!("migrations/0036_channel_hosted.sql")),
    (37, include_str!("migrations/0037_channel_readers.sql")),
    (38, include_str!("migrations/0038_roster_channels_drop.sql")),
    (39, include_str!("migrations/0039_at_rest_v2_reseal.sql")),
    (40, include_str!("migrations/0040_pq_bundle_cache.sql")),
    (41, include_str!("migrations/0041_group_inbox_dedup.sql")),
    (
        42,
        include_str!("migrations/0042_group_inbox_dedup_sender_key.sql"),
    ),
    (43, include_str!("migrations/0043_pair_seen.sql")),
    (44, include_str!("migrations/0044_rollback_anchor.sql")),
    (
        45,
        include_str!("migrations/0045_channel_discovered_order.sql"),
    ),
];

/// DB file permissions. `messages.db` without a DEK keeps message bodies
/// in plaintext, and `Connection::open` creates the file per umask (usually `0644`).
/// SQLite copies the main file's mode to the `-journal` sidecar, so
/// a single `chmod` on `messages.db` is sufficient.
#[cfg(unix)]
const DB_FILE_MODE: u32 = 0o600;

/// `CLI-STORE-DIR-AND-DB-WORLD-READABLE`: set `messages.db` permissions
/// `0600` right after creation/opening. It is done HERE, not in each
/// caller: `Store::open` creates the file, and any bypass path
/// (`min-cli`, `min-node`, FFI) would otherwise get a world-readable DB.
#[cfg(unix)]
fn harden_db_file_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // `:memory:` (and other non-file SQLite names) have no file —
    // so there are no permissions either; silently skip.
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    let mut perms = meta.permissions();
    if perms.mode() & 0o777 != DB_FILE_MODE {
        perms.set_mode(DB_FILE_MODE);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_db_file_mode(_path: &Path) -> Result<()> {
    Ok(())
}

/// [`Store::open_text`] for callers holding `&mut self.conn` (a transaction),
/// mirroring [`open_with`].
pub(crate) fn open_text_with(
    dek: Option<&[u8; 32]>,
    cell: Cell,
    stored: Option<Vec<u8>>,
) -> Result<Option<String>> {
    let Some(stored) = stored else {
        return Ok(None);
    };
    let plain = open_with(dek, cell, &stored)?.0;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| StoreError::Decrypt)
}

/// META-1: `TEXT` columns sealed by [`Store::seal_text`]. Table and column
/// names are interpolated into SQL, so they live only in this whitelist.
const TEXT_SEALED_COLS: [Cell; 6] = [
    cells::INBOX_REACTION_MINE,
    cells::INBOX_REACTION_THEIRS,
    cells::INBOX_IMAGE_TYPE,
    cells::OUTBOX_REACTION_MINE,
    cells::OUTBOX_REACTION_THEIRS,
    cells::OUTBOX_IMAGE_TYPE,
];

impl Store {
    /// Open/create the DB at a path and run migrations. `dek=Some` →
    /// sensitive BLOB columns sealed at-rest (same device-DEK as the
    /// identity, different HKDF domain); `None` → legacy plaintext.
    pub fn open(path: impl AsRef<Path>, dek: Option<[u8; 32]>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(d) = dek.as_ref() {
            cipher::ensure_encrypted(path, d)?;
        }
        let conn = Connection::open(path)?;
        if let Some(d) = dek.as_ref() {
            cipher::apply_key(&conn, d)?;
        }
        harden_db_file_mode(path)?;
        Self::configure(&conn)?;
        let mut store = Self {
            conn,
            dek: dek.map(Zeroizing::new),
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        };
        store.migrate()?;
        if store.dek.is_some() {
            store.reseal_v1_cells()?;
            store.reseal_plain_text_cols()?;
            store.reseal_group_inbox_plain()?;
        }
        Ok(store)
    }

    /// In-memory DB (for unit tests). Ephemeral → no at-rest threat →
    /// no DEK needed (signature unchanged: does not inflate the test blast radius).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_in_memory(&conn)?;
        let mut store = Self {
            conn,
            dek: None,
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        };
        store.migrate()?;
        Ok(store)
    }

    /// SEC-9: LOCK the Store (APPLOCK `lock()` flow). Zeroes the DEK
    /// (`Zeroizing` wipes the heap buffer) and raises the `locked` flag — all
    /// subsequent `seal_col`/`open_col` return `Err(Locked)`. Idempotent.
    pub fn lock(&mut self) {
        // dek.take() → drop → Zeroizing::drop → keys wiped from the heap.
        let _ = self.dek.take();
        self.locked = true;
    }

    /// SEC-9: UNLOCK the Store (after a successful PIN/biometric). Accepts the
    /// DEK byte-by-byte (the caller usually re-unseals the Keystore-wrapped blob).
    /// Clears the `locked` flag and enables at-rest operations.
    pub fn unlock(&mut self, dek: [u8; 32]) {
        self.dek = Some(Zeroizing::new(dek));
        self.locked = false;
    }

    /// `true` if the Store is currently locked. For FFI/UI honest
    /// status (the caller knows whether to ask for a PIN before the operation).
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Seal a sensitive column under the device DEK (if set).
    /// `dek=None && !locked` → passthrough (legacy plaintext, backward-compat).
    /// `locked=true` → `Err(Locked)` (SEC-9 anti-downgrade).
    pub(crate) fn seal_col(&self, cell: Cell, plain: &[u8]) -> Result<Vec<u8>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        Ok(seal_with(self.dek.as_deref(), cell, plain))
    }

    /// Unseal a column. Returns `(plaintext, was_legacy)`:
    /// `was_legacy=true` — the row was stored as plaintext while a DEK is set → the caller
    /// migrates it (re-seal UPDATE). A sealed blob with a wrong DEK/corruption →
    /// `StoreError::Decrypt` (loud, like S2/S3 — do not stay silent about data loss).
    /// `locked=true` → `Err(Locked)` (SEC-9: otherwise passthrough would return
    /// ciphertext-as-plaintext, and on unlock a false was_legacy=true would fire
    /// and re-seal already-sealed data — double corruption, advisor).
    pub(crate) fn open_col(&self, cell: Cell, stored: &[u8]) -> Result<(Vec<u8>, bool)> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        open_with(self.dek.as_deref(), cell, stored)
    }

    /// META-1: seal a short TEXT column (reaction emoji, image MIME tag).
    /// The sealed value is a BLOB inside a `TEXT`-typed column; readers
    /// select it with `CAST(col AS BLOB)` and decode via [`Store::open_text`].
    pub(crate) fn seal_text(&self, cell: Cell, plain: Option<&str>) -> Result<Option<Vec<u8>>> {
        plain.map(|p| self.seal_col(cell, p.as_bytes())).transpose()
    }

    /// META-1: open a column written by [`Store::seal_text`]. Plain text left
    /// by rows written before META-1 passes through ([`Store::open_col`]);
    /// [`Store::reseal_plain_text_cols`] migrates it when a DEK is present.
    pub(crate) fn open_text(&self, cell: Cell, stored: Option<Vec<u8>>) -> Result<Option<String>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        open_text_with(self.dek.as_deref(), cell, stored)
    }

    /// Reseal every version-1 value of [`cells::ALL`] as version 2, once.
    ///
    /// Migration 39 leaves a row in `at_rest_reseal_pending`; the first keyed
    /// open walks the cells in one transaction and deletes it. Afterwards a
    /// keyed open only reads that the table is empty, so an open stays a read.
    /// The v1 reader is used here and nowhere else in the store: a v1 blob
    /// planted after the walk is refused, because v1 binds no place.
    fn reseal_v1_cells(&mut self) -> Result<()> {
        let pending: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM at_rest_reseal_pending)",
            [],
            |r| r.get(0),
        )?;
        if !pending {
            return Ok(());
        }
        let Some(dek) = self.dek.as_deref().copied().map(Zeroizing::new) else {
            return Ok(());
        };
        // IMMEDIATE: parallel openers each see the marker; a deferred
        // transaction would have them all hold a read lock and deadlock on
        // the upgrade. The winner walks, the rest wait and find it done.
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let still_pending: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM at_rest_reseal_pending)",
            [],
            |r| r.get(0),
        )?;
        if !still_pending {
            return Ok(());
        }
        for cell in cells::ALL {
            let (table, col) = (cell.table, cell.column);
            let legacy: Vec<(i64, Vec<u8>)> = {
                let mut stmt = tx.prepare(&format!(
                    "SELECT rowid, CAST({col} AS BLOB) FROM {table} WHERE {col} IS NOT NULL"
                ))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
                rows.into_iter()
                    .filter(|(_, v)| min_crypto::at_rest::is_legacy_v1(v))
                    .collect()
            };
            for (rowid, blob) in legacy {
                let plain = min_crypto::at_rest::unseal_legacy_v1(&blob, &dek, cell.domain)
                    .map_err(|_| StoreError::Decrypt)?;
                tx.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE rowid = ?2"),
                    rusqlite::params![seal_with(Some(&dek), *cell, &plain), rowid],
                )?;
            }
        }
        tx.execute("DELETE FROM at_rest_reseal_pending", [])?;
        tx.commit()?;
        Ok(())
    }

    /// META-1: seal every unsealed value in the [`TEXT_SEALED_COLS`] columns.
    /// Runs on each keyed open: the cells are a few bytes, and a value the
    /// store wrote without a DEK (`DekState::Absent`) is unsealed too, so the
    /// check is `is_sealed` on the bytes rather than `typeof(...) = 'text'`.
    fn reseal_plain_text_cols(&self) -> Result<()> {
        for cell in TEXT_SEALED_COLS {
            let (table, col) = (cell.table, cell.column);
            let plain: Vec<(i64, Vec<u8>)> = {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT id, CAST({col} AS BLOB) FROM {table} WHERE {col} IS NOT NULL"
                ))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
                rows.into_iter()
                    .filter(|(_, v)| !min_crypto::at_rest::is_sealed(v))
                    .collect()
            };
            for (id, value) in plain {
                self.conn.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE id = ?2"),
                    rusqlite::params![self.seal_col(cell, &value)?, id],
                )?;
            }
        }
        Ok(())
    }

    /// Unseal a column introduced AFTER SEC-1 (`STORE-ACCEPTS-UNSEALED-
    /// BLOBS`). The only difference from [`Store::open_col`]: when a DEK is set,
    /// an unsealed blob is `Err(Decrypt)`, not a legacy passthrough.
    ///
    /// Why here, and why without a toggle: legacy plaintext
    /// in such a column is impossible by construction — in pre-SEC-1 DBs the column
    /// itself does not exist (`edit_content` appeared in v12, `image_bytes`/`file_name`/
    /// `file_bytes` in v17, both after the sealed-column rewrite). So an unsealed value
    /// there is someone else's write to the DB file, and "accepting it as is"
    /// would hand upstream injected text as genuine.
    /// For columns where legacy REALLY occurs (`content`/`title`/
    /// `reply_quote`/`payload`), [`Store::open_col`] remains, with migration
    /// on read.
    ///
    /// `dek = None` (pre-SEC-1 mode) — passthrough, as before: without a key
    /// there is nothing to demand the seal from.
    ///
    /// ⚠️ What this refusal breaks is named explicitly: an install that lived in
    /// `DekState::Absent` (a legitimate mode, `min-ffi`) and later received a DEK
    /// has plaintext of ITS OWN writes in these columns, and now it is rejected along
    /// with others'. There is no way to tell them apart: the schema has no marker for
    /// "this row is legacy". The choice is fail-closed, per the standing decision
    /// "no users ⇒ correctness over fear of regression"; if such a transition is ever
    /// needed, the cure is a one-off migration when the DEK is issued, not a
    /// permanent accept path.
    pub(crate) fn open_col_sealed_only(&self, cell: Cell, stored: &[u8]) -> Result<Vec<u8>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        if self.dek.is_some() && !min_crypto::at_rest::is_sealed(stored) {
            return Err(StoreError::Decrypt);
        }
        Ok(self.open_col(cell, stored)?.0)
    }

    fn configure(conn: &Connection) -> Result<()> {
        // SEC-6: journal_mode=DELETE (NOT WAL). A persistent `messages.db-wal`
        // is plaintext until checkpoint (communication graph without DEK on
        // seizure) AND a separate file not covered by the IDEXPORT #3 backup.
        // DELETE removes the `-wal` surface and keeps `messages.db`
        // self-contained ⇒ backup_export reads one file consistently.
        // Trade-off: we give up WAL concurrent read-during-write — for a
        // single-process mobile node (one Connection per Store) this is
        // immaterial.
        // busy_timeout: default 0 ⇒ the writer gets SQLITE_BUSY at once if a
        // parallel read-only connection holds the lock (`db_snapshot_bytes`
        // under `VACUUM INTO` during `backup_export`). A 5s retry window
        // turns the rare backup↔write race from an error into a short wait.
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA synchronous = NORMAL;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(())
    }

    fn configure_in_memory(conn: &Connection) -> Result<()> {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(())
    }

    /// A purely read-only check "nothing to migrate": `schema_version` is already at
    /// `LATEST_SCHEMA_VERSION` AND `PRAGMA user_version` mirrors it.
    /// A missing table (fresh DB) reads as version 0.
    fn schema_is_up_to_date(&self) -> Result<bool> {
        let latest = MIGRATIONS.last().map_or(0, |&(v, _)| v);
        let current: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if current != latest {
            return Ok(false);
        }
        let user_version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        Ok(user_version == latest)
    }

    fn migrate(&mut self) -> Result<()> {
        // `FFI-STORE-OPEN-IS-A-WRITE-TX`: `Store::open` calls `migrate()`
        // unconditionally, and that unconditionally wrote `PRAGMA user_version` and
        // committed ⇒ ANY DB open was a write and required the RESERVED
        // lock. With `journal_mode = DELETE` a purely read-only UI call
        // (`roster_posts`, `history`, `pq_bindings`) failed with
        // `SQLITE_BUSY` whenever the node held an inbound transaction.
        // A fresh schema ⇒ nothing to write, so no transaction is opened at all.
        if self.schema_is_up_to_date()? {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);",
        )?;
        let current: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        // The list lives at module level (`MIGRATIONS`), so upgrade tests
        // build the "old" DB from IT, not from a copy that would silently
        // drift from reality.
        for &(version, sql) in MIGRATIONS {
            if current < version {
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )?;
            }
        }
        // Mirror the version into `PRAGMA user_version` — external tooling (sqlite3
        // `.dbinfo`, backup validators) reads it without knowing our `schema_version`
        // table. Idempotent.
        let latest = MIGRATIONS.last().map_or(0, |&(v, _)| v);
        debug_assert_eq!(latest, LATEST_SCHEMA_VERSION);
        tx.pragma_update(None, "user_version", latest)?;
        tx.commit()?;
        Ok(())
    }
}

/// **ONLY** a placeholder for `mem::take` (`node_loop` Group A collapse,
/// `crates/min-node/src/node.rs`): temporarily take the `Store` out of the
/// `NodeLoopState` field, hand the owned value to spawn_blocking, and put it
/// back immediately. The placeholder's value is never read — hence a bare
/// `Connection::open_in_memory()` WITHOUT `configure_in_memory`/`migrate`:
/// running migrations synchronously on the executor thread for a discarded value
/// would violate the rule "do not block the async runtime" (`open_in_memory()`
/// is exactly what runs them — see above).
impl Default for Store {
    fn default() -> Self {
        Self {
            conn: Connection::open_in_memory().expect("in-memory sqlite connection cannot fail"),
            dek: None,
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        }
    }
}

/// FT-net4 bug-2/7: sealed inbound spool — a buffer for inbound data arriving while the DEK
/// is locked (app in background). Stores opaque sealed bytes (sealing
/// seal-to-self at the node layer, identity pubkey) ⇒ the methods do NOT touch `seal_col`/
/// the DEK and work while `locked=true` (unlike `inbox_insert`). Drain in the
/// foreground decrypts with the identity privkey and moves the data into the inbox.
impl Store {
    /// Append a sealed blob to the spool. Works when locked (raw INSERT, no DEK).
    /// `received_at` — ms-epoch (`now_ms`), for FIFO order and observability.
    pub fn spool_append(&self, sealed: &[u8], received_at: i64) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO inbound_spool (sealed, received_at) VALUES (?1, ?2)",
            rusqlite::params![sealed, received_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// All spool entries in FIFO order (ascending id) as `(id, sealed)`.
    /// Raw bytes — decryption happens at the node layer (identity privkey). Works when locked.
    pub fn spool_list(&self) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, sealed FROM inbound_spool ORDER BY id ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(StoreError::from)
    }

    /// Delete one spool entry after a successful move into the inbox (drain).
    pub fn spool_delete(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM inbound_spool WHERE id = ?1",
            rusqlite::params![id],
        )?;
        Ok(())
    }

    /// Number of spool entries (for the UI indicator "N undelivered"). Works when locked.
    pub fn spool_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM inbound_spool", [], |r| r.get(0))?)
    }
}

#[cfg(test)]
mod sec9_lock_tests {
    use super::*;

    fn dek() -> [u8; 32] {
        [0x77; 32]
    }

    fn tmp_db_path(suffix: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec9-{}-{}-{suffix}",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }

    /// Open a Store with a DEK, insert a row, lock it, and check that a new
    /// write is rejected (rather than written as plaintext).
    #[test]
    fn locked_store_refuses_seal_col_writes() {
        let path = tmp_db_path("locked.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        // Pre-lock: the write succeeds.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"before lock", 1_000)
            .unwrap();
        // Lock.
        store.lock();
        assert!(store.is_locked());
        // Post-lock: the write is rejected with Locked, NOTHING goes to disk.
        let err = store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"during lock", 2_000)
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Locked),
            "expected Locked, got {err:?}"
        );
        // Outbox too:
        let err2 = store
            .outbox_insert_with_send_id("sid", [0xBB; ADDRESS_LEN], b"p", None, b"c", 3_000)
            .unwrap_err();
        assert!(matches!(err2, StoreError::Locked));
    }

    /// Reads of sealed columns are refused too — otherwise ciphertext-as-plaintext.
    #[test]
    fn locked_store_refuses_open_col_reads() {
        let path = tmp_db_path("locked_read.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"sealed payload", 1_000)
            .unwrap();
        store.lock();
        // inbox_list → open_col under the hood ⇒ Err(Locked).
        let err = store.inbox_list(10).unwrap_err();
        assert!(matches!(err, StoreError::Locked));
    }

    /// Unlock returns a functional state. Sealed at-rest data written BEFORE lock
    /// is read correctly.
    #[test]
    fn unlock_restores_full_functionality() {
        let path = tmp_db_path("unlock.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"pre lock", 1_000)
            .unwrap();
        store.lock();
        store.unlock(dek());
        assert!(!store.is_locked());
        let entries = store.inbox_list(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].content, b"pre lock");
        // A new write after unlock works.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"post unlock", 2_000)
            .unwrap();
        let entries2 = store.inbox_list(10).unwrap();
        assert_eq!(entries2.len(), 2);
    }

    /// Lock/unlock is idempotent: a repeated lock without unlock is a no-op.
    #[test]
    fn lock_idempotent() {
        let path = tmp_db_path("idem.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        store.lock(); // no panic
        assert!(store.is_locked());
    }

    /// Legacy mode (opened without a DEK): lock() does not make it stronger: dek=None
    /// was already so, and locked=true just cuts off at-rest operations, which in legacy
    /// is equivalent to cutting off plaintext writes. For honest boundary
    /// behavior: in legacy mode lock() = an explicit "no writes until
    /// unlock", even without a DEK.
    #[test]
    fn locked_in_legacy_mode_still_refuses() {
        let mut store = Store::open_in_memory().unwrap();
        // Pre-lock: legacy passthrough works.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"legacy", 1_000)
            .unwrap();
        store.lock();
        let err = store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"after", 2_000)
            .unwrap_err();
        assert!(matches!(err, StoreError::Locked));
    }

    /// FT-net4 bug-2/7 keystone: the spool is written/read/deleted WHILE the Store is
    /// locked (DEK zeroed) — exactly the case where `inbox_insert` returns Locked.
    #[test]
    fn spool_works_while_locked() {
        let path = tmp_db_path("spool_locked.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        assert!(store.is_locked());
        // inbox_insert would fail with Locked here, while spool_append works.
        let id1 = store.spool_append(b"sealed-blob-1", 1_000).unwrap();
        let id2 = store.spool_append(b"sealed-blob-2", 2_000).unwrap();
        assert_eq!(store.spool_count().unwrap(), 2);
        // FIFO: list in ascending id order.
        let rows = store.spool_list().unwrap();
        assert_eq!(
            rows,
            vec![
                (id1, b"sealed-blob-1".to_vec()),
                (id2, b"sealed-blob-2".to_vec())
            ]
        );
        // Drain: delete by id.
        store.spool_delete(id1).unwrap();
        assert_eq!(store.spool_count().unwrap(), 1);
        assert_eq!(
            store.spool_list().unwrap(),
            vec![(id2, b"sealed-blob-2".to_vec())]
        );
    }

    /// The spool survives a restart (written while locked, read after reopen+unlock).
    #[test]
    fn spool_persists_across_reopen() {
        let path = tmp_db_path("spool_persist.db");
        {
            let mut store = Store::open(&path, Some(dek())).unwrap();
            store.lock();
            store.spool_append(b"survives-restart", 1_000).unwrap();
        }
        // Reopen (migration 0016 is idempotent, data is on disk).
        let store = Store::open(&path, Some(dek())).unwrap();
        let rows = store.spool_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, b"survives-restart");
    }
}

/// Convenience helper — current unix time in milliseconds.
pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    // PROD-WIRE-TS-GUARD: `as i64` would truncate u128 on overflow (year ~292M —
    // practically unreachable, but we guard explicitly): saturate, not wrap.
    i64::try_from(ms).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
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

    /// `PREKEY-ROTATION` S2, hard cutover (plan §3 D1): a v30 database holding a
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
            PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ,
            PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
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
        let both: [u8; ADDRESS_LEN] = std::array::from_fn(|i| {
            [PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ][i % 2]
        });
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
                envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED + 1, &dest, stamped),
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

        let s = Store::open(&tmp, Some(DEK)).expect("re-open after v29");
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
            sealed.payload, raw_lxmf,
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

    /// Version-1 blobs as the v1 writer left them on disk, sealed under
    /// `[0x3D; 32]`. Captured from the v1 writer and opened by the reader of
    /// the commit before version 2, so the fixture does not check the new
    /// code against itself.
    const V1_STORE_BLOB: &str = "4d4e4b3101c95b341fbde8fcd7872cbc61018a9c9e4576c7e5307153b1d6c5f3b190d86f5c8585568e91763f64b83e45787407348d224bce69a74822db3d71667b6395f9c314996f00c90c8d42ada2d204f7bd631b";
    const V1_MLS_STATE: &str = "4d4e4b310190aec30698962cf39eb7045a967f68396cf71c86e9101a974dd7c19819fb13cfb421dc61c51bce7d6e34bb926113dff9155ecc097b29cb3a49e38b7539f4f09c";
    const V1_PROP: &str = "4d4e4b3101808d38901f6594a1035956054f6bb348b3358a2798db3a21a7e427315a944db8370e5f14d8904f22a6d4e5f530f052281c812bc819d0898124143e76bc849671";

    /// A v38 database holds one v1 value in each key domain. The first keyed
    /// open reseals all three as v2, clears the marker, and the rows read back
    /// through the public API. A v1 value planted after the walk is refused.
    #[test]
    fn keyed_open_reseals_version_1_values_once() {
        const DEK: [u8; 32] = [0x3D; 32];
        let v1 = |h: &str| hex::decode(h).unwrap();
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let pk: &[u8] = b"credential-pk";
        let tid = [0x11u8; 16];
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 38) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) VALUES (?1, ?2, 1)",
                rusqlite::params![&[7u8; ADDRESS_LEN][..], v1(V1_STORE_BLOB)],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 1, 1)",
                rusqlite::params![pk, v1(V1_MLS_STATE)],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO propagation_queue (transient_id, dest_hash, payload, \
                 received_at_ms, msg_size, ingest_seq) VALUES (?1, ?2, ?3, 1, 1, 1)",
                rusqlite::params![&tid[..], &[8u8; ADDRESS_LEN][..], v1(V1_PROP)],
            )
            .unwrap();
        }

        let s = Store::open(&tmp, Some(DEK)).expect("keyed open after v38");
        let pending: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM at_rest_reseal_pending", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(pending, 0, "the walk clears its marker");
        let mut resealed = 0;
        for cell in [
            cells::INBOX_CONTENT,
            cells::MLS_STATE_BLOB,
            cells::PROPAGATION_PAYLOAD,
        ] {
            let raw: Vec<u8> = s
                .conn
                .query_row(
                    &format!("SELECT {} FROM {}", cell.column, cell.table),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw), "{}", cell.table);
            assert!(
                !min_crypto::at_rest::is_legacy_v1(&raw),
                "{} still v1",
                cell.table
            );
            resealed += 1;
        }
        assert_eq!(resealed, 3, "execution record: every cell checked");
        assert_eq!(s.inbox_list(10).unwrap()[0].content, b"v1 inbox content");
        assert_eq!(s.mls_state_load(pk).unwrap().unwrap().blob, b"v1 mls state");
        assert_eq!(
            s.propagation_body(&tid).unwrap().unwrap(),
            b"v1 prop payload"
        );

        s.conn
            .execute(
                "UPDATE inbox SET content = ?1",
                rusqlite::params![v1(V1_STORE_BLOB)],
            )
            .unwrap();
        drop(s);
        let s = Store::open(&tmp, Some(DEK)).expect("keyed re-open");
        assert!(
            matches!(s.inbox_list(10), Err(StoreError::Decrypt)),
            "a v1 value planted after the walk must not open"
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
}
