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

pub mod account_state;
pub mod bundle_cache;
pub(crate) mod cells;
pub mod channel_archive;
pub mod channel_discovered;
pub mod channel_hosted;
pub mod channel_readers;
mod cipher;
pub(crate) mod contact;
pub mod drafts;
pub(crate) mod editdel;
pub(crate) mod ephemeral;
pub mod erase;
pub mod files;
pub(crate) mod group_inbox;
pub(crate) mod group_prejoin;
pub mod held_edits;
pub mod held_reactions;
pub(crate) mod hold_spool;
pub mod inbox;
pub mod known_dest;
pub(crate) mod mls_groups;
pub mod mls_state;
pub(crate) mod nonce_journal;
pub mod outbox;
pub mod owed_service;
pub mod own_prekeys;
pub mod pair_secrets;
pub(crate) mod pair_seen;
pub mod pn_files;
pub(crate) mod proof;
pub mod propagation;
pub mod rendezvous;
pub mod reply;
pub mod retry;
pub mod rollback_anchor;
pub mod roster;
pub mod roster_invite;
pub(crate) mod search;

pub use editdel::{edit_request_send_id, is_edit_request};
pub use group_inbox::GROUP_AUTHOR_UNKNOWN;
pub use search::{ScanPosition, SearchCursor, SearchPage};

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
    /// TASK-697: a sealed value a newer Min wrote: its `MNK1` version is
    /// past this build's. Not damage: the bytes may be fine, this build
    /// cannot read them. Carries that version.
    #[error("sealed value of version {0} is newer than this build")]
    NewerSeal(u8),
    /// SEC-9: Store was opened with a DEK, then `lock()` zeroed it. Write/read of
    /// encrypted columns is rejected — otherwise passthrough would write plaintext
    /// to disk (silent at-rest downgrade). Higher-layer retransmit covers the loss
    /// (LXMF stamps, propagation re-pull). Reactive caller: warn+drop.
    #[error("store locked (the app lock cleared its key)")]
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
    /// blob never reaches disk (guard against unbounded growth / OOM). An insert
    /// with one is refused whole (TASK-331): the send path reports a failed
    /// receipt, the receive path stores nothing, and no file vanishes silently.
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
    /// TASK-303: a stored row no writer of this build produces. Reading
    /// it as "absent" hid the damage from the caller.
    #[error("corrupt row in {table}: {detail}")]
    CorruptRow {
        /// The table the row is in.
        table: &'static str,
        /// What is wrong with it.
        detail: String,
    },
    /// TASK-683: the database was written by a newer build: its schema
    /// version is past [`LATEST_SCHEMA_VERSION`]. Not opened, and not
    /// rewritten, so a newer Min still opens it.
    #[error("schema version {found} is newer than this build ({supported})")]
    NewerSchema {
        /// The version the database records.
        found: i64,
        /// The newest version this build knows.
        supported: i64,
    },
    /// TASK-331: a sealed file failed to seal or open: a chunk that does not
    /// authenticate, a length that does not match the recorded size.
    #[error("file seal: {0}")]
    FileSeal(#[from] min_crypto::file_seal::FileSealError),
    /// TASK-331: no `files` row has this id.
    #[error("no such file")]
    FileNotFound,
    /// TASK-331: an in-memory store has no files directory.
    #[error("store has no files directory (in-memory)")]
    NoFilesDir,
    /// TASK-331: a range read asked for more than [`files::FILE_READ_MAX`]
    /// bytes at once; reading a gigabyte into the heap is what files avoid.
    #[error("file read of {len} bytes over the cap {max}")]
    FileReadTooLarge {
        /// Bytes asked for.
        len: u64,
        /// The cap, [`files::FILE_READ_MAX`].
        max: u64,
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
/// META-1: `dek` keys the SQLCipher connection, as in [`Store::open`].
pub fn db_snapshot_bytes(db_path: &Path, dek: Option<&[u8; 32]>) -> Result<Vec<u8>> {
    let conn = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    if let Some(d) = dek {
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

/// Open a value of `cell`. Under a DEK the value must be sealed: a blob that
/// fails to open, and unsealed bytes too, are `StoreError::Decrypt` (loud),
/// and one a newer Min sealed is `StoreError::NewerSeal` (TASK-697). An
/// unsealed value under a DEK is a foreign write to the file, not data of
/// ours: nothing writes plaintext under a DEK (TASK-174). Without a DEK
/// (`DekState::Absent`) the value is stored as is. See [`seal_with`].
pub(crate) fn open_with(dek: Option<&[u8; 32]>, cell: Cell, stored: &[u8]) -> Result<Vec<u8>> {
    match dek {
        Some(d) => {
            min_crypto::at_rest::unseal(stored, d, cell.domain, cell.place()).map_err(|e| match e {
                min_crypto::at_rest::AtRestError::NewerVersion(v) => StoreError::NewerSeal(v),
                _ => StoreError::Decrypt,
            })
        }
        None => Ok(stored.to_vec()),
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
    /// TASK-303: rows the reads skipped as damaged
    /// ([`Store::unreadable_rows_skipped`]).
    pub(crate) unreadable_rows: std::cell::Cell<u64>,
    /// TASK-697: rows the reads skipped as sealed by a newer Min
    /// ([`Store::newer_rows_skipped`]).
    pub(crate) newer_rows: std::cell::Cell<u64>,
    /// TASK-355: a pull was offered since the node last asked
    /// ([`Store::take_file_offered`]).
    pub(crate) file_offered: std::cell::Cell<bool>,
    /// TASK-756: the dedup keys (`msg_hash`) of the messages spooled under
    /// this lock ([`Store::spool_note_copy`]). The spool rows are sealed to
    /// the node's identity and hold no key a locked store can read, so a
    /// second copy of a spooled message was spooled again and announced
    /// again. In memory only: [`Store::unlock`] forgets them before the drain
    /// moves the rows into the inbox, whose own dedup takes over.
    pub(crate) spooled_copies:
        std::cell::RefCell<std::collections::HashSet<[u8; min_identity::TRUNCATED_HASH_LEN]>>,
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
pub const LATEST_SCHEMA_VERSION: i64 = 86;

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
/// (`min_node::propagation::sync::TRANSIENT_ID_LEN`).
///
/// The trap is the same as for [`ADDRESS_LEN_AT_MIGRATION_0021`]: the literal `16` inside
/// SQL is a historical fact of the 32→16 cutover, and on the next width change
/// `DELETE … WHERE length(transient_id) <> 16` would wipe already
/// CORRECT rows on a fresh DB. The SQL compiler does not read it, so a width change must
/// break the build — but the constant lives in `min-node` (where the protocol is),
/// and the dependency points the other way for us. So equality is asserted on the
/// `min-node` side (`propagation/sync.rs`, `const _: () = assert!(…)`), and here stands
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
mod migration_width_literal_tests;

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
    (
        46,
        include_str!("migrations/0046_drop_at_rest_reseal_pending.sql"),
    ),
    (47, include_str!("migrations/0047_files.sql")),
    (48, include_str!("migrations/0048_voice.sql")),
    (49, include_str!("migrations/0049_file_transfers.sql")),
    (50, include_str!("migrations/0050_file_storage.sql")),
    (51, include_str!("migrations/0051_file_preview.sql")),
    (52, include_str!("migrations/0052_pn_files.sql")),
    (53, include_str!("migrations/0053_file_uploads.sql")),
    (54, include_str!("migrations/0054_file_upload_waiting.sql")),
    (
        55,
        include_str!("migrations/0055_roster_posts_rel_from.sql"),
    ),
    (
        56,
        include_str!("migrations/0056_group_rotation_pending.sql"),
    ),
    (57, include_str!("migrations/0057_message_tombstones.sql")),
    (58, include_str!("migrations/0058_reply_reference.sql")),
    (59, include_str!("migrations/0059_edit_order.sql")),
    (60, include_str!("migrations/0060_outbox_heard.sql")),
    (
        61,
        include_str!("migrations/0061_file_transfer_key_copy.sql"),
    ),
    (
        62,
        include_str!("migrations/0062_blocked_send_sealed_to_self.sql"),
    ),
    (63, include_str!("migrations/0063_drafts.sql")),
    (64, include_str!("migrations/0064_rendezvous_secrets.sql")),
    (65, include_str!("migrations/0065_card_secrets.sql")),
    (66, include_str!("migrations/0066_rendezvous_taken.sql")),
    (67, include_str!("migrations/0067_rendezvous_rekey.sql")),
    (68, include_str!("migrations/0068_public_card.sql")),
    (69, include_str!("migrations/0069_mailbox.sql")),
    (70, include_str!("migrations/0070_contact_requests.sql")),
    (71, include_str!("migrations/0071_heard_reported.sql")),
    (72, include_str!("migrations/0072_account_state.sql")),
    (
        73,
        include_str!("migrations/0073_held_inbound_sealed_to_self.sql"),
    ),
    (74, include_str!("migrations/0074_pn_file_progress.sql")),
    (
        75,
        include_str!("migrations/0075_mailbox_delete_commit.sql"),
    ),
    (76, include_str!("migrations/0076_tombstone_origin.sql")),
    (
        77,
        include_str!("migrations/0077_inbox_attachments_dropped.sql"),
    ),
    (78, include_str!("migrations/0078_inbox_arrival.sql")),
    (79, include_str!("migrations/0079_own_bundle_pushed.sql")),
    (80, include_str!("migrations/0080_owed_service.sql")),
    (81, include_str!("migrations/0081_held_reactions.sql")),
    (82, include_str!("migrations/0082_peer_clock.sql")),
    (83, include_str!("migrations/0083_chat_order.sql")),
    (84, include_str!("migrations/0084_earlier_secrets.sql")),
    (85, include_str!("migrations/0085_pn_files_unnamed.sql")),
    (86, include_str!("migrations/0086_transfer_pull_key.sql")),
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
    // so there are no permissions either; skip. TASK-303 STORE1-4: only
    // that; any other `stat` failure leaves the mode unknown and is an error.
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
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
    let plain = open_with(dek, cell, &stored)?;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| StoreError::Decrypt)
}

impl Store {
    /// Open/create the DB at a path and run migrations. `dek=Some` →
    /// sensitive BLOB columns sealed at-rest (same device-DEK as the
    /// identity, different HKDF domain); `None` → legacy plaintext.
    pub fn open(path: impl AsRef<Path>, dek: Option<[u8; 32]>) -> Result<Self> {
        let path = path.as_ref();
        let mut conn = Connection::open(path)?;
        if let Some(d) = dek.as_ref() {
            cipher::apply_key(&conn, d)?;
        }
        harden_db_file_mode(path)?;
        Self::configure(&conn)?;
        // TASK-448: every transaction takes the write lock at BEGIN, where
        // `busy_timeout` waits for another connection to the same file (the
        // FFI opens the store beside the node). A deferred transaction that
        // has read gets SQLITE_BUSY on its first write at once, without the
        // busy handler: a CAS save failed with "database is locked" while
        // another connection wrote, and the ratchet state stayed in memory.
        conn.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        let mut store = Self {
            conn,
            dek: dek.map(Zeroizing::new),
            locked: false,
            memory_sidecars: MemorySidecars::default(),
            unreadable_rows: Default::default(),
            newer_rows: Default::default(),
            file_offered: Default::default(),
            spooled_copies: Default::default(),
        };
        store.migrate()?;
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
            unreadable_rows: Default::default(),
            newer_rows: Default::default(),
            file_offered: Default::default(),
            spooled_copies: Default::default(),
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
        // TASK-756: the drain inserts the spooled rows next; a key kept here
        // would read each of them as a copy and drop it.
        self.spooled_copies.get_mut().clear();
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

    /// Unseal a column ([`open_with`]). A wrong DEK, corruption or an unsealed
    /// value under a DEK → `StoreError::Decrypt` (loud, like S2/S3 — do not stay
    /// silent about data loss). `locked=true` → `Err(Locked)` (SEC-9: otherwise
    /// passthrough would return ciphertext-as-plaintext).
    pub(crate) fn open_col(&self, cell: Cell, stored: &[u8]) -> Result<Vec<u8>> {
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

    /// META-1: open a column written by [`Store::seal_text`], by the rule of
    /// [`Store::open_col`].
    pub(crate) fn open_text(&self, cell: Cell, stored: Option<Vec<u8>>) -> Result<Option<String>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        open_text_with(self.dek.as_deref(), cell, stored)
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
        // TASK-417: secure_delete zeroes what a DELETE or an UPDATE frees, in
        // the page and in the free list. Without it an erased message stays
        // readable in the file until SQLite happens to reuse the space.
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA synchronous = NORMAL;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA secure_delete = ON;",
        )?;
        Ok(())
    }

    fn configure_in_memory(conn: &Connection) -> Result<()> {
        conn.execute_batch("PRAGMA foreign_keys = ON;\nPRAGMA secure_delete = ON;")?;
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

    /// Tests of other crates: run raw SQL here, to stage a fault the typed
    /// API cannot reach, such as a trigger that refuses a write.
    #[cfg(feature = "test-utils")]
    pub fn test_execute_batch(&self, sql: &str) -> Result<()> {
        self.conn.execute_batch(sql)?;
        Ok(())
    }

    /// TASK-688: rows of a read-only query, each column as text (`NULL`,
    /// a number, the text, a blob in hex). The release fixture reads with
    /// it what the typed API does not list: the schema, so that a
    /// migration left out of [`MIGRATIONS`] shows even when the old
    /// database already carries what it created, and the tombstones.
    #[cfg(feature = "test-utils")]
    pub fn test_query_rows(&self, sql: &str) -> Result<Vec<Vec<String>>> {
        use rusqlite::types::ValueRef;
        let mut stmt = self.conn.prepare(sql)?;
        let columns = stmt.column_count();
        let rows = stmt.query_map([], |r| {
            (0..columns)
                .map(|i| {
                    Ok(match r.get_ref(i)? {
                        ValueRef::Null => "NULL".to_string(),
                        ValueRef::Integer(v) => v.to_string(),
                        ValueRef::Real(v) => format!("{v:?}"),
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                        ValueRef::Blob(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
                    })
                })
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// How many rows the reads skipped as damaged, over this store's life:
    /// a row that did not decrypt ([`Store::keep_readable`]) or a column of
    /// a width no writer produces (TASK-303 STORE2-10). A listing keeps the
    /// rows it can read; this is where the rest is seen.
    pub fn unreadable_rows_skipped(&self) -> u64 {
        self.unreadable_rows.get()
    }

    /// TASK-697: how many rows the reads skipped, over this store's life,
    /// because a newer Min sealed them ([`StoreError::NewerSeal`]). Kept
    /// apart from [`Store::unreadable_rows_skipped`]: these rows are not
    /// damaged, an update of Min reads them.
    pub fn newer_rows_skipped(&self) -> u64 {
        self.newer_rows.get()
    }

    /// Count `n` damaged rows a read skipped.
    pub(crate) fn note_unreadable(&self, n: usize) {
        self.unreadable_rows
            .set(self.unreadable_rows.get() + n as u64);
    }

    /// TASK-303 STORE1-5: open each row of a listing, skipping the ones that
    /// do not decrypt. One damaged row used to fail the whole listing — the
    /// chat history, or a recipient's propagation queue for good, since it
    /// sat at the FIFO head. When no row opens, that is the key, not a row,
    /// and the listing fails as before; any other error fails it at once.
    /// TASK-697: a row a newer Min sealed is skipped the same way and counted
    /// apart ([`Store::newer_rows_skipped`]); when no row opens and one of
    /// them is newer, the listing fails as [`StoreError::NewerSeal`].
    pub(crate) fn keep_readable<R, T>(
        &self,
        raw: Vec<R>,
        mut open: impl FnMut(R) -> Result<T>,
    ) -> Result<Vec<T>> {
        let total = raw.len();
        let mut out = Vec::with_capacity(total);
        let mut newer = None;
        let mut newer_count = 0;
        for row in raw {
            match open(row) {
                Ok(item) => out.push(item),
                Err(StoreError::Decrypt) => {}
                Err(StoreError::NewerSeal(v)) => {
                    newer = Some(v);
                    newer_count += 1;
                }
                Err(e) => return Err(e),
            }
        }
        let skipped = total - out.len();
        if skipped > 0 && out.is_empty() {
            return Err(newer.map_or(StoreError::Decrypt, StoreError::NewerSeal));
        }
        self.note_unreadable(skipped - newer_count);
        self.newer_rows
            .set(self.newer_rows.get() + newer_count as u64);
        Ok(out)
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
        // TASK-303 STORE1-6: a schema from a newer build is not ours to
        // open; writing our version below would also hide it.
        if current > LATEST_SCHEMA_VERSION {
            return Err(StoreError::NewerSchema {
                found: current,
                supported: LATEST_SCHEMA_VERSION,
            });
        }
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
            unreadable_rows: Default::default(),
            newer_rows: Default::default(),
            file_offered: Default::default(),
            spooled_copies: Default::default(),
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

    /// TASK-770: the spool entries after `after_id`, in FIFO order, as
    /// [`Self::spool_list`] gives them: a node under the lock reads the file
    /// references the spool keeps without reading again the rows it read.
    pub fn spool_list_after(&self, after_id: i64) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, sealed FROM inbound_spool WHERE id > ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(rusqlite::params![after_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(StoreError::from)
    }

    /// TASK-756: the message `msg_hash` went into the spool under this lock:
    /// a copy of it that arrives before the unlock is a duplicate
    /// ([`Store::inbox_insert_full`] answers `Ok(None)`), not a new row.
    pub fn spool_note_copy(&self, msg_hash: &[u8; min_identity::TRUNCATED_HASH_LEN]) {
        self.spooled_copies.borrow_mut().insert(*msg_hash);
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
mod sec9_lock_tests;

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
mod tests;
