// SPDX-License-Identifier: Apache-2.0
//! META-1: whole-file encryption of `messages.db` with SQLCipher.
//!
//! Column sealing (`seal_col`) hides content but leaves who-and-when in the
//! clear: address hashes, timestamps, group membership. SQLCipher encrypts
//! every page, so those go dark as well. The key is derived from the device
//! DEK under its own HKDF domain; a store opened without a DEK stays plain
//! SQLite (tests, CLI without a sealed identity).

use std::path::Path;

use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::{Result, StoreError};

/// HKDF domain of the SQLCipher page key; distinct from the column-sealing
/// domain so the two keys never coincide.
const SQLCIPHER_KEY_DOMAIN: &[u8] = b"min-store-sqlcipher-v1";

/// First 16 bytes of every unencrypted SQLite file.
const PLAIN_SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// `true` when `path` holds an unencrypted SQLite database. A missing or
/// shorter file is not one (a new database is created encrypted).
pub(crate) fn is_plaintext_db(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut header = [0u8; 16];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(&header == PLAIN_SQLITE_HEADER),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// SQLCipher raw-key literal `x'<64 hex>'`: a raw key skips the passphrase
/// KDF, which the DEK (already 32 random bytes) does not need.
fn raw_key_literal(dek: &[u8; 32]) -> Zeroizing<String> {
    let key: Zeroizing<[u8; 32]> =
        min_crypto::hkdf_kdf::derive_array(dek, None, SQLCIPHER_KEY_DOMAIN);
    let mut literal = Zeroizing::new(String::with_capacity(67));
    literal.push_str("x'");
    for byte in key.iter() {
        literal.push_str(&format!("{byte:02x}"));
    }
    literal.push('\'');
    literal
}

/// Key `conn` (must be its first statement) and prove the key opens it.
///
/// Fails closed when the linked SQLite is not SQLCipher: plain SQLite
/// ignores `PRAGMA key` silently and would write the database in the clear.
/// A wrong key surfaces as [`StoreError::Decrypt`].
pub(crate) fn apply_key(conn: &Connection, dek: &[u8; 32]) -> Result<()> {
    let literal = raw_key_literal(dek);
    conn.execute_batch(&format!("PRAGMA key = \"{}\";", literal.as_str()))?;
    let cipher: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .ok();
    if cipher.is_none_or(|v| v.is_empty()) {
        return Err(StoreError::Migration(
            "SQLCipher is not linked: refusing to open messages.db unencrypted".into(),
        ));
    }
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| StoreError::Decrypt)?;
    Ok(())
}

/// Serialises the plaintext check and the export: the FFI opens a `Store`
/// per call from several threads, and two exports into one sibling file
/// overwrite each other. The app is a single process, so an in-process lock
/// covers every opener.
static MIGRATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Encrypt `path` under the DEK-derived key if it is still plaintext.
pub(crate) fn ensure_encrypted(path: &Path, dek: &[u8; 32]) -> Result<()> {
    let _guard = MIGRATION_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if is_plaintext_db(path)? {
        encrypt_plaintext_db(path, dek)?;
    }
    Ok(())
}

/// Re-encrypt a plaintext `messages.db` in place under the DEK-derived key.
///
/// Exports into a sibling file and renames it over the original, so a crash
/// leaves either the old plaintext file (migrated on the next open) or the
/// finished encrypted one, never a half-written database.
fn encrypt_plaintext_db(path: &Path, dek: &[u8; 32]) -> Result<()> {
    let tmp = path.with_extension("sqlcipher-tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = Connection::open(path)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let literal = raw_key_literal(dek);
        conn.execute(
            &format!(
                "ATTACH DATABASE ?1 AS encrypted KEY \"{}\"",
                literal.as_str()
            ),
            rusqlite::params![tmp.to_string_lossy()],
        )?;
        conn.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
        // `sqlcipher_export` copies schema and rows, not the header field
        // that `migrate` reads the schema version from.
        conn.execute_batch(&format!(
            "PRAGMA encrypted.user_version = {version}; DETACH DATABASE encrypted;"
        ))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const DEK: [u8; 32] = [0x5a; 32];
    const PEER: [u8; min_identity::ADDRESS_LEN] = [0x11; min_identity::ADDRESS_LEN];

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-cipher-{tag}-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn one_message(store: &Store) -> Vec<u8> {
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1, "exactly the one message written");
        list[0].content.clone()
    }

    /// (a) keyed file carries no plaintext header or content; the same DEK
    /// reads it, a wrong DEK and no DEK are refused.
    #[test]
    fn keyed_store_is_encrypted_and_needs_its_key() {
        let path = tmp_path("keyed");
        {
            let store = Store::open(&path, Some(DEK)).unwrap();
            store.inbox_insert(PEER, None, b"hello", 1).unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.starts_with(PLAIN_SQLITE_HEADER), "header is encrypted");
        assert!(
            !raw.windows(PEER.len()).any(|w| w == PEER),
            "sender hash not on disk"
        );

        assert_eq!(
            one_message(&Store::open(&path, Some(DEK)).unwrap()),
            b"hello"
        );
        assert!(matches!(
            Store::open(&path, Some([0x5b; 32])),
            Err(StoreError::Decrypt)
        ));
        assert!(Store::open(&path, None).is_err(), "no DEK cannot read it");
        let _ = std::fs::remove_file(&path);
    }

    /// (b) a database written by the previous build (plain SQLite) is
    /// encrypted on the first open with a DEK and keeps its rows.
    #[test]
    fn legacy_plaintext_db_is_encrypted_on_open() {
        let path = tmp_path("legacy");
        {
            let store = Store::open(&path, None).unwrap();
            store.inbox_insert(PEER, None, b"old", 1).unwrap();
        }
        assert!(
            is_plaintext_db(&path).unwrap(),
            "scene: legacy file is plain"
        );

        assert_eq!(one_message(&Store::open(&path, Some(DEK)).unwrap()), b"old");
        assert!(!is_plaintext_db(&path).unwrap(), "migrated in place");
        assert!(
            !path.with_extension("sqlcipher-tmp").exists(),
            "no export left over"
        );
        // Reopen: schema version survived the export, rows still there.
        assert_eq!(one_message(&Store::open(&path, Some(DEK)).unwrap()), b"old");
        let _ = std::fs::remove_file(&path);
    }

    /// (c) the backup snapshot of a keyed store restores under the same DEK.
    #[test]
    fn snapshot_of_keyed_store_restores() {
        let path = tmp_path("snap-src");
        let restored = tmp_path("snap-dst");
        {
            let store = Store::open(&path, Some(DEK)).unwrap();
            store.inbox_insert(PEER, None, b"kept", 1).unwrap();
        }
        let bytes = crate::db_snapshot_bytes(&path, Some(&DEK)).unwrap();
        assert!(
            !bytes.starts_with(PLAIN_SQLITE_HEADER),
            "snapshot stays encrypted"
        );
        std::fs::write(&restored, &bytes).unwrap();
        assert_eq!(
            one_message(&Store::open(&restored, Some(DEK)).unwrap()),
            b"kept"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&restored);
    }

    /// (e) the FFI opens a short-lived `Store` per call from several threads;
    /// on the first launch after the upgrade they all meet a plaintext file.
    /// Exactly one may migrate it, the rest must open the result.
    #[test]
    fn concurrent_opens_migrate_legacy_db_once() {
        const OPENERS: usize = 8;
        let path = tmp_path("race");
        {
            let store = Store::open(&path, None).unwrap();
            store.inbox_insert(PEER, None, b"raced", 1).unwrap();
        }
        let barrier = std::sync::Barrier::new(OPENERS);
        let results: Vec<Result<Vec<u8>>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..OPENERS)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        Store::open(&path, Some(DEK)).map(|store| one_message(&store))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let failed: Vec<String> = results
            .iter()
            .filter_map(|r| r.as_ref().err().map(|e| e.to_string()))
            .collect();
        assert!(failed.is_empty(), "every opener succeeds: {failed:?}");
        assert_eq!(results.len(), OPENERS);
        assert!(!is_plaintext_db(&path).unwrap(), "migrated");
        assert!(!path.with_extension("sqlcipher-tmp").exists());
        let _ = std::fs::remove_file(&path);
    }

    /// (f) SQLCipher authenticates every page: one flipped byte is refused,
    /// never read back as data. Page 1 fails the open; a page further in
    /// fails the read that touches it.
    #[test]
    fn flipped_byte_in_encrypted_file_is_refused() {
        const PAGE: usize = 4096;
        let path = tmp_path("tamper");
        {
            let store = Store::open(&path, Some(DEK)).unwrap();
            store.inbox_insert(PEER, None, b"untouched", 1).unwrap();
        }
        let clean = std::fs::read(&path).unwrap();
        assert!(clean.len() > 2 * PAGE, "scene: more than one page");

        // Byte 100 of page 1 lies past the 16-byte salt, inside its ciphertext.
        let mut first = clean.clone();
        first[100] ^= 0x01;
        std::fs::write(&path, &first).unwrap();
        assert!(
            matches!(Store::open(&path, Some(DEK)), Err(StoreError::Decrypt)),
            "a flipped byte on page 1 must refuse the open"
        );

        // The same flip on every page past the first: whichever page holds the
        // inbox row, reading it has to fail.
        let mut later = clean.clone();
        for page in (PAGE..later.len()).step_by(PAGE) {
            later[page + 100] ^= 0x01;
        }
        std::fs::write(&path, &later).unwrap();
        let read = Store::open(&path, Some(DEK)).and_then(|store| store.inbox_list(10));
        assert!(
            read.is_err(),
            "a flipped data page must not read back: {read:?}"
        );

        // Control: the untouched bytes still open and read.
        std::fs::write(&path, &clean).unwrap();
        assert_eq!(
            one_message(&Store::open(&path, Some(DEK)).unwrap()),
            b"untouched"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// (d) without a DEK the store stays plain SQLite.
    #[test]
    fn store_without_dek_stays_plain() {
        let path = tmp_path("plain");
        drop(Store::open(&path, None).unwrap());
        assert!(is_plaintext_db(&path).unwrap());
        let _ = std::fs::remove_file(&path);
    }
}
