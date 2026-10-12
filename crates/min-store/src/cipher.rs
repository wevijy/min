// SPDX-License-Identifier: Apache-2.0
//! META-1: whole-file encryption of `messages.db` with SQLCipher.
//!
//! Column sealing (`seal_col`) hides content but leaves who-and-when in the
//! clear: address hashes, timestamps, group membership. SQLCipher encrypts
//! every page, so those go dark as well. The key is derived from the device
//! DEK under its own HKDF domain; a store opened without a DEK stays plain
//! SQLite (tests, CLI without a sealed identity). A plain file is never
//! encrypted in place: under a DEK it is refused (TASK-174).

use rusqlite::{Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::{Result, StoreError};

/// HKDF domain of the SQLCipher page key; distinct from the column-sealing
/// domain so the two keys never coincide.
const SQLCIPHER_KEY_DOMAIN: &[u8] = b"min-store-sqlcipher-v1";

/// `PRAGMA key = "x'<64 hex>'";`, the statement that keys a connection.
const KEY_PRAGMA_LEN: usize = 83;

/// The keying statement with the SQLCipher raw-key literal: a raw key skips
/// the passphrase KDF, which the DEK (already 32 random bytes) does not need.
///
/// TASK-302 STORE2-14: written into one buffer sized up front, so no
/// temporary string and no reallocation leaves the key behind on the heap.
/// rusqlite still copies the statement into its own `CString`, which this
/// crate cannot wipe.
fn key_pragma(dek: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let key: Zeroizing<[u8; 32]> =
        min_crypto::hkdf_kdf::derive_array(dek, None, SQLCIPHER_KEY_DOMAIN);
    let mut pragma = Zeroizing::new(String::with_capacity(KEY_PRAGMA_LEN));
    pragma.push_str("PRAGMA key = \"x'");
    for byte in key.iter() {
        // Writing into a `String` cannot fail.
        let _ = write!(pragma, "{byte:02x}");
    }
    pragma.push_str("'\";");
    pragma
}

/// Key `conn` (must be its first statement) and prove the key opens it.
///
/// Fails closed when the linked SQLite is not SQLCipher: plain SQLite
/// ignores `PRAGMA key` silently and would write the database in the clear.
/// A wrong key surfaces as [`StoreError::Decrypt`].
pub(crate) fn apply_key(conn: &Connection, dek: &[u8; 32]) -> Result<()> {
    conn.execute_batch(key_pragma(dek).as_str())?;
    // TASK-303 STORE2-11: only "no answer" means plain SQLite, and only
    // `SQLITE_NOTADB` means a wrong key. Every failure used to read as one of
    // the two, so a busy database read as a wrong key.
    let cipher: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .optional()?;
    if cipher.is_none_or(|v| v.is_empty()) {
        return Err(StoreError::Migration(
            "SQLCipher is not linked: refusing to open messages.db unencrypted".into(),
        ));
    }
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::NotADatabase =>
        {
            Err(StoreError::Decrypt)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use std::path::Path;

    /// First 16 bytes of every unencrypted SQLite file.
    const PLAIN_SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

    /// `true` when `path` holds an unencrypted SQLite database. A missing or
    /// shorter file is not one (a new database is created encrypted).
    fn is_plaintext_db(path: &Path) -> Result<bool> {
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

    const DEK: [u8; 32] = [0x5a; 32];

    /// TASK-302: the statement fills the buffer it was given and no more, so
    /// it never moved to a second one.
    #[test]
    fn the_key_pragma_is_written_in_one_buffer() {
        let pragma = key_pragma(&DEK);
        assert_eq!(pragma.len(), KEY_PRAGMA_LEN);
        assert_eq!(pragma.capacity(), KEY_PRAGMA_LEN);
        assert!(pragma.starts_with("PRAGMA key = \"x'") && pragma.ends_with("'\";"));
    }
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

    /// TASK-303 STORE2-11: a busy database is not a wrong key. The probe read
    /// mapped every failure to `Decrypt`, so a lock held by another
    /// connection read as "this key does not open the file".
    #[test]
    fn a_locked_database_is_not_read_as_a_wrong_key() {
        let path = tmp_path("busy");
        drop(Store::open(&path, Some(DEK)).unwrap());
        let holder = Connection::open(&path).unwrap();
        apply_key(&holder, &DEK).unwrap();
        holder
            .execute_batch("BEGIN EXCLUSIVE; CREATE TABLE t303 (x);")
            .unwrap();

        let opened = Store::open(&path, Some(DEK));
        assert!(
            matches!(opened, Err(StoreError::Sqlite(_))),
            "{:?}",
            opened.as_ref().err()
        );
        holder.execute_batch("ROLLBACK;").unwrap();
        drop(holder);
        assert!(
            Store::open(&path, Some(DEK)).is_ok(),
            "control: the key opens it"
        );
        let _ = std::fs::remove_file(&path);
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

    /// (b) a plain SQLite file is refused under a DEK and left as it was:
    /// nothing encrypts a plaintext database in place any more (TASK-174).
    #[test]
    fn plaintext_db_is_refused_under_a_dek() {
        let path = tmp_path("plain-under-dek");
        {
            let store = Store::open(&path, None).unwrap();
            store.inbox_insert(PEER, None, b"old", 1).unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        assert!(is_plaintext_db(&path).unwrap(), "scene: the file is plain");

        assert!(matches!(
            Store::open(&path, Some(DEK)),
            Err(StoreError::Decrypt)
        ));
        assert!(matches!(
            crate::db_snapshot_bytes(&path, Some(&DEK)),
            Err(StoreError::Decrypt)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before, "left as it was");
        assert_eq!(
            one_message(&Store::open(&path, None).unwrap()),
            b"old",
            "control"
        );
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
