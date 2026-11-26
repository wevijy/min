// SPDX-License-Identifier: Apache-2.0
//! TASK-568: snapshots of what the app keeps of the account outside the
//! store — its contacts and their marks — kept here so that a backup, which
//! carries `messages.db`, carries them too.
//!
//! The value is opaque to the store and a sealed cell, as message bodies
//! are. One row per key; a later snapshot replaces the earlier one.

use rusqlite::{params, OptionalExtension};

use crate::{cells, Result, Store};

impl Store {
    /// The snapshot under `key`, or `None` when none was written (a backup
    /// made before TASK-568 has none).
    pub fn account_state_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value FROM account_state WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        row.map(|v| self.open_col(cells::ACCOUNT_STATE_VALUE, &v))
            .transpose()
    }

    /// Write the snapshot under `key`, replacing the one there.
    pub fn account_state_set(&self, key: &str, value: &[u8], now_ms: i64) -> Result<()> {
        let sealed = self.seal_col(cells::ACCOUNT_STATE_VALUE, value)?;
        self.conn.execute(
            "INSERT INTO account_state (key, value, updated_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                 value = excluded.value, updated_at_ms = excluded.updated_at_ms",
            params![key, sealed, now_ms],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEK: [u8; 32] = [7; 32];

    fn store() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        s.unlock(DEK);
        s
    }

    #[test]
    fn a_snapshot_round_trips_is_replaced_and_is_sealed() {
        let s = store();
        assert_eq!(s.account_state_get("android.contacts").unwrap(), None);
        s.account_state_set("android.contacts", b"{\"contacts.list\":\"aa\"}", 1)
            .unwrap();
        s.account_state_set("android.contacts", b"{\"contacts.list\":\"bb\"}", 2)
            .unwrap();
        assert_eq!(
            s.account_state_get("android.contacts").unwrap().as_deref(),
            Some(&b"{\"contacts.list\":\"bb\"}"[..])
        );
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT value FROM account_state", [], |r| r.get(0))
            .unwrap();
        assert!(
            !raw.windows(2).any(|w| w == b"bb"),
            "the snapshot lies in the clear"
        );
        assert_eq!(s.account_state_get("other").unwrap(), None);
    }
}
