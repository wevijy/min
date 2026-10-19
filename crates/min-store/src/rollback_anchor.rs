// SPDX-License-Identifier: Apache-2.0
//! TASK-177: the file's half of the rollback anchor. The platform keeps the
//! other half where a copy of this file cannot reach it and compares the two
//! before the node starts; this module stores the number and drops the MLS
//! states of a file found rolled back.

use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

/// What [`Store::forget_rolled_back_states`] found in a rolled-back file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolledBackStates {
    /// 1:1 sessions dropped; each peer rotates onto a new handshake.
    pub pair_sessions: usize,
    /// Group states kept: dropping one leaves the group with no way back
    /// short of a new invite. Their sender generations are spent, so the
    /// node owes each a self-update onto a fresh epoch (TASK-409,
    /// [`Store::group_rotation_pending`]).
    pub groups: usize,
}

impl Store {
    /// The anchor generation this file was last seen at; 0 if never anchored.
    pub fn rollback_anchor(&self) -> Result<u64> {
        let generation: Option<i64> = self
            .conn
            .query_row(
                "SELECT generation FROM rollback_anchor WHERE id = 0",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(generation.map_or(0, |g| g as u64))
    }

    /// Record the anchor generation the platform has just moved to.
    pub fn set_rollback_anchor(&self, generation: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO rollback_anchor (id, generation) VALUES (0, ?1)
             ON CONFLICT(id) DO UPDATE SET generation = excluded.generation",
            params![generation as i64],
        )?;
        Ok(())
    }

    /// Drop every 1:1 MLS state and the pair secrets of a file found rolled
    /// back, and owe its groups a rotation. The node must not be running: it holds live sessions
    /// whose next save would expect the dropped rows.
    pub fn forget_rolled_back_states(&mut self) -> Result<RolledBackStates> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.pair_secrets_forget()?;
        self.forget_restored_states()
    }

    /// TASK-409: what a file restored from a backup owes. Its 1:1 MLS states
    /// and its group states are copies of the moment the backup was taken,
    /// so their sender generations may be spent: the 1:1 states are dropped,
    /// as for a rolled-back file, and every group is owed a self-update.
    /// The pair secrets live beside the file, outside the backup, and are
    /// not touched. The node must not be running.
    pub fn forget_restored_states(&mut self) -> Result<RolledBackStates> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let pair_sessions = self.conn.execute("DELETE FROM mls_state", [])?;
        let groups: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM mls_groups", [], |row| row.get(0))?;
        if groups > 0 {
            self.conn.execute(
                "INSERT OR IGNORE INTO group_rotation_pending (pending) VALUES (1)",
                [],
            )?;
        }
        Ok(RolledBackStates {
            pair_sessions,
            groups: groups as usize,
        })
    }

    /// TASK-409: whether the node owes its groups a self-update.
    pub fn group_rotation_pending(&self) -> Result<bool> {
        let row: Option<i64> = self
            .conn
            .query_row("SELECT pending FROM group_rotation_pending", [], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(row.is_some())
    }

    /// TASK-409: the rotation is made; nothing is owed.
    pub fn clear_group_rotation_pending(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM group_rotation_pending", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_never_anchored_is_at_zero() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.rollback_anchor().unwrap(), 0);
    }

    #[test]
    fn the_anchor_keeps_the_last_generation() {
        let store = Store::open_in_memory().unwrap();
        store.set_rollback_anchor(1).unwrap();
        store.set_rollback_anchor(7).unwrap();
        assert_eq!(store.rollback_anchor().unwrap(), 7);
    }

    #[test]
    fn a_rolled_back_file_drops_pair_sessions_and_secrets_and_keeps_groups() {
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"alice", b"state a", None).unwrap();
        store.mls_state_save(b"bob", b"state b", None).unwrap();
        store
            .mls_group_save(b"group", b"me", b"group state", 1, false)
            .unwrap();

        store.pair_secrets_save(b"pair registry").unwrap();

        let found = store.forget_rolled_back_states().unwrap();

        assert_eq!(
            found,
            RolledBackStates {
                pair_sessions: 2,
                groups: 1
            }
        );
        assert!(store.mls_state_load(b"alice").unwrap().is_none());
        assert!(store.mls_state_load(b"bob").unwrap().is_none());
        assert!(store.mls_group_load(b"group").unwrap().is_some());
        assert_eq!(store.pair_secrets_load().unwrap(), None);
        assert!(
            store.group_rotation_pending().unwrap(),
            "the groups owe a rotation"
        );
    }

    #[test]
    fn a_restored_file_drops_pair_sessions_keeps_secrets_and_owes_a_rotation() {
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"alice", b"state a", None).unwrap();
        store
            .mls_group_save(b"group", b"me", b"group state", 1, false)
            .unwrap();
        store.pair_secrets_save(b"pair registry").unwrap();
        assert!(
            !store.group_rotation_pending().unwrap(),
            "a fresh file owes nothing"
        );

        let found = store.forget_restored_states().unwrap();

        assert_eq!(
            found,
            RolledBackStates {
                pair_sessions: 1,
                groups: 1
            }
        );
        assert!(store.mls_state_load(b"alice").unwrap().is_none());
        assert_eq!(
            store.pair_secrets_load().unwrap().as_deref(),
            Some(&b"pair registry"[..])
        );
        assert!(store.group_rotation_pending().unwrap());
        store.clear_group_rotation_pending().unwrap();
        assert!(!store.group_rotation_pending().unwrap());
    }

    #[test]
    fn a_restored_file_without_groups_owes_no_rotation() {
        let mut store = Store::open_in_memory().unwrap();
        store.forget_restored_states().unwrap();
        assert!(!store.group_rotation_pending().unwrap());
    }
}
