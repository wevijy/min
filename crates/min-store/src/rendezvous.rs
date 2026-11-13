// SPDX-License-Identifier: Apache-2.0
//! TASK-590: the rendezvous secret of each contact pair
//! (`plans/unlinkable-addresses.md` §3.1).
//!
//! One row per contact, in `messages.db`: under SQLCipher with everything
//! else, the secret itself a sealed cell. The table goes into a backup and a
//! restore keeps it, unlike `mls_state` — the secret belongs to the contact,
//! not to a session. It is erased with its contact
//! ([`Store::forget_contact`]) and when the contact is blocked
//! ([`Store::rendezvous_forget`]); a node without it neither listens for
//! that peer nor can derive the pair's addresses.
//!
//! Not the pair seeds of the one-packet envelope: those are
//! [`crate::pair_secrets`], expire and stay out of the backup.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

use crate::{cells, Result, Store, StoreError};

pub use min_crypto::rendezvous::{RendezvousSecret, RENDEZVOUS_SECRET_LEN};

/// What the store holds for one contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousSecrets {
    /// The secret both sides have agreed on.
    pub current: RendezvousSecret,
    /// A replacement not yet confirmed by both sides; the node listens on
    /// its addresses too.
    pub candidate: Option<RendezvousSecret>,
}

type Row = (Vec<u8>, Option<Vec<u8>>);

impl Store {
    /// Set the secret of `peer`, replacing any previous one and dropping a
    /// pending candidate.
    pub fn rendezvous_set(
        &self,
        peer: &[u8; ADDRESS_LEN],
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<()> {
        let sealed = self.seal_col(cells::RENDEZVOUS_SECRET, secret)?;
        self.conn.execute(
            "INSERT INTO rendezvous_secrets (peer, secret, candidate, created_at_ms)
             VALUES (?1, ?2, NULL, ?3)
             ON CONFLICT(peer) DO UPDATE SET
                 secret = excluded.secret, candidate = NULL,
                 created_at_ms = excluded.created_at_ms",
            params![peer.as_slice(), sealed, now_ms],
        )?;
        Ok(())
    }

    /// Hold `candidate` beside the current secret of `peer`. `false` when
    /// the peer has no secret: a candidate replaces one, it does not start
    /// a relationship.
    pub fn rendezvous_propose(
        &self,
        peer: &[u8; ADDRESS_LEN],
        candidate: &[u8; RENDEZVOUS_SECRET_LEN],
    ) -> Result<bool> {
        let sealed = self.seal_col(cells::RENDEZVOUS_CANDIDATE, candidate)?;
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET candidate = ?2 WHERE peer = ?1",
            params![peer.as_slice(), sealed],
        )?;
        Ok(rows > 0)
    }

    /// Both sides hold the candidate: it becomes the secret of `peer` and
    /// the old one is gone. `false` when there was no candidate.
    pub fn rendezvous_confirm(&mut self, peer: &[u8; ADDRESS_LEN], now_ms: i64) -> Result<bool> {
        let Some(RendezvousSecrets {
            candidate: Some(candidate),
            ..
        }) = self.rendezvous_get(peer)?
        else {
            return Ok(false);
        };
        self.rendezvous_set(peer, &candidate, now_ms)?;
        Ok(true)
    }

    /// The secrets of `peer`, or `None` when there are none.
    pub fn rendezvous_get(&self, peer: &[u8; ADDRESS_LEN]) -> Result<Option<RendezvousSecrets>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT secret, candidate FROM rendezvous_secrets WHERE peer = ?1",
                params![peer.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|row| self.rendezvous_open(row)).transpose()
    }

    /// Every contact with a secret: what the node builds its listened
    /// addresses from.
    pub fn rendezvous_all(&self) -> Result<Vec<([u8; ADDRESS_LEN], RendezvousSecrets)>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT peer, secret, candidate FROM rendezvous_secrets ORDER BY peer")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, (row.get(1)?, row.get(2)?)))
            })?
            .collect::<rusqlite::Result<Vec<(Vec<u8>, Row)>>>()?;
        rows.into_iter()
            .map(|(peer, row)| {
                let peer: [u8; ADDRESS_LEN] = peer
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::Decrypt)?;
                Ok((peer, self.rendezvous_open(row)?))
            })
            .collect()
    }

    /// Erase the secrets of `peer` — the block action. `true` when there
    /// was a row. A locked store refuses it like every write.
    pub fn rendezvous_forget(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let rows = self.conn.execute(
            "DELETE FROM rendezvous_secrets WHERE peer = ?1",
            params![peer.as_slice()],
        )?;
        Ok(rows > 0)
    }

    fn rendezvous_open(&self, (secret, candidate): Row) -> Result<RendezvousSecrets> {
        let current = fixed(self.open_col(cells::RENDEZVOUS_SECRET, &secret)?)?;
        let candidate = candidate
            .map(|c| {
                self.open_col(cells::RENDEZVOUS_CANDIDATE, &c)
                    .and_then(fixed)
            })
            .transpose()?;
        Ok(RendezvousSecrets { current, candidate })
    }
}

/// A stored secret of the wrong width is a corrupt row, not a short key.
fn fixed(bytes: Vec<u8>) -> Result<RendezvousSecret> {
    let bytes = Zeroizing::new(bytes);
    let array: [u8; RENDEZVOUS_SECRET_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Decrypt)?;
    Ok(Zeroizing::new(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
    const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];
    const DEK: [u8; 32] = [7; 32];
    const K1: [u8; RENDEZVOUS_SECRET_LEN] = [0x51; RENDEZVOUS_SECRET_LEN];
    const K2: [u8; RENDEZVOUS_SECRET_LEN] = [0x52; RENDEZVOUS_SECRET_LEN];

    fn store() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        s.unlock(DEK);
        s
    }

    fn current(s: &Store, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; RENDEZVOUS_SECRET_LEN]> {
        s.rendezvous_get(peer).unwrap().map(|r| *r.current)
    }

    #[test]
    fn a_secret_round_trips_per_peer() {
        let s = store();
        assert_eq!(s.rendezvous_get(&PEER).unwrap(), None);
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.rendezvous_set(&OTHER, &K2, 2).unwrap();
        assert_eq!(current(&s, &PEER), Some(K1));
        assert_eq!(current(&s, &OTHER), Some(K2));
        let all = s.rendezvous_all().unwrap();
        assert_eq!(
            all.iter()
                .map(|(p, r)| (*p, *r.current))
                .collect::<Vec<_>>(),
            vec![(PEER, K1), (OTHER, K2)]
        );
    }

    #[test]
    fn the_secret_is_sealed_in_its_cell() {
        let s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        let stored: Vec<u8> = s
            .conn
            .query_row("SELECT secret FROM rendezvous_secrets", [], |r| r.get(0))
            .unwrap();
        assert_ne!(stored, K1.to_vec());
        // A blob moved to the other column does not open there.
        s.conn
            .execute("UPDATE rendezvous_secrets SET candidate = secret", [])
            .unwrap();
        assert!(matches!(s.rendezvous_get(&PEER), Err(StoreError::Decrypt)));
    }

    #[test]
    fn a_candidate_waits_beside_the_secret_until_confirmed() {
        let mut s = store();
        assert!(
            !s.rendezvous_propose(&PEER, &K2).unwrap(),
            "no relationship"
        );
        assert!(!s.rendezvous_confirm(&PEER, 1).unwrap());
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        assert!(!s.rendezvous_confirm(&PEER, 2).unwrap(), "nothing proposed");

        assert!(s.rendezvous_propose(&PEER, &K2).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate.map(|c| *c)), (K1, Some(K2)));

        assert!(s.rendezvous_confirm(&PEER, 3).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate), (K2, None));
    }

    /// TASK-590 AC#2. Deleting the contact and blocking it both erase the
    /// secret, the candidate with it; another contact's stays.
    #[test]
    fn rendezvous_secret_dropped_on_block() {
        let mut s = store();
        for peer in [&PEER, &OTHER] {
            s.rendezvous_set(peer, &K1, 1).unwrap();
            s.rendezvous_propose(peer, &K2).unwrap();
        }
        // Block: the secret goes, the history is not this call's business.
        assert!(s.rendezvous_forget(&PEER).unwrap());
        assert_eq!(s.rendezvous_get(&PEER).unwrap(), None);
        assert!(!s.rendezvous_forget(&PEER).unwrap(), "idempotent");
        assert_eq!(current(&s, &OTHER), Some(K1));

        // Delete: `forget_contact` takes it with the rest of the peer.
        s.forget_contact(&OTHER).unwrap();
        assert_eq!(s.rendezvous_get(&OTHER).unwrap(), None);
        assert!(s.rendezvous_all().unwrap().is_empty());
    }

    /// TASK-590 AC#3. What a restored or rolled-back file drops is session
    /// state; the contact's secret stays, or the contact could not be found
    /// again.
    #[test]
    fn rendezvous_secret_survives_restore() {
        let mut s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.rendezvous_propose(&PEER, &K2).unwrap();
        s.mls_state_save(b"peer", b"state", None).unwrap();

        let dropped = s.forget_restored_states().unwrap();
        assert_eq!(dropped.pair_sessions, 1, "the restore path ran");
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate.map(|c| *c)), (K1, Some(K2)));

        s.forget_rolled_back_states().unwrap();
        assert_eq!(current(&s, &PEER), Some(K1));
    }

    #[test]
    fn a_locked_store_refuses_every_call() {
        let mut s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.lock();
        assert!(matches!(s.rendezvous_get(&PEER), Err(StoreError::Locked)));
        assert!(matches!(s.rendezvous_all(), Err(StoreError::Locked)));
        assert!(matches!(
            s.rendezvous_set(&PEER, &K2, 2),
            Err(StoreError::Locked)
        ));
        assert!(matches!(
            s.rendezvous_propose(&PEER, &K2),
            Err(StoreError::Locked)
        ));
        assert!(matches!(
            s.rendezvous_forget(&PEER),
            Err(StoreError::Locked)
        ));
    }
}
