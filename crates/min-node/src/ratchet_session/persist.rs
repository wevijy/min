// SPDX-License-Identifier: Apache-2.0
//! Persistence of `RatchetRegistry` sessions: saving after an operation,
//! retrying unsaved sessions, and restoring established ones on start.
//! Moved out of `ratchet_session.rs` verbatim (TASK-322).

use super::*;

impl RatchetRegistry {
    /// A-S1-persist S3: snapshot of the Established session into the store. CAS-save with
    /// expected=persisted_version → protection against rollback. On success updates
    /// persisted_version. On save failure → propagated up; the caller returns
    /// Err and does NOT broadcast the action (save-before-send invariant).
    ///
    /// A-S1-RESTORE-SCAN-PREAUTH: alongside the blob its `StateFingerprint` is written —
    /// by it the responder finds the session under the restore-LR
    /// in one indexed SELECT instead of scanning the table and decrypting
    /// every row. Write-through here, at the single persist point
    /// of an established session: the index cannot lag the blob, because
    /// it is written in the same transaction.
    ///
    /// TASK-261: with [`OnLocked::Defer`] a locked store is not an error —
    /// RAM stays authoritative and the entry is marked unsaved. Sending
    /// passes [`OnLocked::Fail`]: a ciphertext out before its state is on
    /// disk lets a restart encrypt again under the same message key.
    pub(super) fn persist_after_op(
        &mut self,
        peer_dest: &[u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        on_locked: OnLocked,
    ) -> Result<(), RatchetSessionError> {
        let entry = self.entries.get_mut(peer_dest).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "persist_after_op: no entry for {}",
                hex::encode(peer_dest)
            ))
        })?;
        let Entry::Established {
            session,
            persisted_version,
            unsaved,
            ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "persist_after_op: not Established".into(),
            ));
        };
        let defer = |unsaved: &mut bool, e: &min_store::StoreError| {
            let deferred =
                matches!(e, min_store::StoreError::Locked) && on_locked == OnLocked::Defer;
            *unsaved |= deferred;
            deferred
        };
        let expected = match *persisted_version {
            Some(v) => v,
            None => match store.mls_state_load(peer_dest) {
                Ok(row) => *persisted_version.insert(row.map_or(0, |r| r.version)),
                Err(e) if defer(unsaved, &e) => return Ok(()),
                Err(e) => return Err(RatchetSessionError::Store(format!("mls_state_load: {e}"))),
            },
        };
        let fp = session.state_fingerprint();
        let blob = session.snapshot().map_err(RatchetSessionError::from)?;
        match store.mls_state_save_cas(
            peer_dest,
            &blob,
            expected,
            Some(min_store::mls_state::MlsStateIndex {
                epoch: fp.epoch,
                fingerprint: fp.fingerprint,
            }),
        ) {
            Ok(new_version) => {
                *persisted_version = Some(new_version);
                *unsaved = false;
                Ok(())
            }
            Err(e) if defer(unsaved, &e) => Ok(()),
            Err(e) => Err(RatchetSessionError::Store(format!(
                "mls_state_save_cas: {e}"
            ))),
        }
    }

    /// TASK-261: writes every session a locked store refused. The node
    /// calls this on `DekUnlock`, and TASK-448 on its persist tick while the
    /// store is unlocked. Returns how many sessions reached the disk; one
    /// the store still refuses stays unsaved for the next try, and the log
    /// names the outcome and the try.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let unsaved: Vec<[u8; ADDRESS_LEN]> = self
            .entries
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Established { unsaved: true, .. }))
            .map(|(dest, _)| *dest)
            .collect();
        // A session written by its next operation, or dropped, owes no try.
        self.unsaved_attempts
            .retain(|dest, _| unsaved.contains(dest));
        let mut saved = 0usize;
        for dest in unsaved {
            let attempt = {
                let n = self.unsaved_attempts.entry(dest).or_insert(0);
                *n += 1;
                *n
            };
            match self.persist_after_op(&dest, store, OnLocked::Fail) {
                Ok(()) => {
                    saved += 1;
                    self.unsaved_attempts.remove(&dest);
                    tracing::info!(peer = %hex::encode(dest), attempt,
                        "RATCHET: unsaved session written");
                }
                Err(e) => tracing::warn!(peer = %hex::encode(dest), attempt, error = %e,
                    "RATCHET: unsaved session not written, tried again on the next persist tick"),
            }
        }
        saved
    }

    /// TASK-448: the node's persist tick. A session the unlocked store
    /// refused (another connection held the file past `busy_timeout`) is
    /// written on a later tick, not kept in memory until its next message.
    /// A locked store refuses it by design and is not tried: unlock writes it.
    pub fn persist_unsaved_on_tick(&mut self, store: &mut min_store::Store) -> usize {
        let owed = self
            .entries
            .values()
            .any(|e| matches!(e, Entry::Established { unsaved: true, .. }));
        if !owed || store.is_locked() {
            return 0;
        }
        self.persist_unsaved(store)
    }

    /// A-S1-persist S4: restores an Established session from a previously
    /// persisted snapshot. The caller passes a NEW `link_id` (the old Link
    /// is dead after the restart). On success `Entry::Established` is ready for
    /// encrypt/decrypt, continuing the ratchet state.
    ///
    /// **P0-A invariant (WIRE-CRYPTO-2 S4, defence-in-depth):** the transport
    /// link key is not subject to restoration — the MLS ratchet (`snapshot_blob`)
    /// is restored, the Link key is not. `SESSION-STRUCTS-HOLD-UNREAD-KEY-
    /// MATERIAL`: the registry no longer receives this key — its only holder is
    /// the `LinkRegistry` (`link::state::LinkSession::derived_key`,
    /// `Zeroizing`), and it is also derived by a fresh ECDH on each Link. That is,
    /// "reattaching the old link_key" is impossible here not by agreement, but
    /// because the registry would have nothing to reattach.
    ///
    /// `persisted_version` — the version read from the store (the caller passes
    /// `row.version`). Subsequent persists increment from it.
    pub fn restore_established(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        snapshot_blob: &[u8],
        link_id: [u8; 16],
        persisted_version: u64,
    ) -> Result<(), RatchetSessionError> {
        let session = Session::from_snapshot(snapshot_blob).map_err(RatchetSessionError::from)?;
        let peer_credential = session
            .other_member_credential()
            .map_err(RatchetSessionError::from)?;
        self.entries.insert(
            peer_dest,
            Entry::Established {
                session,
                link_id,
                peer_credential,
                persisted_version: Some(persisted_version),
                unsaved: false,
                rekey: None,
                welcome_retx: None,
                decrypt_failures: 0,
                opened: VecDeque::new(),
            },
        );
        self.link_to_dest.insert(link_id, peer_dest);
        Ok(())
    }
}
