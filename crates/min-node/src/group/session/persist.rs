// SPDX-License-Identifier: Apache-2.0
//! Persistence: restoring groups from the store, the journal, and the pre-join
//! snapshot.

use super::*;

impl GroupRegistry {
    /// Production load path: at startup
    /// (`node.rs`, after `GroupRegistry::new()`) every sealed
    /// `mls_groups` row for the current identity is re-read and restored as active
    /// [`GroupEntry`] in memory. Without this wiring, active groups do not
    /// survive a node restart (saved on disk, never reloaded).
    ///
    /// Contract:
    /// - Idempotent: a repeated call on a full registry — overwrites
    ///   entries with the same session snapshots (consistency-safe; session
    ///   self-contained). The caller usually calls it exactly once, right after `new()`.
    /// - Skip tombstones: a row with an empty `blob` (left/removed/wiped) OR
    ///   a tombstone decoded to an empty `session_blob` (`session_blob.is_empty()`) is skipped
    ///   without error. The `previous_membership` flag is stored in the row → the UI knows that
    ///   it was a member via [`min_store::Store::mls_group_load`], not via restore.
    /// - Skip corrupt: a row with an unreadable `blob` (unseal/decode err) is logged
    ///   with `warn!` and skipped — better to lose one group than to brick
    ///   the whole startup pipeline (mirror of the `replay_outbox_at_startup` policy).
    ///
    /// All groups for the current identity sit under one `credential_pk` =
    /// `Identity::from_min_identity(me).credential_pubkey()` (determinism:
    /// signer pubkey = `me.public().sign_pub` — `from_min_identity` does not
    /// randomise it). Therefore `mls_group_list_by_cred(cred_pk)` returns
    /// exactly the group_ids that belong to the current node.
    ///
    /// Returns the number of restored active entries (without tombstone/
    /// corrupt ones). `Err` only if `list_by_cred` itself failed at the SQL level —
    /// per-group errors are logged and skipped, not propagated.
    pub fn restore_from_store(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<usize, GroupRegistryError> {
        let identity = Identity::from_min_identity(me)?;
        let credential_pk = identity.credential_pubkey();
        let group_ids = store
            .mls_group_list_by_cred(&credential_pk)
            .map_err(|e| GroupRegistryError::Store(format!("list_by_cred: {e}")))?;
        let mut restored = 0usize;
        for gid in group_ids {
            let row = match store.mls_group_load(&gid) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: mls_group_load failed, skipping");
                    continue;
                }
            };
            // Tombstone (legacy/explicit): empty raw blob → group left/
            // removed. The row is kept for the UI ("previous_membership"), but
            // no active entry is created.
            if row.blob.is_empty() {
                continue;
            }
            let (session_blob, dest_hash_map, blocked, owner_dest_hash, openness, sole_voucher) =
                match decode_entry_blob(&row.blob) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: decode_entry_blob failed, skipping");
                        continue;
                    }
                };
            // Tombstone-v2 (valid decoder but empty session_blob) — also skipped.
            if session_blob.is_empty() {
                continue;
            }
            let session = match Session::from_snapshot(&session_blob) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: Session::from_snapshot failed, skipping");
                    continue;
                }
            };
            self.groups.insert(
                gid,
                GroupEntry {
                    session,
                    credential_pk: row.credential_pk,
                    persisted_version: row.version,
                    dest_hash_map,
                    previous_membership: row.previous_membership,
                    blocked,
                    owner_dest_hash,
                    openness,
                    sole_voucher,
                    unsaved: false,
                    prior_unread: false,
                    unjournaled: false,
                    journal_row: None,
                },
            );
            restored += 1;
        }
        // `F4-PREJOIN`: the pre-join state is brought up by the SAME boot call, in the
        // same `spawn_blocking`. An error here must not bring down the group restore:
        // joined groups and unfinished invites are independent things, and losing the
        // second is no reason to lose the first.
        if let Err(e) = self.restore_prejoin(me, store) {
            tracing::warn!(error = %e, "GROUP restore: pre-join snapshot not restored — continuing without it");
        }
        Ok(restored)
    }

    /// TASK-252: writes every group a locked store refused. The node calls
    /// this on `DekUnlock`. Returns how many groups reached the disk; one the
    /// store still refuses stays unsaved and is tried again on the next
    /// unlock.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let mut saved = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unsaved) {
            match persist_entry(entry, group_id, store) {
                Ok(()) if !entry.unsaved => saved += 1,
                Ok(()) => {}
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP unlock: unsaved state not written"),
            }
        }
        saved
    }

    /// TASK-409: writes one group after its sender generation moved, before
    /// the ciphertext leaves. A sent message spends a generation, and a state
    /// on disk behind it would seal the next message after a restart under a
    /// message key the members have already used.
    ///
    /// A locked store refuses the write; the state then goes to the spool at
    /// once rather than at the end of the turn, and with «background
    /// delivery» off, where nothing may go to the spool, the send is refused:
    /// a state that lives in memory only is lost with the process. That is
    /// how a 1:1 send under a locked store behaves too.
    pub fn persist_group(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        me: &PrivateIdentity,
        background_delivery: bool,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let entry = self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!("unknown group_id={}", hex::encode(group_id)))
        })?;
        persist_entry(entry, group_id, store)?;
        if !entry.unsaved {
            return Ok(());
        }
        if !background_delivery {
            return Err(GroupRegistryError::Store(
                "store locked and background delivery off: the group state cannot be kept".into(),
            ));
        }
        entry.journal(group_id, store, me, now_ms)
    }

    /// TASK-409: a self-update of our leaf in every group that has other
    /// members, for a file restored or rolled back
    /// ([`min_store::Store::group_rotation_pending`]). Its sender generations
    /// may be spent; the update moves the group to an epoch whose message
    /// keys no ciphertext has used. A group whose update fails is logged and
    /// left as it was.
    pub fn rotate_all(&mut self, store: &mut min_store::Store) -> Vec<RotationOutcome> {
        let mut rotated = Vec::new();
        for (group_id, entry) in self.groups.iter_mut() {
            let fanout_targets = entry.session.other_members_credentials();
            if fanout_targets.is_empty() {
                continue;
            }
            match rotate_entry(entry, group_id, store) {
                Ok((commit_bytes, new_epoch)) => rotated.push(RotationOutcome {
                    group_id: group_id.clone(),
                    commit_bytes,
                    fanout_targets,
                    new_epoch,
                }),
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP rotation after restore: self-update not made"),
            }
        }
        rotated
    }

    /// TASK-252: seal every group whose unsaved state changed to the spool,
    /// so a process death before unlock does not lose it. With «background
    /// delivery» off nothing is written while locked, and the state lives in
    /// memory only. Returns how many rows were written.
    pub fn journal_unsaved(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        background_delivery: bool,
        now_ms: i64,
    ) -> usize {
        if !background_delivery {
            return 0;
        }
        let mut written = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unjournaled) {
            match entry.journal(group_id, store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP journal: unsaved state not journaled"),
            }
        }
        if self.prejoin_unjournaled {
            match self.journal_prejoin(store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(error = %e, "pre-join journal: snapshot not journaled"),
            }
        }
        written
    }

    /// TASK-252: at start, before [`Self::restore_from_store`], write the
    /// journal a previous run left in the spool. The latest row of each
    /// group is applied when the disk has not moved past the state it was
    /// built on; every row of the group is used up either way. A locked
    /// store leaves the journal for a start that can write. The pre-join
    /// snapshot (TASK-253) is applied the same way. Returns how many rows
    /// were written, groups and snapshot together.
    pub fn apply_journal(me: &PrivateIdentity, store: &mut min_store::Store) -> usize {
        if store.is_locked() {
            return 0;
        }
        let rows = match store.spool_list() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "GROUP journal: spool_list failed");
                return 0;
            }
        };
        let mut latest: BTreeMap<Vec<u8>, (crate::spool::GroupStateSpoolRecord, Vec<i64>)> =
            BTreeMap::new();
        let mut prejoin: Option<(crate::spool::PrejoinSpoolRecord, Vec<i64>)> = None;
        for (id, sealed) in rows {
            let rec = match crate::spool::unseal(me, &sealed) {
                Ok(crate::spool::SpoolEntry::GroupState(rec)) => rec,
                Ok(crate::spool::SpoolEntry::Prejoin(rec)) => {
                    let mut ids = prejoin.take().map(|(_, ids)| ids).unwrap_or_default();
                    ids.push(id);
                    prejoin = Some((rec, ids));
                    continue;
                }
                _ => continue,
            };
            match latest.get_mut(&rec.group_id) {
                Some((last, ids)) => {
                    *last = rec;
                    ids.push(id);
                }
                None => {
                    latest.insert(rec.group_id.clone(), (rec, vec![id]));
                }
            }
        }
        let mut applied = 0usize;
        for (group_id, (rec, ids)) in latest {
            let row = match store.mls_group_load(&group_id) {
                Ok(row) => row,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: mls_group_load failed, the journal stays");
                    continue;
                }
            };
            let current = match &row {
                None => rec.prior_unread || rec.base_version == 0,
                Some(r) if rec.prior_unread => r.blob.is_empty() || r.epoch < rec.epoch,
                Some(r) => r.version == rec.base_version,
            };
            if current {
                let (expected, previous_membership) = match &row {
                    Some(r) => (r.version, rec.previous_membership || r.previous_membership),
                    None => (0, rec.previous_membership),
                };
                if let Err(e) = store.mls_group_save_cas(
                    &group_id,
                    &rec.credential_pk,
                    &rec.blob,
                    rec.epoch,
                    previous_membership,
                    expected,
                ) {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: save failed, the journal stays");
                    continue;
                }
                applied += 1;
            } else {
                tracing::info!(group_id = %hex::encode(&group_id),
                    "GROUP journal: the disk moved past the journal, dropped");
            }
            for id in ids {
                if let Err(e) = store.spool_delete(id) {
                    tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
                }
            }
        }
        if let Some((rec, ids)) = prejoin {
            applied += Self::apply_prejoin_journal(me, store, &rec, &ids);
        }
        applied
    }

    /// TASK-253: write the latest journaled pre-join snapshot when the row on
    /// disk is still the one it was built on, and use the journal up. A
    /// failed read or write leaves the journal for the next start.
    fn apply_prejoin_journal(
        me: &PrivateIdentity,
        store: &mut min_store::Store,
        rec: &crate::spool::PrejoinSpoolRecord,
        ids: &[i64],
    ) -> usize {
        let key = Self::prejoin_row_key(me);
        let disk_version = match store.group_prejoin_load(&key) {
            Ok(row) => row.map_or(0, |r| r.version),
            Err(e) => {
                tracing::warn!(error = %e, "pre-join journal: load failed, the journal stays");
                return 0;
            }
        };
        let mut applied = 0usize;
        if disk_version == rec.base_version {
            if let Err(e) = store.group_prejoin_save(&key, &rec.blob) {
                tracing::warn!(error = %e, "pre-join journal: save failed, the journal stays");
                return 0;
            }
            applied = 1;
        } else {
            tracing::info!(
                disk_version,
                base_version = rec.base_version,
                "pre-join journal: the disk moved past the journal, dropped"
            );
        }
        for &id in ids {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
        applied
    }

    /// Key of the `group_prejoin` row. Equals `Identity::credential_pubkey()` by construction:
    /// `Identity::from_min_identity` puts exactly the Ed25519 pubkey bytes into the credential,
    /// and builds the signer from them as well
    /// (`min-ratchet/src/lib.rs:262-272`). Taken directly, so as not to build an
    /// openmls provider just for 32 bytes on every snapshot entry.
    fn prejoin_row_key(me: &PrivateIdentity) -> Vec<u8> {
        me.public().sign_pub_bytes().to_vec()
    }

    /// `F4-PREJOIN`: write the pre-join state snapshot. Returns `true` if the snapshot
    /// landed on disk.
    ///
    /// **Fail-soft, and this is a requirement, not a convenience.** A locked Tier-2 DEK
    /// (`SEC-9`, screen locked) gives `Err(Locked)` on write. Propagating that error upward
    /// would mean that with the screen locked, `handle_kp_request`
    /// stops issuing KeyPackages, i.e. "you cannot be invited to a
    /// group" — whereas before persistence it worked via RAM in this situation.
    /// So **RAM remains authoritative**, and persistence is a best-effort write-through:
    /// if a write does not land —
    /// it is logged and we move on.
    ///
    /// `buffered_app_msgs` is deliberately NOT in the snapshot: it is the only one of the
    /// eight maps whose loss buries nothing (undecrypted app msgs come again
    /// from the sender), and it weighs ciphertexts and
    /// would be rewritten on every incoming message.
    ///
    /// TASK-253: a locked store marks the snapshot for the journal
    /// ([`Self::journal_unsaved`]); a save that lands uses the journal row up.
    pub fn persist_prejoin(&mut self, me: &PrivateIdentity, store: &mut min_store::Store) -> bool {
        let Some(blob) = self.prejoin_blob() else {
            return false;
        };
        match store.group_prejoin_save(&Self::prejoin_row_key(me), &blob) {
            Ok(version) => {
                tracing::trace!(version, bytes = blob.len(), "pre-join snapshot written");
                self.prejoin_version = version;
                self.prejoin_unjournaled = false;
                self.drop_prejoin_journal_row(store);
                true
            }
            Err(min_store::StoreError::Locked) => {
                tracing::debug!(
                    "pre-join not persisted: locked DEK — state lives in RAM until unlock"
                );
                self.prejoin_unjournaled = true;
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "pre-join snapshot not written");
                false
            }
        }
    }

    /// The encoded pre-join snapshot, or `None` when the identity state does
    /// not serialize.
    fn prejoin_blob(&self) -> Option<Vec<u8>> {
        let identity_state = match self.identity.as_ref().map(|i| i.serialize_state()) {
            Some(Ok(state)) => Some(state),
            Some(Err(e)) => {
                tracing::warn!(error = ?e, "pre-join: serialize_state failed — snapshot not written");
                return None;
            }
            None => None,
        };

        // Deterministic order: the maps are `HashMap`s, whose iterator order varies from
        // run to run, and the snapshot would be byte-unstable.
        let mut pending_invites: Vec<_> = self
            .pending_invites
            .iter()
            .map(|((peer, _), v)| (*peer, v.clone()))
            .collect();
        // The snapshot key is still a single `peer` (the format does not change:
        // `group_id` is already in the value), so the sort must
        // account for it, otherwise two invites from one address give
        // a byte-unstable snapshot.
        pending_invites.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.group_id.cmp(&b.1.group_id)));
        let mut issued_keypackages: Vec<_> = self
            .issued_keypackages
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        issued_keypackages.sort_by_key(|a| a.0);
        let mut outstanding_fanouts: Vec<_> = self
            .outstanding_fanouts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        outstanding_fanouts.sort_by(|a, b| a.0.cmp(&b.0));
        let mut recent_welcomes: Vec<_> =
            self.recent_welcomes.iter().map(|(k, v)| (*k, *v)).collect();
        recent_welcomes.sort_by_key(|a| a.0);
        let mut pending_qr_tokens: Vec<_> = self
            .pending_qr_tokens
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_qr_tokens.sort_by_key(|a| a.0);
        let mut expected_welcome_owners: Vec<_> = self
            .expected_welcome_owners
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        expected_welcome_owners.sort_by_key(|a| a.0);
        let mut pending_invite_offers: Vec<_> = self
            .pending_invite_offers
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_invite_offers.sort_by_key(|a| a.0);
        // `BTreeSet` ⇒ already ordered; collected rather than borrowed
        // because the snapshot owns its sections.
        let unverified_owner_groups: Vec<Vec<u8>> =
            self.unverified_owner_groups.iter().cloned().collect();

        Some(encode_prejoin_blob(&PrejoinSnapshot {
            identity_state,
            pending_invites,
            issued_keypackages,
            outstanding_fanouts,
            recent_welcomes,
            pending_qr_tokens,
            expected_welcome_owners,
            pending_invite_offers,
            unverified_owner_groups,
        }))
    }

    /// TASK-253: remove the pre-join journal row, if there is one. A row
    /// left behind is harmless: the next start finds its base moved.
    fn drop_prejoin_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.prejoin_journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
    }

    /// TASK-253: seal the snapshot a locked store refused to the spool and
    /// replace the previous journal row with it.
    fn journal_prejoin(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let blob = self
            .prejoin_blob()
            .ok_or_else(|| GroupRegistryError::Store("pre-join: no snapshot".into()))?;
        let rec = crate::spool::PrejoinSpoolRecord {
            base_version: self.prejoin_version,
            blob,
        };
        let sealed = crate::spool::seal_prejoin_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_prejoin_journal_row(store);
        self.prejoin_journal_row = Some(id);
        self.prejoin_unjournaled = false;
        Ok(())
    }

    /// `F4-PREJOIN`: restore the pre-join state snapshot. No row (a fresh install)
    /// ⇒ `Ok(())` and an empty state — this is the normal path, not an
    /// error. A locked store at startup is not an error either: the node starts without
    /// pre-join state, exactly as it did before persistence.
    fn restore_prejoin(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<(), GroupRegistryError> {
        let row = match store.group_prejoin_load(&Self::prejoin_row_key(me)) {
            Ok(Some(row)) => {
                self.prejoin_version = row.version;
                row
            }
            Ok(None) => return Ok(()),
            Err(min_store::StoreError::Locked) => {
                tracing::debug!("pre-join snapshot not read: locked DEK");
                return Ok(());
            }
            Err(e) => {
                return Err(GroupRegistryError::Store(format!(
                    "group_prejoin_load: {e}"
                )))
            }
        };
        let snap = decode_prejoin_blob(&row.blob)?;

        if let Some(state) = snap.identity_state.as_deref() {
            self.identity = Some(Identity::restore_state(state)?);
        }
        self.pending_invites = snap
            .pending_invites
            .into_iter()
            .map(|(peer, inv)| ((peer, inv.group_id.clone()), inv))
            .collect();
        self.issued_keypackages = snap.issued_keypackages.into_iter().collect();
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: the minting budget is not written there
        // into the snapshot (a wire change for it costs more than the finding), but
        // the issue marks are already in it. The window is rebuilt from them, otherwise
        // a restart would open the full budget on top of a non-empty queue
        // `Identity`. Boundary: issues erased by a successful join before the snapshot
        // are not restored this way — their share of the budget returns earlier than due.
        self.mint_window = {
            let mut w: Vec<i64> = self
                .issued_keypackages
                .values()
                .map(|kp| kp.minted_at_ms)
                .collect();
            w.sort_unstable();
            w.into()
        };
        self.outstanding_fanouts = snap.outstanding_fanouts.into_iter().collect();
        self.recent_welcomes = snap.recent_welcomes.into_iter().collect();
        self.pending_qr_tokens = snap.pending_qr_tokens.into_iter().collect();
        self.expected_welcome_owners = snap.expected_welcome_owners.into_iter().collect();
        self.pending_invite_offers = snap.pending_invite_offers.into_iter().collect();
        self.unverified_owner_groups = snap.unverified_owner_groups.into_iter().collect();

        tracing::info!(
            version = row.version,
            pending_invites = self.pending_invites.len(),
            issued_keypackages = self.issued_keypackages.len(),
            keypackages_in_pool = self.pending_keypackage_count(),
            "GROUP pre-join state restored"
        );
        Ok(())
    }
}

/// TASK-409: one self-update, saved before it leaves; a store error puts the
/// entry back, so RAM never sits on an epoch whose commit was not sent.
fn rotate_entry(
    entry: &mut GroupEntry,
    group_id: &[u8],
    store: &mut min_store::Store,
) -> Result<(Vec<u8>, u64), GroupRegistryError> {
    let pre = entry.checkpoint()?;
    let commit_bytes = entry.session.self_update()?;
    let new_epoch = entry.session.current_epoch();
    entry.save_or_rollback(group_id, store, new_epoch, pre)?;
    Ok((commit_bytes, new_epoch))
}
