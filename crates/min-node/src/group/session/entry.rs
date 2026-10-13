// SPDX-License-Identifier: Apache-2.0
//! One group's live state, `GroupEntry`: the MLS session with its role
//! reading and its save, rollback and journal methods. Moved out of
//! `group/session.rs` verbatim (TASK-322); the registry that holds the
//! entries stays there.

use super::*;

pub(super) struct GroupEntry {
    pub(super) session: Session,
    /// `credential.serialized_content()` for save_cas. Remembered when
    /// created/joined, so as not to peek inside the session.
    pub(super) credential_pk: Vec<u8>,
    /// Monotonic CAS counter from `mls_groups.version` — protection against rollback.
    pub(super) persisted_version: u64,
    /// GROUP-FS F8 S1: per-group map `dest_hash → MLS credential bytes`.
    /// Three sources, all checkable: `handle_kp_response` (whom we invited
    /// ourselves), the owner binding from the Welcome (the owner's pair), and
    /// [`GroupRegistry::learn_member_credentials`] on join — the tree's membership,
    /// admitted by the announce-verified `path_table`
    /// (`GROUP-ROSTER-NEVER-REACHES-JOINERS`). Only those who have never announced
    /// remain invisible; learning a pair from the packet's sender is not allowed — a
    /// forwarder of someone else's commit would bind the author's credential to
    /// its own address.
    /// Persisted into the sealed blob together with `session.snapshot()` via
    /// [`encode_entry_blob`] (an internal contract of the sealed blob — NOT an
    /// SQL migration).
    pub(super) dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    /// GROUP-FS F9: sticky `previous_membership` flag (in-memory mirror of
    /// `mls_groups.previous_membership`). On rejoin, handle_welcome reads the
    /// existing row → if it was a tombstone (prev=true) → the new active
    /// entry inherits the flag (sticky semantics). All save_cas sites pass this
    /// field into the store, which prevents a silent reset via UPSERT.
    pub(super) previous_membership: bool,
    /// GROUP-FS F10 S1 / S6c: admin block — the dest_hash of an LXMF address whose kp_req's
    /// and add_member attempts the owner/admin silently discards. **S6c:**
    /// a per-target LWW register `(blocked, ts)`
    /// — NO LONGER per-node-local: the signed `min:member_block` syncs
    /// between nodes, and convergence is by the signed ts (like S6a role_change).
    /// `(true, ts)` = blocked, `(false, ts)` = unblock tombstone. Persisted
    /// in the entry blob.
    pub(super) blocked: BlockTable,
    /// SEC-1 P1: the LXMF dest_hash of the group's creator (owner).
    ///
    /// `Some` for fresh entries created via `create_group`/`handle_welcome`
    /// after SEC-1 P1; source:
    /// - owner side: `my_lxmf_dest_hash(me)` at `create_group`;
    /// - welcomed member: the `source_hash` of the arriving `min:mls_welcome`
    ///   (the sender of the welcome is only the owner in the current F4/F6 model,
    ///   with forge protection SEC-5 strip verified before the handler).
    ///
    /// `None` for an entry stored without one (`owner_present = 0`, see
    /// [`decode_entry_blob`]). The Mls_kicked handler in `node.rs` (F9 S3)
    /// is **fail-closed** on `None` — it drops the kicked hint instead of an
    /// unsafe fall-back to "any verified member".
    pub(super) owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    /// GROUP-ROLES S1: openness of the group (the Member's invite right). Default
    /// `Closed` (the current behaviour: invites are owner-driven). Flipping open↔closed is
    /// a future slice (open question §8 of the design doc). Persisted in blob V4.
    pub(super) openness: Openness,
    /// The inviter's credential while nobody else has confirmed the
    /// epoch we joined at. A newcomer invited by a dishonest inviter can sit
    /// in a fork only the inviter shares; a group message or commit from
    /// any other leaf proves the group is alive and clears this for good.
    /// No timer: silence for days is normal in an offline mesh. `None` for
    /// the creator, for a join into a group of two, and once cleared.
    /// Persisted in blob V9.
    pub(super) sole_voucher: Option<Vec<u8>>,
    /// TASK-252: RAM holds state the row does not, because a locked store
    /// refused the write. [`GroupRegistry::persist_unsaved`] writes it at
    /// unlock.
    pub(super) unsaved: bool,
    /// TASK-252: joined on a locked store, so the row this group may have
    /// had before (a tombstone from an earlier leave) is not read yet. The
    /// first save reads it for the CAS version and the sticky
    /// `previous_membership`.
    pub(super) prior_unread: bool,
    /// TASK-252: the unsaved state has changed since its last journal row
    /// (or has none). [`GroupRegistry::journal_unsaved`] seals it to the
    /// spool, so a process death before unlock does not lose it.
    pub(super) unjournaled: bool,
    /// The spool row holding this entry's journal. The next save that lands
    /// removes it, and so does a newer journal row.
    pub(super) journal_row: Option<i64>,
}

/// The node role `F` gives a key or a dest.
pub(super) fn node_role(role: EffectiveRole) -> Role {
    match role {
        EffectiveRole::Owner => Role::Owner,
        EffectiveRole::Admin => Role::Admin,
        EffectiveRole::Member => Role::Member,
    }
}

impl GroupEntry {
    /// The role of an address's owner in this group: owner pin → `F` over the group's state
    /// → default `Member` (unknown ⇒ unprivileged,
    /// fail-closed).
    ///
    /// **The only carrier of the rule.** The public
    /// [`GroupRegistry::role_of`] is a thin wrapper over it; all authorisation sites call
    /// this method directly.
    ///
    /// There are two keys, because `owner_dest_hash` has mixed semantics: on the create side
    /// the LXMF dest landed there, on the welcome side the identity_hash of the arriving
    /// `min:mls_welcome`. A call with the same value twice = single-key semantics (which the
    /// wrapper does).
    ///
    /// Every node computes the same answer from the same epoch —
    /// there is no local table left to disagree.
    pub(super) fn effective_role(
        &self,
        dest: &[u8; ADDRESS_LEN],
        identity: &[u8; ADDRESS_LEN],
    ) -> Role {
        if self.owner_pin_matches(dest, identity) {
            return Role::Owner;
        }
        self.session
            .group_roles()
            .map(|roles| node_role(roles.role_of_dest(dest)))
            .unwrap_or(Role::Member)
    }

    /// The role `F` gives a leaf signature key. Outside an owned
    /// group only the binding's key is an owner.
    fn role_of_key(&self, key: &[u8]) -> Role {
        let Ok(key) = SigningKey::try_from(key) else {
            return Role::Member;
        };
        match self.session.group_roles() {
            Some(roles) => node_role(roles.role_of_key(&key)),
            None if self
                .session
                .owner_binding()
                .is_some_and(|binding| binding.sign_pub == key) =>
            {
                Role::Owner
            }
            None => Role::Member,
        }
    }

    /// Every dest `F` names with a role above `Member`. The diff of
    /// two of these is what `GroupRoleChanged` reports.
    pub(super) fn role_holders(&self) -> BTreeMap<[u8; ADDRESS_LEN], Role> {
        let Some(roles) = self.session.group_roles() else {
            return BTreeMap::new();
        };
        let mut holders = BTreeMap::new();
        for entry in roles.admins() {
            holders.insert(entry.subject_dest, Role::Admin);
        }
        for entry in roles.co_owners() {
            holders.insert(entry.subject_dest, Role::Owner);
        }
        if let Some(dest) = roles.root().and_then(|root| roles.dest_of_key(&root)) {
            holders.insert(dest, Role::Owner);
        }
        holders
    }

    /// Whether `dest`/`identity` names the binding owner (owner-pin, mixed
    /// LXMF-dest / identity-hash semantics — see [`Self::effective_role`]).
    /// `GROUP-OWNERSHIP-CONTINUITY` U-CO4: distinguishes the cryptographic
    /// root from a co-owner, who also reads `Role::Owner` but is not this.
    fn owner_pin_matches(&self, dest: &[u8; ADDRESS_LEN], identity: &[u8; ADDRESS_LEN]) -> bool {
        self.owner_dest_hash == Some(*dest) || self.owner_dest_hash == Some(*identity)
    }

    /// The `GroupCtx` of this group. `kind` — `Group`: it is not stored in the blob, and the
    /// channel semantics do not affect these actions (see [`can`]).
    pub(super) fn ctx(&self) -> GroupCtx {
        GroupCtx {
            openness: self.openness,
            kind: GroupKind::Group,
        }
    }

    /// We hold the key the owner binding names.
    pub(super) fn is_binding_owner(&self) -> bool {
        self.session
            .owner_binding()
            .is_some_and(|binding| binding.sign_pub.as_slice() == self.credential_pk.as_slice())
    }

    /// The role our own Add is authorized with by members and the newcomer:
    /// what `F` gives our key.
    pub(super) fn own_invite_role(&self) -> Role {
        self.role_of_key(&self.credential_pk)
    }
}

/// What [`GroupEntry::save_or_rollback`] puts back.
pub(super) struct Checkpoint {
    pub(super) session: Vec<u8>,
    pub(super) dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    pub(super) sole_voucher: Option<Vec<u8>>,
}

/// Saves `entry` at its current epoch with the CAS version it holds.
pub(super) fn persist_entry(
    entry: &mut GroupEntry,
    group_id: &[u8],
    store: &mut min_store::Store,
) -> Result<(), GroupRegistryError> {
    let epoch = entry.session.current_epoch();
    entry.save(group_id, store, epoch)
}

impl GroupEntry {
    /// Saves the entry at `epoch` with the CAS version it holds.
    ///
    /// TASK-252: a locked store is not an error. RAM stays authoritative,
    /// the entry is marked [`Self::unsaved`], and the node writes it at
    /// unlock. Any other store error is returned as before.
    pub(super) fn save(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        epoch: u64,
    ) -> Result<(), GroupRegistryError> {
        if self.prior_unread {
            match store.mls_group_load(group_id) {
                Ok(prior) => {
                    if let Some(row) = prior {
                        self.persisted_version = row.version;
                        self.previous_membership |= row.previous_membership;
                    }
                    self.prior_unread = false;
                }
                Err(min_store::StoreError::Locked) => {
                    self.unsaved = true;
                    self.unjournaled = true;
                    return Ok(());
                }
                Err(e) => return Err(GroupRegistryError::Store(format!("mls_group_load: {e}"))),
            }
        }
        let blob = self.entry_blob()?;
        match store.mls_group_save_cas(
            group_id,
            &self.credential_pk,
            &blob,
            epoch,
            self.previous_membership,
            self.persisted_version,
        ) {
            Ok(version) => {
                self.persisted_version = version;
                self.unsaved = false;
                self.unjournaled = false;
                self.drop_journal_row(store);
                Ok(())
            }
            Err(min_store::StoreError::Locked) => {
                self.unsaved = true;
                self.unjournaled = true;
                Ok(())
            }
            Err(e) => Err(GroupRegistryError::Store(format!(
                "mls_group_save_cas: {e}"
            ))),
        }
    }

    /// TASK-276: the state to put back when a save after a mutation fails.
    pub(super) fn checkpoint(&self) -> Result<Checkpoint, GroupRegistryError> {
        Ok(Checkpoint {
            session: self.session.snapshot()?,
            dest_hash_map: self.dest_hash_map.clone(),
            sole_voucher: self.sole_voucher.clone(),
        })
    }

    /// Saves at `epoch`; a store error puts the entry back to `pre`. A
    /// locked store is not an error (see [`Self::save`]), so this is the
    /// case the journal does not cover: without the rollback RAM would sit
    /// in an epoch whose Commit was never sent, apart from every peer.
    pub(super) fn save_or_rollback(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        epoch: u64,
        pre: Checkpoint,
    ) -> Result<(), GroupRegistryError> {
        let Err(e) = self.save(group_id, store, epoch) else {
            return Ok(());
        };
        match Session::from_snapshot(&pre.session) {
            Ok(session) => {
                self.session = session;
                self.dest_hash_map = pre.dest_hash_map;
                self.sole_voucher = pre.sole_voucher;
            }
            Err(rollback) => tracing::warn!(
                group = %hex::encode(group_id),
                error = ?rollback,
                "TASK-276: session rollback after a failed save failed",
            ),
        }
        Err(e)
    }

    /// The sealed-blob contents of this entry: the session snapshot and the
    /// node-side maps.
    fn entry_blob(&self) -> Result<Vec<u8>, GroupRegistryError> {
        let session_blob = self.session.snapshot()?;
        Ok(encode_entry_blob(
            &session_blob,
            &self.dest_hash_map,
            &self.blocked,
            self.owner_dest_hash,
            self.openness,
            self.sole_voucher.as_deref(),
        ))
    }

    /// Remove this entry's journal row, if it has one. A row left behind is
    /// harmless: the next start finds its base moved and drops it.
    pub(super) fn drop_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
            }
        }
    }

    /// TASK-252: seal the unsaved state to the spool and replace the
    /// previous journal row with it.
    pub(super) fn journal(
        &mut self,
        group_id: &[u8],
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let rec = crate::spool::GroupStateSpoolRecord {
            group_id: group_id.to_vec(),
            credential_pk: self.credential_pk.clone(),
            blob: self.entry_blob()?,
            epoch: self.session.current_epoch(),
            base_version: self.persisted_version,
            previous_membership: self.previous_membership,
            prior_unread: self.prior_unread,
        };
        let sealed = crate::spool::seal_group_state_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_journal_row(store);
        self.journal_row = Some(id);
        self.unjournaled = false;
        Ok(())
    }
}
