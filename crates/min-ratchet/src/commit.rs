// SPDX-License-Identifier: Apache-2.0
//! Applying a commit to a `Session`: the gated apply, the facts the role
//! registry judges it by (commit and GroupContextExtensions), validation of
//! our own pending commit, and the role registry it carries. Moved out of
//! `lib.rs` verbatim (TASK-322).

use super::*;

impl Session {
    /// A-S3: applies a received commit (Add/Remove/Update) to the local
    /// group and advances the epoch. Existing members MUST call this
    /// on every commit from others, otherwise they get stuck in the old epoch and lose
    /// the decryption keys. The creator of a commit already merges it inside
    /// `add_member`/`remove_member_by_identity`, so calling `apply_commit`
    /// again on its own side is NOT needed (and not allowed: the own commit does not arrive via
    /// `process_message`).
    pub fn apply_commit(&mut self, commit_bytes: &[u8]) -> Result<(), RatchetError> {
        // Ungated: applies any valid commit (1:1 ratchet + tests, where
        // authz is not needed). The group receive path goes through
        // [`Session::apply_commit_gated`] (HUNT-C2 authz).
        self.apply_commit_gated(commit_bytes, |_| true)
    }

    /// HUNT-C2: applies a commit, but only if `authorize(&CommitAuthInfo)` →
    /// `true`. `process_message` has already checked the signature/epoch/committer position;
    /// `authorize` adds the app-layer check of **authority** (the author's role
    /// against the Add/Remove action): MLS itself carries no roles (RFC 9750),
    /// so without this gate ANY member could add or remove anyone.
    ///
    /// `authorize` is called AFTER `StagedCommit` is built, but BEFORE merge:
    /// on refusal the group state stays untouched and
    /// [`RatchetError::Unauthorized`] is returned. Self-actions (rotate own key = update-
    /// only commit; self-leave = removed == committer) the caller must always
    /// let through: they carry no `added`/`removed_others`.
    pub fn apply_commit_gated<F>(
        &mut self,
        commit_bytes: &[u8],
        authorize: F,
    ) -> Result<(), RatchetError>
    where
        F: FnOnce(&CommitAuthInfo) -> bool,
    {
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Commit (Public/Private)",
                })
            }
        };
        // SEC-1 P0: openmls 0.8.1 contains `debug_assert!(false, ...)` in
        // `private_message_in.rs:136` on the AEAD-decrypt-fail path (a crafted
        // ciphertext with a broken tag panics the debug build). We wrap
        // `process_message` in catch_unwind: panic → `RatchetError::Library`,
        // and the caller (handler) quietly drops the event via the existing `match`.
        // `AssertUnwindSafe` is needed: `&mut MlsGroup` does not implement UnwindSafe.
        // Safe: the panic happens BEFORE any mutation of MLS state (inside the AEAD
        // verify), so the group state stays consistent.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_commit)".into())
        })?
        .map_err(lib_err)?;
        // The committer: before `into_content` (it consumes `processed`).
        let committer = processed.credential().serialized_content().to_vec();
        // The key that verified the commit: the sender's leaf before merge.
        let sender_index = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        let committer_signature_key = sender_index
            .and_then(|index| self.group.members().find(|m| m.index == index))
            .map(|m| m.signature_key)
            .unwrap_or_default();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let owned = self.required_binding()?;
                if owned.is_some() {
                    require_commit_leaves_valid(&staged)?;
                }
                // C2: the summary the registry rules read. It is built
                // before the gate so the caller sees the same commit `V`
                // will judge; `V` itself runs after the gate, below.
                let registry = self.role_registry();
                let facts = match (&owned, &registry) {
                    (Some(_), Some(_)) => {
                        // An external commit has no member leaf, so there is
                        // no key to read. Zero stands in, and VS1 refuses the
                        // commit before anything reads it.
                        let committer_key =
                            SigningKey::try_from(committer_signature_key.as_slice())
                                .unwrap_or([0u8; min_identity::ED25519_PUB_LEN]);
                        Some(self.commit_facts(&staged, committer_key, sender_index)?)
                    }
                    _ => None,
                };
                let touches_gce = staged
                    .queued_proposals()
                    .any(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)));
                let proposals_on_allow_list = proposals_on_allow_list(&staged);
                // Add targets: the credential of each added key package.
                let added: Vec<Vec<u8>> = staged
                    .add_proposals()
                    .map(|p| {
                        p.add_proposal()
                            .key_package()
                            .leaf_node()
                            .credential()
                            .serialized_content()
                            .to_vec()
                    })
                    .collect();
                // Remove targets: the leaf's credential by index (still in the tree before
                // merge). `GROUP-SELF-REMOVE-NO-PROPOSAL`: the sender of a
                // Remove proposal matching the leaf being removed is a voluntary
                // exit, not a Kick.
                let mut removed: Vec<Vec<u8>> = Vec::new();
                let mut self_removed: Vec<Vec<u8>> = Vec::new();
                for p in staged.remove_proposals() {
                    let idx = p.remove_proposal().removed();
                    let Some(cred) = self.group.member(idx) else {
                        continue;
                    };
                    let cred = cred.serialized_content().to_vec();
                    if matches!(p.sender(), Sender::Member(from) if *from == idx) {
                        self_removed.push(cred.clone());
                    }
                    removed.push(cred);
                }
                let info = CommitAuthInfo {
                    committer,
                    added,
                    removed,
                    self_removed,
                    committer_signature_key,
                    touches_gce,
                    sender_is_member: sender_index.is_some(),
                    proposals_on_allow_list,
                    facts,
                };
                if !authorize(&info) {
                    // Refusal BEFORE merge ⇒ the group is not mutated.
                    return Err(RatchetError::Unauthorized);
                }
                // C2: `V` (design §5.2). It decides on the bytes alone, so a
                // refusal here is final and travels as its own error — the
                // node must not queue it for a later read, the way it queues
                // a gate refusal that a missing record caused.
                if let (Some(binding), Some(registry), Some(facts)) =
                    (&owned, &registry, &info.facts)
                {
                    let state = role_registry::GroupState {
                        group_id: self.group.group_id().as_slice(),
                        binding,
                        registry,
                        leaf_keys: &self.leaf_signature_keys(),
                        epoch: self.group.epoch().as_u64(),
                    };
                    role_registry::validate_commit(&state, facts)?;
                }
                self.group
                    .merge_staged_commit(&self.identity.provider, *staged)
                    .map_err(lib_err)?;
                Ok(())
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// C2: what this commit does, as the role registry rules read it
    /// (design §5.2), off the `StagedCommit` openmls has already verified and
    /// before anything is merged.
    ///
    /// **This is the one place the design could not settle by reading.** C1
    /// built `V` against facts handed to it directly, so nothing until now
    /// witnessed that openmls actually yields these fields — `keys_post` and
    /// `committer_key_changed` above all. Both are read off the tree the
    /// commit leaves behind rather than deduced from the proposal list, and
    /// `commit_facts_match_the_merged_tree` (tests/role_registry_mls.rs) is
    /// the instrument: it applies the commit and compares this `keys_post`
    /// with the keys of the merged tree.
    fn commit_facts(
        &self,
        staged: &StagedCommit,
        committer_key: SigningKey,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<CommitFacts, RatchetError> {
        // Index → key, because that is how the tree changes: an Update or an
        // UpdatePath replaces the key AT a leaf, and a Remove empties one.
        // Set arithmetic over "added" and "removed" alone gets a rotation
        // wrong.
        let mut leaves: std::collections::BTreeMap<u32, SigningKey> = self
            .group
            .members()
            .filter_map(|m| {
                SigningKey::try_from(m.signature_key.as_slice())
                    .ok()
                    .map(|key| (m.index.u32(), key))
            })
            .collect();
        let key_at =
            |index: LeafNodeIndex| -> Option<SigningKey> { leaves.get(&index.u32()).copied() };

        let mut added: Vec<SigningKey> = Vec::new();
        let mut removed: Vec<SigningKey> = Vec::new();
        let mut self_removed: Vec<SigningKey> = Vec::new();
        let mut new_leaf_extensions: Vec<u16> = Vec::new();
        let mut updates: Vec<(u32, SigningKey)> = Vec::new();
        let mut removed_indices: Vec<u32> = Vec::new();

        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            added.push(signing_key(leaf.signature_key().as_slice())?);
        }
        for update in staged.update_proposals() {
            let leaf = update.update_proposal().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            if let Sender::Member(index) = update.sender() {
                updates.push((index.u32(), signing_key(leaf.signature_key().as_slice())?));
            }
        }
        for remove in staged.remove_proposals() {
            let index = remove.remove_proposal().removed();
            let Some(key) = key_at(index) else { continue };
            // `GROUP-SELF-REMOVE-NO-PROPOSAL`: a Remove whose sender is the
            // removed leaf is a voluntary exit, not a kick.
            if matches!(remove.sender(), Sender::Member(from) if *from == index) {
                self_removed.push(key);
            }
            removed.push(key);
            removed_indices.push(index.u32());
        }

        let mut committer_key_changed = false;
        if let Some(leaf) = staged.update_path_leaf_node() {
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            let fresh = signing_key(leaf.signature_key().as_slice())?;
            committer_key_changed = fresh != committer_key;
            if let Some(index) = sender_index {
                updates.push((index.u32(), fresh));
            }
        }

        for (index, key) in updates {
            leaves.insert(index, key);
        }
        for index in removed_indices {
            leaves.remove(&index);
        }
        let mut keys_post: BTreeSet<SigningKey> = leaves.into_values().collect();
        keys_post.extend(added.iter().copied());

        let gce = self.gce_facts(staged, sender_index)?;
        Ok(CommitFacts {
            sender_is_member: sender_index.is_some(),
            proposals_on_allow_list: proposals_on_allow_list(staged),
            committer_key,
            committer_key_changed,
            added,
            removed,
            self_removed,
            new_leaf_extensions,
            keys_post,
            gce,
        })
    }

    /// The GroupContextExtensions proposal a commit carries, if it carries
    /// one: the extension list before it, the list it installs, and whether
    /// the committer proposed it himself by value (design §5.2, V1).
    fn gce_facts(
        &self,
        staged: &StagedCommit,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<Option<GceFacts>, RatchetError> {
        let Some(queued) = staged
            .queued_proposals()
            .find(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)))
        else {
            return Ok(None);
        };
        let Proposal::GroupContextExtensions(proposal) = queued.proposal() else {
            return Ok(None);
        };
        let by_committer = matches!(queued.proposal_or_ref_type(), ProposalOrRefType::Proposal)
            && matches!((queued.sender(), sender_index), (Sender::Member(from), Some(index)) if *from == index);
        Ok(Some(GceFacts {
            extensions_pre: extension_pairs(self.group.extensions())?,
            extensions_new: extension_pairs(proposal.extensions())?,
            proposed_by_committer: by_committer,
        }))
    }

    /// C2: `V` over a commit this session is about to send, before it is
    /// merged and before the bytes leave. Without this the committer would
    /// move an epoch alone while every honest member refuses the same bytes
    /// — the argument that already guards the v1 certificate path.
    pub(super) fn validate_own_pending_commit(&mut self) -> Result<(), RatchetError> {
        let Some(binding) = self.required_binding()? else {
            return Ok(());
        };
        let Some(registry) = self.role_registry() else {
            return Ok(());
        };
        let own_key = signing_key(&self.identity.signer.to_public_vec())?;
        let own_index = self.group.own_leaf_index();
        let staged = self
            .group
            .pending_commit()
            .ok_or_else(|| lib_err("no pending commit to validate"))?;
        let facts = self.commit_facts(staged, own_key, Some(own_index))?;
        let state = role_registry::GroupState {
            group_id: self.group.group_id().as_slice(),
            binding: &binding,
            registry: &registry,
            leaf_keys: &self.leaf_signature_keys(),
            epoch: self.group.epoch().as_u64(),
        };
        role_registry::validate_commit(&state, &facts)?;
        Ok(())
    }

    /// C2: a GroupContextExtensions commit that installs `new` as the group's
    /// role registry, leaving every other extension byte for byte.
    ///
    /// MLS requires a path on a GroupContextExtensions commit
    /// (`O/messages/proposals.rs:160-170`), so the epoch moves whether or not
    /// the registry changed. The commit is checked by `V` here before it is
    /// merged: a commit no member would accept must not move the committer's
    /// own epoch.
    pub fn commit_role_registry(&mut self, new: &Registry) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(new)?;
        let (commit_out, _welcome, _group_info) = self
            .group
            .update_group_context_extensions(
                &self.identity.provider,
                extensions,
                &self.identity.signer,
            )
            .map_err(lib_err)?;
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// TASK-409: an update commit of our own leaf, merged at once: a fresh
    /// path secret, so the next epoch's key schedule shares nothing with
    /// any message key this state, or an older copy of it, ever used.
    /// A state brought back from a backup has spent generations it cannot
    /// see; past this commit it no longer encrypts under them. Members take
    /// it as a self-action, which no role gates.
    pub fn self_update(&mut self) -> Result<Vec<u8>, RatchetError> {
        let bundle = self
            .group
            .self_update(
                &self.identity.provider,
                &self.identity.signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .map_err(lib_err)?;
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let (commit_out, _welcome, _group_info) = bundle.into_contents();
        serialize_out(&commit_out)
    }
}
