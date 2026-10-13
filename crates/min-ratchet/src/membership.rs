// SPDX-License-Identifier: Apache-2.0
//! Membership changes of a `Session`: removing a member by identity with its
//! cleanup, self-leave proposals and their commit, and the lookups over the
//! other members (credentials, signature keys, leaf index). Moved out of
//! `lib.rs` verbatim (TASK-322).

use super::*;

impl Session {
    /// A-S3: removes a member by the bytes of its identity label (the one that was
    /// passed to `Identity::new`). Returns the commit to send to the remaining members:
    /// each of them must call [`Session::apply_commit`]. The local
    /// pending commit is merged at once.
    ///
    /// Forward secrecy: after the rotation the removed member loses the
    /// application secret of the next epoch (it has no senders keys in the
    /// new TreeKEM secret), so it CANNOT decrypt messages sent after the removal
    /// even if it intercepts the wire.
    pub fn remove_member_by_identity(&mut self, label: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let target_index = self.find_member_index(label)?;
        // C2, V3 and V4: taking a role holder out without cleaning the
        // registry after him is a commit no member accepts, so the cleanup
        // rides in the same commit rather than a second one. The cascade —
        // the admins a dropped co-owner issued — is part of `cleanup`.
        if let Some(cleaned) = self.cleanup_for_removal(target_index)? {
            return self.remove_with_cleanup(target_index, &cleaned);
        }
        let (commit_out, _welcome, _group_info) = self
            .group
            .remove_members(
                &self.identity.provider,
                &self.identity.signer,
                &[target_index],
            )
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// The registry this removal leaves behind, or `None` when the removal
    /// changes nothing — an unowned group, or a leaf that holds no role and
    /// issued none.
    fn cleanup_for_removal(
        &self,
        target_index: LeafNodeIndex,
    ) -> Result<Option<Registry>, RatchetError> {
        let Some(registry) = self.role_registry() else {
            return Ok(None);
        };
        let Some(key) = self
            .group
            .members()
            .find(|m| m.index == target_index)
            .and_then(|m| SigningKey::try_from(m.signature_key.as_slice()).ok())
        else {
            return Ok(None);
        };
        let mut left = self.leaf_signature_keys();
        left.remove(&key);
        let cleaned = role_registry::cleanup(&registry, &left);
        Ok((cleaned != registry).then_some(cleaned))
    }

    /// One commit carrying the Remove and the GroupContextExtensions proposal
    /// that cleans the registry after it.
    fn remove_with_cleanup(
        &mut self,
        target_index: LeafNodeIndex,
        cleaned: &Registry,
    ) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(cleaned)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_removals([target_index])
            .propose_group_context_extensions(extensions)
            .map_err(lib_err)?
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let commit_out = bundle.commit().clone();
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

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: a voluntary exit from the group:
    /// a Remove proposal for one's OWN leaf (RFC 9420 §12.1.3).
    /// Returns the serialized `MlsMessageOut` for sending.
    ///
    /// The epoch is NOT advanced here: the proposal must be covered by a commit from
    /// someone else ([`Session::commit_pending_proposals`]), and until that arrives the group
    /// stays usable for us. The proposal must be sent to
    /// **all** the remaining members, not only to the one who will commit:
    /// a proposal received over the network enters a commit by reference
    /// (`ProposalOrRefType::Reference`), and a member who did not see the original
    /// will not verify such a commit.
    pub fn propose_self_leave(&mut self) -> Result<Vec<u8>, RatchetError> {
        let proposal_out = self
            .group
            .leave_group(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        serialize_out(&proposal_out)
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: accepts the standalone Remove proposal
    /// of the departing member and queues it as a pending proposal. Returns the
    /// `serialized_content()` of the departing member's credential (the caller maps it to
    /// an LXMF dest_hash through its own storage).
    ///
    /// **Fail-closed**: ONLY a self-remove is accepted, i.e. a Remove whose
    /// sender matches the leaf being removed. Any other proposal
    /// (Add / Update / PSK / Remove of someone else's leaf) yields
    /// [`RatchetError::Unauthorized`] and does NOT enter the queue. There is no other way:
    /// the queue is committed as a whole and blindly
    /// ([`Session::commit_pending_proposals`]), so everything let into it
    /// will be applied to the tree.
    pub fn apply_self_leave_proposal(
        &mut self,
        proposal_bytes: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(proposal_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Proposal (Public/Private)",
                })
            }
        };
        // SEC-1 P0: the same `debug_assert!(false, ...)` on AEAD-decrypt fail
        // as in `apply_commit_gated`: under the default policy a proposal
        // also travels as a PrivateMessage.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_proposal)".into())
        })?
        .map_err(lib_err)?;
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(queued) => {
                let leaver = self.self_leave_credential(&queued)?;
                self.group
                    .store_pending_proposal(self.identity.provider.storage(), *queued)
                    .map_err(lib_err)?;
                Ok(leaver)
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// The credential of the departing member, if `queued` is exactly a self-remove; otherwise
    /// [`RatchetError::Unauthorized`]. See [`Session::apply_self_leave_proposal`].
    fn self_leave_credential(&self, queued: &QueuedProposal) -> Result<Vec<u8>, RatchetError> {
        let Proposal::Remove(remove) = queued.proposal() else {
            return Err(RatchetError::Unauthorized);
        };
        let removed = remove.removed();
        let Sender::Member(from) = queued.sender() else {
            return Err(RatchetError::Unauthorized);
        };
        if *from != removed {
            return Err(RatchetError::Unauthorized);
        }
        self.group
            .member(removed)
            .map(|c| c.serialized_content().to_vec())
            .ok_or_else(|| lib_err("self-leave: leaf to remove not found in tree"))
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: covers the queue of pending proposals
    /// with one commit, merges it locally and returns the bytes for fan-out to
    /// the remaining members (each must call [`Session::apply_commit`]).
    ///
    /// `None` ⇒ the queue is empty: an empty commit is not created, because it would advance the
    /// epoch for no reason and force everyone to re-encrypt for nothing.
    pub fn commit_pending_proposals(&mut self) -> Result<Option<Vec<u8>>, RatchetError> {
        if !self.group.has_pending_proposals() {
            return Ok(None);
        }
        let (commit_out, _welcome, _group_info) = self
            .group
            .commit_to_pending_proposals(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(Some(serialize_out(&commit_out)?))
    }

    /// A-S4c2: returns the bytes of `serialized_content()` of the ONLY other member
    /// of the 1:1 group (i.e. the credential = the peer's Ed25519 pubkey in our
    /// `from_min_identity` convention). Used for identity binding
    /// after `on_response`/`on_welcome`: the caller compares the result with the
    /// peer's long-term Ed25519 from the path_table; a mismatch ⇒ MITM reject.
    ///
    /// GROUP-FS F5: the list of credential.serialized_content() of all members of the
    /// group except oneself. Used for fan-out of application messages
    /// (the sender must turn each pub-key into an LXMF dest_hash
    /// and broadcast one ciphertext per member). A pre-Welcome
    /// group (owner only) gives an empty Vec.
    ///
    /// `RATCHET-IDENTITY-NEW-SELF-IN-ROSTER`: "self" is determined by the INDEX
    /// of one's own leaf in the group's tree, not by comparing the credential with
    /// [`Identity::credential_pubkey`]. The earlier comparison relied on the
    /// `from_min_identity` convention ("the credential holds the Ed25519 pubkey bytes") and
    /// silently broke for [`Identity::new`], which puts an arbitrary label there: the self filter
    /// did not
    /// recognize itself and returned its own record as someone else's, i.e. the node
    /// sent a group message to itself. The leaf index does not require this convention at all.
    pub fn other_members_credentials(&self) -> Vec<Vec<u8>> {
        let me = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != me)
            .map(|m| m.credential.serialized_content().to_vec())
            .collect()
    }

    /// TASK-170 §5: is there a leaf other than ours whose signature key is
    /// `signature_key` and, when `credential` is given, whose credential
    /// content is those bytes — both on the same leaf. openmls checks a
    /// leaf's signature key always (the leaf is signed by it); R6
    /// (credential = signature key) only in an owned group, so this check
    /// holds in a group without an owner too.
    pub fn has_member_signature_key(
        &self,
        signature_key: &[u8],
        credential: Option<&[u8]>,
    ) -> bool {
        let me = self.group.own_leaf_index();
        self.group.members().any(|m| {
            m.index != me
                && m.signature_key == signature_key
                && credential.is_none_or(|c| m.credential.serialized_content() == c)
        })
    }

    /// 1:1 model ⇒ exactly 2 members are expected (own + other). Any other
    /// member count is a contract error (group N>2 is outside the scope of A-S4).
    ///
    /// "Self" is determined by the leaf index: see [`Session::other_members_credentials`].
    pub fn other_member_credential(&self) -> Result<Vec<u8>, RatchetError> {
        let me = self.group.own_leaf_index();
        let mut others = self.group.members().filter(|m| m.index != me);
        let first = others.next().ok_or_else(|| {
            RatchetError::Library("other_member_credential: group has only our own member".into())
        })?;
        if others.next().is_some() {
            return Err(RatchetError::Library(
                "other_member_credential: expected a 1:1 group, found N>2".into(),
            ));
        }
        Ok(first.credential.serialized_content().to_vec())
    }

    fn find_member_index(&self, label: &[u8]) -> Result<LeafNodeIndex, RatchetError> {
        self.group
            .members()
            .find(|m| m.credential.serialized_content() == label)
            .map(|m| m.index)
            .ok_or_else(|| {
                RatchetError::Library(format!(
                    "member with label {:?} not found in group",
                    String::from_utf8_lossy(label)
                ))
            })
    }
}
