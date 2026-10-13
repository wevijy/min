// SPDX-License-Identifier: Apache-2.0
//! Joining a group as a `Session`: from a Welcome (with and without a PSK),
//! peeking at an owned Welcome before joining, and proposing an external
//! PSK. Moved out of `lib.rs` verbatim (TASK-322).

use super::*;

impl Session {
    /// Joins a group using the received `Welcome` message.
    pub fn join_from_welcome(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<Self, RatchetError> {
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// Joins by a handshake `Welcome` that must carry the external PSK
    /// `psk_id` (a TLS-serialized `PreSharedKeyId`, see
    /// [`ExternalPskHandle::id_bytes`]). Without it the key schedule has no
    /// PQXDH secret and the session would be classical — TASK-198.
    pub fn join_from_welcome_with_psk(
        identity: Identity,
        welcome_bytes: &[u8],
        psk_id: &[u8],
    ) -> Result<Self, RatchetError> {
        let processed = ProcessedWelcome::new_from_welcome(
            &identity.provider,
            &welcome_join_config(),
            parse_welcome(welcome_bytes)?,
        )
        .map_err(lib_err)?;
        let carries_psk = processed
            .psks()
            .iter()
            .any(|p| p.tls_serialize_detached().is_ok_and(|b| b == psk_id));
        if !carries_psk {
            return Err(RatchetError::MissingHandshakePsk);
        }
        let staged = processed
            .into_staged_welcome(&identity.provider, None)
            .map_err(lib_err)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// Reads an owned Welcome **without joining**: who signed its GroupInfo,
    /// the group it names and the owner its binding claims.
    ///
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the question put to the user
    /// is about the contents of the Welcome, and openmls 0.8 has no API that
    /// reads those contents without a provider —
    /// `StagedWelcome::new_from_welcome` "will consume the key material for
    /// decrypting the Welcome message, even if the caller does not turn the
    /// StagedWelcome into an MlsGroup". So the choice is not whether to spend
    /// the private init key but **whose** copy of it to spend: this reads the
    /// Welcome on a throwaway [`Identity::try_clone`] and drops it, leaving
    /// the caller's own key material untouched for the join that a "yes"
    /// will start. Staging on the node's own identity instead would consume
    /// exactly the key that join needs, and the question would become a
    /// button that cannot work (measured by arm D2 of
    /// `min-node/tests/group_unpinned_invite_consent.rs`).
    ///
    /// The cost is one `serialize_state`/`restore_state` pair per Welcome
    /// that has no pin — that is, per Welcome that leads to a question.
    pub fn peek_owned_welcome(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let copy = identity.try_clone()?;
        Self::preview_welcome_on(&copy, welcome_bytes)
    }

    /// Counterfactual instrument for arm D2: the same read, but on the
    /// identity handed in, whose private init key it consumes. Test-only —
    /// `test_only_api_stays_test_only` fails if production ever calls it,
    /// and that gate is the third proof that the copy is real.
    pub fn peek_owned_welcome_on_this_identity_for_test(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        Self::preview_welcome_on(identity, welcome_bytes)
    }

    fn preview_welcome_on(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let staged = stage_welcome(identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        Ok(WelcomePreview {
            signer_signature_key,
            group_id: staged.group_context().group_id().as_slice().to_vec(),
            owner_dest: binding.owner_dest,
        })
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: joins an owned group and
    /// returns who signed the Welcome and whom the GroupContext names as
    /// owner. Fails closed without a binding.
    pub fn join_owned_group(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<(Self, WelcomeProvenance), RatchetError> {
        // Everything is read from the staged Welcome: openmls has verified
        // the GroupInfo signature with the signer's leaf key and the tree
        // hash against the GroupContext by now.
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        for member in staged.members() {
            owner_binding::require_credential_is_signature_key(
                &member.credential,
                &member.signature_key,
            )?;
        }
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        // Design V0 over the whole tree. Only the joined group exposes it;
        // a refusal here drops the group before anyone persists it.
        for (_, leaf) in ratchet_tree::tree_leaves(&group)? {
            require_no_leaf_extensions(&leaf.extensions)?;
        }
        let provenance = WelcomeProvenance {
            signer_signature_key,
            binding,
        };
        Ok((Self { identity, group }, provenance))
    }

    /// A-S2: adds a PSK proposal to the group's pending list. On the next
    /// [`Session::add_member`] this proposal enters the commit and the `Welcome`
    /// message, mixing the PSK secret into the epoch-1 key schedule.
    pub fn propose_external_psk(&mut self, handle: &ExternalPskHandle) -> Result<(), RatchetError> {
        self.group
            .propose_pre_shared_key(
                &self.identity.provider,
                &self.identity.signer,
                handle.psk_id.clone(),
            )
            .map_err(lib_err)?;
        Ok(())
    }
}
