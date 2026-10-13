// SPDX-License-Identifier: Apache-2.0
//! Invitations: expected Welcome owners, invite offers and their prompts, QR
//! invite tokens and pending invites.

use super::*;

impl GroupRegistry {
    /// GROUP-ROLES S6b: remember the inviter from the scanned QR as a
    /// trusted welcome owner (TOFU). Idempotently updates the expiry.
    /// `now_ms` — the moment of the scan; TTL = `PENDING_INVITE_TTL_MS` (a mirror of
    /// pending-invite). Called from `AcceptInviteByQr` after the token is sent.
    pub fn expect_welcome_owner(
        &mut self,
        inviter_dest: [u8; ADDRESS_LEN],
        inviter_key: [u8; ED25519_PUB_LEN],
        group_id: Vec<u8>,
        now_ms: i64,
    ) {
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.expected_welcome_owners.insert(
            inviter_dest,
            ExpectedWelcomeOwner {
                signing_key: inviter_key,
                group_id,
                expires_at_ms,
            },
        );
    }

    /// GROUP-ROLES S6b + `GROUP-FABRICATED-IN-OWNERS-NAME`: the TOFU decision on the
    /// welcome owner (pure, testable).
    ///
    /// `true` ⇔ there are no active expectations (a non-QR join — fallback to the SEC-5
    /// source-verify / the earlier S5 baseline; there is no authenticity there, this is
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`) OR a pin on `inviter_dest` exists and
    /// matched **entirely**: the signing key and the group_id.
    ///
    /// All three quantities are needed separately.
    /// - An address without a key — the old rule, and it is fabricated: the binding may
    ///   place a foreign address next to its own key.
    /// - A key without an address would not say WHO the inviter is to the group
    ///   (the owner by the binding or the admin by certificate) — this half is
    ///   resolved by `join_welcome` before the call.
    /// - A key without a group_id would accept a Welcome into any group of the inviter, and
    ///   not into the one whose QR was scanned.
    pub fn welcome_owner_allowed(
        &self,
        inviter_dest: &[u8; ADDRESS_LEN],
        signer_key: &[u8],
        group_id: &[u8],
    ) -> bool {
        if self.expected_welcome_owners.is_empty() {
            return true;
        }
        self.expected_welcome_owners
            .get(inviter_dest)
            .is_some_and(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// GROUP-ROLES S6b: consume the expectation after a successful join (one-shot,
    /// a mirror of pending_invites). A no-op if there was no expectation.
    pub fn consume_expected_welcome_owner(&mut self, owner_dest: &[u8; ADDRESS_LEN]) {
        self.expected_welcome_owners.remove(owner_dest);
    }

    /// Number of active welcome-owner expectations (tests + diagnostics).
    pub fn expected_welcome_owner_count(&self) -> usize {
        self.expected_welcome_owners.len()
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: does an armed QR pin name the
    /// leaf that signed this Welcome's GroupInfo?
    ///
    /// Separate from [`Self::welcome_owner_allowed`], which answers a
    /// different question and answers `true` on an empty map — that is the
    /// join rule, and "nothing to compare against" is a legitimate pass for
    /// it. Here an empty map is the whole defect: it means nobody was
    /// scanned, and the user has to be asked instead. The key is the signer,
    /// because that is the one value in a Welcome that openmls has already
    /// checked against the tree.
    pub fn welcome_is_pinned(&self, signer_key: &[u8], group_id: &[u8]) -> bool {
        self.expected_welcome_owners
            .values()
            .any(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// Incoming `min:mls_welcome`, one decision: join it or hold it.
    ///
    /// The Welcome is read first ([`Session::peek_owned_welcome`], on a
    /// throwaway copy of the pre-join identity — never on the singleton,
    /// whose private init key the join on "yes" still needs). If a pin names
    /// its signer, this is the QR path and the join happens exactly as
    /// before. Otherwise the node does **not** join: it files a question,
    /// and `NodeEvent::GroupInviteOffered` puts it in front of the user.
    ///
    /// Nothing is sent back to the sender on any outcome, refusal included.
    pub fn receive_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        source_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<ReceivedWelcome, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        let preview = Session::peek_owned_welcome(identity, welcome_bytes)?;
        if self.welcome_is_pinned(&preview.signer_signature_key, &preview.group_id) {
            return self
                .join_welcome(me, welcome_bytes, store)
                .map(|out| ReceivedWelcome::Joined(Box::new(out)));
        }
        let from_stranger = !store
            .outbox_has_any_to(&source_hash)
            .map_err(|e| GroupRegistryError::Store(format!("outbox_has_any_to: {e}")))?;
        let superseded = match self.pending_invite_offers.get(&source_hash) {
            // The sender already holds the one row he is entitled to, so this
            // Welcome replaces it instead of taking a second.
            //
            // The replaced bytes are dropped WITHOUT releasing their
            // KeyPackage: a repeat from the same sender is encrypted to the
            // same minted KeyPackage (`handle_kp_request` returns what it
            // already gave him), so forgetting it here would disarm the very
            // row that replaced it.
            Some(existing) => Some(existing.superseded.saturating_add(1)),
            None => {
                let limits = self.invite_prompt_limits;
                let strangers = self.invite_offers_from_strangers();
                let full = self.pending_invite_offers.len() >= limits.max;
                let strangers_full = from_stranger && strangers >= limits.from_strangers_max;
                if full || strangers_full {
                    // Refuse the new one rather than evict a waiting one: a
                    // row the user has not seen yet is the thing the queue
                    // exists to protect. The sender is told nothing.
                    self.note_refused_sender(source_hash, now_ms);
                    tracing::info!(
                        sender = %hex::encode(source_hash),
                        from_stranger,
                        rows = self.pending_invite_offers.len(),
                        strangers,
                        "unpinned invite refused: the prompt queue is full for this sender's class",
                    );
                    return Ok(ReceivedWelcome::Refused {
                        refused_senders: self.refused_invite_senders.len(),
                    });
                }
                None
            }
        };
        let offer = PendingInviteOffer {
            welcome_bytes: welcome_bytes.to_vec(),
            group_id: preview.group_id.clone(),
            owner_dest: preview.owner_dest,
            // Kept from the row being replaced: whether the victim ever wrote
            // to this address is a fact about the pair, not about the
            // Welcome, and re-reading it per Welcome would let a flooder
            // change his class by resending.
            from_stranger: self
                .pending_invite_offers
                .get(&source_hash)
                .map(|existing| existing.from_stranger)
                .unwrap_or(from_stranger),
            superseded: superseded.unwrap_or(0),
            expires_at_ms: now_ms.saturating_add(PENDING_INVITE_TTL_MS),
        };
        let out = InviteOffer {
            sender: source_hash,
            group_id: offer.group_id.clone(),
            owner_dest: offer.owner_dest,
            owner_unverified: true,
            superseded: offer.superseded,
        };
        self.pending_invite_offers.insert(source_hash, offer);
        // The row has to survive a restart: without it the spent slot of the
        // key-package pool stays taken and there is nothing left to ask
        // about.
        self.persist_prejoin(me, store);
        match superseded {
            Some(_) => Ok(ReceivedWelcome::Superseded(out)),
            None => Ok(ReceivedWelcome::Offered(out)),
        }
    }

    /// The user's answer to one held invitation.
    ///
    /// "Yes" joins from the held bytes — from the singleton identity, whose
    /// private init key the question deliberately did not spend. "No" drops
    /// the row and releases that key
    /// ([`Identity::forget_welcome_keypackages`]), so that a refusal frees a
    /// pool slot exactly as joining does.
    pub fn answer_group_invite(
        &mut self,
        me: &PrivateIdentity,
        sender: &[u8; ADDRESS_LEN],
        accept: bool,
        store: &mut min_store::Store,
        _now_ms: i64,
    ) -> Result<InviteAnswer, GroupRegistryError> {
        let Some(offer) = self.pending_invite_offers.remove(sender) else {
            return Ok(InviteAnswer::Unknown);
        };
        if !accept {
            self.forget_offer_keypackages(&offer.welcome_bytes);
            self.persist_prejoin(me, store);
            return Ok(InviteAnswer::Refused);
        }
        let joined = self.join_welcome(me, &offer.welcome_bytes, store);
        match &joined {
            // Nothing verified who owns this group: the user vouched for the
            // sender, not for the binding.
            Ok(out) => {
                self.unverified_owner_groups.insert(out.group_id.clone());
            }
            // TASK-289: the store refused, not the Welcome; the question
            // stays for another yes, its init key kept by `join_welcome`.
            Err(GroupRegistryError::Store(_)) => {
                self.pending_invite_offers.insert(*sender, offer);
            }
            Err(_) => {}
        }
        self.persist_prejoin(me, store);
        joined.map(|out| InviteAnswer::Joined(Box::new(out)))
    }

    /// `KP-MINT-UNBOUNDED`: release the KeyPackage a held Welcome would have
    /// spent. Called when the user says no and when a row expires — the two
    /// ways a question ends without a join.
    fn forget_offer_keypackages(&self, welcome_bytes: &[u8]) {
        let Some(identity) = self.identity.as_ref() else {
            return;
        };
        match identity.forget_welcome_keypackages(welcome_bytes) {
            Ok(freed) => tracing::debug!(freed, "kp-cap: released after a declined invitation"),
            Err(e) => tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed"),
        }
    }

    /// TASK-225: whether the identity still holds the private half of a
    /// memoized KeyPackage. An error reads as "no": a fresh mint is the
    /// answer that cannot be dead.
    pub(super) fn holds_issued_keypackage(&self, kp_bytes: &[u8]) -> bool {
        let Some(identity) = self.identity.as_ref() else {
            return false;
        };
        identity.holds_keypackage(kp_bytes).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, "kp memo: holds_keypackage failed — minting afresh");
            false
        })
    }

    /// How many prompt rows belong to senders we have never written to.
    fn invite_offers_from_strangers(&self) -> usize {
        self.pending_invite_offers
            .values()
            .filter(|offer| offer.from_stranger)
            .count()
    }

    /// Unanswered questions (tests, diagnostics, UI count).
    pub fn pending_invite_offer_count(&self) -> usize {
        self.pending_invite_offers.len()
    }

    /// Unanswered questions from senders we have never written to.
    pub fn pending_invite_offers_from_strangers(&self) -> usize {
        self.invite_offers_from_strangers()
    }

    /// How many earlier Welcomes this sender's row has replaced; `None` when
    /// he holds no row.
    pub fn pending_invite_offer_superseded(&self, sender: &[u8; ADDRESS_LEN]) -> Option<u32> {
        self.pending_invite_offers
            .get(sender)
            .map(|offer| offer.superseded)
    }

    /// Count a refused sender. TASK-304 GS1-2: the table stops growing at
    /// [`MAX_REFUSED_INVITE_SENDERS`]; a sender past it is still refused, and
    /// the count reads "at least this many".
    fn note_refused_sender(&mut self, source_hash: [u8; ADDRESS_LEN], now_ms: i64) {
        let known = self.refused_invite_senders.contains_key(&source_hash);
        if known || self.refused_invite_senders.len() < MAX_REFUSED_INVITE_SENDERS {
            self.refused_invite_senders.insert(source_hash, now_ms);
        }
    }

    /// Distinct senders refused for lack of room inside the current window.
    pub fn refused_invite_senders(&self) -> usize {
        self.refused_invite_senders.len()
    }

    /// Was this group entered by answering a question rather than by a pin?
    /// `true` ⇒ its owner is a claim nobody checked, and the UI says so.
    pub fn group_owner_unverified(&self, group_id: &[u8]) -> bool {
        self.unverified_owner_groups.contains(group_id)
    }

    /// Size of the pre-join identity's serialised state (tests +
    /// diagnostics). Arm D2 reads it before and after a question is staged:
    /// unchanged ⇒ the staging really happened somewhere else.
    pub fn identity_state_len(&mut self, me: &PrivateIdentity) -> usize {
        self.ensure_identity(me)
            .ok()
            .and_then(|identity| identity.serialize_state().ok())
            .map(|state| state.len())
            .unwrap_or(0)
    }

    /// Counterfactual instrument for arms D3 and W2: replaces the two queue
    /// limits. Test-only; `test_only_api_stays_test_only` fails if production
    /// ever calls it.
    pub fn set_invite_prompt_limits_for_test(&mut self, max: usize, from_strangers_max: usize) {
        self.invite_prompt_limits = InvitePromptLimits {
            max,
            from_strangers_max,
        };
    }

    /// Counterfactual instrument for arm D2: hands out the singleton pre-join
    /// identity itself, so the arm can stage a Welcome on it instead of on a
    /// copy and spend the private init key a later join needs. Test-only —
    /// `test_only_api_stays_test_only` lists it, and it is deliberately not
    /// wrapped here: a wrapper would be a production-half call site of
    /// `Session::peek_owned_welcome_on_this_identity_for_test` and would keep
    /// that symbol off the same list.
    pub fn prejoin_identity_for_test(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&Identity, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        Ok(&*identity)
    }

    /// Lazy-init pre-join singleton-Identity.
    pub(super) fn ensure_identity(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&mut Identity, GroupRegistryError> {
        if self.identity.is_none() {
            self.identity = Some(Identity::from_min_identity(me)?);
        }
        Ok(self.identity.as_mut().expect("identity just set"))
    }

    /// GROUP-FS F10 S4: generate a new QR-invite token for an existing
    /// group. Owner side. Token = 32 bytes of `OsRng`; expiry =
    /// `now_ms + PENDING_INVITE_TTL_MS` (1h, mirror pending_invites).
    /// Returns the token bytes; the caller (FFI) shows the QR code
    /// `min://invite?gid=…&inviter=<self>&token=<token-hex>`.
    /// `Err` ⇒ unknown group_id (the UI gets `Failed`).
    pub fn generate_invite_token(
        &mut self,
        group_id: &[u8],
        now_ms: i64,
    ) -> Result<[u8; 32], GroupRegistryError> {
        use rand::Rng;
        if !self.groups.contains_key(group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        }
        let mut token = [0u8; 32];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut token);
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_qr_tokens.insert(
            token,
            PendingQrToken {
                group_id: group_id.to_vec(),
                expires_at_ms,
            },
        );
        Ok(token)
    }

    /// GROUP-FS F10 S4: consume a QR-invite token (one-shot). Lookup in
    /// `pending_qr_tokens`; if found and not expired → remove it and return
    /// `Some(group_id)`. Otherwise → `None` (unknown / expired / already consumed).
    /// The caller (node.rs handler `min:qr_invite`) on `Some` triggers
    /// AddGroupMember(source_hash) via the standard kp_req flow.
    pub fn consume_invite_token(&mut self, token: &[u8], now_ms: i64) -> Option<Vec<u8>> {
        if token.len() != 32 {
            return None;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(token);
        let entry = self.pending_qr_tokens.remove(&key)?;
        if entry.expires_at_ms < now_ms {
            return None; // expired ⇒ consumed via removal, the gid is not returned
        }
        Some(entry.group_id)
    }

    /// Number of active pending QR tokens (tests + diagnostics).
    pub fn pending_qr_token_count(&self) -> usize {
        self.pending_qr_tokens.len()
    }

    /// GROUP-FS F6 S2: register a pending invite for the add-to-existing-
    /// group flow. `Err` ⇒ unknown group_id or no Invite right (the UI gets
    /// `Failed`).
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: the former docstring promised that
    /// "the caller has already checked that we are the group's owner/admin" — **nobody
    /// checked it**. The Invite right was enforced only on the recipients of the Add commit
    /// (`apply_commit_gated`), so an ordinary member managed to send kp_req,
    /// receive kp_resp, and roll the epoch forward locally, which everyone then rejected.
    /// Now the right is checked right where the action starts.
    pub fn register_pending_invite(
        &mut self,
        // Our role is what `F` gives our leaf key.
        _me: &PrivateIdentity,
        group_id: &[u8],
        target_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let Some(entry) = self.groups.get(group_id) else {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        };
        // Members and the newcomer authorize our Add by what `F`
        // gives our key, so that is the role checked here.
        let actor_role = entry.own_invite_role();
        if !can(actor_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Invite,
                actor_role,
                target_role: None,
            });
        }
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_invites.insert(
            (target_hash, group_id.to_vec()),
            PendingInvite {
                group_id: group_id.to_vec(),
                expires_at_ms,
                last_kp_req_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Tick prune of expired pending invites. Returns `[(source_hash,
    /// group_id), …]` for emitting `GroupMemberInviteFailed{reason="timeout"}`.
    /// Mirror handshake `gc_expired` pattern.
    /// ANNOUNCE-A5: invitations that are due to retry `kp_req`.
    ///
    /// Returns `(peer_dest, group_id)` for each pending invite whose
    /// last `kp_req` went out no later than `interval_ms` ago, and marks the
    /// attempt at once — the caller must send. A repeat is harmless by
    /// construction: `kp_req` is a stateless request, and a duplicate reply is served as a
    /// fresh one (SIM-FIND-4).
    pub fn pending_invites_due(
        &mut self,
        now_ms: i64,
        interval_ms: i64,
    ) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut due = Vec::new();
        for ((peer, _), invite) in self.pending_invites.iter_mut() {
            if now_ms.saturating_sub(invite.last_kp_req_ms) >= interval_ms {
                invite.last_kp_req_ms = now_ms;
                due.push((*peer, invite.group_id.clone()));
            }
        }
        due
    }

    /// Drop everything invite-related that expired by `now_ms`: pending invites,
    /// QR tokens, welcome-owner waits, issued KeyPackages, held invitation
    /// offers and refusals. Returns `(peer, group_id)` of each pending invite
    /// dropped.
    pub fn gc_expired_pending(&mut self, now_ms: i64) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut expired = Vec::new();
        self.pending_invites.retain(|(source, _), invite| {
            if now_ms >= invite.expires_at_ms {
                expired.push((*source, invite.group_id.clone()));
                false
            } else {
                true
            }
        });
        // GROUP-FS F10 S4: prune expired QR tokens. Silent (no events —
        // the owner simply regenerates the token, the scanner gets 'invalid token').
        self.pending_qr_tokens
            .retain(|_, qr| now_ms < qr.expires_at_ms);
        // GROUP-ROLES S6b: prune expired welcome-owner waits (mirror).
        self.expected_welcome_owners
            .retain(|_, pin| now_ms < pin.expires_at_ms);
        // `KP-REQ-NO-RATE-LIMIT`: issued KeyPackages live exactly the invite window —
        // beyond it, a repeat is more honest to serve with a fresh one.
        self.issued_keypackages
            .retain(|_, kp| now_ms.saturating_sub(kp.minted_at_ms) < PENDING_INVITE_TTL_MS);
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a question nobody answered
        // expires with the invitation it belongs to, and expiry releases the
        // KeyPackage exactly as a "no" does — otherwise the pool slot stays
        // taken by an invitation its sender has long given up on.
        let mut lapsed: Vec<Vec<u8>> = Vec::new();
        self.pending_invite_offers.retain(|_, offer| {
            if now_ms >= offer.expires_at_ms {
                lapsed.push(offer.welcome_bytes.clone());
                false
            } else {
                true
            }
        });
        for welcome_bytes in &lapsed {
            self.forget_offer_keypackages(welcome_bytes);
        }
        self.refused_invite_senders.retain(|_, refused_at_ms| {
            now_ms.saturating_sub(*refused_at_ms) < PENDING_INVITE_TTL_MS
        });
        expired
    }
}

#[cfg(test)]
mod refused_sender_cap_tests {
    use super::*;

    #[test]
    fn refused_senders_stop_at_the_cap() {
        let mut registry = GroupRegistry::new();
        let sender = |n: usize| {
            let mut hash = [0u8; ADDRESS_LEN];
            hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
            hash
        };
        for n in 0..MAX_REFUSED_INVITE_SENDERS + 10 {
            registry.note_refused_sender(sender(n), 1);
        }
        assert_eq!(
            registry.refused_invite_senders(),
            MAX_REFUSED_INVITE_SENDERS
        );
        // A sender already counted is refreshed, not refused a place.
        registry.note_refused_sender(sender(0), 2);
        assert_eq!(registry.refused_invite_senders.get(&sender(0)), Some(&2));
    }
}
