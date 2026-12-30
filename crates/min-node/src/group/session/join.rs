// SPDX-License-Identifier: Apache-2.0
//! Creating a group and joining one: KeyPackage request and response, and Welcome
//! processing.

use super::*;

impl GroupRegistry {
    /// CreateGroup: creates an MLS group with ourselves as owner, + save
    /// the snapshot atomically, + registers pending_invites. The caller gets
    /// `group_id` and then itself sends `build_kp_request` to each
    /// initial_member. Each group has **its own** Identity (a separate
    /// provider) — the group state lives in `Session.identity` and does not use
    /// pre-join singleton.
    pub fn create_group(
        &mut self,
        me: &PrivateIdentity,
        initial_members: &[[u8; ADDRESS_LEN]],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        let group_identity = Identity::from_min_identity(me)?;
        let credential_pk = group_identity.credential_pubkey();
        // SEC-1 P1: owner = whoever creates the group = `me` (LXMF dest_hash).
        let owner_dest_hash = my_lxmf_dest_hash_for_owner(me);
        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner binding goes into
        // the GroupContext, so every Welcome of this group names its owner
        // inside the bytes that openmls verifies, and no carrier has to.
        let session = Session::create_owned_group(group_identity, owner_dest_hash)?;
        let group_id = session.group_id_bytes();

        // Save-before-emit invariant: blob → mls_groups CAS expected=0.
        // F8 S1: empty map (initial — invites still pending).
        let dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed default. The creator's
        // role is the owner binding the session carries.
        let openness = Openness::Closed;
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest_hash),
            openness,
            sole_voucher: None,
            unsaved: false,
            prior_unread: false,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, /* epoch = */ 0)?;
        self.groups.insert(group_id.clone(), entry);

        // Register a pending invite for each initial_member.
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        for member in initial_members {
            self.pending_invites.insert(
                (*member, group_id.clone()),
                PendingInvite {
                    group_id: group_id.clone(),
                    expires_at_ms,
                    last_kp_req_ms: now_ms,
                },
            );
        }

        let _ = now_ms; // mls_group_save_cas itself sets updated_at_ms

        Ok(group_id)
    }

    /// The KeyPackage already issued to `source` that a repeat `min:kp_req`
    /// is served from: still within its TTL and its private half still held.
    fn memoized_keypackage(&self, source: &[u8; ADDRESS_LEN], now_ms: i64) -> Option<&[u8]> {
        let issued = self.issued_keypackages.get(source)?;
        (now_ms.saturating_sub(issued.minted_at_ms) < PENDING_INVITE_TTL_MS
            && self.holds_issued_keypackage(&issued.bytes))
        .then_some(issued.bytes.as_slice())
    }

    /// A `min:kp_req` from `source` now would be served from the memo: it
    /// mints nothing, so nothing new needs persisting (TASK-304 node1-3).
    pub fn kp_request_is_repeat(&self, source: &[u8; ADDRESS_LEN], now_ms: i64) -> bool {
        self.memoized_keypackage(source, now_ms).is_some()
    }

    /// Incoming `min:kp_req`: return a KeyPackage over the singleton Identity.
    /// A fresh one is minted only for a NEW source — a repeat from the same
    /// gets the SAME KP (`KP-REQ-NO-RATE-LIMIT`), otherwise a legitimate retry
    /// would itself rotate the pool. The private init-key settles in
    /// `identity.provider.storage()` — it will be needed in `handle_welcome`.
    ///
    /// Single use is ensured not by `KeyPackageIn::validate` (it does not
    /// track replay), but by consuming the private half on `into_group`.
    pub fn handle_kp_request(
        &mut self,
        me: &PrivateIdentity,
        source: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        // `KP-REQ-NO-RATE-LIMIT`: a repeat from the SAME source must get
        // the SAME KeyPackage.
        //
        // This was written as a defence against a spammer, but the mechanism turned out
        // to be standard. `KP_REQ_RETRY_INTERVAL` = 5 s, and the inviter repeats
        // kp_req until it gets a reply. One stuck invite — 12 requests
        // a minute, i.e. **on its own, with no attacker at all**, rotates the pool
        // `MAX_PENDING_KEY_PACKAGES` = 64 in about 5 minutes. After that,
        // the private init-key of the KeyPackage we issued is evicted, the arriving
        // Welcome does not decode, and the invite dies silently.
        //
        // Hence the cure: not a limit on entry (it would cut the legitimate retry),
        // but a memory of what has already been issued to this source. A repeat becomes
        // free — no HPKE keygen, no signature, no new pool entry.
        //
        // The record lives for `PENDING_INVITE_TTL_MS` — exactly as long as
        // the invite itself — and is cleared on a successful join: openmls
        // consumes the private part when joining, and serving after that
        // the same public half would mean answering with a known-dead one.
        //
        // TASK-225: and only while the private half is still with us. Refusal of
        // the invite and eviction from the pool release it, while the memo is keyed
        // by the requester's address and knows nothing of them — without this check a repeat
        // would get a KeyPackage whose Welcome can no longer be opened.
        if let Some(bytes) = self.memoized_keypackage(&source, now_ms) {
            return Ok(bytes.to_vec());
        }
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: minting beyond the pool does not
        // "add a KeyPackage" — it **evicts the oldest private
        // init-key** (`min_ratchet::MAX_PENDING_KEY_PACKAGES`, eviction from
        // the head), i.e. exactly the one we will decrypt
        // the arriving Welcome with. The memo above makes a repeat from the same
        // address free, and so closes only the self-inflicted form of refusal;
        // an attacker takes it with a number of DIFFERENT addresses, each with its own
        // cap.
        //
        // Hence a budget per window, not a ceiling on the pool. The pool shrinks in exactly one
        // way — consumption of the private half on a join
        // (`tests/group_kp_flood.rs::joining_returns_the_slot`: 1 → 0) — whereas
        // minting for a stranger who invites us nowhere is never
        // consumed: a measurement of the same rig before the fix gave 256
        // mints ⇒ a pool of 64 and 192 evictions, i.e. an unconsumed slot was
        // released only by eviction. A ceiling on the pool would therefore lock
        // the node after 64 unconsumed mints — being invited by us would become
        // impossible forever.
        //
        // Why exactly `MAX_PENDING_KEY_PACKAGES` mints per
        // `PENDING_INVITE_TTL_MS`: to evict our record, one needs
        // `MAX_PENDING_KEY_PACKAGES` mints AFTER it, and together with it itself
        // that is one more than the budget of the same window. While the invite is alive
        // (its TTL is the same window), there is nothing to evict it with.
        //
        // Cost: the 65-th DIFFERENT inviter within an hour does not get a KeyPackage and
        // retries later. Refusing to serve a newcomer is better than silently killing an
        // already pending invite, whose death neither side would learn of.
        self.mint_window
            .retain(|minted| now_ms.saturating_sub(*minted) < PENDING_INVITE_TTL_MS);
        if self.mint_window.len() >= min_ratchet::MAX_PENDING_KEY_PACKAGES {
            return Err(GroupRegistryError::Registry(format!(
                "kp_req from {}: mint budget exhausted ({} per window) — refusing so as not to \
                    evict a live invitation",
                hex::encode(source),
                self.mint_window.len(),
            )));
        }
        let identity = self.ensure_identity(me)?;
        let bytes = identity.keypackage()?;
        self.mint_window.push_back(now_ms);
        self.issued_keypackages.insert(
            source,
            IssuedKeyPackage {
                bytes: bytes.clone(),
                minted_at_ms: now_ms,
            },
        );
        Ok(bytes)
    }

    /// Incoming `min:kp_resp` from source_hash. Lookup of the pending invite (if
    /// none — silent drop, forge protection: an attacker cannot force
    /// add_member without an existing pending one). Match → add_member → save_cas
    /// of the new epoch → issue the Welcome.
    pub fn handle_kp_response(
        &mut self,
        source: [u8; ADDRESS_LEN],
        kp_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Option<HandleKpRespOut>, GroupRegistryError> {
        // `PENDING-INVITE-KEYED-BY-PEER-ONLY`: `kp_resp` does not carry `group_id`
        // on the wire, so for one address with two live invites we still have to choose
        // ourselves. We take the oldest by deadline — the one whose `kp_req` went out
        // earlier; the second stays pending, and the standard retry of
        // `pending_invites_due` will push it along. The old code took not the "oldest"
        // but the "only survivor", because the second invite overwrote
        // the first.
        let Some(key) = self
            .pending_invites
            .iter()
            .filter(|((peer, _), _)| *peer == source)
            .min_by_key(|((_, gid), inv)| (inv.expires_at_ms, gid.as_slice()))
            .map(|(k, _)| k.clone())
        else {
            return Ok(None);
        };
        let pending = self
            .pending_invites
            .remove(&key)
            .expect("key just received from this same map");
        let entry = self.groups.get_mut(&pending.group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "kp_resp matched pending for group_id={} but the group is missing",
                hex::encode(&pending.group_id)
            ))
        })?;

        // M2: the right to invite is checked again when the Add is built.
        // The pending invite was registered earlier, and a demotion may have
        // arrived since; an Add that members and the newcomer refuse would
        // move our epoch alone.
        let invite_role = entry.own_invite_role();
        if !can(invite_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(&pending.group_id),
                action: Action::Invite,
                actor_role: invite_role,
                target_role: None,
            });
        }

        // F6 S2: snapshot of the existing members BEFORE add_member (excludes self
        // and the not-yet-added newcomer — this is exactly the audience of the Commit
        // fan-out). For F4 (initial add) the list is empty.
        let existing_members_credentials = entry.session.other_members_credentials();
        let pre = entry.checkpoint()?;

        // add_member itself merges the pending commit (min_ratchet:412-414) ⇒ the
        // epoch is incremented (F4 initial → 1; F6 S2 add-to-existing
        // → N+1 from the current epoch).
        // The committer's authority is the registry every member
        // and the newcomer read; the leaf carries nothing for it.
        //
        // The size check runs before the merge: an Add whose Welcome or
        // Commit the carrier refuses must not move our epoch (see
        // `GroupRegistryError::InviteTooLarge`).
        let welcome_cap = min_lxmf::MAX_WELCOME_CARRIED_BYTES;
        let commit_cap = min_lxmf::MAX_COMMIT_CARRIED_BYTES;
        let added = entry.session.add_member_within(
            kp_bytes,
            usize::try_from(welcome_cap).unwrap_or(usize::MAX),
            usize::try_from(commit_cap).unwrap_or(usize::MAX),
        );
        let WelcomeArtifacts { welcome, commit } = match added {
            Err(RatchetError::AddTooLarge {
                welcome_len,
                commit_len,
            }) => {
                let refused = if welcome_len as u64 > welcome_cap {
                    min_lxmf::GroupMetaTooLarge::Welcome {
                        len: welcome_len,
                        cap: welcome_cap,
                    }
                } else {
                    min_lxmf::GroupMetaTooLarge::Commit {
                        len: commit_len,
                        cap: commit_cap,
                    }
                };
                return Err(GroupRegistryError::InviteTooLarge {
                    group_id: pending.group_id,
                    refused,
                });
            }
            other => other?,
        };
        let new_epoch = entry.session.current_epoch();

        // F6 S3: the new member's cred = set-diff (after_add \ before_add).
        // before_add = existing_members_credentials (snapshot above);
        // after_add includes the new one. The owner records outstanding{Welcome}
        // for this cred.
        let after_add = entry.session.other_members_credentials();
        let new_member_credential = after_add
            .into_iter()
            .find(|c| !existing_members_credentials.contains(c))
            .ok_or_else(|| {
                GroupRegistryError::Registry(
                    "new member credential not found after add_member".into(),
                )
            })?;

        // F8 S1: remember (sender dest_hash → new_member credential)
        // BEFORE save_cas, so that persist reflects the current map. Owner-only
        // path: only the one who runs handle_kp_response accumulates the map.
        entry
            .dest_hash_map
            .insert(source, new_member_credential.clone());
        if let Err(e) = entry.save_or_rollback(&pending.group_id, store, new_epoch, pre) {
            // The Add is undone, so the invite is still owed: its retry
            // asks for a key package again.
            self.pending_invites.insert(key, pending);
            return Err(e);
        }

        Ok(Some(HandleKpRespOut {
            group_id: pending.group_id,
            welcome_bytes: welcome,
            commit_bytes: commit,
            existing_members_credentials,
            new_epoch,
            new_member_credential,
        }))
    }

    /// Incoming `min:mls_welcome`: join through the pre-join singleton
    /// Identity (it holds the private init keys) → `Session::join_owned_group`
    /// → save_cas.
    ///
    /// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the group owner is read from the
    /// owner binding (`0xFF4D`) in the verified GroupContext and nowhere else.
    /// The join is refused when the Welcome has no binding, when its signer is
    /// neither the owner the binding names nor a key the role registry lets
    /// invite (F1a), or when a QR pin names
    /// another inviter (TOFU). `_inviter_dest_hash` is ignored: a carrier
    /// cannot name the owner, and the argument stays only for the existing
    /// test call sites.
    pub fn handle_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        _inviter_dest_hash: Option<[u8; ADDRESS_LEN]>,
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        self.join_welcome(me, welcome_bytes, store)
    }

    pub(super) fn join_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        let mut processed = false;
        let joined = self.join_welcome_keeping_key(me, welcome_bytes, store, &mut processed);
        // `KP-MINT-UNBOUNDED` (GC half): a Welcome was processed ⇒ its init-key
        // is spent under MLS semantics, and there is no reason to keep it any longer,
        // neither for memory nor for forward secrecy. openmls removes the consumed
        // KeyPackage itself, but in the provider that received the join — and the join
        // receives a **copy** (see `join_welcome_keeping_key`). In the singleton the
        // entry therefore stayed forever: until 2026-08-07 the `take()` carried it away,
        // so the cleanup was a side effect, and now it has to be done explicitly.
        //
        // The key goes whether we accept the group or reject it as foreign.
        // TASK-289: not on a failed save — the store refused, not the Welcome,
        // and the held bytes must still join on a retry.
        if processed && !matches!(joined, Err(GroupRegistryError::Store(_))) {
            if let Some(id) = self.identity.as_ref() {
                match id.forget_welcome_keypackages(welcome_bytes) {
                    Ok(freed) => {
                        tracing::debug!(freed, "kp-cap: KeyPackages released after join")
                    }
                    Err(e) => {
                        tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed")
                    }
                }
            }
        }
        joined
    }

    /// The join itself; `processed` turns true once openmls has opened the
    /// Welcome, which is when its init key is spent.
    fn join_welcome_keeping_key(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
        processed: &mut bool,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        // `F4-MULTI-GROUP-IDENTITY` + `WELCOME-IDENTITY-BURN`: join receives a COPY
        // of the pre-join identity, not the singleton itself.
        //
        // `take()` here meant two different breakages with one root. A successful
        // join carried away the provider with ALL the private init-keys of the issued
        // KeyPackages ⇒ a second, overlapping invite arrived at an empty identity and was
        // rejected for good (the inviter, meanwhile, had already rolled the epoch and
        // counted us as a member). And the `?` below dropped the identity on an ERROR too
        // ⇒ any rejected Welcome — e.g. a foreign one that failed the check
        // "from the group creator" — zeroed all in-flight invites of the node
        // at once.
        //
        // Both outcomes are silent, so a copy, not a take.
        let identity = self.ensure_identity(me)?.try_clone()?;
        let credential_pk = identity.credential_pubkey();

        let (session, provenance) = Session::join_owned_group(identity, welcome_bytes)?;
        *processed = true;

        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner comes from the
        // binding in the GroupContext, which openmls has checked against the
        // tree and the GroupInfo signature. No carrier field takes part, so
        // every copy of these bytes — the owner's burst, a relay forward, a
        // member's bare copy — yields the same owner.
        let binding = provenance.binding;
        let owner_dest = binding.owner_dest;
        // F1a (M1): the Welcome must be signed by the owner the
        // binding names, or by a key the group's role registry lets invite.
        // A member holding a newcomer's KeyPackage can add him in his own
        // session, and the GroupContext he inherits still names the real
        // owner; only the signer and what `F` gives it tell the two apart.
        // Members applying the same Add compute the same role
        // (`INVITE-AUTHORITY-ONE-PREDICATE`); a closed group is the strictest
        // reading of openness. The leaf-0 check M1 replaced also trusted
        // whoever sat in leaf 0 after the creator was removed
        // (`owner_pin_does_not_drift_after_creator_removal`).
        let signer = provenance.signer_signature_key.as_slice();
        let newcomer_ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let roles = session.group_roles();
        let inviter = if signer == binding.sign_pub.as_slice() {
            owner_dest
        } else {
            SigningKey::try_from(signer)
                .ok()
                .zip(roles.as_ref())
                .filter(|(key, roles)| {
                    can(
                        node_role(roles.role_of_key(key)),
                        Action::Invite,
                        None,
                        newcomer_ctx,
                    )
                })
                .and_then(|(key, roles)| roles.dest_of_key(&key))
                .ok_or_else(|| {
                    GroupRegistryError::Registry(
                        "welcome signer is neither the owner named by the owner binding \
                         nor an inviter by the role registry"
                            .into(),
                    )
                })?
        };
        let group_id = session.group_id_bytes();
        // GROUP-ROLES S6b, moved here from `accept_welcome`: a newcomer who
        // scanned an inviter's QR accepts only a Welcome from that inviter —
        // the owner, or since M2 the admin whose certificate signed it. Without
        // an active pin any inviter is accepted (residual R5: a KeyPackage
        // holder can still invite into a group of his own).
        //
        // `GROUP-FABRICATED-IN-OWNERS-NAME`: the pin is the signing key and
        // the group id from the QR, not the address alone. The address the
        // binding names is not tied to the key it names — Mallory, holding
        // this node's KeyPackage, builds a group whose binding pairs his own
        // key with Alice's address, and an address-only pin converges on it.
        // The signer here is the key that signed the GroupInfo, which openmls
        // has already checked against the tree, so comparing it with the key
        // read off Alice's screen is the whole fix.
        if !self.welcome_owner_allowed(&inviter, signer, &group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome inviter {} / group {} does not match the QR pin \
                 (signing key {})",
                hex::encode(inviter),
                hex::encode(&group_id),
                hex::encode(signer),
            )));
        }
        // `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: the `(dest_hash → credential)`
        // pairs a joiner learns first-hand. The owner's halves come from the
        // verified binding, a role holder's from the registry entry `F` keeps,
        // and the credential equals the signature key in an owned group (R6,
        // enforced by `join_owned_group`). Ordinary members are resolved later
        // through the announce-verified `path_table`
        // (`learn_member_credentials`).
        let mut dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        dest_hash_map.insert(owner_dest, binding.sign_pub.to_vec());
        if let Some(roles) = &roles {
            for entry in roles.co_owners().iter().chain(roles.admins()) {
                if entry.subject_dest != owner_dest {
                    dest_hash_map.insert(entry.subject_dest, entry.subject_key.to_vec());
                }
            }
        }

        // A Welcome into a group we are already in is rejected.
        //
        // This used to hold by itself, and for the wrong reason: the join
        // burned the identity, so a repeat Welcome simply did not decrypt
        // after the first. Now the identity survives the join (see above), and
        // the used init-key stays in the singleton — so an old Welcome
        // arriving again would pass the join again, and the `insert`
        // below would overwrite the active record with the state at the join epoch,
        // i.e. roll the group back. The `recent_welcomes` dedup catches this only
        // within a 5-minute window.
        //
        // F9 rejoin is not affected: `leave_group` removes the group from `self.groups`
        // (the tombstone stays only in the store), so after leaving,
        // a re-join by a new Welcome goes through.
        if self.groups.contains_key(&group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome for group {}, which we are already in — rejected (rollback-protection)",
                hex::encode(&group_id)
            )));
        }

        // F4 initial join → epoch 1. F6 add-to-existing → epoch N (Carol
        // joins on Alice's current epoch after her add_member). Do NOT
        // hard-code 1 — take it from the session.
        let joined_epoch = session.current_epoch();

        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed default.
        let openness = Openness::Closed;
        // Until another leaf confirms this epoch, only the inviter
        // vouches for the group. A group of the inviter and us has nobody
        // else who could, so there is nothing to wait for.
        let sole_voucher = session
            .other_members_credentials()
            .iter()
            .any(|cred| cred.as_slice() != signer)
            .then(|| signer.to_vec());

        // F9: rejoin-aware save. If a row already exists (we left the group earlier
        // via leave_group → a tombstone with prev=true), then the new Welcome
        // must (a) use the current version as expected (rollback
        // protection) and (b) sticky-preserve `previous_membership`. If there is no row
        // (fresh join) — expected=0, prev=false. `prior_unread` makes the
        // save read that row; on a locked store both the read and the write
        // wait for unlock (TASK-252), and the join reports a fresh join.
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest),
            openness,
            sole_voucher,
            unsaved: false,
            prior_unread: true,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, joined_epoch)?;
        let previous_membership = entry.previous_membership;
        self.groups.insert(group_id.clone(), entry);
        // GROUP-ROLES S6b: the join consumed the QR pin (one-shot, mirror of
        // pending_invites). No-op for a join without a pin.
        self.consume_expected_welcome_owner(&inviter);

        // `KP-REQ-NO-RATE-LIMIT`: joining CONSUMED one of the KeyPackages we issued —
        // openmls removes its private part. Serving the same public half again after
        // that would mean answering with a known-dead one: a Welcome for it will no
        // longer decrypt.
        //
        // We clear all memory of issues, not the record of one specific source:
        // which KeyPackage was consumed is unknown here (the Welcome refers to its hash,
        // while we store issues by the requester's address).
        // The cost of erring the other way is
        // a dead invite; the cost of this bluntness is one extra mint per each
        // still-waiting inviter, i.e. units.
        self.issued_keypackages.clear();

        Ok(HandleWelcomeOut {
            group_id,
            previous_membership,
        })
    }
}
