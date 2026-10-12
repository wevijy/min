// SPDX-License-Identifier: Apache-2.0
//! Membership: removal, roles, member credentials, leaving, and member blocks.

use super::*;

impl GroupRegistry {
    /// GROUP-FS F8 S1: remove a member from an existing group.
    ///
    /// The target is given by the LXMF `dest_hash`, while MLS removes by credential, so the whole
    /// operation depends on [`GroupEntry::dest_hash_map`]. The map is filled by
    /// [`Self::handle_kp_response`] — that is, by whoever invited. One more pair,
    /// `(owner_dest → owner credential)`, is set up on joining from the Welcome's
    /// owner binding. Everything else — ordinary members we did not invite ourselves —
    /// does not get into the map today, and they cannot be removed:
    /// `MemberCredentialUnknown`.
    ///
    /// The refusals here are **typed, not strings**: they go up as a
    /// `GroupMemberRemoveFailed` event, and they must be told apart by matching the
    /// variant, not the text.
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: our own role is checked here with the same matrix
    /// [`can`] that the recipients use to check an incoming Commit. Until now the local side
    /// checked nothing, and an unauthorised removal advanced the epoch on the initiator, was
    /// rejected by everyone else, and
    /// left it alone on the new epoch — silently.
    ///
    /// The gate stands **after** the target checks (owner / unknown credential): they name
    /// the cause more precisely, and there is no mutation before it anyway.
    ///
    /// `epoch` is incremented (`remove_member_by_identity` merges the pending
    /// commit). `fanout_targets` = the remaining members (after remove) except self —
    /// the caller fans the commit out via path_table.
    pub fn remove_member(
        &mut self,
        me: &PrivateIdentity,
        group_id: &[u8],
        member_dest_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
    ) -> Result<RemoveOutcome, GroupRegistryError> {
        let (my_dest, my_identity) = my_role_keys(me);
        let entry = self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "remove_member: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;

        if entry.owner_dest_hash == Some(member_dest_hash) {
            return Err(GroupRegistryError::MemberIsOwner {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            });
        }

        let cred = entry
            .dest_hash_map
            .get(&member_dest_hash)
            .ok_or_else(|| GroupRegistryError::MemberCredentialUnknown {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            })?
            .clone();

        // Self-remove goes through `LeaveGroup` (F8 S2), not through remove_member.
        if cred == entry.credential_pk {
            return Err(GroupRegistryError::Registry(
                "remove_member: cannot remove self — use LeaveGroup (F8 S2)".into(),
            ));
        }

        let actor_role = entry.effective_role(&my_dest, &my_identity);
        let target_role = entry.effective_role(&member_dest_hash, &member_dest_hash);
        if !can(actor_role, Action::Kick, Some(target_role), entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Kick,
                actor_role,
                target_role: Some(target_role),
            });
        }

        let holders_pre = entry.role_holders();
        let pre = entry.checkpoint()?;
        let commit_bytes = entry.session.remove_member_by_identity(&cred)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());

        // fanout_targets snapshot AFTER the remove (other_members_credentials
        // excludes self; removed is no longer in session.members()).
        let fanout_targets = entry.session.other_members_credentials();

        // Map: remove the freed dest_hash.
        entry.dest_hash_map.remove(&member_dest_hash);

        entry.save_or_rollback(group_id, store, new_epoch, pre)?;

        Ok(RemoveOutcome {
            commit_bytes,
            fanout_targets,
            new_epoch,
            removed_credential: cred,
            removed_dest_hash: member_dest_hash,
            role_changes,
        })
    }

    /// Changes `target_dest`'s role as a GroupContextExtensions
    /// commit that installs the new role registry — the role is a function
    /// of the group state, so every member reads it off the same commit.
    /// `Ok(None)` when the target already holds `new_role`: nothing is sent.
    ///
    /// The local gate mirrors the matrix members apply: the actor may change
    /// a role [`can`] lets him touch, never to a role above his own, and only
    /// the binding owner grants or takes a co-owner seat. What the registry
    /// itself forbids (the co-owner ceiling, whose admin a co-owner may drop)
    /// is `V`'s, checked before the commit is merged and returned as
    /// [`RatchetError::RegistryDenied`] with the epoch unmoved.
    pub fn change_role(
        &mut self,
        group_id: &[u8],
        target_dest: [u8; ADDRESS_LEN],
        new_role: Role,
        store: &mut min_store::Store,
    ) -> Result<Option<RoleChangeOutcome>, GroupRegistryError> {
        let entry = self.known_group_mut(group_id)?;
        let actor_role = entry.own_invite_role();
        let target_role = entry.effective_role(&target_dest, &target_dest);
        let binding_owner = entry.is_binding_owner();
        let pinned = entry.owner_dest_hash == Some(target_dest);
        let my_key = SigningKey::try_from(entry.credential_pk.as_slice()).map_err(|_| {
            GroupRegistryError::Registry("change_role: our credential is not a signing key".into())
        })?;
        // R10: a holder may drop his own entry — `V` lets anyone resign —
        // though `can` never lets a role touch its own rank.
        let resigning = new_role == Role::Member
            && entry
                .session
                .role_registry()
                .and_then(|registry| registry.get(&my_key).copied())
                .is_some_and(|own| own.subject_dest == target_dest);
        let permitted = if binding_owner {
            !pinned
        } else {
            resigning
                || can(
                    actor_role,
                    Action::PromoteDemote,
                    Some(target_role),
                    entry.ctx(),
                ) && new_role.rank() <= actor_role.rank()
                    && new_role != Role::Owner
        };
        if !permitted {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::PromoteDemote,
                actor_role,
                target_role: Some(target_role),
            });
        }
        if new_role == target_role {
            return Ok(None);
        }
        let unknown = || GroupRegistryError::MemberCredentialUnknown {
            group_id: hex::encode(group_id),
            member_dest_hash: hex::encode(target_dest),
        };
        let target_key = if resigning {
            my_key
        } else {
            SigningKey::try_from(
                entry
                    .dest_hash_map
                    .get(&target_dest)
                    .ok_or_else(unknown)?
                    .as_slice(),
            )
            .map_err(|_| unknown())?
        };

        let current = entry.session.role_registry().unwrap_or_default();
        let held = current.get(&target_key).copied();
        if held.is_some_and(|held| held.role_kind() == Some(EntryRole::Heir)) {
            return Err(GroupRegistryError::Registry(format!(
                "change_role: {} holds the heir seat",
                hex::encode(target_dest)
            )));
        }
        let was_co_owner = held.is_some_and(|held| held.role_kind() == Some(EntryRole::Owner));
        let since = entry.session.current_epoch();
        let mut entries: Vec<Entry> = current
            .entries()
            .iter()
            .filter(|kept| kept.subject_key != target_key)
            // Dropping a co-owner takes the admins he issued with him.
            .filter(|kept| {
                !(was_co_owner
                    && kept.role_kind() == Some(EntryRole::Admin)
                    && kept.issuer_key == target_key)
            })
            .copied()
            .collect();
        match new_role {
            Role::Owner => entries.push(Entry::co_owner(target_key, target_dest, since, my_key)),
            Role::Admin => entries.push(Entry::admin(target_key, target_dest, since, my_key)),
            Role::Member => {}
        }
        let registry = Registry::new(entries)
            .map_err(|e| GroupRegistryError::Registry(format!("change_role: {}", e.0)))?;

        let holders_pre = entry.role_holders();
        let pre = entry.checkpoint()?;
        let commit_bytes = entry.session.commit_role_registry(&registry)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());
        entry.save_or_rollback(group_id, store, new_epoch, pre)?;
        Ok(Some(RoleChangeOutcome {
            commit_bytes,
            fanout_targets: entry.session.other_members_credentials(),
            new_epoch,
            role_changes,
        }))
    }

    /// The role of `dest` in the group: owner pin, otherwise `F` over the current state,
    /// default `Member`. Unknown group ⇒ `None`. Read-only — for UI
    /// affordances (S7) and assertions.
    pub fn role_of(&self, group_id: &[u8], dest: &[u8; ADDRESS_LEN]) -> Option<Role> {
        Some(self.groups.get(group_id)?.effective_role(dest, dest))
    }

    /// GROUP-ROLES S7: the group's openness (`Open` ⇒ a Member may invite;
    /// `Closed` ⇒ only Owner/Admin). Read-only for UI affordances; unknown
    /// group ⇒ `None`. The source is the persisted blob V4+ (`entry.openness`).
    pub fn openness_of(&self, group_id: &[u8]) -> Option<Openness> {
        self.groups.get(group_id).map(|e| e.openness)
    }

    /// The role our own invite is authorized with right now: what `F` gives
    /// our leaf key (the binding's key outside an owned group). Unknown
    /// group ⇒ `None`. Read-only, for UI affordances.
    /// Whether only the inviter has confirmed the epoch we joined
    /// at. `false` for an unknown group.
    pub fn only_inviter_vouches(&self, group_id: &[u8]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|entry| entry.sole_voucher.is_some())
    }

    /// An application message from `sender_cred` decrypted in
    /// `group_id`. A sender other than the inviter and us confirms the
    /// group; returns `true` when that happened just now.
    pub fn note_app_sender(
        &mut self,
        group_id: &[u8],
        sender_cred: &[u8],
        store: &mut min_store::Store,
    ) -> Result<bool, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(false);
        };
        let Some(voucher) = entry.sole_voucher.as_deref() else {
            return Ok(false);
        };
        if sender_cred == voucher || sender_cred == entry.credential_pk.as_slice() {
            return Ok(false);
        }
        entry.sole_voucher = None;
        persist_entry(entry, group_id, store)?;
        Ok(true)
    }

    /// The role this node's own Add in `group_id` is authorized with by the
    /// members; `None` for an unknown group.
    pub fn own_invite_role(&self, group_id: &[u8]) -> Option<Role> {
        Some(self.groups.get(group_id)?.own_invite_role())
    }

    fn known_group_mut(&mut self, group_id: &[u8]) -> Result<&mut GroupEntry, GroupRegistryError> {
        self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!("unknown group_id={}", hex::encode(group_id)))
        })
    }

    /// Credentials (Ed25519 sign pubkey) of all members of the group EXCEPT self —
    /// the fan-out targets. Unknown group ⇒ an empty vector.
    pub fn other_members_credentials(&self, group_id: &[u8]) -> Vec<Vec<u8>> {
        self.groups
            .get(group_id)
            .map(|e| e.session.other_members_credentials())
            .unwrap_or_default()
    }

    /// MLS credential (sign-pubkey) of `dest` in `group_id`'s
    /// `dest_hash_map`. `None` for an unknown group or dest.
    pub fn credential_of(&self, group_id: &[u8], dest: [u8; ADDRESS_LEN]) -> Option<Vec<u8>> {
        self.groups.get(group_id)?.dest_hash_map.get(&dest).cloned()
    }

    /// TASK-245: `group_id`'s `dest_hash_map` turned round, credential to
    /// dest, so a fan-out finds each member's address in one lookup.
    pub fn dests_by_credential(&self, group_id: &[u8]) -> HashMap<Vec<u8>, [u8; ADDRESS_LEN]> {
        self.groups
            .get(group_id)
            .map(|e| {
                e.dest_hash_map
                    .iter()
                    .map(|(dest, cred)| (cred.clone(), *dest))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Author dest of a group message whose MLS sender is `sender_cred` and
    /// whose LXMF envelope came from `carrier` (TASK-208).
    ///
    /// The carrier is only who delivered the packet: any member can forward
    /// another member's ciphertext. The author is the dest that
    /// `dest_hash_map` binds to `sender_cred`; the carrier stands in only
    /// when that binding is unknown and nothing contradicts it. `None` when
    /// the map proves the carrier is someone else — the author is then
    /// unknown, and naming the carrier would attribute the message to it.
    pub fn author_of(
        &self,
        group_id: &[u8],
        sender_cred: &[u8],
        carrier: [u8; ADDRESS_LEN],
    ) -> Option<[u8; ADDRESS_LEN]> {
        let map = &self.groups.get(group_id)?.dest_hash_map;
        if let Some((dest, _)) = map.iter().find(|(_, c)| c.as_slice() == sender_cred) {
            return Some(*dest);
        }
        match map.get(&carrier) {
            Some(c) if c.as_slice() != sender_cred => None,
            _ => Some(carrier),
        }
    }

    /// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: record the pairs
    /// `(dest_hash → credential)` permitted by the caller against the
    /// **announce-verified** signing key from `path_table`.
    ///
    /// Why this exists at all: `GroupMemberAdded` is emitted from exactly one place and
    /// only owner-side, so for someone who joined by Welcome the group membership stayed
    /// forever `{the inviter}` — they saw nobody they had not invited themselves, and
    /// could not remove them by construction
    /// (`MemberCredentialUnknown`). The MLS tree, meanwhile, contains ALL of them, but
    /// holds them by their Ed25519 keys, while the UI knows only LXMF addresses.
    ///
    /// **Why this is safe, and the cheap workaround is not.** The pair is taken from an
    /// announce signed by that very key, so 'this key belongs to this address' is proven.
    /// The rejected alternative — learning the pair from the packet's sender — would let
    /// any member who relayed to us a foreign fresh commit ahead of its author bind the
    /// author's credential to its own address,
    /// and the next removal would hit the wrong one.
    ///
    /// Pairs whose credential is not in the tree are dropped: the map must describe the
    /// group, not whatever the caller managed to find.
    ///
    /// Returns the dests that were NOT yet in the map — the caller emits the
    /// membership for them, without repeating what is already known.
    pub fn learn_member_credentials(
        &mut self,
        group_id: &[u8],
        pairs: &[([u8; ADDRESS_LEN], Vec<u8>)],
        store: &mut min_store::Store,
    ) -> Result<Vec<[u8; ADDRESS_LEN]>, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(Vec::new()); // not our group / stale
        };
        let in_tree = entry.session.other_members_credentials();
        let mut fresh = Vec::new();
        for (dest, cred) in pairs {
            if !in_tree.iter().any(|c| c == cred) {
                // GROUP-SESSION-CREDENTIAL-DROP-SILENT: the only silent drop of the session
                // layer (arm D, 2026-09-01: 93 candidates → 9 → 1). The reason is named in the log,
                // so that 'a member does not resolve' is told apart from 'nothing arrived'.
                tracing::debug!(
                    group_id = %hex::encode(group_id),
                    dest = %hex::encode(dest),
                    cred_len = cred.len(),
                    "peer credential not found in the group's MLS tree — pair dropped"
                );
                continue;
            }
            if entry.dest_hash_map.get(dest) == Some(cred) {
                continue; // already known: exactly this pair
            }
            entry.dest_hash_map.insert(*dest, cred.clone());
            fresh.push(*dest);
        }
        if fresh.is_empty() {
            return Ok(fresh);
        }

        persist_entry(entry, group_id, store)?;
        Ok(fresh)
    }

    /// GROUP-FS F8 S2: voluntarily leave the group.
    ///
    /// **Honest boundary**: we do not send a native SelfRemove. The blocker is NOT in
    /// openmls (`leave_group` and `leave_group_via_self_remove` there are public since
    /// 0.8.1) — `min-ratchet` has no Proposal handling at all, see the
    /// task `GROUP-SELF-REMOVE-NO-PROPOSAL`. So here it is a
    /// local drop + best-effort UI hint. The MLS epoch of the others is NOT advanced
    /// until an explicit `RemoveGroupMember` from the owner — the remaining members keep
    /// encrypting to our leaf, our stale copy of the session will see their
    /// messages, and forward secrecy is not ensured. **The UI stays silent about this**
    /// (`group_leave_body` promises only the deletion of local messages) —
    /// task `F8-leave-warn-ui`.
    ///
    /// Returns `fanout_targets` = the credentials of the remaining members (excluding
    /// self) at the moment of leave. Then it saves a tombstone row
    /// (`blob=&[]`, `previous_membership=true`) and drops the in-memory entry.
    ///
    /// **F9 tombstone semantics**: the row is kept (NOT deleted), so that
    /// on a repeated Welcome for the same `group_id` (rejoin) the UI can
    /// tell 'you are in group X again' from 'you joined a new group X'
    /// (see the `mls_groups.previous_membership` doc).
    /// The blob is zeroised (`&[]`) — the old MLS snapshot after leaving is
    /// useless for further operations, and forward secrecy for the leaver is not
    /// affected (the others advance the epoch without it).
    pub fn leave_group(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Result<LeaveOutcome, GroupRegistryError> {
        let entry = self.groups.get(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "leave_group: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;
        let fanout_targets = entry.session.other_members_credentials();
        let credential_pk = entry.credential_pk.clone();
        let expected_version = entry.persisted_version;
        let leave_epoch = entry.session.current_epoch();

        // F9 tombstone: blob=&[] + previous_membership=true. CAS expected
        // = the current version (atomic; UPSERT keeps the flag even on an empty blob).
        // We keep credential_pk/epoch as they were at the moment of leave
        // (for list_by_cred — this identity is still 'was' in the group).
        store
            .mls_group_save_cas(
                group_id,
                &credential_pk,
                /* state_bytes = */ &[],
                leave_epoch,
                /* previous_membership = */ true,
                expected_version,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas tombstone: {e}")))?;

        // Drop local state. Pending-invites / outstanding fan-outs / buffered
        // app messages for this group are no longer needed (ticks must not
        // try to do anything after leave).
        if let Some(mut entry) = self.groups.remove(group_id) {
            entry.drop_journal_row(store);
        }
        self.pending_invites
            .retain(|(_, gid), _| gid.as_slice() != group_id);
        self.outstanding_fanouts.remove(group_id);
        self.buffered_app_msgs.remove(group_id);
        self.deferred_commits.remove(group_id);
        let held_catchups = self.catchup_hold.drop_group(group_id);

        Ok(LeaveOutcome {
            fanout_targets,
            held_catchups,
        })
    }

    /// GROUP-ROLES S6c: apply an admin block/unblock of a member.
    /// A single core for wire receive (actor =
    /// `source_hash` of the incoming signed `min:member_block`) AND the local command
    /// (actor = self).
    ///
    /// `Ok(Some(blocked))` — the block state changed and was persisted (node.rs
    /// emit `GroupMemberBlocked`/`GroupMemberUnblocked`); `Ok(None)` — no-op
    /// (already in this state / stale ts / replay — does not dominate).
    /// `Err(MemberBlockReject)` — fail-closed drop (warn).
    ///
    /// **Authorisation:** block = a moderation action of the `Kick` rank. On top of the
    /// roles `F` over the current group state:
    /// 1. `actor_role`: owner pin (`owner_dest_hash` against the LXMF dest OR
    ///    identity_hash) ⇒ `Owner`; otherwise `F` by address, default
    ///    `Member` (least privilege ⇒ a forged 'I am admin' fails closed).
    /// 2. `target_role`: the owner pin protects the owner from being blocked by an admin;
    ///    otherwise the default `Member` (the blocked one is often a non-member).
    /// 3. `can(actor, Kick, Some(target))` — the hierarchy 'target ≤ actor'.
    ///
    /// **LWW/replay (S6c, as S6a):** `ts` = the signed LXMF timestamp of the
    /// action (receive passes `lxmf.timestamp`, send — the common `now_f64`).
    /// Applied ⇔ it dominates the stored `(blocked, last_ts)`: `ts >
    /// last_ts`, or on an equal `ts` — **block (true) overrides unblock**
    /// (fail-secure tiebreak ⇒ deterministic convergence). Stale/replay
    /// ⇒ `Ok(None)`. A dominating state with a newer ts → ts-bump persisted (without an
    /// event) — keeps the register at the maximum (arrival order does not split the nodes).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_member_block(
        &mut self,
        group_id: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        target_dest: &[u8; ADDRESS_LEN],
        blocked: bool,
        ts: f64,
        store: &mut min_store::Store,
    ) -> Result<Option<bool>, MemberBlockReject> {
        let entry = self
            .groups
            .get_mut(group_id)
            .ok_or(MemberBlockReject::UnknownGroup)?;

        // Roles — from `F` over the current group state; the owner pin protects
        // the owner, an unknown one (a forged 'I am admin') → Member, fail-closed.
        let actor_role = entry.effective_role(actor_dest, actor_identity);
        let target_role = entry.effective_role(target_dest, target_dest);

        let ctx = GroupCtx {
            openness: entry.openness,
            kind: GroupKind::Group,
        };
        if !can(actor_role, Action::Kick, Some(target_role), ctx) {
            return Err(MemberBlockReject::NotAuthorized);
        }

        // LWW/replay: applied ⇔ it dominates the stored `(blocked, last_ts)`.
        // The default for a missing entry = `(false, 0.0)` (not blocked, baseline).
        // Tiebreak on an equal ts: block (true) overrides unblock (fail-secure)
        // ⇒ determinism without storing the actor.
        let (stored_blocked, stored_ts) = entry
            .blocked
            .get(target_dest)
            .copied()
            .unwrap_or((false, 0.0));
        let dominates = ts > stored_ts || (ts == stored_ts && blocked && !stored_blocked);
        if !dominates {
            return Ok(None);
        }
        let state_changed = blocked != stored_blocked;

        // `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: the slot is freed
        // only for a NEW address — updating an already known one does not change the table size.
        if !entry.blocked.contains_key(target_dest) {
            evict_lww_over_cap(&mut entry.blocked, entry.owner_dest_hash);
        }
        entry.blocked.insert(*target_dest, (blocked, ts));
        persist_entry(entry, group_id, store)
            .map_err(|e| MemberBlockReject::Persist(e.to_string()))?;

        // An event only if the state really changed (a ts bump of the same
        // state is a silent persist).
        Ok(if state_changed { Some(blocked) } else { None })
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` for a group. Returns
    /// `false` if the group is unknown (silent — the caller decides itself how to
    /// handle unknown_group). Used in the node.rs handlers for
    /// add_group_member reject.
    pub fn is_blocked(&self, group_id: &[u8], dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }

    /// The LWW token for a block/unblock issued by this node at `now_secs`.
    ///
    /// `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the clock ticks in milliseconds, and
    /// on an equal ts [`Self::apply_member_block`] keeps the block, so an
    /// unblock issued in the block's millisecond was a silent no-op. The same
    /// went for a stored ts ahead of our clock (a peer's, within the skew cap).
    /// The own action is the latest one by construction, so it is stamped one
    /// clock step past the stored ts.
    pub fn own_member_block_ts(
        &self,
        group_id: &[u8],
        target: &[u8; ADDRESS_LEN],
        now_secs: f64,
    ) -> f64 {
        let stored_ts = self
            .groups
            .get(group_id)
            .and_then(|e| e.blocked.get(target))
            .map_or(f64::NEG_INFINITY, |(_, ts)| *ts);
        now_secs.max(stored_ts + OWN_BLOCK_TS_STEP_SECS)
    }

    /// Whether `dest` is a known member of any group held here, by the rule
    /// of [`Self::known_member_dests`]: the `CoMember` trust of a pair
    /// sender (`plans/pq-pair-envelope.md` §6).
    pub fn shares_a_group_with(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .keys()
            .any(|group_id| self.known_member_dests(group_id).contains(dest))
    }

    /// Whether `a` and `b` are both known members of one group held here, by
    /// the rule of [`Self::known_member_dests`]: a phone hands a member's
    /// bundle only to a member of the same group (`plans/pq-pair-envelope.md`
    /// §3.0, "who is given a foreign bundle").
    pub fn share_a_group(&self, a: &[u8; ADDRESS_LEN], b: &[u8; ADDRESS_LEN]) -> bool {
        self.groups.keys().any(|group_id| {
            let members = self.known_member_dests(group_id);
            members.contains(a) && members.contains(b)
        })
    }

    /// The known members of every group held here that `peer` is a known
    /// member of, `peer` left out, sorted: whom to ask for `peer`'s bundle
    /// (`plans/pq-pair-envelope.md` §3.0, source order item 3). The owner of
    /// a group may be this node.
    pub fn co_members_of(&self, peer: &[u8; ADDRESS_LEN]) -> Vec<[u8; ADDRESS_LEN]> {
        let mut out: Vec<[u8; ADDRESS_LEN]> = self
            .groups
            .keys()
            .map(|group_id| self.known_member_dests(group_id))
            .filter(|members| members.contains(peer))
            .flatten()
            .filter(|member| member != peer)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` in at least one of the
    /// active groups. Used in the node.rs kp_req handler for a
    /// silent drop: if the sender is blocked somewhere with us — we do not reply with
    /// kp_resp (anti-spam; the attacker does not get our KP even indirectly).
    pub fn is_blocked_anywhere(&self, dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }
}
