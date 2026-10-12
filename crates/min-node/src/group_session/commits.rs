// SPDX-License-Identifier: Apache-2.0
//! Commit application: applying a Commit once, deferring a future-epoch Commit,
//! and draining the deferred ones.

use super::*;

impl GroupRegistry {
    /// GROUP-FS F6 S2: incoming `min:mls_commit`. Pre-parse group_id from the
    /// commit bytes (without provider state) → session lookup. If none —
    /// `Ok(None)` (silent drop: either for another group, or stale).
    /// If there is one — `Session::apply_commit` (advance the epoch) + save_cas
    /// of the new snapshot.
    ///
    /// Forge protection: SEC-5 strip has already discarded an unverified commit at the
    /// `LxmfOutcome::from_parsed` level. OpenMLS `process_message`
    /// internally checks the sender signature (Ed25519 credential)
    /// + epoch + position.
    ///
    /// **HUNT-C2 authz:** MLS itself carries no roles (RFC 9750) ⇒ `process_message`
    /// only confirms THAT the commit is signed by a valid member, but NOT whether he is
    /// entitled to change the membership. Without the gate any member could add/remove
    /// anyone. Here `actor_dest`/`actor_identity` (the LXMF sender of the commit,
    /// a mirror of `apply_member_block`) resolve to a role (owner pin → `F` over the state
    /// BEFORE the commit → default `Member`), and via [`Session::apply_commit_gated`] each
    /// Add/Remove action is checked by the `can` matrix BEFORE merge. Self-actions
    /// (rotate own key = update-only; self-leave = removed == committer)
    /// always pass.
    ///
    /// Every role the gate reads is `F` over the pre-commit
    /// state, which every member and the newcomer hold alike, and a commit
    /// that touches the registry is judged by `V` inside the ratchet.
    ///
    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: a gate refusal is **not** a silent drop.
    /// A commit that did not land for a recoverable reason (the actor's role has not yet
    /// reached us / its epoch is ahead of ours) goes into the deferred queue and is
    /// re-run on every next incoming commit — up to a fixed point. The previous revision
    /// discarded the bytes, and a missing link of the linear MLS chain made EVERYTHING
    /// after it inapplicable forever. Outwardly the epoch of the LAST applied commit
    /// is returned, so a single call can lift us several steps at once.
    ///
    /// The Remove target's role is resolved credential→dest_hash through
    /// `dest_hash_map`; on a sparse map (a welcomed member) an unknown target =
    /// `Member` — the actor gate still holds (Member has no `Kick`), but the
    /// admin↔owner hierarchy on Remove is a residual: the map is incomplete exactly for
    /// those who have not yet announced themselves.
    ///
    /// `GROUP-COMMIT-GATE-BLIND-TO-SELF-ROLE`: **the node's own pair in `dest_hash_map`**
    /// never lies there (all its sources store OTHER credentials), so a commit removing
    /// US fell into the "target unknown" branch and resolved as `Member`, and
    /// `can(Admin, Kick, Member)` holds, i.e. an Admin kicked the Owner out of the owner's
    /// own group, and the owner applied it to himself.
    /// Our own role is taken from ourselves (`me` → `effective_role`),
    /// not from the map of others.
    ///
    /// `actor_sign_pub` is the LXMF sender's announce-verified
    /// Ed25519 key. A commit lands only when its MLS committer signed with
    /// that key, so the role read for the actor is the committer's own.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_commit_for_group(
        &mut self,
        // Kept for the callers; the gate reads roles off the state.
        _me: &PrivateIdentity,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Option<HandleCommitOut>, GroupRegistryError> {
        let entry_pre = min_ratchet::peek_group_id(commit_bytes)
            .ok()
            .and_then(|group_id| self.groups.get(&group_id));
        let holders_pre = entry_pre.map(GroupEntry::role_holders);
        let unvouched_pre = entry_pre.is_some_and(|entry| entry.sole_voucher.is_some());
        let step = self.apply_commit_once(
            commit_bytes,
            actor_dest,
            actor_identity,
            actor_sign_pub,
            store,
        )?;
        let (group_id, applied_now) = match step {
            CommitStep::Dropped => return Ok(None),
            CommitStep::Past(group_id, epoch) => {
                return Err(GroupRegistryError::PastEpoch { group_id, epoch })
            }
            CommitStep::Applied(out) => (out.group_id.clone(), Some(out)),
            CommitStep::Deferred(group_id) => {
                self.deferred_by_future_epoch += 1;
                self.defer_commit(
                    &group_id,
                    commit_bytes,
                    actor_dest,
                    actor_identity,
                    actor_sign_pub,
                    now_ms,
                );
                (group_id, None)
            }
        };
        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: any movement — an applied commit OR a new
        // deferred entry — is a reason to re-run the queue. The second is not superfluous:
        // missing knowledge (the actor's role) may have arrived between the refusal and
        // this packet, and then the queue unwinds exactly here.
        let drained = self.drain_deferred(&group_id, store);
        // Outwardly we return the LAST epoch: the caller emits `GroupCommitApplied`
        // by it, and re-runs the app-msg buffer by it as well.
        let mut out = drained.or(applied_now);
        if let (Some(out), Some(pre)) = (out.as_mut(), holders_pre.as_ref()) {
            if let Some(entry) = self.groups.get(&out.group_id) {
                out.role_changes = role_diff(pre, &entry.role_holders());
                out.vouched = unvouched_pre && entry.sole_voucher.is_none();
            }
        }
        Ok(out)
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: one attempt to apply a commit, without the
    /// deferred queue. The split is needed so that `drain_deferred` can call the same
    /// logic without recursing.
    fn apply_commit_once(
        &mut self,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        // Roles are read off the group state, not the sender's
        // address; kept so the deferred replay passes the same actor.
        _actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
    ) -> Result<CommitStep, GroupRegistryError> {
        let group_id = match min_ratchet::peek_group_id(commit_bytes) {
            Ok(g) => g,
            Err(_) => return Ok(CommitStep::Dropped), // malformed → silent drop
        };
        let Some(entry) = self.groups.get_mut(&group_id) else {
            return Ok(CommitStep::Dropped); // not our group / stale
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: a commit from the future. The MLS chain
        // is linear, so a missing link makes the next commit
        // inapplicable FOREVER — and until this fix it was discarded right away.
        // The epoch is read from the public header, before any processing.
        if let Ok(commit_epoch) = min_ratchet::peek_epoch(commit_bytes) {
            if commit_epoch > entry.session.current_epoch() {
                tracing::debug!(
                    group = %hex::encode(&group_id),
                    commit_epoch,
                    our_epoch = entry.session.current_epoch(),
                    "ROLE-CHANGE-FANOUT-NO-RESYNC: commit from the future — deferring",
                );
                return Ok(CommitStep::Deferred(group_id));
            }
            // TASK-259: a commit below our epoch is one we are past. Caught
            // before `process_message`, so no epoch secret is spent on it
            // and no snapshot is needed to roll it back.
            if commit_epoch < entry.session.current_epoch() {
                let epoch = entry.session.current_epoch();
                return Ok(CommitStep::Past(group_id, epoch));
            }
        }

        // The committer's role is `F` over the state the commit
        // applies to — computed from the session before the gate, never from
        // anything that travels separately. The owner pin still answers for
        // the binding owner's own leaf where the group has no registry.
        let ctx = entry.ctx();
        let roles_pre = entry.session.group_roles();
        let owner_sign_pub = entry.session.owner_binding().map(|b| b.sign_pub);
        let role_of_pre = |key: &[u8]| -> Role {
            let Ok(key) = SigningKey::try_from(key) else {
                return Role::Member;
            };
            match &roles_pre {
                Some(roles) => node_role(roles.role_of_key(&key)),
                None if owner_sign_pub == Some(key) => Role::Owner,
                None => Role::Member,
            }
        };
        // The gate closure owes `apply_commit_gated` a bool, so the
        // reason travels out here.
        let mut refusal: Option<CommitRefusal> = None;
        let gate = |info: &min_ratchet::CommitAuthInfo| {
            // A commit lands only from its own committer. Otherwise
            // whoever forwards a commit could be taken for its author. No
            // honest path forwards another node's commit: each
            // `min:mls_commit` is sent by its committer, and a deferred
            // commit keeps its sender. An external commit has no member
            // signature key and never matches.
            if info.committer_signature_key.as_slice() != actor_sign_pub.as_slice() {
                refusal = Some(CommitRefusal::SignerIsNotSender);
                return false;
            }
            // Credentials are signature keys in an owned group (design R6),
            // so a removed credential is read by the same `F`.
            match authorize_commit(
                info,
                role_of_pre(&info.committer_signature_key),
                ctx,
                role_of_pre,
                owner_sign_pub.as_ref().map(|key| key.as_slice()),
            ) {
                Ok(()) => true,
                Err(why) => {
                    refusal = Some(why);
                    false
                }
            }
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: snapshot BEFORE processing. The doc block of
        // `apply_commit_gated` promises 'refusal BEFORE merge ⇒ the group is not mutated',
        // and for the group itself that is true — but `process_message` has already, before
        // the gate, consumed the epoch secret for forward secrecy. Measured: a second pass over
        // the same bytes gives `The requested secret was deleted to preserve forward
        // secrecy`, i.e. without a rollback a refused commit becomes
        // inapplicable FOREVER — even once the actor's role finally arrives.
        // The cost is one extra serialisation per commit; commits are rare.
        let pre_gate = entry.session.snapshot()?;
        if let Err(why) = entry.session.apply_commit_gated(commit_bytes, gate) {
            // The rollback belongs to EVERY refusal, not to the
            // gate's alone. `apply_commit_gated` hands the bytes to
            // `process_message` before it can decide anything, so by the time
            // any of its errors is raised the epoch secret is already gone.
            // Measured (`group_refusal_outside_the_gate`): a commit covering a
            // by-reference proposal that the node does not have yet is refused with
            // `The proposal queue is missing a proposal for the commit`, and
            // the gate is NOT run at all — so a refusal happens even before the gate,
            // not only after it. Under a rollback the same bytes land;
            // without one they never land.
            //
            // The count of what was considered — all `RatchetError` variants (recount
            // 2026-09-25). Raised by `process_message` or later from
            // `apply_commit_gated` raises `Library`,
            // `MissingOwnerBinding`, `MalformedOwnerBinding`,
            // `CredentialNotSignatureKey`, `ForbiddenLeafExtension`,
            // `RegistryDenied`, `UnsupportedContent` and `Unauthorized`.
            // Exactly one was rolled back. `Codec` and `UnexpectedBody` are raised
            // before `process_message`, and for them the rollback is a no-op, not an extra
            // action; `DegenerateX` and `OfflineEnvelope` are not reachable
            // from here.
            //
            // A failed rollback ⇒ the bytes cannot be repeated; forgetting is more honest.
            let rolled_back = match Session::from_snapshot(&pre_gate) {
                Ok(session) => {
                    entry.session = session;
                    true
                }
                Err(e) => {
                    tracing::warn!(
                        group = %hex::encode(&group_id),
                        error = ?e,
                        "ROLE-CHANGE-FANOUT-NO-RESYNC: session rollback failed — commit dropped",
                    );
                    false
                }
            };
            if !matches!(why, RatchetError::Unauthorized) {
                // A refusal OUTSIDE the gate. The taxonomy of §6.5 is defined over the
                // cause of a gate refusal, but here the gate may not have run at all,
                // so the deferred queue does not take such a refusal: a rollback is
                // not 'put into the queue'. The bytes come back via the repeat
                // fan-out (`tick_outstanding`), and now they have somewhere to land.
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    actor = %hex::encode(actor_dest),
                    error = ?why,
                    rolled_back,
                    "TASK-127: commit rejected outside the gate — session rolled back",
                );
                return Err(GroupRegistryError::Ratchet(why));
            }
            tracing::warn!(
                group = %hex::encode(&group_id),
                actor = %hex::encode(actor_dest),
                refusal = ?refusal,
                "HUNT-C2: incoming commit rejected — the actor may not Add/Remove",
            );
            // Every refusal is final — the role is a function of
            // the state the commit applies to, and no later packet changes
            // that state for these bytes (see [`CommitRefusal`]).
            return Ok(CommitStep::Dropped);
        }
        let new_epoch = entry.session.current_epoch();
        let pre = Checkpoint {
            session: pre_gate,
            dest_hash_map: entry.dest_hash_map.clone(),
            sole_voucher: entry.sole_voucher.clone(),
        };
        // A commit that landed is signed by its committer,
        // so any committer but the inviter confirms the group.
        if entry
            .sole_voucher
            .as_deref()
            .is_some_and(|voucher| voucher != actor_sign_pub.as_slice())
        {
            entry.sole_voucher = None;
        }

        // Rolled back, the same bytes land again on their repeat.
        entry.save_or_rollback(&group_id, store, new_epoch, pre)?;

        Ok(CommitStep::Applied(HandleCommitOut {
            group_id,
            new_epoch,
            role_changes: Vec::new(),
            vouched: false,
        }))
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: put a commit into the deferred queue.
    /// A duplicate of the same bytes does not take a second slot (a repeated fan-out is a
    /// normal event, see `tick_outstanding`).
    ///
    /// The queue does not evict **by actor** across senders; a sender's newer
    /// entry on an epoch replaces only its own older one (TASK-290). A full epoch bucket
    /// ([`DEFERRED_COMMITS_PER_EPOCH_MAX`]) and a full group queue
    /// ([`DEFERRED_COMMITS_PER_GROUP_MAX`]) refuse the newcomer (with one
    /// exception — [`make_room_for`]: an entry below the farthest one evicts the farthest
    /// one) — the same trade-off already chosen in the tree for KeyPackage minting
    /// (`handle_kp_request`): refusing the new one is cheaper than silently killing a live one.
    ///
    /// Why the eviction had to be removed entirely, rather than fixing the choice of victim.
    /// The previous fix evicted the entry of the most numerous actor, but an honest
    /// chain is by construction the longest run of one committer, so 'the most numerous'
    /// pointed exactly at it. Measurements (`group_deferred_queue_sybil`, both arms red
    /// before this fix):
    /// 11 different members with one entry each — the three-link chain is wiped out
    /// entirely (Carol 15 → 15); 8 forgeries with an epoch above ours, each under
    /// its own fresh identity — the same (Carol 4 → 4), and on the epoch branch
    /// an identity costs nothing: the epoch is read from the public header BEFORE any check,
    /// the gate does not run, and the sender's committer check does not bind the leaf.
    /// The candidate 'evict the farthest epoch' is refuted by the same scene: it also
    /// drops the E+1/E+2 links of the honest chain, and the green arm of the previous
    /// fix (Carol 4 → 5 instead of 4 → 7).
    ///
    /// The per-epoch quota is not a garnish on refusal, but what stops a burst from
    /// taking the whole queue with ONE epoch; the links of a chain each live in their own.
    /// Who it locks out and who it does not is [`DEFERRED_COMMITS_PER_EPOCH_MAX`].
    ///
    /// Within a bucket the first to arrive still wins, but now only
    /// for [`DEFERRED_COMMIT_HOLD_MS`]: an entry that has held its slot
    /// longer than the window yields it to the newcomer (`make_room_for`).
    /// An attacker who takes the bucket BEFORE the honest link holds it for one window, not
    /// until the victim leaves the epoch; a repeat of the fan-out after the window lands
    /// (`an_attacker_holding_a_link_bucket_yields_it_after_the_window`).
    ///
    /// Cost and remainder (reasoning, `UNCONFIRMED`): the window cuts both ways — an honest
    /// entry that waited longer than the window also yields its slot under pressure and returns
    /// only via a repeat of the fan-out; an attacker who sends a new forgery into every freed
    /// bucket wins the race against the repeat with the cadence of [`OUTSTANDING_RETRY_MIN_MS`].
    fn defer_commit(
        &mut self,
        group_id: &[u8],
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        now_ms: i64,
    ) {
        // Fail-closed: the epoch was not read — there is nothing to compute the quota with, and
        // issuing a slot for an unknown key means issuing it outside the quota.
        let Ok(epoch) = min_ratchet::peek_epoch(commit_bytes) else {
            return;
        };
        // TASK-290: the header's epoch is unchecked, so the sender is what
        // the queue can hold to. A sender with no leaf in our tree takes no
        // slot: otherwise any linked node naming the group_id filled a bucket.
        // Cost: a committer added in the epochs we missed waits for its
        // fan-out re-send after the lower links land.
        let is_member = self
            .groups
            .get(group_id)
            .is_some_and(|entry| entry.session.has_member_signature_key(actor_sign_pub, None));
        if !is_member {
            return;
        }
        let queue = self.deferred_commits.entry(group_id.to_vec()).or_default();
        if queue.iter().any(|d| d.commit_bytes == commit_bytes) {
            return;
        }
        // TASK-290: one slot per sender per epoch, the newer string replacing
        // the older; a member alone can no longer fill a bucket that the
        // committer race needs two different senders for.
        if let Some(own) = queue
            .iter()
            .position(|d| d.epoch == epoch && d.actor_sign_pub == *actor_sign_pub)
        {
            queue.remove(own);
        }
        if !make_room_for(queue, epoch, now_ms) {
            return;
        }
        queue.push_back(DeferredCommit {
            commit_bytes: commit_bytes.to_vec(),
            actor_dest: *actor_dest,
            actor_identity: *actor_identity,
            actor_sign_pub: *actor_sign_pub,
            epoch,
            deferred_at_ms: now_ms,
        });
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: run the deferred commit queue
    /// **to a fixed point** — one applied commit opens the way for the next link in the chain,
    /// so a single pass is not enough.
    ///
    /// Returns the outcome of the LAST applied commit (`None` — the queue did not move).
    /// Entries that still do not land stay queued.
    /// Those that turned out to be garbage (`Dropped`) or hit a storage error are
    /// removed — there is nothing to retry them with.
    fn drain_deferred(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Option<HandleCommitOut> {
        let mut last: Option<HandleCommitOut> = None;
        while let Some(pending) = self.deferred_commits.remove(group_id) {
            let mut progressed = false;
            let mut leftover: VecDeque<DeferredCommit> = VecDeque::new();
            for deferred in pending {
                match self.apply_commit_once(
                    &deferred.commit_bytes,
                    &deferred.actor_dest,
                    &deferred.actor_identity,
                    &deferred.actor_sign_pub,
                    store,
                ) {
                    Ok(CommitStep::Applied(out)) => {
                        progressed = true;
                        last = Some(out);
                    }
                    Ok(CommitStep::Deferred(..)) => leftover.push_back(deferred),
                    // Its deliverer's retry, not this queue, gets the ack.
                    Ok(CommitStep::Dropped | CommitStep::Past(..)) => {}
                    Err(e) => {
                        tracing::warn!(
                            group = %hex::encode(group_id),
                            error = ?e,
                            "ROLE-CHANGE-FANOUT-NO-RESYNC: deferred commit failed with an error \
                                — dropped",
                        );
                    }
                }
            }
            if !leftover.is_empty() {
                self.deferred_commits.insert(group_id.to_vec(), leftover);
            }
            if !progressed {
                break;
            }
        }
        if let Some(out) = &last {
            tracing::debug!(
                group = %hex::encode(group_id),
                new_epoch = out.new_epoch,
                still_deferred = self.deferred_count_for_group(group_id),
                "ROLE-CHANGE-FANOUT-NO-RESYNC: deferred queue unwound",
            );
        }
        last
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: how many commits of the group are waiting for their
    /// link (tests + diagnostics).
    pub fn deferred_count_for_group(&self, group_id: &[u8]) -> usize {
        self.deferred_commits.get(group_id).map_or(0, |q| q.len())
    }
}
