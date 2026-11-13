// SPDX-License-Identifier: Apache-2.0
//! MLS group membership commands: add, remove, block, roles, and
//! the snapshots the UI hydrates from.

use super::*;

/// [`NodeCommand::AddGroupMember`].
pub(super) async fn add<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F6 S2: add a new member to an existing group.
    // Register a pending invite (TTL 1h) and send kp_req to the new
    // member opportunistic HIT-only (mirror of the CreateGroup invite path).
    // On kp_resp, `handle_kp_response` does add_member → produces
    // (welcome to the new one, commit to existing_members) — the fan-out of the
    // commit lives in `handle_incoming_group_meta` below.
    //
    // GROUP-FS F10 S2: admin-block reject. If the target ∈ blocked
    // in this group — reject the invite before register_pending_invite
    // and the kp_req fan-out (without side effects on the group).
    if state
        .group_registry
        .is_blocked(&group_id, &member_dest_hash)
    {
        tracing::info!(
            peer = %hex::encode(member_dest_hash),
            group = %hex::encode(&group_id),
            "GROUP-FS F10 S2: AddGroupMember reject — target is blocked",
        );
        emit(
            events_tx,
            NodeEvent::GroupMemberBlockedReject {
                group_id,
                member_dest_hash,
            },
        );
        return;
    }
    let now_ms = clock.unix_ms_i64();
    if let Err(e) =
        state
            .group_registry
            .register_pending_invite(me, &group_id, member_dest_hash, now_ms)
    {
        warn!(error = ?e, "AddGroupMember: register_pending_invite failed");
        emit(
            events_tx,
            NodeEvent::GroupMemberInviteFailed {
                group_id,
                member_source_hash: member_dest_hash,
                reason: format!("{e}"),
            },
        );
        return;
    }
    let now_f64 = clock.unix_secs_f64();
    let Some(path_entry) = state.paths.path_table.get(&member_dest_hash) else {
        tracing::debug!(
            peer = %hex::encode(member_dest_hash),
            group = %hex::encode(group_id),
            "AddGroupMember kp_req: no path — pending TTL handles retry",
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let signed_lxmf = min_lxmf::build_kp_request(me, member_dest_hash, now_f64);
    send_opportunistic(
        transport,
        me,
        member_dest_hash,
        &recipient_pub,
        &signed_lxmf,
        &mut state.holds.blocked_sends,
        events_tx,
        &mut state.store,
        clock.unix_ms_i64(),
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resources.resource_links,
            &mut state.pairs,
            &mut state.rendezvous,
        ),
    )
    .await;
    tracing::debug!(
        peer = %hex::encode(member_dest_hash),
        group = %hex::encode(group_id),
        "AddGroupMember: kp_req sent opportunistic",
    );
}

/// [`NodeCommand::RemoveGroupMember`].
pub(super) async fn remove<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F8 S1: remove a member. Commit fan-out HIT-only to the
    // remaining ones (mirror of F6 S2 add). A refusal (unknown group / dest_hash /
    // self / the target is the owner) goes up as an event: previously here there was
    // only a `warn!`, and the admin pressed "remove" without getting either a change
    // or an explanation — the refusal existed only in the device log.
    let outcome =
        match state
            .group_registry
            .remove_member(me, &group_id, member_dest_hash, &mut state.store)
        {
            Ok(o) => o,
            Err(e) => {
                warn!(
                    error = ?e,
                    group = %hex::encode(&group_id),
                    member = %hex::encode(member_dest_hash),
                    "RemoveGroupMember failed",
                );
                emit(
                    events_tx,
                    NodeEvent::GroupMemberRemoveFailed {
                        group_id,
                        member_dest_hash,
                        reason: e.to_string(),
                    },
                );
                return;
            }
        };

    let now_ms = clock.unix_ms_i64();
    let now_f64 = clock.unix_secs_f64();

    // Commit fan-out HIT-only to the remaining members. Path miss =
    // silent drop (the S3 retry heals it — the outstanding queue below).
    for cred in &outcome.fanout_targets {
        let resolved = member_delivery(&state.paths.path_table, cred);
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(cred),
                group = %hex::encode(&group_id),
                "F8 commit fan-out (remove): no path — silent drop (S3 retry)",
            );
            continue;
        };
        let signed_lxmf =
            match min_lxmf::build_mls_commit(me, dest_hash, now_f64, &outcome.commit_bytes) {
                Ok(w) => w,
                Err(e) => {
                    crate::node::note_group_meta_refused(events_tx, &group_id, &dest_hash, e);
                    continue;
                }
            };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            new_epoch = outcome.new_epoch,
            "F8 commit fan-out (remove): sent opportunistic",
        );
    }

    // S3 retry queue: Commit to the remaining ones, target_epoch = new_epoch.
    let commit: std::sync::Arc<[u8]> = outcome.commit_bytes.as_slice().into();
    for cred in &outcome.fanout_targets {
        state.group_registry.record_outstanding(
            group_id.clone(),
            cred.clone(),
            crate::group::session::FanoutKind::Commit(commit.clone()),
            outcome.new_epoch,
            now_ms,
        );
    }

    // GROUP-FS F9 S3: min:mls_kicked hint to the removed one (best-effort
    // HIT-only opportunistic, mirror F8 mls_left fan-out). Receiver
    // marks previous_membership=true + drops the local entry.
    // It is NOT an MLS Commit by itself; the epoch advances on the
    // remaining ones through the Commit above. The removed one learns of the fact via
    // (a) apply_commit (if it receives our Commit — it cannot decrypt it after
    // the removal) or (b) this mls_kicked notification.
    let kicked_dest = outcome.removed_dest_hash;
    let kicked_pub = state
        .paths
        .path_table
        .destinations()
        .find_map(|(d, entry)| (*d == kicked_dest).then(|| entry.public_identity.clone()));
    if let Some(target_pub) = kicked_pub {
        let signed_lxmf = min_lxmf::build_mls_kicked(me, kicked_dest, now_f64, &group_id);
        send_opportunistic(
            transport,
            me,
            kicked_dest,
            &target_pub,
            &signed_lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            ),
        )
        .await;
        tracing::debug!(
            target = %hex::encode(kicked_dest),
            group = %hex::encode(&group_id),
            "F9 mls_kicked hint sent opportunistic",
        );
    } else {
        tracing::debug!(
            target = %hex::encode(kicked_dest),
            group = %hex::encode(&group_id),
            "F9 mls_kicked: no path — silent drop (best-effort hint)",
        );
    }

    emit(
        events_tx,
        NodeEvent::GroupMemberRemoved {
            group_id,
            member_dest_hash: outcome.removed_dest_hash,
            new_epoch: outcome.new_epoch,
        },
    );
}

/// [`NodeCommand::BlockGroupMember`].
pub(super) async fn block<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-ROLES S6c: signed admin-block.
    dispatch_member_block(
        clock,
        group_id,
        member_dest_hash,
        /* blocked = */ true,
        me,
        transport,
        events_tx,
        state,
    )
    .await;
}

/// [`NodeCommand::UnblockGroupMember`].
pub(super) async fn unblock<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-ROLES S6c: signed admin-unblock (mirror).
    dispatch_member_block(
        clock,
        group_id,
        member_dest_hash,
        /* blocked = */ false,
        me,
        transport,
        events_tx,
        state,
    )
    .await;
}

/// [`NodeCommand::ChangeGroupRole`].
pub(super) async fn change_role<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    target_dest_hash: [u8; ADDRESS_LEN],
    new_role: u8,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // A role change is a commit that installs the new role
    // registry; members read the role off the group state, so it
    // travels and retries exactly like any other commit.
    let Some(role) = crate::roles::Role::from_u8(new_role) else {
        warn!(new_role, "ChangeGroupRole: reserved role byte refused");
        emit(
            events_tx,
            NodeEvent::CommandRefused {
                command: RefusedCommand::ChangeGroupRole {
                    group_id,
                    member_dest_hash: target_dest_hash,
                },
                reason: format!("reserved role byte {new_role}"),
            },
        );
        return;
    };
    match state
        .group_registry
        .change_role(&group_id, target_dest_hash, role, &mut state.store)
    {
        Ok(Some(outcome)) => {
            for (dest, changed) in &outcome.role_changes {
                emit(
                    events_tx,
                    NodeEvent::GroupRoleChanged {
                        group_id: group_id.clone(),
                        target_dest_hash: *dest,
                        new_role: changed.to_u8(),
                    },
                );
            }
            fan_out_group_commit(
                clock,
                &group_id,
                &outcome.commit_bytes,
                outcome.new_epoch,
                &outcome.fanout_targets,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
            state.group_registry.persist_prejoin(me, &mut state.store);
        }
        Ok(None) => {
            tracing::debug!(
                group = %hex::encode(&group_id),
                target = %hex::encode(target_dest_hash),
                "ChangeGroupRole no-op: the target already holds this role",
            );
        }
        Err(reason) => {
            warn!(
                group = %hex::encode(&group_id),
                target = %hex::encode(target_dest_hash),
                new_role,
                reason = ?reason,
                "ChangeGroupRole refused",
            );
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::ChangeGroupRole {
                        group_id,
                        member_dest_hash: target_dest_hash,
                    },
                    reason: reason.to_string(),
                },
            );
        }
    }
}

/// [`NodeCommand::RequestGroupRoles`].
pub(super) fn request_roles<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
    dests: Vec<[u8; ADDRESS_LEN]>,
) {
    let CommandCtx { events_tx, .. } = cx;
    // GROUP-ROLES S7: the snapshot of roles for UI hydration. `role_of`
    // is authoritative (`F` over the group state, survives a restart). Unknown
    // group ⇒ role_of=None for all ⇒ an empty `members`. `openness_of`
    // gives the invite policy of Member (Open ⇒ allowed). Command→event (without
    // oneshot: NodeCommand=Clone). Live deltas go as a separate GroupRoleChanged.
    let (members, open, my_invite_role) =
        group_roles_snapshot(&state.group_registry, &group_id, &dests);
    let only_inviter_vouches = state.group_registry.only_inviter_vouches(&group_id);
    emit(
        events_tx,
        NodeEvent::GroupRolesSnapshot {
            group_id,
            members,
            open,
            my_invite_role,
            only_inviter_vouches,
        },
    );
}

/// [`NodeCommand::RequestGroupBlocklist`].
pub(super) fn request_blocklist<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
) {
    let CommandCtx { events_tx, .. } = cx;
    // `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: hydration of the live-only block map
    // into the UI. We hand it over as an existing event, one per
    // blocked entry — `inserted = false`, because the state
    // has not changed here (the handler on the UI side is idempotent and
    // ignores this field).
    let events = group_blocklist_events(&state.group_registry, &group_id);
    debug!(
        group = %hex::encode(&group_id),
        count = events.len(),
        "GROUP-FS F10 S2: blocklist snapshot handed to the UI",
    );
    for ev in events {
        emit(events_tx, ev);
    }
}

/// GROUP-ROLES S6c: local admin-block/unblock as
/// signed action. actor=self (owner-pin / role by `F`);
/// `apply_member_block` enforces `can(actor, Kick, target)` + hierarchy and
/// atomically persists blob V6 (LWW by signed ts). On a real state change
/// — emits ack-event (`GroupMemberBlocked`/`GroupMemberUnblocked`,
/// `inserted`/`removed`=true) + opportunistic fan-out signed `min:member_block`
/// to the remaining members (HIT-only). On reject/unknown —
/// silent warn; no-op (already in this state / stale ts) — ack without fan-out.
#[allow(clippy::too_many_arguments)]
async fn dispatch_member_block<T: Transport>(
    clock: Clock,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
    blocked: bool,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let group_registry = &mut state.group_registry;
    let path_table = &state.paths.path_table;
    let store = &mut state.store;
    let blocked_sends = &mut state.holds.blocked_sends;
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    let actor_dest = lxmf_dest_hash_of(&me.public());
    let actor_identity = me.public().hash();
    // S6c: a single ts for self-apply and fan-out ⇒ the nodes converge to an identical
    // `(blocked, ts)` (LWW). Signed inside build_member_block.
    let now_f64 =
        group_registry.own_member_block_ts(&group_id, &member_dest_hash, clock.unix_secs_f64());
    let applied = match group_registry.apply_member_block(
        &group_id,
        &actor_dest,
        &actor_identity,
        &member_dest_hash,
        blocked,
        now_f64,
        store,
    ) {
        Ok(a) => a,
        Err(reason) => {
            warn!(
                group = %hex::encode(&group_id),
                member = %hex::encode(member_dest_hash),
                blocked,
                reason = ?reason,
                "GROUP-ROLES S6c: member_block rejected (fail-closed)",
            );
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::SetGroupMemberBlock {
                        group_id,
                        member_dest_hash,
                        blocked,
                    },
                    reason: format!("{reason:?}"),
                },
            );
            return;
        }
    };
    // A real state change ⇒ ack with inserted/removed=true + fan-out;
    // a no-op (Ok(None)) ⇒ ack with false, without fan-out.
    let changed = applied == Some(blocked);
    emit(
        events_tx,
        if blocked {
            NodeEvent::GroupMemberBlocked {
                group_id: group_id.clone(),
                member_dest_hash,
                inserted: changed,
            }
        } else {
            NodeEvent::GroupMemberUnblocked {
                group_id: group_id.clone(),
                member_dest_hash,
                removed: changed,
            }
        },
    );
    if !changed {
        return;
    }
    // Fan-out of the signed min:member_block to the remaining members (HIT-only opportunistic,
    // mirror of role_change S4). Path miss = silent drop: convergence by ts heals
    // the divergence at the next action.
    for cred in group_registry.other_members_credentials(&group_id) {
        let resolved = member_delivery(path_table, &cred);
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&cred),
                group = %hex::encode(&group_id),
                "GROUP-ROLES S6c: member_block fan-out — no path, silent drop",
            );
            continue;
        };
        let signed_lxmf = min_lxmf::build_member_block(
            me,
            dest_hash,
            now_f64,
            &group_id,
            &member_dest_hash,
            blocked,
        );
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            blocked_sends,
            events_tx,
            store,
            clock.unix_ms_i64(),
            &mut push,
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            target = %hex::encode(member_dest_hash),
            blocked,
            "GROUP-ROLES S6c: member_block fan-out sent opportunistic",
        );
    }
}

/// TASK-409: at an unlocked start, a file restored or rolled back owes each
/// group a self-update, made and fanned out before anything else is sealed:
/// its
/// sender generations may be spent, and the update moves every group onto an
/// epoch whose message keys no ciphertext has used. The mark goes once the
/// updates are made; a group whose update failed is logged by
/// [`crate::group::session::GroupRegistry::rotate_all`] and stays as it was.
pub(in crate::node) async fn rotate_after_restore<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    match state.store.group_rotation_pending() {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            warn!(error = %e, "group rotation after restore: the mark was not read");
            return;
        }
    }
    // A node started locked holds no group (`restore_from_store` cannot read
    // a sealed row), so there is nothing to rotate yet: the mark waits for a
    // start that can read them. Clearing it here would lose the rotation.
    if state.store.is_locked() {
        tracing::info!("group rotation after restore: waits for an unlocked start");
        return;
    }
    let rotated = state.group_registry.rotate_all(&mut state.store);
    tracing::info!(
        groups = rotated.len(),
        "group rotation after restore: self-updates made"
    );
    for outcome in &rotated {
        fan_out_group_commit(
            clock,
            &outcome.group_id,
            &outcome.commit_bytes,
            outcome.new_epoch,
            &outcome.fanout_targets,
            me,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    if let Err(e) = state.store.clear_group_rotation_pending() {
        warn!(error = %e, "group rotation after restore: the mark was not cleared");
    }
}

/// Sends a group commit to each of `targets` and queues it for retry up to
/// `new_epoch` — recorded before the send, since a lost opportunistic send
/// and a missing path look the same to the sender.
#[allow(clippy::too_many_arguments)]
async fn fan_out_group_commit<T: Transport>(
    clock: Clock,
    group_id: &[u8],
    commit_bytes: &[u8],
    new_epoch: u64,
    targets: &[Vec<u8>],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    let now_f64 = clock.unix_secs_f64();
    let commit: std::sync::Arc<[u8]> = commit_bytes.into();
    for cred in targets {
        state.group_registry.record_outstanding(
            group_id.to_vec(),
            cred.clone(),
            crate::group::session::FanoutKind::Commit(commit.clone()),
            new_epoch,
            now_ms,
        );
        let resolved = member_delivery(&state.paths.path_table, cred);
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(cred),
                group = %hex::encode(group_id),
                "group commit fan-out: no path, the retry queue holds it",
            );
            continue;
        };
        let signed_lxmf = match min_lxmf::build_mls_commit(me, dest_hash, now_f64, commit_bytes) {
            Ok(w) => w,
            Err(e) => {
                crate::node::note_group_meta_refused(events_tx, group_id, &dest_hash, e);
                continue;
            }
        };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(group_id),
            new_epoch,
            "group commit fan-out: sent opportunistic",
        );
    }
}

/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the roles of the group's members + its
/// openness for UI hydration.
///
/// Moved out of the arm for the same reason as [`group_blocklist_events`]:
/// `handle_command` cannot be set up from a test.
fn group_roles_snapshot(
    group_registry: &crate::group::session::GroupRegistry,
    group_id: &[u8],
    dests: &[[u8; ADDRESS_LEN]],
) -> (Vec<([u8; ADDRESS_LEN], u8)>, bool, u8) {
    // `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: merging the list sent in
    // with what the node knows itself. Previously the filter ran ONLY on the
    // list sent in, so the answer reflected the same departed copy, and
    // a lost member never returned to the mirror. A merge, not a replacement:
    // the caller may hold addresses the node does not know (a member that did not
    // announce — the `known_member_dests` boundary), and losing them on hydration
    // would trade one skew for another.
    let mut wanted: Vec<[u8; ADDRESS_LEN]> = dests.to_vec();
    wanted.extend(group_registry.known_member_dests(group_id));
    wanted.sort_unstable();
    wanted.dedup();
    let members: Vec<([u8; ADDRESS_LEN], u8)> = wanted
        .iter()
        .filter_map(|d| group_registry.role_of(group_id, d).map(|r| (*d, r.to_u8())))
        .collect();
    let open = group_registry
        .openness_of(group_id)
        .map(|o| matches!(o, crate::roles::Openness::Open))
        .unwrap_or(false);
    let my_invite_role = group_registry
        .own_invite_role(group_id)
        .map(|r| r.to_u8())
        .unwrap_or(crate::roles::Role::Member.to_u8());
    (members, open, my_invite_role)
}

/// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: hydration events for one group.
///
/// Moved out of the arm as a separate function not for beauty's sake: `handle_command`
/// has a god signature of two dozen parameters and cannot be set up from a test,
/// so without the extraction a green arm could assert only "it compiled",
/// and not "the path was executed".
fn group_blocklist_events(
    group_registry: &crate::group::session::GroupRegistry,
    group_id: &[u8],
) -> Vec<NodeEvent> {
    group_registry
        .blocked_snapshot(group_id)
        .into_iter()
        .map(|member_dest_hash| NodeEvent::GroupMemberBlocked {
            group_id: group_id.to_vec(),
            member_dest_hash,
            // The state did not change — this is hydration, not a new action.
            inserted: false,
        })
        .collect()
}

#[cfg(test)]
mod roster_snapshot_tests;

#[cfg(test)]
mod blocklist_snapshot_tests;

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`, the SENDING half.
///
/// The receiving half (the queue of deferred commits, `a74d711`) taught
/// a late member to unwind the chain WHEN the role reaches it. Here
/// we measure whether it reaches it at all: the `min:role_change` broadcast was
/// one-shot, a path miss = silent drop, and after the arm the node had nothing
/// with which to repeat it.
///
/// The scene is the production arm as a whole (`handle_command`), not an excerpt from it:
/// the record that had to be kept lives precisely in the arm, and an extracted
/// helper would prove only itself.
#[cfg(test)]
mod role_change_fanout_retry_tests;
