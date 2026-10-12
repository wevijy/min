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
            crate::group_session::FanoutKind::Commit(commit.clone()),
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
            crate::group_session::FanoutKind::Commit(commit.clone()),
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
    group_registry: &crate::group_session::GroupRegistry,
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
    group_registry: &crate::group_session::GroupRegistry,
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
mod roster_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use crate::roles::Role;
    use min_identity::PrivateIdentity;

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, the third leg: the snapshot of roles
    /// must be authoritative, not a reflection of the departed copy.
    ///
    /// Scene: the owner knows three members (himself, Bob, Carol), while the UI mirror
    /// after backgrounding remembers only himself — exactly what event losses do on
    /// both sides. The previous arm filtered by the list sent in, so it answered
    /// the hydration request with the same single address: resync was
    /// impossible — there was no one to resync with.
    #[test]
    fn the_snapshot_is_authoritative_not_a_mirror_of_the_caller() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut reg = GroupRegistry::new();
            let kp = reg
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            alice_reg
                .handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending found");
        }
        assert_eq!(
            alice_reg.known_member_dests(&gid).len(),
            3,
            "execution proof: the node really knows three",
        );

        // The UI mirror after backgrounding: it remembers only itself.
        let drifted_mirror = [alice_dest];
        let (members, _open, _my_invite_role) =
            group_roles_snapshot(&alice_reg, &gid, &drifted_mirror);
        assert_eq!(
            members.len(),
            3,
            "snapshot returned {} of 3: no one to resync with",
            members.len(),
        );
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: `my_invite_role` is the
    /// owner for the binding's own node, and for anyone else the role the
    /// group state gives them: Member until the promotion commit
    /// lands, Admin once it has.
    #[test]
    fn my_invite_role_follows_the_group_state() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice_dest, 1_000)
            .expect("bob kp_req");
        let add_bob = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("add bob")
            .expect("bob's pending invite");
        bob_reg
            .handle_welcome(&bob, &add_bob.welcome_bytes, None, &mut bob_store)
            .expect("bob join");

        let (_, _, owner_role) = group_roles_snapshot(&alice_reg, &gid, &[]);
        assert_eq!(
            owner_role,
            Role::Owner.to_u8(),
            "the binding's own node reads as Owner regardless of role_table",
        );

        let (_, _, before) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(before, Role::Member.to_u8(), "no promotion yet");

        let promotion = alice_reg
            .change_role(&gid, bob_dest, Role::Admin, &mut alice_store)
            .expect("owner promotes bob")
            .expect("the role changes");
        let (_, _, not_landed) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(
            not_landed,
            Role::Member.to_u8(),
            "the promotion has not reached bob's state yet",
        );
        bob_reg
            .apply_commit_for_group(
                &bob,
                &promotion.commit_bytes,
                &alice_dest,
                &alice.public().hash(),
                &alice.public().sign_pub_bytes(),
                &mut bob_store,
                1_000,
            )
            .expect("bob applies the promotion")
            .expect("the commit lands");
        let (_, _, promoted) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(promoted, Role::Admin.to_u8());
    }
}

#[cfg(test)]
mod blocklist_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use min_identity::PrivateIdentity;

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`. Before the fix, there was nothing to ask "who is
    /// blocked" with: only predicates were exposed, so one could check only
    /// a guess. A UI whose block map is live-only and empty at process start
    /// did not show "Unblock" after a restart.
    #[test]
    fn the_snapshot_lists_exactly_those_blocked_now() {
        let owner = PrivateIdentity::generate();
        let owner_dest =
            min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let owner_identity = owner.public().hash();
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&owner, &[], &mut store, 1_000)
            .expect("create_group");

        let spammer = [0x71u8; ADDRESS_LEN];
        let forgiven = [0x72u8; ADDRESS_LEN];
        for (target, blocked, ts) in [
            (spammer, true, 10.0),
            (forgiven, true, 11.0),
            (forgiven, false, 12.0),
        ] {
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_identity,
                &target,
                blocked,
                ts,
                &mut store,
            )
            .expect("block/unblock accepted");
        }

        let events = group_blocklist_events(&reg, &gid);
        let listed: Vec<[u8; ADDRESS_LEN]> = events
            .iter()
            .map(|ev| match ev {
                NodeEvent::GroupMemberBlocked {
                    member_dest_hash, ..
                } => *member_dest_hash,
                other => panic!("wrong event variant: {other:?}"),
            })
            .collect();
        assert_eq!(
            listed,
            vec![spammer],
            "the snapshot must carry exactly the currently blocked: a lifted block keeps the \
                `(false, ts)` record for LWW replay, but is not a block",
        );

        assert!(
            group_blocklist_events(&reg, b"no such group").is_empty(),
            "unknown group ⇒ no events",
        );
    }
}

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
mod role_change_fanout_retry_tests {
    use super::*;
    use crate::group_session::{FanoutKind, GroupRegistry, OUTSTANDING_RETRY_MIN_MS};
    use crate::roles::Role;
    use min_identity::PrivateIdentity;
    use min_transport::{Transport, TransportAddr, TransportEvent};

    /// An air into which nothing goes out: the scene measures the node's MEMORY of
    /// the unsent, not the fact of sending.
    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// The owner plus two members in an MLS group. `path_table` is NOT filled —
    /// this is exactly the record's path miss: neither broadcast addressee has a path.
    struct Scene {
        alice: PrivateIdentity,
        alice_dest: [u8; ADDRESS_LEN],
        bob_dest: [u8; ADDRESS_LEN],
        gid: Vec<u8>,
        reg: GroupRegistry,
        store: min_store::Store,
    }

    fn build_scene() -> Scene {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut joiner = GroupRegistry::new();
            let kp = joiner
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            reg.handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending found");
        }
        assert_eq!(
            reg.other_members_credentials(&gid).len(),
            2,
            "scene precondition: exactly two broadcast recipients",
        );

        Scene {
            alice,
            alice_dest,
            bob_dest,
            gid,
            reg,
            store,
        }
    }

    /// Run the production arm `ChangeGroupRole` over the scene.
    ///
    /// `handle_command` takes `state: &mut NodeLoopState` whole, while `Scene`
    /// lives on its two fields (`store`, `reg`) through the whole test file —
    /// so for the duration of the call they are moved out into `state` via
    /// `mem::replace` (the placeholder is replaced right away) and returned to
    /// `s` after `.await`. The other 34 fields of `NodeLoopState` are not needed
    /// by this arm — a fresh minimum that has never been read after the call.
    async fn promote_bob_to_admin(s: &mut Scene) {
        let my_lxmf_dest =
            min_identity::Destination::single_input(&s.alice.public(), "lxmf", &["delivery"])
                .unwrap();

        let store = std::mem::replace(
            &mut s.store,
            min_store::Store::open_in_memory().expect("placeholder store"),
        );
        let group_registry = std::mem::take(&mut s.reg);

        let mut state = NodeLoopState {
            paths: crate::node::PathState {
                path_table: PathTable::new(),
                pending_path: HashMap::new(),
                pending_path_answers: HashMap::new(),
            },
            group_registry,
            store,
            link_registry: crate::link_state::LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(s.alice_dest),
            resources: crate::node::ResourceState {
                resource_links: HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: RelayState::<TransportAddr>::new(s.alice_dest),
            announce: crate::node::AnnounceState {
                announce_limiter: AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: IncomingPerSourceLimiter::new(),
                announce_app_data: Vec::new(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls: HashMap::new(),
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends: HashMap::new(),
                blocked_since: HashMap::new(),
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: HashMap::new(),
                pending_secure_send: HashMap::new(),
                delivery_kick: false,
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
        };

        handle_command(
            Clock::real(),
            NodeCommand::ChangeGroupRole {
                group_id: s.gid.clone(),
                target_dest_hash: s.bob_dest,
                new_role: Role::Admin.to_u8(),
            },
            &s.alice,
            &my_lxmf_dest,
            &NullTransport,
            &None,
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;

        s.store = state.store;
        s.reg = state.group_registry;
    }

    /// The main arm. On the defective revision `outstanding_count()` = 0: a role change
    /// that did not arrive the first time is forgotten forever.
    #[tokio::test]
    async fn a_promotion_that_missed_every_path_is_still_remembered() {
        let mut s = build_scene();
        promote_bob_to_admin(&mut s).await;

        // Execution proof: without it, "0 outstanding" would mean "the arm did not
        // reach the broadcast", and not "there is nothing left after the broadcast".
        assert_eq!(
            s.reg.role_of(&s.gid, &s.bob_dest),
            Some(Role::Admin),
            "execution proof: the arm reached apply — role applied locally",
        );

        // The promotion is one commit, fanned out to each of the
        // two other members and recorded the same way as any other commit.
        assert_eq!(
            s.reg.outstanding_count(),
            2,
            "a path miss must leave one record for each of the two members",
        );
    }

    /// The second half of the cure: what was recorded really is repeated, and
    /// the repeat carries THE SAME commit at the same epoch. A commit rebuilt on
    /// retry would be a second commit for the same epoch, which the members
    /// could not both apply.
    #[tokio::test]
    async fn the_repeat_carries_the_original_commit() {
        let mut s = build_scene();
        promote_bob_to_admin(&mut s).await;

        // Ticks are counted from real clocks: `record_outstanding` puts
        // `last_sent_ms` from them too, and a synthetic zero would give "no repeats"
        // by a negative delta, and not by substance.
        let t_after_ms = Clock::real().unix_ms_i64();
        let mut seen: Vec<(u64, std::sync::Arc<[u8]>)> = Vec::new();
        for tick in 1..=2 {
            let (retries, expired) = s
                .reg
                .tick_outstanding(t_after_ms + tick * OUTSTANDING_RETRY_MIN_MS);
            assert!(expired.is_empty(), "TTL has not expired yet");
            assert_eq!(
                retries.len(),
                2,
                "execution proof: tick #{tick} really returned repeats",
            );
            for r in retries {
                match r.kind {
                    FanoutKind::Commit(bytes) => seen.push((r.target_epoch, bytes)),
                    other => panic!("a role-change repeat must be a Commit, not {other:?}"),
                }
            }
        }
        assert!(
            seen.iter().all(|c| c == &seen[0]),
            "all four repeats must carry ONE commit in ONE epoch",
        );
    }
}
