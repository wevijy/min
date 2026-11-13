// SPDX-License-Identifier: Apache-2.0
//! Group metadata receive: Welcomes, roster and metadata frames from members, and sender bookkeeping.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;
mod dispatch;
use dispatch::*;

/// Receiving a Welcome: dedup → join (owner binding, F1a, TOFU pin) → `GroupCreated`.
///
/// Moved out of arm (3) because there are now two forms on the wire, and the receiving side
/// must remain one: the ordinary `min:mls_welcome` and the add-member burst
/// (`GROUP-BURST-SORTS-RECIPIENTS`), where the same Welcome travels in the field
/// `min:mls_welcome_relay` with `target_dest_hash` = us. If these two receives diverged, the
/// second form would become a hole past the owner checks.
///
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner is not read from the
/// carrier. `handle_welcome` takes it from the owner binding inside the
/// Welcome, checks that the owner signed it (F1a) and checks the QR pin, so
/// the sender of these bytes decides nothing about who owns the group.
#[allow(clippy::too_many_arguments)]
/// Returns `Some((group_id, epoch))` on success — the caller sends back to it
/// a `GROUP-CONTROL-NO-APPLY-ACK` unicast confirmation to `source_hash`
/// (who delivered the Welcome); `None` on dedup-drop or a `handle_welcome` failure
/// (there is nothing and no one to ack).
pub(super) fn accept_welcome(
    clock: &Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    path_table: &PathTable,
    group_registry: &mut crate::group::session::GroupRegistry,
    welcome_bytes: &[u8],
    source_hash: [u8; ADDRESS_LEN],
) -> Option<(Vec<u8>, u64)> {
    // GROUP-FS F6 S4: dedup — on the mesh relay the same Welcome may
    // arrive 3-5 times (direct from the owner + relay copies from the members).
    // Without dedup join_from_welcome would fail a second time with an epoch
    // mismatch + extra load. With dedup — dropped at the very first check.
    //
    // `WELCOME-DEDUP-MARKS-BEFORE-ANCHOR-CHECK` no longer applies: every copy
    // of the same bytes yields the same join verdict, because nothing the
    // carrier adds is read. Marking before the join cannot let a member's
    // copy shadow the owner's.
    let now_ms = clock.unix_ms_i64();
    if group_registry.is_welcome_duplicate(welcome_bytes, now_ms) {
        tracing::debug!(
            source = %hex::encode(source_hash),
            "GROUP-FS F6 S4: Welcome dedup — already saw recently, silent drop",
        );
        return None;
    }
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: joining is no longer the only
    // outcome. A Welcome whose signer no QR pin names is held and the user is
    // asked; `receive_welcome` decides which of the two this is.
    match group_registry.receive_welcome(me, welcome_bytes, source_hash, store, now_ms) {
        Ok(crate::group::session::ReceivedWelcome::Offered(offer))
        | Ok(crate::group::session::ReceivedWelcome::Superseded(offer)) => {
            emit(
                tx,
                NodeEvent::GroupInviteOffered {
                    sender: offer.sender,
                    group_id: offer.group_id,
                    owner_dest: offer.owner_dest,
                    owner_unverified: offer.owner_unverified,
                    superseded: offer.superseded,
                },
            );
            // No ack: the sender learns nothing until the user answers.
            None
        }
        Ok(crate::group::session::ReceivedWelcome::Refused { refused_senders }) => {
            emit(
                tx,
                NodeEvent::GroupInvitesRefused {
                    count: refused_senders as u64,
                },
            );
            None
        }
        Ok(crate::group::session::ReceivedWelcome::Joined(out)) => {
            finish_join(tx, store, me, path_table, group_registry, *out, source_hash)
        }
        Err(e) => {
            warn!(error = ?e, "welcome refused");
            None
        }
    }
}

/// Everything a join needs after the MLS half succeeded: persist the pre-join
/// snapshot, resolve the roster and tell the UI.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY` split it out of [`accept_welcome`]:
/// a join now starts either there (the QR path) or in
/// `NodeCommand::AnswerGroupInvite` (the user said yes), and both owe the UI
/// the same `GroupCreated`.
pub(super) fn finish_join(
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    path_table: &PathTable,
    group_registry: &mut crate::group::session::GroupRegistry,
    out: crate::group::session::HandleWelcomeOut,
    source_hash: [u8; ADDRESS_LEN],
) -> Option<(Vec<u8>, u64)> {
    // `F4-PREJOIN`: the join spent the init key and removed the TOFU pin. If not
    // recorded, a restart would bring the spent pin back to life.
    group_registry.persist_prejoin(me, store);
    // `GROUP-ROSTER-NEVER-REACHES-JOINERS`: the group roster that a joiner had not learned
    // before this NEVER — `GroupMemberAdded` is emitted only owner-side, and the MLS tree
    // knows members by keys, not addresses. We resolve them through the announce-verified
    // `path_table` and put the pairs into the map. The removal is fixed by the same action
    // (`GROUP-ADMIN-REMOVE-NO-CRED-MAP`, remainder "b").
    let creds = group_registry.other_members_credentials(&out.group_id);
    let pairs = resolve_members_via_path_table(path_table, &creds);
    let learned = match group_registry.learn_member_credentials(&out.group_id, &pairs, store) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = ?e, "learn_member_credentials failed");
            Vec::new()
        }
    };
    if learned.len() < creds.len() {
        // Not "all is well": some members will remain invisible until
        // they are announced. To be silent about this is exactly the case
        // that gave rise to the row.
        tracing::info!(
            group = %hex::encode(&out.group_id),
            in_tree = creds.len(),
            resolved = learned.len(),
            "part of the group roster does not resolve via path_table — these members will not \
                appear in the UI yet",
        );
    }
    // The carrier stays first: `min-sim/examples/welcome_relay_cost.rs`
    // reads `members[0]` as who delivered the Welcome. The owner named
    // by the binding follows, so the roster lists him whichever member
    // carried the Welcome.
    let owner = group_registry.group_owner_dest_hash(&out.group_id);
    let mut members: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    for dest in [source_hash, my_lxmf_dest_hash(me)]
        .into_iter()
        .chain(owner)
    {
        if !members.contains(&dest) {
            members.push(dest);
        }
    }
    for dest in learned {
        if !members.contains(&dest) {
            members.push(dest);
        }
    }
    emit(
        tx,
        NodeEvent::GroupCreated {
            group_id: out.group_id.clone(),
            members,
            previous_membership: out.previous_membership,
        },
    );
    tracing::debug!(
        inviter = %hex::encode(source_hash),
        group = %hex::encode(&out.group_id),
        "GROUP-FS F4: joined group via Welcome",
    );
    // `GROUP-CONTROL-NO-APPLY-ACK`: the epoch we have just reached by this very
    // `handle_welcome` — `session_mut` cannot be missing
    // right after a successful join.
    let epoch = group_registry
        .session_mut(&out.group_id)
        .map(|s| s.current_epoch())
        .unwrap_or_default();
    Some((out.group_id, epoch))
}

/// A narrow slice of `NodeLoopState`, enough for [`handle_incoming_group_meta_pushing`]
/// and [`dispatch_group_meta_fields`]. Not the whole `NodeLoopState`: they are also called by
/// 17 direct test sites of [`handle_incoming_group_meta`] — those have, and can have, none of the
/// remaining ~30 fields of `NodeLoopState` (`link_registry`,
/// `ratchet_registry`, `resource_links`, `relay`, ...), so the wrapper
/// builds `GroupMetaCtx` from ITS OWN parameters, while the `node_loop` sites build it from
/// `state.X` by the same field-disjoint reborrow that `MetaResourcePush` already carries.
pub(crate) struct GroupMetaCtx<'a> {
    pub(super) store: &'a mut min_store::Store,
    pub(super) path_table: &'a PathTable,
    pub(super) group_registry: &'a mut crate::group::session::GroupRegistry,
    pub(super) blocked_sends: &'a mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    /// TASK-219: the «background delivery» toggle a group message on a
    /// locked store honors, as a 1-1 one does.
    pub(super) background_delivery: bool,
    /// TASK-245: the message came in a plain offline envelope, that is from
    /// a propagation node, so a catch-up in it may be as old as the node
    /// keeps it.
    pub(super) from_storage_node: bool,
}

/// TASK-219: what a group message needs to reach the spool when the store is
/// locked — the identity it seals to and the «background delivery» toggle.
#[derive(Clone, Copy)]
pub(super) struct GroupSpool<'a> {
    pub(super) me: &'a PrivateIdentity,
    pub(super) background_delivery: bool,
}

/// GROUP-FS F4: the dispatcher for incoming MLS-related meta LXMF
/// (`min:kp_req`/`min:kp_resp`/`min:mls_welcome`). Called **before**
/// [`emit_lxmf_or_apply_receipt`]. If at least one of the three fields is
/// set — it absorbs the event (returns `true`); otherwise `false`
/// (the call site continues with the ordinary dispatcher).
///
/// **SEC-5 invariant:** `from_parsed` has already zeroed the three fields when
/// `verified=false`, so only signed-by-peer meta messages reach here.
/// Forge protection is additionally through the pending-invite match (only the
/// peer we were waiting for initiates add_member).
///
/// Side-effects: mls_groups CAS-save (`save-before-emit` mirror A-S1) +
/// opportunistic HIT-only send of kp_resp/welcome via `transport`.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: a thin wrapper over
/// [`dispatch_group_meta_fields`]. One fragment of a split (`min:
/// group_meta_frag`) is absorbed here: [`GroupRegistry::record_fragment`]
/// either still awaits the other chunks (`handled=true`, without side effects),
/// or returns the assembled original signed wire — then it goes again through
/// `min_lxmf::parse`+`verify` (the SAME checks as for an unfragmented
/// packet) and the resulting `LxmfOutcome` goes into [`dispatch_group_meta_fields`]
/// as usual. The public signature does NOT change — tests calling this function
/// directly are untouched.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_group_meta<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group::session::GroupRegistry,
    lxmf: &crate::events::LxmfOutcome,
    // ANNOUNCE-A5: the queue of sends held until the bundle pull.
    blocked_sends: &mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) -> bool {
    handle_incoming_group_meta_paired(
        clock,
        tx,
        store,
        me,
        transport,
        path_table,
        group_registry,
        &mut min_ratchet::pair_registry::PairRegistry::default(),
        lxmf,
        blocked_sends,
    )
    .await
}

/// [`handle_incoming_group_meta`] with this node's pairs: the inbound ones
/// grade the sender of a held catch-up (without them every sender is a
/// stranger), the outbound ones seal the answers (§7.1: a peer with none
/// waits for its bundle). No Link is up on this path.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_group_meta_paired<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group::session::GroupRegistry,
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    lxmf: &crate::events::LxmfOutcome,
    blocked_sends: &mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) -> bool {
    let mut ctx = GroupMetaCtx {
        store,
        path_table,
        group_registry,
        blocked_sends,
        background_delivery: true,
        from_storage_node: false,
    };
    let mut node_pairs = crate::pair::store::NodePairs::default();
    node_pairs.registry = std::mem::take(pairs);
    let handled = handle_incoming_group_meta_pushing(
        clock,
        tx,
        me,
        transport,
        lxmf,
        &mut ctx,
        &mut MetaResourcePush::new(
            &RatchetRegistry::default(),
            &LinkRegistry::default(),
            &mut HashMap::new(),
            &mut node_pairs,
            &mut crate::rendezvous::Rendezvous::none(),
        ),
    )
    .await;
    *pairs = node_pairs.registry;
    handled
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: the same handler, but with a
/// Resource sender at hand. The public wrapper above is called directly by
/// two dozen test sites; it has no Links by construction.
pub(crate) async fn handle_incoming_group_meta_pushing<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    push: &mut MetaResourcePush<'_>,
) -> bool {
    if let Some(frag) = lxmf.group_meta_frag.as_ref() {
        let refused = ctx.group_registry.frag_refused_full();
        let recorded =
            ctx.group_registry
                .record_fragment(lxmf.source_hash, frag, clock.unix_ms_i64());
        note_frag_refused(tx, ctx.group_registry, refused);
        let Some(reassembled) = recorded else {
            // The fragment is counted (or rejected by the DoS/desync gate in
            // `record_fragment`) — in both cases the split is not our ordinary
            // dispatcher; the event is absorbed without side effects.
            return true;
        };
        // `GROUP-SIZE-CEILING-IS-SILENT`: the assembly is the CARRIER, and parsing it by
        // the ceilings of a single packet would mean discarding exactly that for the sake of
        // which the split was set up. The receiving ceiling of the carrier is the number of
        // parts and `MAX_FRAG_BUFS`, not the field cap.
        let Ok(parsed) = min_lxmf::parse_carried(&reassembled) else {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                len = reassembled.len(),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices do not parse as LXMF \
                    — drop"
            );
            return true;
        };
        let Some(sender_pub) = ctx
            .path_table
            .get(&lxmf.source_hash)
            .map(|e| e.public_identity.clone())
        else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices, but no path to the \
                    sender for verify — drop"
            );
            return true;
        };
        if min_lxmf::verify(&parsed, &sender_pub, &reassembled).is_err() {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices failed verify — drop \
                    (forgery/fragment corruption)"
            );
            return true;
        }
        let inner = crate::events::LxmfOutcome::from_parsed(parsed, true);
        return dispatch_group_meta_fields(clock, tx, me, transport, &inner, ctx, push).await;
    }
    dispatch_group_meta_fields(clock, tx, me, transport, lxmf, ctx, push).await
}

/// TASK-220: whether a group message `session` refused names an epoch ahead
/// of it — the only refusal a later Commit can turn into a message.
pub(super) fn waits_for_commit(session: &min_ratchet::Session, ciphertext: &[u8]) -> bool {
    min_ratchet::message_epoch(ciphertext).is_some_and(|epoch| epoch > session.current_epoch())
}

/// TASK-220: send the NACKs waiting, each to the member that carried the
/// messages it names, through the funnel like any group meta. A loss is
/// counted named when its NACK left or waits for the carrier's bundle, and
/// unnamed when the queue refused it, the carrier has no path, or the send
/// was dropped.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_group_nacks<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group::session::GroupRegistry,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    store: &mut min_store::Store,
    push: &mut MetaResourcePush<'_>,
) {
    use crate::group::nack::NackCounter;
    let note = |counter: NackCounter, count: usize| {
        if let Some(sink) = tx.as_ref().filter(|_| count > 0) {
            sink.note_group_nack(counter, count);
        }
    };
    let (nacks, refused) = group_registry.take_nacks();
    note(NackCounter::Unnamed, refused);
    for (carrier, nack) in nacks {
        let count = nack.hashes.len();
        let Some(entry) = path_table.get(&carrier) else {
            note(NackCounter::Unnamed, count);
            warn!(
                carrier = %hex::encode(carrier),
                count,
                "TASK-220: no path to the carrier, lost group messages unnamed"
            );
            continue;
        };
        let identity = entry.public_identity.clone();
        let wire = match min_lxmf::build_group_nack(me, carrier, clock.unix_secs_f64(), &nack) {
            Ok(wire) => wire,
            Err(e) => {
                note(NackCounter::Unnamed, count);
                warn!(error = %e, count, "TASK-220: NACK refused by its builder");
                continue;
            }
        };
        let outcome = send_opportunistic(
            transport,
            me,
            carrier,
            &identity,
            &wire,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        let counter = match outcome {
            OpportunisticSend::Dropped => NackCounter::Unnamed,
            OpportunisticSend::Sent | OpportunisticSend::Held => NackCounter::Named,
        };
        note(counter, count);
        debug!(
            carrier = %hex::encode(carrier),
            group = %hex::encode(&nack.group_id),
            count,
            ?outcome,
            "TASK-220: lost group messages named to their carrier"
        );
    }
}

/// TASK-220: `source` named in `nack` group messages of ours it can never
/// open. Each one this node still keeps, sent to that member and not yet
/// resent to it, goes again as a catch-up over the pair — if the member is
/// still a leaf of the group (`wires_to_release`). The rest is counted
/// refused. A NACK from a source with no verified identity resends nothing.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resend_on_group_nack<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    source: Option<&([u8; ADDRESS_LEN], PublicIdentity)>,
    nack: &min_lxmf::GroupNack,
    group_registry: &mut crate::group::session::GroupRegistry,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    store: &mut min_store::Store,
    push: &mut MetaResourcePush<'_>,
) {
    use crate::group::nack::NackCounter;
    use crate::pair::wait::WaitPayload;
    let note = |counter: NackCounter, count: usize| {
        if let Some(sink) = tx.as_ref().filter(|_| count > 0) {
            sink.note_group_nack(counter, count);
        }
    };
    let Some((peer, identity)) = source else {
        note(NackCounter::Refused, nack.hashes.len());
        debug!("TASK-220: NACK from a source with no path, nothing resent");
        return;
    };
    let now_ms = clock.unix_ms_i64();
    let cred = identity.sign_pub_bytes();
    let group_id: Arc<[u8]> = Arc::from(nack.group_id.as_slice());
    let mut waiting = Vec::new();
    for hash in &nack.hashes {
        match group_registry.take_kept(&nack.group_id, hash, &cred, now_ms) {
            Ok(kept) => waiting.push(WaitPayload::GroupApp {
                group_id: Arc::clone(&group_id),
                msg_ts_ms: kept.msg_ts_ms,
                body: kept.body,
            }),
            Err(reason) => {
                note(NackCounter::Refused, 1);
                debug!(
                    peer = %hex::encode(peer),
                    ?reason,
                    "TASK-220: a named group message is not resent"
                );
            }
        }
    }
    if waiting.is_empty() {
        return;
    }
    let (wires, resent) = wires_to_release(
        me,
        *peer,
        identity,
        waiting,
        group_registry,
        tx,
        now_ms,
        Release::Nack,
    );
    for wire in wires {
        send_opportunistic(
            transport,
            me,
            *peer,
            identity,
            &wire,
            blocked_sends,
            tx,
            store,
            now_ms,
            push,
        )
        .await;
        // §7.3: what went under a pair is kept, so a dead pair sends it
        // again — a resend on a NACK is no exception.
        let key = min_identity::full_hash(&wire);
        let recorded = push
            .pairs
            .proofs
            .attach_resend(peer, &key, WaitPayload::Wire(wire));
        if let Some(sink) = tx {
            sink.note_unproven(&recorded, push.pairs.proofs.bytes());
        }
    }
    note(NackCounter::Resent, resent);
    info!(
        peer = %hex::encode(peer),
        group = %hex::encode(&nack.group_id),
        resent,
        "TASK-220: group messages a member could not open resent as a catch-up"
    );
}

/// TASK-170 §5, steps 1–5: take a catch-up from `lxmf.source_hash`, which
/// signed it for this node. `source` is the identity it verified against.
///
/// Taken only when addressed here (a member could otherwise hand a copy on
/// to another), per message only when younger than `max_age_ms`
/// (`GROUP_CATCHUP_MAX_AGE_MS`, or longer for a copy a node kept), and only from a leaf of a group held here
/// whose signature key and credential are the source's Ed25519. That key
/// is the dedup key too; the author shown still comes from `author_of`.
/// The sender is noted alive, but no outstanding retry is acked: a
/// catch-up does not prove it reached this node's epoch.
///
/// A source that is not yet a leaf of a group held here is held until the
/// Commit that makes it one (`catchup_hold`), graded by the trust its
/// inbound pair records in `pairs`.
#[allow(clippy::too_many_arguments)]
pub(super) fn receive_group_catchup(
    clock: Clock,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    store: &mut min_store::Store,
    group_registry: &mut crate::group::session::GroupRegistry,
    pairs: &min_ratchet::pair_registry::PairRegistry,
    lxmf: &crate::events::LxmfOutcome,
    catchup: &min_lxmf::GroupCatchup,
    source: Option<&PublicIdentity>,
    max_age_ms: i64,
) {
    let group_id = catchup.group_id.as_slice();
    if lxmf.destination_hash != my_lxmf_dest_hash(spool.me) {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_wrong_dest();
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            dest = %hex::encode(lxmf.destination_hash),
            "group catch-up for another dest — drop",
        );
        return;
    }
    let now_ms = clock.unix_ms_i64();
    let oldest_ms = now_ms.saturating_sub(max_age_ms);
    let (fresh, stale): (Vec<_>, Vec<_>) = catchup
        .messages
        .iter()
        .partition(|m| m.msg_ts_ms >= oldest_ms);
    for _ in &stale {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_stale();
        }
    }
    if fresh.is_empty() {
        return;
    }
    let dedup_oldest_ms = now_ms.saturating_sub(crate::group::app::GROUP_CATCHUP_MAX_AGE_MS);
    let past_dedup = fresh
        .iter()
        .filter(|m| m.msg_ts_ms < dedup_oldest_ms)
        .count();
    if past_dedup > 0 {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_past_dedup(past_dedup);
        }
    }
    let Some(session) = group_registry.session_mut(group_id) else {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_unheld();
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            "group catch-up for a group not held — drop",
        );
        return;
    };
    // Verified means verified against the path table's identity.
    let Some(source) = source else {
        debug!(source = %hex::encode(lxmf.source_hash), "group catch-up, no path — drop");
        return;
    };
    let sender_key = source.sign_pub_bytes();
    if !session.has_member_signature_key(&sender_key, Some(&sender_key)) {
        let trust = pairs
            .sender_trust(&lxmf.source_hash)
            .unwrap_or(min_ratchet::pair_registry::SenderTrust::Stranger);
        for message in fresh {
            let entry = crate::catchup_hold::HeldCatchup::new(
                group_id,
                &sender_key,
                lxmf.source_hash,
                trust,
                message.msg_ts_ms,
                message.body.clone(),
            );
            let evictions = group_registry.hold_catchup(entry, now_ms);
            if let Some(sink) = tx.as_ref() {
                sink.note_group_catchup_held_evicted(evictions);
            }
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            ?trust,
            "group catch-up from a non-member at our epoch — held",
        );
        return;
    }
    let messages = fresh.into_iter().map(|m| (m.msg_ts_ms, m.body.clone()));
    deliver_catchup(
        group_registry,
        store,
        tx,
        spool,
        group_id,
        &sender_key,
        lxmf.source_hash,
        messages,
        now_ms,
    );
}

/// TASK-170 §5, steps 4–5: deliver catch-up messages of `sender_key`,
/// carried by `source`, once each.
#[allow(clippy::too_many_arguments)]
pub(super) fn deliver_catchup(
    group_registry: &mut crate::group::session::GroupRegistry,
    store: &mut min_store::Store,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    group_id: &[u8],
    sender_key: &[u8],
    source: [u8; ADDRESS_LEN],
    messages: impl IntoIterator<Item = (i64, Vec<u8>)>,
    now_ms: i64,
) {
    note_group_sender(group_registry, group_id, sender_key, store, tx);
    // A catch-up's carrier is its sender: `source` signed it, and its
    // verified identity holds `sender_key` (`receive_group_catchup`).
    let author = group_registry
        .author_of(group_id, sender_key)
        .or(Some(source));
    for (msg_ts_ms, body) in messages {
        deliver_group_message(
            group_registry,
            store,
            tx,
            spool,
            group_id,
            author,
            sender_key,
            msg_ts_ms,
            body,
            now_ms,
        );
    }
}

/// TASK-170 §5: after a Commit of `group_id` merged, deliver the held
/// catch-ups whose sender it made a leaf; a message aged past
/// `GROUP_CATCHUP_MAX_AGE_MS` while held is dropped as stale.
pub(super) fn release_held_catchups(
    clock: Clock,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    store: &mut min_store::Store,
    group_registry: &mut crate::group::session::GroupRegistry,
    group_id: &[u8],
) {
    let now_ms = clock.unix_ms_i64();
    let oldest_ms = now_ms.saturating_sub(crate::group::app::GROUP_CATCHUP_MAX_AGE_MS);
    for held in group_registry.release_held_catchups(group_id) {
        if held.msg_ts_ms < oldest_ms {
            if let Some(sink) = tx.as_ref() {
                sink.note_group_catchup_stale();
            }
            continue;
        }
        deliver_catchup(
            group_registry,
            store,
            tx,
            spool,
            group_id,
            &held.sender_key,
            held.source,
            [(held.msg_ts_ms, held.body)],
            now_ms,
        );
    }
}

/// TASK-317: the author dest of a live group message from `sender_cred`, or
/// `None` while no binding names it. A binding is the group's
/// `dest_hash_map` or, failing it, the announce-verified `path_table` — the
/// proof `learn_member_credentials` takes its pairs from. The LXMF carrier
/// is never one: any member can forward another member's ciphertext.
fn resolve_author(
    group_registry: &crate::group::session::GroupRegistry,
    path_table: &PathTable,
    group_id: &[u8],
    sender_cred: &[u8],
) -> Option<[u8; ADDRESS_LEN]> {
    group_registry
        .author_of(group_id, sender_cred)
        .or_else(|| member_delivery(path_table, sender_cred).map(|(dest, _)| dest))
}

/// TASK-170 §5, hard cutover (§8): a group plaintext without the live frame
/// (`group::app`) is not read.
/// TASK-170 §5, step 5: the one delivery of a group message, on every path
/// that emits `GroupMessageReceived`. A repeat — remembered by this process,
/// or already a row from before a restart — gets neither a row nor an
/// event. A locked store refuses the row: it goes to the spool and becomes
/// a row on unlock (TASK-219), the event still goes now, and the in-memory
/// set is the only dedup until then. Returns whether it was delivered.
///
/// A repeat is keyed by `sender_key` (the MLS credential), not by `author`:
/// the author dest of one sender can be unknown for one copy and known for
/// the next.
///
/// TASK-317: `author` is `None` while no binding names the sender's dest;
/// the row stores `GROUP_AUTHOR_UNKNOWN` and the UI shows "group member". A
/// known author also names that sender's earlier unknown rows.
#[allow(clippy::too_many_arguments)]
pub(super) fn deliver_group_message(
    group_registry: &mut crate::group::session::GroupRegistry,
    store: &min_store::Store,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    group_id: &[u8],
    author: Option<[u8; ADDRESS_LEN]>,
    sender_key: &[u8],
    msg_ts_ms: i64,
    body: Vec<u8>,
    now_ms: i64,
) -> bool {
    use crate::group::dedup::Sighting;
    // Before the dedup: a repeat that comes with a known author still names
    // the row its first copy left without one.
    if let Some(author) = author {
        if let Err(e) = store.group_inbox_resolve_author(group_id, sender_key, author) {
            warn!(error = %e, "TASK-317: naming the earlier rows of a group sender failed");
        }
    }
    match group_registry.sight_message(group_id, sender_key, msg_ts_ms, &body, now_ms) {
        Sighting::Repeat => return false,
        Sighting::New { evicted_young } => {
            if evicted_young {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_dedup_mem_evicted_young();
                }
            }
        }
    }
    let row_author = author.unwrap_or(min_store::GROUP_AUTHOR_UNKNOWN);
    let recv_ts_ms = group_recv_ts_ms(msg_ts_ms, now_ms);
    match store.group_inbox_insert(
        group_id, row_author, sender_key, false, &body, msg_ts_ms, recv_ts_ms,
    ) {
        Ok(Some(_)) => {}
        Ok(None) => return false,
        Err(min_store::StoreError::Locked) => {
            let rec = crate::spool::GroupSpoolRecord {
                group_id: group_id.to_vec(),
                author: row_author,
                sender_key: sender_key.to_vec(),
                msg_ts_ms,
                recv_ts_ms,
                body: body.clone(),
            };
            crate::handlers::spool_locked_group_message(
                store,
                spool.me,
                spool.background_delivery,
                &rec,
            );
        }
        Err(e) => {
            warn!(error = %e, "F5 group_inbox_insert (incoming) failed; the event still goes")
        }
    }
    emit(
        tx,
        NodeEvent::GroupMessageReceived {
            group_id: group_id.to_vec(),
            sender: author,
            sender_key: sender_key.to_vec(),
            plaintext: body,
            ts_ms: recv_ts_ms,
        },
    );
    true
}

pub(super) fn warn_unframed(group_id: &[u8], carrier: [u8; ADDRESS_LEN]) {
    warn!(
        group = %hex::encode(group_id),
        carrier = %hex::encode(carrier),
        "group message dropped: its plaintext has no live frame",
    );
}

/// A group message from `sender_cred` decrypted. The first one
/// from a member other than the inviter confirms a group we joined; the
/// UI hears it once through `GroupLivenessConfirmed`.
pub(super) fn note_group_sender(
    group_registry: &mut crate::group::session::GroupRegistry,
    group_id: &[u8],
    sender_cred: &[u8],
    store: &mut min_store::Store,
    tx: &Option<EventSink>,
) {
    match group_registry.note_app_sender(group_id, sender_cred, store) {
        Ok(true) => emit(
            tx,
            NodeEvent::GroupLivenessConfirmed {
                group_id: group_id.to_vec(),
            },
        ),
        Ok(false) => {}
        Err(e) => warn!(
            group = %hex::encode(group_id),
            error = ?e,
            "TASK-3: persisting the group confirmation failed",
        ),
    }
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: tell the inviter an Add was refused for
/// size. The event names the part, its length and the cap, and the counter
/// moves once with it.
fn report_invite_too_large(
    tx: &Option<EventSink>,
    group_id: Vec<u8>,
    sender_dest: &[u8; ADDRESS_LEN],
    refused: min_lxmf::GroupMetaTooLarge,
) {
    let (kind, len, cap) = match refused {
        min_lxmf::GroupMetaTooLarge::Welcome { len, cap } => ("welcome", len, cap),
        min_lxmf::GroupMetaTooLarge::Commit { len, cap } => ("commit", len, cap),
    };
    emit(
        tx,
        NodeEvent::GroupMemberInviteFailed {
            group_id: group_id.clone(),
            member_source_hash: *sender_dest,
            reason: format!("{kind} too large: {len} B > {cap} B cap"),
        },
    );
    note_group_meta_refused(tx, &group_id, sender_dest, refused);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-307 T-4: the last step of the ceiling refusal, in the gate. The
    /// full walk (`tests/group_ceiling_is_named.rs`) needs ~590 real MLS adds
    /// and stays `#[ignore]`; the refusal itself is gated in
    /// `min-ratchet/tests/group.rs` (`add_member_within`). This arm holds the
    /// step between them: one refusal is one named event and one count.
    #[test]
    fn a_refused_invite_is_named_to_the_inviter_and_counted_once() {
        let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4);
        let metrics = Arc::new(Metrics::default());
        let tx = Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics)));
        let cap = min_lxmf::MAX_COMMIT_CARRIED_BYTES;
        let peer = [9u8; ADDRESS_LEN];

        report_invite_too_large(
            &tx,
            vec![7; 16],
            &peer,
            min_lxmf::GroupMetaTooLarge::Commit { len: 50_000, cap },
        );

        match events_rx.try_recv() {
            Ok(NodeEvent::GroupMemberInviteFailed {
                group_id,
                member_source_hash,
                reason,
            }) => {
                assert_eq!(group_id, vec![7; 16]);
                assert_eq!(member_source_hash, peer);
                assert_eq!(reason, format!("commit too large: 50000 B > {cap} B cap"));
            }
            other => panic!("expected GroupMemberInviteFailed, got {other:?}"),
        }
        assert!(events_rx.try_recv().is_err(), "one refusal, one event");
        assert_eq!(
            metrics.group_meta_refused_over_cap.load(Ordering::Relaxed),
            1
        );
    }
}
