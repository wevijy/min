// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-ALL-LEGS`: the node half of the client legs' boundary
//! (design `LINK-PQ-UPGRADE`). The rules and the held actions are
//! [`crate::client_channel`]; this module is what needs a transport, a clock
//! and the rest of the loop's state:
//!
//! - [`open`] — raise the Link on the client leg (`PqLeg::Client`: to the
//!   storage node's `lxmf.propagation`, from this node's `lxmf.delivery`,
//!   without a claim; a PN's delivery rides `PqLeg::Delivery`, to the
//!   recipient's `lxmf.delivery`, §16.4) and hold the leg's action until the
//!   upgrade proves the responder;
//! - [`on_upgraded`] — the deferred action of §5.3 item 1, run over the key
//!   the switch installed and never before it;
//! - [`note_failure`] — fail-closed: the attempt ended without a session, so
//!   the action is dropped and the caller is told in its own terms.
//!
//! The chat's Link is one of these legs too (§16.5 D5, `PqLeg::Delivery`),
//! but it is raised by `initiate_ratchet_link` and not by [`open`]: its LR
//! is the classical ratchet one, with its own retransmit and restore marker,
//! and only its LP hands it to the upgrade. From there on it is held and run
//! here like the rest.
//!
//! **No `LINKIDENTIFY` on these legs.** The classical legs named themselves
//! with one because it was the only proof of the mailbox they were asking
//! for; here the identity is what M3 proved, and the switch writes it into
//! the registry (`LinkRegistry::upgrade`), which is the same field
//! `authorize_sync_dest` and `for_uploader` read. Sending one as well would
//! be a second, weaker claim about the same address.

use super::*;
use crate::client_channel::{ClientLeg, DeliveryRetry, RatchetResume};
use crate::link::pq::LinkPqFailure;

/// Starts of a deferred body's Resource, mirroring the upgrade's own retry: a
/// start fails only on a resource-hash collision, which fresh randomness
/// resolves (`ResourceLinkState::start_send`).
const CLIENT_SEND_ATTEMPTS: usize = 3;

/// Raise a post-quantum Link to `node_dest` and hold `leg` for it.
///
/// `facts` is read by the caller because the store to read it from is the
/// caller's (see [`super::pq_upgrade::responder_facts`]). `true` when an
/// attempt is in flight; on `false` nothing was sent and the refusal has
/// already been named and counted.
#[allow(clippy::too_many_arguments)]
pub(super) async fn open<T: Transport>(
    node_dest: [u8; ADDRESS_LEN],
    leg: ClientLeg,
    facts: Result<super::pq_upgrade::ResponderFacts, LinkPqFailure>,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Result<[u8; min_packet::LINK_ID_LEN], LinkPqFailure> {
    let name = leg.name();
    // TASK-594: a sync that shows no name rides no Link this node raised
    // under its own, and is raised under an identity made for it alone.
    // TASK-617: so does an upload that pays with a stamp.
    let mask = leg.unnamed().then(|| Arc::new(PrivateIdentity::generate()));
    let idle = match mask {
        Some(_) => None,
        None => idle_link(&node_dest, state),
    };
    if let Some(link_id) = idle {
        state.client_legs.hold_ready(link_id, leg);
        if let Some(sink) = events_tx {
            sink.note_client_link_reused();
        }
        info!(
            node = %hex::encode(node_dest),
            link_id = %hex::encode(link_id),
            leg = name,
            "TASK-349: client leg rides the Link already raised to its node"
        );
        return Ok(link_id);
    }
    match super::pq_upgrade::open_pq_link(
        node_dest,
        leg.pq_leg(),
        leg.via(),
        facts,
        clock,
        my_lxmf_dest,
        // Both legs sign as this node's `lxmf.delivery` and make no
        // claim, so this node's `lxmf.propagation` — the peer leg's half —
        // is deliberately not threaded here: nothing on a client leg could
        // read it, and a caller that has none (the announce arm) should not
        // have to invent one.
        &None,
        mask.clone(),
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            state.client_legs.hold(link_id, leg);
            // Nor does a later leg ride it: that leg would speak for this
            // node on a Link that does not name it.
            if mask.is_none() {
                state.client_legs.note_raised(node_dest, link_id);
            }
            info!(
                node = %hex::encode(node_dest),
                link_id = %hex::encode(link_id),
                leg = name,
                "LINK-PQ-ALL-LEGS: client leg waits for its upgrade"
            );
            Ok(link_id)
        }
        Err(reason) => {
            info!(
                node = %hex::encode(node_dest),
                ?reason,
                leg = name,
                "LINK-PQ-ALL-LEGS: no session — the leg does not leave this node"
            );
            Err(reason)
        }
    }
}

/// TASK-349: the Link this node raised to `dest`, if it is upgraded, alive
/// and carries nothing now. A leg rides such a Link rather than paying for a
/// Link and an upgrade of its own (≈15 KB). Only an idle Link: each leg's
/// state is keyed by its Link, one of a kind per Link.
fn idle_link(
    dest: &[u8; ADDRESS_LEN],
    state: &mut NodeLoopState,
) -> Option<[u8; min_packet::LINK_ID_LEN]> {
    use crate::link::state::{LinkRole, LinkSecurity, LinkState};
    let link_id = state.client_legs.raised_to(dest)?;
    let session = state.link_registry.get(&link_id);
    let live = session.is_some_and(|s| {
        s.role == LinkRole::Initiator
            && s.state == LinkState::Active
            && matches!(s.pq.security, LinkSecurity::Upgraded(_))
    });
    if !live {
        // Gone, or not upgraded yet: then a leg already waits on it.
        if session.is_none() && !state.client_legs.is_waiting(&link_id) {
            state.client_legs.forget_raised(dest);
        }
        return None;
    }
    // TASK-869: the peer has raised a Link in this one's stead.
    if state.link_registry.is_superseded(&link_id) {
        state.client_legs.forget_raised(dest);
        return None;
    }
    let busy = state.client_legs.is_waiting(&link_id)
        || state.propagation.sync_links.contains_key(&link_id)
        || state.resources.tracked_uploads.contains_key(&link_id)
        || state
            .resources
            .resource_links
            .get(&link_id)
            .is_some_and(|ctx| ctx.has_pending_transfers())
        || state.file_pulls.carries(&link_id)
        || state.file_uploads.carries(&link_id)
        || state.bundles.bundle_pulls.contains_key(&link_id);
    (!busy).then_some(link_id)
}

/// TASK-349: run the legs held on Links already upgraded. Called at the
/// start of each loop turn, so the caller that held a leg has noted its own
/// state for the Link before the leg acts on it.
pub(super) async fn run_ready<T: Transport>(
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for link_id in state.client_legs.take_ready() {
        on_upgraded(link_id, clock, transport, events_tx, state).await;
    }
}

/// The upgrade of `link_id` succeeded: its leg's action runs now, over the
/// key the switch installed (§5.3 item 1).
pub(super) async fn on_upgraded<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(leg) = state.client_legs.take(&link_id) else {
        return;
    };
    match leg {
        ClientLeg::Sync {
            my_dest,
            node,
            response_wait,
            unnamed,
        } => {
            start_sync(
                link_id,
                my_dest,
                node,
                unnamed,
                response_wait,
                clock,
                transport,
                events_tx,
                state,
            )
            .await
        }
        ClientLeg::Upload {
            envelope,
            send_id,
            outbox_id,
            ..
        } => {
            send_upload(
                link_id, envelope, send_id, outbox_id, transport, events_tx, state,
            )
            .await
        }
        ClientLeg::Deliver {
            envelope,
            transient_id,
            dest_hash,
        } => {
            // §16.4 D4: the recipient took an upgrade, so whatever paused it
            // is over.
            state.delivery.delivery_retry.remove(&dest_hash);
            send_delivery(link_id, envelope, transient_id, dest_hash, transport, state).await
        }
        ClientLeg::Carry {
            dest, envelopes, ..
        } => send_carry(link_id, dest, envelopes, transport, events_tx, state).await,
        ClientLeg::Ratchet { peer_dest, restore } => {
            // TASK-349: the chat's Link goes to the peer's `lxmf.delivery`,
            // where a file pull from that peer goes too.
            state.client_legs.note_raised(peer_dest, link_id);
            start_chat(
                link_id, peer_dest, restore, clock, transport, events_tx, state,
            )
            .await
        }
        ClientLeg::BundlePull { member, peers } => {
            super::bundle_relay::ask_member(link_id, member, peers, transport, events_tx, state)
                .await
        }
        ClientLeg::FilePull { .. } => {
            super::file_pull::ask_next(link_id, clock, transport, state).await
        }
        ClientLeg::FilePut { .. } => super::file_put::ask(link_id, clock, transport, state).await,
    }
}

/// This node's own attempt on `link_id` ended without a session. Fail-closed:
/// the action does not run, and the caller learns of it in its own terms —
/// a sync round that failed, an upload attempt that did not happen.
///
/// The upgrade's reason is passed through rather than reworded: `PeerUnknown`
/// and `ResponderAddrMismatch` are exactly the two answers
/// `PROP-NODE-KEY-TOFU` asks for, and a message of our own here would hide
/// which of them it was.
pub(super) fn note_failure(
    link_id: [u8; min_packet::LINK_ID_LEN],
    reason: LinkPqFailure,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(leg) = state.client_legs.take(&link_id) else {
        return;
    };
    match leg {
        ClientLeg::Sync { .. } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                "LINK-PQ-ALL-LEGS: sync leg closed without a post-quantum session"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Failed {
                        reason: format!("PQ upgrade did not happen: {reason:?}"),
                    },
                },
            );
        }
        ClientLeg::Upload {
            send_id, outbox_id, ..
        } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                %send_id,
                "LINK-PQ-ALL-LEGS: upload leg closed without a post-quantum session"
            );
            // `PKT-F9`: the attempt dies, the queue row does not — the next
            // tick tries again, and the envelope has not left this node.
            fail_upload_attempt(
                &state.store,
                events_tx,
                outbox_id,
                send_id,
                SendFailReason::NodeUnreachable,
            );
        }
        ClientLeg::Deliver {
            transient_id,
            dest_hash,
            ..
        } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                dest = %hex::encode(dest_hash),
                tid = %hex::encode(&transient_id),
                "LINK-PQ-DELIVERY-LEGS: delivery leg closed without a post-quantum session (envelope retained)"
            );
            // §16.4 D4: without a pause the backlog tick would raise a new
            // attempt as soon as this one freed its slot. The recipient goes
            // on the backlog so the tick comes back to it once the pause has
            // run out; a queue short enough to have left the backlog would
            // otherwise wait for the next announce.
            state
                .delivery
                .delivery_retry
                .entry(dest_hash)
                .and_modify(DeliveryRetry::fail)
                .or_insert_with(DeliveryRetry::after_first_failure);
            state.delivery.delivery_backlog.insert(dest_hash);
        }
        ClientLeg::Carry {
            dest, envelopes, ..
        } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                dest = %hex::encode(dest),
                envelopes = envelopes.len(),
                "TASK-170: carry leg to the storage node closed without a post-quantum session"
            );
            note_carry_lost(events_tx, envelopes.len());
        }
        ClientLeg::BundlePull { member, peers } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                member = %hex::encode(member),
                peers = peers.len(),
                "TASK-170: bundle-pull leg to a group member closed without a post-quantum session"
            );
            // The next member in the source order may be asked at once.
            for peer in &peers {
                state.bundles.bundle_relay.members.note_failed(peer);
            }
        }
        ClientLeg::FilePull {
            peer,
            file_id,
            from_holder,
            ..
        } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                peer = %hex::encode(peer),
                file_id = %hex::encode(file_id),
                from_holder,
                "TASK-333: file-pull leg closed without a post-quantum session"
            );
            // The row stays downloading; the tick tries again after a
            // pause that doubles while the sender's Links keep failing.
            super::file_pull::end_on_failed_link(&link_id, events_tx, state);
        }
        ClientLeg::FilePut { node, file_id, .. } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                node = %hex::encode(node),
                file_id = %hex::encode(file_id),
                "TASK-336: file-put leg closed without a post-quantum session"
            );
            // The row stays pending; the tick tries again after a pause.
            state
                .file_uploads
                .end(&link_id, Some(tokio::time::Instant::now()));
        }
        ClientLeg::Ratchet { peer_dest, restore } => {
            warn!(
                link_id = %hex::encode(link_id),
                ?reason,
                dest = %hex::encode(peer_dest),
                restore = restore.is_some(),
                "LINK-PQ-DELIVERY-LEGS: chat Link closed without a post-quantum session"
            );
            // The vanilla attempt's `PendingInitiator` was never bound to a
            // Link (that happens on `Upgraded`), so nothing else would free
            // it before its TTL, and the next send would find the handshake
            // «already in flight».
            if restore.is_none() {
                state.ratchet_registry.clear_orphaned_initiator(&peer_dest);
            }
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash: peer_dest,
                    reason: format!("PQ upgrade did not happen: {reason:?}"),
                },
            );
        }
    }
}

/// TASK-170 §3.1 after the upgrade: each carrying envelope rides the node's
/// Link as a Resource, the way an upload does.
async fn send_carry<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    dest: [u8; ADDRESS_LEN],
    envelopes: Vec<Vec<u8>>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let mut push = super::MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    for envelope in envelopes {
        let counter = if super::push_resource_on_link(
            transport,
            &mut push,
            link_id,
            dest,
            &envelope,
            "pair-carry-node",
        )
        .await
        {
            crate::pair::intake::PairCounter::CarrySentNode
        } else {
            crate::pair::intake::PairCounter::CarryLost
        };
        if let Some(sink) = events_tx {
            sink.note_pair(counter);
        }
    }
}

/// `lost` carrying envelopes went with a leg that never carried them.
pub(super) fn note_carry_lost(events_tx: &Option<EventSink>, lost: usize) {
    if let Some(sink) = events_tx {
        for _ in 0..lost {
            sink.note_pair(crate::pair::intake::PairCounter::CarryLost);
        }
    }
}

/// TASK-790: the session a restore resumes on the Link it raised. `rp` was
/// read from the store when the request was built; until the upgrade lands
/// the session may run on another Link (a crossing missed, a live Link a
/// relink replaces) and this node writes newer rows of it. Resuming `rp`
/// then rolled the session back, and every save after it was refused
/// (`mls-state rollback (stored 58, expected 28)`) for good.
///
/// A row newer than `rp` is this node's own later write of the session, the
/// same one the responder end resumes from (`resume_restored_session`), so
/// it is taken. A row older than `rp`, or none, leaves `rp` as before: the
/// store went back or was cleared since the request, and the first save
/// refuses it (TASK-177).
/// Nothing a peer sends reaches this choice.
fn newer_stored_session(
    store: &min_store::Store,
    peer_dest: &[u8; ADDRESS_LEN],
    rp: RatchetResume,
) -> RatchetResume {
    match store.mls_state_load(peer_dest) {
        Ok(Some(row)) if row.version > rp.version => {
            info!(
                dest = %hex::encode(peer_dest),
                taken = rp.version,
                stored = row.version,
                "TASK-790: the session moved on since the restore began — resuming the stored one"
            );
            RatchetResume {
                blob: row.blob,
                version: row.version,
            }
        }
        Ok(_) => rp,
        Err(e) => {
            warn!(error = %e, "TASK-790: mls_state unreadable at the resume — the request's snapshot");
            rp
        }
    }
}

/// §16.5 D5 after the upgrade: the chat Link carries its first ratchet frame
/// only now, under the key the switch installed — the resumed session of a
/// restore (§16.6 D6) or the vanilla `BUNDLE_REQUEST`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_chat<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    peer_dest: [u8; ADDRESS_LEN],
    restore: Option<RatchetResume>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(key) = state
        .link_registry
        .derived_key(&link_id)
        .map(Zeroizing::new)
    else {
        if restore.is_none() {
            state.ratchet_registry.clear_orphaned_initiator(&peer_dest);
        }
        emit(
            events_tx,
            NodeEvent::SecureSessionFailed {
                dest_hash: peer_dest,
                reason: "Link vanished right after upgrade".into(),
            },
        );
        return;
    };
    if let Some(rp) = restore {
        // TASK-753: of two crossing restore-Links, the session lives on the
        // lower one; the peer's is that one and already carries it.
        if let Some(theirs) = super::ratchet_link::crossed_restore_winner(
            state,
            &peer_dest,
            link_id,
            true,
            clock.now(),
        ) {
            if let Some(old) = state.delivery.relinked_from.remove(&peer_dest) {
                redrive_sent_on_replaced_link(&state.store, peer_dest, &old, clock.unix_ms_i64());
            }
            state.delivery.delivery_kick = true;
            info!(
                dest = %hex::encode(peer_dest),
                link_id = %hex::encode(link_id),
                kept = %hex::encode(theirs),
                "TASK-753: restore-Links crossed — the session stays on the lower one (theirs)"
            );
            return;
        }
        let rp = newer_stored_session(&state.store, &peer_dest, rp);
        // A-S1 S3c: the persisted session is bound to this fresh Link and no
        // BUNDLE is exchanged; R resumes on its own `Upgraded`, which comes
        // first — M4 is its answer to M3.
        match state
            .ratchet_registry
            .restore_established(peer_dest, &rp.blob, link_id, rp.version)
        {
            Ok(()) => {
                // PKT-F19: see Established on the initiator path.
                redrive_after_session_up(&state.store, peer_dest, clock.unix_ms_i64());
                state.delivery.node_letters.note_session_up(peer_dest);
                // TASK-712: the session a relink of ours took off a dead Link.
                if let Some(old) = state.delivery.relinked_from.remove(&peer_dest) {
                    redrive_sent_on_replaced_link(
                        &state.store,
                        peer_dest,
                        &old,
                        clock.unix_ms_i64(),
                    );
                }
                state.delivery.delivery_kick = true;
                emit(
                    events_tx,
                    NodeEvent::SecureSessionEstablished {
                        dest_hash: peer_dest,
                        role: crate::events::LinkRole::Initiator,
                    },
                );
                info!(
                    dest = %hex::encode(peer_dest),
                    link_id = %hex::encode(link_id),
                    "A-S1 S3c: Link upgraded → session resumed (initiator, no BUNDLE)"
                );
            }
            Err(e) => {
                warn!(error = %e, "ratchet restore_established (initiator) failed");
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash: peer_dest,
                        reason: format!("restore_established: {e}"),
                    },
                );
            }
        }
        return;
    }
    match state
        .ratchet_registry
        .on_link_established_as_initiator(peer_dest, link_id)
    {
        Ok(actions) => {
            for a in actions {
                if let RatchetAction::SendOnLink {
                    link_id: lid,
                    wrapper_flags,
                    plain,
                } = a
                {
                    // `RELAY-DOES-NOT-CHECK-MTU` (R): `send_ratchet_stage`
                    // picks raw or Resource itself.
                    send_ratchet_stage(
                        transport,
                        &mut state.resources.resource_links,
                        lid,
                        min_crypto::LINK_DIR_INITIATOR,
                        wrapper_flags,
                        &plain,
                        &key,
                    )
                    .await;
                }
            }
            info!(
                dest = %hex::encode(peer_dest),
                link_id = %hex::encode(link_id),
                "A-S4c2: Link upgraded → BUNDLE_REQUEST sent"
            );
        }
        Err(e) => {
            warn!(error = %e, "ratchet on_link_established failed");
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash: peer_dest,
                    reason: format!("on_link_established: {e}"),
                },
            );
        }
    }
}

/// `PKT-F10d` G1 after the upgrade: remember the round and ask for the list.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_sync<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    my_dest: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    unnamed: bool,
    response_wait: std::time::Duration,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.propagation.sync_links.insert(
        link_id,
        SyncLinkState {
            my_dest,
            awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
            awaiting_since: tokio::time::Instant::now(),
            response_wait,
            requested: HashSet::new(),
            list_rounds: 0,
            more_expected: false,
            last_request: None,
            // No `LINKIDENTIFY` was sent and none will be: on this leg the
            // node knows us from M3.
            identify_retried: true,
            walk: super::pending::MailboxWalk::new(
                node,
                super::pending::WalkStage::Addressed,
                state.rendezvous.own_mailboxes(),
            ),
        },
    );
    if unnamed {
        // TASK-594: the node knows a stranger on this Link. The queue under
        // this node's address is not asked — the question would name it —
        // and its own bundle is not pushed: the bundle is its name.
        info!(
            link_id = %hex::encode(link_id),
            "TASK-594: sync leg upgraded under a throwaway identity → mailboxes asked"
        );
        if let Some(sink) = events_tx {
            sink.note_unnamed_sync();
        }
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Requested,
            },
        );
        // Nor are the contacts whose bundles wait asked of the node here,
        // now or later (`bundle_relay.sync_link` stays unset): their
        // addresses would name this node's circle, the same set each visit.
        super::propagation::next_sync_stage(link_id, transport, events_tx, clock, state).await;
        return;
    }
    let req = crate::propagation::sync::SyncRequest::list(my_dest);
    if send_sync_request(link_id, &req, transport, clock, state).await {
        info!(
            link_id = %hex::encode(link_id),
            "LINK-PQ-ALL-LEGS: sync leg upgraded → mail list requested"
        );
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Requested,
            },
        );
        // TASK-827: the own bundle waits for the node's answer.
        state.bundles.bundle_relay.owe_push(link_id, node);
        state.bundles.bundle_relay.sync_link = Some(link_id);
        super::bundle_relay::ask_storage_node(
            tokio::time::Instant::now(),
            transport,
            events_tx,
            state,
        )
        .await;
    } else {
        state.propagation.sync_links.remove(&link_id);
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Failed {
                    reason: "Link vanished before the list request".into(),
                },
            },
        );
    }
}

/// TASK-170 §3.0: this node's own bundle onto its storage node over the sync
/// Link, unless the node holds its prekey already. TASK-827: only once the
/// node answered the list request yes (`advance_sync_response`), so a node
/// that refuses this client gets no bundle; and the node's proof of the
/// Resource is what is remembered, on disk, so a restart does not push it
/// again. The node gives no verdict beyond the proof; a push lost in transit
/// goes again at the next sync.
pub(super) async fn push_owed_bundle<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(node) = state.bundles.bundle_relay.take_owed(&link_id) else {
        return;
    };
    let held = state
        .store
        .own_bundle_pushed(&node)
        .inspect_err(|e| warn!(error = %e, "TASK-827: pushed mark unreadable — pushing"))
        .ok()
        .flatten()
        .map(|mark| mark.spk);
    let Some(own) = state.bundles.bundle_relay.push_for(held).cloned() else {
        return;
    };
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    let token = own.push_token(&node);
    for attempt in 0..CLIENT_SEND_ATTEMPTS {
        match rctx.start_send_watched(&own.wire, &random4(), &random4(), token) {
            Ok(adv) => {
                if let Some((ctx, payload)) = adv {
                    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                    transport.broadcast(pkt.to_bytes()).await;
                }
                state
                    .bundles
                    .bundle_relay
                    .note_pushed(node, token, own.spk());
                if let Some(sink) = events_tx {
                    sink.note_bundle_relay(crate::bundle_relay::RelayCounter::OwnPushed);
                }
                info!(
                    node = %hex::encode(node),
                    link_id = %hex::encode(link_id),
                    "TASK-170: own bundle pushed onto the storage node"
                );
                return;
            }
            Err(e) if attempt + 1 < CLIENT_SEND_ATTEMPTS => {
                warn!(error = %e, attempt, "TASK-170: bundle push start_send collision, retry")
            }
            Err(e) => warn!(error = %e, "TASK-170: bundle push start_send failed"),
        }
    }
}

/// TASK-827: the storage node proved the own bundle watched under `token`:
/// remember on disk that it holds this prekey. `false` for a token of
/// another send.
pub(super) fn on_own_bundle_proved(
    token: &[u8; crate::resource_session::WATCH_TOKEN_LEN],
    state: &mut NodeLoopState,
) -> bool {
    let Some((node, spk)) = state.bundles.bundle_relay.on_push_proved(token) else {
        return false;
    };
    let mark = min_store::bundle_cache::OwnBundlePushed {
        spk,
        epoch: state.bundles.bundle_relay.epoch_of(&node),
    };
    match state.store.own_bundle_pushed_set(&node, &mark) {
        Ok(()) => info!(
            node = %hex::encode(node),
            "TASK-827: the storage node proved the own bundle"
        ),
        Err(e) => warn!(error = %e, "TASK-827: pushed mark not written — next sync pushes again"),
    }
    true
}

/// TASK-827: the storage node of sync Link `link_id` told its numbering
/// epoch in its news. A node that lost its database numbers afresh under a
/// new epoch and holds no bundle of this client any more: against the
/// epoch the push was stored with, a new one voids the mark, and on a named
/// sync (the node already said yes on it) the push goes at once. A mark
/// stored before any epoch was heard takes this one.
pub(super) async fn on_node_epoch<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    epoch: [u8; min_store::propagation::MAILBOX_EPOCH_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(node) = state
        .propagation
        .sync_links
        .get(&link_id)
        .map(|s| s.walk.node)
    else {
        return;
    };
    state.bundles.bundle_relay.heard_epoch(node, epoch);
    let mark = match state.store.own_bundle_pushed(&node) {
        Ok(Some(mark)) => mark,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "TASK-827: pushed mark unreadable");
            return;
        }
    };
    match mark.epoch {
        Some(held) if held == epoch => {}
        None => {
            let mark = min_store::bundle_cache::OwnBundlePushed {
                epoch: Some(epoch),
                ..mark
            };
            if let Err(e) = state.store.own_bundle_pushed_set(&node, &mark) {
                warn!(error = %e, "TASK-827: epoch of the pushed mark not written");
            }
        }
        Some(_) => {
            info!(
                node = %hex::encode(node),
                "TASK-827: the storage node numbers afresh — its copy of the own bundle is gone"
            );
            if let Err(e) = state.store.own_bundle_pushed_forget(&node) {
                warn!(error = %e, "TASK-827: void pushed mark not forgotten");
            }
            // Only the named leg carries the bundle: on an unnamed one it
            // would name this client. That leg is `sync_link`.
            if state.bundles.bundle_relay.sync_link == Some(link_id) {
                state.bundles.bundle_relay.owe_push(link_id, node);
                state.bundles.bundle_relay.heard_epoch(node, epoch);
                push_owed_bundle(link_id, transport, events_tx, state).await;
            }
        }
    }
}

/// `P2-A.2` after the upgrade: the stored envelope goes to the recipient as
/// a Resource, and the row is deleted on its proof (delete-on-proof). The
/// context is the one the switch installed, as in [`send_upload`].
async fn send_delivery<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    envelope: Vec<u8>,
    transient_id: Vec<u8>,
    dest_hash: [u8; ADDRESS_LEN],
    transport: &T,
    state: &mut NodeLoopState,
) {
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        warn!(
            tid = %hex::encode(&transient_id),
            "LINK-PQ-DELIVERY-LEGS: Link gone after upgrade — envelope retained"
        );
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..CLIENT_SEND_ATTEMPTS {
        match rctx.start_send_delivery(&envelope, &random4(), &random4(), transient_id.clone()) {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            // The upgrade's own transfers are finished by now; exhaustiveness.
            Ok(None) => break,
            Err(e) if attempt + 1 < CLIENT_SEND_ATTEMPTS => {
                warn!(error = %e, attempt, "P2-A.2: delivery start_send collision, retry")
            }
            Err(e) => warn!(error = %e, "P2-A.2: delivery start_send failed"),
        }
    }
    match adv {
        Some((ctx, payload)) => {
            let pkt = DataPacket::new_for_link(link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
            info!(
                dest = %hex::encode(dest_hash),
                tid = %hex::encode(&transient_id),
                link_id = %hex::encode(link_id),
                "P2-A.2: delivery Link upgraded → Resource ADV sent (delete-on-proof)"
            );
        }
        None => warn!(
            tid = %hex::encode(&transient_id),
            "P2-A.2: delivery resource init failed — envelope retained"
        ),
    }
}

/// `P3-C.2` after the upgrade: the envelope goes as a tracked Resource.
///
/// The Resource context is the one the switch installed, taken from the
/// registry at the moment this runs (§5.3 item 1) — no copy of a key is made
/// before the upgrade, and `or_insert_with` only covers the case of a
/// context a finished transfer took with it.
async fn send_upload<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    envelope: Vec<u8>,
    send_id: String,
    outbox_id: i64,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        fail_upload_attempt(
            &state.store,
            events_tx,
            outbox_id,
            send_id,
            SendFailReason::ConnectionLost,
        );
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..CLIENT_SEND_ATTEMPTS {
        match rctx.start_send_tracked(
            &envelope,
            &random4(),
            &random4(),
            send_id.clone(),
            outbox_id,
        ) {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            // The upgrade's own transfers are finished by now, so the
            // serialize gate does not land here; the arm is exhaustiveness.
            Ok(None) => break,
            Err(e) if attempt + 1 < CLIENT_SEND_ATTEMPTS => {
                warn!(error = %e, attempt, "LINK-PQ-ALL-LEGS: upload start collision, retry")
            }
            Err(e) => warn!(error = %e, "LINK-PQ-ALL-LEGS: upload start failed"),
        }
    }
    match adv {
        Some((ctx, payload)) => {
            // `PKT-F10b-UPLOAD-REJECT-SILENT`: whose transfer this is, for
            // the application verdict that arrives after the Resource proof
            // has already dropped the binding. Only for the storage node —
            // that is the only responder entitled to refuse an upload.
            state.resources.tracked_uploads.insert(
                link_id,
                TrackedUpload {
                    send_id: send_id.clone(),
                    outbox_id,
                    // The ADV goes out on the line below: the node has no
                    // bytes yet.
                    bytes_delivered: false,
                    early_accepted: false,
                    delivered_at: None,
                },
            );
            let pkt = DataPacket::new_for_link(link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
            info!(
                %send_id,
                link_id = %hex::encode(link_id),
                bytes = envelope.len(),
                "LINK-PQ-ALL-LEGS: upload leg upgraded → Resource ADV sent"
            );
        }
        None => fail_upload_attempt(
            &state.store,
            events_tx,
            outbox_id,
            send_id,
            SendFailReason::TransferNotStarted,
        ),
    }
}
