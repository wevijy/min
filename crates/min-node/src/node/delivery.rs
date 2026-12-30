// SPDX-License-Identifier: Apache-2.0
//! Delivery: queued resends, delivery receipts and the acks the node owes.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// MSGR-DELIVERY: everything needed to resend a saved frame. Assembled synchronously
/// (references to `Store`/`RatchetRegistry` are not `Sync`, and they cannot be held
/// across `.await`), then sent into the broadcast.
pub(super) struct QueuedResend {
    pub(super) frame: Vec<u8>,
    pub(super) flags: u8,
    pub(super) link_id: [u8; 16],
    pub(super) link_key: Zeroizing<[u8; 64]>,
    pub(super) my_dir: u8,
}

/// MSGR-DELIVERY (SIM-FIND-8): how many queue rows we process in one tick. A limit
/// against a long blocking batch at start after a long offline period (each row is an
/// MLS encrypt or a broadcast); the unprocessed ones wait for the next tick, their
/// deadline is already in the past, and the order is kept by
/// `next_attempt_at_ms, id`.
pub(super) const DELIVERY_TICK_BATCH: usize = 32;

/// MSGR-DELIVERY (SIM-FIND-8): the reliable 1-1 delivery tick.
///
/// It takes the `in_flight` rows that have not received an ACK by their deadline and
/// decides the fate of each:
/// 1. the queue TTL has expired → `dead` + an honest `Failed` (in the UI "not delivered");
/// 2. there is no session with the peer (he is offline) → defer with backoff and name
///    the peer in the returned list: the caller raises the session (`PKT-F19`);
/// 3. there is a session and a saved frame → resend the frame and defer the deadline.
///
/// The saved MLS ciphertext itself is resent, not a fresh encryption: the body lies in
/// a sealed column and is unavailable with the DEK locked, while "Resend in the
/// background" must work with the app minimised. The Link wrapper is rebuilt on the
/// CURRENT Link, since the old one died together with the peer's departure.
///
/// TASK-900: [`ResourceLinkContext::drop_unanswered_outgoing`] on `link_id`,
/// a Link that lost its neighbour and whose session is about to leave it.
pub(super) fn drop_unanswered_on(
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: &[u8; min_packet::LINK_ID_LEN],
) {
    let dropped = resource_links
        .get_mut(link_id)
        .map_or(0, |rctx| rctx.drop_unanswered_outgoing());
    if dropped > 0 {
        info!(
            link_id = %hex::encode(link_id),
            dropped,
            "TASK-900: transfers nobody answered dropped, their Link lost its neighbour",
        );
    }
}

/// `PKT-F19`: the third element of the result is the peers that have a row past its
/// deadline and NO session. Before this the tick could only resend over an existing
/// session or defer, and there was no one to raise a session again: the only trigger
/// for a repeated establish was the addressee's incoming announce, and that silently
/// vanished if it ran into a dead `Pending*` not yet collected by the gc tick (the
/// window between the expiry of `RATCHET_PENDING_TTL` and the nearest
/// `PATH_RETRY_TICK_MS` tick). The next chance then had to be awaited for a whole
/// `self_announce_interval_secs` (240 s by default), or it never came.
#[allow(clippy::too_many_arguments)]
pub(super) async fn delivery_tick<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    background_resend: bool,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    propagation_cfg: &crate::config::PropagationConfig,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry, Vec<[u8; ADDRESS_LEN]>) {
    let mut needs_establish: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let now_ms = clock.unix_ms_i64();
    // TASK-800: an upload whose verdict was lost is due again before the
    // rows are read.
    expire_upload_verdict_waits(
        &store,
        &mut state.resources.tracked_uploads,
        clock.now(),
        now_ms,
    );
    let due = match store.outbox_due_unacked(now_ms, DELIVERY_TICK_BATCH) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: fetch of unconfirmed rows failed");
            return (store, registry, needs_establish);
        }
    };
    if due.is_empty() {
        return (store, registry, needs_establish);
    }
    // The app is minimised (DEK locked) and the user has switched off background
    // resend: the tick stays completely silent. The TTL expiry waits too: marking
    // "not delivered" without making a last attempt would be a lie in favour of pessimism.
    if store.is_locked() && !background_resend {
        return (store, registry, needs_establish);
    }
    for row in due {
        // The `state` borrows are not lifted into local variables at all here: the offline
        // leg (`LINK-PQ-ALL-LEGS`) takes `&mut state` as a whole, and a borrow taken above
        // and used below along the same path would, under NLL, count as live across this
        // call. Each field is read where it is needed.
        if delivery.queue_expired(row.created_at_ms, now_ms) {
            if let Err(e) = store.outbox_mark_dead(row.id, SendFailReason::Expired.code()) {
                warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: mark_dead failed");
                continue;
            }
            info!(
                outbox_id = row.id,
                peer = %hex::encode(row.dest_hash),
                attempts = row.attempts,
                "MSGR-DELIVERY: queue term expired — not delivered",
            );
            if let Some(send_id) = row.send_id.clone() {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: SendFailReason::Expired,
                        },
                    },
                );
            }
            continue;
        }

        // TASK-170 §7.1: a post's row is sent and resent by the pair funnel
        // and the proof registry; this tick only ages it. A session retry or
        // the offline leg would send it as a 1-1 body and lose its channel
        // (TASK-188), and a session to B is not what the post waits for.
        if row.payload_kind == min_store::outbox::PayloadKind::SignedLxmf {
            // TASK-417: a request to delete a message goes where the message
            // went: unproven after the same number of attempts, onto the
            // storage node, so an offline peer takes both from it. TASK-432:
            // so does an edit.
            let follows_message = row.send_id.as_deref().is_some_and(|id| {
                min_store::erase::is_delete_request(id) || min_store::is_edit_request(id)
            });
            if follows_message
                && row.attempts >= delivery.offline_handoff_after_attempts
                && !offline_upload_in_flight(state, row.id)
                && !store.is_locked()
            {
                hand_off_signed_row(
                    &row,
                    clock,
                    my_lxmf_dest,
                    &mut store,
                    transport,
                    events_tx,
                    state,
                    propagation_cfg,
                )
                .await;
            }
            let next_at = now_ms.saturating_add(delivery_backoff_ms(
                row.attempts,
                &mut state.delivery.backoff_rng,
            ));
            if let Err(e) = store.outbox_reschedule_unacked(row.id, next_at) {
                warn!(error = %e, outbox_id = row.id, "TASK-170: post reschedule failed");
            }
            continue;
        }

        // TASK-371: the row outlived its ACK window on a session the peer has
        // never confirmed. A responder that lost its handshake to a cut proves
        // our late WELCOME and discards it, then refuses every frame of this
        // session as an unknown link; nothing heals that while the peer has
        // nothing to send. Dropping the session lets the branch below ask for a
        // new establish, at the row's backoff. A peer that does hold the
        // session takes the new BUNDLE as a rotate.
        let ack_window = Duration::from_millis(delivery.unacked_deadline_ms.max(0) as u64);
        if registry.welcome_unconfirmed_past(&row.dest_hash, ack_window) {
            registry.remove(&row.dest_hash);
            info!(
                outbox_id = row.id,
                peer = %hex::encode(row.dest_hash),
                "TASK-371: session never confirmed by the peer — dropped for a new handshake",
            );
        }

        // TASK-889: read before the sends below, which may be the row's first
        // in this process and open a wait of their own.
        let early_retry_of =
            state
                .delivery
                .ack_waits
                .take_early(row.id, tokio::time::Instant::now(), now_ms);
        // TASK-914: the interface the message went into may be gone, and the
        // transport says so only after ~20 s (AutoInterface). With the contact
        // shown over another one too, the early retry goes to every neighbour,
        // as a keepalive probe does, and the answer binds the Link again.
        if early_retry_of.is_some() {
            if let Some(link_id) = registry.established_link_id(&row.dest_hash) {
                let routes = state.link_registry.routes();
                if routes
                    .get(&link_id)
                    .is_some_and(|on| state.nearby.shows_beside(&row.dest_hash, &on))
                {
                    routes.loosen(&link_id);
                }
            }
        }

        // TASK-374: the bubble's verdict for this row, surfaced after the
        // sends below so that a retry's `Sending` does not take it back. An
        // old enough row reads "waiting" whatever the legs do; a refused
        // hand-off says it earlier.
        let mut waiting = delivery.reads_waiting(row.created_at_ms, now_ms);

        // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: no ACK came within the allotted number
        // of repeats ⇒ we also hand the message to the offline leg.
        //
        // This branch stands BEFORE the repeat via the session on purpose: for a peer with
        // whom a session already existed, the direct path looks working for as long as you
        // like: `is_established` holds until the Link's teardown, which comes only after
        // `STALE_TIME + STALE_GRACE` = 725 s of silence. The only clue that "he is not
        // there" is silence, and there can be no other trigger here.
        //
        // Further along the loop the message goes out by a direct repeat all the same: two
        // paths do not exclude each other, they back each other up. That is exactly why
        // the dedup on the recipient's side (`inbox_insert_full` by `msg_hash`) is not an
        // ornament to this change, but its precondition.
        //
        // `is_locked` in the condition is not caution but necessity: the body lies in a
        // sealed column, and there is nothing to seal the envelope with while the DEK is
        // locked. Without this check every tick would make a doomed `outbox_get` and
        // write a warning. The message is not lost meanwhile: it goes out by a direct
        // repeat of the saved frame, and the column gets it after unlock.
        // `PKT-F21`: the re-encrypt below must not start a second transfer on top of a
        // Resource that is going; see [`offline_upload_in_flight`] for the measurement.
        // TASK-900: a transfer on a Link whose neighbour left holds nothing
        // back unless the peer has asked for a part of it.
        let lost_link = registry
            .established_link_id(&row.dest_hash)
            .filter(|link_id| state.link_registry.lost_its_neighbour(link_id));
        if let Some(link_id) = lost_link {
            drop_unanswered_on(&mut state.resources.resource_links, &link_id);
        }
        let resource_in_flight = state
            .resources
            .resource_links
            .values()
            .any(|rctx| rctx.has_outgoing_for_outbox(row.id));
        let upload_in_flight = offline_upload_in_flight(state, row.id);
        if row.attempts >= delivery.offline_handoff_after_attempts
            && !upload_in_flight
            && !store.is_locked()
        {
            // Read everything before `.await` (Store is not `Sync`); both functions return
            // owned data.
            let target = offline_target(
                row.dest_hash,
                &state.paths.path_table,
                &store,
                propagation_cfg,
                events_tx,
                clock.unix_secs(),
                state.rendezvous.mailbox_to(&row.dest_hash).is_some(),
            );
            if let Err(why) = &target {
                // `BUNDLE-B-LAZY-PULL`: the same discriminator as on the establish timeout.
                // `debug!`, not `info!`: we land here on EVERY delivery tick while the row is
                // alive.
                tracing::debug!(
                    outbox_id = row.id,
                    peer = %hex::encode(row.dest_hash),
                    reason = why.as_str(),
                    "hand-off to the propagation node not assembled — row stays queued",
                );
                waiting = true;
            } else if !waiting {
                // The reverse transition is the only one that must clear the mark in place:
                // the hand-off now assembles, the row stays non-terminal, and a left-over mark
                // would go on saying "waiting for the addressee" about a letter that has
                // already gone. The other exits are terminal: the read by the pair
                // (status + mark) screens them out. A row past the waiting age keeps it.
                if let Err(e) = store.outbox_clear_waiting_peer(row.id) {
                    warn!(outbox_id = row.id, error = %e,
                        "OFFLINE-WAIT: wait mark not cleared — the bubble will stay stuck waiting");
                }
            }
            let handoff = target.ok().zip(load_queued_message(&store, row.id));
            if let Some((target, msg)) = handoff {
                let pushed = try_pq_offline_propagation(
                    msg.offline_body(),
                    row.dest_hash,
                    target.node_hash,
                    &target.recipient_prekey,
                    clock,
                    me,
                    my_lxmf_dest,
                    &mut store,
                    transport,
                    events_tx,
                    state,
                    propagation_cfg,
                    target.node_stamp_cost,
                )
                .await;
                if pushed {
                    info!(
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        attempts = row.attempts,
                        "PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: silence ⇒ envelope to the \
                            propagation node",
                    );
                }
            }
        }

        // TASK-643: the row was sent on a Link whose neighbour left, and no
        // answer came. A Link to the neighbour itself has no transit at any
        // relay, so with that neighbour gone every frame on it is dropped,
        // and the keepalive finds that out only in minutes (up to 725 s on a
        // Link raised at BLE's RTT). The session is unbound as at a Link's
        // teardown, and the branch below asks for a restore-Link, which goes
        // by whatever path there is now. Asked here and not when the
        // neighbour leaves (TASK-654): a passer-by costs no air unless there
        // is something to say to them.
        if row.has_retry_frame && !resource_in_flight {
            if let Some(link_id) = lost_link {
                info!(
                    outbox_id = row.id,
                    peer = %hex::encode(row.dest_hash),
                    link_id = %hex::encode(link_id),
                    "TASK-643: no answer on a Link whose neighbour left — session raised again",
                );
                ratchet_link::note_ratchet_link_closed(&mut registry, &link_id, events_tx);
                state.delivery.relinked_from.insert(row.dest_hash, link_id);
            }
        }
        // A repeat RE-ENCRYPTS rather than resending the saved frame, when the key is
        // available. The reason is not convenience: a saved ciphertext occupies a fixed
        // ratchet generation, and while the message sits in the queue, new messages go to
        // the same addressee and the receiver advances its state forward. The old
        // generation falls outside the tolerable out-of-sync window
        // (`out_of_order_tolerance`) and is rejected: in measurements, 282 frame resends
        // gave ~6 deliveries. A fresh encryption always lands at the head of the ratchet.
        // The frame remains the fallback path for a locked key: there is nothing to
        // re-encrypt with there.
        //
        // `PKT-F20`: but not on top of a transfer already going. Re-encrypting makes sense
        // when the previous attempt has ended; while a Resource is pulling parts, a second
        // copy does not speed up delivery, it shares the same air with the first, and both
        // slow down. The row is NOT touched here: it stays `in_flight`, and as soon as the
        // transfer completes or fails, this same tick will process it in the usual order.
        let can_reencrypt =
            !store.is_locked() && registry.is_established(&row.dest_hash) && !resource_in_flight;
        // TASK-837: set when this tick made the row's first frame on its
        // session; see the reschedule at the bottom.
        let mut first_frame_on_session = false;
        if can_reencrypt {
            let (st, reg) = reencrypt_and_send_queued(
                clock, delivery, row.id, me, store, registry, transport, events_tx, state,
            )
            .await;
            store = st;
            registry = reg;
            // A new session clears the row's frame (`outbox_clear_retry_frames`
            // on `Established`), and a row queued before any session never
            // had one: a frame stored by this send is the row's first under
            // its session, and the send opened its ACK window (TASK-350).
            first_frame_on_session =
                !row.has_retry_frame && matches!(store.outbox_retry_frame(row.id), Ok(Some(_)));
            // Here stood a `continue`, and it carried the row PAST the reschedule at the
            // bottom (`f1e1932`, SIM-FIND-8). The consequence is not cosmetic: the only place
            // that moves `next_attempt_at_ms` and `attempts` of an `in_flight` row is
            // `outbox_reschedule_unacked`, so a row on the re-encryption path stayed
            // "overdue" forever: EVERY delivery tick (10 s) took it and each time spun the
            // ratchet on a send into nowhere, while `attempts` did not grow at all. The
            // backoff "30 s → 1 h" described in the same comment never applied to this
            // path, not even once. The intent was written in the code ("We defer in any
            // case: both after resending and when there is nothing to resend with"), and
            // the `continue` contradicted it.
        } else {
            // All reads of state happen before `.await`: `&Store`/`&RatchetRegistry` are not
            // `Sync`, and holding a reference across an await would make the future of the
            // node loop !`Send` (it goes into `tokio::spawn`).
            let resend: Option<QueuedResend> = if row.has_retry_frame {
                registry
                    .established_link_id(&row.dest_hash)
                    .and_then(|link_id| {
                        let (frame, flags) = match store.outbox_retry_frame(row.id) {
                            Ok(found) => found?,
                            // TASK-303: no resend this tick, but not silently.
                            Err(e) => {
                                warn!(error = %e, outbox_id = row.id, "retry frame unreadable");
                                return None;
                            }
                        };
                        let key = state.link_registry.derived_key(&link_id)?;
                        let dir = state.link_registry.get(&link_id).map(|s| s.role.tx_dir())?;
                        Some(QueuedResend {
                            frame,
                            flags,
                            link_id,
                            link_key: key,
                            my_dir: dir,
                        })
                    })
            } else {
                None
            };
            // `PKT-F21`: a repeat must choose its transport by the same rules as the first
            // send. The saved frame is the MLS ciphertext of the WHOLE body, and for a long
            // body the first attempt has already sent it into a Resource
            // (`PKT-F12-mtu-policy`). Here this fork did not exist, so before the fix the
            // repeat sent the same hundreds of kilobytes as ONE Link packet.
            //
            // The measurement that revealed this (`attachment_e2e`, 200 KB, the `PKT-F20` gate
            // in its "transfer exists" variant): a 200 358 B frame against a budget of 475
            // went into `broadcast`, and after 4 ms BOTH loopback TCP connections broke,
            // together with the in-flight Resource transfer that this very gate was
            // protecting. From outside this looked like "the first transfer stalled at
            // zero" (filed as `PKT-F21`), but in fact the repeat from this branch was
            // killing it.
            //
            // The refusal here loses nothing: the row stays in the queue, and
            // `reencrypt_and_send_queued` takes it as soon as the Resource leg frees up (or
            // the DEK is unlocked). Having nothing to resend is not the same as "not
            // delivered": the verdict is still passed by the TTL.
            if let Some(r) = resend {
                match crate::sender::build_ratchet_datapacket_checked(
                    &r.frame,
                    &r.link_id,
                    r.my_dir,
                    r.flags,
                    &r.link_key,
                ) {
                    Ok(wire) => {
                        transport.broadcast(wire).await;
                        debug!(
                            outbox_id = row.id,
                            peer = %hex::encode(row.dest_hash),
                            attempts = row.attempts,
                            "MSGR-DELIVERY: send retry",
                        );
                    }
                    Err(e) => debug!(
                        error = %e,
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        "PKT-F21: saved frame belongs to the Resource path — single-packet retry \
                            cancelled",
                    ),
                }
            } else if !registry.is_established(&row.dest_hash)
                && !needs_establish.contains(&row.dest_hash)
            {
                // PKT-F19: the row has reached its deadline and there is no session: this is
                // itself the request for a new establish. The row's backoff (`attempts`)
                // already limits the frequency, so "the peer offline for a week" does not
                // produce an LR storm: 30 s → 60 s → 120 s … up to an hour.
                needs_establish.push(row.dest_hash);
            }
        }
        if waiting {
            surface_waiting_for_peer(&store, &row, clock, events_tx);
        }
        // TASK-837: the send the row waited for is not a retry. While there
        // was no session, every due tick counted an attempt and the row
        // climbed the ladder; deferring its first frame under the session by
        // that rung made one loss right after the session came up cost the
        // rung (graph 24, scene 290: lost at 103 s, retried at 220 s). The
        // ACK window the send opened stands, `attempts` with it, so the frame
        // is retried as a fresh one would be, and from then on by the ladder.
        if first_frame_on_session {
            debug!(
                outbox_id = row.id,
                peer = %hex::encode(row.dest_hash),
                attempts = row.attempts,
                "TASK-837: first frame on the session — its ACK window stands",
            );
            continue;
        }
        // TASK-889: the early retry is on top of the schedule, not a step of it.
        if let Some(deadline) = early_retry_of {
            if let Err(e) = store.outbox_restart_ack_window(row.id, deadline) {
                warn!(error = %e, outbox_id = row.id, "TASK-889: ACK window not put back");
            }
            continue;
        }
        // Defer in any case: both after resending (we wait for an ACK) and when there is
        // nothing to resend with (the peer is offline, or the frame was reset by a re-key).
        // The backoff grows by `attempts`, so "the peer offline for a week" does not turn
        // into continuous radio noise.
        let next_at = now_ms.saturating_add(delivery_backoff_ms(
            row.attempts,
            &mut state.delivery.backoff_rng,
        ));
        if let Err(e) = store.outbox_reschedule_unacked(row.id, next_at) {
            warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: reschedule failed");
        }
    }
    (store, registry, needs_establish)
}

/// What the bubble of a waiting row says, live and after a restart: the
/// `WaitingForPeer` event and the durable mark `history` reads. Called last
/// for the row in [`delivery_tick`], after any resend, so a retry's `Sending`
/// does not take the status back (TASK-374).
fn surface_waiting_for_peer(
    store: &min_store::Store,
    row: &min_store::outbox::UnackedRow,
    clock: Clock,
    events_tx: &Option<EventSink>,
) {
    // `PREKEY-NO-USER-SURFACE`: before this event the state "the letter is
    // waiting for the addressee" lived only in `debug!` and in the counter, and
    // the last event remained `Queued`, issued when it was enqueued.
    //
    // Emitted on EVERY due tick of a waiting row, not once: events are
    // transient, and the chat history is rebuilt by the UI from the DB, where a waiting row is
    // indistinguishable from a sending one (both `in_flight`). A repeat is what
    // repairs the bubble after an app restart, and its cost is small: a row is
    // due once per backoff step or redrive, not once per tick.
    if let Some(send_id) = row.send_id.clone() {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::WaitingForPeer,
            },
        );
    }
    // `OFFLINE-WAIT-NOT-DURABLE`: and the same, into the DB.
    //
    // The repeat of the event above repairs the bubble while the process is alive;
    // a restart does not survive it, because there is nothing to survive: the UI
    // rebuilds history from rows, and there a waiting row is indistinguishable from
    // a sending one (both `in_flight`). Between the restart and the next attempt
    // there is the remainder of the backoff, up to 3600 s for a row that has been
    // lying there, and all that time the bubble shows "sending".
    //
    // The mark is idempotent: we land here on EVERY due tick of a waiting row,
    // and "waiting since" must remain the moment of the FIRST one.
    if let Err(e) = store.outbox_mark_waiting_peer(row.id, clock.unix_ms_i64()) {
        warn!(outbox_id = row.id, error = %e,
            "OFFLINE-WAIT: wait mark not written — the bubble will lie after restart");
    }
}

/// MSGR-DELIVERY (SIM-FIND-8): rebuild the message from the queue row afresh and send
/// it over the current session.
///
/// Needed where the saved ciphertext cannot be resent: the message was queued before a
/// session appeared, or the frame was reset by a re-key. It requires an unlocked device
/// DEK: the body lies in sealed columns.
///
/// The wire is assembled with the ORIGINAL `lxmf_timestamp_f64`, so the repeated
/// assembly is byte-identical to the first (Ed25519 is deterministic): the `msg_hash`
/// will match the old one, and an ACK for either attempt will close the row.
///
/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: the promise above has a second
/// premise, and before this it was false: the queue carries ONE pair of columns per
/// file, but the attachment list was accepted at any length, so rebuilding a message
/// with 2 or more files gave a different wire and a different `msg_hash`. The premise
/// is kept by a gate at the entry (`SECURE_MULTI_FILE_UNSUPPORTED`), not by this function:
/// the hash divergence was measured in
/// `crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn reencrypt_and_send_queued<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    outbox_id: i64,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let Some(msg) = load_queued_message(&store, outbox_id) else {
        return (store, registry);
    };
    handle_send_secure(
        clock,
        SendRequest {
            send_id: msg.send_id,
            recipient_hash: msg.dest_hash,
            title: msg.title,
            content: msg.content,
            ttl_secs: msg.ttl_secs,
            reply_to: msg.reply_to,
            reply_quote: msg.reply_quote,
            attach: msg.attach,
        },
        me,
        store,
        registry,
        transport,
        events_tx,
        Some(outbox_id),
        Some(msg.wire_ts),
        delivery,
        state,
    )
    .await
}

/// TASK-417: hand a signed row to the storage node as it is: its stored wire
/// in the PQ offline envelope to the peer's prekey, the leg an ordinary
/// row's body takes ([`upload_offline_wire`]).
#[allow(clippy::too_many_arguments)]
async fn hand_off_signed_row<T: Transport>(
    row: &min_store::outbox::UnackedRow,
    clock: Clock,
    my_lxmf_dest: &Destination,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    propagation_cfg: &crate::config::PropagationConfig,
) {
    let target = offline_target(
        row.dest_hash,
        &state.paths.path_table,
        store,
        propagation_cfg,
        events_tx,
        clock.unix_secs(),
        state.rendezvous.mailbox_to(&row.dest_hash).is_some(),
    );
    let target = match target {
        Ok(target) => target,
        Err(why) => {
            debug!(
                outbox_id = row.id,
                reason = why.as_str(),
                "TASK-417: no storage node leg for the request — it stays queued"
            );
            return;
        }
    };
    let (Some(send_id), Ok(Some(entry))) = (row.send_id.as_deref(), store.outbox_get(row.id))
    else {
        return;
    };
    let pushed = upload_offline_wire(
        OfflineWire {
            send_id,
            outbox_id: row.id,
            lxmf_wire: &entry.payload,
            keep_payload: true,
        },
        row.dest_hash,
        target.node_hash,
        &target.recipient_prekey,
        clock,
        my_lxmf_dest,
        store,
        transport,
        events_tx,
        state,
        propagation_cfg,
        target.node_stamp_cost,
    )
    .await;
    if pushed {
        info!(
            outbox_id = row.id,
            peer = %hex::encode(row.dest_hash),
            "TASK-417: delete request ⇒ envelope to the propagation node"
        );
    }
}

/// MSGR-DELIVERY: the message restored from a row of the long-term queue, exactly the
/// fields from which the signed LXMF wire is assembled.
///
/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the restoration lives in ONE place, because
/// its readers became two: the repeat over a live session ([`reencrypt_and_send_queued`])
/// and the hand-off to the offline leg ([`try_pq_offline_propagation`] in the propagation
/// pass). Two inline copies would silently diverge, and they would diverge precisely in
/// the details (ttl by the inverse operation from `expires_at`, `title` empty by default,
/// the file joined from two columns), and the cost of divergence here is not cosmetic:
/// a different set of fields gives a different wire, a different `msg_hash`, and the ACK
/// stops finding the row.
pub(super) struct QueuedMessage {
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    pub(super) dest_hash: [u8; ADDRESS_LEN],
    /// The wire timestamp fixed for the message: the reassembly must be
    /// byte-identical to the first attempt.
    pub(super) wire_ts: f64,
    pub(super) title: Vec<u8>,
    pub(super) content: Vec<u8>,
    pub(super) ttl_secs: Option<u32>,
    pub(super) reply_quote: Option<String>,
    /// TASK-433: the message this one replies to, from the row.
    pub(super) reply_to: Option<min_lxmf::ReplyTarget>,
    pub(super) attach: OutAttach,
}

/// Read a row of the queue and restore the message from it. `None`: the row is absent,
/// the body is unavailable (locked DEK), or it has no original wire timestamp (legacy,
/// before v20): without it the reassembly would give a different hash and the ACK would
/// no longer find the row, so such rows live out their TTL instead of being sent at random.
pub(super) fn load_queued_message(
    store: &min_store::Store,
    outbox_id: i64,
) -> Option<QueuedMessage> {
    let row = match store.outbox_get(outbox_id) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            warn!(error = %e, outbox_id, "MSGR-DELIVERY: queue row unreadable");
            return None;
        }
    };
    let Some(wire_ts) = row.lxmf_timestamp_f64 else {
        debug!(
            outbox_id,
            "MSGR-DELIVERY: row without wire timestamp — skipped"
        );
        return None;
    };
    let content = row.content.clone()?;
    let attach = match queued_attach(store, &row) {
        Ok(attach) => attach,
        Err(reason) => {
            warn!(outbox_id, %reason, "queued file reference unavailable");
            return None;
        }
    };
    // ttl is restored from expires_at (the inverse operation of `ttl_deadline`).
    let ttl_secs = row
        .expires_at_ms
        .map(|exp| ((exp - row.created_at_ms).max(0) / 1000) as u32)
        .filter(|t| *t > 0);
    Some(QueuedMessage {
        send_id: row.send_id.clone().unwrap_or_else(generate_replay_send_id),
        outbox_id,
        dest_hash: row.dest_hash,
        wire_ts,
        title: row.title.clone().unwrap_or_default(),
        content,
        ttl_secs,
        reply_quote: row
            .reply_quote
            .as_deref()
            .map(|q| String::from_utf8_lossy(q).into_owned()),
        reply_to: row.reply_to.map(crate::reply_ref::to_outgoing),
        attach,
    })
}

/// The attachment of a queue row, in the shape it was sent: the row's
/// `file_id` and `voice` say which. `Err` when the referenced file is gone
/// or unreadable: rebuilt without it, the wire would hash differently.
pub(super) fn queued_attach(
    store: &min_store::Store,
    row: &min_store::outbox::OutboxEntry,
) -> Result<OutAttach, SendFailReason> {
    let file = match (row.file_name.clone(), row.file_bytes.clone()) {
        (Some(n), Some(b)) => Some((String::from_utf8_lossy(&n).into_owned(), b)),
        _ => None,
    };
    if let Some(file_id) = &row.file_id {
        let file = file_ref_of(store, file_id)?;
        // TASK-336: the holder the reference named when it was sent.
        let holder = super::file_put::recorded_holder(&file, &row.dest_hash, store)
            .map_err(|_| SendFailReason::FileUnreadable)?;
        return Ok(OutAttach::Reference(file.with_holder(holder)));
    }
    match (row.voice, file) {
        (true, Some(note)) => Ok(OutAttach::Voice(note)),
        (_, file) => Ok(OutAttach::Inline {
            image: match (row.image_type.clone(), row.image_bytes.clone()) {
                (Some(t), Some(b)) => Some((t, b)),
                _ => None,
            },
            files: file.into_iter().collect(),
        }),
    }
}

/// TASK-332: the reference to a file this device imported, as it goes on
/// the wire. `Err` names why there is none.
pub(super) fn file_ref_of(
    store: &min_store::Store,
    file_id: &[u8; min_lxmf::FILE_REF_ID_LEN],
) -> Result<min_lxmf::FileRef, SendFailReason> {
    let key = match store.file_key(file_id) {
        Ok(Some(key)) => key,
        Ok(None) => return Err(SendFailReason::FileMissing),
        Err(_) => return Err(SendFailReason::FileUnreadable),
    };
    let info = match store.file_info(file_id) {
        Ok(Some(info)) => info,
        Ok(None) => return Err(SendFailReason::FileMissing),
        Err(_) => return Err(SendFailReason::FileUnreadable),
    };
    if info.chunk_len != min_lxmf::FILE_REF_CHUNK_LEN {
        return Err(SendFailReason::FileUnreadable);
    }
    min_lxmf::FileRef::new(
        *file_id,
        *key,
        info.content_hash,
        info.size,
        &info.name,
        &info.mime,
    )
    .map(|file| {
        // TASK-335: a stored preview the wire would refuse is left off.
        file.with_preview(
            info.preview
                .and_then(|p| min_lxmf::FilePreview::new(p.duration_ms, p.image)),
        )
    })
    .map_err(|_| SendFailReason::FileNameRefused)
}

/// MSGR-DELIVERY: the pause until the next attempt. Reuses the existing curve of
/// `min_store::retry::next_backoff` (30 s → 1 h + jitter). There is one difference from its
/// contract: exhausting `MAX_ATTEMPTS` does NOT mean giving up. We give up only by the queue's
/// TTL (otherwise the queue would silently die after ~5 hours instead of the chosen 7 days),
/// so beyond that we simply keep going at the ceiling interval.
pub(super) fn delivery_backoff_ms(attempts: u32, rng: &mut rand::rngs::StdRng) -> i64 {
    min_store::retry::next_backoff(attempts, rng)
        .unwrap_or(min_store::retry::MAX)
        .as_millis() as i64
}

/// PKT-F9: one transfer attempt did not succeed (no LinkProof came, the Link dropped, the
/// Resource did not assemble). For a one-off send this is an honest end: `dead` + `Failed`
/// in the UI. For a row of the long-term 1-1 queue it is NOT: it has `queue_ttl_secs` ahead
/// of it and the repeats of the delivery tick, and the former unconditional `mark_dead`
/// cancelled them. That is exactly why a configured propagation node LOWERED reliability:
/// without it the message waited seven days for the addressee to return; with it, it died
/// 10 s after one lost `LinkProof`, and over BLE that LinkProof arrives in ~77% of cases
/// (measurement `SIM-FIND-13`).
///
/// Telling one from the other is the job of [`min_store::Store::outbox_mark_dead_unless_queued`]
/// (the condition in SQL), so that a new failing path does not have to be remembered afresh.
/// The queue row is not touched in the UI at all: it stays `Sending`, and "not delivered" is
/// given by the delivery tick on TTL expiry: the only place entitled to decide it.
pub(super) fn fail_upload_attempt(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    outbox_id: i64,
    send_id: String,
    reason: SendFailReason,
) {
    match store.outbox_mark_dead_unless_queued(outbox_id, reason.code()) {
        Ok(true) => emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { reason },
            },
        ),
        Ok(false) => debug!(
            outbox_id,
            %reason,
            "PKT-F9: transfer attempt failed — row stays queued",
        ),
        // The fate of the row is unknown ⇒ stay silent: a `Failed` on a live queue row would
        // be a lie in the UI, while a "Sending" on a dead one will be corrected by the outbox tick.
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F9: outbox_mark_dead_unless_queued failed"),
    }
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**node**): name for the uploader the reason why its
/// envelope was not accepted.
///
/// The refusal travels as a separate packet over the same Link, as with LXMF
/// (`LXMRouter.py:2136-2138`) and for the same reason: an upload has no REQUEST, hence no
/// `request_id` by which the `/get` mechanism (`serve_sync_request`) answers. The Link is
/// NOT torn down here, unlike the reference (`packet.link.teardown()`): on our side one Link
/// carries exactly one upload, and it has already ended, so there is nothing to tear down,
/// and an extra teardown would cost the client a repeated handshake for nothing.
pub(super) async fn send_upload_verdict<T: Transport>(
    link_registry: &crate::link::state::LinkRegistry,
    transport: &T,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        warn!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: upload verdict reached, but the Link is already dead — nobody to tell"
        );
        return;
    };
    let pkt = crate::propagation::build_upload_verdict_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        verdict,
    );
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        link_id = %hex::encode(link_id),
        code = format!("0x{:02X}", verdict.to_byte()),
        "PKT-F10b: upload outcome reported to the client"
    );
}

/// An upload to a propagation node, which we follow up to its application verdict
/// (`PKT-F10b-UPLOAD-REJECT-SILENT`).
///
/// `bytes_delivered` is the only thing that distinguishes "the node could accept" from
/// "the node could only say so". The record is created BEFORE the broadcast of the Resource
/// ADV (the `to_propagation_node` branch), and the flag is set by the node's own Resource
/// proof, that is, the evidence that the envelope bytes are physically there.
/// `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: without it `Accepted` was a verdict about an
/// envelope not yet sent.
pub(super) struct TrackedUpload {
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    pub(super) bytes_delivered: bool,
    /// TASK-800: the node's `Accepted` came before its Resource proof (the
    /// proof was lost and the sender's knock fetched it later). The node
    /// sends its verdict once, so it is kept and applied when the proof
    /// comes, not dropped.
    pub(super) early_accepted: bool,
    /// TASK-800: when the Resource proof came; the verdict is owed from then
    /// on ([`UPLOAD_VERDICT_WAIT`]).
    pub(super) delivered_at: Option<std::time::Instant>,
}

/// TASK-800: how long an upload waits for the node's verdict after its
/// Resource proof. The node sends the verdict right after the proof, so one
/// that has not come by then was lost on the air: the node sends it once,
/// and the Link it rides lives on, so nothing else ends the wait. Past it
/// the row is due again and is uploaded anew; the node answers the copy
/// with a verdict of its own (a duplicate is `Accepted`).
pub(super) const UPLOAD_VERDICT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// TASK-800: give up the uploads whose verdict is overdue
/// ([`UPLOAD_VERDICT_WAIT`]): their rows are due at once, so the outbox
/// tick hands them to the node anew. Returns how many were given up.
pub(super) fn expire_upload_verdict_waits(
    store: &min_store::Store,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    now: std::time::Instant,
    now_ms: i64,
) -> usize {
    let overdue: Vec<[u8; min_packet::LINK_ID_LEN]> = tracked_uploads
        .iter()
        .filter(|(_, u)| {
            u.delivered_at
                .is_some_and(|at| now.saturating_duration_since(at) >= UPLOAD_VERDICT_WAIT)
        })
        .map(|(link_id, _)| *link_id)
        .collect();
    for link_id in &overdue {
        let Some(u) = tracked_uploads.remove(link_id) else {
            continue;
        };
        warn!(
            link_id = %hex::encode(link_id),
            outbox_id = u.outbox_id,
            send_id = %u.send_id,
            "TASK-800: no verdict from the node after the upload's proof — uploading anew"
        );
        // Due at once and still `in_flight`: the tick's hand-off below takes
        // it (`pending` is the opportunistic replay's, not this queue's).
        if let Err(e) = store.outbox_reschedule_unacked(u.outbox_id, now_ms) {
            warn!(error = %e, outbox_id = u.outbox_id, "TASK-800: row not made due again");
        }
    }
    overdue.len()
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**client**): the node named the reason for refusing
/// our upload.
///
/// The difference from [`fail_upload_attempt`] (LP timeout, the recipient's RCL) is that
/// there SILENCE came and the fate of the attempt is unknown, which is why `PKT-F9` forbids
/// burying a row of the long-term queue. Here an **answer** came: it is terminal for this
/// leg (a repeat of the same upload to the same node will be refused the same way), but not
/// for the message: direct delivery to the addressee remains possible. Hence the division:
/// - the queue row is still NOT buried (`outbox_mark_dead_unless_queued`);
/// - but the reason is emitted **always**, not only when the row has died. Its absence is
///   exactly the defect being closed: the client could not tell "did not arrive" from
///   "not paid".
///
/// A caveat about the first point, so that it does not read stronger than it is: on today's
/// single upload path the call is ALWAYS a no-op. The offline leg is fed only by rows of the
/// secure queue, and those have `msg_hash` set (`handle_send_lxmf_secure_routed`,
/// `delivery_tick`), and the condition `msg_hash IS NULL` in SQL does not take them. The call
/// is kept as an expression of policy, not as a working branch: should a one-off row appear
/// here, it must be buried correctly. The acceptance, on the other hand, is terminal in the
/// other direction and does NOT mean delivery to the addressee: only "the envelope lies on
/// the node". What the queue's bookkeeping does with that is decided by
/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`; here there is only the parsing of the verdict.
/// The queue row the node accepted, if it did.
pub(super) fn apply_upload_verdict(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) -> Option<i64> {
    // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: we look at acceptance BEFORE the record
    // is removed. Only the verdict we have accepted removes the record: a premature
    // `Accepted` must remain without consequences and must not consume the right of an
    // honest verdict to arrive later.
    let Some(tracked) = tracked_uploads.get(&link_id) else {
        debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: verdict on a Link without our upload — nothing to attribute it to"
        );
        return None;
    };
    // A node cannot store what it has not received. `bytes_delivered` is set by the node's
    // Resource proof, while the record in the map is created BEFORE the broadcast of the ADV:
    // without this check `Accepted` was taken from the moment the transfer was announced,
    // and a single Link packet carried the row from `in_flight` to `stored_on_node`, from
    // where none of the six queue engines picks it up. Direct delivery to the addressee
    // ended along with the re-upload: `Delivered` would never arrive, nor would `Failed`.
    if verdict == crate::propagation::UploadVerdict::Accepted && !tracked.bytes_delivered {
        warn!(
            link_id = %hex::encode(link_id),
            outbox_id = tracked.outbox_id,
            "PKT-F10b: `Accepted` before the upload's Resource proof — bytes not yet handed to \
                the node, row stays scheduled"
        );
        // TASK-800: kept for the proof; the node will not say it again.
        if let Some(t) = tracked_uploads.get_mut(&link_id) {
            t.early_accepted = true;
        }
        return None;
    }
    let TrackedUpload {
        send_id, outbox_id, ..
    } = tracked_uploads
        .remove(&link_id)
        .expect("the record was just read under this same key");
    // TASK-836, CB-9: an owed service message, not an outbox row.
    if let Some(row) = super::owed::row_of_upload(outbox_id) {
        super::owed::on_node_verdict(store, row, &verdict);
        return None;
    }
    let reject = match verdict {
        crate::propagation::UploadVerdict::Accepted => {
            // The terminal of the offline path, and it is NOT `Delivered`: the envelope lies on
            // the node, and the addressee has not yet seen it. The row leaves `in_flight` so
            // that the delivery tick does not re-upload what has already been accepted, but it
            // is NEVER promoted into `delivered_*`: the sender will get no evidence of handover.
            let moved = match store.outbox_mark_stored_on_node(outbox_id) {
                Ok(moved) => {
                    info!(
                        outbox_id,
                        send_id = %send_id,
                        moved,
                        "node accepted the upload for storage"
                    );
                    moved
                }
                Err(e) => {
                    warn!(error = %e, outbox_id, "outbox_mark_stored_on_node failed");
                    false
                }
            };
            // TASK-515 (1): only a row that actually left `in_flight` is "stored on
            // node". One the direct path already delivered stays delivered, and a
            // receipt here would step its bubble back.
            if moved {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::StoredOnNode,
                    },
                );
            }
            return Some(outbox_id);
        }
        crate::propagation::UploadVerdict::Rejected(r) => r,
    };
    match store.outbox_mark_dead_unless_queued(outbox_id, reject.failure().code()) {
        Ok(dead) => debug!(
            outbox_id,
            dead, "PKT-F10b: upload rejected by the node — fate of the queue row"
        ),
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F10b: outbox_mark_dead_unless_queued failed"),
    }
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Failed {
                reason: reject.failure(),
            },
        },
    );
    None
}

/// MSGR-DELIVERY (SIM-FIND-8): the peer has appeared, so pull its queue rows forward
/// IMMEDIATELY, without waiting for the backoff. Without this a message deferred for an hour
/// would lie for an hour although the addressee returned to the network a minute ago: that
/// is exactly what the "loss" looked like in the churn scenarios of the simulation.
///
/// The same trick as SIM-FIND-9 applied to in-flight LRs (`d3905e9`), only for the message
/// queue.
///
/// `DELIVERY-REDRIVE-POLICY`: the breadth of the capture is a knob (`[outbox]
/// redrive_on_announce`), because a wide capture also takes rows whose ACK window is still
/// open, and that is a second instance of the message on the wire.
///
/// The order of calls inside the wide branch is not cosmetic: the narrow `UPDATE` goes first
/// and shifts its rows to "now", so the wide one, selecting by `next_attempt_at_ms > now`, no
/// longer sees them. This way two ordinary requests give the re-drive breakdown without a
/// remainder, with no third SQL method and no subtraction that would drift apart in a race
/// with the delivery tick.
pub(super) fn redrive_delivery_queue(
    store: &min_store::Store,
    peer_dest: [u8; ADDRESS_LEN],
    now_ms: i64,
    policy: DeliveryPolicy,
    events_tx: &Option<EventSink>,
) {
    use crate::config::RedriveOnAnnounce;
    if policy.redrive_on_announce == RedriveOnAnnounce::Off {
        return;
    }
    let backoff = match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: queue re-drive failed");
            return;
        }
    };
    let ack_window = if policy.redrive_on_announce == RedriveOnAnnounce::All {
        match store.outbox_redrive_unacked(peer_dest, now_ms) {
            Ok(n) => n,
            Err(e) => {
                warn!(error = %e, "MSGR-DELIVERY: queue re-drive failed");
                0
            }
        }
    } else {
        0
    };
    if let Some(sink) = events_tx.as_ref() {
        sink.note_delivery_redrive(backoff, ack_window);
    }
    if backoff + ack_window > 0 {
        debug!(
            peer = %hex::encode(peer_dest),
            rows_backoff = backoff,
            rows_ack_window = ack_window,
            "MSGR-DELIVERY: peer is back — queue pulled up",
        );
    }
}

/// TASK-610: the least pause between two pulls of the queue by a new
/// neighbour. The first rung of the queue's own ladder
/// ([`min_store::retry::BASE`]): a neighbour whose connection flaps makes
/// this node ask no more often than a fresh message would.
pub(super) const NEIGHBOUR_REDRIVE_MIN_GAP: Duration = min_store::retry::BASE;

/// TASK-610: a new direct neighbour ⇒ the rows that wait on the backoff
/// ladder become due now, whoever they are for. A contact no longer announces
/// itself, so its return is learned only by asking for a path to the pair's
/// address; the ladder asks once an hour at its top, and a neighbour that
/// just appeared may be the contact or the way to it. The delivery tick does
/// the rest: a due row with no session starts the seek.
///
/// The ACK window is untouched (the narrow arm of
/// [`redrive_delivery_queue`]); [`RedriveOnAnnounce::Off`] switches this off
/// as well.
///
/// [`RedriveOnAnnounce::Off`]: crate::config::RedriveOnAnnounce::Off
pub(super) fn redrive_for_new_neighbour(
    store: &min_store::Store,
    last: &mut Option<tokio::time::Instant>,
    now_ms: i64,
    policy: DeliveryPolicy,
) {
    if policy.redrive_on_announce == crate::config::RedriveOnAnnounce::Off {
        return;
    }
    let now = tokio::time::Instant::now();
    if last.is_some_and(|at| now.duration_since(at) < NEIGHBOUR_REDRIVE_MIN_GAP) {
        return;
    }
    *last = Some(now);
    match store.outbox_redrive_retried_all(now_ms) {
        Ok(0) => {}
        Ok(rows) => debug!(rows, "TASK-610: new neighbour — queue pulled up"),
        Err(e) => warn!(error = %e, "TASK-610: queue re-drive failed"),
    }
}

/// TASK-385: whether a peer's announce says it is back, so its queue is worth
/// pulling forward. An announce from a peer heard within
/// [`PEER_AWAY_AFTER_ANNOUNCE_PERIODS`] of our own periods is no news: the
/// peer never left, and if its rows are still unconfirmed, the loss is not
/// its absence. Its rows stay on the backoff ladder.
///
/// [`PEER_AWAY_AFTER_ANNOUNCE_PERIODS`]: crate::config::PEER_AWAY_AFTER_ANNOUNCE_PERIODS
pub(super) fn peer_was_away(silent_for: Option<Duration>, announce_interval: Duration) -> bool {
    let away_after = announce_interval * crate::config::PEER_AWAY_AFTER_ANNOUNCE_PERIODS;
    silent_for.is_none_or(|silent| silent > away_after)
}

/// PKT-F19: a session with the peer has appeared ⇒ lift the backoff from its rows, so that
/// the nearest flush tick pushes them through rather than waiting for the next window
/// (30 s → … → 1 h).
///
/// The difference from [`redrive_delivery_queue`]: the ACK window is not touched. The moment
/// a session appears can also be a resumption of a session with a peer to whom we have only
/// just sent, and an unconditional shift would produce duplicates on the wire
/// ([`min_store::Store::outbox_redrive_retried`]).
pub(super) fn redrive_after_session_up(
    store: &min_store::Store,
    peer_dest: [u8; ADDRESS_LEN],
    now_ms: i64,
) {
    match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(0) => {}
        Ok(n) => debug!(
            peer = %hex::encode(peer_dest),
            rows = n,
            "PKT-F19: session up — queue removed from backoff",
        ),
        Err(e) => warn!(error = %e, "PKT-F19: re-drive after establish failed"),
    }
}

/// TASK-712: a restore-Link resumed the session with `peer_dest` in place of
/// `old`, a Link given up for dead: on the responder, the peer's restore
/// replaced the Link a live session ran on here (the peer raises a restore
/// only after giving the old Link up: its relay connection came back on a
/// new port and the relay's transit is dead (TASK-709), its Link went
/// stale, it narrowed (TASK-692), it restarted); on the initiator, this
/// node's own relink gave it up (`ratchet_link::relink_through`). What went
/// on the old Link and is unacknowledged may have gone nowhere; after a
/// relay reconnect it did (the relay logs `Data link-path send failed`, the
/// cut connection loses what was written into it). Its rows go out on the
/// new Link now instead of at their unacked deadline plus the outbox tick
/// (37-39 s measured in `hub_reconnect_e2e` on either side).
///
/// Unlike [`redrive_after_session_up`] this lifts the ACK window, the cost
/// PKT-F19 measured for doing so on every resume (27 sends for 20
/// deliveries). Narrower than that: only a resume that replaces a Link given
/// up, not a session coming up where none was. A row that did arrive is a
/// copy the peer drops by `msg_hash` and acknowledges again
/// (`hub_reconnect_e2e`: one copy dropped, shown and stored once, as with the
/// deadline retry).
pub(super) fn redrive_sent_on_replaced_link(
    store: &min_store::Store,
    peer_dest: [u8; ADDRESS_LEN],
    old: &[u8; min_packet::LINK_ID_LEN],
    now_ms: i64,
) {
    match store.outbox_redrive_unacked(peer_dest, now_ms) {
        Ok(0) => {}
        Ok(rows) => debug!(
            peer = %hex::encode(peer_dest),
            old_link = %hex::encode(old),
            rows,
            "TASK-712: the peer replaced the Link — unacked rows sent on it go now",
        ),
        Err(e) => warn!(error = %e, "TASK-712: re-drive after a replaced Link failed"),
    }
}

/// TASK-914: `links` ran through an interface that is lost, while the
/// contact is reached over another. That is so when
/// - the neighbour left, and its announces came by another address too
///   (`stays`), or a neighbour that is left shows the contact
///   ([`Nearby::shows`]): phones announce too seldom for the first to hold;
/// - the peer answered a probe from another address before the loss was known
///   (`LinkRegistry::take_moved`; the caller passes `stays`).
///
/// What was sent before that went into the lost interface, its early retry
/// ([`ack_wait`]) included, and the next retry stands at the 30 s deadline:
/// 33–42 s on two phones whose Wi-Fi went while Bluetooth held. The unanswered
/// rows of a session still on such a Link are due now instead; the delivery
/// tick, woken for them, raises the session again if its Link lost the
/// neighbour (TASK-643). A session relinked at the loss (TASK-739) is on no
/// Link here and resends when it is back. A row that did arrive costs one
/// copy, which the peer drops by `msg_hash`; a Link loses its neighbour once
/// and a probe tells of one move, so a flapping interface costs no more.
///
/// [`ack_wait`]: super::ack_wait
/// [`Nearby::shows`]: super::nearby::Nearby::shows
pub(super) fn redrive_on_the_interface_left(
    links: &[[u8; min_packet::LINK_ID_LEN]],
    stays: bool,
    now_ms: i64,
    state: &mut NodeLoopState,
) {
    for link_id in links {
        let Some(peer) = state
            .ratchet_registry
            .dest_for_link(link_id)
            .filter(|peer| state.ratchet_registry.established_link_id(peer) == Some(*link_id))
        else {
            continue;
        };
        if !stays && !state.nearby.shows(&peer) {
            continue;
        }
        match state.store.outbox_redrive_unacked(peer, now_ms) {
            Ok(0) => {}
            Ok(rows) => {
                info!(
                    peer = %hex::encode(peer),
                    rows,
                    "TASK-914: the neighbour left one interface, unanswered rows go over the other",
                );
                state
                    .delivery
                    .ack_waits
                    .wake_in(tokio::time::Instant::now(), Duration::ZERO);
            }
            Err(e) => warn!(error = %e, "TASK-914: re-drive after a lost interface failed"),
        }
    }
}

/// TASK-352: how long an ACK waits for others to the same peer. After an
/// offline spell the queued texts arrive in one burst (`delivery_ack_bytes_sim`:
/// ten within one millisecond on `tcp_lan` and `tcp_wan`); texts typed a second
/// apart still get an ACK each, and the sender's retry deadline is seconds.
pub(super) const ACK_BATCH_WINDOW: Duration = Duration::from_millis(100);

/// TASK-352: hold `acks` for [`ACK_BATCH_WINDOW`] from the first one held.
pub(super) fn queue_delivery_acks(
    delivery: &mut DeliveryState,
    acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
) {
    if acks.is_empty() {
        return;
    }
    delivery.ack_batch.extend(acks);
    delivery
        .ack_flush_at
        .get_or_insert_with(|| tokio::time::Instant::now() + ACK_BATCH_WINDOW);
}

/// TASK-352: the batch window closed; send what it held.
pub(super) async fn flush_delivery_acks<T: Transport>(transport: &T, state: &mut NodeLoopState) {
    state.delivery.ack_flush_at = None;
    send_delivery_acks(
        std::mem::take(&mut state.delivery.ack_batch),
        &state.ratchet_registry,
        &state.link_registry,
        transport,
    )
    .await;
}

/// MSGR-DELIVERY (SIM-FIND-8): send the accumulated delivery confirmations over the same
/// secure sessions along which the confirmed messages arrived.
///
/// TASK-352: an ACK is the message hash sealed by the AEAD of the session's Link
/// ([`min_crypto::wrapper::flags::F_DELIVERY_ACK`]), without MLS and LXMF: 77 B
/// on the wire for one hash instead of 363 B of a full ratchet message. The Link carries an established
/// session only after its PQ upgrade, so the ACK keeps the hybrid. An observer
/// tells it from a message by size and by the cleartext flag byte — a choice
/// recorded in TASK-352. The ACKs of one batch window to one peer go out as one
/// frame with a list of hashes.
///
/// Best-effort by construction: a lost ACK does not lose the message, the sender simply
/// repeats at the deadline, and the recipient answers the duplicate with a new ACK
/// (`outbox_mark_delivered` is idempotent). Therefore any failure here is a `debug`/`warn`,
/// not an error: the only consequence is an extra repeat.
pub(super) async fn send_delivery_acks<T: Transport>(
    acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    registry: &RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
) {
    let mut by_peer: std::collections::BTreeMap<_, Vec<_>> = std::collections::BTreeMap::new();
    for (peer_dest, msg_hash) in acks {
        by_peer.entry(peer_dest).or_default().push(msg_hash);
    }
    for (peer_dest, msg_hashes) in by_peer {
        let Some(link_id) = registry.established_link_id(&peer_dest) else {
            debug!(
                peer = %hex::encode(peer_dest),
                "MSGR-DELIVERY: session went away before ACK was sent — sender will retry",
            );
            continue;
        };
        let (Some(link_key), Some(my_dir)) = (
            link_registry.derived_key(&link_id),
            link_registry.get(&link_id).map(|s| s.role.tx_dir()),
        ) else {
            warn!(
                link = %hex::encode(link_id),
                "MSGR-DELIVERY: Link died before ACK was sent — sender will retry",
            );
            continue;
        };
        for frame in msg_hashes.chunks(crate::ratchet_session::DELIVERY_ACKS_PER_FRAME_MAX) {
            let wire = crate::sender::build_ratchet_datapacket(
                &crate::ratchet_session::encode_delivery_acks(frame),
                &link_id,
                my_dir,
                min_crypto::wrapper::flags::F_DELIVERY_ACK,
                &link_key,
            );
            transport.broadcast(wire).await;
        }
        debug!(
            peer = %hex::encode(peer_dest),
            acks = msg_hashes.len(),
            "MSGR-DELIVERY: ACK sent",
        );
    }
}
