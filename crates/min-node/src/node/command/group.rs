// SPDX-License-Identifier: Apache-2.0
//! MLS group commands: create, send, leave, and the invite flows.

use super::*;

/// [`NodeCommand::CreateGroup`].
pub(super) async fn create<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    name: String,
    initial_members: Vec<[u8; ADDRESS_LEN]>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F4: create the MLS group + emit GroupCreated + send
    // kp_req to each initial_member opportunistic HIT-only (mirror of
    // SendTyping). The pending-invite TTL (1h) is registered inside
    // state.group_registry.create_group; the tick prune emits
    // GroupMemberInviteFailed on TTL expiry.
    // The node does not store the name: the app keeps it until `GroupCreated`
    // (`NodeViewModel.createGroup`, `pendingCreateNames`), and a refusal
    // hands it back so the app drops that one.
    let now_ms = clock.unix_ms_i64();
    let group_id =
        match state
            .group_registry
            .create_group(me, &initial_members, &mut state.store, now_ms)
        {
            Ok(gid) => gid,
            Err(e) => {
                warn!(error = ?e, "CreateGroup: registry.create_group failed");
                emit(
                    events_tx,
                    NodeEvent::CommandRefused {
                        command: RefusedCommand::CreateGroup { name },
                        reason: e.to_string(),
                    },
                );
                return;
            }
        };
    // Save-before-emit: persist has already been done inside create_group.
    // At this moment the owner sees himself as the only member;
    // the invited ones are added through the GroupCreated-after-Welcome flow.
    // `F4-PREJOIN`: the group itself is persisted inside, but the
    // pending invites for its initial_members are not; without them a restart before
    // the arrival of the kp_resp's would leave the group with not a single invited member.
    state.group_registry.persist_prejoin(me, &mut state.store);
    emit(
        events_tx,
        NodeEvent::GroupCreated {
            group_id: group_id.clone(),
            members: vec![my_lxmf_dest_hash(me)],
            // The owner path is always fresh — create_group emits a new entry.
            previous_membership: false,
        },
    );
    // Opportunistic kp_req to each initial member.
    let now_f64 = clock.unix_secs_f64();
    for peer_hash in &initial_members {
        let Some(path_entry) = state.paths.path_table.get(peer_hash) else {
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "CreateGroup kp_req: no path — silent drop (pending TTL handles retry)",
            );
            continue;
        };
        let recipient_pub = path_entry.public_identity.clone();
        let signed_lxmf = min_lxmf::build_kp_request(me, *peer_hash, now_f64);
        send_opportunistic(
            transport,
            me,
            *peer_hash,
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
            peer = %hex::encode(peer_hash),
            group = %hex::encode(&group_id),
            "CreateGroup: kp_req sent opportunistic",
        );
    }
}

/// [`NodeCommand::SendGroupMessage`].
pub(super) async fn send_message<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    send_id: String,
    group_id: Vec<u8>,
    plaintext: Vec<u8>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F5: MLS encrypt → HIT-only fan-out to the known members.
    // Encrypt ONCE (the common MLS group key); the same ciphertext
    // goes to each. Per-member ack (read-receipt aggregation) — F6.
    //
    // `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: a post written with
    // the transport off already has its history row
    // (`group_inbox_insert_pending`), and the startup drain hands it
    // here under that row's `send_id`. `true` below means the row
    // exists, so the outgoing insert at the end of this arm is skipped.
    // Taken off before the early returns: a post that fails here stays
    // in history as written, not as waiting forever. On a store error
    // the insert still happens — a duplicate row beats a lost one.
    let already_in_history = state
        .store
        .group_inbox_clear_pending(&group_id, &send_id)
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, %send_id, "group_inbox_clear_pending failed");
            false
        });
    let Some(session) = state.group_registry.session_mut(&group_id) else {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: format!("group {} unknown", hex::encode(&group_id)),
                },
            },
        );
        return;
    };
    // TASK-170 §5: stamped once, here; every copy carries it and the
    // outgoing history row takes the same time. TASK-379 class: a member
    // drops a message whose stamp and body it has seen, so two posts of one
    // text never share a stamp.
    let msg_ts_ms = state.delivery.wire_clock.next_ms(clock);
    let encrypted = session.encrypt(&crate::group::app::frame_live(msg_ts_ms, &plaintext));
    if let Some(sink) = events_tx.as_ref() {
        sink.note_group_mls_encrypted();
    }
    let ciphertext = match encrypted {
        Ok(ct) => ct,
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("MLS encrypt: {e}"),
                    },
                },
            );
            return;
        }
    };
    // GROUP-WIRE-NO-SIZE-GATE: when `encode_payload` exceeds the cap
    // it SILENTLY does not write the `min:mls_app_msg` field and returns a valid
    // empty meta-LXMF (`min-lxmf/src/lib.rs`, the `app_msg` filter).
    // The recipient ignores such a packet, and before this fix the sender
    // got `Delivered`. A guaranteed loss with a lie in the UI ⇒
    // an honest `Failed` BEFORE sending and before writing to history.
    if (ciphertext.len() as u64) > min_lxmf::MAX_GROUP_MSG_BYTES {
        warn!(
            group = %hex::encode(&group_id),
            ciphertext_len = ciphertext.len(),
            cap = min_lxmf::MAX_GROUP_MSG_BYTES,
            "GROUP-WIRE-NO-SIZE-GATE: group message over the cap of min:mls_app_msg — \
                the field would have been cut silently, send cancelled"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: format!(
                        "group message too large: {} B ciphertext > {} B cap",
                        ciphertext.len(),
                        min_lxmf::MAX_GROUP_MSG_BYTES
                    ),
                },
            },
        );
        return;
    }
    let recipients = session.other_members_credentials();
    if recipients.is_empty() {
        // Owner before Welcome: only we are in the group. Encrypt passed,
        // but there is nowhere to fan out — an honest UX `Failed`.
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no known members yet (pending invites)".into(),
                },
            },
        );
        return;
    }
    // TASK-409: the generation the ciphertext spent reaches the disk before
    // the ciphertext leaves; otherwise a restart seals the next message
    // under the same message key, and the members refuse it as reused.
    if let Err(e) = state.group_registry.persist_group(
        &group_id,
        &mut state.store,
        me,
        state.device.background_delivery,
        clock.unix_ms_i64(),
    ) {
        warn!(group = %hex::encode(&group_id), error = %e,
            "group send: the spent generation was not saved, send cancelled");
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: format!("group state not saved: {e}"),
                },
            },
        );
        return;
    }
    let now_f64 = clock.unix_secs_f64();
    // Resolve the member credential (32B Ed25519 sign-pub from MLS) →
    // (lxmf_dest_hash, full_public_identity). The credential does NOT
    // contain the X25519 enc-half, so the PublicIdentity cannot be restored
    // directly — we take it from the state.path_table
    // entries, where the full identity was saved from the announce
    // (mirror of the F4 source_resolved pattern node.rs:200-205).
    let mut wire_sent: usize = 0;
    // ANNOUNCE-A5: how many recipients are waiting for their PQ bundle. Their copies
    // are held and will go on `PqBundleBound` — this is "queued", not
    // "delivered" and not "did not arrive".
    let mut held: usize = 0;
    // `QUEUE-1`: but these copies will NEVER go — the queue of those held
    // for the recipient was full. Counting them together with `held` would mean
    // telling the user "queued" about what has already been destroyed.
    let mut dropped: usize = 0;
    // TASK-170 §5 step 5: a member who waits for its part B gets the
    // plaintext, shared by all who wait, and a catch-up on release —
    // the ciphertext would not open after a Commit or five newer
    // messages of ours. The same plaintext is what a dead pair
    // resends (§7.3).
    let waiting_group_id: Arc<[u8]> = Arc::from(group_id.as_slice());
    let waiting_body: Arc<[u8]> = Arc::from(plaintext.as_slice());
    // TASK-220: the members the ciphertext went to, or waits to go
    // to; one of them that cannot open it names it back.
    let mut ct_recipients: Vec<Vec<u8>> = Vec::new();
    // TASK-245: the member's address comes from the group's own map
    // and its identity from the path table or the disk, both by
    // address. Only a member the map lacks costs a scan of the path
    // table. A member known on disk but with no path goes as one with
    // a path: unproven, its copy is parked on a storage node.
    let member_dests = state.group_registry.dests_by_credential(&group_id);
    for cred in &recipients {
        let mapped = member_dests.get(cred).and_then(|dest| {
            crate::pq_bundle_session::bound_identity(
                dest,
                &state.paths.path_table,
                Some(&state.store),
            )
            .map(|identity| (*dest, identity))
        });
        let resolved = mapped.or_else(|| member_delivery(&state.paths.path_table, cred));
        let Some((dest_hash, recipient_pub)) = resolved else {
            if let Some(sink) = events_tx {
                sink.note_group_fanout_no_path();
            }
            tracing::debug!(
                cred = %hex::encode(cred),
                group = %hex::encode(&group_id),
                "SendGroupMessage: no path for member (announce not yet arrived) — \
                    silent drop",
            );
            continue;
        };
        let outcome = if super::waits_for_bundle(
            &state.store,
            &state.pairs,
            dest_hash,
            &recipient_pub,
            clock.unix_ms_i64(),
        ) {
            super::wait_for_bundle(
                &mut state.pairs.wait,
                events_tx,
                dest_hash,
                crate::pair::wait::WaitPayload::GroupApp {
                    group_id: Arc::clone(&waiting_group_id),
                    msg_ts_ms,
                    body: Arc::clone(&waiting_body),
                },
            )
        } else {
            let signed_lxmf =
                min_lxmf::build_mls_app_msg(me, dest_hash, now_f64, &group_id, &ciphertext);
            let sent = send_opportunistic(
                transport,
                me,
                dest_hash,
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
            // TASK-170 §7.3: if it went under a pair, a dead pair
            // resends it as a catch-up; the plaintext is the one Arc.
            let recorded = state.pairs.proofs.attach_resend(
                &dest_hash,
                &min_identity::full_hash(&signed_lxmf),
                crate::pair::wait::WaitPayload::GroupApp {
                    group_id: Arc::clone(&waiting_group_id),
                    msg_ts_ms,
                    body: Arc::clone(&waiting_body),
                },
            );
            if let Some(sink) = events_tx {
                sink.note_unproven(&recorded, state.pairs.proofs.bytes());
            }
            if !matches!(sent, OpportunisticSend::Dropped) {
                ct_recipients.push(cred.clone());
            }
            sent
        };
        let copy = match outcome {
            OpportunisticSend::Sent => {
                wire_sent += 1;
                crate::events::GroupCopy::Sent
            }
            OpportunisticSend::Held => {
                held += 1;
                crate::events::GroupCopy::WaitingForBundle
            }
            // `QUEUE-1`: before this fix it fell into `held` and through it
            // set `SendStatus::Queued` — that is, the thrown-away
            // copy was shown to the user as "queued".
            OpportunisticSend::Dropped => {
                dropped += 1;
                crate::events::GroupCopy::Lost
            }
        };
        emit(
            events_tx,
            NodeEvent::GroupCopyStatus {
                group_id: group_id.clone(),
                msg_ts_ms,
                member_dest_hash: dest_hash,
                status: copy,
            },
        );
        // `GROUP-FANOUT-LOG-SAYS-SENT-WHEN-HELD`: the line stood AFTER the
        // `match` and said "sent" identically for all three outcomes —
        // the held and the thrown-away copies looked like sent ones in the log.
        // The actual outcome is printed now; the three outcomes were introduced
        // precisely for this distinction.
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            ?outcome,
            "GROUP-FS F5: app_msg fanout",
        );
    }
    if !ct_recipients.is_empty() {
        state.group_registry.keep_sent(
            Arc::clone(&waiting_group_id),
            &ciphertext,
            msg_ts_ms,
            Arc::clone(&waiting_body),
            ct_recipients,
            clock.unix_ms_i64(),
        );
    }
    let status = if wire_sent > 0 {
        SendStatus::Delivered {
            kind: ProofKind::Packet,
        }
    } else if held > 0 {
        // A5: no copy has gone out, but none is lost either — all recipients
        // are waiting for the bundle fetch. Saying `Delivered` would be a lie
        // toward the UI, `Failed` a lie in the other direction.
        //
        // `QUEUE-1`: `held > 0` is checked BEFORE `dropped > 0`
        // on purpose. If even one copy is really held, the message
        // it still goes, and `Queued` is true; a partial loss is shown by the
        // `warn!` below. `Queued` was a lie only in the case where
        // there are no held copies at all, and `held` was inflated by the thrown-away ones.
        SendStatus::Queued
    } else if dropped > 0 {
        // Not a single held copy — everyone to whom it did not go was thrown away
        // by overflow. Previously this gave `Queued`.
        SendStatus::Failed {
            reason: format!(
                "held-send queue full for all {dropped} reachable member(s) \
                 — message dropped, no retry exists for group fan-out"
            ),
        }
    } else {
        SendStatus::Failed {
            reason: "all members unreachable (no paths)".into(),
        }
    };
    if dropped > 0 {
        tracing::warn!(
            group = %hex::encode(&group_id),
            wire_sent,
            held,
            dropped,
            "QUEUE-1: some copies of the group message were dropped by overflow of the \
                held queue"
        );
    }
    // F5-group-history-ffi: persist the outgoing message — even if not a single
    // recipient was reached (wire_sent == 0), we **did send** this message
    // ⇒ the UI must show it in history as mine.
    // ts = the message's stamp (`msg_ts_ms`).
    // Sender = my_lxmf_dest_hash(me) (our LXMF dest, for consistency;
    // mine=true ⇒ the UI draws it on the right regardless of the sender).
    if !already_in_history {
        if let Err(e) = state.store.group_inbox_insert(
            &group_id,
            my_lxmf_dest_hash(me),
            &me.public().sign_pub_bytes(),
            true,
            &plaintext,
            msg_ts_ms,
            msg_ts_ms,
        ) {
            tracing::warn!(error = %e, "F5 group_inbox_insert (outgoing) failed");
        }
    }
    emit(events_tx, NodeEvent::SendReceipt { send_id, status });
}

/// [`NodeCommand::LeaveGroup`].
pub(super) async fn leave<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F8 S2: voluntary leave. Snapshot the fan-out targets
    // BEFORE the drop, broadcast the min:mls_left hint, then drop the local
    // delete row. Failure (unknown group / state.store-error) — log +
    // `CommandRefused` (TASK-274): the app waits for `GroupLeft`.
    let outcome = match state
        .group_registry
        .leave_group(&group_id, &mut state.store)
    {
        Ok(o) => o,
        Err(e) => {
            warn!(
                error = ?e,
                group = %hex::encode(&group_id),
                "LeaveGroup failed",
            );
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::LeaveGroup { group_id },
                    reason: e.to_string(),
                },
            );
            return;
        }
    };
    if let Some(sink) = events_tx.as_ref() {
        sink.note_group_catchup_held_expired_left(outcome.held_catchups);
    }
    let now_f64 = clock.unix_secs_f64();
    for cred in &outcome.fanout_targets {
        let resolved = member_delivery(&state.paths.path_table, cred);
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(cred),
                group = %hex::encode(&group_id),
                "F8 mls_left fan-out: no path — silent drop (best-effort hint)",
            );
            continue;
        };
        let signed_lxmf = min_lxmf::build_mls_left(me, dest_hash, now_f64, &group_id);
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
            "F8 mls_left hint sent opportunistic",
        );
    }
    emit(events_tx, NodeEvent::GroupLeft { group_id });
}

/// [`NodeCommand::GenerateInviteToken`].
pub(super) fn generate_invite_token<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    group_id: Vec<u8>,
) {
    let CommandCtx {
        clock,
        me,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F10 S4: the owner generates a 32-byte token + saves it into the
    // pending table (TTL=1h, mirror of pending_invites). Emits
    // InviteTokenGenerated; the UI assembles the min://invite URL for the QR.
    let now_ms = clock.unix_ms_i64();
    match state
        .group_registry
        .generate_invite_token(&group_id, now_ms)
    {
        Ok(token) => {
            // `F4-PREJOIN`: the token went into the QR, which is already shown on the
            // screen. A restart before the scan would make this QR dead.
            state.group_registry.persist_prejoin(me, &mut state.store);
            emit(
                events_tx,
                NodeEvent::InviteTokenGenerated {
                    group_id,
                    // `GROUP-FABRICATED-IN-OWNERS-NAME`: the same key
                    // with which this node will sign the GroupInfo of its
                    // Welcomes (`Identity::from_min_identity` puts
                    // `sign_pub_bytes` both into the credential and into the signer).
                    inviter_key: me.public().sign_pub_bytes(),
                    token,
                },
            )
        }
        Err(e) => {
            warn!(
                error = ?e,
                group = %hex::encode(&group_id),
                "GenerateInviteToken failed (unknown group?)",
            );
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::GenerateInviteToken { group_id },
                    reason: e.to_string(),
                },
            );
        }
    }
}

/// [`NodeCommand::AcceptInviteByQr`].
pub(super) async fn accept_invite_by_qr<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    inviter_dest_hash: [u8; ADDRESS_LEN],
    inviter_key: [u8; min_identity::ED25519_PUB_LEN],
    group_id: Vec<u8>,
    token: [u8; 32],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-FS F10 S4: scanner side. Send to the inviter an LXMF
    // with `min:qr_invite=<token>`. The inviter validates the token →
    // triggers AddGroupMember(self). The Welcome arrives through the usual
    // kp_req/kp_resp/Welcome flow; the UI will get GroupCreated.
    let now_f64 = clock.unix_secs_f64();
    // `GROUP-FABRICATED-IN-OWNERS-NAME`: the pin is armed BEFORE any
    // send and regardless of whether the token goes out. The person has already
    // read the key from the inviter's screen — from this moment any
    // Welcome must be checked against it, whichever path it came by.
    // Arming the pin only on a successful send would mean: no path found ⇒
    // nothing to check against ⇒ accept from anyone.
    state.group_registry.expect_welcome_owner(
        inviter_dest_hash,
        inviter_key,
        group_id,
        clock.unix_ms_i64(),
    );
    // `F4-PREJOIN`: the pin must survive a restart, and this is not a convenience but a
    // security matter. `welcome_owner_allowed` lets everything through when the map
    // is EMPTY (no QR session ⇒ nothing to check against), so the loss of the map
    // reads as "no expectations" — that is, fail-OPEN: a Welcome arriving after a
    // restart would stop being checked against the scanned inviter.
    state.group_registry.persist_prejoin(me, &mut state.store);
    let Some(path_entry) = state.paths.path_table.get(&inviter_dest_hash) else {
        tracing::debug!(
            inviter = %hex::encode(inviter_dest_hash),
            "AcceptInviteByQr: no path to inviter — UI retries when announce arrives",
        );
        return;
    };
    // `GROUP-FABRICATED-IN-OWNERS-NAME`, second half (S-a): a slim card
    // does not carry the PQ key, so the address cannot be recomputed from it —
    // anyone may name ANY address in a card and honestly
    // sign it with their key (`min-packet/src/announce.rs`).
    // Whoever took the slot is further protected by `pinned_core_key`
    // (`handlers.rs`), and Alice's honest card after the forgery is
    // rejected forever. A token that went into such a slot would reach the
    // forger — he would join through it himself.
    //
    // The key from the QR was read by a person from the screen, so this is a second
    // proof that the record is wrong, no weaker than the already accepted
    // `PqBundleError::AddressMismatch`. We remove the unverified slot on
    // BOTH carriers (`known_dest_forget_unverified` does not touch the
    // hybrid row — the condition is in the SQL itself) and wait for an honest
    // card; the pin meanwhile stays armed, and the UI sees the same
    // state as when there is no path.
    if path_entry.public_identity.sign_pub_bytes() != inviter_key {
        // Removing both carriers is one operation, and the link in it is "and":
        // the verdict on verification is made by the storage, and the path is removed
        // only by it. The reasoning on why two independent calls here
        // are wrong is in the doc block of `drop_unverified_slot`.
        let (forgotten, path_removed) = crate::handlers::drop_unverified_slot(
            &state.store,
            &mut state.paths.path_table,
            inviter_dest_hash,
        );
        warn!(
            inviter = %hex::encode(inviter_dest_hash),
            forgotten,
            path_removed,
            "AcceptInviteByQr: the announce holding this address carries another \
             signing key than the QR — token withheld, unverified slot dropped",
        );
        return;
    }
    let recipient_pub = path_entry.public_identity.clone();
    let signed = min_lxmf::build_qr_invite(me, inviter_dest_hash, now_f64, &token);
    send_opportunistic(
        transport,
        me,
        inviter_dest_hash,
        &recipient_pub,
        &signed,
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
        inviter = %hex::encode(inviter_dest_hash),
        "GROUP-FS F10 S4: qr_invite acceptance sent (S6b owner-pin armed)",
    );
}

/// [`NodeCommand::AnswerGroupInvite`].
pub(super) async fn answer_invite<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    sender: [u8; ADDRESS_LEN],
    accept: bool,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user answered a
    // question `accept_welcome` filed instead of joining. On "yes" the
    // join runs from the bytes held for this sender and from the
    // singleton identity, whose private init key the question was
    // careful not to spend; on "no" the row and that key are released
    // together. Nothing is sent to the sender either way — he is not
    // told whether the address is even live.
    let now_ms = clock.unix_ms_i64();
    match state
        .group_registry
        .answer_group_invite(me, &sender, accept, &mut state.store, now_ms)
    {
        Ok(crate::group::session::InviteAnswer::Joined(out)) => {
            let joined = crate::node::finish_join(
                events_tx,
                &mut state.store,
                me,
                &state.paths.path_table,
                &mut state.group_registry,
                *out,
                sender,
            );
            // `GROUP-CONTROL-NO-APPLY-ACK`: the ack belongs to the
            // moment the Welcome is actually applied, and with a
            // question in between that moment is here, not on
            // arrival. Without it the inviter keeps retrying a
            // Welcome we have already used.
            if let Some((group_id, epoch)) = joined {
                if let Some(path_entry) = state.paths.path_table.get(&sender) {
                    let recipient_pub = path_entry.public_identity.clone();
                    let signed = min_lxmf::build_group_ack(
                        me,
                        sender,
                        clock.unix_secs_f64(),
                        &group_id,
                        epoch,
                    );
                    send_opportunistic(
                        transport,
                        me,
                        sender,
                        &recipient_pub,
                        &signed,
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
                }
                tracing::info!(
                    sender = %hex::encode(sender),
                    group = %hex::encode(&group_id),
                    "unpinned invitation accepted by the user",
                );
            }
        }
        Ok(crate::group::session::InviteAnswer::Refused) => {
            tracing::info!(
                sender = %hex::encode(sender),
                "unpinned invitation declined by the user",
            );
        }
        Ok(crate::group::session::InviteAnswer::Unknown) => {
            tracing::debug!(
                sender = %hex::encode(sender),
                "AnswerGroupInvite: no question waiting — expired or already answered",
            );
        }
        Err(e) => {
            warn!(error = ?e, "AnswerGroupInvite failed");
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::AnswerGroupInvite { sender },
                    reason: e.to_string(),
                },
            );
        }
    }
}
