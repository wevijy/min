// SPDX-License-Identifier: Apache-2.0
//! The dispatcher over one unfragmented group-metadata `LxmfOutcome`, one
//! arm per field kind. Moved out of `node/group_meta_recv.rs` verbatim
//! (TASK-322); the entry points that reassemble fragments and call it, the
//! Welcome and join steps and the NACK and catch-up handlers stay there.

use super::*;

/// The body of the former `handle_incoming_group_meta` — the dispatcher over the
/// already certainly UNfragmented (or just reassembled from fragments)
/// `LxmfOutcome`. See the thin wrapper above that calls it.
pub(super) async fn dispatch_group_meta_fields<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: see `send_opportunistic`.
    push: &mut MetaResourcePush<'_>,
) -> bool {
    let store = &mut *ctx.store;
    let path_table = ctx.path_table;
    let group_registry = &mut *ctx.group_registry;
    let blocked_sends = &mut *ctx.blocked_sends;
    let spool = GroupSpool {
        me,
        background_delivery: ctx.background_delivery,
    };
    let from_storage_node = ctx.from_storage_node;
    // Only a meta-msg (empty content/title) is processed as group-meta.
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if !is_meta {
        return false;
    }
    let now_f64 = clock.unix_secs_f64();

    // source_hash is now the sender's delivery-dest (not the identity hash) and
    // PathTable keyed by dest-hash → direct lookup; the key == the source_hash itself.
    let source_resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
        .get(&lxmf.source_hash)
        .map(|entry| (lxmf.source_hash, entry.public_identity.clone()));

    // (1) Incoming kp_req: reply with a fresh KeyPackage.
    if lxmf.kp_request {
        // GROUP-FS F10 S2: anti-spam guard. If the sender is blocked in at least
        // one of our active groups — silent drop (we do not give our KP).
        // Semantics: "I do not want to interact with you at all" regardless of
        // which group you are blocked in.
        // The path-resolved dest_hash is taken from source_resolved (lookup
        // identity → LXMF dest_hash via path_table). If the path is unknown
        // — drop (we could not reply anyway).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_req incoming but no path for sender — silent drop",
            );
            return true;
        };
        if group_registry.is_blocked_anywhere(sender_dest) {
            tracing::info!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                "GROUP-FS F10 S2: kp_req silent-drop — sender blocked",
            );
            return true;
        }
        // The memory of the issue — the delivery-dest of the requester (the same that
        // addresses the reply), not `lxmf.source_hash`: it was resolved above and
        // the Welcome will arrive exactly by it.
        let now_ms = clock.unix_ms_i64();
        let repeat = group_registry.kp_request_is_repeat(sender_dest, now_ms);
        match group_registry.handle_kp_request(me, *sender_dest, now_ms) {
            Ok(kp_bytes) => {
                // `F4-PREJOIN`: in the pre-join identity the private init key of the
                // KeyPackage just issued has settled. Write-through BEFORE sending: a restart
                // between issuing and the arrival of the Welcome would otherwise bury the
                // invitation silently (the inviter would already have rotated the epoch).
                // Fail-soft — a locked DEK has no right to cancel the issue.
                // A repeat served from the memo minted nothing (TASK-304 node1-3).
                if !repeat {
                    group_registry.persist_prejoin(me, store);
                }
                if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    let signed_lxmf =
                        min_lxmf::build_kp_response(me, *recipient_dest, now_f64, &kp_bytes);
                    send_opportunistic(
                        transport,
                        me,
                        *recipient_dest,
                        recipient_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(recipient_dest),
                        "GROUP-FS F4: kp_resp sent opportunistic",
                    );
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_req incoming but no path for sender — silent drop",
                    );
                }
            }
            Err(e) => warn!(error = ?e, "handle_kp_request failed"),
        }
        return true;
    }

    // (2) Incoming kp_resp: lookup pending → add_member → send Welcome.
    // pending_invites are registered in CreateGroup by destination_hash
    // (initial_members in NodeCommand are lxmf-destination hashes); therefore
    // lookup_key = recipient_dest, not source_hash (which is an identity hash).
    if let Some(kp_bytes) = lxmf.kp_response.as_deref() {
        let Some((sender_dest, sender_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_resp incoming but no path for sender — silent drop"
            );
            return true;
        };
        // `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: `handle_kp_response`
        // Glues ANY sent KeyPackage into the group and binds its
        // credential to the sender's address. The KeyPackage is self-signed, that is,
        // authentic — but whose it is does not follow from it: someone else's is obtained by
        // a single `min:kp_req` to the victim. Without this gate the result: the invitee
        // glues in a third party's sheet, fan-out resolves its credential into an
        // address, and an uninvolved person receives the group's ciphertext and learns its
        // `group_id`, without joining any group; the real invitation
        // dies silently.
        //
        // Check the credential inside the KeyPackage against the announce-verified
        // Ed25519 of the sender — by the convention of `Identity::from_min_identity`
        // these are the same bytes. The gate stands BEFORE `handle_kp_response`: after
        // `add_member` the epoch is already rotated, and there is nothing to roll back.
        match min_ratchet::peek_keypackage_credential(kp_bytes) {
            Ok(cred) if cred.as_slice() == sender_pub.sign_pub_bytes().as_slice() => {}
            Ok(cred) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    credential = %hex::encode(&cred),
                    "GROUP-FS F4: kp_resp carries a foreign KeyPackage — rejected (credential \
                        did not match the sender's announce-verified key)",
                );
                return true;
            }
            Err(e) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    error = ?e,
                    "GROUP-FS F4: kp_resp with an unparseable KeyPackage — rejected",
                );
                return true;
            }
        }
        match group_registry.handle_kp_response(*sender_dest, kp_bytes, store) {
            Ok(Some(out)) => {
                let new_member_dest = sender_dest;
                // `GROUP-SIZE-CEILING-IS-SILENT`: an Add whose Welcome or
                // Commit is over its carrier never gets here — the registry
                // refuses it before the commit merges (`InviteTooLarge`,
                // below). The branch that sent a Commit alone for an
                // over-cap Welcome is gone with it: since the ceiling was raised the Commit
                // binds first, and sent after the merge it left the owner
                // alone on the new epoch.
                // GROUP-FS F6 S2: the salvo's addressees — the existing members (snapshot BEFORE
                // add_member: without self and without the new one). A path miss for a specific
                // member ⇒ silent drop (they will get stuck on the old epoch and will not
                // decrypt the next app msg — the S3 retry cures it).
                // Mirror F5 SendGroupMessage resolution.
                let existing_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = out
                    .existing_members_credentials
                    .iter()
                    .filter_map(|cred| {
                        let resolved = member_delivery(path_table, cred);
                        if resolved.is_none() {
                            tracing::debug!(
                                cred = %hex::encode(cred),
                                group = %hex::encode(&out.group_id),
                                "F6 fan-out: no path for existing-member — silent drop (S3 retry)",
                            );
                        }
                        resolved
                    })
                    .collect();
                // GROUP-BURST-SORTS-RECIPIENTS: the same packet to ALL
                // recipients of the salvo. Previously the newcomer got `min:mls_welcome`,
                // and each old member got `min:mls_commit` + a separate
                // `min:mls_welcome_relay` — the relay on the path read the addressee's role
                // by the number of packets (1 vs 2) and by their lengths, without decrypting
                // a single byte. Now the payload is one: Welcome + Commit +
                // relay-target in one triple field. The role is told apart by the recipient
                // (by `target_dest_hash`), not by an observer.
                //
                // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: no owner field rides
                // the burst. The Welcome names its owner in its GroupContext
                // (owner binding), which saves the 2108 B anchor and leaves
                // nothing recipient- or owner-specific in the payload.
                let mut burst_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    Vec::with_capacity(existing_targets.len() + 1);
                if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    burst_targets.push((*recipient_dest, recipient_pub.clone()));
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_resp processed but no path for welcome — drop",
                    );
                }
                burst_targets.extend(existing_targets.iter().cloned());
                // TASK-234: one list for the whole burst, so every recipient
                // still gets the same payload.
                let (joined, queued): (Vec<_>, Vec<_>) =
                    existing_targets.iter().partition(|(_, member_pub)| {
                        !group_registry
                            .awaits_welcome_ack(&out.group_id, &member_pub.sign_pub_bytes())
                    });
                let addresses = |members: Vec<&([u8; ADDRESS_LEN], _)>| -> Vec<[u8; ADDRESS_LEN]> {
                    members.into_iter().map(|(dest, _)| *dest).collect()
                };
                let forwarders = crate::welcome_forwarders::pick(
                    &addresses(joined),
                    &addresses(queued),
                    new_member_dest,
                );
                // GROUP-BURST-OVERFLOWS-RADIO-QUEUE: spread the salvo out in
                // time instead of one synchronous broadcast to all
                // addressees at once — see `GROUP_BURST_FANOUT_PACING`.
                for (i, (dest_hash, member_pub)) in burst_targets.iter().enumerate() {
                    if i > 0 {
                        tokio::time::sleep(GROUP_BURST_FANOUT_PACING).await;
                    }
                    let signed_lxmf = match min_lxmf::build_mls_add_burst(
                        me,
                        *dest_hash,
                        now_f64,
                        new_member_dest,
                        &out.welcome_bytes,
                        &out.group_id,
                        &out.commit_bytes,
                        &forwarders,
                    ) {
                        Ok(w) => w,
                        Err(e) => {
                            note_group_meta_refused(tx, &out.group_id, dest_hash, e);
                            continue;
                        }
                    };
                    send_opportunistic(
                        transport,
                        me,
                        *dest_hash,
                        member_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(dest_hash),
                        group = %hex::encode(&out.group_id),
                        new_epoch = out.new_epoch,
                        "F6 add-burst: one burst packet sent opportunistically",
                    );
                }
                // GROUP-FS F6 S3: record the outstanding fan-outs
                // (1× Welcome to the new member + N× Commit to the existing ones).
                // The 60 s tick repeats the un-acked ones; the ack rule is a successful
                // decrypt from target_epoch.
                let now_ms = clock.unix_ms_i64();
                group_registry.record_outstanding(
                    out.group_id.clone(),
                    out.new_member_credential.clone(),
                    crate::group::session::FanoutKind::Welcome(out.welcome_bytes.as_slice().into()),
                    out.new_epoch,
                    now_ms,
                );
                // One shared payload for every existing member, not a copy each.
                let commit: std::sync::Arc<[u8]> = out.commit_bytes.as_slice().into();
                for cred in &out.existing_members_credentials {
                    group_registry.record_outstanding(
                        out.group_id.clone(),
                        cred.clone(),
                        crate::group::session::FanoutKind::Commit(commit.clone()),
                        out.new_epoch,
                        now_ms,
                    );
                }
                // `F4-PREJOIN`: kp_resp spent the pending invite and created a queue
                // of retries. Both items survive a restart only from here.
                group_registry.persist_prejoin(me, store);

                // GROUP-FS F6 S4 (member-relay fan-out) is no longer sent as a separate
                // packet: `min:mls_welcome_relay` travelled INSIDE the salvo packet above —
                // the same one the newcomer received. The meaning is kept
                // (an existing member forwards the Welcome to the newcomer if the owner does not
                // know its path), and there is no second packet per member any more.
                emit(
                    tx,
                    NodeEvent::GroupMemberAdded {
                        group_id: out.group_id,
                        member_dest_hash: *new_member_dest,
                        new_epoch: out.new_epoch,
                    },
                );
            }
            Ok(None) => {
                // No pending invite → silent drop (forge protection).
                tracing::debug!(
                    peer = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F4: kp_resp without pending-invite — silent drop",
                );
            }
            Err(crate::group::session::GroupRegistryError::InviteTooLarge {
                group_id,
                refused,
            }) => {
                report_invite_too_large(tx, group_id, sender_dest, refused);
            }
            Err(e) => warn!(error = ?e, "handle_kp_response failed"),
        }
        return true;
    }

    // (3) Incoming mls_welcome: join + emit GroupCreated.
    if let Some(welcome_bytes) = lxmf.mls_welcome.as_deref() {
        if let Some((group_id, epoch)) = accept_welcome(
            &clock,
            tx,
            store,
            me,
            path_table,
            group_registry,
            welcome_bytes,
            lxmf.source_hash,
        ) {
            // `GROUP-CONTROL-NO-APPLY-ACK`: unicast "applied" back to
            // whoever delivered this Welcome (decision 2026-09-14, a1) — no
            // path to them ⇒ we simply can't ack faster than their own
            // OUTSTANDING_RETRY_MIN_MS cadence this time.
            if let Some((dest, pub_id)) = source_resolved.as_ref() {
                let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                send_opportunistic(
                    transport,
                    me,
                    *dest,
                    pub_id,
                    &signed,
                    blocked_sends,
                    tx,
                    store,
                    clock.unix_ms_i64(),
                    push,
                )
                .await;
            }
        }
        return true;
    }

    // (4) GROUP-FS F6 S2: incoming mls_commit. Pre-parse group_id from the
    // commit bytes (without provider state) inside `apply_commit_for_group`
    // → session lookup → apply_commit → save_cas. Unknown group ⇒ silent
    // drop (either stale, or a commit for a group we are not in).
    // SEC-5 strip has already discarded the unverified commit at the `from_parsed` level.
    //
    // GROUP-BURST-SORTS-RECIPIENTS: the add-member salvo carries the commit and
    // welcome_relay in ONE packet, identical for all recipients. The role of the
    // recipient is read from `target_dest_hash`: if it is us ⇒ we are the newcomer, and
    // the commit is not ours — its result is already inside the Welcome, and we do not yet
    // have the session to apply it to.
    let burst_targets_me = lxmf
        .welcome_relay
        .as_ref()
        .is_some_and(|r| r.target_dest_hash == my_lxmf_dest_hash(me));
    if let Some(commit_bytes) = lxmf.mls_commit.as_deref().filter(|_| !burst_targets_me) {
        // HUNT-C2: actor = the LXMF sender of the commit. `owner_dest_hash` is written
        // from the welcome's `source_hash` ⇒ owner commits go straight through the owner pin.
        //
        // The gate also binds the MLS committer to the sender's
        // announce-verified key. `verified` (SEC-5) needs this very path
        // entry, so a commit that got here has one; without it nothing binds
        // the committer, and the commit is dropped.
        let applied = match source_resolved.as_ref() {
            Some((_, sender_pub)) => group_registry.apply_commit_for_group(
                me,
                commit_bytes,
                &lxmf.source_hash,
                &lxmf.source_hash,
                &sender_pub.sign_pub_bytes(),
                store,
                clock.unix_ms_i64(),
            ),
            None => {
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    "TASK-121: commit sender has no path entry — committer unbound, drop",
                );
                Ok(None)
            }
        };
        match applied {
            Ok(Some(out)) => {
                emit(
                    tx,
                    NodeEvent::GroupCommitApplied {
                        group_id: out.group_id.clone(),
                        new_epoch: out.new_epoch,
                    },
                );
                if out.vouched {
                    emit(
                        tx,
                        NodeEvent::GroupLivenessConfirmed {
                            group_id: out.group_id.clone(),
                        },
                    );
                }
                for (dest, role) in &out.role_changes {
                    emit(
                        tx,
                        NodeEvent::GroupRoleChanged {
                            group_id: out.group_id.clone(),
                            target_dest_hash: *dest,
                            new_role: role.to_u8(),
                        },
                    );
                }
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&out.group_id),
                    new_epoch = out.new_epoch,
                    "GROUP-FS F6: commit applied + event emitted",
                );
                // `GROUP-CONTROL-NO-APPLY-ACK`: unicast "applied" back to
                // whoever delivered this Commit (decision 2026-09-14, a1) —
                // mirror the Welcome-side ack above. No path to them ⇒ their
                // own OUTSTANDING_RETRY_MIN_MS cadence is what carries it.
                if let Some((dest, pub_id)) = source_resolved.as_ref() {
                    let signed =
                        min_lxmf::build_group_ack(me, *dest, now_f64, &out.group_id, out.new_epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
                release_held_catchups(clock, tx, spool, store, group_registry, &out.group_id);
                // GROUP-FS F6 S3: flush of buffered app messages —
                // a re-decrypt after the epoch has advanced. This
                // closes the app-msg-before-commit ordering on the mesh relay.
                let buffered = group_registry.flush_buffered_for_group(&out.group_id);
                if !buffered.is_empty() {
                    // The senders these messages prove alive.
                    let mut senders: Vec<Vec<u8>> = Vec::new();
                    if let Some(session) = group_registry.session_mut(&out.group_id) {
                        let mut decrypted = Vec::new();
                        // TASK-220: still ahead ⇒ waits for the next Commit;
                        // otherwise never opens ⇒ named to its carrier.
                        let mut still_ahead = Vec::new();
                        let mut lost = Vec::new();
                        let mut opened = Vec::new();
                        for b in buffered {
                            match session.decrypt_with_sender(&b.ciphertext) {
                                Ok((plaintext, sender_cred)) => {
                                    opened.push(b.ciphertext);
                                    decrypted.push((b.sender_hint, plaintext, sender_cred));
                                }
                                Err(e) => {
                                    if let Some(sink) = tx.as_ref() {
                                        sink.note_group_decrypt_failed(&e);
                                    }
                                    if waits_for_commit(session, &b.ciphertext) {
                                        still_ahead.push(b);
                                    } else {
                                        lost.push(b);
                                    }
                                }
                            }
                        }
                        // Opened first: a second copy in the same flush is
                        // no loss.
                        for ciphertext in &opened {
                            group_registry.note_opened(ciphertext);
                        }
                        for b in still_ahead {
                            group_registry.buffer_app_msg(
                                out.group_id.clone(),
                                b.ciphertext,
                                b.sender_hint,
                                clock.unix_ms_i64(),
                            );
                        }
                        for b in lost {
                            group_registry.queue_nack(b.sender_hint, &out.group_id, &b.ciphertext);
                        }
                        let mut redelivered = 0;
                        for (carrier, plaintext, sender_cred) in decrypted {
                            // TASK-208: the author is the MLS sender, not the carrier.
                            let author = resolve_author(
                                group_registry,
                                path_table,
                                &out.group_id,
                                &sender_cred,
                            );
                            senders.push(sender_cred.clone());
                            let Some((msg_ts_ms, body)) = crate::group::app::parse_live(&plaintext)
                            else {
                                warn_unframed(&out.group_id, carrier);
                                continue;
                            };
                            // TASK-170 §5: a redelivered message keeps its
                            // sender's stamp, not the moment of the flush.
                            if deliver_group_message(
                                group_registry,
                                store,
                                tx,
                                spool,
                                &out.group_id,
                                author,
                                &sender_cred,
                                msg_ts_ms,
                                body.to_vec(),
                                clock.unix_ms_i64(),
                            ) {
                                redelivered += 1;
                            }
                        }
                        tracing::debug!(
                            group = %hex::encode(&out.group_id),
                            redelivered,
                            "GROUP-FS F6 S3: buffered app-msgs re-decrypted",
                        );
                    } else {
                        tracing::warn!(
                            group = %hex::encode(&out.group_id),
                            "GROUP-FS F6: session gone after apply_commit; skipping redeliver"
                        );
                    }
                    for sender_cred in &senders {
                        note_group_sender(group_registry, &out.group_id, sender_cred, store, tx);
                    }
                    send_group_nacks(
                        clock,
                        tx,
                        me,
                        transport,
                        path_table,
                        group_registry,
                        blocked_sends,
                        store,
                        push,
                    )
                    .await;
                }
            }
            Ok(None) => {
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F6: commit for an unknown group / malformed — silent drop",
                );
            }
            Err(crate::group::session::GroupRegistryError::PastEpoch { group_id, epoch }) => {
                // TASK-259: a retry of a Commit this node is past — its ack
                // was lost. Ack again to the deliverer, if it is a member,
                // or it retries the Commit until the entry expires.
                let member = source_resolved.as_ref().filter(|(_, public)| {
                    group_registry.session(&group_id).is_some_and(|session| {
                        session.has_member_signature_key(&public.sign_pub_bytes(), None)
                    })
                });
                if let Some((dest, pub_id)) = member {
                    let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
            }
            Err(e) => warn!(error = ?e, "apply_commit_for_group failed"),
        }
        // One packet of the salvo carries both fields: exiting here would mean not
        // forwarding the Welcome to the newcomer. Further — arm (4b).
        if lxmf.welcome_relay.is_none() {
            return true;
        }
    }

    // (4b) GROUP-FS F6 S4: incoming mls_welcome_relay. Forge-protection
    // 2nd level: peek group_id from welcome_bytes → check membership;
    // only a current member may forward. Forward = build a plain
    // `min:mls_welcome` to target_dest_hash (HIT-only). Failures
    // (malformed peek / not a member / no path to the target) — silent drop.
    //
    // `[SEC-1-P1-welcome-relay-records-relayer]` is closed differently than before:
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE (D4a) — the relayer forwards the
    // owner's Welcome bytes as a plain `min:mls_welcome`, and the newcomer
    // reads the owner from the owner binding inside them. A relayer cannot
    // change the binding (openmls verifies the GroupInfo signature and the
    // tree against the GroupContext), and a Welcome he produces from his own
    // session is refused because its signer is not the owner the binding
    // names (F1a, `join_welcome`; `tests/welcome_owner_binding.rs`).
    if let Some(ref relay) = lxmf.welcome_relay {
        let target = relay.target_dest_hash;
        // GROUP-BURST-SORTS-RECIPIENTS: target = us ⇒ this is OUR Welcome, simply
        // arrived in the form of a salvo (the owner sends the same packet to all
        // recipients so that the relay does not read roles by the number and length of packets).
        // There is nothing to forward to oneself — we accept it with the same `accept_welcome` as
        // an ordinary `min:mls_welcome`: the owner checks and the TOFU pin must be exactly the
        // same, otherwise the new form would be a bypass of the old checks.
        if target == my_lxmf_dest_hash(me) {
            if let Some((group_id, epoch)) = accept_welcome(
                &clock,
                tx,
                store,
                me,
                path_table,
                group_registry,
                &relay.welcome_bytes,
                lxmf.source_hash,
            ) {
                // `GROUP-CONTROL-NO-APPLY-ACK`: this is the actual first-hop
                // path a newcomer joins through (GROUP-BURST-SORTS-RECIPIENTS
                // — the owner's burst wraps the newcomer's own Welcome as a
                // `min:mls_welcome_relay` targeted at them, not a bare
                // `min:mls_welcome`). Mirror arm (3)'s ack-send here too, or
                // the owner never learns the newcomer actually joined.
                if let Some((dest, pub_id)) = source_resolved.as_ref() {
                    let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
            }
            return true;
        }
        // group_id is explicit on the wire (the Welcome is not peeked — it encrypts
        // group_info). Forge protection — am_member_of(group_id from the wire).
        let group_id = &relay.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay for a NOT-our group — drop (forge-protection)",
            );
            return true;
        }
        // TASK-304 node1-1: and the sender is a member too, as in `mls_left`.
        // `group_id` travels in plain text, so the check above alone let a
        // stranger who saw one relay frame use a member as a forwarding leg.
        // The source is signature-verified (SEC-5); no path is needed to
        // name it, and a member whose path this node lacks still relays.
        if !group_registry.is_member(group_id, &lxmf.source_hash, &lxmf.source_hash) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay from a non-member — drop (sender-membership)",
            );
            return true;
        }
        // TASK-234: only the members the owner named forward; with every
        // member forwarding, a join cost the group's size squared.
        if !relay.forwarders.contains(&my_lxmf_dest_hash(me)) {
            tracing::debug!(
                target = %hex::encode(target),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay — not named to forward",
            );
            return true;
        }
        // HIT-only forward: look up the target in path_table. If there is none — drop
        // (another member may relay it, or the S3 retry will push it later).
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
            .destinations()
            .find_map(|(d, entry)| (*d == target).then(|| (*d, entry.public_identity.clone())));
        let Some((dest_hash, target_pub)) = resolved else {
            tracing::debug!(
                target = %hex::encode(target),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay forward — no path to target",
            );
            return true;
        };
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 3 was closed by the decision
        // of 2026-09-02: **ANY member may forward someone else's Welcome**,
        // the role is deliberately not read here.
        //
        // Narrowing to the owner/admins was written and then withdrawn, not "we did not get
        // to it". It buys no authorisation: an ordinary member cannot pass itself off as the
        // owner via a Welcome — the owner is named by the binding
        // inside the Welcome, and a Welcome from its own session is rejected by
        // check of the signer (F1a), regardless of who was
        // the carrier (`tests/welcome_owner_binding.rs`). It would buy
        // only metadata (fewer nodes know that X is invited to group G), and
        // it would cost up to 0.444 joins on a chain of 6 nodes at 2% loss per
        // hop (measured on `min-sim`, `examples/welcome_relay_cost.rs`).
        //
        // ⚠️ Do not confuse with INVITE: the right to add a member is role-based and lives
        // not here but with every recipient in `apply_commit_gated`
        // (`can(actor_role, Invite, ...)`). The carrier of a Commit does not create it.
        // If the narrowing is ever brought back — that is a decision about metadata, not
        // about access, and its price is to be measured with the same instrument.
        //
        // TASK-234 (decision 2026-10-05) narrows who forwards for the wire's
        // sake, still without reading a role: the owner names
        // `WELCOME_FORWARDERS` recipients in the burst, and only they forward
        // (the check below the membership one).
        let signed_lxmf =
            match min_lxmf::build_mls_welcome(me, dest_hash, now_f64, &relay.welcome_bytes) {
                Ok(w) => w,
                Err(e) => {
                    note_group_meta_refused(tx, group_id, &dest_hash, e);
                    return true;
                }
            };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &target_pub,
            &signed_lxmf,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        if let Some(sink) = tx {
            sink.note_welcome_relay_forwarded();
        }
        tracing::debug!(
            target = %hex::encode(dest_hash),
            group = %hex::encode(group_id),
            "GROUP-FS F6 S4: welcome_relay forwarded as mls_welcome",
        );
        return true;
    }

    // (4c) GROUP-FS F8 S2: incoming min:mls_left — a UI hint "the sender left
    // the group". NOT an MLS Commit; the receiver does NOT advance the epoch automatically
    // (`GROUP-SELF-REMOVE-NO-PROPOSAL`). Forge protection — a double
    // check: (1) we are a current member of the corresponding group
    // (am_member_of); (2) SEC-1 F8 hardening — the sender is also a current member
    // (is_member by the path-resolved LXMF dest_hash). The SEC-5 strip has already discarded
    // unverified ones at the `from_parsed` level. Without (2) a valid LXMF node
    // outside the group could forge mls_left and provoke a phantom
    // GroupMemberLeft hint.
    if let Some(ref group_id) = lxmf.mls_left {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F8 S2: mls_left for a not-our group — drop",
            );
            return true;
        }
        // SEC-1 F8: path-resolved sender LXMF dest_hash for the membership check
        // (roster keyed by LXMF dest_hash, not identity_hash). If the path is
        // unknown — the sender is not attributable → drop (mirror of the kp_req arm).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left without path for sender — drop (cannot attribute)",
            );
            return true;
        };
        if !group_registry.is_member(group_id, sender_dest, &lxmf.source_hash) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left from a non-member of the group — drop (sender-membership)",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::GroupMemberLeft {
                group_id: group_id.clone(),
                member_identity_hash: lxmf.source_hash,
            },
        );
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            "GROUP-FS F8 S2: GroupMemberLeft hint emitted",
        );
        return true;
    }

    // (4d) GROUP-FS F9 S3: incoming min:mls_kicked — an owner notice "you have
    // been removed from the group". Forge protection: must be a current member of the
    // corresponding group (am_member_of); the SEC-5 strip has already discarded
    // unverified. SEC-1 P1: + sender == owner_dest_hash. Fail-closed: legacy
    // entries without a recorded owner (owner_dest_hash=None from a
    // V1/V2 blob) drop mls_kicked, so as not to open a hole for
    // backward compatibility.
    //
    // Effect: tombstone-leave (mirror of NodeCommand::LeaveGroup but without
    // fan-out) → previous_membership=true sticky + drop in-memory entry.
    if let Some(ref group_id) = lxmf.mls_kicked {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F9 S3: mls_kicked for a not-our group — drop",
            );
            return true;
        }
        // SEC-1 P1: sender-is-owner check (fail-closed).
        match group_registry.group_owner_dest_hash(group_id) {
            Some(owner) if owner == lxmf.source_hash => { /* authentic kick */ }
            Some(owner) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    owner = %hex::encode(owner),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked sender != owner — drop (forge attempt)",
                );
                return true;
            }
            None => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked for a legacy entry without owner — drop (fail-closed)",
                );
                return true;
            }
        }
        match group_registry.leave_group(group_id, store) {
            Ok(outcome) => {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_catchup_held_expired_left(outcome.held_catchups);
                }
                emit(
                    tx,
                    NodeEvent::GroupKicked {
                        group_id: group_id.clone(),
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: GroupKicked tombstoned",
                );
            }
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: leave_group on kicked failed",
                );
            }
        }
        return true;
    }

    // (4d-ter) GROUP-ROLES S6c: incoming min:member_block — verified signed
    // admin-block/unblock of a member. Forge/authz-
    // protection mirrors role_change: (1) we are a member of the group; (2) the sender is path-
    // attributable; (3) can(actor, Kick, target) + hierarchy enforced inside
    // apply_member_block (actor default Member ⇒ a forgery is dropped); LWW by the
    // signed ts (replay drop). The SEC-5 strip has already discarded unverified
    // (member_block=None for !verified).
    if let Some(ref mb) = lxmf.member_block {
        let group_id = &mb.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block for a not-our group — drop",
            );
            return true;
        }
        let Some((actor_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block without path for sender — drop (cannot attribute)",
            );
            return true;
        };
        match group_registry.apply_member_block(
            group_id,
            actor_dest,
            &lxmf.source_hash,
            &mb.target_dest_hash,
            mb.blocked,
            // The signed LXMF timestamp = the LWW token (under Ed25519 ⇒ a relayer/
            // replayer cannot forge it; convergence + replay drop).
            // ROLE-LWW-TS-ATTACKER-CHOSEN: the same ceiling as for role_change
            // — otherwise one block with `ts = 1e18` would not be cleared by any unblock.
            crate::group::session::clamp_lww_ts(lxmf.timestamp, now_f64),
            store,
        ) {
            Ok(Some(applied_blocked)) => {
                emit(
                    tx,
                    if applied_blocked {
                        NodeEvent::GroupMemberBlocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            inserted: true,
                        }
                    } else {
                        NodeEvent::GroupMemberUnblocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            removed: true,
                        }
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = applied_blocked,
                    "GROUP-ROLES S6c: member_block applied",
                );
            }
            Ok(None) => {
                tracing::debug!(
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    "GROUP-ROLES S6c: member_block no-op (same state / stale-ts / replay)",
                );
            }
            Err(reason) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = mb.blocked,
                    reason = ?reason,
                    "GROUP-ROLES S6c: member_block rejected — drop (fail-closed)",
                );
            }
        }
        return true;
    }

    // (4e) GROUP-FS F10 S4: incoming `min:qr_invite` from a scanner. Owner-side
    // consumption of the token: if valid + not expired + the scanner is NOT in admin-block —
    // we run the standard AddGroupMember flow (register_pending_invite +
    // kp_req fan-out). The token is already strictly 32 bytes thanks to parse_qr_invite_slice;
    // the SEC-5 strip discarded unverified ones.
    //
    // `lxmf.source_hash` is the sender's identity_hash; resolve via path_table
    // into the LXMF dest_hash (mirror of the kp_req handler pattern).
    if let Some(ref token_bytes) = lxmf.qr_invite_token {
        let Some((scanner_dest, recipient_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F10 S4: qr_invite incoming but no path for sender — drop",
            );
            return true;
        };
        let scanner_dest = *scanner_dest;
        let recipient_pub = recipient_pub.clone();
        let now_ms = clock.unix_ms_i64();
        let Some(group_id) = group_registry.consume_invite_token(token_bytes, now_ms) else {
            tracing::debug!(
                source = %hex::encode(scanner_dest),
                "GROUP-FS F10 S4: qr_invite token unknown/expired — drop",
            );
            return true;
        };
        // Admin-block: if the scanner was blocked — silent drop without AddGroupMember.
        if group_registry.is_blocked(&group_id, &scanner_dest) {
            tracing::info!(
                source = %hex::encode(scanner_dest),
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: qr_invite scanner blocked — drop",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::QrInviteAccepted {
                group_id: group_id.clone(),
                scanner_dest_hash: scanner_dest,
            },
        );
        // Standard AddGroupMember flow: register pending-invite + kp_req to the scanner.
        // The Invite right is asked about inside: the token was issued by us ourselves, so
        // on the standard path the actor is owner/admin, and the gate passes.
        if let Err(e) = group_registry.register_pending_invite(me, &group_id, scanner_dest, now_ms)
        {
            tracing::warn!(
                error = ?e,
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: register_pending_invite failed after qr_invite consume",
            );
            return true;
        }
        let signed = min_lxmf::build_kp_request(me, scanner_dest, now_f64);
        send_opportunistic(
            transport,
            me,
            scanner_dest,
            &recipient_pub,
            &signed,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        tracing::debug!(
            source = %hex::encode(scanner_dest),
            group = %hex::encode(&group_id),
            "GROUP-FS F10 S4: qr_invite consumed → kp_req sent",
        );
        return true;
    }

    // (5) GROUP-FS F5: incoming group application message. Session lookup
    // by group_id; Session::decrypt self-verifies the MLS level.
    if let Some(ref app) = lxmf.group_msg {
        let Some(session) = group_registry.session_mut(&app.group_id) else {
            if let Some(sink) = tx.as_ref() {
                sink.note_group_msg_unknown_group();
            }
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(&app.group_id),
                "GROUP-FS F5: app_msg for an unknown group — drop",
            );
            return true;
        };
        match session.decrypt_with_sender(&app.ciphertext) {
            Ok((plaintext, sender_cred)) => {
                // `GROUP-CONTROL-NO-APPLY-ACK`: narrowed ack — a successful
                // decrypt only proves ITS OWN sender reached this epoch, not
                // every outstanding target in the group (the bug this line
                // replaces: `ack_outstanding_for_group` cleared retries even
                // for members who never received anything, maintainer diagnosis
                // 2026-09-14). `sender_cred` comes from MLS `decrypt`
                // itself, not the LXMF envelope's `source_hash` — a relay
                // could carry the packet without being its MLS sender.
                let observed_epoch = session.current_epoch();
                group_registry.note_opened(&app.ciphertext);
                let acked = group_registry.ack_outstanding_for_target(
                    &app.group_id,
                    &sender_cred,
                    observed_epoch,
                );
                if acked > 0 {
                    tracing::debug!(
                        group = %hex::encode(&app.group_id),
                        observed_epoch,
                        acked,
                        "GROUP-FS F6 S3: outstanding fan-outs acked (app-msg)",
                    );
                }
                note_group_sender(group_registry, &app.group_id, &sender_cred, store, tx);
                // TASK-208: the author is the MLS sender, not the carrier.
                let author =
                    resolve_author(group_registry, path_table, &app.group_id, &sender_cred);
                let Some((msg_ts_ms, body)) = crate::group::app::parse_live(&plaintext) else {
                    warn_unframed(&app.group_id, lxmf.source_hash);
                    return true;
                };
                // F5-group-history-ffi: persist incoming before emit; TASK-170 §5:
                // the row's time is the sender's stamp.
                let delivered = deliver_group_message(
                    group_registry,
                    store,
                    tx,
                    spool,
                    &app.group_id,
                    author,
                    &sender_cred,
                    msg_ts_ms,
                    body.to_vec(),
                    clock.unix_ms_i64(),
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    delivered,
                    "GROUP-FS F5: app_msg decrypted",
                );
            }
            Err(e) => {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_decrypt_failed(&e);
                }
                // GROUP-FS F6 S3: a message of an epoch ahead of ours waits
                // for its Commit; the flush after `apply_commit` retries it.
                // TASK-220: anything else never opens — no past epoch
                // secrets are kept, and a generation out of the window stays
                // out — so its carrier, which already holds our delivery
                // proof, hears of the loss instead.
                let ahead = waits_for_commit(session, &app.ciphertext);
                if ahead {
                    group_registry.buffer_app_msg(
                        app.group_id.clone(),
                        app.ciphertext.clone(),
                        lxmf.source_hash,
                        clock.unix_ms_i64(),
                    );
                } else {
                    group_registry.queue_nack(lxmf.source_hash, &app.group_id, &app.ciphertext);
                }
                send_group_nacks(
                    clock,
                    tx,
                    me,
                    transport,
                    path_table,
                    group_registry,
                    blocked_sends,
                    store,
                    push,
                )
                .await;
                tracing::debug!(
                    error = ?e,
                    ahead,
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    "GROUP-FS F6 S3: app_msg decrypt failed",
                );
            }
        }
        return true;
    }

    // (5b) TASK-170 §5: deferred group messages, sent in the sender's PQ
    // pair rather than re-encrypted in MLS.
    if let Some(catchup) = &lxmf.group_catchup {
        let source = source_resolved.as_ref().map(|(_, public)| public);
        let pairs = &push.pairs.registry;
        // TASK-245 step 4: a catch-up a node kept may be as old as the
        // node keeps it.
        let max_age_ms = if from_storage_node {
            crate::group::app::GROUP_CATCHUP_STORED_MAX_AGE_MS
        } else {
            crate::group::app::GROUP_CATCHUP_MAX_AGE_MS
        };
        receive_group_catchup(
            clock,
            tx,
            spool,
            store,
            group_registry,
            pairs,
            lxmf,
            catchup,
            source,
            max_age_ms,
        );
        return true;
    }

    // (5c) TASK-220: a member names group messages of ours it can never
    // open; what is kept goes again as a catch-up over the pair.
    if let Some(nack) = &lxmf.group_nack {
        resend_on_group_nack(
            clock,
            tx,
            me,
            transport,
            source_resolved.as_ref(),
            nack,
            group_registry,
            blocked_sends,
            store,
            push,
        )
        .await;
        return true;
    }

    // (6) `GROUP-CONTROL-NO-APPLY-ACK`: incoming `min:group_ack` — a member
    // confirms it decrypted+applied the Welcome/Commit we sent it, at
    // `epoch`. Unicast, receiver-only (decision 2026-09-14): resolve the
    // acker's MLS credential the same way `sign_admin_cert` does
    // (`credential_of`) and clear only THAT target's outstanding entry —
    // this is the primary ack signal (a1), narrower than the app-msg path
    // above by construction (one dest ⇒ one credential ⇒ one entry).
    if let Some(ack) = &lxmf.group_ack {
        let Some(cred) = group_registry.credential_of(&ack.group_id, lxmf.source_hash) else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(&ack.group_id),
                "GROUP-CONTROL-NO-APPLY-ACK: group_ack from an unknown in group dest — drop",
            );
            return true;
        };
        let acked = group_registry.ack_outstanding_for_target(&ack.group_id, &cred, ack.epoch);
        if acked > 0 {
            // UI two-state transition (decision 2026-09-14): "Invited" → "In group",
            // no intermediate state.
            emit(
                tx,
                NodeEvent::GroupMemberJoinConfirmed {
                    group_id: ack.group_id.clone(),
                    member_dest_hash: lxmf.source_hash,
                    epoch: ack.epoch,
                },
            );
        }
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(&ack.group_id),
            epoch = ack.epoch,
            acked,
            "GROUP-CONTROL-NO-APPLY-ACK: group_ack processed",
        );
        return true;
    }

    false
}
