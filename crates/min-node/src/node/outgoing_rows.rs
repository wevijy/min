// SPDX-License-Identifier: Apache-2.0
//! Outgoing rows: relay copies, store rows for outgoing messages and replay send ids.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// MSGR-GROUP G-S1: if an incoming channel post contains `rel_from`, and we are the owner of
/// the corresponding roster, we re-fan the post out to the remaining members (except self and
/// `rel_from`).
///
/// `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: the previous revision of this header claimed that
/// sender-verify had already been done above and only the membership check remained here. The
/// first half is wrong: the `source_hash` of the signer comes up, but `rel_from` is set by the
/// sender itself (`min-lxmf/src/build.rs`), and the function did not compare them: the count of
/// `source_hash` in its body was **0**. The comparison is now here, and it stands BEFORE the
/// fan-out.
/// SYNC phase of the relay: prepare the copies for distribution. The store is `!Send`, so
/// everything that needs a reference to it is done before the `.await`.
///
/// TASK-383: a copy carries the author's own timestamp, so a second relay of one post (the
/// author resent it, the owner replayed it) is byte for byte the first and the member keeps it
/// once; the member's dedup key names the author, so two authors' stamps do not meet.
pub(super) fn prepare_relay_copies(
    lxmf: &crate::events::LxmfOutcome,
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<RelayCopy> {
    // The author check below: `source_hash` is proven by the signature. For an unverified
    // outcome, `LxmfOutcome::from_parsed` zeroes both `channel_id` and `relayed_from` (SEC-5), so
    // today it does not reach here at all, but the invariant on which the attribution rests is
    // named here, not in a comment on a neighbouring module.
    if !lxmf.verified {
        return Vec::new();
    }
    let Some(roster_id_hex) = lxmf.channel_id.as_deref() else {
        return Vec::new();
    };
    let Some(rel_from_hex) = lxmf.relayed_from.as_deref() else {
        return Vec::new();
    };
    if roster_id_hex.len() != 32 || rel_from_hex.len() != 64 {
        return Vec::new();
    }
    let mut rid = [0u8; 16];
    if hex::decode_to_slice(roster_id_hex, &mut rid).is_err() {
        return Vec::new();
    }
    let me_identity = me.public().to_bytes();
    let row = match store.roster_get(&rid) {
        Ok(Some(r)) => r,
        _ => return Vec::new(),
    };
    // S8c: owner_identity is stored as a 2016 B hybrid; the membership match goes by the core
    // prefix [..64] (stable in the 64 B core and the 2016 B hybrid). Addressing is separate, by
    // the full hybrid (see the relay loop below).
    if row.owner_identity.get(..64) != Some(&me_identity[..]) {
        return Vec::new();
    }
    // rel_from = the 32 B Ed25519 verifying key of the author (REL_FROM_HEX_LEN=64 hex, guard
    // above).
    // The membership match goes by the Ed25519 half of member_identity
    // (core-layout = X25519[0..32] || Ed25519[32..64]); Ed25519-pub
    // uniquely identifies a member.
    let mut rel_from_bytes = [0u8; 32];
    if hex::decode_to_slice(rel_from_hex, &mut rel_from_bytes).is_err() {
        return Vec::new();
    }
    let members = match store.roster_list_members(&rid) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "relay: roster_list_members failed");
            return Vec::new();
        }
    };
    // rel_from must be a real member (forgery protection). We compare the 32 B Ed25519 against
    // the Ed25519 half of member_identity ([32..64] of the core).
    let Some(author_member) = members
        .iter()
        .find(|m| m.member_identity.get(32..64) == Some(&rel_from_bytes[..]))
    else {
        warn!(roster = %roster_id_hex, "relay: rel_from ∉ members — drop");
        return Vec::new();
    };
    // `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: the check above answers the question "does such an
    // author exist", not "is it he who sent this", and nobody asked the second. The message itself
    // names the author, and it was signed by the one whose `source_hash` is in the wire; the owner,
    // however, rebuilt the post with HIS signature (`build_channel_post_relayed`) under a foreign
    // attribution and distributed it to all members. So any member could impersonate any other, and
    // moderation (`roster_is_blocked`) was bypassed by changing the claimed author.
    //
    // The author's address is derived from the same `member_identity` by which the fan-out
    // addressing is built below, so neither path_table nor the Store is needed for the comparison.
    let author_delivery =
        min_identity::PublicIdentity::from_hybrid_bytes(&author_member.member_identity)
            .ok()
            .and_then(|p| min_identity::Destination::single_input(&p, "lxmf", &["delivery"]).ok())
            .map(|d| d.hash);
    if author_delivery != Some(lxmf.source_hash) {
        warn!(
            roster = %roster_id_hex,
            source = %hex::encode(lxmf.source_hash),
            "relay: the claimed author did not sign this message — drop"
        );
        return Vec::new();
    }
    // A-S4-group-wire S3 (D4): owner-only moderation of the channel. If the author is blocked in
    // this roster, we do NOT relay the post (the block check comes BEFORE the re-fan-out). A read
    // error of the block table ⇒ fail-closed drop (like the other store errors in this function).
    match store.roster_is_blocked(&rid, &rel_from_bytes) {
        Ok(true) => {
            warn!(roster = %roster_id_hex, "relay: author blocked by the owner — drop");
            return Vec::new();
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "relay: roster_is_blocked failed — drop");
            return Vec::new();
        }
    }
    let timestamp = lxmf.timestamp;

    let mut out = Vec::new();
    for member in members {
        // We skip ourselves (the owner, 64 B core) and the author (rel_from, 32 B Ed25519 against
        // [32..64]): we do not relay the post to them.
        if member.member_identity.get(..64) == Some(&me_identity[..])
            || member.member_identity.get(32..64) == Some(&rel_from_bytes[..])
        {
            continue;
        }
        // S8c: member_identity = hybrid (2016 B) ⇒ BOUND ⇒ dest = the binding address on which
        // the member actually listens.
        let member_pub =
            match min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "relay: member identity invalid");
                    continue;
                }
            };
        let dest = match min_identity::Destination::single_input(&member_pub, "lxmf", &["delivery"])
        {
            Ok(d) => d,
            Err(e) => {
                warn!(error = %e, "relay: dest build failed");
                continue;
            }
        };
        let lxmf_bytes = min_lxmf::build_channel_post_relayed(
            me,
            dest.hash,
            timestamp,
            &lxmf.content,
            roster_id_hex,
            rel_from_hex,
        );
        out.push(RelayCopy {
            dest: dest.hash,
            identity: member_pub,
            wire: lxmf_bytes,
        });
    }
    out
}

/// One member's copy of a relayed channel post: the owner-signed LXMF.
pub(super) struct RelayCopy {
    pub(super) dest: [u8; ADDRESS_LEN],
    pub(super) identity: PublicIdentity,
    pub(super) wire: Vec<u8>,
}

/// ASYNC phase: TASK-170 §7.1 — the relayed copies go through the funnel; a
/// member with no prekey fit waits for its part B. A copy that went under a
/// pair or on an SPK keeps its wire, which a dead pair or a stale SPK sends
/// again (§7.3).
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_relay_copies<T: Transport>(
    copies: Vec<RelayCopy>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    store: &mut min_store::Store,
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    push: &mut MetaResourcePush<'_>,
) {
    for copy in copies {
        send_kept(
            transport,
            me,
            copy.dest,
            &copy.identity,
            copy.wire,
            events_tx,
            now_ms,
            store,
            blocked,
            push,
        )
        .await;
    }
}

/// TASK-170 §7.1, §7.3: send one signed LXMF through the funnel and keep it
/// as the resend payload of what went under the pair, so a dead pair sends
/// it again.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_kept<T: Transport>(
    transport: &T,
    me: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    signed_lxmf: Vec<u8>,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    store: &mut min_store::Store,
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    push: &mut MetaResourcePush<'_>,
) -> OpportunisticSend {
    let outcome = send_opportunistic(
        transport,
        me,
        dest,
        identity,
        &signed_lxmf,
        blocked,
        events_tx,
        store,
        now_ms,
        &mut *push,
    )
    .await;
    let key = min_identity::full_hash(&signed_lxmf);
    let payload = crate::pair::wait::WaitPayload::Wire(Arc::from(signed_lxmf));
    let recorded = push.pairs.proofs.attach_resend(&dest, &key, payload);
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
    outcome
}

/// TASK-170 §7.1: send the signed LXMF of outbox row `outbox_id` through the
/// funnel. A packet under the pair is proved like a classic one — its hash
/// goes to `proof_index` — and a send the bundle wait drops kills the row.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_signed_row<T: Transport>(
    send_id: String,
    outbox_id: i64,
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    signed_lxmf: Vec<u8>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) {
    match state.store.outbox_promote_to_in_flight(outbox_id) {
        Ok(true) => {}
        Ok(false) => {
            debug!(outbox_id, "signed row: not pending — skipped");
            return;
        }
        Err(e) => {
            warn!(error = %e, outbox_id, "signed row: promote_to_in_flight failed");
            return;
        }
    }
    let key = min_identity::full_hash(&signed_lxmf);
    let outcome = send_kept(
        transport,
        me,
        dest,
        identity,
        signed_lxmf,
        events_tx,
        now_ms,
        &mut state.store,
        &mut state.holds.blocked_sends,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resources.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    for packet in state.pairs.proofs.packets_of(&dest, &key) {
        record_outgoing_lxmf(outbox_id, dest, packet, &mut state.store, now_ms);
    }
    let status = match outcome {
        OpportunisticSend::Sent => SendStatus::Sending,
        // `Queued` went out with the row.
        OpportunisticSend::Held => return,
        OpportunisticSend::Dropped => {
            if let Err(e) = state
                .store
                .outbox_mark_dead(outbox_id, "the bundle wait is full")
            {
                warn!(error = %e, outbox_id, "signed row: mark_dead failed");
            }
            SendStatus::Failed {
                reason: "bundle-wait-full".into(),
            }
        }
    };
    emit(events_tx, NodeEvent::SendReceipt { send_id, status });
}

/// The outbox tick's half of [`OutboxRowStep::Seal`]: B's key from the path
/// table or the store; without one the row stays `pending` for a later
/// tick.
pub(super) async fn send_sealed_row<T: Transport>(
    row: SealRow,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) {
    let Some(identity) = crate::pq_bundle_session::bound_identity(
        &row.dest,
        &state.paths.path_table,
        Some(&state.store),
    ) else {
        debug!(
            outbox_id = row.outbox_id,
            dest = %hex::encode(row.dest),
            "signed row: no key for its peer yet — stays pending"
        );
        return;
    };
    send_signed_row(
        row.send_id,
        row.outbox_id,
        row.dest,
        &identity,
        row.signed_lxmf,
        me,
        transport,
        events_tx,
        now_ms,
        state,
    )
    .await;
}

/// MSGR-EDITDEL B4: the common handler of SendEdit/SendDelete. `new_content=Some` ⇒ edit,
/// `None` ⇒ delete. HIT-only first cut: on a path miss we emit SendStatus::Failed(reason="no
/// path").
/// In parallel it is applied to our outbox row via `outbox_set_edit`/`outbox_set_deleted` — the
/// owner-side mirror of what the recipient will get through the B3 dispatcher.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_send_edit_or_delete<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    target_ts_f64: f64,
    new_content: Option<String>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let path_table = &state.paths.path_table;
    let store = &mut state.store;
    let now_ms = clock.unix_ms_i64();
    // Self-apply to our outbox first (UX: the user sees "(edited)" instantly, even if it is a
    // path miss, since that is his own intention).
    if let Some(text) = new_content.as_deref() {
        if let Err(e) =
            store.outbox_set_edit(recipient_hash, target_ts_f64, text.as_bytes(), now_ms)
        {
            warn!(error = %e, "outbox_set_edit self-apply failed");
        }
    } else if let Err(e) = store.outbox_set_deleted(recipient_hash, target_ts_f64, now_ms) {
        warn!(error = %e, "outbox_set_deleted self-apply failed");
    }

    let Some(path_entry) = path_table.get(&recipient_hash) else {
        warn!(
            send_id = %send_id,
            dest = %hex::encode(recipient_hash),
            "edit/delete: no path — MISS resume = carry"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no path".into(),
                },
            },
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let timestamp = state.delivery.wire_clock.next(clock);

    let signed_lxmf = if let Some(text) = new_content.as_deref() {
        min_lxmf::build_edit_message(me, recipient_hash, timestamp, target_ts_f64, text)
    } else {
        min_lxmf::build_delete_message(me, recipient_hash, timestamp, target_ts_f64)
    };
    let outcome = send_kept(
        transport,
        me,
        recipient_hash,
        &recipient_pub,
        signed_lxmf,
        events_tx,
        now_ms,
        &mut state.store,
        &mut state.holds.blocked_sends,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resources.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    tracing::info!(
        send_id = %send_id,
        ?outcome,
        kind = if new_content.is_some() { "edit" } else { "delete" },
        "edit/delete sent"
    );
    if outcome == OpportunisticSend::Dropped {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "the bundle wait is full".into(),
                },
            },
        );
        return;
    }
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
}

/// R4b-integ: 4 random bytes for `prefix_random`/`resource_random`; the caller regenerates them
/// (`ResourceSender::new` — `RANDOM_HASH=4`/`MAPHASH=4`). Collision →
/// (retry ≤ 2, advisor R4a invariant). One draw for the peer tick's random shift
/// (`PROP-PEER-SYNC-DRIVER`, F3(c)).
/// The node's generator, unseeded, over the whole span the interval may slide.
pub(super) fn peer_sync_roll() -> u64 {
    use rand::RngExt;
    rand::rng().random_range(0..=2 * crate::peer_sync::PEER_SYNC_TICK_JITTER_MS)
}

pub(super) fn random4() -> [u8; 4] {
    use rand::Rng;
    let mut r = [0u8; 4];
    rand::rng().fill_bytes(&mut r);
    r
}

/// Generate a `send_id` for a replayed row that has no recorded identifier (a legacy schema v1
/// row).
/// The prefix `snd-replay-` distinguishes it from the `snd-` values generated by FFI in Phase 3a:
/// the caller on the Kotlin side may ignore receipts whose send_id it did not put into its tracking
/// map.
pub(crate) fn generate_replay_send_id() -> String {
    use rand::Rng;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    format!("snd-replay-{unix_ms}-{}", hex::encode(rnd))
}
