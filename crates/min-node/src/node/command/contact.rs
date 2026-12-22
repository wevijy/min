// SPDX-License-Identifier: Apache-2.0
//! Contact commands: resolve, forget, reset the ratchet, pull the PQ
//! bundle, open a PQ-Link.

use super::*;
use crate::events::SecretBytes;

/// [`NodeCommand::ForgetContact`].
pub(super) fn forget(
    state: &mut NodeLoopState,
    events_tx: &Option<EventSink>,
    peer_hash: [u8; ADDRESS_LEN],
) {
    // Contact-delete S2: atomic hard-wipe of the per-peer state
    // (Store + state.path_table + state.ratchet_registry). Step by step, not
    // transactionally across all three (the Store transaction guarantees its own
    // atomicity; the in-memory state inherits the Store outcome);
    // partial failure (Locked Store) → in-memory cleanup is still done
    // anyway, so that the peer does not "come back to life" via a path hit.
    let store_stats = match state.store.forget_contact(&peer_hash) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(
                peer = %hex::encode(peer_hash),
                error = %e,
                "ForgetContact: Store wipe failed (locked?); in-memory cleanup happens \
                    anyway"
            );
            // TASK-274: the app dropped the chat at once; the rows stay and
            // would come back after a restart.
            emit(
                events_tx,
                NodeEvent::CommandRefused {
                    command: RefusedCommand::ForgetContact { peer_hash },
                    reason: e.to_string(),
                },
            );
            None
        }
    };
    // TASK-598: the pair's addresses stop being ours with the contact, store
    // refusal or not — a deleted contact must not find us.
    state.rendezvous.forget(&peer_hash);
    let path_removed = state.paths.path_table.remove(&peer_hash);
    let ratchet_removed = state.ratchet_registry.remove(&peer_hash);
    state.profile_push.begin_anew(&peer_hash);
    info!(
        peer = %hex::encode(peer_hash),
        inbox = ?store_stats.map(|s| s.inbox_deleted),
        outbox = ?store_stats.map(|s| s.outbox_deleted),
        known_dest = ?store_stats.map(|s| s.known_dest_deleted),
        path_removed,
        ratchet_removed,
        "Contact-delete S2: ForgetContact complete"
    );
}

/// [`NodeCommand::BlockContact`].
pub(super) fn block(state: &mut NodeLoopState, peer_hash: [u8; ADDRESS_LEN]) {
    // The memory first, store refusal or not: a locked store keeps the row,
    // and `Rendezvous::load` erases it once the store opens.
    state.rendezvous.forget(&peer_hash);
    // TASK-836: nothing more is owed to a blocked contact.
    if let Err(e) = state.store.owed_service_clear(&peer_hash) {
        warn!(error = %e, "TASK-836: owed service messages of a blocked contact kept");
    }
    match state.store.rendezvous_forget(&peer_hash) {
        Ok(erased) => info!(peer = %hex::encode(peer_hash), erased, "TASK-593: contact blocked"),
        Err(e) => warn!(
            peer = %hex::encode(peer_hash),
            error = %e,
            "TASK-593: contact blocked; the store keeps the secret until it opens"
        ),
    }
}

/// [`NodeCommand::AcceptContactRequest`]. `true` when a request was
/// accepted now.
pub(super) fn accept_request(state: &mut NodeLoopState, peer_hash: [u8; ADDRESS_LEN]) -> bool {
    match state.store.contact_request_accept(&peer_hash) {
        Ok(accepted) => {
            info!(
                peer = %hex::encode(peer_hash),
                accepted,
                "TASK-581: contact request accepted"
            );
            // TASK-619: an accepted request hears this node's profile.
            if accepted {
                state.profile_push.accepted(peer_hash);
            }
            accepted
        }
        Err(e) => {
            warn!(
                peer = %hex::encode(peer_hash),
                error = %e,
                "TASK-581: contact request not accepted; it stays one"
            );
            false
        }
    }
}

/// [`NodeCommand::SetRendezvousSecret`] and, with `from_card`,
/// [`NodeCommand::SetRendezvousSecretFromCard`].
pub(super) fn set_rendezvous_secret(
    state: &mut NodeLoopState,
    clock: Clock,
    peer_hash: [u8; ADDRESS_LEN],
    secret: SecretBytes,
    from_card: bool,
) {
    // The store first: a secret the disk refused would be listened on until
    // the restart and gone after it.
    let now_ms = clock.unix_ms_i64();
    let stored = if from_card {
        state
            .store
            .rendezvous_set_from_card(&peer_hash, secret.expose(), now_ms)
    } else {
        state
            .store
            .rendezvous_set(&peer_hash, secret.expose(), now_ms)
    };
    if let Err(e) = stored {
        warn!(peer = %hex::encode(peer_hash), error = %e, "rendezvous secret not stored");
        return;
    }
    let secret = zeroize::Zeroizing::new(*secret.expose());
    if from_card {
        state.rendezvous.set_from_card(peer_hash, secret);
    } else {
        state.rendezvous.set(peer_hash, secret);
    }
}

/// [`NodeCommand::AddCardSecret`].
pub(super) fn add_card_secret(state: &mut NodeLoopState, clock: Clock, secret: SecretBytes) {
    // The store first, as for a pair's secret.
    if let Err(e) = state
        .store
        .card_secret_add(secret.expose(), clock.unix_ms_i64())
    {
        warn!(error = %e, "card secret not stored");
        return;
    }
    state
        .rendezvous
        .add_card(zeroize::Zeroizing::new(*secret.expose()));
}

/// [`NodeCommand::SetPublicCardSecret`].
pub(super) fn set_public_card_secret(state: &mut NodeLoopState, clock: Clock, secret: SecretBytes) {
    // The store first, as for a pair's secret; it revokes the public card
    // held before, and the read below takes that over.
    if let Err(e) = state
        .store
        .public_card_set(secret.expose(), clock.unix_ms_i64())
    {
        warn!(error = %e, "public card secret not stored");
        return;
    }
    state
        .rendezvous
        .set_public_card(zeroize::Zeroizing::new(*secret.expose()));
    state.rendezvous.load(&state.store);
}

/// [`NodeCommand::RevokeCardSecret`].
pub(super) fn revoke_card_secret(state: &mut NodeLoopState, secret: SecretBytes) {
    // Memory first: the addresses stop being ours whatever the store says,
    // and a store that refuses now is asked again at its next read.
    let held = zeroize::Zeroizing::new(*secret.expose());
    state.rendezvous.revoke_card(held.clone());
    match state.store.card_secret_revoke(secret.expose()) {
        Ok(_) => state.rendezvous.card_erased(&held),
        Err(e) => warn!(error = %e, "card secret not erased yet"),
    }
}

/// [`NodeCommand::ResetRatchet`].
pub(super) fn reset_ratchet(state: &mut NodeLoopState, peer_credential_pk: Vec<u8>) {
    // A-S1 S4a: user-initiated reset of the persisted MLS state after
    // SessionDesyncDetected. Idempotent: no row → Ok(false), not an
    // error. Locked Store → silent log + drop (the UI will get a fresh
    // drift event at the next restore-LR attempt).
    match state.store.mls_state_delete(&peer_credential_pk) {
        Ok(true) => info!(
            cred = %hex::encode(&peer_credential_pk),
            "A-S1 S4a: mls_state deleted (ResetRatchet); the UI must call \
                EstablishSecureSession for a fresh handshake"
        ),
        Ok(false) => info!(
            cred = %hex::encode(&peer_credential_pk),
            "A-S1 S4a: ResetRatchet — no persisted mls_state, idempotent ok"
        ),
        Err(e) => warn!(
            cred = %hex::encode(&peer_credential_pk),
            error = %e,
            "A-S1 S4a: ResetRatchet failed (Store error)"
        ),
    }
}

/// [`NodeCommand::RequestPqBundle`].
pub(super) async fn request_pq_bundle<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        transport,
        events_tx,
        ..
    } = cx;
    // ANNOUNCE-A3b: the peer's core keys are needed both for the Link (verify LP), and
    // for checking the bundle. Taken from the path table (RAM) or from
    // `known_destinations` (disk) — the second branch matters: after the slim-down
    // (A5) a peer record may well be core-only and survive a
    // restart. A peer about whom nothing is known is an honest refusal, and not
    // a PathRequest: fetching the bundle is for someone we have already seen
    // (lazy trigger on send — A4).
    let peer_pub = state
        .paths
        .path_table
        .get(&dest_hash)
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            state
                .store
                .known_dest_get(dest_hash)
                .inspect_err(|e| warn!(error = %e, "RequestPqBundle: known_dest unreadable"))
                .ok()
                .flatten()
                .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
        });
    match peer_pub {
        Some(p) => {
            // An explicit command "give me this peer's keys" is a conscious
            // action of the user (QR/NFC/"add to contacts",
            // `meet_over_air` in the scenes). The full set, including
            // part B.
            let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
            initiate_bundle_pull(
                dest_hash,
                p,
                PqBundleWant::Verify,
                noted,
                transport,
                &state.bundles.bundle_relay,
                &mut state.bundles.bundle_pulls,
                &mut state.rendezvous,
                events_tx,
            )
            .await
        }
        None => {
            warn!(
                dest = %hex::encode(dest_hash),
                "A3b: RequestPqBundle for an unknown peer — no core keys"
            );
            emit(
                events_tx,
                NodeEvent::PqBundleFailed {
                    dest_hash,
                    reason: "peer identity unknown".to_string(),
                },
            );
        }
    }
}

/// [`NodeCommand::InitiatePqLink`].
pub(super) async fn initiate_pq_link<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    dest_hash: [u8; ADDRESS_LEN],
    responder_pub64: [u8; 64],
    responder_mldsa_pub: Option<Box<[u8; min_identity::ML_DSA_65_PUB_LEN]>>,
) {
    let CommandCtx {
        clock, transport, ..
    } = cx;
    // S6-A4c: build the PQ-LR (X25519+ML-KEM-1024), slice it into
    // framed fragments under a random hs_id, broadcast it. The responder
    // reassembles → respond_pq_link → sends LP fragments back;
    // on their reassembly the initiator finishes the session (see the recv arm).
    let hs_id: [u8; 16] = {
        use rand::Rng;
        let mut h = [0u8; 16];
        rand::rng().fill_bytes(&mut h);
        h
    };
    let init = state.pq_link_state.initiate(
        dest_hash,
        responder_pub64,
        responder_mldsa_pub,
        hs_id,
        clock.now(),
    );
    for f in init.framed_fragments {
        transport.broadcast(f).await;
    }
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(init.expected_link_id),
        "S6-A4c: PQ-Link initiated (suite 0x02, fragmented)"
    );
}

/// [`NodeCommand::ResolveContact`].
pub(super) async fn resolve<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    dest_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        ..
    } = cx;
    // TASK-592: a contact of a pair with a rendezvous secret came with its
    // card, which carries its identity, and is found on the pair's address:
    // announcing our own address to every neighbour and asking for its
    // permanent one would name both ends for nothing.
    let by_card = state.rendezvous.has(&dest_hash);
    // FT-1: bootstrap of the identity exchange at QR-add. (1) self-announce —
    // the peer learns our pub-key (verify on the incoming one); (2) PathRequest —
    // we learn the path/identity of the peer (it will answer with a self-announce
    // via the own-dest PathRequest handler). If a HIT already exists → no PathRequest
    // is needed (path known), but the self-announce is still useful, so that the peer
    // learns us if it does not yet. Lightweight: does NOT bring up a Link.
    // Self-announce via the shared `state.announce_limiter` (invariant "rate-cap
    // shared", node.rs tick/propagation) — we do not spawn uncapped announces.
    let now_rc = clock.now();
    let raw = crate::handlers::announce_wire_observed(
        &build_self_announce(me, &state.announce.announce_app_data, my_lxmf_dest, clock),
        "resolve-contact",
    );
    let bytes = raw.len() as u64;
    let n_ann = if by_card {
        0
    } else if state.announce.announce_limiter.can_send(now_rc, bytes) {
        let n = transport.broadcast(raw).await;
        state.announce.announce_limiter.record_sent(now_rc, bytes);
        n
    } else {
        if let Some(sink) = &events_tx {
            sink.note_announce_tx_capped();
        }
        tracing::debug!("ResolveContact self-announce skipped (announce rate-cap)");
        0
    };
    let had_path = state.paths.path_table.get(&dest_hash).is_some();
    if !had_path && !by_card {
        broadcast_path_request(
            dest_hash,
            transport,
            &mut state.announce.neighbour_announces,
        )
        .await;
    }
    // `BUNDLE-B-LAZY-PULL`: adding to contacts is exactly the conscious
    // action for which the offline pre-key is needed. The intent is noted here;
    // part B arrives either at once (identity already verified ⇒ catch-up),
    // or attached to the first bundle fetch.
    // There is no "pull the key" button in the UI on purpose: the meaning of the action is
    // "this is my correspondent", not "download 5003 bytes".
    let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
    if let Some((bound_pub, noted)) = plan_prekey_top_up(
        dest_hash,
        &state.store,
        &state.paths.path_table,
        noted,
        clock.unix_secs(),
    ) {
        initiate_bundle_pull(
            dest_hash,
            bound_pub,
            PqBundleWant::Prekey,
            noted,
            transport,
            &state.bundles.bundle_relay,
            &mut state.bundles.bundle_pulls,
            &mut state.rendezvous,
            events_tx,
        )
        .await;
    }
    info!(
        dest = %hex::encode(dest_hash),
        announce_receivers = n_ann,
        had_path,
        "ResolveContact: self-announce + (MISS) PathRequest broadcast + prekey intent"
    );
}
