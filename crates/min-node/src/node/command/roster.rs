// SPDX-License-Identifier: Apache-2.0
//! Roster (legacy channel membership) commands.

use super::*;

/// [`NodeCommand::SendRosterLeave`].
pub(super) async fn send_leave<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    owner_hash: [u8; ADDRESS_LEN],
    roster_id_hex: String,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-leave-wire S2: HIT-only opportunistic; Android has already
    // done roster_delete locally, here only the wire notification to the
    // owner. Path miss → silent drop (volatile membership sync).
    let Some(path_entry) = state.paths.path_table.get(&owner_hash) else {
        tracing::debug!(
            owner = %hex::encode(owner_hash),
            roster = %roster_id_hex,
            "SendRosterLeave: no path — silent drop",
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let timestamp = clock.unix_secs_f64();
    let signed_lxmf = min_lxmf::build_roster_leave(me, owner_hash, timestamp, &roster_id_hex);
    let outcome = super::send_kept(
        transport,
        me,
        owner_hash,
        &recipient_pub,
        signed_lxmf,
        events_tx,
        clock.unix_ms_i64(),
        &mut state.store,
        &mut state.holds.blocked_sends,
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
        owner = %hex::encode(owner_hash),
        roster = %roster_id_hex,
        ?outcome,
        "SendRosterLeave: sent opportunistic",
    );
}

/// [`NodeCommand::SendRosterJoin`].
pub(super) async fn send_join<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    roster_id_hex: String,
    invite_sig: Vec<u8>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // `ONBOARD-3`: someone who joined by link asks the owner to enter him
    // as a member. `roster_accept` has already recorded the roster locally, here
    // only the wire.
    let Ok(sig) = <[u8; min_lxmf::ROSTER_JOIN_SIG_LEN]>::try_from(invite_sig.as_slice()) else {
        warn!(
            len = invite_sig.len(),
            "SendRosterJoin: signature has the wrong length — drop",
        );
        return;
    };
    let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
        warn!(roster = %roster_id_hex, "SendRosterJoin: invalid roster_id");
        return;
    };
    // The owner's key is taken from OUR OWN roster row, not from
    // `state.path_table`: it arrived together with the link. A path gate would take
    // away the only chance to join from someone who has just scanned the link —
    // `broadcast` in `send_opportunistic` needs no path; it was only for
    // another's public key (same reasoning as the `SendRosterRemove` fan-out below).
    // the same reasoning as for the fan-out of `SendRosterRemove` below).
    let owner_identity = match state.store.roster_get(&roster_id) {
        Ok(Some(row)) => row.owner_identity,
        Ok(None) => {
            warn!(roster = %roster_id_hex, "SendRosterJoin: roster not found locally");
            return;
        }
        Err(e) => {
            warn!(error = %e, "SendRosterJoin: roster_get failed");
            return;
        }
    };
    let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&owner_identity) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "SendRosterJoin: owner_identity invalid");
            return;
        }
    };
    let owner_hash =
        match min_identity::Destination::single_input(&owner_pub, "lxmf", &["delivery"]) {
            Ok(d) => d.hash,
            Err(e) => {
                warn!(error = %e, "SendRosterJoin: owner's dest cannot be built");
                return;
            }
        };
    let timestamp = clock.unix_secs_f64();
    let signed = min_lxmf::build_roster_join(me, owner_hash, timestamp, &roster_id_hex, &sig);
    // `send_opportunistic`, not our own `identity_encrypt`: only it
    // keeps the fail-closed ANNOUNCE-A5 and holds the request until
    // `PqBundleBound`, if the owner's bundle has not yet been fetched
    // (`ROSTER-REMOVE-A5-UNBOUND` — the same class).
    let sent = send_opportunistic(
        transport,
        me,
        owner_hash,
        &owner_pub,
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
        owner = %hex::encode(owner_hash),
        roster = %roster_id_hex,
        outcome = ?sent,
        "SendRosterJoin: join-request sent",
    );
}

/// [`NodeCommand::SendRosterInvite`].
pub(super) async fn send_invite<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    send_id: String,
    target_dest_hash: [u8; ADDRESS_LEN],
    roster_id_hex: String,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes a signed
    // invite straight to a known contact instead of an out-of-band QR or
    // link. Our own store is not touched: membership appears only through
    // the `SendRosterJoin` round-trip once the target accepts, the same
    // path a self-served join by link takes (`ONBOARD-3`).
    //
    // Every refusal is reported as a `Failed` receipt under `send_id`:
    // the FFI call returns before this arm runs, so a log line alone
    // would be a silent drop for the user.
    let fail = |reason: SendFailReason| {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id: send_id.clone(),
                status: SendStatus::Failed { reason },
            },
        );
    };
    let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
        warn!(roster = %roster_id_hex, "SendRosterInvite: invalid roster_id");
        fail(SendFailReason::RosterUnknown);
        return;
    };
    let row = match state.store.roster_get(&roster_id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            warn!(roster = %roster_id_hex, "SendRosterInvite: roster not found locally");
            fail(SendFailReason::RosterUnknown);
            return;
        }
        Err(e) => {
            warn!(error = %e, "SendRosterInvite: roster_get failed");
            fail(SendFailReason::DeviceError);
            return;
        }
    };
    // Owner-only v1: the invite carries the owner's signature over the
    // roster, so nobody else can mint one. The gate lives here and not
    // only in the UI, because this command is the whole FFI surface.
    if row.my_role != min_store::roster::RosterRole::Owner {
        warn!(roster = %roster_id_hex, "SendRosterInvite: caller is not the roster owner");
        fail(SendFailReason::NotRosterOwner);
        return;
    }
    // PQ-BODY-1: the invite rides only inside an established secure-MLS
    // session, never the opportunistic X25519-only envelope. Without a
    // session we start one through the same funnel as the explicit
    // `EstablishSecureSession` command and let the user retry; this
    // arm keeps no queue of its own.
    if !state.ratchet_registry.is_established(&target_dest_hash) {
        request_secure_session(target_dest_hash, me, transport, events_tx, state).await;
        fail(SendFailReason::NoSecureSession);
        return;
    }
    // SIM-FIND-8: a dead Link must be detected before `encrypt_app`,
    // which advances the ratchet; a generation spent on a frame that
    // never leaves would desynchronise the peers.
    let link_alive = state
        .ratchet_registry
        .established_link_id(&target_dest_hash)
        .is_some_and(|lid| state.link_registry.derived_key(&lid).is_some());
    if !link_alive {
        warn!(roster = %roster_id_hex, "SendRosterInvite: secure link to the target is down");
        fail(SendFailReason::ConnectionLost);
        return;
    }
    let invite_blob =
        match min_store::roster_invite::sign_invite(me, &row.name, row.policy, row.created_at_ms) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = ?e, "SendRosterInvite: sign_invite failed");
                fail(SendFailReason::DeviceError);
                return;
            }
        };
    let lxmf_wire =
        min_lxmf::build_roster_invite(me, target_dest_hash, clock.unix_secs_f64(), &invite_blob);
    debug!(
        target = %hex::encode(target_dest_hash),
        roster = %roster_id_hex,
        len = lxmf_wire.len(),
        "SendRosterInvite: invite handed to the secure Link",
    );
    let (store, registry) = transmit_secure_lxmf(
        clock,
        send_id,
        target_dest_hash,
        lxmf_wire,
        false,
        std::mem::take(&mut state.store),
        std::mem::take(&mut state.ratchet_registry),
        transport,
        events_tx,
        None,
        state,
    )
    .await;
    state.store = store;
    state.ratchet_registry = registry;
}

/// [`NodeCommand::SendRosterRemove`].
pub(super) async fn send_remove<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    member_hash: [u8; ADDRESS_LEN],
    roster_id_hex: String,
    member_identity_hex: String,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // GROUP-remove-wire: the owner has already removed the member locally
    // (`RosterViewScreen.kt` calls `rosterRemoveMember` before this
    // command), here only the wire. There are TWO notifications, and they are
    // independent:
    //   (1) to the excluded one — its UI will close the roster (RosterRemovedSelf);
    //   (2) fan-out to the other members — otherwise the excluded one stays in
    //       THEIR copy of the roster until a full re-share
    //       (`ROSTER-REMOVE-NO-FANOUT`). Before this fix the
    //       `RosterMemberRemoved` branch of the receiver was produced by nobody.
    //
    // Both go through `send_opportunistic`, not through our own
    // `identity_encrypt`: only it keeps the fail-closed ANNOUNCE-A5.
    // A peer known only by a slim card (core-only, PQ bundle not yet
    // fetched) is NOT addressed physically — `min_crypto::pair_envelope::seal` salts
    // HKDF with the hash of the core keys, the recipient salts with its real one, and
    // the AEAD tag does not match. Our own cipher here put onto the air a packet
    // that was certainly unopenable: a measurement on a freshly raised node gave
    // `is_pq_bound = false`, and the notification to the excluded one did not
    // arrive AT ALL (`ROSTER-REMOVE-A5-UNBOUND`). `send_opportunistic`
    // instead holds it and retries on `PqBundleBound`.
    let timestamp = clock.unix_secs_f64();

    // (1) The excluded one is no longer in the roster ⇒ we take his public key
    //     from state.path_table (HIT-only, as before). A path miss = skip,
    //     and NOT an exit from the handler: the unavailability of the excluded one
    //     must not deprive the others of their notifications.
    match state.paths.path_table.get(&member_hash) {
        Some(path_entry) => {
            let recipient_pub = path_entry.public_identity.clone();
            let signed = min_lxmf::build_roster_remove(
                me,
                member_hash,
                timestamp,
                &roster_id_hex,
                &member_identity_hex,
            );
            let sent = send_opportunistic(
                transport,
                me,
                member_hash,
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
                member = %hex::encode(member_hash),
                roster = %roster_id_hex,
                outcome = ?sent,
                "SendRosterRemove: notification to the removed member",
            );
        }
        None => tracing::debug!(
            member = %hex::encode(member_hash),
            roster = %roster_id_hex,
            "SendRosterRemove: no path to removed member — skip (fan-out continues)",
        ),
    }

    // (2) Fan-out to the other members. Keys are taken from the roster, not from
    //     state.path_table: the addressee is known to us by membership, and the path gate
    //     gives nothing here — `broadcast` does not require a path,
    //     it was needed only for another's public key. It mirrors the
    //     owner relay of channel posts (`relay_channel_post`), which
    //     also fans out by stored identity without a path gate.
    let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
        warn!(
            roster = %roster_id_hex,
            "SendRosterRemove: invalid roster_id — fan-out skipped",
        );
        return;
    };
    let members = match state.store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(
                error = %e,
                "SendRosterRemove: roster_list_members failed — fan-out skipped",
            );
            return;
        }
    };
    let me_identity = me.public().to_bytes();
    // The excluded one is already absent from the list in the normal order; the check
    // by core-64 guards against a caller who fired the wire BEFORE the
    // local removal — otherwise he would get the packet twice.
    let removed_core = parse_member_identity_hex(&member_identity_hex);
    for member in members {
        if member.member_identity.get(..64) == Some(&me_identity[..]) {
            continue;
        }
        if let Some(removed) = removed_core {
            if member.member_identity.get(..64) == Some(&removed[..]) {
                continue;
            }
        }
        // S8c: member_identity = hybrid (2016B) ⇒ BOUND identity ⇒
        // dest = the binding address on which the member actually listens.
        let member_pub =
            match min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "SendRosterRemove fan-out: member identity invalid");
                    continue;
                }
            };
        let dest = match min_identity::Destination::single_input(&member_pub, "lxmf", &["delivery"])
        {
            Ok(d) => d,
            Err(e) => {
                warn!(error = %e, "SendRosterRemove fan-out: dest build failed");
                continue;
            }
        };
        let signed = min_lxmf::build_roster_remove(
            me,
            dest.hash,
            timestamp,
            &roster_id_hex,
            &member_identity_hex,
        );
        let sent = send_opportunistic(
            transport,
            me,
            dest.hash,
            &member_pub,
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
            peer = %hex::encode(dest.hash),
            roster = %roster_id_hex,
            outcome = ?sent,
            "SendRosterRemove: fan-out to a roster member",
        );
    }
}
