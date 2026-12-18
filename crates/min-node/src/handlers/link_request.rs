// SPDX-License-Identifier: Apache-2.0
//! Link requests and proofs: answering an incoming Link request and checking an incoming proof.
//!
//! Moved out of `handlers.rs` verbatim (TASK-167 row N); only visibility changed.

use super::*;
use crate::own_addr::{OwnDests, OwnKind};

/// Responder-side LR handler: check the addressing, derive the session key, sign LP,
/// register the session, and send LP to the initiator directly (`transport.send_to`).
///
/// `Some(LinkOutcome)` — the link is registered (even if the LP send_to failed:
/// local state treats the link as active, and the watchdog will catch the mismatch).
/// `None` — LR is not addressed to our destination, skipped.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    handle_incoming_link_request_for(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        None,
        transport,
        from,
        link_registry,
    )
    .await
}

/// The key a Link is answered with when `lr` names an address that is not
/// one of the node's own destinations.
#[derive(Clone, Copy)]
pub enum AnswerKey<'a> {
    /// The key of a `min.channel` address this node hosts (`CHANNEL-S1`).
    Channel(&'a PrivateIdentity),
    /// The key of a rendezvous address this node listens on (TASK-598). The
    /// Link is a delivery Link: what its upgrade binds is the node's
    /// delivery address, which the wire does not carry.
    ///
    /// TASK-604: `psk` goes into the Link's key beside the X25519 share
    /// (`min_crypto::derive_pair_session_key`).
    Rendezvous {
        /// The key the address answers with.
        key: &'a PrivateIdentity,
        /// What the pair mixes into the Link's key.
        psk: &'a min_crypto::rendezvous::RendezvousLinkPsk,
    },
    /// TASK-657: the temporary key of an open visible window
    /// (`node::visible`).
    Visible(&'a PrivateIdentity),
}

/// [`handle_incoming_link_request`] that may also answer for a hosted channel
/// or a rendezvous address: `answer_key` is the key of the address `lr`
/// names, when it is one of those.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request_for<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    answer_key: Option<AnswerKey<'_>>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    answer_link_request(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        answer_key,
        false,
        transport,
        from,
        link_registry,
    )
    .await
}

/// TASK-469: [`handle_incoming_link_request`] for a restore-LR. `resume`
/// says whether the marker matched a session this node can resume; when it
/// did not, the LP is a refusal (`link::restore::refused_proof_signed_data`)
/// and the initiator runs the BUNDLE handshake on this Link instead of
/// waiting out its LP window.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_restore_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    resume: bool,
    rendezvous: Option<AnswerKey<'_>>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    answer_link_request(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        rendezvous,
        !resume,
        transport,
        from,
        link_registry,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn answer_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    answer_key: Option<AnswerKey<'_>>,
    refuse_restore: bool,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    // Step 4.5 Phase 2b: LR may be addressed to a delivery or propagation destination
    // (one identity keypair, different name_hash). Tag the session for dispatch of
    // link data. The same `me` for DH/LP signature — RNS allows several
    // destinations for one identity.
    // `CHANNEL-S1`: a hosted channel answers with its own key; the caller
    // passes it only for a channel address of this node.
    // TASK-598: a rendezvous address answers with its own key too, as a
    // delivery Link. `bound` is the address an upgrade of the Link binds.
    let own = OwnDests::of(my_lxmf_dest, my_propagation_dest).kind(&lr.destination_hash);
    let pair_psk = match answer_key {
        Some(AnswerKey::Rendezvous { psk, .. }) if own.is_none() => Some(psk),
        _ => None,
    };
    let (target_kind, me, bound) = match (own, answer_key) {
        (Some(OwnKind::Delivery), _) => (
            crate::link::state::LinkTargetKind::Delivery,
            me,
            lr.destination_hash,
        ),
        (Some(OwnKind::Propagation), _) => (
            crate::link::state::LinkTargetKind::Propagation,
            me,
            lr.destination_hash,
        ),
        (None, Some(AnswerKey::Channel(channel_key))) => (
            crate::link::state::LinkTargetKind::Channel {
                dest: lr.destination_hash,
            },
            channel_key,
            lr.destination_hash,
        ),
        (None, Some(AnswerKey::Visible(key))) => (
            crate::link::state::LinkTargetKind::Visible {
                dest: lr.destination_hash,
            },
            key,
            lr.destination_hash,
        ),
        (None, Some(AnswerKey::Rendezvous { key, .. })) => (
            crate::link::state::LinkTargetKind::Delivery,
            key,
            my_lxmf_dest.hash,
        ),
        _ => {
            tracing::debug!(
                target_hash = %hex::encode(lr.destination_hash),
                my_hash = %hex::encode(my_lxmf_dest.hash),
                "LR not to our destination — ignored"
            );
            return None;
        }
    };

    let link_id = compute_link_id(lr);

    // SIM-FIND-4: a duplicate LR (flooding in a loop topology yields ≥2 copies) must NOT
    // re-key the session: the initiator has already committed to the key from the first
    // LP, and a fresh ephemeral = permanent key divergence. Idempotence: re-send the stored
    // byte-identical LP (which also heals a lost LP).
    if let Some(existing) = link_registry.get(&link_id) {
        if let Some(lp_wire) = existing.responder_lp_wire.clone() {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR — re-sending stored LP (idempotent)"
            );
            if let Err(e) = transport.send_to(from, lp_wire).await {
                warn!(error = %e, peer = ?from, "duplicate-LR LP re-send failed");
            }
        } else {
            // A session with this link_id exists, but we are the initiator (the LP was not stored):
            // a collision is impossible by construction (link_id = hash of the fields of the LR
            // from the initiator); the duplicate is simply dropped.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR for non-responder session — drop"
            );
        }
        return None;
    }

    let my_ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = my_ephemeral.public().encryption_pub_bytes();
    let my_long_term_ed25519_pub = me.public().sign_pub_bytes();

    let shared = my_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
    // TASK-304 HND-1: a low-order share makes a key anyone can compute.
    if !min_identity::x25519_shared_is_contributory(&shared) {
        tracing::debug!(link_id = %hex::encode(link_id), peer = ?from, "LR with a low-order X25519 share — dropped");
        return None;
    }
    // SEC-4: key material is wrapped at the point of computation — zeroized on any
    // exit from the function (including the early return below).
    let derived_key: Zeroizing<[u8; 64]> = Zeroizing::new(match pair_psk {
        Some(psk) => min_crypto::derive_pair_session_key(&shared, &link_id, psk),
        None => min_crypto::derive_session_key(&shared, &link_id),
    });

    // TASK-354: the Link settles on the offer clamped to the hop it came by;
    // every relay before us has clamped it to its own hop already.
    let mtu = min_packet::negotiate_mtu(lr.mtu(), transport.link_mtu_to(&from));
    let signalling = signalling_bytes(mtu, SIGNALLING_MODE);
    let signed = if refuse_restore {
        crate::link::restore::refused_proof_signed_data(
            &link_id,
            &my_x25519_pub,
            &my_long_term_ed25519_pub,
            &signalling,
        )
    } else {
        signed_data_for_proof(
            &link_id,
            &my_x25519_pub,
            &my_long_term_ed25519_pub,
            Some(&signalling),
        )
    };
    let signature = me.sign(&signed);

    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: my_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,  // S6-A4b: PQ-leg wiring in the Link SM
        responder_mldsa_sig: None, // S8c-6: ML-DSA proof only on a PQ Link (pq_link.rs)
    };

    let now = clock.now();
    let lp_wire = lp.to_bytes();
    let evicted = link_registry.insert(crate::link::state::LinkSession {
        established_hops: Some(lr.hops),
        link_id,
        derived_key,
        role: crate::link::state::LinkRole::Responder,
        target_kind,
        state: crate::link::state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: Some(lp_wire.clone()),
        source: Some(from),
        // `LINK-PQ-UPGRADE` §3.3: what an upgrade of this Link binds.
        pq: crate::link::state::LinkPq {
            tb: Some(min_ratchet::link_upgrade::Tb::new(
                &link_id,
                &bound,
                &lr.initiator_x25519_pub,
                &lr.initiator_ed25519_pub,
                &my_x25519_pub,
            )),
            ..Default::default()
        },
        mtu,
    });

    // `LINK-COUNT-UNCAPPED`: triggering the cap gives ONE line for EACH
    // foreign LR, so under a flood it is ~96 lines/s, two hex values in each.
    // Hence `debug`, not `warn`: otherwise an attack bounded in memory would
    // become unbounded in logs and on disk. Observability is provided by the
    // `responder_links_evicted` counter (which also goes into the min-sim campaign),
    // an instrument rather than a stderr line that nobody reads anyway.
    //
    // We deliberately do NOT send LINKCLOSE to an evicted peer: the teardown goes out via
    // `broadcast` (see the STALE arm of `node_loop`), so one foreign LR would
    // produce a frame to ALL neighbours — a ready-made amplifier. The peer learns of the
    // Link's death from its own watchdog, which is exactly what it is for.
    if let Some(ref v) = evicted {
        tracing::debug!(
            evicted_link_id = %hex::encode(v.link_id),
            new_link_id = %hex::encode(link_id),
            responder_links = link_registry.responder_len(),
            cap = crate::link::state::MAX_RESPONDER_LINKS,
            "LINK-COUNT-UNCAPPED: unsolicited Link session ceiling — unconfirmed session evicted"
        );
    }

    // SEC-7: we do NOT log the session key material (not even a preview).
    info!(
        link_id = %hex::encode(link_id),
        live_links = link_registry.len(),
        peer = ?from,
        refuse_restore,
        "Link established (responder side) — sending LRPROOF to initiator"
    );

    if let Err(e) = transport.send_to(from, lp_wire).await {
        warn!(error = %e, peer = ?from, "LP send failed");
    }

    Some(LinkOutcome {
        link_id,
        role: LinkRole::Responder,
        evicted_link_id: evicted.map(|v| v.link_id),
    })
}

/// PROOF receipt: lookup in proof_index, verify, mark_delivered. Returns
/// `Some(ProofOutcome)` if the PROOF was verified and the outbox row was
/// marked delivered; `None` — the PROOF was ignored (unknown
/// packet_hash, verify failure, no identity in the path table, etc.).
pub fn handle_incoming_proof(
    proof: &min_packet::ProofPacket,
    store: &min_store::Store,
    path_table: &PathTable,
    rendezvous: &crate::rendezvous::Rendezvous,
) -> Option<ProofOutcome> {
    let outbox_id = match store.proof_lookup(proof.packet_hash) {
        Ok(Some(id)) => id,
        Ok(None) => {
            tracing::trace!(
                packet_hash = %hex::encode(proof.packet_hash),
                "PROOF for unknown packet_hash — ignored"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "proof_lookup failed");
            return None;
        }
    };

    let outbox = match store.outbox_get(outbox_id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            tracing::warn!(outbox_id, "proof_index points at a missing outbox row");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "outbox_get failed");
            return None;
        }
    };

    // TASK-304 HND-6: the bound identity, RAM then disk, as a pair proof is
    // checked (`prove_unproven`). The path table alone forgot the peer on a
    // restart, and could hold a core no address commits to.
    let Some(identity) =
        crate::pq_bundle_session::bound_identity(&outbox.dest_hash, path_table, Some(store))
    else {
        tracing::debug!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            "no bound identity to verify PROOF — ignored"
        );
        return None;
    };

    // TASK-602: a packet that went to the pair's rendezvous address is proved
    // with the key of that address.
    if !proof.verify(&identity) && !rendezvous.proves(&outbox.dest_hash, proof) {
        tracing::warn!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            kind = ?proof.kind,
            "PROOF signature invalid"
        );
        return None;
    }

    let store_kind = match proof.kind {
        min_packet::ProofKind::Packet => min_store::outbox::ProofKind::Packet,
        min_packet::ProofKind::Lxmf => min_store::outbox::ProofKind::Lxmf,
    };
    match store.outbox_mark_delivered(outbox_id, store_kind) {
        Ok(()) => {
            tracing::info!(
                outbox_id,
                kind = ?proof.kind,
                dest = %hex::encode(outbox.dest_hash),
                "PROOF verified → outbox marked delivered"
            );
            Some(ProofOutcome {
                send_id: outbox.send_id,
                kind: proof.kind,
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, outbox_id, "outbox_mark_delivered failed");
            None
        }
    }
}
