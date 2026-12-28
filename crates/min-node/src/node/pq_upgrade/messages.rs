// SPDX-License-Identifier: Apache-2.0
//! The upgrade messages that arrive as Resources: the responder's M1 and M3
//! handlers and the initiator's M2 handler. Moved out of
//! `node/pq_upgrade.rs` verbatim (TASK-322); the Resource quarantine that
//! dispatches to them (`on_resource_outcome`) stays there.

use super::*;

/// R1: the claim decides the budget, then the PQ work (§3.5, §6.4).
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_m1<T: Transport>(
    link_id: [u8; 16],
    m1: Vec<u8>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let session = state.link_registry.get(&link_id);
    let tb = session.and_then(|s| s.pq.tb.clone());
    // TASK-599: the LR named a rendezvous address of this pair.
    let pair = session.and_then(|s| s.pq.pair.clone());
    let neighbour = state.link_pq.flights.get(&link_id).map(|f| f.neighbour);
    let (Some(tb), Some(neighbour)) = (tb, neighbour) else {
        return;
    };
    let parsed = match lu::parse_m1(&m1) {
        Ok(parsed) => parsed,
        Err(e) => {
            debug!(%e, "LINK-PQ-UPGRADE: M1 did not parse");
            fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            return;
        }
    };
    // §6.4 item 1: the proved identity, read where item 6 writes it.
    let claim = parsed.claim().map(|c| {
        let proved = crate::pq_bundle_session::bound_identity(
            &c.addr,
            &state.paths.path_table,
            Some(&state.store),
        );
        (lu::verify_peer_claim(&tb, c, proved.as_ref()), c.addr)
    });
    match claim {
        Some((lu::ClaimVerdict::Unverifiable, _)) => {
            note(events_tx, LinkPqCounter::ClaimUnverifiable)
        }
        Some((lu::ClaimVerdict::Bad, _)) => note(events_tx, LinkPqCounter::ClaimBad),
        _ => {}
    }
    let now = clock.now();
    // §17.2: a ticket this node issued names a known initiator; any other is
    // counted and falls to the anonymous budget, like a missing one.
    // On a pair Link the ticket is the Link's own, derived from the pair's
    // secret: it names the pair's other half and nobody who only dialled the
    // address.
    let known = parsed.ticket().and_then(|ticket| {
        let addr = match &pair {
            Some(pair) => (*ticket == lu::pair_lane_ticket(&pair.secret, &link_id))
                .then_some(pair.peer)
                .flatten(),
            None => state.link_pq.issued.get(ticket, now).copied(),
        };
        note(
            events_tx,
            match addr {
                Some(_) => LinkPqCounter::TicketKnown,
                None => LinkPqCounter::TicketUnknown,
            },
        );
        addr
    });
    let budget = match known {
        Some(addr) => Budget::Known(addr),
        None => budget_of(claim, state.link_pq.settings.separate_peer_budget),
    };
    if let Err(reason) = state.link_pq.take_budget(budget, neighbour, now) {
        fail(link_id, reason, transport, events_tx, state).await;
        return;
    }
    // §16.2 D2: M2 is signed as the destination the LR named. The delivery
    // one is recomputed from `me`, as the node built `my_lxmf_dest`; a wrong
    // choice is refused by `responder_respond` (`WrongLocalDestination`)
    // before any work.
    let target = state.link_registry.get(&link_id).map(|s| s.target_kind);
    let my_dest = match target {
        Some(crate::link::state::LinkTargetKind::Propagation) => my_propagation_dest.clone(),
        Some(crate::link::state::LinkTargetKind::Delivery) => Destination::single_input(
            &me.public(),
            crate::propagation::peer::LXMF_APP_NAME,
            &[crate::propagation::peer::DELIVERY_ASPECT],
        )
        .ok(),
        Some(
            crate::link::state::LinkTargetKind::Channel { .. }
            | crate::link::state::LinkTargetKind::Visible { .. },
        )
        | None => None,
    };
    let Some(my_dest) = my_dest else {
        error!("LINK-PQ-UPGRADE: an admitted upgrade without the destination the LR named");
        fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
        return;
    };
    let accepted = state.link_pq.settings.accepted;
    let me = Arc::clone(me);
    let responded = crate::blocking::spawn(move || match pair {
        Some(pair) => {
            lu::responder_respond_on_pair_link(&tb, &parsed, accepted, &me, &my_dest, &pair.secret)
        }
        None => lu::responder_respond(&tb, &parsed, accepted, &me, &my_dest),
    })
    .await;
    match responded {
        Ok(Ok((fin, m2))) => {
            if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
                rctx.set_upgrade_gate(vec![fin.expected_m3_len()]);
            }
            state
                .link_registry
                .set_upgrading(&link_id, UpgradeStage::AwaitFin);
            let sent = send_upgrade_message(transport, link_id, &m2, state).await;
            if let Some(flight) = state.link_pq.flights.get_mut(&link_id) {
                flight.stage = Stage::AwaitFin { fin: Box::new(fin) };
                flight.note_progress(clock.now());
            }
            if !sent {
                fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            }
        }
        Ok(Err(e)) => {
            fail(link_id, LinkPqFailure::of(&e), transport, events_tx, state).await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M2 task failed");
            fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
        }
    }
}

/// I1: check M2, build M3. A core-only key of R is replaced by the identity
/// M2 proved (I1.7); a part A that does not prove `dest_R` forgets the
/// unverified card (N16b).
pub(super) async fn on_m2<T: Transport>(
    link_id: [u8; 16],
    m2: Vec<u8>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let resp = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitResp { resp } => resp,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::QuarantineDrop);
            return;
        }
    };
    let Some(base_classic) = state
        .link_registry
        .derived_key(&link_id)
        .map(Zeroizing::new)
    else {
        return;
    };
    // TASK-594: M3 is signed by the identity M1 was started as.
    let me = match state.link_pq.masks.get(&link_id) {
        Some(mask) => Arc::clone(mask),
        None => Arc::clone(me),
    };
    let finished =
        crate::blocking::spawn(move || lu::initiator_on_m2(resp, &m2, &me, &base_classic)).await;
    let dest = flight.dest;
    match finished {
        Ok(Ok((done, m3))) => {
            if let (true, Some(dest)) = (flight.needs_bundle, dest) {
                if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
                    dest,
                    &done.peer().identity,
                    &mut state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                ) {
                    warn!(error = %e, "LINK-PQ-UPGRADE: R's identity from M2 not kept");
                }
            }
            if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
                rctx.set_upgrade_gate(Vec::new());
            }
            state
                .link_registry
                .set_upgrading(&link_id, UpgradeStage::AwaitDone);
            let sent = send_upgrade_message(transport, link_id, &m3, state).await;
            flight.stage = Stage::AwaitDone { done };
            flight.note_progress(clock.now());
            state.link_pq.flights.insert(link_id, flight);
            if !sent {
                fail(link_id, LinkPqFailure::Codec, transport, events_tx, state).await;
            }
        }
        Ok(Err(e)) => {
            if matches!(e, lu::UpgradeError::ResponderAddrMismatch) && flight.needs_bundle {
                if let Some(dest) = dest {
                    forget_unverified_card(dest, state);
                }
            }
            finish_failure(
                link_id,
                dest,
                None,
                LinkPqFailure::of(&e),
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M3 task failed");
            finish_failure(
                link_id,
                dest,
                None,
                LinkPqFailure::Codec,
                transport,
                events_tx,
                state,
            )
            .await;
        }
    }
}

/// N16b: the core-only card of `dest` led to an R whose part A does not
/// prove `dest`. The unverified row and a core-only RAM entry go; a proved
/// identity stays.
fn forget_unverified_card(dest: [u8; ADDRESS_LEN], state: &mut NodeLoopState) {
    if let Err(e) = state.store.known_dest_forget_unverified(dest) {
        warn!(error = %e, "LINK-PQ-UPGRADE: unverified card not forgotten");
    }
    if state
        .paths
        .path_table
        .get(&dest)
        .is_some_and(|e| !e.public_identity.is_pq_bound())
    {
        state.paths.path_table.remove(&dest);
    }
}

/// R2: check M3, switch, M4 (§5.3 item 3), keep a claimed peer's identity
/// (§6.4 item 6).
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_m3<T: Transport>(
    link_id: [u8; 16],
    m3: Vec<u8>,
    clock: Clock,
    me: &PrivateIdentity,
    eager_prekey: bool,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut flight) = state.link_pq.flights.remove(&link_id) else {
        return;
    };
    let fin = match std::mem::replace(&mut flight.stage, Stage::AwaitInit) {
        Stage::AwaitFin { fin } => fin,
        other => {
            flight.stage = other;
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::QuarantineDrop);
            return;
        }
    };
    let claim_addr = fin.claim_addr();
    let version = fin.version();
    let Some(base_classic) = state
        .link_registry
        .derived_key(&link_id)
        .map(Zeroizing::new)
    else {
        return;
    };
    let finished =
        crate::blocking::spawn(move || lu::responder_on_m3(*fin, &m3, &base_classic)).await;
    match finished {
        Ok(Ok((outcome, m4))) => {
            let peer = outcome.peer.address;
            let identity = outcome.peer.identity.clone();
            let admission = pair_admits(link_id, peer, &identity, clock, me, events_tx, state);
            if admission != PairAdmission::Admitted {
                note(events_tx, LinkPqCounter::PairPeerMismatch);
                warn!(
                    link_id = %hex::encode(link_id),
                    "LINK-PQ-UPGRADE: a pair Link proved a peer the pair does not name — Link closed"
                );
                if admission == PairAdmission::Taken {
                    // The peer proved itself and so did this node (M2), so
                    // it is told why: under `base'`, which only the two
                    // ends of this run hold. Sent once — a lost one is
                    // repeated at the peer's next dial.
                    let refused = lu::encode_refused(version, lu::REFUSAL_CARD_TAKEN);
                    send_0x13_under(transport, link_id, &outcome.base, &refused, state).await;
                }
                close_link(
                    link_id,
                    None,
                    transport,
                    events_tx,
                    state,
                    "pair peer mismatch",
                )
                .await;
                return;
            }
            if !switch(link_id, &outcome.base, outcome.peer, clock.now(), state) {
                return;
            }
            send_0x13(transport, link_id, &m4, state).await;
            state.profile_push.link_up(peer);
            flight.stage = Stage::Done {
                version,
                resends_left: lu::LINK_PQ_DONE_RESENDS,
                last_sent: clock.now(),
            };
            state.link_pq.flights.insert(link_id, flight);
            note(events_tx, LinkPqCounter::UpgradeOk);
            info!(
                link_id = %hex::encode(link_id),
                peer = %hex::encode(peer),
                "LINK-PQ-UPGRADE: Link upgraded (R)"
            );
            emit(events_tx, NodeEvent::LinkPqUpgraded { link_id, peer });
            // A peer known only by its card's core is kept too. Its
            // A4 check would otherwise pull the part A that M3 just proved.
            // A stranger with no card gets no row: that is §6.4 item 6's
            // PeerTable case alone.
            let claimed_prop_peer =
                claim_addr == Some(peer) && state.propagation.peer_table.contains(&peer);
            let known_unproved = matches!(
                crate::pq_bundle_session::pq_readiness(
                    &peer,
                    &state.paths.path_table,
                    &state.store
                ),
                crate::pq_bundle_session::PqReadiness::NeedsBundle(_)
            );
            if claimed_prop_peer || known_unproved {
                if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
                    peer,
                    &identity,
                    &mut state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                ) {
                    warn!(error = %e, "LINK-PQ-UPGRADE: the peer's identity not kept");
                } else if known_unproved
                    && state
                        .store
                        .known_dest_prekey(peer)
                        .inspect_err(|e| warn!(error = %e, "LINK-PQ-UPGRADE: prekey unreadable, pulling part B"))
                        .ok()
                        .flatten()
                        .is_none()
                    && prekey_wanted_after_part_a(&peer, &identity, eager_prekey, &state.store)
                {
                    // Part B used to ride the part-A pull this bind replaces;
                    // without it a responder that means to write back would
                    // have no offline prekey until its own send tops it up.
                    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                    initiate_bundle_pull(
                        peer,
                        identity.clone(),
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
            }
            // §16.6 D6: a restore marker waited for this upgrade. The marker
            // is not authenticated, so the session is resumed only for the
            // peer the upgrade proved.
            if let Some(named) = state
                .link_registry
                .get(&link_id)
                .and_then(|s| s.pq.restore_peer)
            {
                if named == peer {
                    super::recv_link::resume_restored_session(
                        named, link_id, clock, events_tx, state,
                    );
                } else {
                    note(events_tx, LinkPqCounter::RestorePeerMismatch);
                    warn!(
                        link_id = %hex::encode(link_id),
                        named = %hex::encode(named),
                        proved = %hex::encode(peer),
                        "LINK-PQ-DELIVERY-LEGS: restore marker names another peer — Link closed"
                    );
                    close_link(
                        link_id,
                        None,
                        transport,
                        events_tx,
                        state,
                        "restore peer mismatch",
                    )
                    .await;
                }
            }
        }
        Ok(Err(e)) => {
            finish_failure(
                link_id,
                None,
                None,
                LinkPqFailure::of(&e),
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Err(e) => {
            error!(error = %e, "LINK-PQ-UPGRADE: M4 task failed");
            finish_failure(
                link_id,
                None,
                None,
                LinkPqFailure::Codec,
                transport,
                events_tx,
                state,
            )
            .await;
        }
    }
}

/// What [`pair_admits`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PairAdmission {
    /// The Link goes on.
    Admitted,
    /// The pair names another contact, or the card is no longer one: the
    /// secret the peer dialled with will never serve it, and it is told so.
    Taken,
    /// The store did not answer. The Link closes without a verdict about
    /// the peer's secret.
    NotNow,
}

/// TASK-595: whether the Link's pair admits `peer`, the initiator its upgrade
/// just proved. A Link to a permanent address admits anyone. A pair's Link
/// admits the pair's contact alone: the pair's secret opens the address, it
/// does not make its holder the contact. On the address of an own card the
/// first proved peer becomes the contact: the card's secret turns into the
/// pair's, on disk first, and the card is spent — whoever dials it next
/// holds a secret that is no card's and is refused here. A contact the node
/// already has a pair secret with (the two exchanged cards) keeps that one
/// for seeking; the card's is listened on beside it.
fn pair_admits(
    link_id: [u8; 16],
    peer: [u8; ADDRESS_LEN],
    identity: &min_identity::PublicIdentity,
    clock: Clock,
    me: &PrivateIdentity,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> PairAdmission {
    let Some(pair) = state
        .link_registry
        .get(&link_id)
        .and_then(|s| s.pq.pair.clone())
    else {
        return PairAdmission::Admitted;
    };
    if let Some(contact) = pair.peer {
        if contact != peer {
            return PairAdmission::Taken;
        }
        // The contact came on the secret this node offered the pair: it
        // holds it, whatever became of its answer.
        match state
            .store
            .rendezvous_rekey_done(&peer, &pair.secret, None, clock.unix_ms_i64())
        {
            Ok(true) => {
                state.link_pq.rekeys.remove(&peer);
                state.rendezvous.load(&state.store);
                info!(
                    peer = %hex::encode(peer),
                    "TASK-595: the contact came on the offered secret — the pair moved"
                );
            }
            Ok(false) => {}
            Err(e) => warn!(error = %e, "TASK-595: the pair's offered secret not confirmed"),
        }
        return PairAdmission::Admitted;
    }
    // TASK-581: a pair the adoption makes a request is told once, when born.
    let asked_before = matches!(state.store.is_contact_request(&peer), Ok(true));
    match state
        .store
        .card_secret_adopt(&pair.secret, &peer, clock.unix_ms_i64())
    {
        Ok(true) => {
            if !asked_before && matches!(state.store.is_contact_request(&peer), Ok(true)) {
                info!(peer = %hex::encode(peer), "TASK-581: a stranger took an own card — a request");
                emit(events_tx, NodeEvent::ContactRequest { peer });
            }
        }
        Ok(false) => return PairAdmission::Taken,
        Err(min_store::StoreError::Locked) if state.device.background_delivery => {
            return adopt_card_locked(
                link_id,
                peer,
                &pair.secret,
                pair.period,
                identity,
                clock,
                me,
                events_tx,
                state,
            );
        }
        Err(e) => {
            warn!(error = %e, "TASK-595: the card's secret not adopted");
            return PairAdmission::NotNow;
        }
    }
    match state.store.rendezvous_get(&peer) {
        Ok(Some(held)) => state.rendezvous.adopt_card(&pair.secret, peer, held),
        // Adopted on disk and unreadable now: the next read of the store
        // brings it; this Link is not let through on a guess.
        Ok(None) | Err(_) => {
            warn!("TASK-595: the adopted secret not read back");
            return PairAdmission::NotNow;
        }
    }
    state.link_registry.set_pair(
        &link_id,
        crate::link::state::PairLink {
            peer: Some(peer),
            secret: pair.secret,
            period: pair.period,
        },
    );
    // The owner of the card has no row for whoever took it: without one it
    // could neither answer nor check what the new contact sends next.
    if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
        peer,
        identity,
        &mut state.paths.path_table,
        &state.store,
        clock.unix_ms_i64(),
    ) {
        warn!(error = %e, "TASK-595: the new contact's identity not kept");
    }
    info!(
        peer = %hex::encode(peer),
        "TASK-595: first contact on an own card — its secret is the pair's now"
    );
    state.profile_push.begin_anew(&peer);
    PairAdmission::Admitted
}

/// TASK-620: the first contact on an own card while the store is locked —
/// the phone in a pocket. Refusing it would hold the holder's first message
/// until the owner opens the app; instead the adoption rides the spool
/// sealed to self, as a message would, and the node lets the Link in from
/// what it holds in memory. The unlock writes the adoption before the
/// messages spooled after it and tells of the request again
/// (`drain_inbound_spool_sync`). A spool that refuses the row refuses the
/// Link: an adoption nothing would write is not let through.
///
/// A peer with no pair is a request, and is told so now as well: what it
/// sends before the unlock — its profile (TASK-619) — must find it known
/// as one. The UI keeps the requests as a set, so the second telling at
/// the unlock changes nothing there.
#[allow(clippy::too_many_arguments)]
fn adopt_card_locked(
    link_id: [u8; 16],
    peer: [u8; ADDRESS_LEN],
    secret: &min_store::rendezvous::RendezvousSecret,
    period: u64,
    identity: &min_identity::PublicIdentity,
    clock: Clock,
    me: &PrivateIdentity,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> PairAdmission {
    // A contact deleted or blocked under this lock: its old pair waits on
    // disk for the unlock to wipe it. It is let in after that, as a
    // stranger — a request — and not from memory now.
    if state.rendezvous.forgot(&peer) {
        info!(peer = %hex::encode(peer), "TASK-620: a forgotten contact on an own card — not until the unlock");
        return PairAdmission::NotNow;
    }
    if !state.rendezvous.card_takes(secret, &peer) {
        return PairAdmission::Taken;
    }
    let received_at = clock.unix_ms_i64();
    let record = crate::spool::CardAdoptSpoolRecord {
        received_at,
        secret: secret.clone(),
        peer,
    };
    let spooled = crate::handlers::append_sealed_to_spool(&state.store, 0, received_at, || {
        crate::spool::seal_card_adopt_to_self(me, &record)
    });
    if !spooled {
        warn!("TASK-620: the card adopted while locked not spooled — Link refused for now");
        return PairAdmission::NotNow;
    }
    let a_request = !state.rendezvous.has(&peer);
    state.rendezvous.adopt_card_locked(secret, peer);
    if a_request {
        emit(events_tx, NodeEvent::ContactRequest { peer });
    }
    state.link_registry.set_pair(
        &link_id,
        crate::link::state::PairLink {
            peer: Some(peer),
            secret: secret.clone(),
            period,
        },
    );
    if let Err(e) = crate::pq_bundle_session::bind_proved_identity(
        peer,
        identity,
        &mut state.paths.path_table,
        &state.store,
        received_at,
    ) {
        warn!(error = %e, "TASK-620: the new contact's identity not kept while locked");
    }
    info!(
        peer = %hex::encode(peer),
        "TASK-620: first contact on an own card while locked — adopted in memory, spooled"
    );
    state.profile_push.begin_anew(&peer);
    PairAdmission::Admitted
}
