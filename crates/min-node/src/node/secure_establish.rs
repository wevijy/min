// SPDX-License-Identifier: Apache-2.0
//! Secure session establishment: prekey bundle pulls, session bootstrap and the DEK unlock that resumes it.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// TASK-604: the `LinkRequest` of a service Link to the contact `dest_hash`.
/// A pair with a rendezvous secret is asked on the pair's address and
/// answers with its key, so the request names neither end; a path request
/// goes first, for the relays to learn the key the `LinkProof` is checked
/// with. Without the secret the contact's own address and key are used.
/// The pending Link keeps `dest_hash` either way: it is who the Link is to.
pub(super) async fn link_request_to_contact<T: Transport>(
    transport: &T,
    rendezvous: &mut crate::rendezvous::Rendezvous,
    dest_hash: [u8; ADDRESS_LEN],
    peer_key: [u8; 64],
) -> crate::link::initiator::BuiltLinkRequest {
    let Some(dial) = rendezvous.dial(&dest_hash) else {
        return crate::link::initiator::build_direct_link_request(dest_hash, peer_key);
    };
    if let Some(addr) = rendezvous.seek_for_packet(&dest_hash) {
        transport
            .broadcast(PathRequest::new(addr, random_tag()).to_bytes())
            .await;
    }
    let mut built = crate::link::initiator::build_direct_link_request(dial.addr, dial.key);
    built.pending.dest_hash = dest_hash;
    built.pending.pair_psk = rendezvous.link_psk_to(&dest_hash, &dial.addr);
    built
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn initiate_bundle_pull<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    peer_pub: PublicIdentity,
    want: PqBundleWant,
    intent: IntentNoted,
    transport: &T,
    relay: &crate::bundle_relay::RelayState,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    rendezvous: &mut crate::rendezvous::Rendezvous,
    events_tx: &Option<EventSink>,
) {
    let IntentNoted(intent) = intent;
    // Idempotence: a second command to the same peer, while the first is in progress,
    // would raise a second Link and a second transfer of 6.9 KB.
    if bundle_pulls.values().any(|p| p.peer == dest_hash) {
        info!(
            dest = %hex::encode(dest_hash),
            "A3b: bundle pull already in progress, idempotent ignore"
        );
        return;
    }
    // TASK-170 (e): the owner said "busy" and is asked again only when it
    // said. Every direct pull starts here, the one-shot ones too; what waits
    // for the bundle meanwhile asks the storage node.
    if relay.is_owner_busy(&dest_hash, tokio::time::Instant::now()) {
        info!(
            dest = %hex::encode(dest_hash),
            "TASK-170: the owner said busy, its bundle is not pulled yet"
        );
        return;
    }
    let built =
        link_request_to_contact(transport, rendezvous, dest_hash, peer_pub.to_bytes()).await;
    let link_id = built.pending.expected_link_id;
    let lr_wire = built.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    bundle_pulls.insert(
        link_id,
        BundlePull {
            peer: dest_hash,
            want,
            created_at: sent_at,
            phase: BundlePullPhase::AwaitingLinkProof(Box::new(built.pending)),
            lr_wire,
            challenge: crate::pq_bundle_session::new_pull_challenge(),
            last_lr_sent: sent_at,
            last_progress: sent_at,
            part_a: None,
        },
    );
    if let Some(sink) = events_tx.as_ref() {
        sink.note_pq_bundle_pull_started();
    }
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        ?want,
        ?intent,
        "A3b: PQ-bundle pull → direct-Link initiated"
    );
}

/// Whether part B of `peer` is pulled once its part A is proved: the peer
/// serves one, and we mean to write to it (a fresh intent) or the A/B lever
/// `pq_bundle_eager_prekey` is on. One rule for both places part A is proved,
/// a bundle pull and M3 of a Link upgrade.
pub(super) fn prekey_wanted_after_part_a(
    peer: &[u8; ADDRESS_LEN],
    proved: &PublicIdentity,
    eager: bool,
    store: &min_store::Store,
) -> bool {
    serves_prekey(peer, proved)
        && (eager
            || store
                .prekey_wanted_is_set(*peer, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
                .unwrap_or(false))
}

/// `BUNDLE-B-LAZY-PULL`: we are about to write to this peer, so its offline prekey will
/// be needed. Mark the intent and decide whether part B has to be caught up.
///
/// The synchronous half: all reads of the Store happen before the caller's first `.await`
/// (`Store` is not `Sync`). `Some` ⇒ the peer must be caught up with part B.
///
/// **Why the catch-up stands at send time and not where the envelope is actually
/// brewed.** Both sites of the offline branch (the expiry of
/// [`SECURE_SEND_ESTABLISH_TTL`] and the hand-off on silence after
/// `offline_handoff_after_attempts`) fire exactly when the addressee is ALREADY
/// unreachable: the first by definition (the session did not come up within the
/// window), the second by symptom (no ACKs). There is no one to pull from at that
/// moment, and an attempt would be theatre. Here the peer is reachable exactly as far
/// as the addressee of our message is reachable.
///
/// **The case this catch-up exists for** is the most frequent one on a phone: they
/// wrote to us first, we pulled the bundle only to check the signature
/// ([`PullIntent::ToVerify`] ⇒ part B was not requested), and now we reply ourselves.
/// The usual pull trigger stays silent in that case: the peer is already `Bound`,
/// `pq_readiness` will never return `NeedsBundle`, and without the catch-up an offline
/// envelope to such a correspondent would never be assembled at all.
pub(super) fn plan_prekey_top_up(
    dest_hash: [u8; ADDRESS_LEN],
    store: &min_store::Store,
    path_table: &PathTable,
    noted: IntentNoted,
    now_secs: u64,
) -> Option<(PublicIdentity, IntentNoted)> {
    let cached = store.known_dest_prekey(dest_hash).ok().flatten();
    if cached.is_some_and(|p| min_ratchet::pair_secret::prekey_fits_pair(p.valid_until, now_secs)) {
        // The key is already there and still opens: nothing to catch up. A
        // stale one is caught up like a missing one (TASK-280), or nothing
        // would ever replace it.
        return None;
    }
    // The identity is not yet verified ⇒ part B must NOT be requested: `verify` requires
    // a bound identity and would return `PeerNotBound`. It will be brought by the usual
    // pull (`begin_secure_establish` → `NeedsBundle`); the intent is already marked by
    // then, and part B will arrive on the same Link as part A.
    let bound_pub = crate::pq_bundle_session::bound_identity(&dest_hash, path_table, Some(store))?;
    Some((bound_pub, noted))
}

/// TASK-598: what [`begin_secure_establish`] needs to look for a contact on
/// the rendezvous address of the pair.
pub(super) struct Seeker<'a> {
    pub(super) rendezvous: &'a mut crate::rendezvous::Rendezvous,
    pub(super) asked: &'a mut neighbour_announce::NeighbourAnnounces,
}

/// TASK-598: the contact answered on the rendezvous address this node asked
/// for, with the key of the pair. The `LinkRequest` goes to that address;
/// the request that waited for the path is spent.
pub(super) async fn rendezvous_found<T: Transport>(
    found: crate::rendezvous::Found,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.delivery.pending_secure_establish.remove(&found.peer);
    if state.ratchet_registry.is_established(&found.peer)
        || state
            .pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == found.peer)
    {
        return;
    }
    let PqReadiness::Bound(identity) =
        pq_readiness(&found.peer, &state.paths.path_table, &state.store)
    else {
        tracing::debug!(
            peer = %hex::encode(found.peer),
            "rendezvous answer for a peer whose identity is no longer bound — ignored"
        );
        return;
    };
    let pair_psk = state.rendezvous.link_psk_to(&found.peer, &found.addr);
    initiate_ratchet_link(
        found.peer,
        identity,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        events_tx,
        &mut state.store,
        true,
        &state.paths.path_table,
        &state.client_legs,
        Some(found),
        pair_psk,
    )
    .await;
}

/// How the attempt to start a secure session ([`begin_secure_establish`]) ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SecureEstablishStart {
    /// The identity is verified: the ratchet `LinkRequest` went out.
    RatchetLink,
    /// Only the core keys are known: a PQ-bundle request went out; the handshake follows
    /// after a successful verification (see the resume on `PqBundleBound`).
    BundlePull,
    /// Nothing is known about the peer: a `PathRequest` is needed, the caller decides.
    Unknown,
    /// TASK-598: the peer is reached by the rendezvous address of the pair. A
    /// path request for it is on the air (this call's or an earlier one's);
    /// the `LinkRequest` follows its verified answer (`rendezvous_found`),
    /// never before it. An answer that has just come is used at once
    /// ([`SecureEstablishStart::RatchetLink`], TASK-906).
    RendezvousPath,
}

impl SecureEstablishStart {
    /// Whether the request "bring up the session" is still UNFULFILLED after this attempt.
    ///
    /// `BundlePull` is the second phase of the same request, not its execution: the
    /// handshake starts only after `PqBundleBound`, and the argument of the resumption
    /// there is the record in `pending_secure_establish` (an explicit command has
    /// neither a message in the RAM queue nor a row in the outbox, so there is nothing
    /// else to judge by).
    ///
    /// The rule lives in a method, not in a copy at each site, precisely because
    /// divergent copies were the problem: A5 closed the case in the command arm, while
    /// the announce resume silently dropped the outcome, and an explicit command that
    /// arrived BEFORE the peer's first card hung forever.
    /// (`BUG-ESTABLISH-LOST-ON-PULL`).
    pub(super) fn keeps_request_pending(self) -> bool {
        matches!(
            self,
            SecureEstablishStart::BundlePull | SecureEstablishStart::RendezvousPath
        )
    }
}

/// ANNOUNCE-A4: the single funnel for "start a secure session with a peer".
///
/// **Gate:** the 1-1 body is encrypted only to someone whose identity is PROVEN, that is,
/// whose address is recomputed from the keys we know (S8c). While the card is thick,
/// all peers are such, and the gate passes silently. After the slim-down (A5) the card
/// stops being verifiable: anyone can publish a foreign address with their own Ed25519,
/// and the handshake's identity binding is checked against exactly that
/// (`ratchet_session::check_identity_binding`), so without this gate the first contact
/// would be steered to an impostor. That is the very hole through which Bridgefy was
/// broken; the bundle pull closes it, so here it is a precondition, not an optimisation.
///
/// The decision is taken by ADDRESS (`pq_readiness`), not by a passed-in
/// `PublicIdentity`: in some places we hold only the 64-byte long-term pub from a
/// `PendingLink`, which is core-only by construction and says nothing about whether
/// the record is verified.
#[allow(clippy::too_many_arguments)]
pub(super) async fn begin_secure_establish<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_relay: &mut crate::bundle_relay::RelayState,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    events_tx: &Option<EventSink>,
    store: &mut min_store::Store,
    path_table: &PathTable,
    client_legs: &crate::client_channel::ClientLegs,
    allow_restore: bool,
    seeker: Seeker<'_>,
) -> SecureEstablishStart {
    match pq_readiness(&dest_hash, path_table, store) {
        // TASK-598: a contact with a rendezvous secret is found by path
        // request first, however well its identity is known: a
        // `LinkRequest` sent blind dies at the first relay that never saw
        // the responder's key (plan §0.1 P6).
        PqReadiness::Bound(identity) if seeker.rendezvous.has(&dest_hash) => {
            if pending_ratchet_links
                .values()
                .any(|p| p.peer_dest_hash == dest_hash)
            {
                return SecureEstablishStart::RatchetLink;
            }
            // TASK-906: a packet's request was answered a moment ago.
            if let Some(found) = seeker
                .rendezvous
                .just_found(&dest_hash, RATCHET_ESTABLISH_PATH_TTL)
            {
                let pair_psk = seeker.rendezvous.link_psk_to(&dest_hash, &found.addr);
                initiate_ratchet_link(
                    dest_hash,
                    identity,
                    me,
                    ratchet_registry,
                    transport,
                    pending_ratchet_links,
                    events_tx,
                    store,
                    allow_restore,
                    path_table,
                    client_legs,
                    Some(found),
                    pair_psk,
                )
                .await;
                return SecureEstablishStart::RatchetLink;
            }
            let seek = seeker
                .rendezvous
                .seek(&dest_hash, RATCHET_ESTABLISH_PATH_TTL);
            if let Some(crate::rendezvous::Seek::Ask(addr)) = seek {
                broadcast_path_request(addr, transport, seeker.asked).await;
                info!(
                    dest = %hex::encode(dest_hash),
                    "TASK-598: path request for the pair's rendezvous address"
                );
            }
            SecureEstablishStart::RendezvousPath
        }
        PqReadiness::Bound(recipient_pub) => {
            initiate_ratchet_link(
                dest_hash,
                recipient_pub,
                me,
                ratchet_registry,
                transport,
                pending_ratchet_links,
                events_tx,
                store,
                allow_restore,
                path_table,
                client_legs,
                None,
                None,
            )
            .await;
            SecureEstablishStart::RatchetLink
        }
        PqReadiness::NeedsBundle(core_pub) => {
            info!(
                dest = %hex::encode(dest_hash),
                "A4: peer identity not verified — PQ bundle first, handshake after"
            );
            // The storage node is asked about it too once the owner is past
            // (`FIRST-SEND-NEVER-ASKS-STORAGE-NODE`).
            bundle_relay.note_send_waits(dest_hash, tokio::time::Instant::now());
            // Raising a secure session is undertaken for the sake of sending ⇒ the
            // addressee's prekey will be needed once it goes offline.
            let noted = note_prekey_intent(store, dest_hash, PullIntent::ToSend);
            initiate_bundle_pull(
                dest_hash,
                core_pub,
                PqBundleWant::Verify,
                noted,
                transport,
                bundle_relay,
                bundle_pulls,
                seeker.rendezvous,
                events_tx,
            )
            .await;
            SecureEstablishStart::BundlePull
        }
        PqReadiness::Unknown => {
            bundle_relay.note_send_waits(dest_hash, tokio::time::Instant::now());
            SecureEstablishStart::Unknown
        }
    }
}

/// Whether a send to `peer` waits for a secure session: a message in the RAM
/// queue, an unacked row of the durable queue, or an explicit
/// `EstablishSecureSession` (A5), which has neither but asked for the session,
/// and the request outlives the bundle pull.
pub(super) fn send_waits_for_session(state: &NodeLoopState, peer: &[u8; ADDRESS_LEN]) -> bool {
    state.delivery.pending_secure_establish.contains_key(peer)
        || state
            .delivery
            .pending_secure_send
            .get(peer)
            .is_some_and(|q| !q.is_empty())
        || state.store.outbox_has_unacked(*peer).unwrap_or(false)
}

/// ANNOUNCE-A4: the bundle is bound: raise the secure session for which the pull was
/// undertaken.
///
/// The waiting send counts both the RAM queue (`pending_secure_send`) and the row of the
/// long-term queue on disk (`outbox_has_unacked`): after `MSGR-DELIVERY` a message
/// survives both the peer's departure and our restart, so judging by RAM alone would miss
/// exactly the case for which the queue is durable.
///
/// **The establish window starts here.** `SECURE_SEND_ESTABLISH_TTL` measures the time
/// for the handshake, while the bundle pull is a separate preceding phase; without
/// resetting `enqueued_at` we would hand the handshake the remainder of someone else's
/// budget and on a slow link would guaranteed miss it. The reset is one-off by
/// construction: there will be no repeated pull from the same peer, since it is
/// already bound.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resume_send_after_bundle<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.bundles.bundle_relay.end_send_wait(&peer);
    let waiting = send_waits_for_session(state, &peer);
    state.delivery.pending_secure_establish.remove(&peer);
    if !waiting {
        return;
    }
    if state.ratchet_registry.is_established(&peer)
        || state
            .pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == peer)
    {
        return;
    }
    let now = tokio::time::Instant::now();
    if let Some(queue) = state.delivery.pending_secure_send.get_mut(&peer) {
        for item in queue.iter_mut() {
            item.enqueued_at = now;
        }
    }
    info!(
        dest = %hex::encode(peer),
        "A4: identity verified by bundle — raising a secure session for the waiting send"
    );
    begin_secure_establish(
        peer,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundles.bundle_relay,
        &mut state.bundles.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.paths.path_table,
        &state.client_legs,
        true,
        Seeker {
            rendezvous: &mut state.rendezvous,
            asked: &mut state.announce.neighbour_announces,
        },
    )
    .await;
}

/// FT-net4 bug-2/7 (sealed inbound spool): on DEK unlock (return to the foreground),
/// print the spool accumulated over the background period and move it into the inbox.
/// Per row: `unseal` with the identity's private key → decode → `inbox_insert`
/// (+meta) → `spool_delete` → emit `LxmfReceived`.
///
/// The insert→delete→emit order is deliberate: `inbox_insert` does NOT dedupe, so the
/// spool row is deleted BEFORE the emit. A failed emit (`try_send` + warn, which may
/// silently drop on overflow) is restored on the next inbox load, whereas a failed
/// delete after a successful insert would give a duplicate on the next drain.
/// A corrupt row (unseal/decode failure) → `spool_delete` (a poison row must not block
/// future drains). `inbox_insert` still `Err` (e.g. Locked again through a race) → the
/// row is LEFT (retry on the next unlock).
/// C1: the synchronous part of the spool drain: `store` unseal + `inbox_insert_full` +
/// `spool_delete` for each row. Heavy blocking IO ⇒ called ONLY from a `spawn_blocking`
/// (see `handle_dek_unlock`), NOT on the node_loop executor thread. Returns
/// `Vec<NodeEvent>` instead of an inline emit: the caller emits after `.await` (emit =
/// non-blocking try_send). Semantics 1:1 with the old inline drain.
pub(super) fn drain_inbound_spool_sync(
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<NodeEvent> {
    let mut events = Vec::new();
    let rows = match store.spool_list() {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "FT-net4: spool_list on drain failed — skipped");
            return events;
        }
    };
    if rows.is_empty() {
        return events;
    }
    info!(count = rows.len(), "FT-net4: drain inbound spool on unlock");
    for (id, sealed) in rows {
        let rec = match crate::spool::unseal(me, &sealed) {
            Ok(crate::spool::SpoolEntry::Lxmf(r)) => r,
            Ok(crate::spool::SpoolEntry::Group(g)) => {
                drain_group_row(store, id, &g);
                continue;
            }
            // TASK-252: a journal row is not inbound. The save that lands
            // removes it (`persist_unsaved` right after this drain), and a
            // start applies what a dead run left.
            Ok(crate::spool::SpoolEntry::GroupState(_) | crate::spool::SpoolEntry::Prejoin(_)) => {
                continue
            }
            // TASK-498: applied after this drain (`take_spooled_meta`), so an
            // edit finds the message it edits among the rows just drained.
            Ok(crate::spool::SpoolEntry::Meta(_)) => continue,
            // TASK-620: before the rows after it, so the request is known
            // before its first message is told.
            Ok(crate::spool::SpoolEntry::CardAdopt(card)) => {
                drain_card_adopt(store, id, &card, &mut events);
                continue;
            }
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: spool unseal/decode failed — deleting poison row");
                if let Err(e2) = store.spool_delete(id) {
                    warn!(error = %e2, spool_id = id, "FT-net4: spool_delete (poison) failed");
                }
                continue;
            }
        };
        let title: Option<&[u8]> = rec.title.as_deref();
        // TASK-332: the reference is recorded now, as on a live receive,
        // and only for a row the inbox takes (TASK-490).
        // PROD-STORE-TX: atomic insert. FT-net4 follow-up: inline attachments
        // (SpoolRecord v2) are restored by the same insert as the live receive.
        let (file_id, inserted) = crate::handlers::insert_with_file_reference(
            store,
            rec.file_ref.as_deref(),
            min_store::inbox::InboxInsertFull {
                from_hash: rec.source_hash,
                title,
                content: &rec.content,
                received_at_ms: rec.received_at,
                expires_at_ms: ttl_deadline(rec.received_at, rec.ttl_secs),
                reply_to: rec.reply_to.map(crate::reply_ref::of_incoming),
                reply_quote: rec.reply_quote.as_deref(),
                lxmf_timestamp_f64: Some(rec.lxmf_timestamp),
                image_bytes: rec.image.as_ref().map(|(_, b)| b.as_slice()),
                image_type: rec.image.as_ref().map(|(t, _)| t.as_str()),
                file_name: rec.file.as_ref().map(|(n, _)| n.as_bytes()),
                file_bytes: rec.file.as_ref().map(|(_, b)| b.as_slice()),
                msg_hash: rec.msg_hash.as_ref(),
                file_id: None,
                voice: rec.voice,
                attachments_dropped: rec.attachments_dropped,
            },
        );
        match inserted {
            // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `Ok(None)` means we have already
            // stored this copy (both arrived while the app was minimised). The spool row
            // is deleted all the same and NO event is emitted: it has been dealt with,
            // and otherwise a repeat of the drain would spin on it forever.
            Ok(None) => {
                debug!(
                    spool_id = id,
                    "drain: duplicate incoming — row removed without emit"
                );
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id, "spool_delete (duplicate) failed");
                }
            }
            Ok(Some(_inbox_id)) => {
                // insert→delete→emit (idempotency, see the doc above).
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id,
                        "FT-net4: spool_delete after insert failed (duplicate possible)");
                }
                // reply_quote round trip Vec<u8> → Option<String> for the UI event
                // (persisted above via &[u8], lossless; invalid UTF-8 → None).
                // TASK-433: a reply that names its target quotes this device's copy.
                let snippet = rec
                    .reply_quote
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| s.to_string());
                let (reply_to, reply_quote) =
                    crate::reply_ref::incoming_quote(store, rec.source_hash, rec.reply_to, snippet);
                events.push(NodeEvent::LxmfReceived {
                    source_hash: rec.source_hash,
                    timestamp: rec.lxmf_timestamp,
                    title: rec.title.unwrap_or_default(),
                    content: rec.content,
                    // SEC invariant: true WITHOUT re-checking Ed25519: the HMAC of the seal
                    // guarantees that this node wrote the record, and spool_append is called
                    // ONLY from the verified branch (spool_locked_inbound inside `if verified`).
                    // If the spool ever starts accepting unverified records, this flag must
                    // become a field of SpoolRecord.
                    verified: true,
                    reply_quote,
                    reply_to,
                    // FT-net4 follow-up: inline image/file restored from SpoolRecord v2
                    // (the drain yields the same content as the live receive).
                    image: rec.image,
                    files: rec.file.map(|f| vec![f]).unwrap_or_default(),
                    file_id,
                    file_name: super::app_recv::referenced_file_name(store, file_id),
                    voice: rec.voice,
                    resource_rhash_hex: None,
                    // via_relay was not saved in the spool (cosmetic UX-D-3).
                    via_relay: false,
                    // TASK-511: the time the row above is stored under.
                    received_at_ms: rec.received_at,
                    // TASK-751: the spool record keeps it (v6).
                    attachments_dropped: rec.attachments_dropped,
                    // TASK-812: the spool record does not keep it.
                    arrival: None,
                    disappears: rec.ttl_secs.is_some(),
                });
                // TASK-436: an edit that came before the message, as live.
                events.extend(super::app_recv::applied_edit_event(
                    store,
                    rec.source_hash,
                    rec.lxmf_timestamp,
                ));
                // TASK-836: and a reaction that did.
                events.extend(super::app_recv::applied_reaction_event(
                    store,
                    rec.source_hash,
                    rec.lxmf_timestamp,
                ));
            }
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: drain inbox_insert failed — keeping row for retry");
            }
        }
    }
    events
}

/// TASK-498: the meta messages a locked store spooled, in arrival order, as
/// the outcomes the live dispatcher takes, each with its spool row id. The
/// rows stay until the caller has applied them, so a run that dies in
/// between applies them at the next unlock; every class deferred is
/// idempotent (an edit and a reaction are last-writer-wins, a post is
/// `INSERT OR IGNORE`, a roster change is set-like). A row that no longer
/// parses is poison and goes.
pub(super) fn take_spooled_meta(
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<(i64, crate::events::LxmfOutcome)> {
    let rows = match store.spool_list() {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "TASK-498: spool_list for meta failed — skipped");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (id, sealed) in rows {
        let Ok(crate::spool::SpoolEntry::Meta(rec)) = crate::spool::unseal(me, &sealed) else {
            continue;
        };
        match min_lxmf::parse_carried(&rec.signed_lxmf) {
            // Verified when spooled: only `defer_locked_meta` writes this
            // kind, and only for a verified sender (the drain's rule).
            Ok(lxmf) => out.push((id, crate::events::LxmfOutcome::from_parsed(lxmf, true))),
            Err(e) => {
                warn!(error = %e, spool_id = id, "TASK-498: spooled meta does not parse — dropped");
                if let Err(e2) = store.spool_delete(id) {
                    warn!(error = %e2, spool_id = id, "spool_delete (meta poison) failed");
                }
            }
        }
    }
    out
}

/// TASK-620: write a card adopted while locked. A peer the store had no
/// pair with is a request now, and told so. A card revoked in between finds
/// no row (`Ok(false)`): the row is used up, the next read of the store
/// takes the pair from memory. A failed write keeps the row.
fn drain_card_adopt(
    store: &min_store::Store,
    id: i64,
    card: &crate::spool::CardAdoptSpoolRecord,
    events: &mut Vec<NodeEvent>,
) {
    let peer = card.peer;
    let asked_before = matches!(store.is_contact_request(&peer), Ok(true));
    match store.card_secret_adopt(&card.secret, &peer, card.received_at) {
        Ok(true) => {
            if !asked_before && matches!(store.is_contact_request(&peer), Ok(true)) {
                info!(peer = %hex::encode(peer), "TASK-581: a stranger took an own card — a request");
                events.push(NodeEvent::ContactRequest { peer });
            }
        }
        Ok(false) => warn!(
            peer = %hex::encode(peer),
            "TASK-620: the card adopted while locked is no card's now"
        ),
        Err(e) => {
            warn!(error = %e, spool_id = id, "TASK-620: the card adopted while locked not written — the row stays");
            return;
        }
    }
    if let Err(e) = store.spool_delete(id) {
        warn!(error = %e, spool_id = id, "TASK-620: spool_delete (card) failed");
    }
}

/// TASK-219: write a spooled group message into the history. Its event went
/// when it came, so none goes now; a row already there (`Ok(None)`) is a
/// repeat and its spool row is used up the same. A failed insert keeps the
/// spool row for the next unlock.
pub(super) fn drain_group_row(
    store: &min_store::Store,
    id: i64,
    g: &crate::spool::GroupSpoolRecord,
) {
    let inserted = store.group_inbox_insert(
        &g.group_id,
        g.author,
        &g.sender_key,
        false,
        &g.body,
        g.msg_ts_ms,
        g.recv_ts_ms,
    );
    if let Err(e) = inserted {
        warn!(error = %e, spool_id = id, "drain: group_inbox_insert failed — the row stays");
        return;
    }
    if let Err(e) = store.spool_delete(id) {
        warn!(error = %e, spool_id = id, "drain: spool_delete (group) failed");
    }
}

/// C1: SEC-9 APPLOCK unlock (`NodeCommand::DekUnlock`), moved out of `handle_command`.
/// After the DEK is restored, the spool accumulated over the background period must be
/// printed (unseal + `inbox_insert_full` + `spool_delete` for each row: heavy synchronous
/// blocking IO). A direct call on the executor thread would freeze the whole node_loop
/// (announce/watchdog/keepalive/dispatch) for hundreds of ms to seconds on a large spool,
/// and links would go STALE. The drain is taken into `spawn_blocking` with an owned Store
/// move (the OPT-2 / PROD-ASYNC-BLOCKING-IO pattern); ownership of the `Store` is returned
/// to the caller. The order "drain before the UI sees unlocked" is kept: `emit` after `.await`.
pub(super) async fn handle_dek_unlock(
    clock: Clock,
    dek: crate::events::Dek,
    me: Arc<PrivateIdentity>,
    mut store: min_store::Store,
    events_tx: &Option<EventSink>,
) -> min_store::Store {
    // unlock is a cheap in-memory operation (restoring the DEK), safe on the
    // executor thread. The heavy drain goes to spawn_blocking below.
    store.unlock(*dek.expose());
    info!("SEC-9: Store unlocked — at-rest operations resumed");
    let me_drain = Arc::clone(&me);
    let (store, events, meta) = crate::blocking::join(crate::blocking::spawn(move || {
        let evs = drain_inbound_spool_sync(&store, &me_drain);
        // TASK-417: what a locked store could only tombstone is erased now,
        // after the spool: a spooled copy of an erased message stays out.
        if let Err(e) = store.erase_pending() {
            warn!(error = %e, "TASK-417: erasing the pending tombstones failed");
        }
        let meta = take_spooled_meta(&store, &me_drain);
        (store, evs, meta)
    }))
    .await;
    for ev in events {
        emit(events_tx, ev);
    }
    // TASK-498: the deferred meta goes through the live dispatcher, here on
    // the loop: it needs the real sink (roster prompts are bounded there),
    // and each is one small store write, as when it arrives unlocked.
    for (id, lxmf) in meta {
        super::app_recv::emit_lxmf_or_apply_receipt(clock, events_tx, &store, &me, lxmf);
        if let Err(e) = store.spool_delete(id) {
            warn!(error = %e, spool_id = id, "TASK-498: spool_delete (meta) failed");
        }
    }
    store
}
