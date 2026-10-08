// SPDX-License-Identifier: Apache-2.0
//! Handlers for the `Data` packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::Data` over a Link, outside the RATCHET and Resource contexts.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_link_data<T: Transport>(
    data: DataPacket,
    from: TransportAddr,
    clock: Clock,
    config: &Config,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    own_prekeys: &mut min_ratchet::prekey_rotation::OfflinePrekeyStore,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let ld_outcome = handle_incoming_link_data(
        clock,
        &data,
        &mut state.link_registry,
        Some(&state.store),
        &mut state.nonce_tracker,
        clock.unix_ms_i64(),
        propagation_gate,
    );
    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
    // гейт `handlers.rs` «нет live link».
    if ld_outcome.no_live_link {
        if let Some(sink) = &events_tx {
            sink.note_link_data_dropped_no_session();
        }
    }
    if let Some(ack) = &ld_outcome.pair_ack {
        take_pair_ack(ack, events_tx, state);
    }
    // TASK-170 §7.3: a frame that opened on an upgraded Link of B is B's
    // sign of life. A propagation node's Link proves the node, not B.
    if let Some(peer) = ld_outcome
        .opened
        .and_then(|link_id| state.link_registry.verified_peer(&link_id))
    {
        state
            .pairs
            .proofs
            .note_life(&peer.address, tokio::time::Instant::now());
    }
    if let Some((link_id, pubkey64)) = ld_outcome.identified {
        // `LINK-PQ-UPGRADE` rule E (§5.4): decided once, when the core is
        // bound. The next packet of this Link is routed after this line.
        let is_peer_core = state.peer_table.iter().any(|peer| {
            crate::pq_bundle_session::peer_cores(
                peer.dest_hash(),
                &state.path_table,
                Some(&state.store),
            )
            .contains(&pubkey64)
        });
        if is_peer_core {
            state.link_registry.note_classic_peer_core(&link_id);
        }
        emit(events_tx, NodeEvent::LinkIdentified { link_id, pubkey64 });
    }
    if ld_outcome.peer_core_classic_withheld {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_pq(crate::link_pq::LinkPqCounter::IdentifyPeerCoreClassic);
        }
    }
    // A-S4c2-link-reuse lifetime-sync:
    // peer закрыл Link (LINKCLOSE) —
    // снять ВСЕХ спутников (mirror
    // STALE-teardown arm).
    //
    // `LINK-COUNT-UNCAPPED`: до этой
    // правки арм чистил `state.bundle_served`,
    // `state.sync_links` и ratchet, но НЕ
    // `state.resource_links` — а сессию
    // `registry.close` уже снёс. Значит
    // Resource-контекст оставался висеть
    // навсегда: watchdog ходит по
    // `state.link_registry`, и выселенного
    // link_id для него не существует.
    // Утечка без верхней границы и без
    // срока — по записи на каждый
    // закрытый пиром Link, то есть ею
    // управлял кто угодно снаружи.
    if let Some(closed) = ld_outcome.closed_link_id {
        forget_link_satellites(
            &closed,
            &mut state.resource_links,
            &mut state.resource_budget,
            &mut state.bundle_served,
            &mut state.sync_links,
            &mut state.tracked_uploads,
            &mut state.ratchet_registry,
            &mut state.link_pq,
            &state.store,
            events_tx,
            "peer LINKCLOSE",
        );
    }
    // ANNOUNCE-A3b: we are asked for a PQ bundle, answered only for OUR OWN
    // addresses and once per Link (a repeat is healed by the Resource's ARQ,
    // not by a second request). `PROP-PEER-KEY-FROM-BUNDLE`: the delivery
    // address answers both parts, the propagation address part A only.
    if let Some((link_id, request)) = ld_outcome.pq_bundle_request {
        let min_ratchet::pq_bundle::PqBundleRequest {
            wanted,
            want,
            challenge,
        } = request;
        if let Some(sink) = events_tx.as_ref() {
            sink.note_pq_bundle_request_rx();
        }
        let own_dest = crate::pq_bundle_session::own_bundle_dest(
            &wanted,
            want,
            my_lxmf_dest,
            my_propagation_dest.as_ref(),
        );
        // TASK-170 §3.0 step 4в: a storage node answers from its cache about
        // its clients to anyone with a Link, a phone about members of its
        // groups to a member of the same group.
        let answer = match own_dest {
            Some(own_dest) => Some(BundleAnswer::Own(own_dest)),
            None if want == PqBundleWant::Cached => super::bundle_relay::foreign_answer(
                &wanted,
                link_id,
                config.propagation.enabled,
                clock.unix_ms() / 1000,
                state,
            ),
            None => None,
        };
        if answer.is_none() {
            tracing::debug!(
                wanted = %hex::encode(wanted),
                ?want,
                "A3b: bundle of a foreign address with no right to answer, or part B of our propagation address — ignored"
            );
        } else if !state
            .bundle_served
            .insert((link_id, wanted, want.to_wire()))
        {
            // `PROP-PEER-KEY-FROM-BUNDLE` tail: the key names the ADDRESS as
            // well, because one node answers for two of them (delivery and
            // propagation) over one Link. Keyed on the pair alone, the second
            // request — the one a peer session needs — was dropped in silence.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                wanted = %hex::encode(wanted),
                "A3b: этот бандл на этом Link'е уже отдан, дубль игнорируем"
            );
        } else if let Some(retry_after) = answer.as_ref().and_then(|answer| {
            super::bundle_relay::serve_busy(
                answer,
                link_id,
                from,
                &config.bundle_serve,
                tokio::time::Instant::now(),
                state,
            )
        }) {
            // TASK-170 §3.0: within the right, past the share. Not served on
            // this Link, so the asker may repeat it when the window turns.
            state
                .bundle_served
                .remove(&(link_id, wanted, want.to_wire()));
            if let Some(pkt) =
                super::bundle_relay::busy_packet(link_id, retry_after, events_tx, state)
            {
                transport.broadcast(pkt).await;
            }
        } else if let (Some(answer), Some(rctx)) = (answer, state.resource_links.get_mut(&link_id))
        {
            // S4: какую часть отдать, говорит
            // запрос. Часть А идёт при первом
            // контакте, часть Б — фоновым
            // запросом, пока Link ещё жив.
            // TASK-170 §3.0: part B about our own
            // address carries the asker's
            // challenge as `freshness` — the proof
            // it was issued by us after the request.
            let wire = match (answer, want) {
                (BundleAnswer::Client(wire) | BundleAnswer::Member(wire), _) => wire,
                (BundleAnswer::Own(own_dest), PqBundleWant::Verify) => {
                    build_own_part_a(me, own_dest)
                }
                (BundleAnswer::Own(own_dest), PqBundleWant::Prekey) => {
                    crate::pq_bundle_session::serve_own_part_b(
                        me,
                        own_dest,
                        own_prekeys,
                        &state.store,
                        clock.unix_ms() / 1000,
                        challenge,
                    )
                }
                (BundleAnswer::Own(own_dest), PqBundleWant::Cached) => {
                    crate::pq_bundle_session::serve_own_cached(
                        me,
                        own_dest,
                        own_prekeys,
                        &state.store,
                        clock.unix_ms() / 1000,
                        challenge,
                    )
                }
            };
            // `PKT-F6b`: освежить RTT ДО
            // создания sender'а. LRRTT приезжает
            // сразу за LP, а `set_rtt` иначе
            // случится только на следующем
            // resource-watchdog-тике (1 с) —
            // то есть уже после того, как
            // передача бандла заведена с
            // консервативным ASSUMED_RTT.
            rctx.set_rtt(state.link_registry.rtt(&link_id));
            // Collision-retry ≤2 с новым
            // resource_random — как у остальных
            // start_send-сайтов.
            let mut adv: Option<(u8, Vec<u8>)> = None;
            for attempt in 0..3 {
                match rctx.start_send_untracked(&wire, &random4(), &random4()) {
                    Ok(Some(a)) => {
                        adv = Some(a);
                        break;
                    }
                    // RES-OUTGOING-NOT-SERIALIZED
                    // измерение: под
                    // serialize_outgoing —
                    // поставлено в очередь на
                    // этом Link'е, не ошибка.
                    Ok(None) => break,
                    Err(e) if attempt < 2 => warn!(
                        error = %e, attempt,
                        "A3b: bundle start_send collision, retry"
                    ),
                    Err(e) => warn!(
                        error = %e,
                        "A3b: bundle start_send failed"
                    ),
                }
            }
            match adv {
                Some((ctx, payload)) => {
                    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                    transport.broadcast(pkt.to_bytes()).await;
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_pq_bundle_request_served();
                    }
                    info!(
                        link_id = %hex::encode(link_id),
                        bytes = wire.len(),
                        "A3b: PQ-bundle answered via Resource"
                    );
                }
                None => {
                    // Отдать не смогли — снимаем
                    // отметку, повторный запрос
                    // на этом Link'е допустим.
                    state
                        .bundle_served
                        .remove(&(link_id, wanted, want.to_wire()));
                }
            }
        } else {
            state
                .bundle_served
                .remove(&(link_id, wanted, want.to_wire()));
            warn!(
                link_id = %hex::encode(link_id),
                "A3b: запрос бандла на Link'е без Resource-контекста, drop"
            );
        }
    }
    if let Some((link_id, retry_after)) = ld_outcome.pq_bundle_busy {
        super::bundle_relay::take_busy(
            link_id,
            retry_after,
            tokio::time::Instant::now(),
            events_tx,
            state,
        );
    }
    // RNS-2: echo-reply 0xFE на probe —
    // иначе initiator-сторона peer'а
    // считает живой link мёртвым (STALE
    // через 720s). Mirror Link.py:1149-53.
    if let Some(link_id) = ld_outcome.keepalive_reply {
        if let Some(key) = state.link_registry.derived_key(&link_id) {
            match link_state::build_keepalive_reply_packet(link_id, &key) {
                Ok(pkt) => {
                    if let Err(e) = transport.send_to(from, pkt.to_bytes()).await {
                        tracing::debug!(
                                                            error = %e, ?from,
                                                            "keepalive reply \
                                                             send_to failed");
                    }
                }
                Err(e) => {
                    warn!(error = %e,
                                                        "build_keepalive_\
                                                         reply_packet failed");
                }
            }
        }
    }
    // `PKT-F10d` G1 (нода): `/get` от клиента.
    // Гейт тройной: узел объявлен propagation-
    // нодой, Link пришёл именно на её
    // destination, путь запроса — наш. Иначе
    // обычный delivery-Link отвечал бы за
    // хранилище, которого у него нет.
    if let Some((link_id, request_id, req)) = ld_outcome.request.as_ref() {
        let is_prop_link = state.link_registry.get(link_id).map(|s| s.target_kind)
            == Some(link_state::LinkTargetKind::Propagation);
        // `CHANNEL-S1`: the card of a hosted channel.
        if super::channel::on_request(
            *link_id,
            req,
            config.propagation.enabled && is_prop_link,
            clock,
            transport,
            state,
        )
        .await
        {
            // Answered by the channel module.
        } else if config.propagation.enabled
            && is_prop_link
            && req.path_hash == crate::propagation_sync::sync_path_hash()
        {
            serve_sync_request(
                *link_id,
                *request_id,
                req,
                transport,
                propagation_gate,
                clock.unix_secs_f64(),
                state,
            )
            .await;
        } else if config.propagation.enabled
            && is_prop_link
            && req.path_hash == crate::prop_offer::offer_path_hash()
        {
            // `PROP-OFFER-WIRE` (side B): the same three gates `/get` passes
            // — this node is a propagation node, the Link came to its
            // propagation destination, the path is ours — and then a fourth
            // that `/get` has no need of: the asker must be a peer on this
            // operator's own list. The mask is an oracle over everybody's
            // mail (risk R3), so admission to `/get` must not be admission to
            // it.
            super::prop_offer::serve_offer_request(
                *link_id,
                *request_id,
                req,
                transport,
                &state.link_registry,
                &state.peer_table,
                // `&Store` не `Send`, а плечо `.await`'ит — см. подпись
                // `serve_offer_request` и `serve_sync_request` рядом.
                &mut state.store,
                &mut state.propagation_throttle,
                clock.unix_secs_f64(),
                events_tx,
            )
            .await;
        } else {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                enabled = config.propagation.enabled,
                is_prop_link,
                "REQUEST на необслуживаемый путь — drop"
            );
        }
    }
    // Ответ на наш REQUEST. Две половины, и разводит их тот же ОДИН вопрос,
    // что вердикт заливки ниже: чей это Link.
    //
    // `PROP-OFFER-WIRE`: на сеансе с пиром это маска на нашу страницу, и
    // книжка клиентского синка тут ни при чём — у пирового раунда нет ни
    // `SyncLinkState`, ни адреса, чью почту мы забираем.
    if let Some((link_id, resp)) = ld_outcome.response.as_ref() {
        let peer = state
            .peer_channels
            .peer_of_session(link_id, &state.link_registry);
        match peer {
            Some(peer) => {
                super::prop_offer::on_peer_offer_response(
                    peer,
                    resp,
                    clock,
                    my_lxmf_dest,
                    my_propagation_dest,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            None => {
                advance_sync_response(*link_id, resp, transport, events_tx, clock, me, state).await;
            }
        }
    }
    // `PKT-F10b-UPLOAD-REJECT-SILENT` (нода):
    // заливка одним link-пакетом отвергнута —
    // называем причину по тому же Link'у.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_out {
        send_upload_verdict(&state.link_registry, transport, link_id, verdict).await;
    }
    // `PROP-PEER-SYNC-INSTRUMENT`: вход приёма «link-пакет».
    if let (Some(ingest), Some(sink)) = (ld_outcome.propagation_ingest, events_tx.as_ref()) {
        sink.note_propagation_ingest(ingest);
    }
    // Исход нашей заливки, названный принимающей стороной. Две половины, и
    // разводит их ОДИН вопрос: чей это Link.
    //
    // `PROP-PEER-SYNC-DRIVER`: если Link — наш сеанс с пиром, вердикт
    // отвечает телу синка, и книжка клиентской очереди тут ни при чём (у
    // пересылаемого конверта нет нашей строки outbox — он чужой). Иначе это
    // наша клиентская заливка на ноду.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_in {
        let peer = state
            .peer_channels
            .peer_of_session(&link_id, &state.link_registry);
        match peer {
            Some(peer) => {
                super::peer_sync::on_peer_verdict(
                    peer,
                    verdict,
                    clock,
                    my_lxmf_dest,
                    my_propagation_dest,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            None => apply_upload_verdict(
                &state.store,
                events_tx,
                &mut state.tracked_uploads,
                link_id,
                verdict,
            ),
        }
    }
}

/// TASK-170 §3.3 at A: an ack confirms the outbound pair it names, whoever
/// sent it — only the seed's holder can make its tag. TASK-236: the same
/// context carries B's receipt that the SPK of a transfer lives; it takes
/// that SPK's transfers off its misses and confirms nothing.
fn take_pair_ack(ack: &[u8], events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    use crate::pair_intake::PairCounter;
    let pairs = &mut state.pairs;
    let counter = if let Some(peer) = pairs.registry.confirm_ack(ack) {
        // §7.3: the resend backoff starts over on an ack.
        pairs.proofs.note_ack(&peer);
        PairCounter::AckConfirmed
    } else if let Some((peer, spk)) = pairs
        .registry
        .alive_spk(ack, |peer| pairs.proofs.transfer_spks(peer))
    {
        pairs.proofs.note_alive(&peer, &spk);
        PairCounter::AliveTaken
    } else {
        PairCounter::AckUnmatched
    };
    if let Some(sink) = events_tx {
        sink.note_pair(counter);
    }
}

/// `IncomingPacket::Data` addressed to a single destination, not a Link.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_nonlink_data<T: Transport>(
    data: DataPacket,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let outcome = handle_incoming_data_paired(
        clock,
        &data,
        me,
        &my_lxmf_dest.hash,
        my_propagation_dest.as_ref().map(|d| &d.hash),
        &state.path_table,
        Some(&state.store),
        state.background_delivery,
        propagation_gate,
        &mut state.nonce_tracker,
        Some(&mut state.pairs.registry),
    );
    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
    // адресный гейт `handlers.rs` — пакет не нам.
    if outcome.not_our_destination {
        if let Some(sink) = &events_tx {
            sink.note_data_dropped_not_our_dest();
        }
    }
    if let Some(ack) = &outcome.pair_ack {
        take_pair_ack(ack, events_tx, state);
    }
    if let (Some(counter), Some(sink)) = (outcome.pair_envelope, events_tx.as_ref()) {
        sink.note_pair(counter);
    }
    // `PROP-PEER-SYNC-INSTRUMENT`: вход приёма «одиночный пакет».
    if let (Some(ingest), Some(sink)) = (outcome.propagation_ingest, events_tx.as_ref()) {
        sink.note_propagation_ingest(ingest);
    }
    for p in outcome.proofs {
        if let Err(e) = transport.send_to(from, p).await {
            tracing::debug!(error = %e, ?from,
                                            "PROOF send_to failed");
        }
    }
    // ANNOUNCE-A5: отправитель непроверяем —
    // либо core-only, либо не известен вовсе
    // (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`).
    // Сообщение не принято и не подтверждено.
    // Бандл тянем только когда есть ЧЕМ: у
    // core-only есть адрес и ключ ядра, у
    // незнакомца нет ни того, ни другого —
    // `pq_readiness` отдаёт `Unknown`, и запись
    // ждёт его визитки. Дождаться её и запустить
    // подтяжку — работа `drive_held_inbound`:
    // здесь попытка ОДНА, и для незнакомца она
    // заведомо пустая.
    if let Some((src, wire)) = outcome.needs_bundle {
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`:
        // нарезка — ОДНО сообщение, и слот
        // очереди ей положен один. См.
        // `absorb_frag_before_hold`.
        let to_hold = absorb_frag_before_hold(
            &mut state.group_registry,
            events_tx,
            src,
            wire,
            clock.unix_ms_i64(),
        );
        if let Some(wire) = to_hold {
            // Копия — цена того, что `hold` забирает
            // тело себе, а решение «легло ли» приходит
            // после. Она ограничена `MAX_HELD_WIRE`
            // (8 КБ) и делается только на пути
            // удержания, а не на приёме вообще.
            let mirror = wire.clone();
            // `HELD-INBOUND-KEYED-ON-UNVERIFIED-
            // SOURCE`: см. второй сайт удержания.
            let known = crate::held_inbound::sender_knowledge(&state.path_table, &src, &wire);
            let held =
                state
                    .awaiting_sender_bundle
                    .hold(src, wire, tokio::time::Instant::now(), known);
            if held == crate::held_inbound::HoldOutcome::Held {
                mirror_held_inbound(&state.store, &src, &mirror, clock.unix_ms_i64());
            }
            if held != crate::held_inbound::HoldOutcome::Held {
                if let Some(sink) = &events_tx {
                    sink.note_held_inbound_refused(held);
                }
                warn!(
                    source = %hex::encode(src),
                    ?held,
                    senders = state.awaiting_sender_bundle.len(),
                    "A5-HOLD: входящее НЕ придержано — \
                     сообщение ПОТЕРЯНО (повтора у этого \
                     потока нет)"
                );
            }
        }
        if let PqReadiness::NeedsBundle(core_pub) =
            pq_readiness(&src, &state.path_table, &state.store)
        {
            // Входящее письмо от непроверенного
            // отправителя: нужна его подпись, не
            // его пре-ключ.
            let noted = note_prekey_intent(&state.store, src, PullIntent::ToVerify);
            initiate_bundle_pull(
                src,
                core_pub,
                PqBundleWant::Verify,
                noted,
                transport,
                &state.bundle_relay,
                &mut state.bundle_pulls,
                events_tx,
            )
            .await;
        }
    }
    // FT-net4 bug-2/7 (M4): входящее ушло в sealed
    // spool (locked-DEK, фон) ⇒ контент-less нотиф-
    // event. Взаимоисключимо с outcome.lxmf (при
    // spool live-outcome подавлен). Реальная вставка
    // + LxmfReceived — на drain (unlock).
    if let Some(src) = outcome.spooled_sender {
        emit(
            events_tx,
            NodeEvent::BackgroundMessageSpooled { source_hash: src },
        );
    }
    if let Some(lxmf) = outcome.lxmf {
        // TASK-170 §7.3: a message B signed, heard live: B's sign of life.
        if lxmf.verified {
            state
                .pairs
                .proofs
                .note_life(&lxmf.source_hash, tokio::time::Instant::now());
        }
        let relay_copies = prepare_relay_copies(clock, &lxmf, &state.store, me);
        let consumed = handle_incoming_group_meta_pushing(
            clock,
            events_tx,
            me,
            transport,
            &lxmf,
            &mut GroupMetaCtx {
                store: &mut state.store,
                path_table: &state.path_table,
                group_registry: &mut state.group_registry,
                blocked_sends: &mut state.blocked_sends,
                background_delivery: state.background_delivery,
                from_storage_node: false,
            },
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
        if !consumed {
            emit_lxmf_or_apply_receipt(clock, events_tx, &state.store, me, lxmf);
        }
        send_relay_copies(
            relay_copies,
            me,
            transport,
            events_tx,
            clock.unix_ms_i64(),
            &mut state.store,
            &mut state.blocked_sends,
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
    }
}

/// `IncomingPacket::Data` over a Link in the RATCHET context: MLS decrypt off the runtime, then the
/// resulting actions.
pub(super) async fn on_ratchet_data<T: Transport>(
    data: DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // §16.5 D5 (R): a ratchet session binds only to an upgraded Link. Without
    // this, a dishonest initiator's classical BUNDLE would bind R's session
    // to a classical Link, and R's own messages would ride it. It also closes
    // the Resource path of a handshake stage: its marker arms
    // `accepts_resource_handshake` only through `on_link_message` below.
    // Only our own Links: a shared medium delivers every Link's frames to
    // every neighbour, and a foreign Link is dropped below with no count.
    if state.link_registry.get(&link_id).is_some()
        && state.link_registry.verified_peer(&link_id).is_none()
    {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_pq(crate::link_pq::LinkPqCounter::ClassicRatchetDrop);
        }
        tracing::debug!(
            link = %hex::encode(link_id),
            "LINK-PQ-DELIVERY-LEGS: ratchet frame on a Link that is not upgraded, drop"
        );
        return;
    }
    if let Some(dk) = state.link_registry.derived_key(&link_id) {
        // OPT-2-followup: on_link_message выполняет sync MLS
        // decrypt + sync rusqlite save (persist_after_op →
        // mls_state_save_cas) — уносим в spawn_blocking
        // (block_in_place пинил worker и паниковал бы на
        // current_thread runtime). Store/registry move-and-
        // return через blocking-task; await инлайн сохраняет
        // save-before-send порядок (A-S1-persist S3).
        // peer_lookup не может ссылаться на state.path_table из
        // 'static-замыкания — нужен снимок.
        // `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`:
        // снимок теперь ОДНОЙ записи, а не всей
        // таблицы, см. `ratchet_peer_pub_snapshot`.
        let peer_pubs = ratchet_peer_pub_snapshot(
            &state.path_table,
            state.ratchet_registry.dest_for_link(&link_id),
        );
        // Трипвайр к посылке снимка: чужой адрес
        // в lookup'е означает, что посылка
        // протухла, и молчать об этом нельзя —
        // `check_identity_binding` прочитает
        // `None` как MITM.
        let peer_pub_misses = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let misses_bg = Arc::clone(&peer_pub_misses);
        // S4: роль Link-сессии → dir AAD
        // (anti-reflection). peer_dir для open
        // входящего, my_dir для seal ответов.
        let Some(link_role) = state.link_registry.get(&link_id).map(|s| s.role) else {
            tracing::warn!(
                link = %hex::encode(link_id),
                "link session gone after dk fetch (TOCTOU); dropping packet"
            );
            return;
        };
        let peer_dir = link_role.rx_dir();
        let my_dir = link_role.tx_dir();
        let me_bg = Arc::clone(me);
        // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: the address the Link's upgrade
        // proved; a BUNDLE_REQUEST must name it.
        let link_peer = state
            .link_registry
            .verified_peer(&link_id)
            .map(|p| p.address);
        let token = data.encrypted_token;
        let mut st = std::mem::take(&mut state.store);
        let mut reg = std::mem::take(&mut state.ratchet_registry);
        let dk_bg = dk.clone();
        let (res, st_back, reg_back) =
            crate::blocking::join(tokio::task::spawn_blocking(move || {
                // `RATCHET-RX-JOINERROR-KILLS-NODE-LOOP`:
                // байты внутри токена выбирает
                // пир, разбирает их openmls, и
                // паника там уносила бы весь
                // `node_loop` через `JoinError`
                // ниже. Щит на том же уровне,
                // что и в `min-ratchet`
                // (`apply_commit_gated` /
                // `decrypt`): паника → `Err`,
                // Store и реестр возвращаются
                // владельцу целыми.
                // ⚠️ Живёт только при
                // `panic = "unwind"`; в
                // поставляемой сборке профиль
                // `abort` делает его инертным —
                // см. `RELEASE-ABORT-MAKES-
                // CATCH-UNWIND-INERT`.
                let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    reg.on_link_message(
                        link_id,
                        dk_bg,
                        peer_dir,
                        &token,
                        link_peer,
                        &me_bg,
                        |dh| {
                            let got = peer_pubs.get(dh).copied();
                            if got.is_none() {
                                misses_bg.fetch_add(1, Ordering::Relaxed);
                            }
                            got
                        },
                        &mut st,
                    )
                })) {
                    Ok(r) => r,
                    Err(_) => Err(crate::ratchet_session::RatchetSessionError::Ratchet(
                        "паника при разборе входящего \
                                                             RATCHET-пакета перехвачена"
                            .into(),
                    )),
                };
                (r, st, reg)
            }))
            .await;
        state.store = st_back;
        state.ratchet_registry = reg_back;
        let misses = peer_pub_misses.load(Ordering::Relaxed);
        if misses > 0 {
            tracing::warn!(
                link = %hex::encode(link_id),
                misses,
                "RATCHET-RX: identity-binding спросил адрес \
                 вне снимка — посылка снимка протухла"
            );
        }
        // ANNOUNCE-A4 (сторона отвечающего) /
        // `RELAY-DOES-NOT-CHECK-MTU` (R): общий
        // гейт с `on_resource_data`'s
        // handshake-веткой — см.
        // `announce_a4_gate`.
        if announce_a4_gate(link_id, clock, transport, events_tx, state).await {
            return;
        }
        match res {
            Ok(actions) => {
                state.link_registry.note_inbound(&link_id, clock.now());
                apply_ratchet_actions(
                    actions, my_dir, &dk, None, clock, me, transport, events_tx, state,
                )
                .await;
            }
            Err(e) => {
                warn!(error = %e,
                                                    link_id = %hex::encode(link_id),
                                                    "ratchet on_link_message failed");
            }
        }
    } else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "ratchet-data на Link без derived_key, игнор"
        );
    }
}

/// What a bundle request is answered with: our own address's bundle, built
/// per request, a client's cache answer as it was pushed, or a group
/// member's from the cache.
pub(super) enum BundleAnswer<'a> {
    Own(&'a Destination),
    Client(Vec<u8>),
    Member(Vec<u8>),
}
