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
    if let Some((link_id, pubkey64)) = ld_outcome.identified {
        emit(events_tx, NodeEvent::LinkIdentified { link_id, pubkey64 });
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
            &state.store,
            events_tx,
            "peer LINKCLOSE",
        );
    }
    // ANNOUNCE-A3b: у нас просят PQ-бандл.
    // Отвечаем только за СВОЙ delivery-адрес
    // и только один раз на Link (повтор чинит
    // ARQ Resource'а, а не второй запрос).
    if let Some((link_id, wanted, want)) = ld_outcome.pq_bundle_request {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_pq_bundle_request_rx();
        }
        if wanted != my_lxmf_dest.hash {
            tracing::debug!(
                wanted = %hex::encode(wanted),
                "A3b: запрошен бандл чужого адреса, игнор"
            );
        } else if !state.bundle_served.insert((link_id, want.to_wire())) {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "A3b: бандл на этом Link'е уже отдан, дубль игнорируем"
            );
        } else if let Some(rctx) = state.resource_links.get_mut(&link_id) {
            // S4: какую часть отдать, говорит
            // запрос. Часть А идёт при первом
            // контакте, часть Б — фоновым
            // запросом, пока Link ещё жив.
            let wire = match want {
                PqBundleWant::Verify => build_own_part_a(me, my_lxmf_dest),
                PqBundleWant::Prekey => crate::pq_bundle_session::serve_own_part_b(
                    me,
                    my_lxmf_dest,
                    own_prekeys,
                    &state.store,
                    clock.unix_ms() / 1000,
                    crate::handlers::generate_random_hash(),
                ),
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
                    state.bundle_served.remove(&(link_id, want.to_wire()));
                }
            }
        } else {
            state.bundle_served.remove(&(link_id, want.to_wire()));
            warn!(
                link_id = %hex::encode(link_id),
                "A3b: запрос бандла на Link'е без Resource-контекста, drop"
            );
        }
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
        if config.propagation.enabled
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
        } else {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                enabled = config.propagation.enabled,
                is_prop_link,
                "REQUEST на необслуживаемый путь — drop"
            );
        }
    }
    // `PKT-F10d` G1 (клиент): ответ ноды.
    if let Some((link_id, resp)) = ld_outcome.response.as_ref() {
        advance_sync_response(*link_id, resp, transport, events_tx, clock, me, state).await;
    }
    // `PKT-F10b-UPLOAD-REJECT-SILENT` (нода):
    // заливка одним link-пакетом отвергнута —
    // называем причину по тому же Link'у.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_out {
        send_upload_verdict(&state.link_registry, transport, link_id, verdict).await;
    }
    // Клиентская половина: нода назвала исход
    // нашей заливки — принята либо отвергнута.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_in {
        apply_upload_verdict(
            &state.store,
            events_tx,
            &mut state.tracked_uploads,
            link_id,
            verdict,
        );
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
    let outcome = handle_incoming_data(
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
    );
    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
    // адресный гейт `handlers.rs` — пакет не нам.
    if outcome.not_our_destination {
        if let Some(sink) = &events_tx {
            sink.note_data_dropped_not_our_dest();
        }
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
        let to_hold =
            absorb_frag_before_hold(&mut state.group_registry, src, wire, clock.unix_ms_i64());
        if let Some(wire) = to_hold {
            // Копия — цена того, что `hold` забирает
            // тело себе, а решение «легло ли» приходит
            // после. Она ограничена `MAX_HELD_WIRE`
            // (8 КБ) и делается только на пути
            // удержания, а не на приёме вообще.
            let mirror = wire.clone();
            // `HELD-INBOUND-KEYED-ON-UNVERIFIED-
            // SOURCE`: см. второй сайт удержания.
            let known = sender_knowledge(&state.path_table, &src);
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
        let relay_pkts = prepare_relay_packets(clock, &lxmf, &state.store, me);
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
            },
            Some(&mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
            )),
        )
        .await;
        if !consumed {
            emit_lxmf_or_apply_receipt(clock, events_tx, &state.store, me, lxmf);
        }
        broadcast_relay_packets(relay_pkts, transport).await;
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
        let token = data.encrypted_token;
        let mut st = std::mem::take(&mut state.store);
        let mut reg = std::mem::take(&mut state.ratchet_registry);
        let (res, st_back, reg_back) = tokio::task::spawn_blocking(move || {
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
                    dk,
                    peer_dir,
                    &token,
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
        })
        .await
        // Недостижимо, пока щит выше жив:
        // паника внутри таска в него и
        // упирается. Остаётся отмена таска,
        // которой у `spawn_blocking` нет.
        .expect("ratchet RX blocking task panicked");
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
        // ANNOUNCE-A4 (сторона отвечающего):
        // BUNDLE_REQUEST назвал адрес инициатора —
        // это первый момент, когда мы знаем, КТО с
        // нами говорит. Личность непроверена ⇒
        // отвечать нечем: подпись её сообщений мы
        // сверить не сможем (`lxmf_source_hash`
        // выводится из полной identity), и тело
        // резал бы SEC-5. Снимаем pending, тянем
        // бандл; повтор запроса (SIM-FIND-6, ~1 с)
        // застанет нас готовыми.
        if let Some(peer) = state.ratchet_registry.dest_for_link(&link_id) {
            if let PqReadiness::NeedsBundle(core) =
                pq_readiness(&peer, &state.path_table, &state.store)
            {
                if state.ratchet_registry.drop_pending_responder(&peer) {
                    info!(
                        peer = %hex::encode(peer),
                        "A4: handshake от непроверенной личности — сперва её PQ-бандл"
                    );
                    // Пир жив и только что писал —
                    // Link не должен протухнуть из-за
                    // того, что мы отложили ответ.
                    state.link_registry.note_inbound(&link_id, clock.now());
                    // Нам ПИШУТ. Нужна только
                    // личность — сверить
                    // подпись; его офлайн
                    // пре-ключ здесь не
                    // участвует.
                    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                    initiate_bundle_pull(
                        peer,
                        core,
                        PqBundleWant::Verify,
                        noted,
                        transport,
                        &mut state.bundle_pulls,
                        events_tx,
                    )
                    .await;
                    return;
                }
            }
        }
        match res {
            Ok(actions) => {
                state.link_registry.note_inbound(&link_id, clock.now());
                // MSGR-DELIVERY: подтверждения,
                // накопленные за разбор пачки
                // (peer_dest, msg_hash). Шлём ПОСЛЕ
                // цикла — encrypt_app требует
                // owned state.store/registry, а внутри
                // они заняты обходом actions.
                let mut pending_acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])> =
                    Vec::new();
                for a in actions {
                    match a {
                        RatchetAction::SendOnLink {
                            link_id: lid,
                            wrapper_flags,
                            plain,
                        } => {
                            let wrapped =
                                wrap_for_ratchet(&plain, &lid, my_dir, wrapper_flags, &dk);
                            let pkt =
                                DataPacket::new_for_link(lid, wrapped, min_packet::CONTEXT_RATCHET);
                            transport.broadcast(pkt.to_bytes()).await;
                        }
                        RatchetAction::Established { dest_hash, role } => {
                            // MSGR-DELIVERY (SIM-FIND-8):
                            // сессия с пиром установлена
                            // ЗАНОВО ⇒ сохранённые кадры
                            // сделаны прежним ratchet'ом и
                            // принадлежат прошлой эпохе MLS —
                            // получатель их отвергнет
                            // («Wrong Epoch»). Сбрасываем,
                            // чтобы delivery-тик перешифровал
                            // из строки текущей сессией.
                            if let Err(e) = state.store.outbox_clear_retry_frames(dest_hash) {
                                warn!(error = %e,
                                                                    "MSGR-DELIVERY: сброс кадров после establish не удался");
                            }
                            // PKT-F19: строки этого пира
                            // снова отправляемы — снять
                            // backoff и дожать ближайшим
                            // flush-тиком.
                            redrive_after_session_up(&state.store, dest_hash, clock.unix_ms_i64());
                            state.delivery_kick = true;
                            emit(
                                events_tx,
                                NodeEvent::SecureSessionEstablished { dest_hash, role },
                            );
                        }
                        RatchetAction::Failed { dest_hash, reason } => {
                            emit(
                                events_tx,
                                NodeEvent::SecureSessionFailed { dest_hash, reason },
                            );
                        }
                        RatchetAction::DecryptedApp {
                            dest_hash: peer_dest,
                            plaintext,
                        } => {
                            // `PKT-F12-mtu-policy`: общий хвост
                            // с Resource-плечом. `rhash` = None:
                            // это single-packet, прогресс-бара
                            // приёма у него нет.
                            ingest_secure_app_body(
                                clock,
                                &plaintext,
                                peer_dest,
                                None,
                                me,
                                transport,
                                events_tx,
                                &mut pending_acks,
                                state,
                            )
                            .await;
                        }
                        RatchetAction::DesyncDetected {
                            dest_hash,
                            peer_credential_pk,
                            own_epoch,
                            peer_epoch,
                        } => emit_session_desync(
                            events_tx,
                            dest_hash,
                            peer_credential_pk,
                            own_epoch,
                            peer_epoch,
                        ),
                    }
                }
                if !pending_acks.is_empty() {
                    let (st, reg) = send_delivery_acks(
                        pending_acks,
                        clock,
                        me,
                        std::mem::take(&mut state.store),
                        std::mem::take(&mut state.ratchet_registry),
                        &state.link_registry,
                        transport,
                    )
                    .await;
                    state.store = st;
                    state.ratchet_registry = reg;
                }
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
