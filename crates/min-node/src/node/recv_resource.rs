// SPDX-License-Identifier: Apache-2.0
//! Handler for Resource-context Link `Data` of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::Data` over a Link in a Resource context, for a Link with a Resource session.
/// Whether a Resource on a delivery Link is a PQ offline envelope rather
/// than a signed LXMF. Both may start `0xC0` and a version byte, since an
/// LXMF starts with its recipient's address (TASK-223). An LXMF to us
/// starts with `me`; an envelope to us starts `0xC0 ‖ ver ‖ me[..14]`,
/// which equals `me` only for an address of the form `C0 v C0 v …`.
pub(super) fn is_offline_envelope_to(raw: &[u8], me: &[u8; ADDRESS_LEN]) -> bool {
    raw.get(..ADDRESS_LEN) != Some(&me[..])
        && raw.first() == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
        && raw
            .get(1)
            .is_some_and(|v| min_ratchet::offline_envelope::is_offline_envelope_version(*v))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn on_resource_data<T: Transport>(
    data: DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    config: &Config,
    me: &Arc<PrivateIdentity>,
    my_propagation_dest: &Option<Destination>,
    legacy_offline_dk: &min_ratchet::pqxdh::OfflineDecapKey,
    own_prekeys: &min_ratchet::prekey_rotation::OfflinePrekeyStore,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LINK-PQ-UPGRADE`: where the Link stood when this packet came; the
    // upgrade handling below may move it.
    let phase = super::pq_upgrade::Phase::of(state, &link_id);
    // ANNOUNCE-A5: признак снимаем ДО
    // разбора — завершающая часть
    // бандла удаляет запись
    // `state.bundle_pulls` ниже, и проверка
    // после неё выпустила бы наружу
    // ровно один progress = 1.0, то
    // есть мигающий прогресс-бар
    // вместо ни одного.
    let is_bundle_link = state.bundle_pulls.contains_key(&link_id);
    let Some(rctx) = state.resource_links.get_mut(&link_id) else {
        return;
    };
    // RNS-C2-S3b: освежить link-RTT до route'а —
    // входящий ADV создаёт receiver с адаптивным
    // part-rtx-таймаутом (если LRRTT уже пришёл).
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    // PKT-F1: та же политика стуков, что в tick'е —
    // здесь она решает, оставлять ли TIME_WAIT-след
    // после сборки.
    rctx.set_proof_knocks(config.resource.proof_knocks);
    let mut r = rctx.on_link_packet_budgeted(
        data.context,
        &data.encrypted_token,
        clock.unix_secs_f64(),
        &mut state.resource_budget,
    );
    // LINK-BUDGET-PRODUCT: пик разметки/тел
    // снимаем ЗДЕСЬ, за O(1) по `level`
    // бюджета, — не обходом карты. Обход на
    // каждый пакет был бы заменой памяти-DoS на
    // процессорный; `watchdog_tick` его делает
    // раз в секунду ради сверки, не чаще.
    if let Some(sink) = &events_tx {
        let lvl = state.resource_budget.level();
        sink.note_resource_rx_footprint(
            crate::resource_session::markup_bytes_for(lvl, min_resource::consts::SDU),
            lvl,
        );
    }
    if r.proof_echo {
        if let Some(sink) = &events_tx {
            sink.note_resource_proof_echo();
        }
    }
    // RES-INCOMING-UNCAPPED: отказы принять
    // входящий Resource. Считаются ЗДЕСЬ, а не
    // в самом потолке: `ResourceLinkState` —
    // sans-io и метрик не знает, а без
    // проводки до снапшота потолок был бы
    // виден только по отсутствию передачи.
    if let Some(sink) = &events_tx {
        sink.note_resource_rx_refused(
            r.refused_oversize,
            r.refused_sessions,
            r.refused_bytes,
            r.refused_global,
        );
        // LINK-BUDGET-PRODUCT: приёмная пара
        // к отказам. Ноль отказов сам по себе
        // не отличает «потолок не сработал» от
        // «никто не дошёл».
        sink.note_resource_rx_accepted(r.accepted);
    }
    // PKT-F20: оконные REQ рождаются здесь
    // (ход приёма), таймаутные — в тике.
    if let Some(sink) = &events_tx {
        sink.note_resource_arq(0, r.window_requests, 0);
        if r.rejected_any {
            sink.note_resource_tx_rejected();
        }
    }
    state.link_registry.note_inbound(&link_id, clock.now());
    // `LINK-PQ-UPGRADE` §3.2 item 2: a Resource packet the Link key opened is
    // payload of this Link — on a classical Link only: the upgrade's own
    // transfers are not payload.
    if r.opened && phase == super::pq_upgrade::Phase::Classical {
        state.link_registry.note_payload(&link_id);
    }
    // SIM-FIND-13-S3: по этой подтяжке приехали
    // байты (ADV либо part) ⇒ передача жива, и
    // тишину отсчитываем заново. Именно здесь, а
    // не в арме собранного бандла: смысл правки —
    // не убивать ИДУЩУЮ передачу.
    if is_bundle_link {
        if let Some(bp) = state.bundle_pulls.get_mut(&link_id) {
            bp.note_progress(tokio::time::Instant::now());
        }
    }
    for (ctx, payload) in std::mem::take(&mut r.sends) {
        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
    }
    // `LINK-PQ-UPGRADE`: after the sends — the PRF of M3 is out before R
    // switches (§5.3 item 3).
    super::pq_upgrade::on_resource_outcome(
        link_id,
        phase,
        super::pq_upgrade::ResourceUpgrade {
            opened: r.opened,
            quarantine_drops: r.quarantine_drops,
            message: r.upgrade_message.take(),
            rx_failed: r.upgrade_rx_failed,
        },
        clock,
        me,
        my_propagation_dest,
        config.ratchet.pq_bundle_eager_prekey,
        transport,
        events_tx,
        state,
    )
    .await;
    // PKT-F8: получатель сдался и прислал
    // RESOURCE_RCL. Раньше отправитель молча
    // исчезал, и «отправляется» висело до
    // смерти Link'а (STALE_TIME, 720 с), а при
    // живом keepalive — вовсе бессрочно. Исход
    // тот же, что у таймаута (PKT-F9: провал
    // попытки, не приговор строке очереди).
    if let Some((sid, oid)) = r.rejected {
        fail_upload_attempt(
            &state.store,
            events_tx,
            oid,
            sid,
            "Resource rejected by receiver (RCL)",
            "Receiver gave up on the transfer",
        );
    }
    // `CHANNEL-S1`: a channel Link carries its card and nothing else.
    let completed = match r.completed_lxmf.take() {
        Some(raw) => {
            super::channel::on_resource(
                link_id,
                raw,
                config,
                propagation_gate,
                clock,
                transport,
                events_tx,
                state,
            )
            .await
        }
        None => None,
    };
    // TASK-170 §3.0 step 4в: a cache answer to our question on the sync
    // Link, or a client's own bundle pushed onto this storage node.
    let completed = match completed {
        Some(raw) if !is_bundle_link && crate::bundle_relay::is_cached_wire(&raw) => {
            super::bundle_relay::take_cached(
                link_id,
                raw,
                config.propagation.enabled,
                clock,
                me,
                transport,
                events_tx,
                state,
            )
            .await
        }
        other => other,
    };
    if let Some(raw) = completed {
        // ANNOUNCE-A3b: ответ на наш запрос
        // PQ-бандла — не LXMF и не конверт.
        // Решает КОНТЕКСТ, а не содержимое:
        // бандл принимается, только если на
        // этом Link'е его запрашивали (тогда же
        // известен адрес для проверки), и лишь
        // потом смотрим форму. Одного тега
        // `0xC1` мало — подписанный LXMF
        // начинается со случайного байта
        // `destination_hash`, и каждое 256-е
        // сообщение уехало бы не в ту ветку.
        // S4: части две, и обе приезжают по
        // ЭТОМУ Link'у. Часть Б — не «ещё один
        // бандл», а вторая половина того же
        // знакомства, поэтому запись подтяжки
        // живёт до неё.
        let is_part_a = is_pq_bundle_part_a_payload(&raw);
        let is_part_b = is_pq_bundle_part_b_payload(&raw);
        let awaited_peer = state
            .bundle_pulls
            .get(&link_id)
            .map(|p| (p.peer, p.challenge))
            .filter(|_| is_part_a || is_part_b);
        if let Some((peer, challenge)) = awaited_peer {
            // Пре-ключ — последнее, что нам
            // от пира нужно. TASK-170 §3.0: part A
            // this pull bound completes the bundle
            // for the cache.
            let part_a = if is_part_b {
                state.bundle_pulls.remove(&link_id).and_then(|p| p.part_a)
            } else {
                None
            };
            let mut part_b_checked = None;
            // `Some(identity)` for part A: the keys it just proved.
            let bind_result = if is_part_a {
                bind_verified_part_a(
                    &raw,
                    peer,
                    &mut state.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                )
                .map(Some)
            } else {
                bind_verified_part_b(
                    &raw,
                    peer,
                    &challenge,
                    &state.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                )
                .map(|checked| {
                    part_b_checked = Some(checked);
                    None
                })
            };
            match bind_result {
                Ok(proved_a) => {
                    if let (Some(part_a), Some(checked)) = (part_a, part_b_checked) {
                        super::bundle_relay::keep_direct(
                            peer,
                            part_a,
                            &raw,
                            checked,
                            config.propagation.enabled,
                            clock.unix_ms() / 1000,
                            state,
                        );
                    }
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_pq_bundle_pull_bound();
                    }
                    info!(
                        peer = %hex::encode(peer),
                        link_id = %hex::encode(link_id),
                        "A3b: PQ-bundle verified against the address → peer is PQ-bound"
                    );
                    emit(
                        events_tx,
                        if is_part_a {
                            NodeEvent::PqBundleBound { dest_hash: peer }
                        } else {
                            NodeEvent::PqPrekeyBound { dest_hash: peer }
                        },
                    );
                    if is_part_b {
                        super::note_part_b_from_owner(peer, state);
                    }
                    resume_send_after_bundle(peer, me, transport, events_tx, state).await;
                    // TASK-170 §7.1: part B may have brought a prekey fit
                    // to carry a pair.
                    super::release_bundle_wait(
                        peer,
                        me,
                        transport,
                        events_tx,
                        clock.unix_ms_i64(),
                        state,
                    )
                    .await;
                    // S4: часть Б — В ФОНЕ, ПОКА
                    // ПИР ЕЩЁ ЗДЕСЬ. Отложить её
                    // «до надобности» нельзя:
                    // нужна она ровно тогда,
                    // когда адресат уже
                    // недостижим, а тянуть можно
                    // только у присутствующего.
                    // Отправку это не
                    // задерживает — сессия уже
                    // поднята выше.
                    //
                    // `BUNDLE-B-LAZY-PULL`: но
                    // «пока пир здесь» — это ответ
                    // на вопрос КОГДА, а не КОМУ.
                    // Часть Б нужна тому, кто
                    // СОБИРАЕТСЯ писать: конверт
                    // печатает отправитель, и
                    // единственный потребитель
                    // хранимого пре-ключа —
                    // `offline_target`. Тот, кто
                    // подтянул бандл лишь чтобы
                    // проверить подпись
                    // входящего, платил 5003 Б за
                    // байты, которые не прочтёт
                    // никогда. Гейт —
                    // `prekey_wanted`.
                    //
                    // `PREKEY-WANTED-NEVER-EXPIRES`:
                    // и намерение это со сроком
                    // годности —
                    // `PREKEY_WANTED_TTL_MS`. Сюда
                    // приходят и по чужому поводу
                    // (входящий handshake тянет
                    // часть А `ToVerify`), и без
                    // срока пир, которому мы писали
                    // однажды, платил бы за часть Б
                    // при каждой такой привязке.
                    // Ось времени — `now_ms()`, та
                    // же, которой отметку СТАВИТ
                    // `note_prekey_intent`: под
                    // `Clock::virtual_paused`
                    // `clock` идёт по своей шкале, и
                    // сравнение вышло бы между
                    // разными часами.
                    // `SIM-AB-SPLIT-NO-CONFIG-LEVER`:
                    // `pq_bundle_eager_prekey`
                    // — рука A/B-замера,
                    // тянущая часть Б сразу,
                    // минуя
                    // `prekey_wanted_is_set`.
                    // Дефолт `false` не меняет
                    // поведение выше.
                    // `PROP-PEER-KEY-FROM-BUNDLE`: a
                    // propagation address has no part B
                    // to give, whoever wants it.
                    let prekey_wanted = is_part_a
                        && proved_a.as_ref().is_some_and(|id| {
                            prekey_wanted_after_part_a(
                                &peer,
                                id,
                                config.ratchet.pq_bundle_eager_prekey,
                                &state.store,
                            )
                        });
                    if is_part_a && !prekey_wanted {
                        // Подтяжка КОНЧЕНА: часть А
                        // — всё, что нам было
                        // нужно. Без снятия записи
                        // слот остаётся в
                        // `AwaitingBundle`, и S3
                        // повторяет запрос до
                        // `PQ_BUNDLE_PULL_TTL` —
                        // замер поймал ровно это:
                        // `pq_pull_timeout_transfer`
                        // 0 → 1 и лишние
                        // `ctx.pq_bundle_req`.
                        // `resume_send_after_bundle`
                        // снимает её только под
                        // ждущую отправку, а у
                        // проверяющей стороны её
                        // нет по определению.
                        state.bundle_pulls.remove(&link_id);
                        debug!(
                            peer = %hex::encode(peer),
                            "BUNDLE-B-LAZY-PULL: часть Б не запрошена — писать этому пиру мы не собираемся",
                        );
                    }
                    if prekey_wanted {
                        if let Some(dk) = state.link_registry.derived_key(&link_id) {
                            // Part B continues the same pull, so it asks
                            // with the same challenge (TASK-170 §3.0).
                            let req = seal_split_request(
                                &peer,
                                PqBundleWant::Prekey,
                                &challenge,
                                &link_id,
                                crate::events::LinkRole::Initiator,
                                &dk,
                            );
                            let pkt = DataPacket::new_for_link(
                                link_id,
                                req.clone(),
                                min_packet::CONTEXT_PQ_BUNDLE_REQ,
                            );
                            transport.broadcast(pkt.to_bytes()).await;
                            // Запись подтяжки заводим ЗАНОВО: `resume_send_after_bundle`
                            // выше уже снял прежнюю — для него подтяжка кончилась,
                            // сессия поднята. Часть Б ждём той же машинерией повтора,
                            // что и часть А (S3); `lr_wire` пуст намеренно — ре-send LR
                            // живёт только в фазе `AwaitingLinkProof`, а мы уже на
                            // установленном Link'е.
                            let now_b = tokio::time::Instant::now();
                            state.bundle_pulls.insert(
                                link_id,
                                BundlePull {
                                    peer,
                                    want: PqBundleWant::Prekey,
                                    created_at: now_b,
                                    phase: BundlePullPhase::AwaitingBundle {
                                        req_wire: req,
                                        last_req_sent: now_b,
                                        attempts: 0,
                                    },
                                    lr_wire: Vec::new(),
                                    challenge,
                                    last_lr_sent: now_b,
                                    last_progress: now_b,
                                    part_a: Some(raw.clone()),
                                },
                            );
                            debug!(
                                peer = %hex::encode(peer),
                                link_id = %hex::encode(link_id),
                                "S4: часть А привязана → часть Б запрошена в фоне"
                            );
                        } else {
                            // Ключа нет ⇒ Link уже
                            // не наш: часть Б
                            // приедет при
                            // следующей встрече,
                            // офлайн-путь до тех
                            // пор fail-closed.
                            state.bundle_pulls.remove(&link_id);
                        }
                    }
                    // ANNOUNCE-A5: шифровать
                    // теперь есть чем — выпускаем
                    // придержанные отправки
                    // этому адресату (kp_req,
                    // Welcome, app-сообщения
                    // группы). Порядок сохранён.
                    //
                    // Ключ спрашиваем ДО того,
                    // как очередь уйдёт из ОЗУ и
                    // из зеркала. Порядок был
                    // обратный, и ветка «ключа
                    // нет» уничтожала очередь в
                    // обоих местах, не сказав
                    // НИЧЕГО: ни отправки, ни
                    // счётчика, ни лога — тот же
                    // молчаливый `remove`, что
                    // дважды чинился на соседних
                    // сайтах. Здесь он дороже:
                    // сайт стоит на пути
                    // различителя, и нулевой
                    // `opportunistic_released`
                    // читался бы как «очередь не
                    // пережила рестарт» у
                    // исправного механизма.
                    if state.blocked_sends.contains_key(&peer) {
                        // Берём проверенную
                        // identity ОТКУДА УГОДНО
                        // (RAM либо диск): у пира
                        // без прежней записи в
                        // path-table привязка
                        // легла только в state.store, и
                        // чтение из RAM молча
                        // выбросило бы очередь.
                        match crate::pq_bundle_session::bound_identity(
                            &peer,
                            &state.path_table,
                            Some(&state.store),
                        ) {
                            Some(bp) => {
                                let queued = state.blocked_sends.remove(&peer).unwrap_or_default();
                                // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`:
                                // очередь ушла из ОЗУ —
                                // снимаем и зеркало,
                                // иначе рестарт
                                // воскресит уже
                                // отправленное.
                                if let Err(e) = state.store.blocked_send_clear_peer(&peer) {
                                    tracing::warn!(
                                        dest_hash = %hex::encode(peer),
                                        error = %e,
                                        "A5-HOLD: зеркало придержанных не снято — рестарт воскресит очередь"
                                    );
                                }
                                let n = queued.len();
                                for wire in queued {
                                    send_opportunistic(
                                        transport,
                                        me,
                                        peer,
                                        &bp,
                                        &wire,
                                        &mut state.blocked_sends,
                                        events_tx,
                                        &mut state.store,
                                        clock.unix_ms_i64(),
                                        &mut MetaResourcePush::new(
                                            &state.ratchet_registry,
                                            &state.link_registry,
                                            &mut state.resource_links,
                                            &mut state.pairs,
                                        ),
                                    )
                                    .await;
                                }
                                if let Some(sink) = events_tx.as_ref() {
                                    sink.note_opportunistic_released(n);
                                }
                                info!(
                                    peer = %hex::encode(peer),
                                    count = n,
                                    "A5: придержанные отправки выпущены после привязки"
                                );
                            }
                            None => {
                                // Привязка только что
                                // прошла, а bound-identity
                                // не собралась ни в RAM,
                                // ни на диске. Очередь
                                // ОСТАВЛЯЕМ на месте — и
                                // в ОЗУ, и в зеркале: её
                                // подберёт
                                // `drive_blocked_sends`,
                                // который умеет все три
                                // исхода `pq_readiness`.
                                // Достижимость НЕ
                                // доказана; счётчик стоит
                                // именно поэтому — если
                                // ветка мертва, он это и
                                // покажет нулём, а не
                                // молчанием.
                                let n = state.blocked_sends.get(&peer).map(Vec::len).unwrap_or(0);
                                if let Some(sink) = events_tx.as_ref() {
                                    sink.note_opportunistic_release_deferred(n);
                                }
                                warn!(
                                    peer = %hex::encode(peer),
                                    count = n,
                                    "A5: привязка прошла, а bound-identity не собралась — \
                                     выпуск отложен до двигателя (очередь цела)"
                                );
                            }
                        }
                    }
                    // ANNOUNCE-A5: личность
                    // доказана — разбираем
                    // придержанное сообщение
                    // этого отправителя заново.
                    // Именно здесь окупается
                    // придерживание: у групповой
                    // меты и app-сообщений
                    // повтора нет, и без
                    // повторного разбора первое
                    // сообщение от каждого
                    // нового собеседника
                    // терялось бы навсегда.
                    let wires = state.awaiting_sender_bundle.take(&peer);
                    let background_delivery = state.background_delivery;
                    replay_held_inbound(
                        clock,
                        peer,
                        wires,
                        me,
                        transport,
                        events_tx,
                        background_delivery,
                        state,
                    )
                    .await;
                }
                Err(e) => {
                    warn!(
                        peer = %hex::encode(peer),
                        error = %e,
                        "A3b: PQ-bundle rejected"
                    );
                    super::bundle_relay::note_bind_refused(events_tx, &e);
                    // ANNOUNCE-A6 S5
                    // (`ANNOUNCE-A5-COREONLY-TOFU`):
                    // бандл ПРИЕХАЛ и не сошёлся с
                    // адресом — это доказательство,
                    // что core-ключи в нашей записи
                    // этому адресу не принадлежат.
                    // Забываем непроверенную запись,
                    // чтобы слот достался следующей
                    // визитке: иначе первая же
                    // подделка запирала пира до
                    // истечения TTL пути, а каждая
                    // отправка упиралась в этот же
                    // отказ. Только AddressMismatch:
                    // таймаут или битый Link ничего
                    // не доказывают, и по ним
                    // выбрасывать запись нельзя.
                    // Проверенную (hybrid) запись
                    // не тронет и это — условие
                    // стоит в SQL.
                    if matches!(
                        e,
                        BundleBindError::Verify(
                            min_ratchet::pq_bundle::PqBundleError::AddressMismatch
                        )
                    ) {
                        match state.store.known_dest_forget_unverified(peer) {
                            Ok(true) => {
                                state.path_table.remove(&peer);
                                warn!(
                                    peer = %hex::encode(peer),
                                    "A6: непроверенная запись опровергнута бандлом — забыта, слот открыт следующей визитке"
                                );
                            }
                            Ok(false) => {}
                            Err(err) => warn!(error = %err,
                                                                "A6: не удалось забыть опровергнутую запись"),
                        }
                    }
                    emit(
                        events_tx,
                        NodeEvent::PqBundleFailed {
                            dest_hash: peer,
                            reason: e.to_string(),
                        },
                    );
                }
            }
        }
        // P2-A: Resource поверх Propagation-link
        // несёт opaque envelope (0xC0), НЕ LXMF —
        // роутим в propagation-очередь (нода
        // decrypt НЕ может), не parse'я как LXMF.
        else if raw.first() == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
            && state.link_registry.get(&link_id).map(|s| s.target_kind)
                == Some(link_state::LinkTargetKind::Propagation)
        {
            let vi = state.link_registry.verified_identity(&link_id);
            let now_s = clock.unix_secs_f64();
            // `PROP-NO-ADMISSION-NO-THROTTLE`:
            // затроттленная личность получает `0xF6`
            // ДО ingest'а — конверт не разбираем и не
            // считаем PoW, отказ дешёв.
            if state.propagation_throttle.is_throttled(vi, now_s) {
                send_upload_verdict(
                    &state.link_registry,
                    transport,
                    link_id,
                    crate::propagation::UploadVerdict::Rejected(
                        crate::propagation::UploadReject::Throttled,
                    ),
                )
                .await;
            } else {
                // `LINK-PQ-UPGRADE` rule E (§5.4).
                let (policy, withheld) = propagation_gate
                    .for_link_uploader(vi, state.link_registry.classic_peer_core(&link_id));
                if withheld {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_link_pq(crate::link_pq::LinkPqCounter::IdentifyPeerCoreClassic);
                    }
                }
                let ingest = crate::propagation::ingest_propagation_envelope(
                    &state.store,
                    &raw,
                    clock.unix_ms_i64(),
                    policy,
                    &mut propagation_gate.stamp_work(),
                );
                tracing::info!(
                    outcome = ?ingest,
                    "P2-A: propagation envelope via Resource ingested (opaque)"
                );
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_propagation_ingest(ingest);
                }
                // `PROP-PEER-SYNC-DRIVER` (decision F4(б)): remember which
                // peer handed us this envelope, so our own driver does not
                // offer it straight back. In memory only — the queue row
                // keeps no trace of where it came from. Only this entry
                // matters: a peer pushes bodies as Resources, the way a
                // client uploads them (F9).
                if ingest.accepted() {
                    super::peer_sync::note_peer_origin(&link_id, &raw, state);
                }
                // `PROP-NO-ADMISSION-NO-THROTTLE`: отказ
                // кормит счётчик троттла (по доказанной
                // личности; аноним — no-op).
                if ingest.reject().is_some() {
                    state.propagation_throttle.record_reject(vi, now_s);
                }
                // `PKT-F10b-UPLOAD-REJECT-SILENT`: живой
                // прод-путь заливки. Resource-proof выше
                // честен (байты приняты), но он про
                // транспорт; принял ли конверт ПРИКЛАДНОЙ
                // слой — отдельный ответ, и до этой правки
                // его не было вовсе.
                if let Some(verdict) = ingest.verdict() {
                    send_upload_verdict(&state.link_registry, transport, link_id, verdict).await;
                }
            }
        }
        // `PKT-F12-mtu-policy`: длинное 1-1 тело,
        // приехавшее Resource'ом поверх ЭТОГО же
        // secure-Link'а. Внутри — MLS-шифротекст,
        // то есть криптокласс тот же, что у
        // single-packet: длинный текст НЕ едет
        // слабее короткого (`PQ-BODY-1 P1b`).
        //
        // Демукс решает КОНТЕКСТ — на этом Link'е
        // стоит MLS-сессия, — а тег `0xC5` лишь
        // подтверждает форму. Наоборот было бы
        // повторением `BUG-ENVELOPE-PREFIX-
        // COLLISION`: подписанный LXMF начинается
        // со случайного байта, и «сниффинг по
        // первому байту» уводил бы часть
        // сообщений не в ту ветку.
        else if state.ratchet_registry.dest_for_link(&link_id).is_some()
            && crate::ratchet_session::unwrap_secure_resource(&raw).is_some()
        {
            let ct = crate::ratchet_session::unwrap_secure_resource(&raw)
                .expect("проверено условием ветки");
            let rhash_hex = r.completed_rhash_hex.clone();
            let res = state
                .ratchet_registry
                .on_resource_app_message(link_id, ct, &mut state.store);
            match res {
                Ok(actions) => {
                    let mut pending_acks: Vec<(
                        [u8; ADDRESS_LEN],
                        [u8; min_lxmf::DELIVERY_ACK_LEN],
                    )> = Vec::new();
                    for a in actions {
                        // `dispatch_app` отдаёт
                        // ровно `DecryptedApp`;
                        // остальное — не наш арм.
                        if let RatchetAction::DesyncDetected {
                            dest_hash,
                            peer_credential_pk,
                            own_epoch,
                            peer_epoch,
                        } = &a
                        {
                            emit_session_desync(
                                events_tx,
                                *dest_hash,
                                peer_credential_pk.clone(),
                                *own_epoch,
                                *peer_epoch,
                            );
                        }
                        if let RatchetAction::StaleSender { dest_hash } = a {
                            super::start_over_with_stale_sender(
                                dest_hash, me, transport, events_tx, state,
                            )
                            .await;
                            continue;
                        }
                        if let RatchetAction::DecryptedApp {
                            dest_hash: peer_dest,
                            plaintext,
                        } = a
                        {
                            ingest_secure_app_body(
                                clock,
                                &plaintext,
                                peer_dest,
                                rhash_hex.clone(),
                                me,
                                transport,
                                events_tx,
                                &mut pending_acks,
                                state,
                            )
                            .await;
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
                    // Байты доехали, а открыть их
                    // нечем (чужая эпоха MLS,
                    // сессия пересоздана). Молчать
                    // нельзя: отправитель уже
                    // получил Resource-proof.
                    warn!(
                        error = %e,
                        link_id = %hex::encode(link_id),
                        "PKT-F12-mtu-policy: secure-resource decrypt failed"
                    );
                }
            }
        }
        // `RELAY-DOES-NOT-CHECK-MTU` (R): handshake-стадия (BUNDLE_REQUEST /
        // RESPONSE_AND_KP / WELCOME), приехавшая Resource'ом вместо одного
        // сырого кадра — ML-KEM-1024 делает их структурно негабаритными
        // (`min_packet::mtu::LINK_MDU`). Тот же приём, что
        // `PKT-F12-mtu-policy` строкой выше, свой тег (`0xC6`) и свой гейт:
        // `dest_for_link` одного BUNDLE_REQUEST'а не видит (адресат ещё не
        // известен), поэтому `accepts_resource_handshake` подключает и
        // raw-маркер `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`.
        else if state.ratchet_registry.accepts_resource_handshake(&link_id)
            && crate::ratchet_session::unwrap_handshake_resource(&raw).is_some()
        {
            let plain_owned = crate::ratchet_session::unwrap_handshake_resource(&raw)
                .expect("проверено условием ветки")
                .to_vec();
            let rhash_hex = r.completed_rhash_hex.clone();
            // OPT-2-followup (см. `on_ratchet_data`): `dispatch_handshake`
            // делает ML-KEM/Ed25519-работу синхронно — тот же щит, тот же
            // spawn_blocking, что у single-packet пути.
            let peer_pubs = ratchet_peer_pub_snapshot(
                &state.path_table,
                state.ratchet_registry.dest_for_link(&link_id),
            );
            let peer_pub_misses = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let misses_bg = Arc::clone(&peer_pub_misses);
            let me_bg = Arc::clone(me);
            // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: the address the Link's
            // upgrade proved; a BUNDLE_REQUEST must name it.
            let link_peer = state
                .link_registry
                .verified_peer(&link_id)
                .map(|p| p.address);
            let mut st = std::mem::take(&mut state.store);
            let mut reg = std::mem::take(&mut state.ratchet_registry);
            let (res, st_back, reg_back) =
                crate::blocking::join(tokio::task::spawn_blocking(move || {
                    // RATCHET-RX-JOINERROR-KILLS-NODE-LOOP: см. on_ratchet_data —
                    // тот же щит, тот же источник риска (openmls/ML-KEM внутри).
                    let hs_res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    reg.on_resource_handshake_message(
                        link_id,
                        &plain_owned,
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
                    Ok(hs_res) => hs_res,
                    Err(_) => Err(crate::ratchet_session::RatchetSessionError::Ratchet(
                        "паника при разборе Resource-доставленного RATCHET-сообщения перехвачена"
                            .into(),
                    )),
                };
                    (hs_res, st, reg)
                }))
                .await;
            state.store = st_back;
            state.ratchet_registry = reg_back;
            let misses = peer_pub_misses.load(Ordering::Relaxed);
            if misses > 0 {
                tracing::warn!(
                    link = %hex::encode(link_id),
                    misses,
                    "RATCHET-RESOURCE-RX: identity-binding спросил адрес вне снимка — посылка снимка протухла"
                );
            }
            // ANNOUNCE-A4: тот же гейт, что у single-packet пути — см.
            // `announce_a4_gate`.
            if !announce_a4_gate(link_id, clock, transport, events_tx, state).await {
                match res {
                    Ok(actions) => {
                        state.link_registry.note_inbound(&link_id, clock.now());
                        if let (Some(link_key), Some(dir)) = (
                            state.link_registry.derived_key(&link_id),
                            state.link_registry.get(&link_id).map(|s| s.role.tx_dir()),
                        ) {
                            apply_ratchet_actions(
                                actions, dir, &link_key, rhash_hex, clock, me, transport,
                                events_tx, state,
                            )
                            .await;
                        } else {
                            warn!(
                                link_id = %hex::encode(link_id),
                                "RATCHET-RESOURCE-RX: link исчез между приёмом и ответом, действия отброшены"
                            );
                        }
                    }
                    Err(e) => warn!(
                        error = %e,
                        link_id = %hex::encode(link_id),
                        "RATCHET-RESOURCE-RX: on_resource_handshake_message failed"
                    ),
                }
            }
        } else {
            // P3-D: PQ офлайн-конверт (0xC0),
            // доставленный delivery-леном (P2-A.2), —
            // адресован НАМ. Открываем статич. ML-KEM
            // dk + долговременным X25519 → LXMF-wire.
            // `ver=4` (PKT-F10b) открывается тем же
            // кодом: штамп оплачивал вход на ноду, а
            // получателю он не нужен и в AEAD не входит.
            // Иначе это обычный LXMF-Resource (as-is).
            let offline_envelope = is_offline_envelope_to(&raw, &my_lxmf_dest_hash(me));
            let (lxmf_owned, carried_pair) = if offline_envelope {
                // PREKEY-ROTATION S2: trial-open by the live slots, then
                // the seed-derived epoch 0 (decrypt-only).
                let legacy = min_ratchet::prekey_rotation::LegacyEpochZero {
                    me,
                    mlkem_dk: legacy_offline_dk,
                };
                match own_prekeys.open_offline_envelope(legacy, &raw) {
                    Ok(opened) => {
                        tracing::info!(
                            body_len = opened.body.len(),
                            epoch = opened.epoch,
                            "P3-D: PQ offline envelope opened → LXMF"
                        );
                        // TASK-170 §3.2 step 2: a pair body carries the
                        // message after its header.
                        match crate::pair_intake::split_opened(opened) {
                            Ok((wire, pair)) => (Some(wire), pair),
                            Err(e) => {
                                warn!(error = %e, "P3-D: opened body unrecognised, drop");
                                (None, None)
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e,
                                                        "P3-D: open_offline_envelope failed, drop");
                        (None, None)
                    }
                }
            } else {
                (Some(raw), None)
            };
            // MSGR-ATTACH-progress receiver-bar:
            // Resource-path → выдать rhash_hex
            // в LxmfOutcome (UI матчит против
            // ResourceReceiveProgress).
            if let Some(lxmf_bytes) = lxmf_owned {
                let rhash_hex = r.completed_rhash_hex.clone();
                let ingested = crate::handlers::ingest_link_lxmf(
                    clock,
                    &lxmf_bytes,
                    &state.path_table,
                    Some(&state.store),
                    me,
                    state.background_delivery,
                    rhash_hex,
                );
                // A message held for its sender's bundle keeps its pair
                // (§3.2 step 3): the pair goes with it into the hold below.
                let held_back = ingested.as_ref().is_some_and(|lxmf| lxmf.needs_bundle);
                let mut carried_pair = carried_pair;
                // TASK-245: a plain envelope (no pair) is one a propagation
                // node kept; a group catch-up in it may be older than 49 h.
                let from_storage_node = offline_envelope && carried_pair.is_none();
                if let Some(pair) = carried_pair.take_if(|_| !held_back) {
                    super::recv_pair::take_carried_pair(
                        pair,
                        super::recv_pair::verified_sender(ingested.as_ref()),
                        link_id,
                        clock,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
                if let Some(lxmf) = ingested {
                    // `A5-OPPORTUNISTIC-HOLD-LIMITS`:
                    // отправителя нечем проверить —
                    // придерживаем ровно так же, как
                    // одиночный пакет. Наверх этот
                    // исход не отдаём: тело у него
                    // срезано SEC-5, и пользователь
                    // увидел бы пустой пузырь.
                    if lxmf.needs_bundle {
                        // `HELD-INBOUND-KEYED-ON-
                        // UNVERIFIED-SOURCE`: ключ
                        // карты выбирает отправитель,
                        // поэтому доля потолков зависит
                        // от того, слышали ли мы его
                        // визитку. Путь спрашиваем
                        // здесь, а не тащим флагом
                        // через handlers: таблица тут
                        // и есть, а лишний булев
                        // аргумент перепутать легче,
                        // чем сделать запрос.
                        let known = crate::held_inbound::sender_knowledge(
                            &state.path_table,
                            &lxmf.source_hash,
                            &lxmf_bytes,
                        );
                        let held = state.awaiting_sender_bundle.hold(
                            lxmf.source_hash,
                            lxmf_bytes.clone(),
                            tokio::time::Instant::now(),
                            known,
                        );
                        if held == crate::held_inbound::HoldOutcome::Held {
                            mirror_held_inbound(
                                &state.store,
                                &lxmf.source_hash,
                                &lxmf_bytes,
                                clock.unix_ms_i64(),
                            );
                        }
                        if let Some(pair) = carried_pair {
                            super::recv_pair::hold_with_message(
                                pair,
                                lxmf.source_hash,
                                &lxmf_bytes,
                                link_id,
                                held == crate::held_inbound::HoldOutcome::Held,
                                clock,
                                transport,
                                events_tx,
                                state,
                            )
                            .await;
                        }
                        if held != crate::held_inbound::HoldOutcome::Held {
                            if let Some(sink) = &events_tx {
                                sink.note_held_inbound_refused(held);
                            }
                            warn!(
                                source = %hex::encode(lxmf.source_hash),
                                ?held,
                                "A5-HOLD: Resource-over-Link НЕ придержан — \
                                 сообщение ПОТЕРЯНО"
                            );
                        }
                        // TASK-170 (е): the sender's bundle is pulled
                        // now, as for a single packet — also for a message
                        // too big to hold, whose resend then verifies.
                        // Unless its owner said "busy".
                        let src = lxmf.source_hash;
                        let now = tokio::time::Instant::now();
                        if let (false, PqReadiness::NeedsBundle(core_pub)) = (
                            state.bundle_relay.is_owner_busy(&src, now),
                            pq_readiness(&src, &state.path_table, &state.store),
                        ) {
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
                    } else {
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
                                from_storage_node,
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
                            // FT-net4 bug-2/7: Resource-over-
                            // Link вложение спулилось (locked-
                            // DEK, фон) ⇒ нотиф вместо
                            // LxmfReceived (drain на unlock).
                            if let Some(src) = lxmf.spooled_sender {
                                emit(
                                    events_tx,
                                    NodeEvent::BackgroundMessageSpooled { source_hash: src },
                                );
                            } else {
                                emit_lxmf_or_apply_receipt(
                                    clock,
                                    events_tx,
                                    &state.store,
                                    me,
                                    lxmf,
                                );
                            }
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
            }
        }
    }
    if let Some((sid, oid)) = r.delivered {
        // `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`:
        // Resource-proof доказывает, что байты
        // приняла ДРУГАЯ СТОРОНА ЛИНКА. На прямом
        // 1-1 пути другая сторона и есть адресат,
        // и proof — настоящая доставка. На заливке
        // это propagation-нода: она приняла
        // транспорт, а прикладной исход скажет
        // вердиктом (`apply_upload_verdict`).
        // Различитель — `state.tracked_uploads`, куда
        // строка попадает ТОЛЬКО при
        // `pl.to_propagation_node`.
        // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`:
        // тот же различитель отмечает, что байты
        // у ноды ЕСТЬ. Раньше этого вердикта
        // `Accepted` от неё — ложь по построению.
        let is_upload_to_node = match state.tracked_uploads.get_mut(&link_id) {
            Some(t) => {
                t.bytes_delivered = true;
                true
            }
            None => false,
        };
        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
        // proof закрывает ОДНУ передачу, а не
        // Link. Голый `remove` уносил вместе с
        // ней остальные исходящие этого Link'а
        // (их отправители исчезали, и тело ехало
        // заново с нуля вышестоящим повтором
        // очереди — замер `two_attachments_one_link`:
        // 3 старта вместо 2, 11.0 с против 2.8),
        // приёмную половину — её
        // part'ы перестают проходить гейт
        // `state.resource_links.contains_key` — и
        // занятый ею глобальный байт-бюджет.
        // `forget_link_satellites` сюда НЕ
        // годится, хотя уборку и делает: он
        // сносит `state.tracked_uploads`, куда строкой
        // выше записан `bytes_delivered = true`
        // (его ждёт вердикт ноды), и эмитит
        // sync-`Failed` — на успешном proof'е
        // это ложь. Здесь нужен не teardown
        // Link'а, а вопрос «осталось ли что-
        // нибудь».
        if link_resource_context_is_idle(&state.resource_links, &link_id) {
            state.resource_links.remove(&link_id);
        }
        if is_upload_to_node {
            debug!(
                send_id = %sid,
                outbox_id = oid,
                link_id = %hex::encode(link_id),
                "заливка доехала до ноды транспортно; исход ждём вердиктом"
            );
        } else {
            if let Err(e) = state
                .store
                .outbox_mark_delivered(oid, min_store::outbox::ProofKind::Lxmf)
            {
                warn!(error = %e, outbox_id = oid,
                                                    "outbox_mark_delivered (resource) failed");
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: sid,
                    status: SendStatus::Delivered {
                        kind: min_packet::ProofKind::Lxmf,
                    },
                },
            );
        }
    }
    // `GROUP-META-RESOURCE-UNTRACKED`: the receiver proved
    // a group meta sent as a Resource under the pair.
    if let Some(token) = r.delivered_watched {
        state.pairs.proofs.on_proof(&token);
        if let Some(sink) = events_tx {
            sink.set_unproven_bytes(state.pairs.proofs.bytes());
        }
    }
    // P2-A.2 delete-on-proof: Resource-proof
    // получателя на delivery-конверт → удаляем
    // хранимую запись (не раньше). Отдельный
    // канал от `delivered` (нет outbox-строки).
    if let Some(tid) = r.delivered_delivery {
        // `PROP-SEEN-TABLE`: the delete also records the id as seen.
        match state.store.propagation_delete(&tid, clock.unix_ms_i64()) {
            Ok(removed) => info!(
                tid = %hex::encode(&tid),
                removed,
                link_id = %hex::encode(link_id),
                "P2-A.2: delivery proven → propagation entry deleted"
            ),
            Err(e) => warn!(error = %e,
                                                tid = %hex::encode(&tid),
                                                "P2-A.2: propagation_delete after proof failed"),
        }
        // `PROP-PEER-SYNC-DRIVER` (F4): the row has left the queue for good,
        // so the memory of which peer handed it over goes with it. The origin
        // exists to keep the row from being offered back; with no row there
        // is nothing to offer, and keeping the pair would be a trace with no
        // purpose.
        if let Ok(tid) = <[u8; crate::propagation_sync::TRANSIENT_ID_LEN]>::try_from(&tid[..]) {
            state.peer_origins.forget(&tid);
        }
        // `PKT-F10d` G1: контекст сносим, только
        // если на Link'е ничего не осталось.
        // Пуш поднимает Link на КАЖДЫЙ конверт, и
        // безусловный remove был там верен; синк
        // отдаёт по одному Link'у сколько
        // попросили, и первый же proof уносил бы
        // остальные передачи вместе с приёмной
        // половиной контекста.
        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
        // гейт был, но спрашивал только
        // исходящую половину — клиент, который
        // на том же Link'е ЗАЛИВАЕТ свою почту
        // и тут же её ЗАБИРАЕТ, терял заливку по
        // первому же proof'у синка.
        if link_resource_context_is_idle(&state.resource_links, &link_id) {
            state.resource_links.remove(&link_id);
        }
    }
    // MSGR-ATTACH-progress: эмит после каждого REQ-батча.
    if let Some((sid, p)) = r.progress {
        emit(
            events_tx,
            NodeEvent::ResourceSendProgress {
                send_id: sid,
                progress: p,
            },
        );
    }
    // MSGR-ATTACH-progress-rx: эмит после каждого
    // продвигающего part'а. UI ключует placeholder
    // по rhash_hex.
    //
    // ANNOUNCE-A5: подтяжка PQ-бандла едет тем же
    // Resource'ом (6.9 КБ = 17 частей), но это не
    // пользовательская передача — как и сами
    // `PqBundleBound`/`PqBundleFailed`, она не
    // имеет FFI-зеркала (A3b). До слима бандл
    // тянули редко, после — при КАЖДОМ первом
    // контакте, и UI рисовал бы фантомный
    // прогресс-бар «принимаю файл» на каждого
    // нового собеседника.
    if let Some((rh, p)) = r.incoming_progress {
        if !is_bundle_link {
            emit(
                events_tx,
                NodeEvent::ResourceReceiveProgress {
                    rhash_hex: rh,
                    progress: p,
                },
            );
        }
    }
}
