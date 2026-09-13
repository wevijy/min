//! Handlers for the periodic timer arms of `node_loop`'s `select!`.
//!
//! Moved out of `node.rs` verbatim (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The
//! timers themselves stay in `node_loop`; each function here is one tick's body.

use super::*;

/// `path_gc_tick`: evicts path-table entries older than `path_ttl`.
pub(super) fn on_path_gc(clock: Clock, path_ttl: Duration, state: &mut NodeLoopState) {
    let evicted = state.path_table.gc(clock.now(), path_ttl);
    if evicted > 0 {
        info!(
            evicted,
            remaining = state.path_table.len(),
            "path-table GC: evicted stale entries"
        );
    }
}

/// `ephemeral_tick`: purges expired disappearing messages.
pub(super) fn on_ephemeral(clock: Clock, state: &mut NodeLoopState) {
    match state.store.purge_expired(clock.unix_ms_i64()) {
        Ok(n) if n > 0 => {
            tracing::debug!(purged = n, "MSGR-EPHEMERAL sweep")
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral purge failed"),
    }
}

/// `nonce_persist_tick`: journals pending nonces and expires old ones.
pub(super) fn on_nonce_persist(clock: Clock, state: &mut NodeLoopState) {
    // C-S3c: async-batched persist + periodic gc для NonceTracker.
    let now = clock.unix_ms_i64();
    let pending = state.nonce_tracker.drain_pending();
    if !pending.is_empty() {
        if let Err(e) = state.store.nonce_journal_append_batch(&pending) {
            warn!(error = %e, "nonce_journal append_batch failed");
        }
    }
    state.nonce_tracker.evict_expired(now);
    if let Err(e) = state
        .store
        .nonce_journal_purge_expired(now, crate::nonce_cache::DEFAULT_TTL_MS)
    {
        warn!(error = %e, "nonce_journal purge_expired failed");
    }
}

/// `watchdog_tick`: Link keepalive probes and teardown of stale Links.
pub(super) async fn on_watchdog<T: Transport>(
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let actions = state.link_registry.tick(clock.now());
    for action in actions {
        match action {
            link_state::TickAction::SendKeepalive { link_id } => {
                // RNS-2: initiator-side keepalive probe (0xFF).
                // Peer-responder ответит echo 0xFE → наш
                // last_inbound освежится; мёртвый peer промолчит
                // → STALE → teardown. Mirror Link.py:846-851.
                let Some(key) = state.link_registry.derived_key(&link_id) else {
                    continue;
                };
                match link_state::build_keepalive_packet(link_id, &key) {
                    Ok(pkt) => {
                        let _ = transport.broadcast(pkt.to_bytes()).await;
                        state
                            .link_registry
                            .note_keepalive_sent(&link_id, clock.now());
                        tracing::debug!(
                                    link_id = %hex::encode(link_id),
                                    "keepalive probe sent");
                    }
                    Err(e) => {
                        warn!(error = %e,
                                    "build_keepalive_packet failed");
                    }
                }
            }
            link_state::TickAction::SendTeardown {
                link_id,
                derived_key,
                dir,
            } => {
                match link_state::build_linkclose_packet(link_id, &derived_key, dir) {
                    Ok(pkt) => {
                        info!(link_id = %hex::encode(link_id),
                                    "Link STALE → teardown");
                        let _ = transport.broadcast(pkt.to_bytes()).await;
                    }
                    Err(e) => {
                        warn!(error = %e, "build_linkclose_packet failed");
                    }
                }
                // R4b-integ lifetime-sync: Link мёртв →
                // незавершённые исходящие Resource'ы не
                // доедут. Чистим контекст + honest Failed
                // (UI не виснет; advisor-обязательно),
                // отметку «бандл отдан», незакрытый `/get`,
                // привязку заливки и secure-сессию.
                //
                // `LINK-COUNT-UNCAPPED`: та же уборка, что
                // на LINKCLOSE и на вытеснении капом —
                // ОДНОЙ функцией. Три рукописные копии и
                // разошлись: в LINKCLOSE-копии не хватало
                // `state.resource_links`, и это была утечка,
                // которую уже некому подобрать.
                forget_link_satellites(
                    &link_id,
                    &mut state.resource_links,
                    &mut state.resource_budget,
                    &mut state.bundle_served,
                    &mut state.sync_links,
                    &mut state.tracked_uploads,
                    &mut state.ratchet_registry,
                    &state.store,
                    events_tx,
                    "STALE",
                );
            }
        }
    }
}

/// `resource_watchdog_tick`: Resource retransmits, timeouts and receive-budget reconciliation.
pub(super) async fn on_resource_watchdog<T: Transport>(
    clock: Clock,
    config: &Config,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // RESOURCE-RETRY (roadmap §2.2): tick всех Resource-Link
    // сессий — пере-REQ потерянных part'ов + fail зависших
    // transfer'ов (faithful-bounded watchdog port).
    //
    // PKT-F7: СВОЙ таймер, не `watchdog_tick`. У RNS два
    // watchdog'а с разными периодами (`Resource.py:137` = 1 с,
    // `Link.py:108` = 5 с), и деления таймаутов Resource'а на
    // окна по 6 с (`PART_RTX_TIMEOUT`) хватает только при
    // опросе раз в секунду: тик реже периода лишь округляет
    // дедлайн ВВЕРХ до кратного себе.
    let res_now = clock.unix_secs_f64();
    // LINK-BUDGET-PRODUCT: `watchdog_tick` — единственное место, где узел
    // видит ВСЕ Link'и разом. Здесь и только здесь считаем фактическую
    // сумму объявленных байт и сверяем с инкрементальным `level`
    // бюджета: расхождение растит `drift`, и его ноль на замере есть
    // доказательство, что поле не соврало.
    let mut declared_all = 0usize;
    for (link_id, rctx) in state.resource_links.iter_mut() {
        // RNS-C2-S3b: освежить link-RTT (LRRTT мог прийти после
        // создания контекста) ⇒ новые transfer'ы возьмут адаптивный
        // part-rtx-таймаут вместо консервативного ASSUMED_RTT.
        rctx.set_rtt(state.link_registry.rtt(link_id));
        // PKT-F1: политика стуков по proof'у — из конфига узла
        // (тем же путём, что RTT: единственные две точки, где
        // драйвер вообще говорит с Resource-сессией).
        rctx.set_proof_knocks(config.resource.proof_knocks);
        // `tick` освобождает приёмники (RxTick::Failed) — учитываем
        // дельтой, иначе `reconcile` счёл бы штатное освобождение за
        // расхождение и `drift` перестал бы быть сигналом бага.
        let declared_before = rctx.incoming_declared_bytes();
        let rt = rctx.tick(res_now);
        let declared_after = rctx.incoming_declared_bytes();
        state
            .resource_budget
            .apply_delta(declared_after as i64 - declared_before as i64);
        declared_all += declared_after;
        // S1b: всё, что tick шлёт — timeout-повтор (re-REQ /
        // re-send), считаем в retransmit-метрику.
        if let Some(sink) = &events_tx {
            sink.note_resource_retransmits(rt.sends.len() as u64);
            sink.note_resource_proof_knocks(rt.proof_knocks);
            // PKT-F20: из чего именно состоит этот повтор —
            // REQ по молчанию и отказы приёма. Оконные REQ
            // сюда не попадают по построению: их порождает
            // маршрутизация, а не тик.
            sink.note_resource_arq(rt.timeout_requests, 0, rt.gave_up);
            sink.note_resource_tx_readvertised(rt.readvertised);
        }
        for (ctx, payload) in rt.sends {
            let pkt = DataPacket::new_for_link(*link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
        }
        for (sid, oid) in rt.failed {
            // PKT-F9: молчание получателя = провал попытки,
            // а не приговор строке очереди.
            fail_upload_attempt(
                &state.store,
                events_tx,
                oid,
                sid,
                "Resource retry timeout (peer silent)",
                "Resource transfer timed out (no proof)",
            );
        }
    }
    // Сверка «вместо надежды»: `level` бюджета против фактической
    // суммы. Расходится ⇒ `drift += 1` и коррекция к факту.
    state.resource_budget.reconcile(declared_all);
    if let Some(sink) = &events_tx {
        sink.note_resource_budget_drift(state.resource_budget.drift());
    }
}

/// `proof_gc_tick`: store GC — proofs, propagation queue, prekey intents, message retention.
pub(super) fn on_proof_gc(clock: Clock, config: &Config, state: &mut NodeLoopState) {
    let now = clock.unix_ms_i64();
    match state.store.proof_gc(now) {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "proof_gc failed"),
    }
    if config.propagation.enabled {
        // LXMF MESSAGE_EXPIRY = 30 дней.
        const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
        match state.store.propagation_gc(now, PROP_TTL_MS) {
            Ok(n) if n > 0 => {
                tracing::debug!(removed = n, "propagation_queue GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "propagation_gc failed"),
        }
        // `PROP-NODE-STATS-ABSENT`: у оператора ноды не было ни
        // одного способа ответить «сколько лежит». Снимок идёт тем
        // же тиком, что и GC, — то есть после уборки, а не до неё:
        // число «лежит» иначе включало бы уже протухшее.
        //
        // «Кто заливает» здесь нет и не будет: см. док
        // `min_store::propagation::PropagationStats` — колонки
        // загружающего в очереди не существует намеренно.
        match state.store.propagation_stats() {
            Ok(st) => info!(
                rows = st.rows,
                bytes = st.bytes,
                dests = st.dests,
                oldest_received_at_ms = ?st.oldest_received_at_ms,
                "propagation queue"
            ),
            Err(e) => warn!(error = %e, "propagation_stats failed"),
        }
    }
    // `PREKEY-WANTED-NEVER-EXPIRES`: протухшие отметки намерения.
    // Гейт части Б и без уборки их не пропустит (он смотрит на
    // возраст), но «я собирался написать по этому адресу» —
    // per-peer метаданные, и держать их вечно незачем. Cutoff
    // берём с оси `min_store::now_ms()` — той же, которой отметку
    // ставит `note_prekey_intent`, а НЕ с `clock`, как соседние
    // GC в этом тике: под `Clock::virtual_paused` это разные оси
    // со сдвигом в произвольную сторону (сегодняшняя sim-эпоха
    // `SIM_WALL_EPOCH_MS` отстаёт от системных часов, то есть
    // cutoff по `clock` не удалял бы НИЧЕГО, а срок годности
    // молча стал бы бесконечным — ровно та беда, что чинится).
    match state
        .store
        .prekey_wanted_gc(min_store::now_ms(), PREKEY_WANTED_TTL_MS)
    {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "prekey_wanted GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "prekey_wanted_gc failed"),
    }
    // PROD-STORE-RETENTION: growth-cap на таблицы сообщений (gc-fns
    // были реализованы ранее, но не вызывались — tick-wiring).
    for (table, res) in [
        ("inbox", state.store.inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
        ("outbox", state.store.outbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
        (
            "group_inbox",
            state.store.group_inbox_gc(MESSAGE_RETENTION_KEEP_LAST),
        ),
    ] {
        match res {
            Ok(n) if n > 0 => {
                tracing::debug!(table, removed = n, "retention GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, table, "retention GC failed"),
        }
    }
}

/// `outbox_tick`: replays due outbox rows, runs delivery retries and starts missing secure
/// sessions.
pub(super) async fn on_outbox_tick<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // Forward-looking: в steady-state startup-replay уже забрал
    // все pending+due строки, и `handle_command` оставляет новые
    // в `in_flight` сразу после broadcast. outbox_tick'у есть
    // что делать только когда какой-то будущий путь (transport
    // failure retry, manual resurrect через UI) положит row
    // обратно в `pending` с просроченным `next_attempt_at_ms`.
    let now_ms = clock.unix_ms_i64();
    match state.store.outbox_list_pending(now_ms, 64) {
        Ok(entries) => {
            for entry in entries {
                if state.pending_path.contains_key(&entry.dest_hash) {
                    // BUG-1: строка в активной path-резолюции —
                    // её жизненным циклом владеет drive_pending_path
                    // (resume на Announce / NoPath на исчерпании).
                    // Убийство empty-payload здесь = ложный
                    // Failed{lost-during-resolution}. Skip — startup
                    // replay (state.pending_path пуст) не затронут.
                    continue;
                }
                let send_id = entry
                    .send_id
                    .clone()
                    .unwrap_or_else(generate_replay_send_id);
                process_outbox_row(
                    clock,
                    entry,
                    send_id,
                    &mut state.store,
                    transport,
                    events_tx,
                )
                .await;
            }
        }
        Err(e) => warn!(error = %e, "outbox_list_pending failed on tick"),
    }
    // MSGR-DELIVERY (SIM-FIND-8): очередь secure 1-1 живёт в
    // `in_flight` (её строки opportunistic-путь трогать не
    // должен) ⇒ отдельный проход по неподтверждённым.
    let (st, reg, needs_establish) = delivery_tick(
        clock,
        delivery_policy,
        state.background_resend,
        me,
        std::mem::take(&mut state.store),
        std::mem::take(&mut state.ratchet_registry),
        transport,
        events_tx,
        &config.propagation,
        state,
    )
    .await;
    state.store = st;
    state.ratchet_registry = reg;
    // PKT-F19: строка ждёт, сессии нет — поднять её ЗДЕСЬ.
    // Раньше повторный establish запускал только входящий
    // announce адресата, и он пропадал впустую, если
    // заставал в реестре ещё не собранный gc-тиком мёртвый
    // `Pending*` (`start_initiator` → `AlreadyInFlight`).
    // Условие — то же, что на announce-пути, чтобы не
    // заводить второй handshake к тому же пиру.
    for dest in needs_establish {
        let in_flight = state.pending_secure_establish.contains_key(&dest)
            || state
                .pending_ratchet_links
                .values()
                .any(|p| p.peer_dest_hash == dest);
        if in_flight || state.ratchet_registry.is_established(&dest) {
            continue;
        }
        begin_secure_establish(
            dest,
            me,
            &mut state.ratchet_registry,
            transport,
            &mut state.pending_ratchet_links,
            &mut state.bundle_pulls,
            events_tx,
            &mut state.store,
            &state.path_table,
            true,
        )
        .await;
    }
}

/// `secure_flush_tick`: drains deferred secure 1-1 sends to Established peers and expires the rest.
pub(super) async fn on_secure_flush<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // PQ-BODY-1 P1b: flush очереди отложенных secure 1-1 сообщений.
    // (1) dest'ы, ставшие Established → дреним очередь через
    // handle_send_secure (size-gate + MLS encrypt + Link-broadcast,
    // owned Store/registry move-return — тот же путь, что opt-in
    // SendLxmfSecure). (2) записи старше SECURE_SEND_ESTABLISH_TTL и
    // всё ещё не Established → из RAM-карты выбрасываются, а строка
    // очереди ОСТАЁТСЯ (`MSGR-DELIVERY`/`SIM-FIND-8`, см. код ветки
    // ниже): «не доставлено» решает только TTL очереди. Прежний
    // `Failed` + `mark_dead` здесь и давал «45/45 потеряно» в
    // churn-сценариях. Fail-closed остаётся в силе — opportunistic-
    // fallback'а для тела 1-1 нет.
    // TTL(30s) > path(15s)+LP(10s у СОСЕДА), поэтому
    // покрывает и restore→vanilla fallback-ретрай (даём handshake'у
    // дозреть). PKT-F16: у дальнего пира окно LP растёт по хопам и
    // сумма перестаёт помещаться — см. док SECURE_SEND_ESTABLISH_TTL.
    if !state.pending_secure_send.is_empty() {
        let ready: Vec<[u8; ADDRESS_LEN]> = state
            .pending_secure_send
            .keys()
            .filter(|d| state.ratchet_registry.is_established(d))
            .copied()
            .collect();
        for dest in ready {
            let Some(queue) = state.pending_secure_send.remove(&dest) else {
                continue;
            };
            for item in queue {
                let (st, reg) = handle_send_secure(
                    clock,
                    SendRequest {
                        send_id: item.send_id,
                        recipient_hash: dest,
                        title: item.title,
                        content: item.content,
                        ttl_secs: item.ttl_secs,
                        reply_quote: item.reply_quote,
                        image: item.image,
                        files: item.files,
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    Some(item.outbox_id),
                    Some(item.wire_ts),
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            }
        }
        let now = tokio::time::Instant::now();
        let expired: Vec<[u8; ADDRESS_LEN]> = state
            .pending_secure_send
            .iter()
            .filter(|(d, q)| {
                !state.ratchet_registry.is_established(d)
                    && q.iter()
                        .any(|i| now.duration_since(i.enqueued_at) > SECURE_SEND_ESTABLISH_TTL)
            })
            .map(|(d, _)| *d)
            .collect();
        for dest in expired {
            let Some(queue) = state.pending_secure_send.remove(&dest) else {
                continue;
            };
            // P3-C.2: получатель офлайн (secure establish timeout).
            // Известен статич. ML-KEM пре-ключ + настроена propagation-
            // нода? → PQ офлайн-конверт на ноду (fail-closed PQ, НЕ
            // classic opportunistic).
            let target = offline_target(
                dest,
                &state.path_table,
                &state.store,
                &config.propagation,
                events_tx,
            );
            // `BUNDLE-B-LAZY-PULL`: отказ офлайн-плеча теперь
            // НАЗВАН. Раньше все причины схлопывались в `None`
            // и наружу выходил один `debug!` «establish не
            // успел» — по нему нельзя было отличить «ноды нет»
            // от «пре-ключа нет», а лечения у них разные.
            if let Err(why) = target.as_ref() {
                info!(
                    peer = %hex::encode(dest),
                    reason = why.as_str(),
                    queued = queue.len(),
                    "офлайн-плечо не собрано — сообщение ждёт прямого пути",
                );
            }
            for item in queue {
                if let Ok(t) = target.as_ref() {
                    let pushed = try_pq_offline_propagation(
                        item.offline_body(),
                        dest,
                        t.node_hash,
                        &t.node_identity,
                        &t.recipient_pub,
                        &t.recipient_ek,
                        me,
                        &mut state.store,
                        transport,
                        events_tx,
                        &mut state.pending_links,
                        &config.propagation,
                        t.node_stamp_cost,
                    )
                    .await;
                    if pushed {
                        continue;
                    }
                }
                // MSGR-DELIVERY (SIM-FIND-8): раньше здесь было
                // mark_dead + Failed — сообщение умирало через
                // 30 секунд только потому, что адресат ещё не
                // появился в сети. Это и давало «45/45 потеряно»
                // в churn-сценариях. Теперь строка остаётся в
                // долговременной очереди (она уже in_flight):
                // delivery-тик поднимет сессию по announce
                // адресата и дошлёт, а «не доставлено»
                // наступит только по TTL очереди.
                // Из памяти запись уходит — тело живёт в строке.
                debug!(
                    outbox_id = item.outbox_id,
                    peer = %hex::encode(dest),
                    "MSGR-DELIVERY: establish не успел — сообщение остаётся в очереди",
                );
            }
        }
    }
    // PKT-F19: сессия поднялась ⇒ дожать durable-очередь
    // здесь, а не через период `outbox_tick`. Флаг, а не
    // безусловный прогон: SELECT'ы по outbox четыре раза
    // в секунду на телефоне — цена без повода.
    if state.delivery_kick {
        state.delivery_kick = false;
        let (st, reg, _needs) = delivery_tick(
            clock,
            delivery_policy,
            state.background_resend,
            me,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            &config.propagation,
            state,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
    }
}

/// `announce_tick`: rate-capped self-announce (and the propagation node's own announce).
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_announce_tick<T: Transport>(
    clock: Clock,
    config: &Config,
    identity_name: &str,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let raw = crate::handlers::announce_wire_observed(
        &build_self_announce(me, &state.announce_app_data, my_lxmf_dest),
        "self-tick",
    );
    let bytes = raw.len() as u64;
    let now = clock.now();
    if !state.announce_limiter.can_send(now, bytes) {
        // `ANNOUNCE-CAP-HIT-NOT-COUNTED`: до этого срабатывание жило
        // только в `warn!`, то есть в метриках механизма не было.
        if let Some(sink) = &events_tx {
            sink.note_announce_tx_capped();
        }
        tracing::warn!(
            bytes_in_window = state.announce_limiter.bytes_in_window(now),
            "announce rate-cap hit, skipping self-announce"
        );
    } else {
        let n = transport.broadcast(raw).await;
        if n > 0 {
            state.announce_limiter.record_sent(now, bytes);
            tracing::debug!(receivers = n, "self-announce broadcast");
        } else {
            tracing::trace!("self-announce: no peers connected");
        }
    }
    // 2b-3d: propagation-нода также анонсит свой `lxmf.propagation`
    // dest — иначе клиенты не узнают её destination-hash для
    // `node_dest_hex`. Тот же rate-cap (state.announce_limiter общий).
    // `PKT-F10d` G6: `app_data` тут — визитка УЗЛА, а не профиль
    // пользователя (цена штампа, флаг работы, имя).
    if let Some(prop_dest) = &my_propagation_dest {
        let pn_app_data = propagation_app_data(&config.propagation, identity_name, clock);
        let praw = crate::handlers::announce_wire_observed(
            &build_self_announce(me, &pn_app_data, prop_dest),
            "propagation-tick",
        );
        let pbytes = praw.len() as u64;
        let pnow = clock.now();
        if !state.announce_limiter.can_send(pnow, pbytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::warn!("announce rate-cap hit, skipping propagation self-announce");
        } else {
            let pn = transport.broadcast(praw).await;
            if pn > 0 {
                state.announce_limiter.record_sent(pnow, pbytes);
                tracing::debug!(receivers = pn, "propagation self-announce broadcast");
            }
        }
    }
}

/// `kp_req_retry_tick`: retries kp_req for open invites and pulls missing PQ bundles of group
/// members.
pub(super) async fn on_kp_req_retry<T: Transport>(
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // ANNOUNCE-A5: повтор kp_req по незакрытым
    // приглашениям. Первое сообщение новому
    // собеседнику заведомо не проверяется (он знает
    // нас только по слим-визитке и сперва тянет наш
    // бандл), поэтому одноразовый kp_req терял бы
    // группу молча.
    let now_ms = clock.unix_ms_i64();
    let due = state
        .group_registry
        .pending_invites_due(now_ms, KP_REQ_RETRY_INTERVAL.as_millis() as i64);
    let now_f64 = clock.unix_secs_f64();
    for (peer_hash, group_id) in due {
        let Some(entry) = state.path_table.get(&peer_hash) else {
            continue;
        };
        let recipient_pub = entry.public_identity.clone();
        // A5: без бандла адресата конверт не откроется —
        // сперва подтяжка, kp_req уйдёт следующим тиком.
        if !recipient_pub.is_pq_bound() {
            if let PqReadiness::NeedsBundle(core_pub) =
                pq_readiness(&peer_hash, &state.path_table, &state.store)
            {
                // Мы его приглашаем — значит будем ему писать.
                let noted = note_prekey_intent(&state.store, peer_hash, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer_hash,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    &mut state.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            continue;
        }
        let signed_lxmf = min_lxmf::build_kp_request(me, peer_hash, now_f64);
        send_opportunistic(
            transport,
            me,
            peer_hash,
            &recipient_pub,
            &signed_lxmf,
            &mut state.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            Some(&mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
            )),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(peer_hash),
            group = %hex::encode(&group_id),
            "A5: повтор kp_req по pending-invite"
        );
    }

    // ANNOUNCE-A5: члены наших групп — это список
    // тех, кому мы ОБЯЗАНЫ уметь написать
    // оппортунистически (commit'ы, Welcome-relay,
    // роли, блокировки), а после слима для этого
    // нужен их PQ-бандл. Подтягиваем заранее и
    // здесь же: иначе fan-out упирался бы в
    // непривязанного соседа и молча пропускался, а
    // повода подтянуть у нас бы не возникло —
    // отправка сама себя отменяла бы.
    // Список ограничен размером групп; подтяжка
    // идемпотентна по пиру.
    for cred in state.group_registry.all_other_member_credentials() {
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            state.path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            continue;
        };
        if member_pub.is_pq_bound() {
            continue;
        }
        if let PqReadiness::NeedsBundle(core_pub) =
            pq_readiness(&dest_hash, &state.path_table, &state.store)
        {
            // Fan-out member_block — наше исходящее.
            let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
            initiate_bundle_pull(
                dest_hash,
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
}
