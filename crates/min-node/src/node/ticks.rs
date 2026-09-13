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
