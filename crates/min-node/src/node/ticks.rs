// SPDX-License-Identifier: Apache-2.0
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

/// `prekey_rotation_tick`: `PREKEY-ROTATION` S3 — drives
/// `OfflinePrekeyStore::rotate_if_due` on a fixed cadence
/// ([`super::PREKEY_ROTATION_TICK_SECS`]), independent of any peer asking for
/// part B. Before S3 rotation only happened at boot (`boot_own_prekeys`) and
/// while serving a live part-B request (`serve_own_part_b`); a node that runs
/// for weeks without either never rotated. `own_prekeys` is a loop-local, not
/// a `NodeLoopState` field (same reason the 13 interval timers stay locals —
/// it is touched by exactly the receive arms and this tick), so it is passed
/// in directly rather than through `state`.
///
/// While the store is locked it rotates in memory and marks `own_unsaved`
/// (TASK-221, [`crate::pq_bundle_session::rotate_own_prekeys_on_tick`]).
///
/// TASK-170 §3.0: the bundle pushed onto the storage node follows the current
/// epoch — asked of the epoch, not of this rotation, since serving part B
/// rotates too.
///
/// TASK-170 4г: slots issued while the store was locked (`own_unsaved`) go to
/// the sidecar first, laid over it; the node runs this on unlock as well as on
/// the tick, so the rotation that waited for the store follows at once.
pub(super) fn on_prekey_rotation(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    own_prekeys: &mut min_ratchet::prekey_rotation::OfflinePrekeyStore,
    own_unsaved: &mut bool,
    state: &mut NodeLoopState,
) {
    let now_secs = clock.unix_ms() / 1000;
    if *own_unsaved
        && crate::pq_bundle_session::settle_own_prekeys(own_prekeys, &state.store, now_secs)
    {
        *own_unsaved = false;
    }
    let outcome = crate::pq_bundle_session::rotate_own_prekeys_on_tick(
        own_prekeys,
        &state.store,
        now_secs,
        own_unsaved,
    );
    if outcome.rotated() || !outcome.pruned.is_empty() {
        info!(
            rotated_to = ?outcome.rotated_to,
            pruned = outcome.pruned.len(),
            "PREKEY-ROTATION: periodic tick rotated/pruned own offline prekey slots"
        );
    }
    let relay = &mut state.bundle_relay;
    if relay
        .own
        .as_ref()
        .is_none_or(|own| own.is_stale(own_prekeys))
    {
        relay.own = Some(crate::bundle_relay::OwnCached::build(
            me,
            my_lxmf_dest,
            own_prekeys,
        ));
    }
}

/// `prekey_rotation_tick`: TASK-170 §6 — erases expired pairs both ways. Not
/// part of `rotate_own_prekeys`, which returns early when nothing is due; the
/// sidecar write follows from the dirty mark.
pub(super) fn on_pair_prune(clock: Clock, state: &mut NodeLoopState) {
    state.pairs.registry.prune(clock.unix_ms() / 1000);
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
    // TASK-224: what a pair opened is kept while the pair lives.
    if let Err(e) = state.store.pair_seen_purge_expired(clock.unix_ms() / 1000) {
        warn!(error = %e, "pair_seen purge failed");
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
                    &mut state.link_pq,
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
    // `LINK-PQ-UPGRADE` §6.2: Links whose expected upgrade message failed to
    // arrive; they fail after the loop, which holds the context map.
    let mut upgrade_rx_failed: Vec<[u8; 16]> = Vec::new();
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
        if rt.upgrade_rx_failed {
            upgrade_rx_failed.push(*link_id);
        }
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
            for _ in 0..rt.started_tracked {
                sink.note_resource_tx_started();
            }
        }
        for (ctx, payload) in rt.started.into_iter().chain(rt.sends) {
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
    super::pq_upgrade::on_tick(upgrade_rx_failed, clock, transport, events_tx, state).await;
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
        use crate::propagation::{PROP_TTL_MS, SEEN_TTL_MS};
        // LXMF MESSAGE_EXPIRY = 30 дней. The expired ids go to the seen
        // table inside the same call (`PROP-SEEN-TABLE`).
        match state.store.propagation_gc(now, PROP_TTL_MS) {
            Ok(n) if n > 0 => {
                tracing::debug!(removed = n, "propagation_queue GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "propagation_gc failed"),
        }
        // `CHANNEL-S3`: the channel archive's TTL, same tick.
        let archive_ttl_ms =
            i64::try_from(config.propagation.archive_ttl_secs.saturating_mul(1000))
                .unwrap_or(i64::MAX);
        match state.store.channel_archive_gc(now, archive_ttl_ms) {
            Ok(n) if n > 0 => tracing::debug!(removed = n, "channel archive GC"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "channel_archive_gc failed"),
        }
        // `PROP-SEEN-TABLE`: the seen table's own GC, same tick.
        match state.store.propagation_seen_gc(now, SEEN_TTL_MS) {
            Ok(n) if n > 0 => {
                tracing::debug!(removed = n, "propagation_seen GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "propagation_seen_gc failed"),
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
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_outbox_tick<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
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
    // BUG-1: строка в активной path-резолюции — её жизненным циклом владеет
    // drive_pending_path (resume на Announce / NoPath на исчерпании).
    // Убийство empty-payload здесь = ложный Failed{lost-during-resolution}.
    // Skip — startup replay (state.pending_path пуст) не затронут.
    let resolving: HashSet<[u8; ADDRESS_LEN]> = state.pending_path.keys().copied().collect();
    // PROD-POLISH: list и бухгалтерия строк — синхронный SQLite, поэтому
    // одним `spawn_blocking`; асинхронной половине остаются broadcast и события.
    let store = std::mem::take(&mut state.store);
    let (store, steps) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let mut store = store;
        let steps = match store.outbox_list_pending(now_ms, 64) {
            Ok(entries) => entries
                .into_iter()
                .filter(|entry| !resolving.contains(&entry.dest_hash))
                .map(|entry| {
                    let send_id = entry
                        .send_id
                        .clone()
                        .unwrap_or_else(generate_replay_send_id);
                    prepare_outbox_row(entry, send_id, &mut store)
                })
                .collect(),
            Err(e) => {
                warn!(error = %e, "outbox_list_pending failed on tick");
                Vec::new()
            }
        };
        (store, steps)
    }))
    .await;
    state.store = store;
    for step in steps {
        match step {
            OutboxRowStep::Seal(row) => {
                super::send_sealed_row(row, me, transport, events_tx, now_ms, state).await
            }
            step => dispatch_outbox_row(step, events_tx),
        }
    }
    // MSGR-DELIVERY (SIM-FIND-8): очередь secure 1-1 живёт в
    // `in_flight` (её строки opportunistic-путь трогать не
    // должен) ⇒ отдельный проход по неподтверждённым.
    let (st, reg, needs_establish) = delivery_tick(
        clock,
        delivery_policy,
        state.background_resend,
        me,
        my_lxmf_dest,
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
            &mut state.bundle_relay,
            &mut state.bundle_pulls,
            events_tx,
            &mut state.store,
            &state.path_table,
            &state.client_legs,
            true,
        )
        .await;
    }
}

/// `secure_flush_tick`: drains deferred secure 1-1 sends to Established peers and expires the rest.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_secure_flush<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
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
            // `LINK-PQ-ALL-LEGS`: плечу заливки нужен `&mut state` целиком
            // (он поднимает PQ-Link), а хранилище ему нужно отдельно и
            // по-настоящему. Тот же приём, что у `delivery_tick` выше: вынуть
            // и вернуть. `target` считан выше, пока стор ещё на месте.
            let mut store = std::mem::take(&mut state.store);
            for item in queue {
                if let Ok(t) = target.as_ref() {
                    let pushed = try_pq_offline_propagation(
                        item.offline_body(),
                        dest,
                        t.node_hash,
                        &t.recipient_prekey,
                        clock,
                        me,
                        my_lxmf_dest,
                        &mut store,
                        transport,
                        events_tx,
                        state,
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
            state.store = store;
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
            my_lxmf_dest,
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
        &build_self_announce(me, &state.announce_app_data, my_lxmf_dest, clock),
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
            &build_self_announce(me, &pn_app_data, prop_dest, clock),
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
    // `CHANNEL-S1`: hosted channels ride the same tick and the same limiter.
    super::channel::announce(None, clock, transport, events_tx, state).await;
}

/// `kp_req_retry_tick`: retries kp_req for open invites.
///
/// TASK-170 (е): the bundles of the other members of our groups are not
/// pulled ahead here any more. Every member pulling every other member's
/// bundle costs membership², 30 members restarted such pulls up to 405
/// times each in 600 s against the owners' busy, and a 1000-member group
/// would need about 7 GB. A send pulls its addressee's bundle when it waits
/// for it (`pairs.wait`, `blocked_sends`) and a held message its sender's
/// (`awaiting_sender_bundle`), each with the storage node behind the owner:
/// the cost is writers × membership (`plans/pq-pair-envelope.md` §3.0).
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
            // TASK-170 (е): an owner that said "busy" is asked again only
            // when it said.
            let busy = state
                .bundle_relay
                .is_owner_busy(&peer_hash, tokio::time::Instant::now());
            if let (false, PqReadiness::NeedsBundle(core_pub)) = (
                busy,
                pq_readiness(&peer_hash, &state.path_table, &state.store),
            ) {
                // Мы его приглашаем — значит будем ему писать.
                let noted = note_prekey_intent(&state.store, peer_hash, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer_hash,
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
            continue;
        }
        // `KP-REQ-RETRY-DUPLICATES-IN-BUNDLE-WAIT`: a kp_req already waiting
        // for this peer's part B goes out on the bind; a copy per tick would
        // go out with it and crowd others out of the wait.
        let kp_req_waits = state.pairs.wait.holds_wire(&peer_hash, |wire| {
            min_lxmf::parse_carried(wire).is_ok_and(|m| m.kp_request)
        });
        if kp_req_waits {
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
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(peer_hash),
            group = %hex::encode(&group_id),
            "A5: повтор kp_req по pending-invite"
        );
    }
}

/// `path_retry_tick`: drives pending path resolution and the queues waiting on it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_path_retry<T: Transport>(
    clock: Clock,
    config: &Config,
    our_transport_id: [u8; ADDRESS_LEN],
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    state: &mut NodeLoopState,
) {
    // `QUEUE-2`: снять показания транспорта. Отдельного
    // таймера не заводим намеренно — `ffi_lifecycle`
    // чувствителен к длине стартового пути, а частота
    // 500 мс для монотонного счётчика избыточна и так.
    if let Some(sink) = &events_tx {
        sink.note_transport_dropped_frames(transport.dropped_frames());
    }

    drive_pending_path(pathfinder_cfg, transport, events_tx, state).await;

    // PKT-F15: подошедшие по grace ответы на чужие
    // path-request'ы. Ответ строится ЗДЕСЬ, а не при
    // приёме запроса: за время паузы таблица могла
    // обновиться, и отдавать надо свежее, что есть.
    // Эфир ограничен тем же `state.announce_limiter`, что и
    // собственные визитки: ответ — такая же визитка на
    // проводе, и отдельного бюджета у неё быть не должно.
    let now_pa = clock.now();
    let due: Vec<[u8; ADDRESS_LEN]> = state
        .pending_path_answers
        .iter()
        .filter(|(_, at)| now_pa >= **at)
        .map(|(t, _)| *t)
        .collect();
    for target in due {
        state.pending_path_answers.remove(&target);
        let answer = crate::relay::path_answer_from_table(
            &min_packet::PathRequest {
                target_hash: target,
                tag: [0u8; min_packet::TAG_LEN],
                // Спрашивающего здесь уже нет: гейт
                // «запросивший = наш next_hop» отработал
                // при приёме, где `transport_id` был.
                transport_id: None,
                hops: 0,
            },
            state.path_table.get(&target),
            our_transport_id,
        );
        let crate::relay::PathAnswer::Send(wire) = answer else {
            tracing::debug!(
                target = %hex::encode(target),
                "F15: за время grace отвечать стало нечем",
            );
            continue;
        };
        let bytes = wire.len() as u64;
        if !state.announce_limiter.can_send(now_pa, bytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::debug!(
                target = %hex::encode(target),
                "F15: ответ на path-request скушан rate-cap'ом",
            );
            continue;
        }
        let n = transport.broadcast(wire).await;
        state.announce_limiter.record_sent(now_pa, bytes);
        tracing::debug!(
            target = %hex::encode(target),
            receivers = n,
            "F15: ответили на чужой path-request из своей таблицы",
        );
    }

    let now = tokio::time::Instant::now();
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: добор придержанного потолком
    // остатка. Слот освобождают proof получателя (строка очереди снята)
    // и провал плеча доставки (запись ушла из `client_legs`).
    //
    // Двигатель обязан быть свой: без него остаток ждал бы следующего
    // announce адресата, и потолок оказался бы не лечением, а
    // регрессом (замер `prop_fanout_cap.rs`: при продовой каденции
    // announce 240 с доставка 12/50 против 50/50 без потолка).
    if config.propagation.enabled && !state.delivery_backlog.is_empty() {
        let cap = config.propagation.max_concurrent_deliveries;
        let busy =
            delivery_in_flight_transient_ids(&state.client_legs, &state.resource_links).len();
        if cap == 0 || busy < cap {
            let dests: Vec<[u8; ADDRESS_LEN]> = state.delivery_backlog.iter().copied().collect();
            for dest in dests {
                // Путь к адресату мог протухнуть, пока очередь ждала:
                // тогда конверту некуда ехать, а строка цела — вернётся
                // на его следующем announce.
                if state.path_table.get(&dest).is_none() {
                    // `DELIVERY-BACKLOG-ENTRY-NEVER-REMOVED`: строка
                    // уходит вместе с путём. Она не теряется — арм
                    // announce того же адресата вернёт её обратно;
                    // а без снятия множество росло бы на каждого, кто
                    // ушёл с непустой очередью, и не убывало никогда.
                    state.delivery_backlog.remove(&dest);
                    state.delivery_retry.remove(&dest);
                    continue;
                }
                // §16.4 D4: a recipient whose last upgrade failed waits out
                // its pause; the first look at a fresh failure starts it.
                if state
                    .delivery_retry
                    .get_mut(&dest)
                    .is_some_and(|retry| !retry.may_attempt(now))
                {
                    continue;
                }
                let in_flight =
                    delivery_in_flight_transient_ids(&state.client_legs, &state.resource_links);
                let more = deliver_propagation_queue(
                    dest,
                    clock,
                    my_lxmf_dest,
                    transport,
                    in_flight,
                    &config.propagation,
                    events_tx,
                    state,
                )
                .await;
                if !more {
                    state.delivery_backlog.remove(&dest);
                }
            }
        }
    }
    // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: Link поднялся,
    // запрос ушёл — и нода замолчала. Слот `awaiting`
    // снимался ТОЛЬКО по LINKCLOSE от неё и по
    // разобранному ответу, поэтому молчание держало
    // клиента в незакрытом синке навсегда: `Failed` не
    // эмитился, а UI «забери мою почту» висел без
    // исхода. Своё окно на фазу, потому что хоронить
    // по-прежнему нечего (почта осталась на ноде) —
    // но сказать обязаны.
    let expired_sync_req: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .sync_links
        .iter()
        .filter(|(_, st)| now.duration_since(st.awaiting_since) > st.response_wait)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_sync_req {
        if let Some(st) = state.sync_links.remove(&link_id) {
            info!(
                link_id = %hex::encode(link_id),
                waited_s = st.response_wait.as_secs(),
                "PKT-F10d G1: нода приняла Link, но на запрос не ответила"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Failed {
                        reason: "нода не ответила на запрос почты".into(),
                    },
                },
            );
        }
    }
    super::channel::on_tick(now, clock.unix_ms() / 1000, transport, events_tx, state).await;
    // TASK-170 §3.1: the envelopes of a Link raised to carry them that got
    // no proof in time go to the storage node; a proved one that is gone is
    // forgotten.
    for carry in state.pairs.carry.expire(now) {
        super::carry_via_node(
            carry.dest,
            carry.envelopes,
            clock,
            &config.propagation,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    super::raise_waiting_carries(transport, &mut state.pairs.carry, events_tx).await;
    let links = &state.link_registry;
    state
        .pairs
        .carry
        .prune_open(|link_id| links.get(link_id).is_some());
    // TASK-170 §7.1: sends waiting for their peer's part B.
    super::drive_bundle_wait(me, transport, events_tx, clock.unix_ms_i64(), now, state).await;
    super::bundle_relay::ask_members(now, clock, my_lxmf_dest, transport, events_tx, state).await;
    // TASK-170 §7.3: the dead-pair verdict and its resends.
    super::drive_proof_wait(me, transport, events_tx, clock.unix_ms_i64(), now, state).await;
    // TASK-245: group copies to a member with no life go to a storage node.
    super::park_on_node(
        me,
        clock,
        &config.propagation,
        my_lxmf_dest,
        transport,
        events_tx,
        now,
        state,
    )
    .await;
    // ANNOUNCE-A3b: подтяжка бандла не уложилась в
    // PQ_BUNDLE_PULL_TTL (LP не пришёл ЛИБО бандл не
    // доехал). Одно окно на обе фазы: наружу это один
    // исход — ключей нет. Честный Failed, чтобы A4 мог
    // отличить «ещё нет» от «не будет».
    let expired_bp: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .bundle_pulls
        .iter()
        .filter(|(_, p)| p.expired(now))
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_bp {
        if let Some(p) = state.bundle_pulls.remove(&link_id) {
            // SIM-FIND-13-S3: чем именно кончилась
            // смерть — Link не поднялся ЛИБО бандл не
            // доехал, и во втором случае сколько
            // part'ов выброшено. Посылка «почти
            // собранные 7 КБ» проверяема только так.
            let discarded = match p.phase {
                BundlePullPhase::AwaitingLinkProof(_) => None,
                BundlePullPhase::AwaitingBundle { .. } => Some(
                    state
                        .resource_links
                        .get(&link_id)
                        .map(|r| r.incoming_parts())
                        .unwrap_or((0, 0)),
                ),
            };
            if let Some(sink) = events_tx.as_ref() {
                sink.note_pq_bundle_pull_timeout(discarded);
            }
            info!(
                peer = %hex::encode(p.peer),
                link_id = %hex::encode(link_id),
                discarded_parts = ?discarded,
                "A3b: PQ-bundle pull timeout"
            );
            emit(
                events_tx,
                NodeEvent::PqBundleFailed {
                    dest_hash: p.peer,
                    reason: "bundle pull timeout".to_string(),
                },
            );
        }
    }
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: двигатель
    // придержанных ВХОДЯЩИХ. Живёт в этом же тике, а не
    // в своём: он догоняет чужую привязку и ждёт чужую
    // визитку — обе приходят по эфиру, и полсекунды
    // задержки против них ничего не значат. Своего
    // арма не завожу намеренно: в покое карта пуста, а
    // лишний таймер будит узел.
    //
    // Реже, чем сам тик: каждый проход стоит
    // `pq_readiness` (чтение `known_dest`) на КАЖДОГО
    // придержанного отправителя, а ждём мы визитку с
    // периодом 240 с — полусекундная точность тут не
    // покупает ничего. Срочный случай (привязка уже
    // случилась) идёт не сюда, а в арм `PqBundleBound`,
    // и он мгновенный.
    if !state.awaiting_sender_bundle.is_empty()
        && now.saturating_duration_since(state.held_driven_at) >= HELD_INBOUND_DRIVE_INTERVAL
    {
        state.held_driven_at = now;
        let background_delivery = state.background_delivery;
        drive_held_inbound(
            clock,
            me,
            transport,
            events_tx,
            background_delivery,
            now,
            state,
        )
        .await;
    }
    // SIM-FIND-13-S3: повтор ЗАПРОСА бандла с тем же
    // backoff'ом, что у LR. Запрос — 26 Б в одном
    // Link-пакете, и он был одноразовым: замер дал
    // 23% ушедших запросов, не дошедших до пира, а
    // цена каждого — целое окно молчания и подтяжка
    // заново. Повтор безопасен по конструкции:
    // отвечающий отдаёт бандл один раз на Link
    // (`state.bundle_served`), поэтому дубль запроса — no-op
    // (SIM-FIND-4), а не второй Resource на 6.9 КБ.
    // Повторяем ТОЛЬКО пока не пришёл ADV: как только
    // передача началась, дыры лечит ARQ Resource'а.
    for (link_id, bp) in state.bundle_pulls.iter_mut() {
        let BundlePullPhase::AwaitingBundle {
            req_wire,
            last_req_sent,
            attempts,
        } = &mut bp.phase
        else {
            continue;
        };
        let adv_arrived = state
            .resource_links
            .get(link_id)
            .map(|r| r.incoming_parts().1 > 0)
            .unwrap_or(false);
        if adv_arrived {
            continue;
        }
        // TASK-170 (е): a "busy" proves the request arrived; repeating it
        // would ask the owner again before the time it named.
        if state.bundle_relay.is_owner_busy(&bp.peer, now) {
            continue;
        }
        if lr_retransmit_due(now, *last_req_sent, *attempts) {
            let pkt = DataPacket::new_for_link(
                *link_id,
                req_wire.clone(),
                min_packet::CONTEXT_PQ_BUNDLE_REQ,
            );
            transport.broadcast(pkt.to_bytes()).await;
            *attempts += 1;
            *last_req_sent = now;
            tracing::debug!(
                peer = %hex::encode(bp.peer),
                attempt = *attempts,
                "SIM-FIND-13-S3: PQ-bundle request retransmit"
            );
        }
    }
    // SIM-FIND-6: LR-ретрансмит с backoff 1s/2s/4s
    // внутри RATCHET_LINK_TTL. Лечит дроп LR
    // напрямую и дроп LP косвенно (ре-LR с тем же
    // link_id → идемпотентный responder ре-шлёт LP).
    for prl in state.pending_ratchet_links.values_mut() {
        if lr_retransmit_due(now, prl.last_lr_sent, prl.attempts) {
            transport.broadcast(prl.lr_wire.clone()).await;
            prl.attempts += 1;
            prl.last_lr_sent = now;
            tracing::debug!(
                dest = %hex::encode(prl.peer_dest_hash),
                attempt = prl.attempts,
                "SIM-FIND-6: LR retransmit"
            );
        }
    }
    // SIM-FIND-6: ретрансмит handshake-стадий поверх
    // живого Link'а (BUNDLE/RESPONSE/WELCOME).
    for act in state.ratchet_registry.tick_retransmits(clock.now()) {
        let RatchetAction::SendOnLink {
            link_id,
            wrapper_flags,
            plain,
        } = act
        else {
            continue;
        };
        let (Some(link_key), Some(dir)) = (
            state.link_registry.derived_key(&link_id),
            state.link_registry.get(&link_id).map(|s| s.role.tx_dir()),
        ) else {
            continue;
        };
        // `RELAY-DOES-NOT-CHECK-MTU` (R): если стадия уже ушла Resource'ом
        // (`send_ratchet_stage`) и передача ещё в полёте, дыры лечит её
        // собственный ARQ — слепой backoff-повтор здесь завёл бы ВТОРОЙ
        // конкурентный Resource-transfer того же груза (mirror `adv_arrived`
        // у `bundle_pulls` выше в этом же тике).
        if oversized_handshake_stage(wrapper_flags, &plain)
            && state
                .resource_links
                .get(&link_id)
                .is_some_and(|r| r.has_outgoing())
        {
            continue;
        }
        send_ratchet_stage(
            transport,
            &mut state.resource_links,
            link_id,
            dir,
            wrapper_flags,
            &plain,
            &link_key,
        )
        .await;
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "SIM-FIND-6: handshake-stage retransmit"
        );
    }
    // A-S4c2: state.pending_ratchet_links TTL — LP не пришёл
    // → SecureSessionFailed.
    let expired_rl: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .pending_ratchet_links
        .iter()
        .filter(|(_, prl)| now.duration_since(prl.created_at) > prl.lp_wait)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_rl {
        if let Some(prl) = state.pending_ratchet_links.remove(&link_id) {
            if let Some(sink) = events_tx.as_ref() {
                sink.note_link_proof_timeout();
            }
            tracing::debug!(
                dest = %hex::encode(prl.peer_dest_hash),
                waited_s = prl.lp_wait.as_secs(),
                restore = prl.restore.is_some(),
                "PKT-F16: окно ожидания LinkProof истекло"
            );
            if prl.restore.is_some() {
                // A-S1 S3c: restore-LR не получил LP — у responder'а нет
                // matching persisted state (wiped / vanilla peer) и он
                // silent-drop'нул. Fallback на свежий vanilla BUNDLE
                // (allow_restore=false ⇒ нет повторного restore → нет
                // петли; vanilla-timeout даст честный Failed).
                match PublicIdentity::from_bytes(&prl.pending.responder_long_term_pub) {
                    Ok(recipient_pub) => {
                        info!(
                            dest = %hex::encode(prl.peer_dest_hash),
                            "A-S1 S3c: restore-LR timeout → vanilla BUNDLE fallback"
                        );
                        initiate_ratchet_link(
                            prl.peer_dest_hash,
                            recipient_pub,
                            me,
                            &mut state.ratchet_registry,
                            transport,
                            &mut state.pending_ratchet_links,
                            events_tx,
                            &mut state.store,
                            false,
                            &state.path_table,
                            &state.client_legs,
                        )
                        .await;
                    }
                    Err(e) => {
                        warn!(error = %e,
                                    "restore fallback: bad responder pub — Failed");
                        emit(
                            events_tx,
                            NodeEvent::SecureSessionFailed {
                                dest_hash: prl.peer_dest_hash,
                                reason: "ratchet Link handshake timeout (no LinkProof)".into(),
                            },
                        );
                    }
                }
            } else {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash: prl.peer_dest_hash,
                        reason: "ratchet Link handshake timeout (no LinkProof)".into(),
                    },
                );
            }
        }
    }
    // A-S4c2-miss-resume: path не резолвился за TTL → честный Failed
    // (вместо вечного ожидания resolve, который не придёт).
    let expired_se: Vec<[u8; ADDRESS_LEN]> = state
        .pending_secure_establish
        .iter()
        .filter(|(_, started)| now.duration_since(**started) > RATCHET_ESTABLISH_PATH_TTL)
        .map(|(k, _)| *k)
        .collect();
    for dest_hash in expired_se {
        state.pending_secure_establish.remove(&dest_hash);
        emit(
            events_tx,
            NodeEvent::SecureSessionFailed {
                dest_hash,
                reason: "no path к peer (PathRequest timeout)".into(),
            },
        );
    }
    // A-S4c2: gc_expired эвиктит Pending* старше RATCHET_PENDING_TTL
    // ЛИБО исчерпавшие ретрансмиты стадии
    // (`COLD-START-STALL-UNDER-LOSS`).
    let now_std = clock.now();
    let expired_sessions = state.ratchet_registry.gc_expired(now_std);
    for (dest_hash, why) in expired_sessions {
        match why {
            crate::ratchet_session::ExpiredBy::Ttl => {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash,
                        reason: "ratchet handshake timeout (>30s без завершения)".into(),
                    },
                );
            }
            // `COLD-START-STALL-UNDER-LOSS`: стадия сдалась, но это
            // не отказ — очередь тут же поднимет новую попытку.
            // `SecureSessionFailed` доезжает до Android и печатает
            // тост «Secure session: …», то есть ошибка на экране
            // появлялась бы РОВНО там, где переустановка успешна.
            crate::ratchet_session::ExpiredBy::StageExhausted => {
                tracing::debug!(
                    dest = %hex::encode(dest_hash),
                    "COLD-START: стадия handshake'а исчерпала \
                     ретрансмиты — запись снята под новую попытку"
                );
            }
        }
    }
    // `COLD-START-STALL-UNDER-LOSS`: часть снятых выше умерла
    // не по TTL, а по исчерпанию ретрансмитов стадии.
    if let Some(sink) = events_tx.as_ref() {
        sink.set_ratchet_hs_exhausted(state.ratchet_registry.hs_exhausted());
    }
}

/// `group_pending_tick`: expires pending invites, retries or expires outstanding group fan-outs and
/// GCs the group buffers.
pub(super) async fn on_group_pending<T: Transport>(
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // GROUP-FS F4: prune expired pending-invites (TTL=1h).
    // На каждый expired эмитим GroupMemberInviteFailed —
    // UI рисует «не удалось пригласить X».
    let now_ms = clock.unix_ms_i64();
    let expired = state.group_registry.gc_expired_pending(now_ms);
    for (member_source_hash, group_id) in expired {
        emit(
            events_tx,
            NodeEvent::GroupMemberInviteFailed {
                group_id,
                member_source_hash,
                reason: "pending-invite TTL expired".into(),
            },
        );
    }

    // GROUP-FS F6 S3: retry outstanding fan-out'ов + expire +
    // GC буфера. Retry: для каждого outstanding с last_sent_ms
    // ≥60s назад — lookup target_cred → state.path_table → fan-out
    // повтор (mirror F6 S2 send-path). Expire: outstanding
    // старше 1h → GroupMemberInviteFailed{reason=ack-timeout}.
    let (retries, expired_fanouts) = state.group_registry.tick_outstanding(now_ms);
    // GROUP-BURST-SORTS-RECIPIENTS, второй сайт того же класса.
    // Повтор слал новичку Welcome, а старым членам Commit: пакет на
    // адресата один, но длины разные — релей снова читал роль, только
    // по второму различителю вместо первого. Собираем повтор ТЕМ ЖЕ
    // единым пакетом, что и первичный залп.
    //
    // Хранилище при этом не меняется: welcome, commit и адрес новичка
    // берутся из очереди повторов. `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`:
    // ключ — `(group_id, target_epoch)`, а не group_id. В очереди одной
    // группы лежат приглашения РАЗНЫХ epoch'ей, пока никто не ack'нул;
    // по group_id из них выживал последний Welcome, и с ним уезжали все
    // повторы группы — первому новичку чужой Welcome, старому члену
    // Commit другой epoch'и. Один `add_member` даёт один Welcome и один
    // Commit на epoch, поэтому пара по epoch'е однозначна. Нет пары —
    // сортировать нечего: остались либо одни Commit'ы (новичок уже
    // ack'нул, или это Remove), либо один Welcome (старых членов нет).
    let retry_burst: std::collections::HashMap<(Vec<u8>, u64), RetryBurstParts> = retries
        .iter()
        .filter_map(|r| {
            let crate::group_session::FanoutKind::Welcome(w) = &r.kind else {
                return None;
            };
            let newcomer_dest = state.path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == r.target_cred.as_slice())
                    .then_some(*d)
            })?;
            let commit = retries.iter().find_map(|o| match &o.kind {
                crate::group_session::FanoutKind::Commit(c)
                    if o.group_id == r.group_id && o.target_epoch == r.target_epoch =>
                {
                    Some(c.clone())
                }
                _ => None,
            })?;
            // Cap'ы обеих половин: единый пакет без одной из них —
            // это снова два разных пакета, а не один.
            if (w.len() as u64) > min_lxmf::MAX_WELCOME_CARRIED_BYTES
                || (commit.len() as u64) > min_lxmf::MAX_COMMIT_CARRIED_BYTES
            {
                return None;
            }
            // TASK-234: the forwarders come from this retry's own
            // recipients — a member that already acked gets no burst, so
            // naming it would name nobody.
            let mut joined: Vec<[u8; ADDRESS_LEN]> = Vec::new();
            let mut queued: Vec<[u8; ADDRESS_LEN]> = Vec::new();
            for o in retries.iter().filter(|o| {
                matches!(o.kind, crate::group_session::FanoutKind::Commit(_))
                    && o.group_id == r.group_id
                    && o.target_epoch == r.target_epoch
            }) {
                let Some(dest) = state.path_table.destinations().find_map(|(d, entry)| {
                    (entry.public_identity.sign_pub_bytes().as_slice() == o.target_cred.as_slice())
                        .then_some(*d)
                }) else {
                    continue;
                };
                if state
                    .group_registry
                    .awaits_welcome_ack(&r.group_id, &o.target_cred)
                {
                    queued.push(dest);
                } else {
                    joined.push(dest);
                }
            }
            let forwarders = crate::welcome_forwarders::pick(&joined, &queued, &newcomer_dest);
            Some((
                (r.group_id.clone(), r.target_epoch),
                (w.clone(), commit, newcomer_dest, forwarders),
            ))
        })
        .collect();
    // GROUP-BURST-OVERFLOWS-RADIO-QUEUE: тот же класс залпа, что и F6 S2
    // add-burst (`node.rs::dispatch_group_meta_fields`) — один пакет ВСЕМ
    // outstanding-адресатам тика разом, без паузы между ними. Тот же
    // `GROUP_BURST_FANOUT_PACING` между итерациями.
    for (i, retry) in retries.into_iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(GROUP_BURST_FANOUT_PACING).await;
        }
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            state.path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == retry.target_cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&retry.target_cred),
                group = %hex::encode(&retry.group_id),
                "F6 S3 retry: no path для target — skip (next tick попробует ещё)",
            );
            continue;
        };
        // GROUP-WIRE-NO-SIZE-GATE: повторять отправку
        // поля, которое `encode_payload` вырежет по
        // cap'у, значит каждый тик класть в эфир
        // пустой meta-LXMF. Пропускаем и говорим.
        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: смену роли от приглашения ключ
        // burst'а отличает только через сторож её epoch'и — без этого
        // фильтра повтор роли держался бы на выборе того сторожа.
        let burst_parts = retry
            .kind
            .rides_the_add_burst()
            .then(|| retry_burst.get(&(retry.group_id.clone(), retry.target_epoch)))
            .flatten();
        let built = if let Some((w, c, target, forwarders)) = burst_parts {
            min_lxmf::build_mls_add_burst(
                me,
                dest_hash,
                clock.unix_ms_i64() as f64 / 1000.0,
                target,
                w,
                &retry.group_id,
                c,
                forwarders,
            )
        } else {
            match &retry.kind {
                // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the retry sends the
                // stored Welcome bytes as they are; the owner binding
                // inside them names the owner, so nothing is re-signed.
                //
                // `GROUP-SIZE-CEILING-IS-SILENT`: здесь стояли две
                // собственные сверки длины с `MAX_*_BYTES` — копия правила,
                // которое теперь принадлежит сборщику. Сняты: сборщик
                // отвечает тем же отказом, только с длиной, cap'ом и
                // счётчиком, а повтор по-прежнему пропускается.
                crate::group_session::FanoutKind::Welcome(w) => min_lxmf::build_mls_welcome(
                    me,
                    dest_hash,
                    clock.unix_ms_i64() as f64 / 1000.0,
                    w,
                ),
                crate::group_session::FanoutKind::Commit(c) => min_lxmf::build_mls_commit(
                    me,
                    dest_hash,
                    clock.unix_ms_i64() as f64 / 1000.0,
                    c,
                ),
            }
        };
        let signed_lxmf = match built {
            Ok(w) => w,
            Err(e) => {
                crate::node::note_group_meta_refused(events_tx, &retry.group_id, &dest_hash, e);
                continue;
            }
        };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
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
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&retry.group_id),
            kind = match retry.kind {
                crate::group_session::FanoutKind::Welcome(_) => "welcome",
                crate::group_session::FanoutKind::Commit(_) => "commit",
            },
            "F6 S3 retry: fan-out повтор",
        );
    }
    for expired in expired_fanouts {
        // target_cred хранит sign_pub новых членов — для UI
        // mapping'а на dest_hash используем state.path_table. Если
        // path пропал → шлём всё-нули dest (UI отрисует как
        // «неизвестно», что честно: мы не знаем кого именно).
        let member_source_hash: [u8; ADDRESS_LEN] = state
            .path_table
            .destinations()
            .find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice()
                    == expired.target_cred.as_slice())
                .then_some(*d)
            })
            .unwrap_or([0u8; ADDRESS_LEN]);
        emit(
            events_tx,
            NodeEvent::GroupMemberInviteFailed {
                group_id: expired.group_id,
                member_source_hash,
                reason: "commit-ack-timeout".into(),
            },
        );
    }
    let dropped = state.group_registry.gc_expired_buffered(now_ms);
    // TASK-220: no Commit came for what expired; its carriers hear it.
    super::send_group_nacks(
        clock,
        events_tx,
        me,
        transport,
        &state.path_table,
        &mut state.group_registry,
        &mut state.blocked_sends,
        &mut state.store,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    let held_expired = state.group_registry.expire_held_catchups(now_ms);
    if let Some(sink) = events_tx.as_ref() {
        sink.note_group_catchup_held_expired_ttl(held_expired);
    }
    if dropped > 0 {
        tracing::debug!(
            dropped,
            "GROUP-FS F6 S3: gc_expired_buffered дропнул stale ct'ы",
        );
    }
    // `WELCOME-DEDUP-GC-NEVER-CALLED`: чистильщик дедуп-окна
    // Welcome'ов существовал, но из продакшна не звался ни разу —
    // карта росла на всё время жизни процесса и целиком уезжала
    // в sealed-blob `group_prejoin` на каждом write-through.
    let dedup_dropped = state.group_registry.gc_expired_welcome_dedup(now_ms);
    if dedup_dropped > 0 {
        tracing::debug!(
            dropped = dedup_dropped,
            "GROUP-FS F6 S4: gc_expired_welcome_dedup дропнул stale-записи",
        );
    }
    // `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: та же уборка для незавершённых
    // нарезок group-meta — иначе буфер живёт до следующего входящего
    // фрагмента (который может не прийти никогда) вместо периодического тика.
    let frag_dropped = state.group_registry.gc_expired_frag_bufs(now_ms);
    if frag_dropped > 0 {
        tracing::debug!(
            dropped = frag_dropped,
            "GROUP-META-FRAG-BUFS-NEVER-EXPIRE: gc_expired_frag_bufs дропнул stale-нарезки",
        );
    }
}

/// `BOOT-SYNC-FAILURE-NEVER-RETRIED` / `PROP-SYNC-PASS-CAP`: start an owed
/// mailbox sync once its pause is over (`crate::sync_debt`).
///
/// Rides `path_retry_tick` rather than a timer of its own. Ready means no sync
/// is running and the node's path is known: without a path the retry would
/// only report `NoNode`, and the path's return starts a sync by itself.
pub(super) async fn on_sync_debt<T: Transport>(
    clock: Clock,
    config: &Config,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let ready = !state.client_legs.is_syncing()
        && state.sync_links.is_empty()
        && config
            .propagation
            .node_dest()
            .is_some_and(|node| state.path_table.get(&node).is_some());
    if !state.sync_debt.poll(tokio::time::Instant::now(), ready) {
        return;
    }
    info!("BOOT-SYNC: the last mailbox sync did not finish — retrying");
    begin_propagation_sync(
        clock,
        my_lxmf_dest,
        &config.propagation,
        transport,
        events_tx,
        state,
    )
    .await;
}
