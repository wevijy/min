// SPDX-License-Identifier: Apache-2.0
//! Handler for the `Announce` packet of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `TransportEvent::PeerConnected`: the start leg of propagation auto-sync
/// (`PKT-F10d-G1-AUTOSYNC`). The first time a peer is connected after start,
/// ask for a path to our propagation node.
///
/// Nothing is synced here. The node, or a neighbour that knows its path,
/// answers with the node's announce, and [`on_announce`] turns that announce
/// into the sync: it accepts exactly the paths a fresh start has, none at all
/// or one loaded from disk. The announce trigger thus stays the only automatic
/// caller of `begin_propagation_sync`, so the start and the node's next
/// announce cannot both sync. Before this a restarted client whose node was
/// silent waited for the node's next periodic announce, 240 s by default.
///
/// Once per start, not once per peer: a new neighbour is not a new path to the
/// node, and asking on every connect would broadcast our choice of node each
/// time. If this one request goes unanswered, the node's own announce still
/// starts the sync when it comes.
pub(super) async fn request_node_path_at_start<T: Transport>(
    config: &Config,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if state.node_path_requested {
        return;
    }
    let Some(node_dest) = config.propagation.node_dest() else {
        return;
    };
    state.node_path_requested = true;
    tracing::info!(
        node = %hex::encode(node_dest),
        "PKT-F10d G1: start — path request to the propagation node"
    );
    broadcast_path_request(node_dest, transport).await;
}

/// `IncomingPacket::Announce`: records the path, resumes the sends and secure sessions that waited
/// for it, re-drives the delivery queue, and starts propagation sync when the announce opens the
/// path to our propagation node.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_announce<T: Transport>(
    announce: min_packet::AnnouncePacket,
    from: TransportAddr,
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    tracing::debug!(?from, "announce from peer");
    // `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: read
    // BEFORE `handle_incoming_announce` records this
    // announce. Auto-sync fires only when this announce
    // gives us a live path to our propagation node:
    // none in the table (never heard, or evicted by
    // path GC), or one only loaded from disk at start
    // (`announce_wire == None`, see `PathEntry`). Every
    // later announce of the node is a refresh, and
    // syncing on it would be the periodic sync the
    // user rejected (`PKT-F10d-G1-AUTOSYNC`).
    let opens_node_path = config.propagation.node_dest() == Some(announce.destination_hash)
        && !state
            .path_table
            .get(&announce.destination_hash)
            .is_some_and(|entry| entry.announce_wire.is_some());
    // TASK-170 §7.3: B's stamp before this announce, so a fresh one is told
    // from one already seen.
    let stamp_before = state.path_table.emitted(&announce.destination_hash);
    if let Some(outcome) =
        handle_incoming_announce(clock, &announce, &mut state.path_table, Some(&state.store))
    {
        state.pairs.proofs.note_announce(
            &outcome.destination_hash,
            stamp_before,
            state.path_table.emitted(&outcome.destination_hash),
            tokio::time::Instant::now(),
        );
        // PKT-F15: визитка этого адресата уже в эфире
        // — ответил сосед либо объявился он сам. Наш
        // отложенный ответ теперь лишний.
        //
        // `PATH-ANSWER-CANCELLED-BY-UNVERIFIED-ANNOUNCE`:
        // снимаем ПОСЛЕ `verify()`, который живёт
        // внутри `handle_incoming_announce`. Прежний
        // комментарий оправдывал снятие до проверки
        // тем, что «факт „в эфире уже летает ответ“
        // верен и для битой визитки», — для подделки
        // эта посылка ложна: такую визитку не примет
        // как ответ ни один другой узел, а наш
        // настоящий ответ уже снят. Класс тот же, что
        // у `LP-FORGED-DROPS-PENDING-HANDSHAKE` ниже.
        state.pending_path_answers.remove(&outcome.destination_hash);
        // `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`:
        // визитка зачитывается автору ЗДЕСЬ, после
        // `verify()` внутри `handle_incoming_announce`,
        // а не на допуске выше. До проверки подписи
        // `destination_hash` — заявление отправителя, и
        // зачёт по нему отдавал атакующему рычаг: 30
        // подделок с чужим адресом, поданных с
        // меняющихся источников, выжигали бюджет
        // жертвы, и её настоящая визитка дропалась
        // 60 с. Эталон считает так же
        // (`Transport.py:1676-1679`).
        state
            .announce_per_source_rl
            .charge_originator(outcome.destination_hash, clock.now());
        // P0: announce — единственный путь роста таблицы,
        // значит и единственный источник cap-вытеснений.
        // Синхронизируем сразу здесь (а не по gc-тику раз
        // в 60s), иначе короткий прогон теряет хвост.
        if let Some(sink) = &events_tx {
            sink.note_path_evictions(state.path_table.evictions());
        }
        // Pathfinder resume: если state.pending_path ждёт
        // этот destination — поднимаем pub_id из verify()
        // и отправляем отложенный LXMF.
        if let Some(resolve) = state.pending_path.remove(&outcome.destination_hash) {
            if let Some(entry) = state.path_table.get(&outcome.destination_hash) {
                let recipient_pub = entry.public_identity.clone();
                let attempt = resolve.attempt;
                for waiter in resolve.waiters {
                    resume_pending_send(
                        clock,
                        waiter,
                        attempt,
                        outcome.destination_hash,
                        &recipient_pub,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
            }
        }
        // A-S4c2-miss-resume: отложенный
        // EstablishSecureSession ждал path к этому
        // dest — теперь резолвлен, поднимаем Link.
        if state
            .pending_secure_establish
            .remove(&outcome.destination_hash)
            .is_some()
        {
            let started = begin_secure_establish(
                outcome.destination_hash,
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
            // BUG-ESTABLISH-LOST-ON-PULL: правило — в
            // `keeps_request_pending`; здесь важно, что
            // исход больше НЕ отбрасывается.
            if started.keeps_request_pending() {
                state
                    .pending_secure_establish
                    .insert(outcome.destination_hash, tokio::time::Instant::now());
            }
        }
        // MSGR-DELIVERY (SIM-FIND-8): peer снова в
        // сети ⇒ его строки очереди становятся
        // готовыми немедленно, не дожидаясь
        // backoff'а (иначе сообщение лежало бы час
        // после его возвращения через минуту).
        redrive_delivery_queue(
            &state.store,
            outcome.destination_hash,
            clock.unix_ms_i64(),
            delivery_policy,
            events_tx,
        );
        // SIM-FIND-9: peer вернулся (его announce)
        // при in-flight LR — ре-шлём сохранённый LR
        // сразу, не дожидаясь RATCHET_LINK_TTL-
        // fallback'а (≈9.3s лага). Дубль LR безопасен:
        // responder идемпотентен (SIM-FIND-4);
        // min-gap гасит мульти-соседние копии
        // announce-волны.
        {
            let rl_now = tokio::time::Instant::now();
            for prl in state.pending_ratchet_links.values_mut() {
                if prl.peer_dest_hash == outcome.destination_hash
                    && rl_now.duration_since(prl.last_lr_sent) >= LR_ANNOUNCE_RESEND_MIN_GAP
                {
                    transport.broadcast(prl.lr_wire.clone()).await;
                    prl.last_lr_sent = rl_now;
                    // Peer доказал liveness — даём
                    // ре-send'у полное LP-окно.
                    prl.created_at = rl_now;
                    info!(
                        dest = %hex::encode(outcome.destination_hash),
                        link_id = %hex::encode(prl.pending.expected_link_id),
                        "SIM-FIND-9: announce от peer'а — ре-send in-flight LR"
                    );
                }
            }
            // ANNOUNCE-A5: то же самое для LR подтяжки
            // бандла. После слима первый контакт
            // НАЧИНАЕТСЯ с него, и без ре-send'а
            // потерянный LR стоил бы всего окна
            // PQ_BUNDLE_PULL_TTL (30 с) молчания —
            // ровно тот лаг, который SIM-FIND-9 убрал
            // у handshake'а.
            for bp in state.bundle_pulls.values_mut() {
                if bp.peer == outcome.destination_hash
                    && matches!(bp.phase, BundlePullPhase::AwaitingLinkProof(_))
                    && rl_now.duration_since(bp.last_lr_sent) >= LR_ANNOUNCE_RESEND_MIN_GAP
                {
                    transport.broadcast(bp.lr_wire.clone()).await;
                    bp.last_lr_sent = rl_now;
                    bp.created_at = rl_now;
                    info!(
                        dest = %hex::encode(outcome.destination_hash),
                        "A5: announce от peer'а — ре-send LR подтяжки бандла"
                    );
                }
            }
        }
        // SIM-FIND-9: непустая secure-очередь без
        // establishment вообще (in-flight LR истёк
        // TTL-sweep'ом до возврата peer'а) — новый
        // establish, очередь дренится flush-тиком.
        {
            // MSGR-DELIVERY (SIM-FIND-8): очередь
            // теперь бывает и durable — строки
            // пережили и уход пира, и наш рестарт.
            // Без этого условия повтор упирался бы
            // в мёртвый Link: сессия отвалилась
            // вместе с уходом адресата, а поднять
            // её было некому.
            let has_queue = state
                .pending_secure_send
                .get(&outcome.destination_hash)
                .is_some_and(|q| !q.is_empty())
                || state
                    .store
                    .outbox_has_unacked(outcome.destination_hash)
                    .unwrap_or(false);
            let in_flight = state
                .pending_secure_establish
                .contains_key(&outcome.destination_hash)
                || state
                    .pending_ratchet_links
                    .values()
                    .any(|p| p.peer_dest_hash == outcome.destination_hash);
            if has_queue
                && !in_flight
                && !state
                    .ratchet_registry
                    .is_established(&outcome.destination_hash)
            {
                begin_secure_establish(
                    outcome.destination_hash,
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
        // Propagation delivery (Шаг 4.5 Phase 2b-3):
        // узел-нода при Announce получателя с очередью
        // доставляет отложенное. ack = optimistic
        // delete (PROP-ACK-MVP).
        if config.propagation.enabled && state.path_table.get(&outcome.destination_hash).is_some() {
            // §16.4 D4: the recipient's announce ends any pause its failed
            // upgrades put it in.
            state.delivery_retry.remove(&outcome.destination_hash);
            let in_flight =
                delivery_in_flight_transient_ids(&state.client_legs, &state.resource_links);
            let more = deliver_propagation_queue(
                outcome.destination_hash,
                clock,
                my_lxmf_dest,
                transport,
                in_flight,
                &config.propagation,
                events_tx,
                state,
            )
            .await;
            if more {
                state.delivery_backlog.insert(outcome.destination_hash);
            } else {
                state.delivery_backlog.remove(&outcome.destination_hash);
            }
        }
        // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`:
        // клиент при Announce СВОЕЙ сконфигурированной
        // propagation-ноды сам подтягивает отложенную
        // почту — раньше `sync_propagation` не звал
        // никто (FFI-путь мёртв, из Kotlin не вызван,
        // таймера нет). Триггер = AnnounceReceived, не
        // LinkEstablished из записи 2026-09-04:
        // `begin_propagation_sync` сам поднимает Link
        // и гейтится на `state.path_table`, которую
        // заполняет именно Announce — ждать
        // LinkEstablished для звонка функции, которая
        // САМА его поднимает, было бы циклично
        // (решение автора 2026-09-08, подтверждено
        // после разбора цикличности).
        // Анти-дубль-гейт (не второй Link, пока один
        // уже в процессе) живёт ВНУТРИ
        // `begin_propagation_sync` — единый для этого
        // и для ручного `NodeCommand::SyncPropagation`
        // вызова, а не продублирован здесь.
        // Which announce qualifies: `opens_node_path`
        // at the top of this arm (not every one).
        if opens_node_path {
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
        // `PROP-ACK-MVP`: разбор ДО эмита `AnnounceReceived` ниже — тот
        // забирает `outcome.app_data` по значению, так что после него
        // ссылку на app_data уже не взять (design `PROP-ACK-MVP`
        // говорит "после" по тексту, но `AnnounceOutcome::app_data`
        // не `Copy` — здесь порядок обратный по необходимости, decode
        // работает по общей ссылке на тот же `outcome.app_data`, второго
        // разбора announce не требуется).
        if let Some(pn) = crate::pn_announce::decode(&outcome.app_data) {
            // `PROP-PEER-SYNC-DRIVER`, step 9: the card of a peer is the only
            // thing that tells this node the peer is there — decision F1(б)
            // forbids asking the network for a route to it. So the card
            // clears the backoff (parity `LXMRouter.py:1904-1918`) and
            // carries the flag that says whether the peer is taking mail at
            // all. The list itself is the operator's and does not change here.
            if let Some(peer) = state.peer_table.get_mut(&outcome.destination_hash) {
                peer.note_card(clock.unix_ms_i64().max(0) as u64, pn.enabled);
                tracing::debug!(
                    peer = %hex::encode(outcome.destination_hash),
                    serving = pn.enabled,
                    "PROP-PEER-SYNC: peer card — backoff cleared"
                );
            }
            emit(
                events_tx,
                NodeEvent::PropagationNodeAnnounced {
                    destination_hash: outcome.destination_hash,
                    enabled: pn.enabled,
                    stamp_cost: pn.stamp_cost,
                    name: pn.name,
                },
            );
        }
        // `CHANNEL-S1`: a channel is not a contact, so no `AnnounceReceived`.
        if let Some(pointer) = crate::channel_card::decode_pointer(&outcome.app_data) {
            // `CHANNEL-S7`: a channel that has not paid for its address is
            // neither found nor announced up.
            if !crate::channel_card::card_stamp_valid(
                &outcome.destination_hash,
                &pointer.stamp,
                config.channels.card_stamp_cost,
            ) {
                debug!(
                    channel = %hex::encode(outcome.destination_hash),
                    "CHANNEL-S7: pointer stamp short of the cost — dropped"
                );
                return;
            }
            // `CHANNEL-S4`: kept in the found list; the pointer proves
            // nothing, the card fetched later does.
            if let Err(e) = state.store.channel_discovered_heard(
                &outcome.destination_hash,
                pointer.kind.to_byte(),
                &pointer.card_hash,
                &pointer.name,
                clock.unix_ms_i64(),
            ) {
                warn!(error = %e, "CHANNEL-S4: found channel not recorded");
            }
            emit(
                events_tx,
                NodeEvent::ChannelAnnounced {
                    destination_hash: outcome.destination_hash,
                    kind: pointer.kind,
                    card_hash: pointer.card_hash,
                    name: pointer.name,
                },
            );
            return;
        }
        emit(
            events_tx,
            NodeEvent::AnnounceReceived {
                destination_hash: outcome.destination_hash,
                identity_hash: outcome.identity_hash,
                app_data: outcome.app_data,
            },
        );
    }
}

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`: an announce refused by the per-source limiter is
/// held instead of dropped (see [`crate::announce_hold`]); [`on_held_announce_release`] feeds it
/// back later.
pub(super) fn hold_refused_announce(
    announce: &min_packet::AnnouncePacket,
    from: TransportAddr,
    state: &mut NodeLoopState,
) {
    let outcome = state.held_announces.hold(announce.clone(), from);
    tracing::trace!(?from, ?outcome, "ANNOUNCE-HOLD: limiter-refused announce");
}

/// `held_announce_tick`: releases at most one held announce per
/// [`crate::announce_hold::HELD_ANNOUNCE_RELEASE_INTERVAL`] into the path a limiter-admitted
/// announce takes — relay when the transport mode relays, then [`on_announce`], whose verify
/// decides. The limiter is not asked again: it already refused this announce once, and the
/// release pacing is what bounds the extra verify work.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_held_announce_release<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some((announce, from)) = state.held_announces.release(clock.now()) else {
        return;
    };
    tracing::trace!(
        ?from,
        destination = %hex::encode(announce.destination_hash),
        "ANNOUNCE-HOLD: releasing held announce"
    );
    // `TRANSPORT-BATTERY-AWARE`: same combined gate as the main receive loop
    // (`node::node_loop`) — see its comment for the rationale.
    if crate::power::should_relay(
        config.transport.mode,
        &state.power_state,
        Duration::from_secs(config.power.stale_after_mins * 60),
        clock.now(),
    ) {
        let packet = IncomingPacket::Announce(announce.clone());
        relay_packet(transport, events_tx, from, &packet, clock.now(), state).await;
    }
    on_announce(
        announce,
        from,
        clock,
        config,
        delivery_policy,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await;
}
