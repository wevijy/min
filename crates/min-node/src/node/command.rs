//! Обработка `NodeCommand` — команд, приходящих в узел снаружи.
//!
//! Moved out of `node.rs`. Visibility is widened only for `on_command`, called
//! by `node_loop`'s command arm, and `handle_command`, called from `node.rs`.
//! `dispatch_member_block` stays private: only this module calls it.

use super::*;

/// Starts a secure session with `dest_hash` on behalf of an explicit request
/// (`NodeCommand::EstablishSecureSession`, or a send that must not go out
/// without one). The caller has already checked that no session is Established.
///
/// Path HIT: the ratchet Link is initiated at once. Path MISS: a PathRequest
/// goes out and `pending_secure_establish` remembers the request, resumed on
/// `AnnounceReceived` (A-S4c2-miss-resume). A HIT without a verified identity
/// pulls the PQ bundle first (ANNOUNCE-A4).
async fn request_secure_session<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let started = begin_secure_establish(
        dest_hash,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.path_table,
        &state.client_legs,
        true,
    )
    .await;
    match started {
        SecureEstablishStart::Unknown => {
            broadcast_path_request(dest_hash, transport).await;
            state
                .pending_secure_establish
                .insert(dest_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(dest_hash),
                "A-S4c2-miss-resume: no path — PathRequest broadcast, ждём resolve"
            );
        }
        // ANNOUNCE-A5: a bundle pull started, so the handshake request stays
        // pending (the rule and its cost live in `keeps_request_pending`).
        other => {
            if other.keeps_request_pending() {
                state
                    .pending_secure_establish
                    .insert(dest_hash, tokio::time::Instant::now());
            }
        }
    }
}

/// A `NodeCommand` from `node_loop`'s command arm: handles the commands that need loop-local state
/// or an owned `Store`/`RatchetRegistry`, and passes the rest to [`handle_command`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_command<T: Transport>(
    command: NodeCommand,
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    identity_name: &str,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    pathfinder_cfg: &PathfinderConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LINK-PQ-UPGRADE`: the initiator's entry (§9 boundary). It needs the
    // node's propagation destination and the upgrade engine, which
    // `handle_command` does not see.
    if let NodeCommand::OpenPqLink { dest_hash, leg } = command {
        // The outcome is the events; the boundary below is what reads it.
        let facts =
            super::pq_upgrade::responder_facts(&dest_hash, leg, &state.path_table, &state.store);
        let _ = super::pq_upgrade::open_pq_link(
            dest_hash,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            my_propagation_dest,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // `PROP-PEER-PQ-CHANNEL`: the boundary to a peer, from outside the loop.
    // Intercepted here for the same reason as `OpenPqLink` — it needs this
    // node's `lxmf.propagation` and the upgrade engine.
    if let NodeCommand::SendToPeer { dest_hash, body } = command {
        super::peer_channel::send(
            dest_hash,
            body,
            clock,
            my_lxmf_dest,
            my_propagation_dest,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // FT-net4 bug-2/7 (M3): тоггл живёт как loop-local
    // (мутируется только здесь, читается на receive-path) —
    // перехватываем до dispatch, не протягивая &mut через
    // god-сигнатуру handle_command.
    if let NodeCommand::SetBackgroundDelivery { enabled } = command {
        state.background_delivery = enabled;
        info!(
            enabled,
            "FT-net4: state.background_delivery toggle применён"
        );
        return;
    }
    // MSGR-DELIVERY: тумблер досылки исходящих в фоне
    // (mirror SetBackgroundDelivery — loop-local, читается
    // только delivery-тиком).
    if let NodeCommand::SetBackgroundResend { enabled } = command {
        state.background_resend = enabled;
        info!(
            enabled,
            "MSGR-DELIVERY: state.background_resend toggle применён"
        );
        return;
    }
    // `TRANSPORT-BATTERY-AWARE`: mirror `SetBackgroundDelivery` — loop-local
    // (mutated only here, read only by the relay gate at the receive path
    // and in `recv_announce::on_held_announce_release`).
    if let NodeCommand::SetPowerState {
        charging,
        battery_percent,
        on_wifi,
    } = command
    {
        state.power_state.update(
            crate::power::BatteryReading {
                charging,
                battery_percent,
                on_wifi,
            },
            clock.now(),
        );
        info!(
            charging,
            battery_percent, on_wifi, "TRANSPORT-BATTERY-AWARE: power state pushed"
        );
        return;
    }
    // `PKT-F10d` G1: «забери мою почту». Перехват здесь,
    // а не в `handle_command`, — тому нужны ещё две
    // loop-local вещи (`config.propagation` и карта
    // sync-Link'ов), а его сигнатура и без того god-.
    if let NodeCommand::SyncPropagation = command {
        begin_propagation_sync(
            clock,
            my_lxmf_dest,
            &config.propagation,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // MSGR-DELIVERY: ручной повтор — воскрешаем строку
    // очереди; отправит ближайший delivery-тик тем же
    // путём, что и оригинал (без понижения транспорта).
    if let NodeCommand::ResendOutbox { send_id } = command {
        let now_ms = clock.unix_ms_i64();
        match state.store.outbox_revive_for_resend(&send_id, now_ms) {
            Ok(Some(id)) => {
                info!(outbox_id = id, %send_id,
                                "MSGR-DELIVERY: ручной повтор — строка воскрешена");
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Queued,
                    },
                );
            }
            Ok(None) => {
                // Строки нет либо она уже доставлена —
                // повторять нечего (не ошибка: пользователь
                // мог нажать на устаревшем экране).
                debug!(%send_id,
                                "MSGR-DELIVERY: повтор без подходящей строки");
            }
            Err(e) => warn!(error = %e, %send_id,
                            "MSGR-DELIVERY: повтор не удался"),
        }
        return;
    }
    // MSGR-PROFILE: обновить self-статус → пересобрать
    // state.announce_app_data (mirror SetBackgroundDelivery: loop-local,
    // перехват до god-сигнатуры handle_command). Следующий
    // announce-тик несёт новый статус.
    if let NodeCommand::SetProfileStatus { status } = command {
        state.profile_status = status;
        state.announce_app_data =
            crate::profile::encode(identity_name, &state.profile_status, None);
        info!(
            status_len = state.profile_status.len(),
            "MSGR-PROFILE: self-статус обновлён"
        );
        return;
    }
    // OPT-2-followup: MLS encrypt + CAS-save уходят в
    // spawn_blocking, которому нужны owned Store/RatchetRegistry
    // — недостижимо через &mut в god-сигнатуре handle_command.
    // Перехват до dispatch (mirror SetBackgroundDelivery),
    // владение возвращается из хелпера.
    if let NodeCommand::SendLxmfSecure {
        send_id,
        recipient_hash,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = command
    {
        let (st, reg) = handle_send_secure(
            clock,
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            },
            me,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            // Explicit P1a-путь outbox-строки не заводит
            // ⇒ ни истории, ни повтора (UI на него больше
            // не ходит — шлёт через SendLxmf).
            None,
            None,
            delivery_policy,
            state,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
        return;
    }
    // C1: DekUnlock — drain spool'а после unlock тяжёлый
    // (blocking-IO на каждую строку) ⇒ уносится в spawn_blocking
    // с owned-Store-move (недостижимо через &mut в god-сигнатуре
    // handle_command). Перехват до dispatch (mirror
    // SendLxmfSecure), владение Store возвращается из хелпера.
    if let NodeCommand::DekUnlock { dek } = command {
        state.store = handle_dek_unlock(
            dek,
            Arc::clone(me),
            std::mem::take(&mut state.store),
            events_tx,
        )
        .await;
        return;
    }
    // PQ-BODY-1 P1b: флип дефолта — тело 1-1 (channel_id_hex==None)
    // роутится через secure-MLS (fail-closed, БЕЗ opportunistic-
    // fallback). Channel-посты (channel_id_hex==Some) проваливаются
    // в handle_command → прежний opportunistic путь (отдельный
    // namespace, целы). Перехват здесь — mirror SendLxmfSecure:
    // secure-send нужен owned Store/RatchetRegistry для spawn_blocking
    // encrypt (недостижимо через &mut god-сигнатуры handle_command).
    if let NodeCommand::SendLxmf {
        channel_id_hex: None,
        ..
    } = &command
    {
        let NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            ..
        } = command
        else {
            unreachable!("подтверждено паттерном выше")
        };
        let (st, reg) = handle_send_lxmf_secure_routed(
            clock,
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            },
            me,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            delivery_policy,
            state,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
        return;
    }
    handle_command(
        clock,
        command,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        pathfinder_cfg,
        state,
    )
    .await;
}

/// Диспатч входящей команды от caller'а. Stage-4 Phase 3b: PathTable hit →
/// собираем DataPacket и отправляем; PathTable miss → broadcast PathRequest,
/// заводим/дополняем `PendingResolve` в `pending_path` (Phase 3d: несколько
/// waiter'ов на один dest), ждём AnnounceReceived (resume) или исчерпание
/// retry'ев (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_command<T: Transport>(
    clock: Clock,
    cmd: NodeCommand,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    state: &mut NodeLoopState,
) {
    match cmd {
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            channel_id_hex,
            rel_from_hex,
        } => {
            let now_ms = clock.unix_ms_i64();
            let has_attach = image.is_some() || !files.is_empty();
            // MSGR-CHANNEL C-S1: channel-post — отдельный builder (без attach
            // поддержки в первом slice). Вариант attach+channel = carry.
            // G-S1: rel_from_hex обязателен в паре с channel_id_hex для
            // relay-постов.
            let is_channel_post = channel_id_hex.is_some() && !has_attach;

            // --- HIT: путь известен — отправляем сразу. ---
            if let Some(path_entry) = state.path_table.get(&recipient_hash) {
                let recipient_pub = path_entry.public_identity.clone();
                let timestamp = clock.unix_secs_f64();

                // MSGR-ATTACH/FILE R4b: вложение → build_with_attachments.
                // Малое (≤ SECURE_BODY_LXMF_MAX) едет через proven
                // opportunistic single-packet; большое → честный Failed
                // (Resource-over-Link протокол доказан 2-node e2e,
                // production node_loop-driving = carry R4b-integ; НЕ
                // молча шлём обрезанное). Без вложений — путь не тронут.
                let built = if is_channel_post {
                    // G-S1: rel_from-aware billder если задан.
                    let Some(cid) = channel_id_hex.as_deref() else {
                        tracing::warn!(
                            send_id = %send_id,
                            "is_channel_post set but channel_id_hex is None; dropping send"
                        );
                        return;
                    };
                    if let Some(rf) = rel_from_hex.as_deref() {
                        let lxmf_bytes = min_lxmf::build_channel_post_relayed(
                            me,
                            recipient_hash,
                            timestamp,
                            &content,
                            cid,
                            rf,
                        );
                        let envelope = min_crypto::encrypt(&recipient_pub, &lxmf_bytes);
                        let packet = min_packet::DataPacket::new(
                            recipient_hash,
                            envelope,
                            min_packet::CONTEXT_NONE,
                        );
                        let wire = packet.to_bytes();
                        match min_packet::compute_packet_hash(&wire) {
                            Some(h) => Ok((wire, h)),
                            None => Err(crate::sender::SenderError::ShortBuffer),
                        }
                    } else {
                        crate::sender::build_lxmf_channel_datapacket(
                            me,
                            &recipient_pub,
                            recipient_hash,
                            &content,
                            timestamp,
                            cid,
                        )
                    }
                } else if has_attach {
                    crate::sender::build_lxmf_datapacket_with_attachments(
                        me,
                        &recipient_pub,
                        recipient_hash,
                        &content,
                        timestamp,
                        ttl_secs,
                        reply_quote.as_deref(),
                        image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
                        &files,
                    )
                } else {
                    build_lxmf_datapacket(
                        me,
                        &recipient_pub,
                        recipient_hash,
                        &title,
                        &content,
                        timestamp,
                        ttl_secs,
                        reply_quote.as_deref(),
                    )
                };
                let (wire, packet_hash) = match built {
                    // Малое вложение / обычное сообщение — proven
                    // opportunistic single-packet (downstream нетронут).
                    Ok(t) => t,
                    // R4b-integ: вложение не влезло в opportunistic MDU →
                    // Resource-over-Link (протокол доказан 2-node e2e).
                    // HIT-only, и Link здесь всегда новый. Оба ограничения
                    // 1-1 больше не касаются: MISS переживает вложения
                    // (`PathWaiter` + `resume_pending_send`), а тело 1-1
                    // перехватывает P1b и шлёт Resource поверх УЖЕ поднятого
                    // secure-Link'а. Сюда доходит лишь channel-post с
                    // вложением — комбинация, которую UI не порождает.
                    Err(_) if has_attach => {
                        let lxmf_wire = min_lxmf::build_with_attachments(
                            me,
                            recipient_hash,
                            timestamp,
                            &content,
                            ttl_secs,
                            reply_quote.as_deref(),
                            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
                            &files,
                        );
                        // MAX_EFFICIENT_SIZE checkpoint ДО handshake: иначе
                        // ResourceSender::new упал бы internal'ом не на
                        // красивой границе (advisor-флаг).
                        if lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
                            warn!(
                                len = lxmf_wire.len(),
                                "attachment exceeds Resource MAX_EFFICIENT_SIZE"
                            );
                            emit(
                                events_tx,
                                NodeEvent::SendReceipt {
                                    send_id,
                                    status: SendStatus::Failed {
                                        reason: "attachment exceeds Resource \
                                             MAX_EFFICIENT_SIZE (1 MiB-1)"
                                            .to_string(),
                                    },
                                },
                            );
                            return;
                        }
                        // PROD-STORE-TX: атомарный insert исходящего + всех
                        // производных (ttl/reply/ts/вложение) одним INSERT'ом
                        // вместо insert+4 сеттера (краш между = частичная строка).
                        let f0 = files.first();
                        let outbox_id = match state.store.outbox_insert_full(
                            min_store::outbox::OutboxInsertFull {
                                send_id: &send_id,
                                dest_hash: recipient_hash,
                                payload: &lxmf_wire,
                                payload_kind: min_store::outbox::PayloadKind::RawLxmf,
                                title: if title.is_empty() {
                                    None
                                } else {
                                    Some(&title[..])
                                },
                                content: &content,
                                now_ms,
                                expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                                reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                                lxmf_timestamp_f64: Some(timestamp),
                                image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                                image_type: image.as_ref().map(|(t, _)| t.as_str()),
                                file_name: f0.map(|(n, _)| n.as_bytes()),
                                file_bytes: f0.map(|(_, b)| b.as_slice()),
                            },
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                warn!(error = %e, send_id = %send_id,
                                    "outbox_insert (resource) failed");
                                emit(
                                    events_tx,
                                    NodeEvent::SendReceipt {
                                        send_id,
                                        status: SendStatus::Failed {
                                            reason: format!("store: {e}"),
                                        },
                                    },
                                );
                                return;
                            }
                        };
                        // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
                        emit(
                            events_tx,
                            NodeEvent::OutboxLxmfTimestampSet {
                                send_id: send_id.clone(),
                                ts_f64: timestamp,
                            },
                        );
                        match state.store.outbox_promote_to_in_flight(outbox_id) {
                            Ok(_) => {}
                            Err(e) => warn!(error = %e, outbox_id,
                                "promote_to_in_flight failed (resource)"),
                        }
                        let built_lr = crate::link_initiator::build_direct_link_request(
                            recipient_hash,
                            recipient_pub.to_bytes(),
                        );
                        let expected_link_id = built_lr.pending.expected_link_id;
                        transport.broadcast(built_lr.lr.to_bytes()).await;
                        state.pending_links.insert(
                            expected_link_id,
                            PendingResourceLink {
                                pending: built_lr.pending,
                                lxmf_wire,
                                send_id: send_id.clone(),
                                outbox_id,
                                created_at: tokio::time::Instant::now(),
                                lp_wait: crate::link_budget::link_proof_wait(
                                    RESOURCE_LINK_TTL_BASE,
                                    crate::link_budget::hops_to(
                                        &recipient_hash,
                                        Some(&state.path_table),
                                        Some(&state.store),
                                    ),
                                ),
                                // Link к самому адресату, не к ноде: отказ в
                                // заливке на нём смысла не имеет.
                                to_propagation_node: false,
                                identify_on_up: false,
                            },
                        );
                        info!(
                            send_id = %send_id,
                            dest = %hex::encode(recipient_hash),
                            link_id = %hex::encode(expected_link_id),
                            "R4b-integ: large attachment → direct-Link initiated"
                        );
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Sending,
                            },
                        );
                        return;
                    }
                    Err(e) => {
                        warn!(error = %e, has_attach, "lxmf datapacket build failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("build: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };

                // PROD-STORE-TX: атомарный insert исходящего + производных
                // (ttl/reply/ts/вложение) одним INSERT вместо insert+4 сеттера.
                let f0 = files.first();
                let outbox_id = match state.store.outbox_insert_full(
                    min_store::outbox::OutboxInsertFull {
                        send_id: &send_id,
                        dest_hash: recipient_hash,
                        payload: &wire,
                        payload_kind: min_store::outbox::PayloadKind::DataPacket,
                        title: if title.is_empty() {
                            None
                        } else {
                            Some(&title[..])
                        },
                        content: &content,
                        now_ms,
                        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                        lxmf_timestamp_f64: Some(timestamp),
                        image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                        image_type: image.as_ref().map(|(t, _)| t.as_str()),
                        file_name: f0.map(|(n, _)| n.as_bytes()),
                        file_bytes: f0.map(|(_, b)| b.as_slice()),
                    },
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id, "outbox_insert_with_send_id failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("store: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };
                // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
                emit(
                    events_tx,
                    NodeEvent::OutboxLxmfTimestampSet {
                        send_id: send_id.clone(),
                        ts_f64: timestamp,
                    },
                );

                match state.store.outbox_promote_to_in_flight(outbox_id) {
                    Ok(true) => {}
                    Ok(false) => warn!(
                        outbox_id,
                        "promote_to_in_flight: row was not in pending after insert"
                    ),
                    Err(e) => warn!(error = %e, outbox_id, "promote_to_in_flight failed"),
                }

                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: send_id.clone(),
                        status: SendStatus::Queued,
                    },
                );

                send_lxmf_now(
                    send_id,
                    outbox_id,
                    recipient_hash,
                    wire,
                    packet_hash,
                    &mut state.store,
                    transport,
                    events_tx,
                    now_ms,
                )
                .await;
                return;
            }

            // R4b-integ-MISS: вложения переживают MISS → resume. PathWaiter
            // несёт image/files; pathfinder резолвит path → resume строит
            // build_lxmf_datapacket_with_attachments и веткой по размеру:
            // малое → opportunistic single-packet; большое → direct-Link
            // initiator + Resource-over-Link (зеркало HIT-large-attach).
            // --- MISS: path неизвестен — поднимаем pathfinder state machine. ---
            // PROD-STORE-TX: атомарный insert (payload пуст — реальный wire
            // соберётся на resume; ts тоже ставится позже на path-resolve, поэтому
            // lxmf_timestamp_f64=None). Вложение персистим уже на MISS-insert
            // (sender-баббл с картинкой переживёт рестарт во время path-ожидания).
            let f0 = files.first();
            let outbox_id =
                match state
                    .store
                    .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                        send_id: &send_id,
                        dest_hash: recipient_hash,
                        payload: &[],
                        payload_kind: min_store::outbox::PayloadKind::Empty,
                        title: if title.is_empty() {
                            None
                        } else {
                            Some(&title[..])
                        },
                        content: &content,
                        now_ms,
                        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                        lxmf_timestamp_f64: None,
                        image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                        image_type: image.as_ref().map(|(t, _)| t.as_str()),
                        file_name: f0.map(|(n, _)| n.as_bytes()),
                        file_bytes: f0.map(|(_, b)| b.as_slice()),
                    }) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id,
                        "outbox_insert_with_send_id (empty payload) failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("store: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: send_id.clone(),
                    status: SendStatus::Queued,
                },
            );

            let waiter = PathWaiter {
                send_id: send_id.clone(),
                outbox_id,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            };
            match state.pending_path.entry(recipient_hash) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    // Уже есть in-flight path-резолюция на этот dest —
                    // присоединяемся waiter'ом. НЕ ре-broadcast'им PR и НЕ
                    // трогаем attempt/phase: общий retry-clock дорешает путь.
                    e.get_mut().waiters.push(waiter);
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    broadcast_path_request(recipient_hash, transport).await;
                    let deadline = tokio::time::Instant::now()
                        + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                    e.insert(PendingResolve {
                        waiters: vec![waiter],
                        attempt: 0,
                        phase: PathPhase::AwaitingResponse { deadline },
                    });
                }
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Resolving,
                },
            );
        }
        NodeCommand::SendEdit {
            send_id,
            recipient_hash,
            target_ts_f64,
            new_content,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                Some(new_content),
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::SendDelete {
            send_id,
            recipient_hash,
            target_ts_f64,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                None,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::DekLock => {
            // SEC-9: APPLOCK lock — обнулить DEK в живом Store, чтобы
            // reactive путь не писал plaintext на диск (Err(Locked) → drop).
            state.store.lock();
            info!("SEC-9: Store locked — DEK обнулён, новые seal/open будут отклонены");
        }
        NodeCommand::DekUnlock { .. } => {
            // C1: перехватывается в node_loop до dispatch (owned-Store-move в
            // spawn_blocking для тяжёлого spool-drain'а — недостижимо через
            // &mut в god-сигнатуре handle_command). Сюда не доходит; арм только
            // для exhaustiveness (mirror SetBackgroundDelivery/SetProfileStatus).
            debug_assert!(false, "DekUnlock должен перехватываться в node_loop");
        }
        NodeCommand::SetBackgroundDelivery { .. } => {
            // FT-net4 bug-2/7 (M3): перехватывается в node_loop до dispatch
            // (мутирует loop-local). Сюда не доходит; арм только для
            // exhaustiveness. debug_assert ловит регресс в тестах, release
            // — тихий no-op (узел переживает).
            debug_assert!(
                false,
                "SetBackgroundDelivery должен перехватываться в node_loop"
            );
        }
        NodeCommand::SetBackgroundResend { .. } => {
            // MSGR-DELIVERY: тоже перехватывается в node_loop (mirror
            // SetBackgroundDelivery) — арм только для exhaustiveness.
            debug_assert!(
                false,
                "SetBackgroundResend должен перехватываться в node_loop"
            );
        }
        NodeCommand::SetPowerState { .. } => {
            // `TRANSPORT-BATTERY-AWARE`: also intercepted in node_loop
            // (mirror SetBackgroundDelivery) — arm exists only for
            // exhaustiveness.
            debug_assert!(false, "SetPowerState должен перехватываться в node_loop");
        }
        NodeCommand::ResendOutbox { .. } => {
            // MSGR-DELIVERY: перехватывается в node_loop (нужен owned Store).
            debug_assert!(false, "ResendOutbox должен перехватываться в node_loop");
        }
        NodeCommand::SetProfileStatus { .. } => {
            // MSGR-PROFILE: перехватывается в node_loop до dispatch (мутирует
            // loop-local profile_status/announce_app_data). Сюда не доходит;
            // арм только для exhaustiveness (mirror SetBackgroundDelivery).
            debug_assert!(false, "SetProfileStatus должен перехватываться в node_loop");
        }
        NodeCommand::ForgetContact { peer_hash } => {
            // Contact-delete S2: атомарный hard-wipe per-peer state'а
            // (Store + state.path_table + state.ratchet_registry). Поэтапно, не
            // транзакционно через все три (Store-tx гарантирует свою
            // атомарность; in-memory state наследует Store-итог);
            // partial failure (Locked Store) → in-memory cleanup всё
            // равно делаем, чтобы peer не «воскрес» через path-hit.
            let store_stats = match state.store.forget_contact(&peer_hash) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!(
                        peer = %hex::encode(peer_hash),
                        error = %e,
                        "ForgetContact: Store wipe failed (locked?); in-memory cleanup всё равно"
                    );
                    None
                }
            };
            let path_removed = state.path_table.remove(&peer_hash);
            let ratchet_removed = state.ratchet_registry.remove(&peer_hash);
            info!(
                peer = %hex::encode(peer_hash),
                inbox = ?store_stats.map(|s| s.inbox_deleted),
                outbox = ?store_stats.map(|s| s.outbox_deleted),
                known_dest = ?store_stats.map(|s| s.known_dest_deleted),
                path_removed,
                ratchet_removed,
                "Contact-delete S2: ForgetContact complete"
            );
        }
        NodeCommand::ResetRatchet { peer_credential_pk } => {
            // A-S1 S4a: User-инициированный сброс persisted MLS-state после
            // SessionDesyncDetected. Idempotent: нет строки → Ok(false), не
            // ошибка. Locked Store → silent log + drop (UI получит свежий
            // drift event при следующей попытке restore-LR).
            match state.store.mls_state_delete(&peer_credential_pk) {
                Ok(true) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: mls_state удалён (ResetRatchet); UI должен вызвать \
                     EstablishSecureSession для fresh handshake"
                ),
                Ok(false) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: ResetRatchet — нет persisted mls_state, idempotent ok"
                ),
                Err(e) => warn!(
                    cred = %hex::encode(&peer_credential_pk),
                    error = %e,
                    "A-S1 S4a: ResetRatchet failed (Store error)"
                ),
            }
        }
        NodeCommand::EstablishSecureSession { dest_hash } => {
            // A-S4c2: idempotent если уже Established.
            if state.ratchet_registry.is_established(&dest_hash) {
                info!(
                    dest = %hex::encode(dest_hash),
                    "EstablishSecureSession: уже Established, идемпотентный игнор"
                );
                return;
            }
            request_secure_session(dest_hash, me, transport, events_tx, state).await;
        }
        NodeCommand::RequestPqBundle { dest_hash } => {
            // ANNOUNCE-A3b: core-ключи пира нужны и для Link'а (verify LP), и
            // для проверки бандла. Берём из path-table (RAM) либо из
            // `known_destinations` (диск) — вторая ветка важна: после слима
            // (A5) запись о пире вполне может быть core-only и пережившей
            // рестарт. Пир, о котором не известно ничего, — честный отказ, а
            // не PathRequest: подтяжка бандла нужна тому, кого мы уже видели
            // (ленивый триггер по отправке — A4).
            let peer_pub = state
                .path_table
                .get(&dest_hash)
                .map(|e| e.public_identity.clone())
                .or_else(|| {
                    state
                        .store
                        .known_dest_get(dest_hash)
                        .ok()
                        .flatten()
                        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                });
            match peer_pub {
                Some(p) => {
                    // Явная команда «дай мне ключи этого пира» = осознанное
                    // действие пользователя (QR/NFC/«добавить в контакты»,
                    // `meet_over_air` в сценах). Полный комплект, включая
                    // часть Б.
                    let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
                    initiate_bundle_pull(
                        dest_hash,
                        p,
                        PqBundleWant::Verify,
                        noted,
                        transport,
                        &mut state.bundle_pulls,
                        events_tx,
                    )
                    .await
                }
                None => {
                    warn!(
                        dest = %hex::encode(dest_hash),
                        "A3b: RequestPqBundle для неизвестного пира — core-ключей нет"
                    );
                    emit(
                        events_tx,
                        NodeEvent::PqBundleFailed {
                            dest_hash,
                            reason: "peer identity unknown".to_string(),
                        },
                    );
                }
            }
        }
        NodeCommand::InitiatePqLink {
            dest_hash,
            responder_pub64,
            responder_mldsa_pub,
        } => {
            // S6-A4c: построить PQ-LR (X25519+ML-KEM-1024), нарезать на
            // framed-фрагменты под random hs_id, broadcast'нуть. Responder
            // реассемблит → respond_pq_link → шлёт LP-фрагменты обратно;
            // на их reassembly initiator finish'ит сессию (см. recv-arm).
            let hs_id: [u8; 16] = {
                use rand::RngCore;
                let mut h = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut h);
                h
            };
            let init = state.pq_link_state.initiate(
                dest_hash,
                responder_pub64,
                responder_mldsa_pub,
                hs_id,
                clock.now(),
            );
            for f in init.framed_fragments {
                transport.broadcast(f).await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(init.expected_link_id),
                "S6-A4c: PQ-Link initiated (suite 0x02, fragmented)"
            );
        }
        NodeCommand::ResolveContact { dest_hash } => {
            // FT-1: bootstrap identity-обмена при QR-add. (1) self-announce —
            // peer узнаёт наш pub-key (verify на входящем); (2) PathRequest —
            // мы узнаём path/identity peer'а (он ответит self-announce'ом через
            // own-dest PathRequest-handler). HIT уже есть → PathRequest не нужен
            // (path известен), но self-announce всё равно полезен, чтобы peer
            // нас выучил, если он ещё нет. Light-weight: НЕ поднимает Link.
            // Self-announce через общий `state.announce_limiter` (инвариант "rate-cap
            // общий", node.rs тик/propagation) — не плодим uncapped announce.
            let now_rc = clock.now();
            let raw = crate::handlers::announce_wire_observed(
                &build_self_announce(me, &state.announce_app_data, my_lxmf_dest),
                "resolve-contact",
            );
            let bytes = raw.len() as u64;
            let n_ann = if state.announce_limiter.can_send(now_rc, bytes) {
                let n = transport.broadcast(raw).await;
                state.announce_limiter.record_sent(now_rc, bytes);
                n
            } else {
                if let Some(sink) = &events_tx {
                    sink.note_announce_tx_capped();
                }
                tracing::debug!("ResolveContact self-announce skipped (announce rate-cap)");
                0
            };
            let had_path = state.path_table.get(&dest_hash).is_some();
            if !had_path {
                broadcast_path_request(dest_hash, transport).await;
            }
            // `BUNDLE-B-LAZY-PULL`: добавление в контакты — то самое осознанное
            // действие, ради которого офлайн пре-ключ и нужен. Отмечаем
            // намерение здесь; часть Б приедет либо сразу (личность уже
            // проверена ⇒ догон), либо прицепом к первой подтяжке бандла.
            // Кнопки «подтянуть ключ» в UI нет намеренно: смысл действия —
            // «это мой собеседник», а не «скачай 5003 байта».
            let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
            if let Some((bound_pub, noted)) =
                plan_prekey_top_up(dest_hash, &state.store, &state.path_table, noted)
            {
                initiate_bundle_pull(
                    dest_hash,
                    bound_pub,
                    PqBundleWant::Prekey,
                    noted,
                    transport,
                    &mut state.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                announce_receivers = n_ann,
                had_path,
                "ResolveContact: self-announce + (MISS) PathRequest broadcast + prekey intent"
            );
        }
        NodeCommand::SendLxmfSecure { .. } => {
            // OPT-2-followup: перехватывается в node_loop до dispatch
            // (handle_send_secure — spawn_blocking требует owned Store/
            // RatchetRegistry, недостижимо через &mut этой сигнатуры).
            // Сюда не доходит; арм только для exhaustiveness. debug_assert
            // ловит регресс в тестах, release — тихий no-op.
            debug_assert!(false, "SendLxmfSecure должен перехватываться в node_loop");
        }
        NodeCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        } => {
            // MSGR-READ: empty-content LXMF read-receipt. HIT-only (нет
            // path ⇒ silent drop; volatile cursor устаревает быстрее
            // propagation-доставки). НЕ инсёртим в outbox (meta-сообщение,
            // statusless — UI не видит) и НЕ ждём PROOF.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReadReceipt: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_read_receipt(me, peer_hash, now_f64, read_to_f64);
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
                read_to_f64,
                "SendReadReceipt: sent opportunistic",
            );
        }
        NodeCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        } => {
            // MSGR-REACT: (1) local-echo — применить к нашему state.store ДО
            // wire-отправки, UI обновляется мгновенно (advisor #2: REACT
            // отличается от READ-receipt'а — реактор видит свою реакцию
            // немедленно, не ждёт delivery-loop). (2) HIT-only opportunistic
            // wire-send (нет path ⇒ silent drop; в propagation не сваливаем —
            // реакция волатильна).
            //
            // Lookup-порядок для local-echo: inbox первым (более частый
            // сценарий — реагируем на peer'ово сообщение), outbox fallback
            // (self-react на собственное). Симметричен apply_incoming_reaction.
            let now = clock.unix_ms_i64();
            let mut applied = 0u64;
            match state.store.inbox_set_reaction(
                peer_hash,
                target_ts_f64,
                min_store::ReactionSide::Mine,
                &emoji,
                now,
            ) {
                Ok(n) if n > 0 => applied = n,
                Ok(_) => {
                    // Fallback: self-react на свой outbox.
                    match state.store.outbox_set_reaction(
                        peer_hash,
                        target_ts_f64,
                        min_store::ReactionSide::Mine,
                        &emoji,
                        now,
                    ) {
                        Ok(n) => applied = n,
                        Err(e) => {
                            warn!(error = %e, "outbox_set_reaction local-echo failed");
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "inbox_set_reaction local-echo failed");
                }
            }
            emit(
                events_tx,
                NodeEvent::ReactionApplied {
                    peer_hash,
                    target_ts_f64,
                    emoji: emoji.clone(),
                    side: min_store::ReactionSide::Mine,
                    count: applied,
                },
            );

            // Wire-отправка (HIT-only).
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReaction: no path — silent drop (local-echo OK)",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_reaction(me, peer_hash, now_f64, target_ts_f64, &emoji);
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
                target_ts_f64,
                "SendReaction: sent opportunistic",
            );
        }
        NodeCommand::SendTyping { peer_hash } => {
            // MSGR-TYPING: meta-LXMF опт-индикатор. Send-side debounce ≥5s
            // делается на UI-стороне; здесь HIT-only opportunistic — typing
            // волатильный, в propagation не сваливаем. НЕ инсёртим в outbox.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendTyping: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_typing(me, peer_hash, now_f64);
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
                "SendTyping: sent opportunistic",
            );
        }
        NodeCommand::SendAvatar { peer_hash, avatar } => {
            // MSGR-PROFILE (единица 16): микро-аватар — meta-LXMF, HIT-only
            // opportunistic (mirror SendScreenPolicy). Перебор потолка
            // отсекаем ЗДЕСЬ и громко: пакет без байт доехал бы к пиру
            // «пустым аватаром», и он бы не понял, что фото не влезло.
            if avatar.len() > min_lxmf::MAX_AVATAR_BYTES || avatar.is_empty() {
                tracing::warn!(
                    peer = %hex::encode(peer_hash),
                    len = avatar.len(),
                    cap = min_lxmf::MAX_AVATAR_BYTES,
                    "SendAvatar: аватар вне потолка — не отправлен",
                );
                return;
            }
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendAvatar: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_avatar(me, peer_hash, now_f64, &avatar);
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
                len = avatar.len(),
                "SendAvatar: sent opportunistic",
            );
        }
        NodeCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
            no_forward,
        } => {
            // SCRSEC-2 A: meta-LXMF с текущей политикой A. HIT-only
            // opportunistic (volatile sync); path-miss → silent drop.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenPolicy: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_screen_policy(me, peer_hash, now_f64, no_screenshot, no_forward);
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
                no_screenshot,
                "SendScreenPolicy: sent opportunistic",
            );
        }
        NodeCommand::SendScreenshotTaken { peer_hash } => {
            // SCRSEC-2 уведомление: meta-LXMF «я сделал скриншот». HIT-only
            // opportunistic (mirror SendTyping); path-miss → silent drop.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenshotTaken: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_screenshot_taken(me, peer_hash, now_f64);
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
                "SendScreenshotTaken: sent opportunistic",
            );
        }
        NodeCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        } => {
            // GROUP-leave-wire S2: HIT-only opportunistic; Android уже
            // выполнил roster_delete локально, здесь только wire-нотификация
            // owner'а. Path-miss → silent drop (volatile membership-sync).
            let Some(path_entry) = state.path_table.get(&owner_hash) else {
                tracing::debug!(
                    owner = %hex::encode(owner_hash),
                    roster = %roster_id_hex,
                    "SendRosterLeave: no path — silent drop",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let timestamp = clock.unix_secs_f64();
            match crate::sender::build_lxmf_roster_leave_datapacket(
                me,
                &recipient_pub,
                owner_hash,
                timestamp,
                &roster_id_hex,
            ) {
                Ok((wire, _)) => {
                    transport.broadcast(wire).await;
                    tracing::debug!(
                        owner = %hex::encode(owner_hash),
                        roster = %roster_id_hex,
                        "SendRosterLeave: sent opportunistic",
                    );
                }
                Err(e) => warn!(error = ?e, "SendRosterLeave builder failed"),
            }
        }
        NodeCommand::SendRosterJoin {
            roster_id_hex,
            invite_sig,
        } => {
            // `ONBOARD-3`: вступивший по ссылке просит владельца завести его
            // членом. `roster_accept` уже записал roster локально, здесь
            // только wire.
            let Ok(sig) = <[u8; min_lxmf::ROSTER_JOIN_SIG_LEN]>::try_from(invite_sig.as_slice())
            else {
                warn!(
                    len = invite_sig.len(),
                    "SendRosterJoin: подпись не той длины — drop",
                );
                return;
            };
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(roster = %roster_id_hex, "SendRosterJoin: невалидный roster_id");
                return;
            };
            // Ключ владельца берём из СВОЕЙ строки roster'а, а не из
            // `state.path_table`: он приехал вместе со ссылкой. Гейт по пути отнял
            // бы единственный шанс вступить у того, кто ссылку только что
            // отсканировал, — `broadcast` внутри `send_opportunistic` пути не
            // требует, он нужен был лишь ради чужого публичного ключа (то же
            // рассуждение у fan-out'а `SendRosterRemove` ниже).
            let owner_identity = match state.store.roster_get(&roster_id) {
                Ok(Some(row)) => row.owner_identity,
                Ok(None) => {
                    warn!(roster = %roster_id_hex, "SendRosterJoin: roster не найден локально");
                    return;
                }
                Err(e) => {
                    warn!(error = %e, "SendRosterJoin: roster_get failed");
                    return;
                }
            };
            let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&owner_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "SendRosterJoin: owner_identity невалидна");
                    return;
                }
            };
            let owner_hash =
                match min_identity::Destination::single_input(&owner_pub, "lxmf", &["delivery"]) {
                    Ok(d) => d.hash,
                    Err(e) => {
                        warn!(error = %e, "SendRosterJoin: dest владельца не строится");
                        return;
                    }
                };
            let timestamp = clock.unix_secs_f64();
            let signed =
                min_lxmf::build_roster_join(me, owner_hash, timestamp, &roster_id_hex, &sig);
            // `send_opportunistic`, а не свой `identity_encrypt`: только он
            // держит fail-closed ANNOUNCE-A5 и придержит просьбу до
            // `PqBundleBound`, если бандл владельца ещё не подтянут
            // (`ROSTER-REMOVE-A5-UNBOUND` — тот же класс).
            let sent = send_opportunistic(
                transport,
                me,
                owner_hash,
                &owner_pub,
                &signed,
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
                owner = %hex::encode(owner_hash),
                roster = %roster_id_hex,
                outcome = ?sent,
                "SendRosterJoin: join-request отправлен",
            );
        }
        NodeCommand::SendRosterInvite {
            send_id,
            target_dest_hash,
            roster_id_hex,
        } => {
            // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes a signed
            // invite straight to a known contact instead of an out-of-band QR or
            // link. Our own store is not touched: membership appears only through
            // the `SendRosterJoin` round-trip once the target accepts, the same
            // path a self-served join by link takes (`ONBOARD-3`).
            //
            // Every refusal is reported as a `Failed` receipt under `send_id`:
            // the FFI call returns before this arm runs, so a log line alone
            // would be a silent drop for the user.
            let fail = |reason: String| {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: send_id.clone(),
                        status: SendStatus::Failed { reason },
                    },
                );
            };
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(roster = %roster_id_hex, "SendRosterInvite: invalid roster_id");
                fail(format!("invalid roster id: {roster_id_hex}"));
                return;
            };
            let row = match state.store.roster_get(&roster_id) {
                Ok(Some(row)) => row,
                Ok(None) => {
                    warn!(roster = %roster_id_hex, "SendRosterInvite: roster not found locally");
                    fail(format!("roster not found: {roster_id_hex}"));
                    return;
                }
                Err(e) => {
                    warn!(error = %e, "SendRosterInvite: roster_get failed");
                    fail(format!("store: {e}"));
                    return;
                }
            };
            // Owner-only v1: the invite carries the owner's signature over the
            // roster, so nobody else can mint one. The gate lives here and not
            // only in the UI, because this command is the whole FFI surface.
            if row.my_role != min_store::roster::RosterRole::Owner {
                warn!(roster = %roster_id_hex, "SendRosterInvite: caller is not the roster owner");
                fail(ROSTER_INVITE_NOT_OWNER.into());
                return;
            }
            // PQ-BODY-1: the invite rides only inside an established secure-MLS
            // session, never the opportunistic X25519-only envelope. Without a
            // session we start one through the same funnel as the explicit
            // `EstablishSecureSession` command and let the user retry; this
            // arm keeps no queue of its own.
            if !state.ratchet_registry.is_established(&target_dest_hash) {
                request_secure_session(target_dest_hash, me, transport, events_tx, state).await;
                fail(ROSTER_INVITE_NO_SECURE_SESSION.into());
                return;
            }
            // SIM-FIND-8: a dead Link must be detected before `encrypt_app`,
            // which advances the ratchet; a generation spent on a frame that
            // never leaves would desynchronise the peers.
            let link_alive = state
                .ratchet_registry
                .established_link_id(&target_dest_hash)
                .is_some_and(|lid| state.link_registry.derived_key(&lid).is_some());
            if !link_alive {
                fail(ROSTER_INVITE_LINK_DOWN.into());
                return;
            }
            let invite_blob = match min_store::roster_invite::sign_invite(
                me,
                &row.name,
                row.policy,
                row.created_at_ms,
            ) {
                Ok(b) => b,
                Err(e) => {
                    warn!(error = ?e, "SendRosterInvite: sign_invite failed");
                    fail(format!("sign invite: {e:?}"));
                    return;
                }
            };
            let lxmf_wire = min_lxmf::build_roster_invite(
                me,
                target_dest_hash,
                clock.unix_secs_f64(),
                &invite_blob,
            );
            debug!(
                target = %hex::encode(target_dest_hash),
                roster = %roster_id_hex,
                len = lxmf_wire.len(),
                "SendRosterInvite: invite handed to the secure Link",
            );
            let (store, registry) = transmit_secure_lxmf(
                clock,
                send_id,
                target_dest_hash,
                lxmf_wire,
                false,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                None,
                state,
            )
            .await;
            state.store = store;
            state.ratchet_registry = registry;
        }
        NodeCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        } => {
            // GROUP-remove-wire: owner уже снял члена локально
            // (`RosterViewScreen.kt` зовёт `rosterRemoveMember` до этой
            // команды), здесь — только wire. Нотификаций ДВЕ, и они
            // независимы:
            //   (1) исключённому — его UI закроет roster (RosterRemovedSelf);
            //   (2) fan-out остальным членам — иначе исключённый остаётся в
            //       ИХ копии roster'а до полного re-share
            //       (`ROSTER-REMOVE-NO-FANOUT`). До этой правки ветку
            //       `RosterMemberRemoved` приёмника не порождал никто.
            //
            // Обе идут через `send_opportunistic`, а не через собственный
            // `identity_encrypt`: только он держит fail-closed ANNOUNCE-A5.
            // Пир, известный лишь по слим-визитке (core-only, PQ-бандл ещё не
            // подтянут), НЕ адресуем физически — `min_crypto::encrypt` солит
            // HKDF хешем core-ключей, получатель солит своим настоящим, и
            // AEAD-тег не сходится. Свой шифр здесь клал в эфир заведомо
            // неоткрываемый пакет: замер на свежеподнятом узле дал
            // `is_pq_bound = false`, и нотификация исключённому не доезжала
            // ВООБЩЕ (`ROSTER-REMOVE-A5-UNBOUND`). `send_opportunistic`
            // вместо этого придержит её и повторит по `PqBundleBound`.
            let timestamp = clock.unix_secs_f64();

            // (1) Исключённого в roster'е уже нет ⇒ его публичный ключ берём
            //     из state.path_table (HIT-only, как и было). Path-miss = пропуск,
            //     а НЕ выход из обработчика: недоступность исключённого не
            //     должна лишать нотификации остальных.
            match state.path_table.get(&member_hash) {
                Some(path_entry) => {
                    let recipient_pub = path_entry.public_identity.clone();
                    let signed = min_lxmf::build_roster_remove(
                        me,
                        member_hash,
                        timestamp,
                        &roster_id_hex,
                        &member_identity_hex,
                    );
                    let sent = send_opportunistic(
                        transport,
                        me,
                        member_hash,
                        &recipient_pub,
                        &signed,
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
                        member = %hex::encode(member_hash),
                        roster = %roster_id_hex,
                        outcome = ?sent,
                        "SendRosterRemove: нотификация исключённому",
                    );
                }
                None => tracing::debug!(
                    member = %hex::encode(member_hash),
                    roster = %roster_id_hex,
                    "SendRosterRemove: no path to removed member — skip (fan-out продолжается)",
                ),
            }

            // (2) Fan-out остальным членам. Ключи берём из roster'а, а не из
            //     state.path_table: адресат нам известен по членству, и гейт по
            //     path'у здесь ничего не даёт — `broadcast` не требует пути,
            //     он нужен был только ради чужого публичного ключа. Зеркалит
            //     owner-relay канальных постов (`relay_channel_post`), тот
            //     тоже фанится по stored identity без path-гейта.
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(
                    roster = %roster_id_hex,
                    "SendRosterRemove: невалидный roster_id — fan-out пропущен",
                );
                return;
            };
            let members = match state.store.roster_list_members(&roster_id) {
                Ok(m) => m,
                Err(e) => {
                    warn!(
                        error = %e,
                        "SendRosterRemove: roster_list_members failed — fan-out пропущен",
                    );
                    return;
                }
            };
            let me_identity = me.public().to_bytes();
            // Исключённый в списке уже отсутствует при штатном порядке; сверка
            // по core-64 страхует от caller'а, который дёрнул wire ДО
            // локального снятия, — иначе он получил бы пакет дважды.
            let removed_core = parse_member_identity_hex(&member_identity_hex);
            for member in members {
                if member.member_identity.get(..64) == Some(&me_identity[..]) {
                    continue;
                }
                if let Some(removed) = removed_core {
                    if member.member_identity.get(..64) == Some(&removed[..]) {
                        continue;
                    }
                }
                // S8c: member_identity = hybrid (2016B) ⇒ BOUND identity ⇒
                // dest = binding-адрес, на котором член реально слушает.
                let member_pub = match min_identity::PublicIdentity::from_hybrid_bytes(
                    &member.member_identity,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: member identity invalid");
                        continue;
                    }
                };
                let dest = match min_identity::Destination::single_input(
                    &member_pub,
                    "lxmf",
                    &["delivery"],
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: dest build failed");
                        continue;
                    }
                };
                let signed = min_lxmf::build_roster_remove(
                    me,
                    dest.hash,
                    timestamp,
                    &roster_id_hex,
                    &member_identity_hex,
                );
                let sent = send_opportunistic(
                    transport,
                    me,
                    dest.hash,
                    &member_pub,
                    &signed,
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
                    peer = %hex::encode(dest.hash),
                    roster = %roster_id_hex,
                    outcome = ?sent,
                    "SendRosterRemove: fan-out члену roster'а",
                );
            }
        }
        NodeCommand::CreateGroup {
            name,
            initial_members,
        } => {
            // GROUP-FS F4: создаём MLS-группу + emit GroupCreated + шлём
            // kp_req к каждому initial_member opportunistic HIT-only (mirror
            // SendTyping). Pending-invite TTL (1h) регистрируется внутри
            // state.group_registry.create_group; tick-prune эмитит
            // GroupMemberInviteFailed на TTL expire.
            let _ = name; // F4-scope: name пока не персистится на wire-уровне
            let now_ms = clock.unix_ms_i64();
            let group_id = match state.group_registry.create_group(
                me,
                &initial_members,
                &mut state.store,
                now_ms,
            ) {
                Ok(gid) => gid,
                Err(e) => {
                    warn!(error = ?e, "CreateGroup: registry.create_group failed");
                    return;
                }
            };
            // Save-before-emit: persist уже сделан внутри create_group.
            // owner на этот момент видит себя как единственного member'а;
            // приглашённые добавятся через GroupCreated-after-Welcome flow.
            // `F4-PREJOIN`: сама группа персистится внутри, а вот
            // pending-invites на её initial_members — нет; без них рестарт до
            // прихода kp_resp'ов оставил бы группу без единого приглашённого.
            state.group_registry.persist_prejoin(me, &mut state.store);
            emit(
                events_tx,
                NodeEvent::GroupCreated {
                    group_id: group_id.clone(),
                    members: vec![my_lxmf_dest_hash(me)],
                    // Owner-path всегда fresh — create_group эмит новую entry.
                    previous_membership: false,
                },
            );
            // Opportunistic kp_req к каждому initial member.
            let now_f64 = clock.unix_secs_f64();
            for peer_hash in &initial_members {
                let Some(path_entry) = state.path_table.get(peer_hash) else {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "CreateGroup kp_req: no path — silent drop (pending TTL handles retry)",
                    );
                    continue;
                };
                let recipient_pub = path_entry.public_identity.clone();
                let signed_lxmf = min_lxmf::build_kp_request(me, *peer_hash, now_f64);
                send_opportunistic(
                    transport,
                    me,
                    *peer_hash,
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
                    "CreateGroup: kp_req sent opportunistic",
                );
            }
        }
        NodeCommand::SendGroupMessage {
            send_id,
            group_id,
            plaintext,
        } => {
            // GROUP-FS F5: MLS encrypt → fan-out HIT-only к known members.
            // Encrypt ОДИН раз (общий group key MLS); тот же ciphertext
            // едет каждому. Per-member ack (read-receipt aggregation) — F6.
            //
            // `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: a post written with
            // the transport off already has its history row
            // (`group_inbox_insert_pending`), and the startup drain hands it
            // here under that row's `send_id`. `true` below means the row
            // exists, so the outgoing insert at the end of this arm is skipped.
            // Taken off before the early returns: a post that fails here stays
            // in history as written, not as waiting forever. On a store error
            // the insert still happens — a duplicate row beats a lost one.
            let already_in_history = state
                .store
                .group_inbox_clear_pending(&group_id, &send_id)
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, %send_id, "group_inbox_clear_pending failed");
                    false
                });
            let Some(session) = state.group_registry.session_mut(&group_id) else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!("group {} unknown", hex::encode(&group_id)),
                        },
                    },
                );
                return;
            };
            let ciphertext = match session.encrypt(&plaintext) {
                Ok(ct) => ct,
                Err(e) => {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: format!("MLS encrypt: {e}"),
                            },
                        },
                    );
                    return;
                }
            };
            // GROUP-WIRE-NO-SIZE-GATE: `encode_payload` при превышении cap'а
            // МОЛЧА не выписывает поле `min:mls_app_msg` и отдаёт валидный
            // пустой meta-LXMF (`min-lxmf/src/lib.rs`, фильтр `app_msg`).
            // Получатель такой пакет игнорирует, а отправитель до этой правки
            // получал `Delivered`. Гарантированная потеря с враньём в UI ⇒
            // честный `Failed` ДО отправки и до записи в историю.
            if (ciphertext.len() as u64) > min_lxmf::MAX_GROUP_MSG_BYTES {
                warn!(
                    group = %hex::encode(&group_id),
                    ciphertext_len = ciphertext.len(),
                    cap = min_lxmf::MAX_GROUP_MSG_BYTES,
                    "GROUP-WIRE-NO-SIZE-GATE: групповое сообщение за cap'ом \
                     min:mls_app_msg — поле было бы вырезано молча, отправка отменена"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!(
                                "group message too large: {} B ciphertext > {} B cap",
                                ciphertext.len(),
                                min_lxmf::MAX_GROUP_MSG_BYTES
                            ),
                        },
                    },
                );
                return;
            }
            let recipients = session.other_members_credentials();
            if recipients.is_empty() {
                // Owner до Welcome: только мы в группе. Encrypt прошёл,
                // но fan-out некуда — UX-честный Failed.
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "no known members yet (pending invites)".into(),
                        },
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            // Resolve member-credential (32B Ed25519 sign-pub из MLS) →
            // (lxmf_dest_hash, full_public_identity). credential НЕ
            // содержит X25519 enc-half, поэтому восстановить
            // PublicIdentity напрямую невозможно — берём из state.path_table
            // entries, где полная identity сохранена с announce'а
            // (mirror F4 source_resolved паттерн node.rs:200-205).
            let mut wire_sent: usize = 0;
            // ANNOUNCE-A5: сколько получателей ждут своего PQ-бандла. Их копии
            // придержаны и уедут на `PqBundleBound` — это «в очереди», а не
            // «доставлено» и не «не дошло».
            let mut held: usize = 0;
            // `QUEUE-1`: а вот эти копии НЕ уедут никогда — очередь придержанных
            // к получателю была полна. Считать их вместе с `held` значило бы
            // сказать пользователю «в очереди» про то, что уже уничтожено.
            let mut dropped: usize = 0;
            for cred in &recipients {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, recipient_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "SendGroupMessage: no path для member (announce ещё не дошёл) — silent drop",
                    );
                    continue;
                };
                let signed_lxmf =
                    min_lxmf::build_mls_app_msg(me, dest_hash, now_f64, &group_id, &ciphertext);
                let outcome = send_opportunistic(
                    transport,
                    me,
                    dest_hash,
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
                match outcome {
                    OpportunisticSend::Sent => wire_sent += 1,
                    OpportunisticSend::Held => held += 1,
                    // `QUEUE-1`: до этой правки попадало в `held` и через него
                    // выставляло `SendStatus::Queued` — то есть выброшенная
                    // копия показывалась пользователю как «в очереди».
                    OpportunisticSend::Dropped => dropped += 1,
                }
                // `GROUP-FANOUT-LOG-SAYS-SENT-WHEN-HELD`: строка стояла ПОСЛЕ
                // `match` и говорила «sent» одинаково для всех трёх исходов —
                // придержанная и выброшенная копии в логе выглядели
                // отправленными. Исход печатается фактический; три исхода
                // заведены именно ради этого различения.
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    ?outcome,
                    "GROUP-FS F5: app_msg fanout",
                );
            }
            let status = if wire_sent > 0 {
                SendStatus::Delivered {
                    kind: ProofKind::Packet,
                }
            } else if held > 0 {
                // A5: ни одна копия не ушла, но и не потеряна — все получатели
                // ждут подтяжки бандла. Сказать `Delivered` было бы враньём в
                // сторону UI, `Failed` — враньём в другую.
                //
                // `QUEUE-1`: `held > 0` проверяется РАНЬШЕ `dropped > 0`
                // намеренно. Если хоть одна копия реально придержана, сообщение
                // ещё поедет, и `Queued` — правда; частичную потерю показывает
                // `warn!` ниже. Ложью `Queued` был только случай, когда
                // придержанных нет вовсе, а `held` был раздут выброшенными.
                SendStatus::Queued
            } else if dropped > 0 {
                // Ни одной придержанной копии — все, кому не ушло, выброшены
                // переполнением. Раньше это давало `Queued`.
                SendStatus::Failed {
                    reason: format!(
                        "held-send queue full for all {dropped} reachable member(s) \
                         — message dropped, no retry exists for group fan-out"
                    ),
                }
            } else {
                SendStatus::Failed {
                    reason: "all members unreachable (no paths)".into(),
                }
            };
            if dropped > 0 {
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    wire_sent,
                    held,
                    dropped,
                    "QUEUE-1: часть копий группового сообщения выброшена переполнением \
                     очереди придержанных"
                );
            }
            // F5-group-history-ffi: persist outgoing — даже если ни одного
            // получателя не дошло (wire_sent == 0), мы это сообщение
            // **отправляли** ⇒ UI должен показать в истории как mine.
            // ts = lxmf-timestamp (sec) × 1000 → ms.
            // Sender = my_lxmf_dest_hash(me) (наш LXMF dest для консистентности;
            // mine=true ⇒ UI рисует справа независимо от sender).
            let send_ts_ms = (now_f64 * 1000.0) as i64;
            if !already_in_history {
                if let Err(e) = state.store.group_inbox_insert(
                    &group_id,
                    my_lxmf_dest_hash(me),
                    true,
                    &plaintext,
                    send_ts_ms,
                ) {
                    tracing::warn!(error = %e, "F5 group_inbox_insert (outgoing) failed");
                }
            }
            emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        }
        NodeCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F6 S2: добавить нового члена в существующую группу.
            // Регистрируем pending-invite (TTL 1h) и шлём kp_req к новому
            // члену opportunistic HIT-only (mirror CreateGroup invite path).
            // На kp_resp `handle_kp_response` сделает add_member → выдаст
            // (welcome к новому, commit к existing_members) — fan-out
            // commit'а живёт в `handle_incoming_group_meta` ниже.
            //
            // GROUP-FS F10 S2: admin-block reject. Если target ∈ blocked
            // в этой группе — отвергаем invite до register_pending_invite
            // + kp_req fan-out (без побочных эффектов на группу).
            if state
                .group_registry
                .is_blocked(&group_id, &member_dest_hash)
            {
                tracing::info!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(&group_id),
                    "GROUP-FS F10 S2: AddGroupMember reject — target is blocked",
                );
                emit(
                    events_tx,
                    NodeEvent::GroupMemberBlockedReject {
                        group_id,
                        member_dest_hash,
                    },
                );
                return;
            }
            let now_ms = clock.unix_ms_i64();
            if let Err(e) = state.group_registry.register_pending_invite(
                me,
                &group_id,
                member_dest_hash,
                now_ms,
            ) {
                warn!(error = ?e, "AddGroupMember: register_pending_invite failed");
                emit(
                    events_tx,
                    NodeEvent::GroupMemberInviteFailed {
                        group_id,
                        member_source_hash: member_dest_hash,
                        reason: format!("{e}"),
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            let Some(path_entry) = state.path_table.get(&member_dest_hash) else {
                tracing::debug!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(group_id),
                    "AddGroupMember kp_req: no path — pending TTL handles retry",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let signed_lxmf = min_lxmf::build_kp_request(me, member_dest_hash, now_f64);
            send_opportunistic(
                transport,
                me,
                member_dest_hash,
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
                peer = %hex::encode(member_dest_hash),
                group = %hex::encode(group_id),
                "AddGroupMember: kp_req sent opportunistic",
            );
        }
        NodeCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F8 S1: удалить члена. Commit fan-out HIT-only к
            // оставшимся (mirror F6 S2 add). Отказ (unknown group / dest_hash /
            // self / цель — владелец) уходит наверх событием: раньше здесь был
            // только `warn!`, и админ жал «удалить», не получая ни изменения,
            // ни объяснения — отказ существовал лишь в логе устройства.
            let outcome = match state.group_registry.remove_member(
                me,
                &group_id,
                member_dest_hash,
                &mut state.store,
            ) {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        member = %hex::encode(member_dest_hash),
                        "RemoveGroupMember failed",
                    );
                    emit(
                        events_tx,
                        NodeEvent::GroupMemberRemoveFailed {
                            group_id,
                            member_dest_hash,
                            reason: e.to_string(),
                        },
                    );
                    return;
                }
            };

            let now_ms = clock.unix_ms_i64();
            let now_f64 = clock.unix_secs_f64();

            // Commit fan-out HIT-only к оставшимся членам. Path-miss =
            // silent drop (S3 retry лечит — outstanding queue ниже).
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 commit fan-out (remove): no path — silent drop (S3 retry)",
                    );
                    continue;
                };
                let signed_lxmf =
                    match min_lxmf::build_mls_commit(me, dest_hash, now_f64, &outcome.commit_bytes)
                    {
                        Ok(w) => w,
                        Err(e) => {
                            crate::node::note_group_meta_refused(
                                events_tx, &group_id, &dest_hash, e,
                            );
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
                    Some(&mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                    )),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    new_epoch = outcome.new_epoch,
                    "F8 commit fan-out (remove): sent opportunistic",
                );
            }

            // S3 retry queue: Commit к оставшимся, target_epoch = new_epoch.
            for cred in &outcome.fanout_targets {
                state.group_registry.record_outstanding(
                    group_id.clone(),
                    cred.clone(),
                    crate::group_session::FanoutKind::Commit(outcome.commit_bytes.clone()),
                    outcome.new_epoch,
                    now_ms,
                );
            }

            // GROUP-FS F9 S3: min:mls_kicked hint удалённому (best-effort
            // HIT-only opportunistic, mirror F8 mls_left fan-out). Receiver
            // mark'ает previous_membership=true + drop'ает local entry.
            // Сам по себе НЕ MLS-Commit; продвижение epoch'и происходит на
            // оставшихся через Commit выше. Удалённый узнаёт о факте через
            // (a) apply_commit (если он получит наш Commit — он его не
            // декриптит после remove) или (b) этот mls_kicked notif.
            let kicked_dest = outcome.removed_dest_hash;
            let kicked_pub = state
                .path_table
                .destinations()
                .find_map(|(d, entry)| (*d == kicked_dest).then(|| entry.public_identity.clone()));
            if let Some(target_pub) = kicked_pub {
                let signed_lxmf = min_lxmf::build_mls_kicked(me, kicked_dest, now_f64, &group_id);
                send_opportunistic(
                    transport,
                    me,
                    kicked_dest,
                    &target_pub,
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
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked hint sent opportunistic",
                );
            } else {
                tracing::debug!(
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked: no path — silent drop (best-effort hint)",
                );
            }

            emit(
                events_tx,
                NodeEvent::GroupMemberRemoved {
                    group_id,
                    member_dest_hash: outcome.removed_dest_hash,
                    new_epoch: outcome.new_epoch,
                },
            );
        }
        NodeCommand::LeaveGroup { group_id } => {
            // GROUP-FS F8 S2: добровольный leave. Snapshot fanout-targets
            // ДО drop'а, broadcast min:mls_left hint, затем drop local +
            // delete row. Failure (unknown group / state.store-error) — silent
            // log + ничего не эмит (idempotent).
            let outcome = match state
                .group_registry
                .leave_group(&group_id, &mut state.store)
            {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "LeaveGroup failed",
                    );
                    return;
                }
            };
            let now_f64 = clock.unix_secs_f64();
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 mls_left fan-out: no path — silent drop (best-effort hint)",
                    );
                    continue;
                };
                let signed_lxmf = min_lxmf::build_mls_left(me, dest_hash, now_f64, &group_id);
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
                    Some(&mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                    )),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    "F8 mls_left hint sent opportunistic",
                );
            }
            emit(events_tx, NodeEvent::GroupLeft { group_id });
        }
        NodeCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-block.
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ true,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-unblock (зеркало).
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ false,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::GenerateInviteToken { group_id } => {
            // GROUP-FS F10 S4: owner генерит 32-байт token + сохраняет в
            // pending-table (TTL=1h, mirror pending_invites). Эмитим
            // InviteTokenGenerated; UI собирает min://invite URL для QR.
            let now_ms = clock.unix_ms_i64();
            match state
                .group_registry
                .generate_invite_token(&group_id, now_ms)
            {
                Ok(token) => {
                    // `F4-PREJOIN`: токен уехал в QR, который уже показан на
                    // экране. Рестарт до скана делал бы этот QR мёртвым.
                    state.group_registry.persist_prejoin(me, &mut state.store);
                    emit(
                        events_tx,
                        NodeEvent::InviteTokenGenerated {
                            group_id,
                            // `GROUP-FABRICATED-IN-OWNERS-NAME`: тот же ключ,
                            // которым этот узел подпишет GroupInfo своих
                            // Welcome'ов (`Identity::from_min_identity` кладёт
                            // `sign_pub_bytes` и в credential, и в signer).
                            inviter_key: me.public().sign_pub_bytes(),
                            token,
                        },
                    )
                }
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "GenerateInviteToken failed (unknown group?)",
                    );
                }
            }
        }
        NodeCommand::AcceptInviteByQr {
            inviter_dest_hash,
            inviter_key,
            group_id,
            token,
        } => {
            // GROUP-FS F10 S4: scanner-side. Отправляем к inviter LXMF
            // с `min:qr_invite=<token>`. Inviter валидирует token →
            // triggers AddGroupMember(self). Welcome придёт обычным
            // kp_req/kp_resp/Welcome flow; UI получит GroupCreated.
            let now_f64 = clock.unix_secs_f64();
            // `GROUP-FABRICATED-IN-OWNERS-NAME`: пин взводится ДО всякой
            // отправки и независимо от того, уедет ли token. Человек уже
            // прочёл ключ с экрана приглашающего — с этого момента любой
            // Welcome обязан сверяться с ним, каким бы путём он ни приехал.
            // Взводить пин только на успешной отправке значило бы: не нашли
            // пути ⇒ сверять нечем ⇒ принимаем от кого угодно.
            state.group_registry.expect_welcome_owner(
                inviter_dest_hash,
                inviter_key,
                group_id,
                clock.unix_ms_i64(),
            );
            // `F4-PREJOIN`: пин обязан пережить рестарт, и это не удобство, а
            // security. `welcome_owner_allowed` пропускает всё, когда карта
            // ПУСТА (нет QR-сессии ⇒ нечего сверять), поэтому потеря карты
            // читается как «ожиданий нет» — то есть fail-OPEN: приехавший после
            // рестарта Welcome перестал бы сверяться с отсканированным inviter'ом.
            state.group_registry.persist_prejoin(me, &mut state.store);
            let Some(path_entry) = state.path_table.get(&inviter_dest_hash) else {
                tracing::debug!(
                    inviter = %hex::encode(inviter_dest_hash),
                    "AcceptInviteByQr: no path to inviter — UI retries when announce arrives",
                );
                return;
            };
            // `GROUP-FABRICATED-IN-OWNERS-NAME`, вторая половина (S-a): слим-
            // визитка PQ-ключа не несёт, поэтому адрес из неё не пересчитать —
            // кто угодно вправе назвать в визитке ЛЮБОЙ адрес и честно
            // подписать её своим ключом (`min-packet/src/announce.rs`).
            // Занявшего слот дальше защищает `pinned_core_key`
            // (`handlers.rs`), и честная визитка Alice после подделки
            // отвергается навсегда. Token, уехавший в такой слот, достался бы
            // подложившему — он вступил бы по нему сам.
            //
            // Ключ из QR читан человеком с экрана, то есть это второе
            // доказательство ошибочности записи, не слабее уже принятого
            // `PqBundleError::AddressMismatch`. Снимаем непроверенный слот на
            // ОБОИХ носителях (`known_dest_forget_unverified` не трогает
            // hybrid-строку — условие стоит в самом SQL) и ждём честную
            // визитку; пин при этом остался взведён, а UI видит то же
            // состояние, что при отсутствии пути.
            if path_entry.public_identity.sign_pub_bytes() != inviter_key {
                // Снятие обоих носителей — одна операция, и связка в ней «и»:
                // вердикт о проверенности выносит хранилище, путь снимается
                // только по нему. Разбор, почему два независимых вызова здесь
                // неверны, — в докблоке `drop_unverified_slot`.
                let (forgotten, path_removed) = crate::handlers::drop_unverified_slot(
                    &state.store,
                    &mut state.path_table,
                    inviter_dest_hash,
                );
                warn!(
                    inviter = %hex::encode(inviter_dest_hash),
                    forgotten,
                    path_removed,
                    "AcceptInviteByQr: the announce holding this address carries another \
                     signing key than the QR — token withheld, unverified slot dropped",
                );
                return;
            }
            let recipient_pub = path_entry.public_identity.clone();
            let signed = min_lxmf::build_qr_invite(me, inviter_dest_hash, now_f64, &token);
            send_opportunistic(
                transport,
                me,
                inviter_dest_hash,
                &recipient_pub,
                &signed,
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
                inviter = %hex::encode(inviter_dest_hash),
                "GROUP-FS F10 S4: qr_invite acceptance sent (S6b owner-pin armed)",
            );
        }
        NodeCommand::AnswerGroupInvite { sender, accept } => {
            // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user answered a
            // question `accept_welcome` filed instead of joining. On "yes" the
            // join runs from the bytes held for this sender and from the
            // singleton identity, whose private init key the question was
            // careful not to spend; on "no" the row and that key are released
            // together. Nothing is sent to the sender either way — he is not
            // told whether the address is even live.
            let now_ms = clock.unix_ms_i64();
            match state.group_registry.answer_group_invite(
                me,
                &sender,
                accept,
                &mut state.store,
                now_ms,
            ) {
                Ok(crate::group_session::InviteAnswer::Joined(out)) => {
                    let joined = crate::node::finish_join(
                        events_tx,
                        &mut state.store,
                        me,
                        &state.path_table,
                        &mut state.group_registry,
                        *out,
                        sender,
                    );
                    // `GROUP-CONTROL-NO-APPLY-ACK`: the ack belongs to the
                    // moment the Welcome is actually applied, and with a
                    // question in between that moment is here, not on
                    // arrival. Without it the inviter keeps retrying a
                    // Welcome we have already used.
                    if let Some((group_id, epoch)) = joined {
                        if let Some(path_entry) = state.path_table.get(&sender) {
                            let recipient_pub = path_entry.public_identity.clone();
                            let signed = min_lxmf::build_group_ack(
                                me,
                                sender,
                                clock.unix_secs_f64(),
                                &group_id,
                                epoch,
                            );
                            send_opportunistic(
                                transport,
                                me,
                                sender,
                                &recipient_pub,
                                &signed,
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
                        }
                        tracing::info!(
                            sender = %hex::encode(sender),
                            group = %hex::encode(&group_id),
                            "unpinned invitation accepted by the user",
                        );
                    }
                }
                Ok(crate::group_session::InviteAnswer::Refused) => {
                    tracing::info!(
                        sender = %hex::encode(sender),
                        "unpinned invitation declined by the user",
                    );
                }
                Ok(crate::group_session::InviteAnswer::Unknown) => {
                    tracing::debug!(
                        sender = %hex::encode(sender),
                        "AnswerGroupInvite: no question waiting — expired or already answered",
                    );
                }
                Err(e) => warn!(error = ?e, "AnswerGroupInvite failed"),
            }
        }
        NodeCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        } => {
            // GROUP-ROLES S4: admin-действие смены роли. actor=self —
            // owner-pin покрывает owner (owner_dest_hash == наш LXMF dest),
            // иначе локальная RoleTable. apply_role_change enforce'ит
            // can()+иерархию+`new_role≤actor` и атомарно персистит blob V4;
            // на reject/unknown-group — silent warn (MVP без RoleChangeFailed).
            let actor_dest = lxmf_dest_hash_of(&me.public());
            let actor_identity = me.public().hash();
            // S6a: единый ts для self-apply и fan-out ⇒ все узлы сходятся к
            // идентичному `(role, ts)` (LWW). Подписывается внутри
            // build_role_change как LXMF-timestamp.
            let now_f64 = clock.unix_secs_f64();
            match state.group_registry.apply_role_change(
                &group_id,
                &actor_dest,
                &actor_identity,
                &target_dest_hash,
                new_role,
                now_f64,
                &mut state.store,
            ) {
                Ok(Some(applied)) => {
                    // Self-view UI feedback сразу (как S3 receive-side).
                    emit(
                        events_tx,
                        NodeEvent::GroupRoleChanged {
                            group_id: group_id.clone(),
                            target_dest_hash,
                            new_role: applied.to_u8(),
                        },
                    );
                    // Fan-out signed min:role_change оставшимся членам
                    // (HIT-only opportunistic, mirror F8 mls_left).
                    // `now_f64` (выше) = тот же ts, что в self-apply.
                    //
                    // `ROLE-CHANGE-FANOUT-NO-RESYNC`: рассылка была
                    // ОДНОРАЗОВОЙ — промах пути забывался молча, и член,
                    // бывший офлайн в момент повышения, не узнавал о нём
                    // никогда. Запись в очередь повторов идёт ДО попытки
                    // отправки и на каждого члена, а не только на промах:
                    // opportunistic-отправка по известному пути теряется тоже,
                    // и различить эти два исхода отправитель не может.
                    let role_byte = applied.to_u8();
                    let now_ms = clock.unix_ms_i64();
                    for cred in state.group_registry.other_members_credentials(&group_id) {
                        state.group_registry.record_outstanding(
                            group_id.clone(),
                            cred.clone(),
                            crate::group_session::FanoutKind::RoleChange {
                                target_dest: target_dest_hash,
                                new_role: role_byte,
                                ts: now_f64,
                            },
                            crate::group_session::ROLE_CHANGE_NEVER_EPOCH_ACKED,
                            now_ms,
                        );
                        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                            state.path_table.destinations().find_map(|(d, entry)| {
                                (entry.public_identity.sign_pub_bytes().as_slice()
                                    == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                            });
                        let Some((dest_hash, member_pub)) = resolved else {
                            tracing::debug!(
                                cred = %hex::encode(&cred),
                                group = %hex::encode(&group_id),
                                "GROUP-ROLES S4: role_change fan-out — no path, \
                                 повтор ждёт в очереди",
                            );
                            continue;
                        };
                        let signed_lxmf = min_lxmf::build_role_change(
                            me,
                            dest_hash,
                            now_f64,
                            &group_id,
                            &target_dest_hash,
                            role_byte,
                        );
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
                            Some(&mut MetaResourcePush::new(
                                &state.ratchet_registry,
                                &state.link_registry,
                                &mut state.resource_links,
                            )),
                        )
                        .await;
                        tracing::debug!(
                            peer = %hex::encode(dest_hash),
                            group = %hex::encode(&group_id),
                            target = %hex::encode(target_dest_hash),
                            new_role = role_byte,
                            "GROUP-ROLES S4: role_change fan-out sent opportunistic",
                        );
                    }
                    // Очередь повторов обязана пережить рестарт: «навсегда» из
                    // записи бэклога живёт ровно столько, сколько узел помнит
                    // о неразосланном (mirror add-member, node.rs).
                    state.group_registry.persist_prejoin(me, &mut state.store);
                    certify_appointed_admin(
                        clock,
                        &group_id,
                        target_dest_hash,
                        new_role,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
                Ok(None) => {
                    tracing::debug!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        "GROUP-ROLES S4: ChangeGroupRole no-op (target уже в этой роли)",
                    );
                    certify_appointed_admin(
                        clock,
                        &group_id,
                        target_dest_hash,
                        new_role,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
                Err(reason) => {
                    warn!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        new_role,
                        reason = ?reason,
                        "GROUP-ROLES S4: ChangeGroupRole rejected (fail-closed)",
                    );
                }
            }
        }
        NodeCommand::ConfirmGroupAdminCert {
            group_id,
            subject_dest_hash,
        } => {
            match state.group_registry.confirm_admin_cert(
                &group_id,
                subject_dest_hash,
                &mut state.store,
            ) {
                Ok(cert) => {
                    send_role_cert(
                        clock,
                        &group_id,
                        subject_dest_hash,
                        &cert,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
                Err(reason) => {
                    warn!(
                        group = %hex::encode(&group_id),
                        subject = %hex::encode(subject_dest_hash),
                        reason = ?reason,
                        "M2: ConfirmGroupAdminCert refused",
                    );
                }
            }
        }
        NodeCommand::RequestGroupRoles { group_id, dests } => {
            // GROUP-ROLES S7: snapshot ролей для UI-гидрации. `role_of`
            // авторитетен (persisted RoleTable, переживает рестарт). Unknown
            // group ⇒ role_of=None для всех ⇒ пустой `members`. `openness_of`
            // даёт invite-policy Member (Open ⇒ можно). Command→event (без
            // oneshot: NodeCommand=Clone). Live-дельты — отдельным GroupRoleChanged.
            let (members, open, my_invite_role) =
                group_roles_snapshot(&state.group_registry, &group_id, &dests);
            emit(
                events_tx,
                NodeEvent::GroupRolesSnapshot {
                    group_id,
                    members,
                    open,
                    my_invite_role,
                },
            );
        }
        NodeCommand::RequestGroupBlocklist { group_id } => {
            // `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: гидрация live-only карты
            // блокировок в UI. Отдаём существующим событием по одному на
            // заблокированного — `inserted = false`, потому что состояние
            // здесь не менялось (обработчик на стороне UI идемпотентен и
            // это поле игнорирует).
            let events = group_blocklist_events(&state.group_registry, &group_id);
            debug!(
                group = %hex::encode(&group_id),
                count = events.len(),
                "GROUP-FS F10 S2: снимок blocklist'а отдан UI",
            );
            for ev in events {
                emit(events_tx, ev);
            }
        }
        // `PKT-F10d` G1: перехватывается в `node_loop` до диспатча (ему нужны
        // loop-local `config.propagation` и карта sync-Link'ов). Сюда команда
        // доходит только если перехват сняли — тогда синк молча перестал бы
        // работать, поэтому здесь не `{}`, а громкая строка.
        NodeCommand::SyncPropagation => {
            warn!("SyncPropagation дошла до handle_command — перехват в node_loop потерян");
        }
        // `LINK-PQ-UPGRADE`: intercepted in `on_command` (it needs the
        // propagation destination and the upgrade engine); reaching here means
        // that intercept was lost.
        NodeCommand::OpenPqLink { .. } => {
            warn!("OpenPqLink reached handle_command — the on_command intercept is lost");
        }
        // `PROP-PEER-PQ-CHANNEL`: intercepted in `on_command` for the same
        // reason; reaching here means that intercept was lost.
        NodeCommand::SendToPeer { .. } => {
            warn!("SendToPeer reached handle_command — the on_command intercept is lost");
        }
    }
}

/// GROUP-ROLES S6c: local admin-block/unblock как
/// signed действие. actor=self (owner-pin / локальная RoleTable);
/// `apply_member_block` enforce'ит `can(actor, Kick, target)`+иерархию и
/// атомарно персистит blob V6 (LWW по подписанному ts). При реальной смене
/// состояния — emit ack-event (`GroupMemberBlocked`/`GroupMemberUnblocked`,
/// `inserted`/`removed`=true) + opportunistic fan-out signed `min:member_block`
/// оставшимся членам (HIT-only, mirror role_change S4). На reject/unknown —
/// silent warn; no-op (уже в этом state / stale-ts) — ack без fan-out.
#[allow(clippy::too_many_arguments)]
async fn dispatch_member_block<T: Transport>(
    clock: Clock,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
    blocked: bool,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let group_registry = &mut state.group_registry;
    let path_table = &state.path_table;
    let store = &mut state.store;
    let blocked_sends = &mut state.blocked_sends;
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
    );
    let actor_dest = lxmf_dest_hash_of(&me.public());
    let actor_identity = me.public().hash();
    // S6c: единый ts для self-apply и fan-out ⇒ узлы сходятся к идентичному
    // `(blocked, ts)` (LWW). Подписывается внутри build_member_block.
    let now_f64 = clock.unix_secs_f64();
    let applied = match group_registry.apply_member_block(
        &group_id,
        &actor_dest,
        &actor_identity,
        &member_dest_hash,
        blocked,
        now_f64,
        store,
    ) {
        Ok(a) => a,
        Err(reason) => {
            warn!(
                group = %hex::encode(&group_id),
                member = %hex::encode(member_dest_hash),
                blocked,
                reason = ?reason,
                "GROUP-ROLES S6c: member_block rejected (fail-closed)",
            );
            return;
        }
    };
    // Реальная смена состояния ⇒ ack с inserted/removed=true + fan-out;
    // no-op (Ok(None)) ⇒ ack с false, без fan-out.
    let changed = applied == Some(blocked);
    emit(
        events_tx,
        if blocked {
            NodeEvent::GroupMemberBlocked {
                group_id: group_id.clone(),
                member_dest_hash,
                inserted: changed,
            }
        } else {
            NodeEvent::GroupMemberUnblocked {
                group_id: group_id.clone(),
                member_dest_hash,
                removed: changed,
            }
        },
    );
    if !changed {
        return;
    }
    // Fan-out signed min:member_block оставшимся членам (HIT-only opportunistic,
    // mirror role_change S4). Path-miss = silent drop: конвергенция по ts лечит
    // расхождение при следующем действии.
    for cred in group_registry.other_members_credentials(&group_id) {
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&cred),
                group = %hex::encode(&group_id),
                "GROUP-ROLES S6c: member_block fan-out — no path, silent drop",
            );
            continue;
        };
        let signed_lxmf = min_lxmf::build_member_block(
            me,
            dest_hash,
            now_f64,
            &group_id,
            &member_dest_hash,
            blocked,
        );
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            blocked_sends,
            events_tx,
            store,
            clock.unix_ms_i64(),
            Some(&mut push),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            target = %hex::encode(member_dest_hash),
            blocked,
            "GROUP-ROLES S6c: member_block fan-out sent opportunistic",
        );
    }
}

/// M2: on the owner's node, an appointment to Admin issues the admin's role
/// certificate and delivers it. The owner's appointment of an admin who
/// already holds the role counts too: it withdraws a pending U2
/// confirmation, and without the certificate that admin would be left
/// neither waiting nor certified. `issue_role_cert` refuses on any node but
/// the owner's and for an admin who still waits for the owner's
/// confirmation; both refusals are expected and only logged.
#[allow(clippy::too_many_arguments)]
async fn certify_appointed_admin<T: Transport>(
    clock: Clock,
    group_id: &[u8],
    subject_dest: [u8; ADDRESS_LEN],
    new_role: u8,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if new_role != crate::roles::Role::Admin.to_u8() {
        return;
    }
    match state.group_registry.issue_role_cert(group_id, subject_dest) {
        Ok(cert) => {
            send_role_cert(
                clock,
                group_id,
                subject_dest,
                &cert,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Err(reason) => {
            tracing::debug!(
                group = %hex::encode(group_id),
                subject = %hex::encode(subject_dest),
                reason = ?reason,
                "M2: no role certificate issued for this appointment",
            );
        }
    }
}

/// M2: deliver a role certificate to its subject over `min:role_cert`.
///
/// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S4 follow-up (a): queued for
/// retry like Welcome/Commit/RoleChange — a missing path or a lost packet no
/// longer leaves the admin uncertified until the owner appoints or confirms
/// him again; `on_group_pending`'s retry tick re-sends it (mirror the other
/// `FanoutKind`s).
#[allow(clippy::too_many_arguments)]
async fn send_role_cert<T: Transport>(
    clock: Clock,
    group_id: &[u8],
    subject_dest: [u8; ADDRESS_LEN],
    cert: &[u8],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // Recorded BEFORE the send attempt, and even when there is no path yet:
    // the retry tick re-resolves the path itself on every tick (mirror
    // Welcome/Commit), so a subject who is offline right now still gets
    // certified once they come back.
    if let Some(target_cred) = state.group_registry.credential_of(group_id, subject_dest) {
        state.group_registry.record_outstanding(
            group_id.to_vec(),
            target_cred,
            crate::group_session::FanoutKind::RoleCert(cert.to_vec()),
            crate::group_session::ROLE_CHANGE_NEVER_EPOCH_ACKED,
            clock.unix_ms_i64(),
        );
    }
    let Some(subject_pub) = state
        .path_table
        .get(&subject_dest)
        .map(|entry| entry.public_identity.clone())
    else {
        tracing::debug!(
            group = %hex::encode(group_id),
            subject = %hex::encode(subject_dest),
            "M2: role_cert not sent now — no path to the subject, queued for retry",
        );
        return;
    };
    let signed_lxmf =
        min_lxmf::build_role_cert(me, subject_dest, clock.unix_secs_f64(), group_id, cert);
    send_opportunistic(
        transport,
        me,
        subject_dest,
        &subject_pub,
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
        group = %hex::encode(group_id),
        subject = %hex::encode(subject_dest),
        "M2: role_cert sent opportunistic",
    );
}

/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: роли членов группы + её
/// openness для UI-гидрации.
///
/// Вынесено из арма по той же причине, что и [`group_blocklist_events`]:
/// `handle_command` из теста не заводится.
fn group_roles_snapshot(
    group_registry: &crate::group_session::GroupRegistry,
    group_id: &[u8],
    dests: &[[u8; ADDRESS_LEN]],
) -> (Vec<([u8; ADDRESS_LEN], u8)>, bool, u8) {
    // `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: объединение присланного
    // списка с тем, что узел знает сам. Прежде фильтр шёл ТОЛЬКО по
    // присланному, то есть ответ был отражением той же уехавшей копии, и
    // потерянный член не возвращался в зеркало никогда. Объединение, а не
    // замена: у вызывающего могут быть адреса, которых узел не знает
    // (не анонсировавшийся член — граница `known_member_dests`), и терять их
    // на гидрации значило бы менять один перекос на другой.
    let mut wanted: Vec<[u8; ADDRESS_LEN]> = dests.to_vec();
    wanted.extend(group_registry.known_member_dests(group_id));
    wanted.sort_unstable();
    wanted.dedup();
    let members: Vec<([u8; ADDRESS_LEN], u8)> = wanted
        .iter()
        .filter_map(|d| group_registry.role_of(group_id, d).map(|r| (*d, r.to_u8())))
        .collect();
    let open = group_registry
        .openness_of(group_id)
        .map(|o| matches!(o, crate::roles::Openness::Open))
        .unwrap_or(false);
    let my_invite_role = group_registry
        .own_invite_role(group_id)
        .map(|r| r.to_u8())
        .unwrap_or(crate::roles::Role::Member.to_u8());
    (members, open, my_invite_role)
}

/// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: события-гидрация для одной группы.
///
/// Вынесено из арма отдельной функцией не ради красоты: `handle_command`
/// имеет god-сигнатуру на два десятка параметров и из теста не заводится,
/// поэтому без выноса зелёная рука могла бы утверждать только «скомпилилось»,
/// а не «путь исполнен».
fn group_blocklist_events(
    group_registry: &crate::group_session::GroupRegistry,
    group_id: &[u8],
) -> Vec<NodeEvent> {
    group_registry
        .blocked_snapshot(group_id)
        .into_iter()
        .map(|member_dest_hash| NodeEvent::GroupMemberBlocked {
            group_id: group_id.to_vec(),
            member_dest_hash,
            // Состояние не менялось — это гидрация, а не новое действие.
            inserted: false,
        })
        .collect()
}

#[cfg(test)]
mod roster_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use crate::roles::Role;
    use min_identity::PrivateIdentity;

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, третье плечо: снимок ролей
    /// обязан быть авторитетным, а не отражением уехавшей копии.
    ///
    /// Сцена: владелец знает трёх членов (себя, Боба, Кэрол), а зеркало в UI
    /// после фона помнит одного себя — ровно то, что делают потери событий на
    /// обеих сторонах. Прежний арм фильтровал по присланному списку, поэтому
    /// на запрос гидрации отвечал теми же одним адресом: пересинхронизоваться
    /// было не у кого.
    #[test]
    fn the_snapshot_is_authoritative_not_a_mirror_of_the_caller() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut reg = GroupRegistry::new();
            let kp = reg
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            alice_reg
                .handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending найден");
        }
        assert_eq!(
            alice_reg.known_member_dests(&gid).len(),
            3,
            "справка об исполнении: узел действительно знает троих",
        );

        // Зеркало UI после фона: помнит только себя.
        let drifted_mirror = [alice_dest];
        let (members, _open, _my_invite_role) =
            group_roles_snapshot(&alice_reg, &gid, &drifted_mirror);
        assert_eq!(
            members.len(),
            3,
            "снимок вернул {} из 3: пересинхронизироваться не у кого",
            members.len(),
        );
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: `my_invite_role` is the
    /// owner for the binding's own node, `Member` for an admin by record
    /// whose certificate has not landed yet (so the UI does not offer an
    /// invite the node will refuse — `InviteCertMissing`), and the certified
    /// role once it has.
    #[test]
    fn my_invite_role_reflects_the_certificate_not_just_the_role_record() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice_dest, 1_000)
            .expect("bob kp_req");
        let add_bob = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("add bob")
            .expect("bob's pending invite");
        bob_reg
            .handle_welcome(&bob, &add_bob.welcome_bytes, None, &mut bob_store)
            .expect("bob join");

        let (_, _, owner_role) = group_roles_snapshot(&alice_reg, &gid, &[]);
        assert_eq!(
            owner_role,
            Role::Owner.to_u8(),
            "the binding's own node reads as Owner regardless of role_table",
        );

        // Alice promotes Bob in both role tables, but his certificate has
        // not arrived yet: the wire would refuse his invite.
        for (reg, store) in [
            (&mut alice_reg, &mut alice_store),
            (&mut bob_reg, &mut bob_store),
        ] {
            reg.apply_role_change(
                &gid,
                &alice_dest,
                &alice_dest,
                &bob_dest,
                Role::Admin.to_u8(),
                2_000.0,
                store,
            )
            .expect("owner promotes bob");
        }
        let (_, _, uncertified) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(
            uncertified,
            Role::Member.to_u8(),
            "an admin by record without his certificate reads as Member here",
        );

        let cert = alice_reg
            .issue_role_cert(&gid, bob_dest)
            .expect("owner certifies bob");
        bob_reg
            .accept_role_cert(&bob, &gid, &cert, &mut bob_store)
            .expect("bob accepts his certificate");
        let (_, _, certified) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(certified, Role::Admin.to_u8());
    }
}

#[cfg(test)]
mod blocklist_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use min_identity::PrivateIdentity;

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`. До правки спросить «кто заблокирован»
    /// было нечем: наружу торчали только предикаты, то есть проверить можно
    /// было лишь догадку. UI, чья карта блокировок live-only и на старте
    /// процесса пуста, после рестарта не показывал «Разблокировать».
    #[test]
    fn the_snapshot_lists_exactly_those_blocked_now() {
        let owner = PrivateIdentity::generate();
        let owner_dest =
            min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let owner_identity = owner.public().hash();
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&owner, &[], &mut store, 1_000)
            .expect("create_group");

        let spammer = [0x71u8; ADDRESS_LEN];
        let forgiven = [0x72u8; ADDRESS_LEN];
        for (target, blocked, ts) in [
            (spammer, true, 10.0),
            (forgiven, true, 11.0),
            (forgiven, false, 12.0),
        ] {
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_identity,
                &target,
                blocked,
                ts,
                &mut store,
            )
            .expect("block/unblock принят");
        }

        let events = group_blocklist_events(&reg, &gid);
        let listed: Vec<[u8; ADDRESS_LEN]> = events
            .iter()
            .map(|ev| match ev {
                NodeEvent::GroupMemberBlocked {
                    member_dest_hash, ..
                } => *member_dest_hash,
                other => panic!("не тот вариант события: {other:?}"),
            })
            .collect();
        assert_eq!(
            listed,
            vec![spammer],
            "снимок обязан нести ровно заблокированных сейчас: снятая \
             блокировка держит запись `(false, ts)` ради LWW-replay, но \
             блокировкой не является",
        );

        assert!(
            group_blocklist_events(&reg, b"no such group").is_empty(),
            "неизвестная группа ⇒ ни одного события",
        );
    }
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`, ОТПРАВЛЯЮЩАЯ половина.
///
/// Приёмная половина (очередь отложенных commit'ов, `a74d711`) научила
/// опоздавшего члена размотать цепочку, КОГДА роль до него доедет. Здесь
/// меряется, доедет ли она вообще: рассылка `min:role_change` была
/// одноразовой, промах пути = silent drop, и после арма у узла не оставалось
/// ничего, чем повторить.
///
/// Сцена — production-арм целиком (`handle_command`), а не выдержка из него:
/// запись, которую надо было завести, живёт именно в арме, и вынесенный
/// хелпер доказывал бы только сам себя.
#[cfg(test)]
mod role_change_fanout_retry_tests {
    use super::*;
    use crate::group_session::{FanoutKind, GroupRegistry, OUTSTANDING_RETRY_MIN_MS};
    use crate::roles::Role;
    use min_identity::PrivateIdentity;
    use min_transport::{Transport, TransportAddr, TransportEvent};

    /// Эфир, в который ничего не уходит: сцена меряет ПАМЯТЬ узла о
    /// неразосланном, а не факт отправки.
    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// Владелец + двое членов в MLS-группе. `path_table` НЕ заполняется —
    /// это и есть промах пути из записи: у обоих адресатов рассылки пути нет.
    struct Scene {
        alice: PrivateIdentity,
        alice_dest: [u8; ADDRESS_LEN],
        bob_dest: [u8; ADDRESS_LEN],
        gid: Vec<u8>,
        reg: GroupRegistry,
        store: min_store::Store,
    }

    fn build_scene() -> Scene {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut joiner = GroupRegistry::new();
            let kp = joiner
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            reg.handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending найден");
        }
        assert_eq!(
            reg.other_members_credentials(&gid).len(),
            2,
            "предусловие сцены: адресатов рассылки ровно двое",
        );

        Scene {
            alice,
            alice_dest,
            bob_dest,
            gid,
            reg,
            store,
        }
    }

    /// Прогнать production-арм `ChangeGroupRole` поверх сцены.
    ///
    /// `handle_command` берёт `state: &mut NodeLoopState` целиком, а `Scene`
    /// живёт по своим двум полям (`store`, `reg`) через весь тест-файл —
    /// поэтому они на время вызова выселяются в `state` через
    /// `mem::replace` (placeholder тут же и заменяется) и возвращаются в
    /// `s` после `.await`. Остальные 34 поля `NodeLoopState` этому арму не
    /// нужны — свежий, ни разу не читаемый после вызова минимум.
    async fn promote_bob_to_admin(s: &mut Scene) {
        let my_lxmf_dest =
            min_identity::Destination::single_input(&s.alice.public(), "lxmf", &["delivery"])
                .unwrap();

        let store = std::mem::replace(
            &mut s.store,
            min_store::Store::open_in_memory().expect("placeholder store"),
        );
        let group_registry = std::mem::take(&mut s.reg);

        let mut state = NodeLoopState {
            path_table: PathTable::new(),
            group_registry,
            store,
            link_registry: crate::link_state::LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(s.alice_dest),
            resource_links: HashMap::new(),
            pending_links: HashMap::new(),
            sync_links: HashMap::new(),
            pending_ratchet_links: HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            pending_path: HashMap::new(),
            pending_path_answers: HashMap::new(),
            relay: RelayState::<TransportAddr>::new(s.alice_dest),
            announce_limiter: AnnounceRateLimiter::new(
                9_600,
                2.0,
                std::time::Duration::from_secs(60),
            ),
            announce_per_source_rl: IncomingPerSourceLimiter::new(),
            announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
            ),
            held_announces: Default::default(),
            path_answer_rl: IncomingPerSourceLimiter::new(),
            resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                usize::MAX,
                u64::MAX,
            ),
            propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            tracked_uploads: HashMap::new(),
            bundle_pulls: HashMap::new(),
            bundle_served: std::collections::HashSet::new(),
            awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
            held_driven_at: tokio::time::Instant::now(),
            blocked_sends: HashMap::new(),
            blocked_since: HashMap::new(),
            delivery_backlog: std::collections::HashSet::new(),
            delivery_retry: std::collections::HashMap::new(),
            pending_secure_establish: HashMap::new(),
            pending_secure_send: HashMap::new(),
            background_delivery: false,
            background_resend: false,
            power_state: crate::power::PowerState::new(
                crate::power::Platform::NoBattery,
                std::time::Instant::now(),
            ),
            profile_status: String::new(),
            announce_app_data: Vec::new(),
            delivery_kick: false,
            node_path_requested: false,
            link_pq: Default::default(),
            peer_channels: Default::default(),
            peer_table: Default::default(),
            peer_rounds: Default::default(),
            peer_origins: Default::default(),
            client_legs: Default::default(),
        };

        handle_command(
            Clock::real(),
            NodeCommand::ChangeGroupRole {
                group_id: s.gid.clone(),
                target_dest_hash: s.bob_dest,
                new_role: Role::Admin.to_u8(),
            },
            &s.alice,
            &my_lxmf_dest,
            &NullTransport,
            &None,
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;

        s.store = state.store;
        s.reg = state.group_registry;
    }

    /// Главная рука. На дефектной редакции `outstanding_count()` = 0: смена
    /// роли, не доехавшая с первого раза, забыта навсегда.
    #[tokio::test]
    async fn a_promotion_that_missed_every_path_is_still_remembered() {
        let mut s = build_scene();
        promote_bob_to_admin(&mut s).await;

        // Справка об исполнении: без неё «0 отложенных» значило бы «арм не
        // дошёл до рассылки», а не «рассылке нечего оставить после себя».
        assert_eq!(
            s.reg.role_of(&s.gid, &s.bob_dest),
            Some(Role::Admin),
            "справка об исполнении: арм дошёл до apply — роль применена локально",
        );

        // M2 (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S4): promoting to Admin
        // also puts the admin's role certificate on the air, and that
        // fan-out is recorded the same way — one more outstanding entry
        // (the cert to Bob) on top of the two RoleChange entries (one per
        // existing member) the scene already covered.
        assert_eq!(
            s.reg.outstanding_count(),
            3,
            "промах пути обязан оставить по записи на каждого из двух членов \
             плюс сертификат нового админа",
        );
    }

    /// Вторая половина лечения: записанное действительно повторяется, и
    /// повтор несёт ИСХОДНЫЙ `ts`. `apply_role_change` — LWW-регистр по
    /// подписанному LXMF-timestamp'у, поэтому повтор со свежим `ts`
    /// затирал бы более позднее решение другого админа.
    #[tokio::test]
    async fn the_repeat_carries_the_original_timestamp_not_a_fresh_one() {
        let mut s = build_scene();
        let ts_before = Clock::real().unix_secs_f64();
        promote_bob_to_admin(&mut s).await;
        let ts_after = Clock::real().unix_secs_f64();

        // Тики отсчитываются от реальных часов: `record_outstanding` кладёт
        // `last_sent_ms` от них же, и синтетический ноль дал бы «повторов нет»
        // по отрицательной дельте, а не по существу.
        let t_after_ms = Clock::real().unix_ms_i64();
        let mut seen: Vec<f64> = Vec::new();
        for tick in 1..=2 {
            let (retries, expired) = s
                .reg
                .tick_outstanding(t_after_ms + tick * OUTSTANDING_RETRY_MIN_MS);
            assert!(expired.is_empty(), "TTL ещё не вышел");
            assert_eq!(
                retries.len(),
                3,
                "справка об исполнении: тик #{tick} действительно вернул повторы",
            );
            for r in retries {
                match r.kind {
                    FanoutKind::RoleChange {
                        target_dest,
                        new_role,
                        ts,
                    } => {
                        assert_eq!(target_dest, s.bob_dest);
                        assert_eq!(new_role, Role::Admin.to_u8());
                        seen.push(ts);
                    }
                    // M2: the cert retry has no per-message `ts` to compare —
                    // the signed bytes are fixed at issuance and just resent
                    // as-is; this test is only about RoleChange's LWW `ts`.
                    FanoutKind::RoleCert(_) => {}
                    other => panic!(
                        "повтор смены роли обязан быть RoleChange или RoleCert, а не {other:?}"
                    ),
                }
            }
        }

        let first = seen[0];
        assert!(
            (ts_before..=ts_after).contains(&first),
            "ts повтора {first} обязан быть тем, что арм подписал в окне \
             [{ts_before}, {ts_after}]",
        );
        assert!(
            seen.iter().all(|t| *t == first),
            "все четыре повтора обязаны нести ОДИН ts: {seen:?}",
        );
    }
}
