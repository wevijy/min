//! Handler for the `LinkProof` packet of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::LinkProof`: verifies the proof against a pending handshake and completes the
/// Link we initiated.
pub(super) async fn on_link_proof<T: Transport>(
    lp: min_packet::LinkProof,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LP-FORGED-DROPS-PENDING-HANDSHAKE`: verify ДО
    // снятия записи. `link_id` считает любой, кто
    // слышал broadcast'нутый LR, поэтому пять
    // `remove`-сайтов ниже сжигали чужой handshake
    // одним пакетом с мусорной подписью.
    if !lp_matches_pending_handshake(
        &lp,
        &state.pending_ratchet_links,
        &state.pending_links,
        &state.pending_delivery_links,
        &state.pending_sync_links,
        &state.bundle_pulls,
        &state.link_pq.pending,
    ) {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_proof_verify_rejected();
        }
        tracing::debug!(?from,
                                    link_id = %hex::encode(lp.link_id),
                                    "LP не сошёлся с pending-записью — игнор, запись сохранена");
    // `LINK-PQ-UPGRADE`: a Link opened to be upgraded; it is in quarantine
    // from its LP (§3.6 I2).
    } else if let Some(pending) = state.link_pq.pending.remove(&lp.link_id) {
        super::pq_upgrade::on_link_proof(pending, &lp, clock, me, transport, events_tx, state)
            .await;
    // A-S4c2: ratchet-Link LP — отдельная map от
    // state.pending_links (post-LP-action разный).
    } else if let Some(prl) = state.pending_ratchet_links.remove(&lp.link_id) {
        match crate::link_initiator::complete_initiated_link(&prl.pending, &lp) {
            Some(dk) => {
                let link_id = prl.pending.expected_link_id;
                let now = clock.now();
                let _ = state.link_registry.insert(link_state::LinkSession {
                    link_id,
                    derived_key: Zeroizing::new(dk),
                    role: link_state::LinkRole::Initiator,
                    target_kind: link_state::LinkTargetKind::Delivery,
                    state: link_state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    verified_identity: None,
                    rtt: None,
                    responder_lp_wire: None,
                    source: None,
                    pq: Default::default(),
                });
                // `PKT-F6b`: RTT меряем от ПОСЛЕДНЕГО
                // ушедшего LR, а не от `created_at`:
                // у ratchet-Link'а есть backoff-
                // ретрансмит (SIM-FIND-6), и от
                // создания записи вышло бы окно
                // ожидания, а не RTT.
                note_and_send_link_rtt(
                    transport,
                    link_id,
                    handshake_rtt_secs(prl.last_lr_sent),
                    state,
                )
                .await;
                // `PKT-F12-mtu-policy`: та же
                // R4b-integ-симметрия, что у
                // responder'а и у PQ-Link'а, — здесь
                // её не было. Пир на том конце
                // secure-Link'а вправе прислать
                // длинное тело Resource'ом, а без
                // контекста его ADV молча падал бы:
                // приёмный арм требует записи в
                // `state.resource_links`.
                state.resource_links.entry(link_id).or_insert_with(|| {
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator)
                });
                emit(
                    events_tx,
                    NodeEvent::LinkEstablished {
                        link_id,
                        role: crate::events::LinkRole::Initiator,
                    },
                );
                if let Some(rp) = &prl.restore {
                    // A-S1 S3c: resume persisted
                    // session bound to this fresh
                    // Link — skip BUNDLE. Обе стороны
                    // достигают Established сразу.
                    match state.ratchet_registry.restore_established(
                        prl.peer_dest_hash,
                        &rp.blob,
                        link_id,
                        crate::events::LinkRole::Initiator,
                        rp.version,
                    ) {
                        Ok(()) => {
                            // PKT-F19: см. Established на
                            // пути инициатора.
                            redrive_after_session_up(
                                &state.store,
                                prl.peer_dest_hash,
                                clock.unix_ms_i64(),
                            );
                            state.delivery_kick = true;
                            emit(
                                events_tx,
                                NodeEvent::SecureSessionEstablished {
                                    dest_hash: prl.peer_dest_hash,
                                    role: crate::events::LinkRole::Initiator,
                                },
                            );
                            info!(
                                dest = %hex::encode(
                                    prl.peer_dest_hash),
                                link_id = %hex::encode(link_id),
                                "A-S1 S3c: Link up → session \
                                 resumed (initiator, no BUNDLE)"
                            );
                        }
                        Err(e) => {
                            warn!(error = %e,
                                                        "ratchet restore_established \
                                                         (initiator) failed");
                            emit(
                                events_tx,
                                NodeEvent::SecureSessionFailed {
                                    dest_hash: prl.peer_dest_hash,
                                    reason: format!("restore_established: {e}"),
                                },
                            );
                        }
                    }
                } else {
                    match state
                        .ratchet_registry
                        .on_link_established_as_initiator(prl.peer_dest_hash, link_id)
                    {
                        Ok(actions) => {
                            for a in actions {
                                if let RatchetAction::SendOnLink {
                                    link_id: lid,
                                    wrapper_flags,
                                    plain,
                                } = a
                                {
                                    // S4: этот путь —
                                    // on_link_established_as_initiator
                                    // ⇒ наша роль = Initiator.
                                    // `RELAY-DOES-NOT-CHECK-MTU` (R):
                                    // BUNDLE_REQUEST не влезает в один
                                    // кадр — send_ratchet_stage сам
                                    // решает сырой/Resource.
                                    send_ratchet_stage(
                                        transport,
                                        &mut state.resource_links,
                                        lid,
                                        min_crypto::LINK_DIR_INITIATOR,
                                        wrapper_flags,
                                        &plain,
                                        &dk,
                                    )
                                    .await;
                                }
                            }
                            info!(
                                dest = %hex::encode(prl.peer_dest_hash),
                                link_id = %hex::encode(link_id),
                                "A-S4c2: Link up → BUNDLE_REQUEST sent"
                            );
                        }
                        Err(e) => {
                            warn!(error = %e,
                                                    "ratchet on_link_established failed");
                            emit(
                                events_tx,
                                NodeEvent::SecureSessionFailed {
                                    dest_hash: prl.peer_dest_hash,
                                    reason: format!("on_link_established: {e}"),
                                },
                            );
                        }
                    }
                }
            }
            None => {
                warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "LP verify failed — ratchet Link rejected");
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash: prl.peer_dest_hash,
                        reason: "Link handshake rejected (LP verify)".into(),
                    },
                );
            }
        }
    } else if let Some(pl) = state.pending_links.remove(&lp.link_id) {
        match crate::link_initiator::complete_initiated_link(&pl.pending, &lp) {
            Some(dk) => {
                let link_id = pl.pending.expected_link_id;
                let now = clock.now();
                // Initiator LinkSession — watchdog/
                // keepalive + handle_incoming_link_data
                // decrypt (keepalive/linkclose).
                let _ = state.link_registry.insert(link_state::LinkSession {
                    link_id,
                    // SEC-4: session key zeroize-on-drop.
                    derived_key: Zeroizing::new(dk),
                    role: link_state::LinkRole::Initiator,
                    target_kind: link_state::LinkTargetKind::Delivery,
                    state: link_state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    verified_identity: None,
                    rtt: None,
                    responder_lp_wire: None,
                    source: None,
                    pq: Default::default(),
                });
                // `PKT-F6b`: у Resource-Link'а
                // LR-ретрансмита нет, поэтому
                // `created_at` (момент постановки
                // записи, он же момент отправки LR)
                // и есть начало handshake'а.
                note_and_send_link_rtt(
                    transport,
                    link_id,
                    handshake_rtt_secs(pl.created_at),
                    state,
                )
                .await;
                emit(
                    events_tx,
                    NodeEvent::LinkEstablished {
                        link_id,
                        role: crate::events::LinkRole::Initiator,
                    },
                );
                // `PKT-F10b`: заливка без PoW разрешена только
                // тому, кого нода знает по имени, — называемся
                // ДО Resource ADV, иначе конверт приедет
                // раньше доказательства и будет отвергнут.
                if pl.identify_on_up {
                    match crate::link_state::build_identify_packet(link_id, &dk, me) {
                        Ok(pkt) => {
                            transport.broadcast(pkt.to_bytes()).await;
                            info!(
                                link_id = %hex::encode(link_id),
                                "PKT-F10b: LINKIDENTIFY отправлен (upload_auth=identify)"
                            );
                        }
                        Err(e) => warn!(error = %e,
                                                    "PKT-F10b: build_identify_packet failed — нода потребует штамп"),
                    }
                }
                // S4: этот узел — initiator данного Link.
                let mut rctx =
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
                // `PKT-F6b`: RTT мы только что измерили
                // сами (строкой выше); без этой строки
                // он дошёл бы до передачи лишь на
                // следующем watchdog-тике.
                rctx.set_rtt(state.link_registry.rtt(&link_id));
                // Collision-retry ≤2 с новым
                // resource_random (advisor R4a-инв.).
                let mut adv: Option<(u8, Vec<u8>)> = None;
                for attempt in 0..3 {
                    match rctx.start_send_tracked(
                        &pl.lxmf_wire,
                        &random4(),
                        &random4(),
                        pl.send_id.clone(),
                        pl.outbox_id,
                    ) {
                        Ok(Some(a)) => {
                            adv = Some(a);
                            break;
                        }
                        // Свежий rctx: `outgoing`
                        // пуст, гейт serialize_outgoing
                        // сюда не проваливается — ветка
                        // для exhaustiveness.
                        Ok(None) => break,
                        Err(e) if attempt < 2 => warn!(
                            error = %e, attempt,
                            "resource start_send collision, retry"
                        ),
                        Err(e) => warn!(
                            error = %e,
                            "resource start_send failed"
                        ),
                    }
                }
                match adv {
                    Some((ctx, payload)) => {
                        state.resource_links.insert(link_id, rctx);
                        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                        // `PKT-F10b-UPLOAD-REJECT-SILENT`:
                        // запоминаем, ЧЬЯ это передача, —
                        // прикладной отказ ноды придёт
                        // уже после того, как привязку
                        // снимет Resource-proof. ТОЛЬКО
                        // для заливки на ноду: на Link'е
                        // к адресату отказывать в заливке
                        // некому, и запись там означала бы
                        // «любой пир может похоронить моё
                        // вложение одним пакетом».
                        if pl.to_propagation_node {
                            state.tracked_uploads.insert(
                                link_id,
                                TrackedUpload {
                                    send_id: pl.send_id.clone(),
                                    outbox_id: pl.outbox_id,
                                    // ADV ещё не ушёл
                                    // строкой ниже —
                                    // байтов у ноды нет.
                                    bytes_delivered: false,
                                },
                            );
                        }
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            send_id = %pl.send_id,
                            link_id = %hex::encode(link_id),
                            "R4b-integ: Link up → Resource ADV sent"
                        );
                    }
                    None => {
                        // PKT-F9: строка очереди
                        // переживает и это.
                        fail_upload_attempt(
                            &state.store,
                            events_tx,
                            pl.outbox_id,
                            pl.send_id,
                            "resource start_send failed",
                            "resource init failed",
                        );
                    }
                }
            }
            None => {
                warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "LP verify failed — Resource-Link rejected");
                // PKT-F9: отвергнутый LP хоронит
                // попытку, но не строку очереди.
                fail_upload_attempt(
                    &state.store,
                    events_tx,
                    pl.outbox_id,
                    pl.send_id,
                    "LP rejected",
                    "Link handshake rejected",
                );
            }
        }
    } else if let Some(dl) = state.pending_delivery_links.remove(&lp.link_id) {
        // P2-A.2: LP получателя на delivery-Link →
        // заливаем хранимый конверт Resource'ом.
        // Delete-on-proof: НЕ удаляем state.store-запись
        // здесь; удалим только по Resource-proof
        // (`delivered_delivery`). LP-fail / start_send-
        // fail → конверт остаётся (ретрай на announce).
        match crate::link_initiator::complete_initiated_link(&dl.pending, &lp) {
            Some(dk) => {
                let link_id = dl.pending.expected_link_id;
                let now = clock.now();
                let _ = state.link_registry.insert(link_state::LinkSession {
                    link_id,
                    derived_key: Zeroizing::new(dk),
                    role: link_state::LinkRole::Initiator,
                    target_kind: link_state::LinkTargetKind::Delivery,
                    state: link_state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    verified_identity: None,
                    rtt: None,
                    responder_lp_wire: None,
                    source: None,
                    pq: Default::default(),
                });
                // `PKT-F6b`: delivery-Link ноды —
                // ретрансмита LR нет, начало
                // handshake'а = `created_at`.
                note_and_send_link_rtt(
                    transport,
                    link_id,
                    handshake_rtt_secs(dl.created_at),
                    state,
                )
                .await;
                emit(
                    events_tx,
                    NodeEvent::LinkEstablished {
                        link_id,
                        role: crate::events::LinkRole::Initiator,
                    },
                );
                let mut rctx =
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
                // `PKT-F6b`: см. выше — RTT в передачу
                // должен попасть в момент её создания,
                // а не тиком позже.
                rctx.set_rtt(state.link_registry.rtt(&link_id));
                let mut adv: Option<(u8, Vec<u8>)> = None;
                for attempt in 0..3 {
                    match rctx.start_send_delivery(
                        &dl.envelope,
                        &random4(),
                        &random4(),
                        dl.transient_id.clone(),
                    ) {
                        Ok(Some(a)) => {
                            adv = Some(a);
                            break;
                        }
                        // Свежий rctx: `outgoing`
                        // пуст, гейт serialize_outgoing
                        // сюда не проваливается — ветка
                        // для exhaustiveness.
                        Ok(None) => break,
                        Err(e) if attempt < 2 => warn!(
                            error = %e, attempt,
                            "P2-A.2: delivery start_send collision, retry"
                        ),
                        Err(e) => warn!(
                            error = %e,
                            "P2-A.2: delivery start_send failed"
                        ),
                    }
                }
                match adv {
                    Some((ctx, payload)) => {
                        state.resource_links.insert(link_id, rctx);
                        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            dest = %hex::encode(dl.dest_hash),
                            tid = %hex::encode(&dl.transient_id),
                            link_id = %hex::encode(link_id),
                            "P2-A.2: delivery Link up → Resource ADV sent (delete-on-proof)"
                        );
                    }
                    None => warn!(
                        tid = %hex::encode(&dl.transient_id),
                        "P2-A.2: delivery resource init failed — envelope retained"
                    ),
                }
            }
            None => warn!(?from,
                                        link_id = %hex::encode(lp.link_id),
                                        "P2-A.2: delivery Link LP verify failed — envelope retained"),
        }
    } else if let Some(sl) = state.pending_sync_links.remove(&lp.link_id) {
        // `PKT-F10d` G1: Link к propagation-ноде под
        // «забери мою почту» поднялся.
        match crate::link_initiator::complete_initiated_link(&sl.pending, &lp) {
            Some(dk) => {
                let link_id = sl.pending.expected_link_id;
                let now = clock.now();
                let _ = state.link_registry.insert(link_state::LinkSession {
                    link_id,
                    derived_key: Zeroizing::new(dk),
                    role: link_state::LinkRole::Initiator,
                    target_kind: link_state::LinkTargetKind::Delivery,
                    state: link_state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    verified_identity: None,
                    rtt: None,
                    responder_lp_wire: None,
                    source: None,
                    pq: Default::default(),
                });
                note_and_send_link_rtt(
                    transport,
                    link_id,
                    handshake_rtt_secs(sl.created_at),
                    state,
                )
                .await;
                emit(
                    events_tx,
                    NodeEvent::LinkEstablished {
                        link_id,
                        role: crate::events::LinkRole::Initiator,
                    },
                );
                // Тела приедут Resource'ом ⇒ контекст
                // нужен ДО запроса (тот же порядок, что
                // у подтяжки PQ-бандла).
                state.resource_links.entry(link_id).or_insert_with(|| {
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator)
                });
                // Назваться ОБЯЗАТЕЛЬНО и до запроса:
                // нода не отдаёт почту тому, чьё
                // владение адресом не доказано, а
                // единственное доказательство —
                // LINKIDENTIFY.
                match crate::link_state::build_identify_packet(link_id, &dk, me) {
                    Ok(pkt) => {
                        transport.broadcast(pkt.to_bytes()).await;
                    }
                    Err(e) => warn!(error = %e,
                                                "PKT-F10d G1: build_identify_packet failed — нода откажет"),
                }
                state.sync_links.insert(
                    link_id,
                    SyncLinkState {
                        my_dest: sl.my_dest,
                        awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
                        awaiting_since: tokio::time::Instant::now(),
                        response_wait: sl.lp_wait,
                        requested: HashSet::new(),
                        list_rounds: 0,
                        more_expected: false,
                        last_request: None,
                        identify_retried: false,
                    },
                );
                let req = crate::propagation_sync::SyncRequest::list(sl.my_dest);
                if send_sync_request(link_id, &req, transport, clock, state).await {
                    info!(
                        link_id = %hex::encode(link_id),
                        "PKT-F10d G1: sync-Link up → запрошен список почты"
                    );
                    emit(
                        events_tx,
                        NodeEvent::PropagationSyncState {
                            status: crate::events::PropagationSyncStatus::Requested,
                        },
                    );
                } else {
                    state.sync_links.remove(&link_id);
                    emit(
                        events_tx,
                        NodeEvent::PropagationSyncState {
                            status: crate::events::PropagationSyncStatus::Failed {
                                reason: "Link исчез до запроса списка".into(),
                            },
                        },
                    );
                }
            }
            None => {
                warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "PKT-F10d G1: sync-Link LP verify failed");
                emit(
                    events_tx,
                    NodeEvent::PropagationSyncState {
                        status: crate::events::PropagationSyncStatus::Failed {
                            reason: "нода отвергла Link (LP verify)".into(),
                        },
                    },
                );
            }
        }
    } else if let Some(pull) = state.bundle_pulls.remove(&lp.link_id) {
        // ANNOUNCE-A3b: Link под подтяжку бандла
        // поднялся → шлём запрос и переходим в
        // ожидание Resource'а с ответом.
        let peer = pull.peer;
        let want = pull.want;
        let created_at = pull.created_at;
        // A5: LR переносим в новую запись — фаза
        // сменилась, но пир тот же, и ре-send на его
        // announce остаётся осмысленным ровно до
        // прихода бандла.
        let lr_wire = pull.lr_wire;
        let last_lr_sent = pull.last_lr_sent;
        // S3: LP — это признак жизни: пир на связи,
        // и тишину отсчитываем заново.
        let last_progress = tokio::time::Instant::now();
        match pull.phase {
            // Дубль LP на уже поднятом Link'е (responder
            // идемпотентен, SIM-FIND-4): запрос уже
            // отправлен — возвращаем запись и ждём ответ.
            // Состояние повтора запроса (S3) переносим
            // как есть: сбросить его значило бы начать
            // backoff заново на каждом дубле LP.
            awaiting @ BundlePullPhase::AwaitingBundle { .. } => {
                state.bundle_pulls.insert(
                    lp.link_id,
                    BundlePull {
                        peer,
                        want,
                        created_at,
                        phase: awaiting,
                        lr_wire,
                        last_lr_sent,
                        last_progress,
                    },
                );
                tracing::debug!(
                    link_id = %hex::encode(lp.link_id),
                    "A3b: duplicate LP, запрос уже в пути"
                );
            }
            BundlePullPhase::AwaitingLinkProof(pending) => {
                match crate::link_initiator::complete_initiated_link(&pending, &lp) {
                    Some(dk) => {
                        let link_id = pending.expected_link_id;
                        let now = clock.now();
                        let _ = state.link_registry.insert(link_state::LinkSession {
                            link_id,
                            derived_key: Zeroizing::new(dk),
                            role: link_state::LinkRole::Initiator,
                            target_kind: link_state::LinkTargetKind::Delivery,
                            state: link_state::LinkState::Active,
                            activated_at: now,
                            last_inbound: now,
                            last_keepalive_sent: None,
                            verified_identity: None,
                            rtt: None,
                            responder_lp_wire: None,
                            source: None,
                            pq: Default::default(),
                        });
                        // `PKT-F6b`: у подтяжки бандла LR
                        // ре-шлётся по announce пира (A5),
                        // поэтому от `created_at` вышло бы
                        // время ожидания, а не RTT.
                        note_and_send_link_rtt(
                            transport,
                            link_id,
                            handshake_rtt_secs(last_lr_sent),
                            state,
                        )
                        .await;
                        emit(
                            events_tx,
                            NodeEvent::LinkEstablished {
                                link_id,
                                role: crate::events::LinkRole::Initiator,
                            },
                        );
                        // Ответ приедет Resource'ом ⇒ контекст
                        // нужен ДО отправки запроса.
                        state.resource_links.entry(link_id).or_insert_with(|| {
                            ResourceLinkContext::new(
                                dk,
                                link_id,
                                crate::events::LinkRole::Initiator,
                            )
                        });
                        // `BUNDLE-B-LAZY-PULL`: какую часть
                        // просит первый запрос, решено при
                        // старте подтяжки. `Prekey` —
                        // догон пре-ключа у пира, чья
                        // личность уже проверена.
                        let payload = seal_split_request(
                            &peer,
                            want,
                            &link_id,
                            crate::events::LinkRole::Initiator,
                            &dk,
                        );
                        let pkt = DataPacket::new_for_link(
                            link_id,
                            payload.clone(),
                            min_packet::CONTEXT_PQ_BUNDLE_REQ,
                        );
                        transport.broadcast(pkt.to_bytes()).await;
                        state.bundle_pulls.insert(
                            link_id,
                            BundlePull {
                                peer,
                                want,
                                created_at,
                                // S3: запрос храним для повтора
                                // (см. `AwaitingBundle`).
                                phase: BundlePullPhase::AwaitingBundle {
                                    req_wire: payload,
                                    last_req_sent: tokio::time::Instant::now(),
                                    attempts: 0,
                                },
                                lr_wire,
                                last_lr_sent,
                                last_progress,
                            },
                        );
                        if let Some(sink) = events_tx.as_ref() {
                            sink.note_pq_bundle_pull_requested();
                        }
                        info!(
                            peer = %hex::encode(peer),
                            link_id = %hex::encode(link_id),
                            "A3b: Link up → PQ-bundle requested"
                        );
                    }
                    None => {
                        warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "A3b: LP verify failed — bundle pull aborted");
                        emit(
                            events_tx,
                            NodeEvent::PqBundleFailed {
                                dest_hash: peer,
                                reason: "LP rejected".to_string(),
                            },
                        );
                    }
                }
            }
        }
    } else {
        tracing::debug!(?from, "LP без state.pending_links match, игнор");
    }
}
