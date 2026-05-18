//! Единый event-loop `node_loop<T: Transport>` для всех транспортов.
//!
//! Заменяет дублированные `run_server` (TCP) и `run_auto` (AutoInterface multicast)
//! в `min-cli`. Новые транспорты (BLE в Шаге 6) добавляют только impl `Transport`.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::{PacketDestinationType, PathRequest};
use min_path::PathTable;
use min_transport::{IncomingPacket, Transport, TransportEvent};
use rand::Rng;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::announce_rate::AnnounceRateLimiter;
use crate::config::{Config, PathfinderConfig, TransportMode, PATH_GC_INTERVAL_SECS};
use crate::events::{NodeCommand, NodeEvent, SendStatus};
use crate::handlers::{
    build_self_announce, handle_incoming_announce, handle_incoming_data,
    handle_incoming_link_data, handle_incoming_link_request, handle_incoming_proof,
    warm_up_path_table,
};
use crate::link_state::{self, LinkRegistry, WATCHDOG_MAX_SLEEP};
use crate::pathfinder::random_tag;
use crate::relay::{
    prepare_relayed_announce, prepare_relayed_data, prepare_relayed_path_request, TagCache,
};
use crate::sender::{build_datapacket_from_raw_lxmf, build_lxmf_datapacket};

/// Один waiter за path-разрешением: исходящий LXMF ждёт, пока разрешится
/// общий destination. Plaintext title/content держим in-memory, payload
/// в outbox пустой до resume через `AnnounceReceived` (Phase 3b plan, Risk #2).
struct PathWaiter {
    send_id: String,
    outbox_id: i64,
    title: Vec<u8>,
    content: Vec<u8>,
    /// MSGR-EPHEMERAL E2: per-message TTL — едет в LXMF wire при resume
    /// (MISS-путь) так же, как в HIT. `None` = не исчезающее.
    ttl_secs: Option<u32>,
    /// MSGR-REPLY R2: цитата-сниппет — едет в wire при resume (MISS)
    /// идентично HIT. `None` = обычное сообщение.
    reply_quote: Option<String>,
}

/// Pending path-разрешение для одного destination. Phase 3d: несколько
/// конкурентных `send_lxmf` на ОДИН неизвестный dest разделяют одну
/// path-резолюцию — единый in-flight PathRequest и общий retry-clock.
/// Присоединение нового waiter'а НЕ ре-broadcast'ит PR и НЕ сбрасывает
/// `attempt`/`phase` (иначе второй send затирал бы первого — баг до 3d).
struct PendingResolve {
    waiters: Vec<PathWaiter>,
    /// Номер текущей попытки (0-индекс). На retry инкрементируется до отправки.
    attempt: u32,
    phase: PathPhase,
}

/// Фаза `PendingResolve`. Каждая фаза несёт момент следующего действия таймера —
/// state-machine не нуждается в отдельных полях `last_sent_at`.
enum PathPhase {
    /// PathRequest отправлен, ждём AnnounceReceived до `deadline`.
    AwaitingResponse { deadline: tokio::time::Instant },
    /// Предыдущий PR истёк, ждём `retry_at` перед следующей попыткой.
    Grace { retry_at: tokio::time::Instant },
}

/// Период wakeup-тика для проверки `pending_path` deadline'ов. Точные
/// deadlines хранятся в `PathPhase` — тик лишь периодически просыпается
/// и зачищает expired-записи. 500ms — компромисс между latency реакции
/// и CPU-overhead'ом холостых wakeup'ов.
const PATH_RETRY_TICK_MS: u64 = 500;

/// MSGR-EPHEMERAL (E1b-node): период sweep'а истёкших сообщений
/// (`Store::purge_expired`). 60s — как `proof_gc` (disappearing —
/// не real-time-критично; сообщение исчезает в пределах минуты после
/// дедлайна). Config-вынос = carry (YAGNI).
const EPHEMERAL_SWEEP_SECS: u64 = 60;

/// MSGR-EPHEMERAL: абсолютный дедлайн из относительного TTL. `None` =
/// не истекает; `Some(s)` = `now_ms + s*1000`. E1b-node-2 = from-send
/// (своя outbox-копия, `now`=created_at). E2 reuse = from-received
/// (inbox-копия получателя, `now`=received_at; mesh-задержка не должна
/// истечь до доставки — research advisor #4). Pure для unit-теста.
pub(crate) fn ttl_deadline(now_ms: i64, ttl_secs: Option<u32>) -> Option<i64> {
    ttl_secs.map(|s| now_ms + (s as i64) * 1000)
}

/// Параметры для одного запуска `node_loop`.
pub struct NodeContext {
    pub identity_name: String,
    pub me: PrivateIdentity,
    pub my_lxmf_dest: Destination,
    /// Propagation-node destination (`lxmf.propagation`), если узел работает
    /// как propagation-нода (`config.propagation.enabled`). `None` = обычный
    /// узел. Шаг 4.5 Phase 2b.
    pub my_propagation_dest: Option<Destination>,
    pub store: min_store::Store,
    /// Деадлайн в секундах (`0` = вечно).
    pub seconds: u64,
    /// Уже загруженный config (caller резолвит путь до конфига).
    pub config: Config,
    /// Опциональный sink для `NodeEvent` (нужно FFI/UI). При переполнении —
    /// `try_send` + warn, без блокировки loop'а.
    pub events_tx: Option<mpsc::Sender<NodeEvent>>,
    /// Опциональный shutdown-сигнал (для FFI `stop()`). CLI обычно полагается
    /// на `seconds`-deadline или Ctrl+C на уровне main.
    pub shutdown: Option<CancellationToken>,
    /// Опциональный канал входящих команд от caller'а (FFI `send_lxmf` и т.п.).
    /// CLI-режим оставляет `None` — арм-ветка в `select!` тогда parking'уется
    /// `std::future::pending`.
    pub commands: Option<mpsc::Receiver<NodeCommand>>,
}

/// Push event в `events_tx`, если он есть. Overflow логируется warn'ом,
/// loop никогда не блокируется.
fn emit(tx: &Option<mpsc::Sender<NodeEvent>>, ev: NodeEvent) {
    let Some(tx) = tx.as_ref() else { return };
    if let Err(e) = tx.try_send(ev) {
        match e {
            mpsc::error::TrySendError::Full(_) => {
                warn!("events_tx overflow — dropping NodeEvent (consumer is slow)");
            }
            mpsc::error::TrySendError::Closed(_) => {
                tracing::trace!("events_tx closed (consumer dropped receiver)");
            }
        }
    }
}

/// Единый event-loop узла: announce-tick, watchdog, GC, relay, dispatch.
///
/// Generic над любым [`Transport`] — TCP, AutoInterface, BLE (Шаг 6).
pub async fn node_loop<T: Transport>(mut transport: T, ctx: NodeContext) -> Result<()> {
    let NodeContext {
        identity_name,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        mut store,
        seconds,
        config,
        events_tx,
        shutdown,
        mut commands,
    } = ctx;

    let self_announce_interval = Duration::from_secs(config.announce.self_interval_secs);
    let path_ttl = Duration::from_secs(config.path.ttl_secs);
    let our_transport_id = me.public().hash();

    let mut path_table = PathTable::new();
    warm_up_path_table(&store, &mut path_table);

    let mut link_registry = LinkRegistry::new();

    let deadline = (seconds > 0)
        .then(|| tokio::time::Instant::now() + Duration::from_secs(seconds));

    let mut announce_tick = tokio::time::interval(self_announce_interval);

    let mut watchdog_tick = tokio::time::interval(WATCHDOG_MAX_SLEEP);

    let mut path_gc_tick =
        tokio::time::interval(Duration::from_secs(PATH_GC_INTERVAL_SECS));
    path_gc_tick.tick().await; // skip immediate tick

    let mut outbox_tick = tokio::time::interval(Duration::from_secs(
        config.outbox.tick_interval_secs.max(1),
    ));
    outbox_tick.tick().await;
    let mut proof_gc_tick = tokio::time::interval(Duration::from_secs(60));
    proof_gc_tick.tick().await;
    let mut ephemeral_tick =
        tokio::time::interval(Duration::from_secs(EPHEMERAL_SWEEP_SECS));
    ephemeral_tick.tick().await; // skip immediate (startup-sweep ниже)

    let mut announce_limiter = AnnounceRateLimiter::new(
        config.announce.capacity_bps,
        config.announce.rate_cap_percent,
        Duration::from_secs(config.announce.window_secs),
    );

    let mut tag_cache = TagCache::new();
    if config.transport.mode != TransportMode::Off {
        info!(mode = ?config.transport.mode, "transport relay enabled — forwarding packets");
    }

    let pathfinder_cfg = config.pathfinder;
    let mut pending_path: HashMap<[u8; 16], PendingResolve> = HashMap::new();
    let mut path_retry_tick =
        tokio::time::interval(Duration::from_millis(PATH_RETRY_TICK_MS));
    path_retry_tick.tick().await; // skip immediate fire

    // Stage-4 Phase 3c: startup replay — поднимаем outbox после рестарта.
    // resurrect_in_flight + list_pending + emit Queued + process_outbox_row
    // на каждой строке. Запускается synchronously до главного `select!` —
    // первый `outbox_tick` подхватит хвост, если > 256 строк.
    replay_outbox_at_startup(&mut store, &transport, &events_tx).await;

    // MSGR-EPHEMERAL (E1b-node): on-open sweep — сообщения, истёкшие пока
    // узел был выключен, удаляются сразу при старте (не висят до первого
    // периодического тика). Зеркалит идиому startup-replay выше.
    match store.purge_expired(min_store::now_ms()) {
        Ok(n) if n > 0 => tracing::debug!(purged = n, "MSGR-EPHEMERAL on-open sweep"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral on-open purge failed"),
    }

    loop {
        let deadline_fut = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };

        let cancel_fut = async {
            match shutdown.as_ref() {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        let cmd_fut = async {
            match commands.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending::<Option<NodeCommand>>().await,
            }
        };

        tokio::select! {
            _ = announce_tick.tick() => {
                let raw = build_self_announce(&me, &identity_name, &my_lxmf_dest).to_bytes();
                let bytes = raw.len() as u64;
                let now = std::time::Instant::now();
                if !announce_limiter.can_send(now, bytes) {
                    tracing::warn!(
                        bytes_in_window = announce_limiter.bytes_in_window(now),
                        "announce rate-cap hit, skipping self-announce"
                    );
                } else {
                    let n = transport.broadcast(raw).await;
                    if n > 0 {
                        announce_limiter.record_sent(now, bytes);
                        tracing::debug!(receivers = n, "self-announce broadcast");
                    } else {
                        tracing::trace!("self-announce: no peers connected");
                    }
                }
                // 2b-3d: propagation-нода также анонсит свой `lxmf.propagation`
                // dest — иначе клиенты не узнают её destination-hash для
                // `node_dest_hex`. Тот же rate-cap (announce_limiter общий).
                if let Some(prop_dest) = &my_propagation_dest {
                    let praw =
                        build_self_announce(&me, &identity_name, prop_dest).to_bytes();
                    let pbytes = praw.len() as u64;
                    let pnow = std::time::Instant::now();
                    if !announce_limiter.can_send(pnow, pbytes) {
                        tracing::warn!(
                            "announce rate-cap hit, skipping propagation self-announce"
                        );
                    } else {
                        let pn = transport.broadcast(praw).await;
                        if pn > 0 {
                            announce_limiter.record_sent(pnow, pbytes);
                            tracing::debug!(
                                receivers = pn,
                                "propagation self-announce broadcast"
                            );
                        }
                    }
                }
            }

            cmd = cmd_fut => {
                if let Some(command) = cmd {
                    handle_command(
                        command,
                        &me,
                        &path_table,
                        &mut store,
                        &transport,
                        &events_tx,
                        &mut pending_path,
                        &pathfinder_cfg,
                    ).await;
                }
            }

            _ = path_retry_tick.tick() => {
                drive_pending_path(
                    &mut pending_path,
                    &pathfinder_cfg,
                    &mut store,
                    &transport,
                    &events_tx,
                    &me,
                    &path_table,
                    &config.propagation,
                ).await;
            }

            _ = watchdog_tick.tick() => {
                let actions = link_registry.tick(std::time::Instant::now());
                for action in actions {
                    match action {
                        link_state::TickAction::SendKeepalive { link_id } => {
                            tracing::warn!(link_id = %hex::encode(link_id),
                                "watchdog requested keepalive on responder side — ignoring");
                        }
                        link_state::TickAction::SendTeardown { link_id, derived_key } => {
                            match link_state::build_linkclose_packet(link_id, &derived_key) {
                                Ok(pkt) => {
                                    info!(link_id = %hex::encode(link_id),
                                        "Link STALE → teardown");
                                    let _ = transport.broadcast(pkt.to_bytes()).await;
                                }
                                Err(e) => {
                                    warn!(error = %e, "build_linkclose_packet failed");
                                }
                            }
                        }
                    }
                }
            }

            _ = path_gc_tick.tick() => {
                let evicted = path_table.gc(std::time::Instant::now(), path_ttl);
                if evicted > 0 {
                    info!(evicted, remaining = path_table.len(),
                        "path-table GC: evicted stale entries");
                }
            }

            _ = outbox_tick.tick() => {
                // Forward-looking: в steady-state startup-replay уже забрал
                // все pending+due строки, и `handle_command` оставляет новые
                // в `in_flight` сразу после broadcast. outbox_tick'у есть
                // что делать только когда какой-то будущий путь (transport
                // failure retry, manual resurrect через UI) положит row
                // обратно в `pending` с просроченным `next_attempt_at_ms`.
                let now_ms = min_store::now_ms();
                match store.outbox_list_pending(now_ms, 64) {
                    Ok(entries) => {
                        for entry in entries {
                            if pending_path.contains_key(&entry.dest_hash) {
                                // BUG-1: строка в активной path-резолюции —
                                // её жизненным циклом владеет drive_pending_path
                                // (resume на Announce / NoPath на исчерпании).
                                // Убийство empty-payload здесь = ложный
                                // Failed{lost-during-resolution}. Skip — startup
                                // replay (pending_path пуст) не затронут.
                                continue;
                            }
                            let send_id = entry.send_id.clone()
                                .unwrap_or_else(generate_replay_send_id);
                            process_outbox_row(
                                entry, send_id, &mut store, &transport, &events_tx,
                            ).await;
                        }
                    }
                    Err(e) => warn!(error = %e, "outbox_list_pending failed on tick"),
                }
            }

            _ = ephemeral_tick.tick() => {
                match store.purge_expired(min_store::now_ms()) {
                    Ok(n) if n > 0 => {
                        tracing::debug!(purged = n, "MSGR-EPHEMERAL sweep")
                    }
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "ephemeral purge failed"),
                }
            }

            _ = proof_gc_tick.tick() => {
                let now = min_store::now_ms();
                match store.proof_gc(now) {
                    Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "proof_gc failed"),
                }
                if config.propagation.enabled {
                    // LXMF MESSAGE_EXPIRY = 30 дней.
                    const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
                    match store.propagation_gc(now, PROP_TTL_MS) {
                        Ok(n) if n > 0 => {
                            tracing::debug!(removed = n, "propagation_queue GC")
                        }
                        Ok(_) => {}
                        Err(e) => warn!(error = %e, "propagation_gc failed"),
                    }
                }
            }

            ev = transport.recv() => {
                let Some(event) = ev else { return Ok(()) };
                match event {
                    TransportEvent::PeerConnected(addr) => {
                        info!(?addr, "peer connected");
                        emit(&events_tx, NodeEvent::PeerConnected { addr });
                    }
                    TransportEvent::PeerDisconnected(addr) => {
                        info!(?addr, "peer disconnected");
                        emit(&events_tx, NodeEvent::PeerDisconnected { addr });
                    }
                    TransportEvent::Packet { from, packet } => {
                        if config.transport.mode != TransportMode::Off {
                            let now = std::time::Instant::now();
                            match &*packet {
                                IncomingPacket::Announce(a) => {
                                    if let Some(r) = prepare_relayed_announce(a, our_transport_id) {
                                        let n = transport
                                            .broadcast_except(from, r.to_bytes())
                                            .await;
                                        tracing::debug!(?from, hops = r.hops, recipients = n,
                                            "relayed Announce");
                                    }
                                }
                                IncomingPacket::Data(d) => {
                                    if let Some(r) = prepare_relayed_data(d, our_transport_id) {
                                        let n = transport
                                            .broadcast_except(from, r.to_bytes())
                                            .await;
                                        tracing::debug!(?from, hops = r.hops, recipients = n,
                                            "relayed Data");
                                    }
                                }
                                IncomingPacket::PathRequest(pr) => {
                                    if tag_cache.try_record(pr.target_hash, pr.tag, now) {
                                        if let Some(r) =
                                            prepare_relayed_path_request(pr, our_transport_id)
                                        {
                                            let n = transport
                                                .broadcast_except(from, r.to_bytes())
                                                .await;
                                            tracing::debug!(
                                                ?from, target = %hex::encode(pr.target_hash),
                                                hops = r.hops, recipients = n,
                                                "relayed PathRequest"
                                            );
                                        }
                                    } else {
                                        tracing::trace!(
                                            ?from, target = %hex::encode(pr.target_hash),
                                            tag = %hex::encode(pr.tag),
                                            "PathRequest duplicate in tag-cache window, drop"
                                        );
                                    }
                                }
                                IncomingPacket::LinkRequest(_)
                                | IncomingPacket::LinkProof(_)
                                | IncomingPacket::Proof(_) => {}
                            }
                        }

                        match *packet {
                            IncomingPacket::Announce(announce) => {
                                tracing::debug!(?from, "announce from peer");
                                if let Some(outcome) = handle_incoming_announce(
                                    &announce, &mut path_table, Some(&store),
                                ) {
                                    // Pathfinder resume: если pending_path ждёт
                                    // этот destination — поднимаем pub_id из verify()
                                    // и отправляем отложенный LXMF.
                                    if let Some(resolve) =
                                        pending_path.remove(&outcome.destination_hash)
                                    {
                                        if let Some(entry) =
                                            path_table.get(&outcome.destination_hash)
                                        {
                                            let recipient_pub = entry.public_identity.clone();
                                            let attempt = resolve.attempt;
                                            for waiter in resolve.waiters {
                                                resume_pending_send(
                                                    waiter,
                                                    attempt,
                                                    outcome.destination_hash,
                                                    &recipient_pub,
                                                    &me,
                                                    &mut store,
                                                    &transport,
                                                    &events_tx,
                                                ).await;
                                            }
                                        }
                                    }
                                    // Propagation delivery (Шаг 4.5 Phase 2b-3):
                                    // узел-нода при Announce получателя с очередью
                                    // доставляет отложенное. ack = optimistic
                                    // delete (PROP-ACK-MVP).
                                    if config.propagation.enabled {
                                        if let Some(entry) =
                                            path_table.get(&outcome.destination_hash)
                                        {
                                            let recipient_pub =
                                                entry.public_identity.clone();
                                            deliver_propagation_queue(
                                                outcome.destination_hash,
                                                &recipient_pub,
                                                &mut store,
                                                &transport,
                                            )
                                            .await;
                                        }
                                    }
                                    emit(&events_tx, NodeEvent::AnnounceReceived {
                                        destination_hash: outcome.destination_hash,
                                        identity_hash: outcome.identity_hash,
                                        app_data: outcome.app_data,
                                    });
                                }
                            }
                            IncomingPacket::Data(data) => {
                                tracing::debug!(?from, "data from peer");
                                if data.destination_type == PacketDestinationType::Link {
                                    handle_incoming_link_data(
                                        &data, &mut link_registry,
                                        Some(&store), min_store::now_ms(),
                                        config.propagation.enforce_stamps,
                                    );
                                } else {
                                    let outcome = handle_incoming_data(
                                        &data, &me, &my_lxmf_dest.hash,
                                        my_propagation_dest.as_ref().map(|d| &d.hash),
                                        &path_table, Some(&store),
                                        config.propagation.enforce_stamps,
                                    );
                                    for p in outcome.proofs {
                                        if let Err(e) = transport.send_to(from, p).await {
                                            tracing::debug!(error = %e, ?from,
                                                "PROOF send_to failed");
                                        }
                                    }
                                    if let Some(lxmf) = outcome.lxmf {
                                        emit(&events_tx, NodeEvent::LxmfReceived {
                                            source_hash: lxmf.source_hash,
                                            timestamp: lxmf.timestamp,
                                            title: lxmf.title,
                                            content: lxmf.content,
                                            verified: lxmf.verified,
                                            reply_quote: lxmf.reply_quote,
                                            image: lxmf.image,
                                            files: lxmf.files,
                                        });
                                    }
                                }
                            }
                            IncomingPacket::LinkRequest(lr) => {
                                info!(?from,
                                    link_id = %hex::encode(min_packet::compute_link_id(&lr)),
                                    "LR received");
                                if let Some(outcome) = handle_incoming_link_request(
                                    &lr, &me, &my_lxmf_dest,
                                    my_propagation_dest.as_ref(),
                                    &transport, from,
                                    &mut link_registry,
                                ).await {
                                    emit(&events_tx, NodeEvent::LinkEstablished {
                                        link_id: outcome.link_id,
                                        role: outcome.role,
                                    });
                                }
                            }
                            IncomingPacket::PathRequest(pr) => {
                                tracing::debug!(
                                    ?from,
                                    target = %hex::encode(pr.target_hash),
                                    tag = %hex::encode(pr.tag),
                                    "PathRequest received (own-handling: relay-only, no response)",
                                );
                            }
                            IncomingPacket::LinkProof(_) => {
                                tracing::debug!(?from, "LP в server-mode не ожидается, игнор");
                            }
                            IncomingPacket::Proof(proof) => {
                                if let Some(outcome) =
                                    handle_incoming_proof(&proof, &store, &path_table)
                                {
                                    if let Some(send_id) = outcome.send_id {
                                        emit(&events_tx, NodeEvent::SendReceipt {
                                            send_id,
                                            status: SendStatus::Delivered { kind: outcome.kind },
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            _ = deadline_fut => {
                info!("node-loop window elapsed");
                return Ok(());
            }

            _ = cancel_fut => {
                info!("node-loop shutdown requested");
                return Ok(());
            }
        }
    }
}

/// Открыть SQLite-store по пути и обернуть ошибку с контекстом.
pub fn open_store(path: &std::path::Path) -> Result<min_store::Store> {
    min_store::Store::open(path, None).with_context(|| format!("open min-store {}", path.display()))
}

/// Диспатч входящей команды от caller'а. Stage-4 Phase 3b: PathTable hit →
/// собираем DataPacket и отправляем; PathTable miss → broadcast PathRequest,
/// заводим/дополняем `PendingResolve` в `pending_path` (Phase 3d: несколько
/// waiter'ов на один dest), ждём AnnounceReceived (resume) или исчерпание
/// retry'ев (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
async fn handle_command<T: Transport>(
    cmd: NodeCommand,
    me: &PrivateIdentity,
    path_table: &PathTable,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
    pending_path: &mut HashMap<[u8; 16], PendingResolve>,
    pathfinder_cfg: &PathfinderConfig,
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
        } => {
            let now_ms = min_store::now_ms();
            let has_attach = image.is_some() || !files.is_empty();

            // --- HIT: путь известен — отправляем сразу. ---
            if let Some(path_entry) = path_table.get(&recipient_hash) {
                let recipient_pub = path_entry.public_identity.clone();
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);

                // MSGR-ATTACH/FILE R4b: вложение → build_with_attachments.
                // Малое (≤ OPPORTUNISTIC_LXMF_MAX) едет через proven
                // opportunistic single-packet; большое → честный Failed
                // (Resource-over-Link протокол доказан 2-node e2e,
                // production node_loop-driving = carry R4b-integ; НЕ
                // молча шлём обрезанное). Без вложений — путь не тронут.
                let built = if has_attach {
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
                        me, &recipient_pub, recipient_hash, &title, &content, timestamp,
                        ttl_secs, reply_quote.as_deref(),
                    )
                };
                let (wire, packet_hash) = match built {
                    Ok(t) => t,
                    Err(e) => {
                        let reason = if has_attach {
                            format!(
                                "attachment exceeds opportunistic MDU — \
                                 Resource-over-Link delivery is R4b-integ \
                                 carry (protocol proven 2-node e2e): {e}"
                            )
                        } else {
                            format!("build: {e}")
                        };
                        warn!(error = %e, has_attach, "lxmf datapacket build failed");
                        emit(events_tx, NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed { reason },
                        });
                        return;
                    }
                };

                let outbox_id = match store.outbox_insert_with_send_id(
                    &send_id,
                    recipient_hash,
                    &wire,
                    if title.is_empty() { None } else { Some(&title[..]) },
                    &content,
                    now_ms,
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id, "outbox_insert_with_send_id failed");
                        emit(events_tx, NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed { reason: format!("store: {e}") },
                        });
                        return;
                    }
                };

                if let Some(exp) = ttl_deadline(now_ms, ttl_secs) {
                    if let Err(e) = store.outbox_set_expires(outbox_id, Some(exp)) {
                        warn!(error = %e, outbox_id, "ephemeral set_expires failed");
                    }
                }

                match store.outbox_promote_to_in_flight(outbox_id) {
                    Ok(true) => {}
                    Ok(false) => warn!(outbox_id,
                        "promote_to_in_flight: row was not in pending after insert"),
                    Err(e) => warn!(error = %e, outbox_id, "promote_to_in_flight failed"),
                }

                emit(events_tx, NodeEvent::SendReceipt {
                    send_id: send_id.clone(),
                    status: SendStatus::Queued,
                });

                send_lxmf_now(
                    send_id, outbox_id, recipient_hash, wire, packet_hash,
                    store, transport, events_tx, now_ms,
                ).await;
                return;
            }

            // MSGR-ATTACH/FILE R4b honest-boundary: MISS-путь резюмит
            // build_lxmf_datapacket БЕЗ вложений (pathfinder, :964) —
            // молча терять image/files нельзя. Вложение требует
            // known-path + (для крупного) Resource-over-Link =
            // R4b-integ carry. Эмитим честный Failed, НЕ дропаем тихо.
            if has_attach {
                warn!(send_id = %send_id, "attachment send on unknown path — R4b-integ carry");
                emit(events_tx, NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: "attachment send requires known path + \
                                 Resource-over-Link (R4b-integ carry; \
                                 protocol proven 2-node e2e)"
                            .to_string(),
                    },
                });
                return;
            }

            // --- MISS: path неизвестен — поднимаем pathfinder state machine. ---
            let outbox_id = match store.outbox_insert_with_send_id(
                &send_id,
                recipient_hash,
                &[],
                if title.is_empty() { None } else { Some(&title[..]) },
                &content,
                now_ms,
            ) {
                Ok(id) => id,
                Err(e) => {
                    warn!(error = %e, send_id = %send_id,
                        "outbox_insert_with_send_id (empty payload) failed");
                    emit(events_tx, NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed { reason: format!("store: {e}") },
                    });
                    return;
                }
            };
            if let Some(exp) = ttl_deadline(now_ms, ttl_secs) {
                if let Err(e) = store.outbox_set_expires(outbox_id, Some(exp)) {
                    warn!(error = %e, outbox_id, "ephemeral set_expires failed");
                }
            }
            emit(events_tx, NodeEvent::SendReceipt {
                send_id: send_id.clone(),
                status: SendStatus::Queued,
            });

            let waiter = PathWaiter {
                send_id: send_id.clone(),
                outbox_id,
                title,
                content,
                ttl_secs,
                reply_quote,
            };
            match pending_path.entry(recipient_hash) {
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
            emit(events_tx, NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Resolving,
            });
        }
    }
}

/// Отправить один PathRequest на `dest_hash` с свежим random_tag.
async fn broadcast_path_request<T: Transport>(dest_hash: [u8; 16], transport: &T) {
    let tag = random_tag();
    let pr = PathRequest::new(dest_hash, tag);
    let n = transport.broadcast(pr.to_bytes()).await;
    tracing::info!(
        target = %hex::encode(dest_hash),
        tag = %hex::encode(tag),
        receivers = n,
        "PathRequest broadcast"
    );
}

/// Прокрутить state-machine pending_path по тиковому пробуждению.
/// AwaitingResponse истёк → Grace (если remained retries) или удаление с Failed.
/// Grace истёк → следующая попытка PR, AwaitingResponse.
#[allow(clippy::too_many_arguments)]
async fn drive_pending_path<T: Transport>(
    pending_path: &mut HashMap<[u8; 16], PendingResolve>,
    pathfinder_cfg: &PathfinderConfig,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
    me: &PrivateIdentity,
    path_table: &PathTable,
    propagation_cfg: &crate::config::PropagationConfig,
) {
    if pending_path.is_empty() {
        return;
    }
    let now = tokio::time::Instant::now();
    let mut to_broadcast: Vec<[u8; 16]> = Vec::new();
    let mut to_fail: Vec<[u8; 16]> = Vec::new();

    for (dest, wait) in pending_path.iter_mut() {
        match wait.phase {
            PathPhase::AwaitingResponse { deadline } if deadline <= now => {
                if wait.attempt < pathfinder_cfg.retries {
                    let jitter_ms = if pathfinder_cfg.retry_jitter_ms == 0 {
                        0
                    } else {
                        rand::thread_rng().gen_range(0..=pathfinder_cfg.retry_jitter_ms)
                    };
                    let grace = Duration::from_secs(pathfinder_cfg.retry_grace_secs)
                        + Duration::from_millis(jitter_ms);
                    wait.phase = PathPhase::Grace { retry_at: now + grace };
                } else {
                    to_fail.push(*dest);
                }
            }
            PathPhase::Grace { retry_at } if retry_at <= now => {
                wait.attempt += 1;
                let new_deadline = now
                    + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                wait.phase = PathPhase::AwaitingResponse { deadline: new_deadline };
                to_broadcast.push(*dest);
            }
            _ => {}
        }
    }

    for dest in to_broadcast {
        broadcast_path_request(dest, transport).await;
    }

    for dest in to_fail {
        if let Some(resolve) = pending_path.remove(&dest) {
            let attempt = resolve.attempt;
            // [ARCH-2] Phase 3: путь к получателю не разрешён, но если
            // настроена propagation-нода с известным path — пушим туда
            // (нода доставит при Announce получателя) вместо Failed{NoPath}.
            // Анти-цикл: не пушим, если сам недостижимый dest = нода.
            let node_dest = propagation_cfg.node_dest();
            let node_pub = node_dest
                .filter(|h| *h != dest)
                .and_then(|h| path_table.get(&h).map(|e| (h, e.public_identity.clone())));

            for waiter in resolve.waiters {
                if let Some((node_hash, ref node_pk)) = node_pub {
                    let pushed = try_propagation_fallback(
                        &waiter, dest, node_hash, node_pk,
                        me, &mut *store, transport, events_tx,
                    )
                    .await;
                    if pushed {
                        info!(
                            send_id = %waiter.send_id,
                            dest = %hex::encode(dest),
                            node = %hex::encode(node_hash),
                            "pathfinder exhausted — propagation fallback к ноде"
                        );
                        continue;
                    }
                }
                if let Err(e) =
                    store.outbox_mark_dead(waiter.outbox_id, "NoPath exhausted")
                {
                    warn!(error = %e, outbox_id = waiter.outbox_id,
                        "outbox_mark_dead failed on pathfinder exhaustion");
                }
                info!(
                    send_id = %waiter.send_id,
                    dest = %hex::encode(dest),
                    attempts = attempt + 1,
                    "pathfinder exhausted — emitting Failed{{NoPath}}"
                );
                emit(events_tx, NodeEvent::SendReceipt {
                    send_id: waiter.send_id,
                    status: SendStatus::Failed { reason: "NoPath".to_string() },
                });
            }
        }
    }
}

/// [ARCH-2] Propagation fallback: получатель `recipient` недостижим, но есть
/// configured propagation-нода с известным path. Пересобираем оригинальный
/// LXMF (подписан `me`, адресован `recipient`), пакуем в `0xC0`-batch,
/// identity-шифруем к ключу ноды, шлём как обычный DataPacket на её
/// `lxmf.propagation`-dest. `send_lxmf_now` эмитит `Sending` + пишет
/// proof_index (Packet-PROOF от ноды = ack). Возвращает `true` если попытка
/// сделана. Title теряется (как и в `resume_pending_send` — known limit).
#[allow(clippy::too_many_arguments)]
async fn try_propagation_fallback<T: Transport>(
    waiter: &PathWaiter,
    recipient: [u8; 16],
    node_dest: [u8; 16],
    node_pub: &PublicIdentity,
    me: &PrivateIdentity,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
) -> bool {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let lxmf_raw = min_lxmf::build_with_fields(
        me,
        recipient,
        ts,
        &waiter.content,
        waiter.ttl_secs,
        waiter.reply_quote.as_deref(),
    );
    let mut batch = vec![0xC0u8];
    batch.extend_from_slice(&min_lxmf::encode_propagation_batch(ts, &[lxmf_raw]));

    let (wire, packet_hash) =
        match build_datapacket_from_raw_lxmf(node_pub, node_dest, &batch) {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, outbox_id = waiter.outbox_id,
                    "propagation fallback: build failed");
                return false;
            }
        };

    if let Err(e) = store.outbox_update_payload(waiter.outbox_id, &wire) {
        warn!(error = %e, outbox_id = waiter.outbox_id,
            "propagation fallback: outbox_update_payload failed");
    }
    let _ = store.outbox_promote_to_in_flight(waiter.outbox_id);

    let now_ms = min_store::now_ms();
    send_lxmf_now(
        waiter.send_id.clone(), waiter.outbox_id, node_dest, wire, packet_hash,
        store, transport, events_tx, now_ms,
    )
    .await;
    true
}

/// Pathfinder resume: путь разрешён (получен Announce для нужного destination),
/// собираем wire, обновляем payload в outbox, отправляем, эмитим Sending.
#[allow(clippy::too_many_arguments)]
async fn resume_pending_send<T: Transport>(
    waiter: PathWaiter,
    attempt: u32,
    dest_hash: [u8; 16],
    recipient_pub: &PublicIdentity,
    me: &PrivateIdentity,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    let (wire, packet_hash) = match build_lxmf_datapacket(
        me, recipient_pub, dest_hash, &waiter.title, &waiter.content, timestamp,
        waiter.ttl_secs, waiter.reply_quote.as_deref(),
    ) {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, outbox_id = waiter.outbox_id,
                "build_lxmf_datapacket failed on resume");
            let _ = store.outbox_mark_dead(waiter.outbox_id, "resume build failed");
            emit(events_tx, NodeEvent::SendReceipt {
                send_id: waiter.send_id,
                status: SendStatus::Failed { reason: format!("build: {e}") },
            });
            return;
        }
    };

    let now_ms = min_store::now_ms();
    if let Err(e) = store.outbox_update_payload(waiter.outbox_id, &wire) {
        warn!(error = %e, outbox_id = waiter.outbox_id, "outbox_update_payload failed");
    }
    match store.outbox_promote_to_in_flight(waiter.outbox_id) {
        Ok(true) => {}
        Ok(false) => warn!(outbox_id = waiter.outbox_id,
            "promote_to_in_flight on resume: row not in pending"),
        Err(e) => warn!(error = %e, outbox_id = waiter.outbox_id,
            "promote_to_in_flight failed on resume"),
    }

    info!(
        send_id = %waiter.send_id,
        dest = %hex::encode(dest_hash),
        attempts = attempt + 1,
        "pathfinder resolved — resuming send"
    );

    send_lxmf_now(
        waiter.send_id, waiter.outbox_id, dest_hash, wire, packet_hash,
        store, transport, events_tx, now_ms,
    ).await;
}

/// Доставить очередённые propagation-сообщения получателю `dest_hash`
/// (вызывается при его Announce, если узел — propagation-нода). MVP:
/// Layer-3 re-encrypt оригинальных байт к ключу получателя + broadcast +
/// оптимистичное удаление (`PROP-ACK-MVP` — без PROOF-ack; дубль при
/// рестарте до ack терпим). Оригинальная подпись отправителя не трогается.
async fn deliver_propagation_queue<T: Transport>(
    dest_hash: [u8; 16],
    recipient_pub: &min_identity::PublicIdentity,
    store: &mut min_store::Store,
    transport: &T,
) {
    let queued = match store.propagation_list_for_dest(&dest_hash) {
        Ok(q) if !q.is_empty() => q,
        Ok(_) => return,
        Err(e) => {
            warn!(error = %e, "propagation_list_for_dest failed");
            return;
        }
    };
    info!(
        dest = %hex::encode(dest_hash),
        n = queued.len(),
        "propagation delivery: recipient online, flushing queue"
    );
    for entry in queued {
        match build_datapacket_from_raw_lxmf(recipient_pub, dest_hash, &entry.payload) {
            Ok((wire, _packet_hash)) => {
                let sent = transport.broadcast(wire).await;
                tracing::debug!(
                    tid = %hex::encode(&entry.transient_id),
                    sent,
                    "propagation delivery broadcast"
                );
                if let Err(e) = store.propagation_delete(&entry.transient_id) {
                    warn!(error = %e, "propagation_delete after delivery failed");
                }
            }
            Err(e) => {
                warn!(error = %e, "propagation delivery build failed — skip");
            }
        }
    }
}

/// Финальный шаг отправки: записать в proof_index, broadcast'нуть, эмитить
/// `Sending`. Caller отвечает за upfront-эмит `Queued` и DB-bookkeeping.
#[allow(clippy::too_many_arguments)]
async fn send_lxmf_now<T: Transport>(
    send_id: String,
    outbox_id: i64,
    dest_hash: [u8; 16],
    wire: Vec<u8>,
    packet_hash: [u8; 16],
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
    now_ms: i64,
) {
    if let Err(e) = store.proof_record_outgoing(packet_hash, outbox_id, dest_hash, now_ms) {
        warn!(error = %e, outbox_id, "proof_record_outgoing failed");
    }
    let receivers = transport.broadcast(wire).await;
    tracing::info!(
        outbox_id,
        send_id = %send_id,
        receivers,
        packet_hash = %hex::encode(packet_hash),
        "LXMF send broadcast"
    );
    emit(events_tx, NodeEvent::SendReceipt {
        send_id,
        status: SendStatus::Sending,
    });
}

/// Сгенерировать `send_id` для replay'нутой строки без зафиксированного
/// идентификатора (legacy schema v1 row). Префикс `snd-replay-` отличает
/// от FFI-сгенерированных `snd-` в Phase 3a — caller на Kotlin может
/// игнорировать receipt'ы, send_id которых он не клал в map отслеживания.
pub(crate) fn generate_replay_send_id() -> String {
    use rand::RngCore;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rnd);
    format!("snd-replay-{unix_ms}-{}", hex::encode(rnd))
}

/// Обработать одну outbox-строку: pустой payload (path-miss row после
/// рестарта — title+content не сохранены) → mark_dead + Failed; иначе
/// promote → proof_record_outgoing → broadcast → emit Sending.
async fn process_outbox_row<T: Transport>(
    entry: min_store::outbox::OutboxEntry,
    send_id: String,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
) {
    if entry.payload.is_empty() {
        warn!(
            outbox_id = entry.id,
            send_id = %send_id,
            dest = %hex::encode(entry.dest_hash),
            "outbox replay: empty payload (path-miss row after restart) — marking dead"
        );
        if let Err(e) = store.outbox_mark_dead(entry.id, "payload lost after restart") {
            warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
        }
        emit(events_tx, NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Failed {
                reason: "lost-during-resolution".to_string(),
            },
        });
        return;
    }

    let packet_hash = match min_packet::compute_packet_hash(&entry.payload) {
        Some(h) => h,
        None => {
            warn!(outbox_id = entry.id,
                "outbox replay: compute_packet_hash failed — marking dead");
            let _ = store.outbox_mark_dead(entry.id, "malformed payload");
            emit(events_tx, NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "malformed-payload".to_string(),
                },
            });
            return;
        }
    };

    match store.outbox_promote_to_in_flight(entry.id) {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!(outbox_id = entry.id,
                "outbox replay: row не в pending — пропуск");
            return;
        }
        Err(e) => {
            warn!(error = %e, outbox_id = entry.id,
                "outbox_promote_to_in_flight failed during replay");
            return;
        }
    }

    let now_ms = min_store::now_ms();
    send_lxmf_now(
        send_id, entry.id, entry.dest_hash, entry.payload, packet_hash,
        store, transport, events_tx, now_ms,
    ).await;
}

/// Startup-replay: вызывается после `warm_up_path_table`, до главного
/// `select!`. Resurrect всех `in_flight` → `pending`, потом list первые
/// 256 pending+due строк и processing каждой. Эмитит `Queued` per row,
/// чтобы Kotlin-сторона увидела рестарт-замысел через `recv_event`.
async fn replay_outbox_at_startup<T: Transport>(
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
) {
    let now_ms = min_store::now_ms();
    let resurrected = match store.outbox_resurrect_in_flight(now_ms) {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "outbox_resurrect_in_flight failed");
            0
        }
    };
    if resurrected > 0 {
        info!(resurrected, "outbox replay: reset in_flight rows to pending");
    }

    let entries = match store.outbox_list_pending(now_ms, 256) {
        Ok(e) => e,
        Err(e) => {
            warn!(error = %e, "outbox_list_pending failed on startup");
            return;
        }
    };
    if entries.is_empty() {
        return;
    }
    info!(count = entries.len(), "outbox replay: processing pending rows");

    for entry in entries {
        let send_id = match &entry.send_id {
            Some(s) => s.clone(),
            None => {
                // Schema v1 row (без send_id) — генерируем и persist'им.
                let s = generate_replay_send_id();
                let _ = store.outbox_set_send_id(entry.id, &s);
                s
            }
        };
        emit(events_tx, NodeEvent::SendReceipt {
            send_id: send_id.clone(),
            status: SendStatus::Queued,
        });
        process_outbox_row(entry, send_id, store, transport, events_tx).await;
    }
}

#[cfg(test)]
mod tests {
    use super::ttl_deadline;

    #[test]
    fn ttl_deadline_none_never_expires() {
        assert_eq!(ttl_deadline(1_000, None), None);
    }

    #[test]
    fn ttl_deadline_some_is_now_plus_secs_in_ms() {
        // 3600s → +3_600_000ms (from-send, своя копия).
        assert_eq!(ttl_deadline(1_000, Some(3600)), Some(3_601_000));
    }

    #[test]
    fn ttl_deadline_zero_is_immediate() {
        // Some(0) = «сжечь сразу»: дедлайн == now → sweep (строгий `<`)
        // удалит на следующем тике после now. Граничный, но валидный.
        assert_eq!(ttl_deadline(5_000, Some(0)), Some(5_000));
    }
}
