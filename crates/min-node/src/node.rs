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
use crate::sender::build_lxmf_datapacket;

/// Pending pathfinder-запись: исходящий LXMF ждёт path-разрешения.
/// Plaintext title/content держим in-memory, payload в outbox пустой
/// до момента resume через `AnnounceReceived` (см. Phase 3b plan, Risk #2).
struct PathWait {
    send_id: String,
    outbox_id: i64,
    title: Vec<u8>,
    content: Vec<u8>,
    /// Номер текущей попытки (0-индекс). На retry инкрементируется до отправки.
    attempt: u32,
    phase: PathPhase,
}

/// Фаза `PathWait`. Каждая фаза несёт момент следующего действия таймера —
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

/// Параметры для одного запуска `node_loop`.
pub struct NodeContext {
    pub identity_name: String,
    pub me: PrivateIdentity,
    pub my_lxmf_dest: Destination,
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

    let mut outbox_tick = tokio::time::interval(Duration::from_secs(10));
    outbox_tick.tick().await;
    let mut proof_gc_tick = tokio::time::interval(Duration::from_secs(60));
    proof_gc_tick.tick().await;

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
    let mut pending_path: HashMap<[u8; 16], PathWait> = HashMap::new();
    let mut path_retry_tick =
        tokio::time::interval(Duration::from_millis(PATH_RETRY_TICK_MS));
    path_retry_tick.tick().await; // skip immediate fire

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
                let now = min_store::now_ms();
                match store.outbox_claim_due(now, 100) {
                    Ok(due) if !due.is_empty() => {
                        info!(count = due.len(),
                            "outbox claim_due: entries promoted to in_flight (resend TBD)");
                        for e in due {
                            tracing::debug!(
                                id = e.id,
                                attempts = e.attempts,
                                dest = %hex::encode(e.dest_hash),
                                "outbox entry due"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(err) => warn!(error = %err, "outbox_claim_due failed"),
                }
            }

            _ = proof_gc_tick.tick() => {
                match store.proof_gc(min_store::now_ms()) {
                    Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "proof_gc failed"),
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
                                    if let Some(wait) =
                                        pending_path.remove(&outcome.destination_hash)
                                    {
                                        if let Some(entry) =
                                            path_table.get(&outcome.destination_hash)
                                        {
                                            let recipient_pub = entry.public_identity.clone();
                                            resume_pending_send(
                                                wait,
                                                outcome.destination_hash,
                                                &recipient_pub,
                                                &me,
                                                &mut store,
                                                &transport,
                                                &events_tx,
                                            ).await;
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
                                    handle_incoming_link_data(&data, &mut link_registry);
                                } else {
                                    let outcome = handle_incoming_data(
                                        &data, &me, &my_lxmf_dest.hash, &path_table, Some(&store),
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
                                        });
                                    }
                                }
                            }
                            IncomingPacket::LinkRequest(lr) => {
                                info!(?from,
                                    link_id = %hex::encode(min_packet::compute_link_id(&lr)),
                                    "LR received");
                                if let Some(outcome) = handle_incoming_link_request(
                                    &lr, &me, &my_lxmf_dest, &transport, from,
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
    min_store::Store::open(path).with_context(|| format!("open min-store {}", path.display()))
}

/// Диспатч входящей команды от caller'а. Stage-4 Phase 3b: PathTable hit →
/// собираем DataPacket и отправляем; PathTable miss → broadcast PathRequest,
/// заводим `PathWait` в `pending_path`, ждём AnnounceReceived (resume) или
/// исчерпание retry'ев (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
async fn handle_command<T: Transport>(
    cmd: NodeCommand,
    me: &PrivateIdentity,
    path_table: &PathTable,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
    pending_path: &mut HashMap<[u8; 16], PathWait>,
    pathfinder_cfg: &PathfinderConfig,
) {
    match cmd {
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
        } => {
            let now_ms = min_store::now_ms();

            // --- HIT: путь известен — отправляем сразу. ---
            if let Some(path_entry) = path_table.get(&recipient_hash) {
                let recipient_pub = path_entry.public_identity.clone();
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);

                let (wire, packet_hash) = match build_lxmf_datapacket(
                    me, &recipient_pub, recipient_hash, &title, &content, timestamp,
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        warn!(error = %e, "build_lxmf_datapacket failed");
                        emit(events_tx, NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed { reason: format!("build: {e}") },
                        });
                        return;
                    }
                };

                let outbox_id = match store.outbox_insert_with_send_id(
                    &send_id, recipient_hash, &wire, now_ms,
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

                if let Err(e) = store.outbox_claim_due(now_ms, 16) {
                    warn!(error = %e, outbox_id, "outbox_claim_due failed after insert");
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

            // --- MISS: path неизвестен — поднимаем pathfinder state machine. ---
            let outbox_id = match store.outbox_insert_with_send_id(
                &send_id, recipient_hash, &[], now_ms,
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
            emit(events_tx, NodeEvent::SendReceipt {
                send_id: send_id.clone(),
                status: SendStatus::Queued,
            });

            broadcast_path_request(recipient_hash, transport).await;

            let deadline = tokio::time::Instant::now()
                + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
            pending_path.insert(
                recipient_hash,
                PathWait {
                    send_id: send_id.clone(),
                    outbox_id,
                    title,
                    content,
                    attempt: 0,
                    phase: PathPhase::AwaitingResponse { deadline },
                },
            );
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
async fn drive_pending_path<T: Transport>(
    pending_path: &mut HashMap<[u8; 16], PathWait>,
    pathfinder_cfg: &PathfinderConfig,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<mpsc::Sender<NodeEvent>>,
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
        if let Some(wait) = pending_path.remove(&dest) {
            if let Err(e) = store.outbox_mark_dead(wait.outbox_id, "NoPath exhausted") {
                warn!(error = %e, outbox_id = wait.outbox_id,
                    "outbox_mark_dead failed on pathfinder exhaustion");
            }
            info!(
                send_id = %wait.send_id,
                dest = %hex::encode(dest),
                attempts = wait.attempt + 1,
                "pathfinder exhausted — emitting Failed{{NoPath}}"
            );
            emit(events_tx, NodeEvent::SendReceipt {
                send_id: wait.send_id,
                status: SendStatus::Failed { reason: "NoPath".to_string() },
            });
        }
    }
}

/// Pathfinder resume: путь разрешён (получен Announce для нужного destination),
/// собираем wire, обновляем payload в outbox, отправляем, эмитим Sending.
async fn resume_pending_send<T: Transport>(
    wait: PathWait,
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
        me, recipient_pub, dest_hash, &wait.title, &wait.content, timestamp,
    ) {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, outbox_id = wait.outbox_id,
                "build_lxmf_datapacket failed on resume");
            let _ = store.outbox_mark_dead(wait.outbox_id, "resume build failed");
            emit(events_tx, NodeEvent::SendReceipt {
                send_id: wait.send_id,
                status: SendStatus::Failed { reason: format!("build: {e}") },
            });
            return;
        }
    };

    let now_ms = min_store::now_ms();
    if let Err(e) = store.outbox_update_payload(wait.outbox_id, &wire) {
        warn!(error = %e, outbox_id = wait.outbox_id, "outbox_update_payload failed");
    }
    if let Err(e) = store.outbox_claim_due(now_ms, 16) {
        warn!(error = %e, outbox_id = wait.outbox_id,
            "outbox_claim_due failed on resume");
    }

    info!(
        send_id = %wait.send_id,
        dest = %hex::encode(dest_hash),
        attempts = wait.attempt + 1,
        "pathfinder resolved — resuming send"
    );

    send_lxmf_now(
        wait.send_id, wait.outbox_id, dest_hash, wire, packet_hash,
        store, transport, events_tx, now_ms,
    ).await;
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
