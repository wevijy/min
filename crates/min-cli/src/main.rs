//! `min` — CLI для Min (privacy-first mesh-мессенджер).
//!
//! Subcommands:
//! - `identity-create` — сгенерировать persistent identity, сохранить в `~/.config/min/<name>.identity`.
//! - `identity-show` — показать hash identity (по имени из файла или эфемерной).
//! - `announce` — подключиться к серверу, отправить announce, закрыть.
//! - `listen` — подключиться к серверу, печатать входящие announce.
//! - `run` — длинноживущий процесс: announce + listen + decrypt incoming LXMF.
//! - `send` — однократная отправка LXMF-сообщения к destination.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use min_identity::storage::{load_identity, save_identity};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::{self, Config};
use min_node::{announce_rate, link_state, relay};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest,
    MODE_AES256_CBC, RNS_MTU,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_transport::{IncomingPacket, ServerEvent, ServerHandle, ServerSender, TcpAnnounceClient};
use rand::{Rng, RngCore};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Канонический путь конфига на десктопе: `$XDG_CONFIG_HOME/min/config.toml`.
fn xdg_config_path() -> Result<PathBuf> {
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow::anyhow!("не удалось определить config dir"))?;
    Ok(base.join("min").join("config.toml"))
}

#[derive(Parser, Debug)]
#[command(name = "min", version, about = "Min — privacy-first mesh-мессенджер (Шаг 1c CLI)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Сгенерировать новую persistent identity и сохранить в `~/.config/min/<name>.identity`.
    IdentityCreate {
        /// Имя identity (используется как имя файла).
        #[arg(long)]
        name: String,
        /// Перезаписать существующий файл (по умолчанию операция падает).
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Показать hash identity и destination. Если задано `--name` — загрузить из файла,
    /// иначе сгенерировать эфемерную (только для отладки).
    IdentityShow {
        /// Имя сохранённой identity. Если не задано — генерируется новая.
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "min")]
        app: String,
        #[arg(long)]
        aspect: Vec<String>,
    },
    /// Отправить announce-пакет на TCP-сервер (например, reference rnsd).
    Announce {
        /// Адрес сервера: host:port (например, 127.0.0.1:4242).
        #[arg(long)]
        server: String,
        /// Имя приложения (без точки).
        #[arg(long, default_value = "min")]
        app: String,
        /// Aspects (могут повторяться). Без точек.
        #[arg(long)]
        aspect: Vec<String>,
        /// Произвольный app_data (UTF-8 string). Пустой по умолчанию.
        #[arg(long, default_value = "")]
        app_data: String,
    },
    /// Подключиться к серверу и печатать входящие announce.
    Listen {
        #[arg(long)]
        server: String,
        /// Сколько секунд слушать. 0 = бесконечно (до Ctrl-C или закрытия peer).
        #[arg(long, default_value_t = 30)]
        seconds: u64,
    },
    /// Длинноживущий процесс: announce себя, слушать входящие announce и LXMF-сообщения.
    ///
    /// Один из `--server` (TCP-клиент к удалённому peer'у / rnsd), `--listen`
    /// (поднять собственный TCP-сервер) или `--auto --device <ifname>` (AutoInterface
    /// multicast peer-discovery + UDP data-plane) обязателен.
    Run {
        /// Имя persistent identity (`~/.config/min/<name>.identity`).
        #[arg(long)]
        identity: String,
        /// Подключиться как клиент к удалённому peer'у/rnsd. Mutually exclusive c `--listen`/`--auto`.
        #[arg(long, conflicts_with_all = ["listen", "auto"])]
        server: Option<String>,
        /// Поднять TCP-сервер и слушать входящих peer'ов. Mutually exclusive c `--server`/`--auto`.
        #[arg(long, conflicts_with_all = ["server", "auto"])]
        listen: Option<String>,
        /// Запустить AutoInterface (multicast peer discovery). Требует `--device`.
        /// Mutually exclusive c `--server` и `--listen`.
        #[arg(long, default_value_t = false, requires = "device",
              conflicts_with_all = ["server", "listen"])]
        auto: bool,
        /// Имя сетевого интерфейса для AutoInterface (например, `wlan0`).
        #[arg(long)]
        device: Option<String>,
        /// Aspect destination для LXMF (по умолчанию "delivery", совместимо с Sideband/Columba).
        #[arg(long, default_value = "delivery")]
        aspect: String,
        /// Сколько секунд работать. 0 = бесконечно (до Ctrl-C или закрытия peer).
        #[arg(long, default_value_t = 0)]
        seconds: u64,
    },
    /// Установить Link с responder'ом: LINKREQUEST → LRPROOF → verify подписи + derive session key.
    /// Шаг 3b. Использует прямое TCP-подключение (без rnsd).
    Link {
        /// Имя persistent identity initiator'а (наша identity).
        #[arg(long)]
        identity: String,
        /// Адрес responder'а: host:port (наш сервер или rnsd).
        #[arg(long)]
        server: String,
        /// Hex destination_hash responder'а (16 байт = 32 hex chars). Из `min run` на той стороне.
        #[arg(long)]
        to: String,
        /// Long-term public key responder'а (64 байта = 128 hex chars) — нужен для verify подписи.
        #[arg(long)]
        to_pub: String,
        /// Сколько секунд ждать LRPROOF.
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// Отправить одноразовое LXMF-сообщение к recipient destination.
    Send {
        /// Имя persistent identity отправителя.
        #[arg(long)]
        identity: String,
        #[arg(long)]
        server: String,
        /// Hex destination_hash получателя (16 байт = 32 hex chars). Берётся из `min run`
        /// вывода на стороне получателя.
        #[arg(long)]
        to: String,
        /// Public key получателя (64 байта = 128 hex chars). Если опустить — отправится
        /// path-request, и публичный ключ получится из path-response (announce от relay).
        /// Reference: `RNS/Transport.py::request_path` (3c).
        #[arg(long)]
        to_pub: Option<String>,
        /// Текст сообщения (UTF-8).
        #[arg(long)]
        text: String,
        /// Таймаут ожидания path-response (RNS PATH_REQUEST_TIMEOUT = 15s).
        /// Игнорируется, если `--to-pub` указан.
        #[arg(long, default_value_t = 15)]
        path_timeout: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

    let cfg_path = xdg_config_path().context("resolve config path")?;
    let cfg = Config::load_or_default(&cfg_path).context("load config")?;
    tracing::debug!(
        transport_mode = ?cfg.transport.mode,
        self_announce_interval = cfg.announce.self_interval_secs,
        rate_cap_percent = cfg.announce.rate_cap_percent,
        interfaces = cfg.interface.len(),
        "config loaded"
    );

    match cli.command {
        Command::IdentityCreate { name, force } => identity_create(name, force),
        Command::IdentityShow { name, app, aspect } => identity_show(name, app, aspect),
        Command::Announce {
            server,
            app,
            aspect,
            app_data,
        } => announce(server, app, aspect, app_data).await,
        Command::Listen { server, seconds } => listen(server, seconds).await,
        Command::Run {
            identity,
            server,
            listen,
            auto,
            device,
            aspect,
            seconds,
        } => match (server, listen, auto) {
            (Some(s), None, false) => run_client(identity, s, aspect, seconds, &cfg).await,
            (None, Some(l), false) => run_server(identity, l, aspect, seconds, &cfg).await,
            (None, None, true) => {
                let dev = device.expect("clap requires=device garantees Some");
                run_auto(identity, dev, aspect, seconds, &cfg).await
            }
            (None, None, false) => Err(anyhow::anyhow!(
                "одно из --server, --listen или --auto --device обязательно"
            )),
            _ => unreachable!("clap conflicts_with_all предотвращает комбинации"),
        },
        Command::Send {
            identity,
            server,
            to,
            to_pub,
            text,
            path_timeout,
        } => send(identity, server, to, to_pub, text, path_timeout).await,
        Command::Link {
            identity,
            server,
            to,
            to_pub,
            timeout,
        } => link_initiator(identity, server, to, to_pub, timeout).await,
    }
}

/// Путь к persistent identity-файлу по имени.
fn identity_path(name: &str) -> Result<PathBuf> {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("не удалось определить config-директорию")?;
    Ok(base.join("min").join(format!("{name}.identity")))
}

/// Путь к per-identity SQLite-БД (`~/.config/min/<name>/messages.db`).
fn store_path(name: &str) -> Result<PathBuf> {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("не удалось определить config-директорию")?;
    let dir = base.join("min").join(name);
    std::fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
    Ok(dir.join("messages.db"))
}

fn identity_create(name: String, force: bool) -> Result<()> {
    let path = identity_path(&name)?;
    let id = PrivateIdentity::generate();
    save_identity(&path, &id, force)
        .with_context(|| format!("сохранение identity в {}", path.display()))?;
    println!("created identity: {}", id.public().hex_hash());
    println!("path: {}", path.display());
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn identity_show(name: Option<String>, app: String, aspect: Vec<String>) -> Result<()> {
    let (id, source) = match name {
        Some(n) => {
            let path = identity_path(&n)?;
            let id = load_identity(&path)
                .with_context(|| format!("загрузка identity из {}", path.display()))?;
            (id, format!("loaded from {}", path.display()))
        }
        None => (PrivateIdentity::generate(), "ephemeral (not saved)".to_string()),
    };
    let pub_id = id.public();
    let aspect_refs: Vec<&str> = aspect.iter().map(|s| s.as_str()).collect();
    let dest = Destination::single_input(&pub_id, &app, &aspect_refs)?;

    println!("source           : {source}");
    println!("identity_hash    : {}", pub_id.hex_hash());
    println!("public_bytes     : {}", hex::encode(pub_id.to_bytes()));
    println!("destination_hash : {}", dest.hex_hash());
    println!("display_name     : {}", dest.display_name);
    Ok(())
}

async fn announce(
    server: String,
    app: String,
    aspect: Vec<String>,
    app_data: String,
) -> Result<()> {
    let id = PrivateIdentity::generate();
    let pub_id = id.public();
    let aspect_refs: Vec<&str> = aspect.iter().map(|s| s.as_str()).collect();
    let dest = Destination::single_input(&pub_id, &app, &aspect_refs)?;
    let random_hash = generate_random_hash();
    let packet = AnnouncePacket::build(&id, &dest, random_hash, app_data.as_bytes());

    info!(
        identity = %pub_id.hex_hash(),
        destination = %dest.hex_hash(),
        display = %dest.display_name,
        "sending announce"
    );

    let mut client = TcpAnnounceClient::connect(&server)
        .await
        .with_context(|| format!("connect {server}"))?;
    client.send_announce(&packet).await.context("send announce")?;

    // Дадим серверу время обработать перед закрытием.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.close().await.ok();

    info!("announce sent");
    Ok(())
}

async fn listen(server: String, seconds: u64) -> Result<()> {
    let mut client = TcpAnnounceClient::connect(&server)
        .await
        .with_context(|| format!("connect {server}"))?;
    info!(server, "listening for announces");

    let deadline = if seconds == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(seconds))
    };

    loop {
        let recv_timeout = match deadline {
            Some(d) => {
                let now = tokio::time::Instant::now();
                if now >= d {
                    info!("listen window elapsed");
                    return Ok(());
                }
                d - now
            }
            None => Duration::from_secs(60 * 60),
        };

        match client.recv_announce(recv_timeout).await {
            Ok(Some(packet)) => match packet.verify() {
                Ok(public_identity) => {
                    let relay = match packet.transport_id {
                        Some(tid) => format!(" via {} (hops={})", hex::encode(tid), packet.hops),
                        None => String::new(),
                    };
                    println!(
                        "announce destination={} identity={} app_data={}{}",
                        hex::encode(packet.destination_hash),
                        public_identity.hex_hash(),
                        hex::encode(&packet.app_data),
                        relay
                    );
                }
                Err(e) => {
                    println!(
                        "announce destination={} (INVALID: {})",
                        hex::encode(packet.destination_hash),
                        e
                    );
                }
            },
            Ok(None) => {
                if deadline.map(|d| tokio::time::Instant::now() >= d).unwrap_or(false) {
                    info!("listen window elapsed");
                    return Ok(());
                }
                // Иначе продолжаем — таймаут на одном recv, не на всём окне.
            }
            Err(min_transport::ClientError::PeerClosed) => {
                info!("peer closed connection");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Длинноживущий процесс в режиме TCP-клиента (наш узел connect'ится к серверу).
async fn run_client(
    identity_name: String,
    server: String,
    aspect: String,
    seconds: u64,
    cfg: &Config,
) -> Result<()> {
    let self_announce_interval = Duration::from_secs(cfg.announce.self_interval_secs);
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let mut client = TcpAnnounceClient::connect(&server)
        .await
        .with_context(|| format!("connect {server}"))?;

    // Initial self-announce при подключении: handshake-like, чтобы peer мог
    // нам сразу слать LXMF без ожидания periodic-цикла.
    let initial_announce = build_self_announce(&me, &identity_name, &my_lxmf_dest);
    client.send_announce(&initial_announce).await.context("send initial announce")?;
    let mut last_announce = tokio::time::Instant::now();

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        "started run loop"
    );

    let mut path_table = PathTable::new();
    let deadline = if seconds == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(seconds))
    };

    loop {
        let now = tokio::time::Instant::now();
        if let Some(d) = deadline {
            if now >= d {
                info!("run window elapsed");
                return Ok(());
            }
        }

        // Маленький recv-таймаут позволяет периодически проверять, не пора ли
        // ре-announce'иться. `TcpAnnounceClient` не split на read/write половины,
        // поэтому используем polling вместо `select!`.
        let recv_slice = Duration::from_secs(1);
        match client.recv_packet(recv_slice).await {
            Ok(Some(IncomingPacket::Announce(announce))) => {
                handle_incoming_announce(&announce, &mut path_table, None);
            }
            Ok(Some(IncomingPacket::Data(data))) => {
                // run_client не открывает Store — без inbox-write и без PROOF emit.
                let _ = handle_incoming_data(&data, &me, &my_lxmf_dest.hash, &path_table, None);
            }
            Ok(Some(IncomingPacket::LinkRequest(_))) => {
                // run_client получает LR только если он сервер ответа — мы клиент, игнорируем.
                tracing::debug!("LR в client-mode не поддерживается, игнор");
            }
            Ok(Some(IncomingPacket::LinkProof(_))) => {
                // Будет обработан CLI `link` subcommand'ом. В `run`-loop'е — игнор.
                tracing::debug!("LP в run-loop'е не ожидается, игнор");
            }
            Ok(Some(IncomingPacket::PathRequest(_))) => {
                // run_client не отвечает на path-request'ы (не relay). 3c flow path-response
                // обрабатывает rnsd-relay, а не Min-клиент. См. план 3e (transport=on).
                tracing::debug!("PathRequest в client-mode не поддерживается, игнор");
            }
            Ok(Some(IncomingPacket::Proof(_))) => {
                // PROOF в client-mode не отслеживаем (outbox-state живёт в server).
                tracing::debug!("PROOF в client-mode не поддерживается, игнор");
            }
            Ok(None) => {} // recv-таймаут, продолжаем — проверим пора ли ре-announce
            Err(min_transport::ClientError::PeerClosed) => {
                warn!("peer closed connection, exiting run");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }

        if last_announce.elapsed() >= self_announce_interval {
            let announce = build_self_announce(&me, &identity_name, &my_lxmf_dest);
            if let Err(e) = client.send_announce(&announce).await {
                warn!(error = %e, "re-announce failed");
            } else {
                tracing::debug!("self-announce sent");
            }
            last_announce = tokio::time::Instant::now();
        }
    }
}

/// Длинноживущий процесс в режиме TCP-сервера (наш узел listen'ит, peer'ы connect'ятся к нам).
async fn run_server(
    identity_name: String,
    listen_addr: String,
    aspect: String,
    seconds: u64,
    cfg: &Config,
) -> Result<()> {
    let self_announce_interval = Duration::from_secs(cfg.announce.self_interval_secs);
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let store_p = store_path(&identity_name)?;
    let mut store = min_store::Store::open(&store_p)
        .with_context(|| format!("open min-store {}", store_p.display()))?;

    let mut server: ServerHandle = min_transport::serve(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    let sender = server.sender();

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        listen = %server.local_addr,
        store = %store_p.display(),
        "started run-server loop"
    );

    let mut path_table = PathTable::new();
    // 3f Stage 4: warm-up PathTable из known_destinations snapshot.
    warm_up_path_table(&store, &mut path_table);

    // Live Link sessions с полным state machine (3e Task #31):
    // ACTIVE → STALE (тишина 720s) → CLOSED (доп. 5s grace), wire-compat RNS Link.py.
    // KEEPALIVE/LINKCLOSE wire-compat, watchdog GC.
    let mut link_registry = link_state::LinkRegistry::new();
    let deadline = if seconds == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(seconds))
    };

    // Periodic self-announce — wire-compat поведение reference RNS.
    // Reference приложения (Sideband, Nomadnet) вызывают `destination.announce()`
    // периодически на application-уровне; RNS только rate-limit'ит. Интервал —
    // из `config.toml` (`[announce] self_interval_secs`, default 10s).
    let mut announce_tick = tokio::time::interval(self_announce_interval);

    // Watchdog tick: проверяем Link sessions (keepalive / STALE / teardown).
    // Зеркало `RNS Link.py::WATCHDOG_MAX_SLEEP = 5s`.
    let mut watchdog_tick = tokio::time::interval(link_state::WATCHDOG_MAX_SLEEP);

    // Path-table GC tick: каждую минуту evict-им записи старше config.path.ttl_secs.
    let path_ttl = Duration::from_secs(cfg.path.ttl_secs);
    let mut path_gc_tick =
        tokio::time::interval(Duration::from_secs(config::PATH_GC_INTERVAL_SECS));
    // Skip первый мгновенный тик (он сразу после старта бесполезен).
    path_gc_tick.tick().await;

    let mut announce_limiter = announce_rate::AnnounceRateLimiter::new(
        cfg.announce.capacity_bps,
        cfg.announce.rate_cap_percent,
        Duration::from_secs(cfg.announce.window_secs),
    );

    // 3f: outbox retry scheduler tick (10s). claim_due → попытка отправки.
    // PROOF GC tick (60s) — чистим reverse-index от записей старше 5 мин.
    let mut outbox_tick = tokio::time::interval(Duration::from_secs(10));
    outbox_tick.tick().await; // skip первый
    let mut proof_gc_tick = tokio::time::interval(Duration::from_secs(60));
    proof_gc_tick.tick().await;

    // 3e Task #35: transport-relay state. `our_transport_id` = наш long-term identity hash;
    // используется как `transport_id` в HEADER_2 при форварде. `tag_cache` — anti-loop для
    // path-request'ов (дубликат `(target, tag)` в окне игнорируется).
    let our_transport_id = my_pub.hash();
    let mut tag_cache = relay::TagCache::new();
    if cfg.transport.mode != config::TransportMode::Off {
        info!(?cfg.transport.mode, "transport relay enabled — forwarding packets");
    }

    loop {
        let deadline_fut = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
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
                    let n = sender.broadcast(raw).await;
                    if n > 0 {
                        announce_limiter.record_sent(now, bytes);
                        tracing::debug!(receivers = n, "self-announce broadcast");
                    } else {
                        tracing::trace!("self-announce: no peers connected");
                    }
                }
            }

            _ = watchdog_tick.tick() => {
                let actions = link_registry.tick(std::time::Instant::now());
                for action in actions {
                    match action {
                        link_state::TickAction::SendKeepalive { link_id } => {
                            // Responder-only server: эта ветка не должна попадаться
                            // (только initiator активен по KEEPALIVE). Логируем как
                            // sanity-check.
                            tracing::warn!(link_id = %hex::encode(link_id),
                                "watchdog requested keepalive on responder side — ignoring");
                        }
                        link_state::TickAction::SendTeardown { link_id, derived_key } => {
                            match link_state::build_linkclose_packet(link_id, &derived_key) {
                                Ok(pkt) => {
                                    tracing::info!(link_id = %hex::encode(link_id),
                                        "Link STALE → teardown");
                                    let _ = sender.broadcast(pkt.to_bytes()).await;
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e,
                                        "build_linkclose_packet failed");
                                }
                            }
                        }
                    }
                }
            }

            _ = path_gc_tick.tick() => {
                let evicted = path_table.gc(std::time::Instant::now(), path_ttl);
                if evicted > 0 {
                    tracing::info!(evicted, remaining = path_table.len(),
                        "path-table GC: evicted stale entries");
                }
            }

            _ = outbox_tick.tick() => {
                // 3f: claim_due → log (resend logic = Stage 2).
                let now = min_store::now_ms();
                match store.outbox_claim_due(now, 100) {
                    Ok(due) if !due.is_empty() => {
                        tracing::info!(count = due.len(),
                            "outbox claim_due: entries promoted to in_flight (resend TBD Stage 2)");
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
                    Err(err) => tracing::warn!(error = %err, "outbox_claim_due failed"),
                }
            }

            _ = proof_gc_tick.tick() => {
                match store.proof_gc(min_store::now_ms()) {
                    Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "proof_gc failed"),
                }
            }

            ev = server.events.recv() => {
                let Some(event) = ev else { return Ok(()) };
                match event {
                    ServerEvent::PeerConnected { from } => {
                        info!(%from, "peer connected");
                    }
                    ServerEvent::PeerDisconnected { from } => {
                        info!(%from, "peer disconnected");
                    }
                    ServerEvent::Packet { from, packet } => {
                        // 1. Relay first (transport=on только) — нужно `&packet`.
                        if cfg.transport.mode != config::TransportMode::Off {
                            let now = std::time::Instant::now();
                            match &*packet {
                                IncomingPacket::Announce(a) => {
                                    if let Some(r) =
                                        relay::prepare_relayed_announce(a, our_transport_id)
                                    {
                                        let n = sender.broadcast_except(from, r.to_bytes()).await;
                                        tracing::debug!(
                                            %from, hops = r.hops, recipients = n,
                                            "relayed Announce"
                                        );
                                    }
                                }
                                IncomingPacket::Data(d) => {
                                    if let Some(r) =
                                        relay::prepare_relayed_data(d, our_transport_id)
                                    {
                                        let n = sender.broadcast_except(from, r.to_bytes()).await;
                                        tracing::debug!(
                                            %from, hops = r.hops, recipients = n,
                                            "relayed Data"
                                        );
                                    }
                                }
                                IncomingPacket::PathRequest(pr) => {
                                    if tag_cache.try_record(pr.target_hash, pr.tag, now) {
                                        if let Some(r) =
                                            relay::prepare_relayed_path_request(pr, our_transport_id)
                                        {
                                            let n = sender
                                                .broadcast_except(from, r.to_bytes())
                                                .await;
                                            tracing::debug!(
                                                %from, target = %hex::encode(pr.target_hash),
                                                hops = r.hops, recipients = n,
                                                "relayed PathRequest"
                                            );
                                        }
                                    } else {
                                        tracing::trace!(
                                            %from, target = %hex::encode(pr.target_hash),
                                            tag = %hex::encode(pr.tag),
                                            "PathRequest duplicate in tag-cache window, drop"
                                        );
                                    }
                                }
                                IncomingPacket::LinkRequest(_)
                                | IncomingPacket::LinkProof(_)
                                | IncomingPacket::Proof(_) => {
                                    // Link-layer и PROOF пакеты не релеим — Link session-bound,
                                    // PROOF идёт точечно (sender уже знает packet_hash).
                                }
                            }
                        }

                        // 2. Own-handling (consumes packet).
                        match *packet {
                            IncomingPacket::Announce(announce) => {
                                tracing::debug!(%from, "announce from peer");
                                handle_incoming_announce(&announce, &mut path_table, Some(&store));
                            }
                            IncomingPacket::Data(data) => {
                                tracing::debug!(%from, "data from peer");
                                if data.destination_type == min_packet::PacketDestinationType::Link {
                                    handle_incoming_link_data(&data, &mut link_registry);
                                } else {
                                    let proofs = handle_incoming_data(
                                        &data, &me, &my_lxmf_dest.hash, &path_table, Some(&store),
                                    );
                                    for p in proofs {
                                        if let Err(e) = sender.send_to_peer(from, p).await {
                                            tracing::debug!(error = %e, %from, "PROOF send_to_peer failed");
                                        }
                                    }
                                }
                            }
                            IncomingPacket::LinkRequest(lr) => {
                                tracing::info!(%from, link_id = %hex::encode(min_packet::compute_link_id(&lr)), "LR received");
                                handle_incoming_link_request(
                                    &lr,
                                    &me,
                                    &my_lxmf_dest,
                                    &sender,
                                    from,
                                    &mut link_registry,
                                ).await;
                            }
                            IncomingPacket::PathRequest(pr) => {
                                tracing::debug!(
                                    %from,
                                    target = %hex::encode(pr.target_hash),
                                    tag = %hex::encode(pr.tag),
                                    "PathRequest received (own-handling: relay-only, no response)",
                                );
                                // Если transport=on — уже relay'нули выше. Если transport=off —
                                // мы не отвечаем (no path-table responder logic в server-mode).
                                // Полноценный path-responder (мы отвечаем за известные нам dest'ы)
                                // — будущая задача (после 3f).
                            }
                            IncomingPacket::LinkProof(_) => {
                                tracing::debug!(%from, "LP в server-mode не ожидается, игнор");
                            }
                            IncomingPacket::Proof(proof) => {
                                handle_incoming_proof(&proof, &store, &path_table);
                            }
                        }
                    }
                }
            }

            _ = deadline_fut => {
                info!("run-server window elapsed");
                return Ok(());
            }
        }
    }
}

/// AutoInterface-режим: peer discovery через IPv6 link-local multicast + unicast UDP data plane.
///
/// Поведение зеркалит `run_server` (announce + listen + decrypt LXMF), но транспорт другой:
/// нет TCP, есть mcast peer discovery + per-peer unicast UDP. Periodic self-announce шлётся
/// `broadcast`'ом на всех известных пиров.
///
/// Известные ограничения 3d MVP: LR/LP/PathRequest приходящие из AutoInterface не обрабатываются
/// (Link layer и path-request resolver проектировались под TCP-флоу; адаптация под UDP — 3e+).
async fn run_auto(
    identity_name: String,
    device: String,
    aspect: String,
    seconds: u64,
    app_cfg: &Config,
) -> Result<()> {
    use min_transport::auto_iface::{
        compute_multicast_group, find_link_local, start_auto_interface, DiscoveryConfig,
        MulticastAddressType, MulticastScope, PeerEvent, ANNOUNCE_INTERVAL, DEFAULT_DISCOVERY_PORT,
        DEFAULT_GROUP_ID,
    };

    let self_announce_interval = Duration::from_secs(app_cfg.announce.self_interval_secs);

    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let store_p = store_path(&identity_name)?;
    let store = min_store::Store::open(&store_p)
        .with_context(|| format!("open min-store {}", store_p.display()))?;

    let (own_addr, ifindex) = find_link_local(&device)
        .with_context(|| format!("find link-local IPv6 on {device}"))?;

    let mcast_addr = compute_multicast_group(
        DEFAULT_GROUP_ID,
        MulticastAddressType::Temporary,
        MulticastScope::Link,
    );

    let cfg = DiscoveryConfig {
        group_id: DEFAULT_GROUP_ID.to_vec(),
        mcast_addr,
        ifname: device.clone(),
        ifindex,
        own_link_local: own_addr,
        discovery_port: DEFAULT_DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    };

    let mut handle =
        start_auto_interface(cfg).with_context(|| format!("start AutoInterface on {device}"))?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        device = %device,
        own_addr = %own_addr,
        ifindex,
        mcast = %mcast_addr,
        "started run-auto loop"
    );

    let mut path_table = PathTable::new();
    // 3f Stage 4: warm-up PathTable из known_destinations snapshot.
    warm_up_path_table(&store, &mut path_table);

    // LinkRegistry — пустая в auto-mode, потому что LR/LP в auto-mode пока known limit 3d.
    // Сохраняем переменную как stub чтобы handle_incoming_link_data API было однородно.
    let mut link_registry = link_state::LinkRegistry::new();

    let deadline = if seconds == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(seconds))
    };

    let mut announce_tick = tokio::time::interval(self_announce_interval);

    // Path-table GC tick — зеркалит логику run_server.
    let path_ttl = Duration::from_secs(app_cfg.path.ttl_secs);
    let mut path_gc_tick =
        tokio::time::interval(Duration::from_secs(config::PATH_GC_INTERVAL_SECS));
    path_gc_tick.tick().await;

    let mut announce_limiter = announce_rate::AnnounceRateLimiter::new(
        app_cfg.announce.capacity_bps,
        app_cfg.announce.rate_cap_percent,
        Duration::from_secs(app_cfg.announce.window_secs),
    );

    // 3e Task #35: transport-relay для AutoInterface — зеркало run_server.
    let our_transport_id = my_pub.hash();
    let mut tag_cache = relay::TagCache::new();
    if app_cfg.transport.mode != config::TransportMode::Off {
        info!(?app_cfg.transport.mode, "transport relay enabled (auto) — forwarding packets");
    }

    loop {
        let deadline_fut = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = announce_tick.tick() => {
                let raw = build_self_announce(&me, &identity_name, &my_lxmf_dest).to_bytes();
                let bytes = raw.len() as u64;
                let now = std::time::Instant::now();
                let peer_n = handle.live_peer_count().await;
                if peer_n == 0 {
                    tracing::trace!("self-announce skipped: no live peers yet");
                } else if !announce_limiter.can_send(now, bytes) {
                    tracing::warn!(
                        bytes_in_window = announce_limiter.bytes_in_window(now),
                        "announce rate-cap hit, skipping self-announce"
                    );
                } else {
                    let errors = handle.broadcast(&raw).await;
                    if errors.is_empty() {
                        announce_limiter.record_sent(now, bytes);
                        tracing::debug!(peers = peer_n, "self-announce broadcast");
                    } else {
                        for (addr, e) in errors {
                            warn!(%addr, error=?e, "self-announce send failed");
                        }
                    }
                }
            }

            ev = handle.peer_events.recv() => {
                let Some(event) = ev else { return Ok(()) };
                match event {
                    PeerEvent::Connected(state) => {
                        info!(addr=%state.addr, scope_id=state.scope_id, "peer connected (auto)");
                    }
                    PeerEvent::Disconnected(addr) => {
                        info!(%addr, "peer disconnected (auto)");
                    }
                }
            }

            pkt = handle.incoming.recv() => {
                let Some((from, packet)) = pkt else { return Ok(()) };

                // 1. Relay first (transport=on только) — нужно `&packet`.
                if app_cfg.transport.mode != config::TransportMode::Off {
                    let now = std::time::Instant::now();
                    match &packet {
                        IncomingPacket::Announce(a) => {
                            if let Some(r) = relay::prepare_relayed_announce(a, our_transport_id) {
                                let errors = handle.broadcast_except(from, &r.to_bytes()).await;
                                tracing::debug!(%from, hops = r.hops, errors = errors.len(),
                                    "relayed Announce (auto)");
                            }
                        }
                        IncomingPacket::Data(d) => {
                            if let Some(r) = relay::prepare_relayed_data(d, our_transport_id) {
                                let errors = handle.broadcast_except(from, &r.to_bytes()).await;
                                tracing::debug!(%from, hops = r.hops, errors = errors.len(),
                                    "relayed Data (auto)");
                            }
                        }
                        IncomingPacket::PathRequest(pr) => {
                            if tag_cache.try_record(pr.target_hash, pr.tag, now) {
                                if let Some(r) =
                                    relay::prepare_relayed_path_request(pr, our_transport_id)
                                {
                                    let errors =
                                        handle.broadcast_except(from, &r.to_bytes()).await;
                                    tracing::debug!(
                                        %from, target = %hex::encode(pr.target_hash),
                                        hops = r.hops, errors = errors.len(),
                                        "relayed PathRequest (auto)"
                                    );
                                }
                            }
                        }
                        IncomingPacket::LinkRequest(_)
                        | IncomingPacket::LinkProof(_)
                        | IncomingPacket::Proof(_) => {}
                    }
                }

                // 2. Own-handling (consumes packet).
                match packet {
                    IncomingPacket::Announce(announce) => {
                        tracing::debug!(%from, "announce from peer (auto)");
                        handle_incoming_announce(&announce, &mut path_table, Some(&store));
                    }
                    IncomingPacket::Data(data) => {
                        tracing::debug!(%from, "data from peer (auto)");
                        if data.destination_type == min_packet::PacketDestinationType::Link {
                            handle_incoming_link_data(&data, &mut link_registry);
                        } else {
                            // Inbox-write OK; PROOF emit отложен — `from` это Ipv6Addr без
                            // scope_id, отдельный mapping нужен (AutoInterfaceHandle::send_to_peer
                            // требует scope_id). TODO: enrich PeerEvent при wiring auto-mode PROOF.
                            let _proofs = handle_incoming_data(
                                &data, &me, &my_lxmf_dest.hash, &path_table, Some(&store),
                            );
                        }
                    }
                    IncomingPacket::LinkRequest(_) => {
                        tracing::debug!(%from, "LR in auto-mode ignored (3d MVP known limit)");
                    }
                    IncomingPacket::LinkProof(_) => {
                        tracing::debug!(%from, "LP in auto-mode ignored (3d MVP known limit)");
                    }
                    IncomingPacket::PathRequest(pr) => {
                        tracing::debug!(
                            %from,
                            target = %hex::encode(pr.target_hash),
                            "PathRequest received in auto-mode (relay-only handling)",
                        );
                    }
                    IncomingPacket::Proof(proof) => {
                        handle_incoming_proof(&proof, &store, &path_table);
                    }
                }
            }

            _ = path_gc_tick.tick() => {
                let evicted = path_table.gc(std::time::Instant::now(), path_ttl);
                if evicted > 0 {
                    tracing::info!(evicted, remaining = path_table.len(),
                        "path-table GC: evicted stale entries (auto)");
                }
            }

            _ = deadline_fut => {
                info!("run-auto window elapsed");
                return Ok(());
            }
        }
    }
}

/// Initiator side: установить Link с responder'ом.
///
/// 1. Сгенерировать ephemeral identity (X25519 + Ed25519 — для LR обе нужны).
/// 2. Собрать LR с pinned dest_hash и отправить через TCP.
/// 3. Ждать LP (с timeout'ом).
/// 4. Verify подписи через **long-term** Ed25519 pub key responder'а (`--to-pub`).
/// 5. derive_session_key(ECDH(my_ephemeral, responder_x25519_pub), link_id).
/// 6. Логируем session key (для verify сравнения с responder-side).
async fn link_initiator(
    identity_name: String,
    server: String,
    to_hex: String,
    to_pub_hex: String,
    timeout_secs: u64,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;

    let to_bytes = hex::decode(&to_hex).context("--to не hex")?;
    if to_bytes.len() != 16 {
        anyhow::bail!("--to должен быть 16 байт, получено {}", to_bytes.len());
    }
    let mut to_dest = [0u8; 16];
    to_dest.copy_from_slice(&to_bytes);

    let to_pub_bytes = hex::decode(&to_pub_hex).context("--to-pub не hex")?;
    if to_pub_bytes.len() != 64 {
        anyhow::bail!(
            "--to-pub должен быть 64 байта, получено {}",
            to_pub_bytes.len()
        );
    }
    let mut to_pub_arr = [0u8; 64];
    to_pub_arr.copy_from_slice(&to_pub_bytes);
    let responder_pub = PublicIdentity::from_bytes(&to_pub_arr)
        .map_err(|e| anyhow::anyhow!("--to-pub не валидный PublicIdentity: {e}"))?;
    let mut responder_long_term_ed25519_pub = [0u8; 32];
    responder_long_term_ed25519_pub.copy_from_slice(&to_pub_arr[32..]);

    // 1. Ephemeral identity для этого Link'а.
    let ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let mut my_ed25519_pub = [0u8; 32];
    my_ed25519_pub.copy_from_slice(&ephemeral.public().to_bytes()[32..]);

    // 2. Собрать LR.
    let lr = LinkRequest {
        destination_hash: to_dest,
        hops: 0,
        initiator_x25519_pub: my_x25519_pub,
        initiator_ed25519_pub: my_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
    };
    let expected_link_id = compute_link_id(&lr);
    info!(
        from = %me.public().hex_hash(),
        to = %hex::encode(to_dest),
        link_id = %hex::encode(expected_link_id),
        "sending LINK_REQUEST"
    );

    let mut client = TcpAnnounceClient::connect(&server)
        .await
        .with_context(|| format!("connect {server}"))?;

    // Сразу шлём свой identity announce — responder должен знать кто мы для будущего обмена.
    // (Здесь не критично для самого handshake — proof валидируется через --to-pub, не наш.)
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])?;
    let initial_announce = build_self_announce(&me, &identity_name, &my_lxmf_dest);
    client.send_announce(&initial_announce).await.ok();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 3. Отправить LR и ждать LP.
    client.send_link_request(&lr).await.context("send LR")?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let lp = loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            anyhow::bail!("timeout: LRPROOF не получен за {timeout_secs} сек");
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::LinkProof(lp)) if lp.link_id == expected_link_id => break lp,
            Some(IncomingPacket::LinkProof(lp)) => {
                tracing::debug!(
                    received_link_id = %hex::encode(lp.link_id),
                    "LP с чужим link_id, пропускаем (broadcast от responder'а на все peer'ы)"
                );
            }
            Some(_) => continue, // announce/data — игнорируем
            None => continue,    // timeout slice
        }
    };

    // 4. Verify подписи через responder long-term Ed25519 pub.
    let signalling = lp
        .signalling
        .ok_or_else(|| anyhow::anyhow!("LP без signalling — non-compat"))?;
    let signed = signed_data_for_proof(
        &expected_link_id,
        &lp.responder_x25519_pub,
        &responder_long_term_ed25519_pub,
        Some(&signalling),
    );
    if !responder_pub.verify(&signed, &lp.signature) {
        anyhow::bail!("LP signature INVALID — responder не подписан long-term Ed25519 ключом");
    }

    // 5. derive session key.
    let shared = ephemeral.diffie_hellman(&lp.responder_x25519_pub);
    let derived_key = min_crypto::derive_session_key(&shared, &expected_link_id);

    println!("[link established]");
    println!("link_id     : {}", hex::encode(expected_link_id));
    println!("session_key : {} (64 bytes AES_256_CBC)", hex::encode(derived_key));
    println!("signature   : verified ({} bytes)", lp.signature.len());

    info!(
        link_id = %hex::encode(expected_link_id),
        derived_key_preview = %hex::encode(&derived_key[..8]),
        "Link established (initiator side)"
    );

    // 6. Отправить тестовое сообщение через established Link: Token(derived_key)
    //    encrypt поверх UTF-8 текста, обёртка в DataPacket с destination_type=LINK.
    let token = min_crypto::Token::from_derived_key(&derived_key[..])
        .map_err(|e| anyhow::anyhow!("Token::from_derived_key: {e}"))?;
    let plaintext = format!(
        "hello over Link from {} ({}!)",
        identity_name,
        me.public().hex_hash()
    );
    let cipher = token.encrypt(plaintext.as_bytes());
    let link_data = DataPacket::new_for_link(expected_link_id, cipher, 0x00);
    client.send_data(&link_data).await.context("send link data")?;
    println!("link_msg    : {} bytes plaintext отправлено через Link", plaintext.len());

    // Дать responder'у время decrypt'ить и напечатать до закрытия соединения.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.close().await.ok();
    Ok(())
}

/// Responder side: получили LR от initiator'а, генерируем LP и broadcast'им.
///
/// Алгоритм по `RNS.Link.validate_request` + `Link.prove`:
/// 1. Парсим Alice's ephemeral X25519 и Ed25519 pubs из LR.
/// 2. Генерируем СВОИ ephemeral X25519 (через `PrivateIdentity::generate`; Ed25519
///    из identity ниже мы не используем — для proof'а нужен long-term identity).
/// 3. Считаем `link_id` из LR (одинаково с обеих сторон).
/// 4. X25519 DH: shared = ECDH(my_eph_x25519_priv, initiator_x25519_pub).
/// 5. `derived_key = HKDF(shared, salt=link_id, info=b"", 64)`.
/// 6. `signed_data = link_id || my_x25519_pub || my_long_term_Ed25519_pub || signalling`.
/// 7. `signature = my_identity.sign(signed_data)`.
/// 8. Сборка LP и broadcast.
///
/// Закрытие 3b limit (3e Task #30): LP теперь шлётся ТОЛЬКО автору LR через
/// `sender.send_to_peer(from, lp)`, не broadcast'ом всем.
///
/// 3e Task #31: session регистрируется в [`link_state::LinkRegistry`] как
/// `Responder` для участия в keepalive/STALE/teardown watchdog'е.
async fn handle_incoming_link_request(
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    sender: &ServerSender,
    from: std::net::SocketAddr,
    link_registry: &mut link_state::LinkRegistry,
) {
    if lr.destination_hash != my_lxmf_dest.hash {
        tracing::debug!(
            target_hash = %hex::encode(lr.destination_hash),
            my_hash = %hex::encode(my_lxmf_dest.hash),
            "LR не к нашему destination, игнор"
        );
        return;
    }

    let link_id = compute_link_id(lr);
    let my_ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = my_ephemeral.public().encryption_pub_bytes();
    let my_long_term_pub = me.public().to_bytes();
    let mut my_long_term_ed25519_pub = [0u8; 32];
    my_long_term_ed25519_pub.copy_from_slice(&my_long_term_pub[32..]);

    let shared = my_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
    let derived_key = min_crypto::derive_session_key(&shared, &link_id);

    let signalling = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
    let signed = signed_data_for_proof(
        &link_id,
        &my_x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
    );
    let signature = me.sign(&signed);

    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: my_x25519_pub,
        signalling: Some(signalling),
    };

    // Регистрируем session ДО отправки LP — initiator может ответить data-пакетом
    // сразу, мы должны быть готовы decrypt'ить.
    let now = std::time::Instant::now();
    link_registry.insert(link_state::LinkSession {
        link_id,
        derived_key,
        role: link_state::LinkRole::Responder,
        state: link_state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
    });

    info!(
        link_id = %hex::encode(link_id),
        derived_key_preview = %hex::encode(&derived_key[..8]),
        live_links = link_registry.len(),
        peer = %from,
        "Link established (responder side) — sending LRPROOF to initiator"
    );

    if let Err(e) = sender.send_to_peer(from, lp.to_bytes()).await {
        warn!(error = %e, peer = %from, "LP send failed");
    }
}

/// Расшифровать входящий DataPacket-over-Link, диспатч по context.
///
/// Context-семантика (3e Task #31):
/// - `CONTEXT_NONE` (0x00): обычное приложение-data (например LXMF-over-Link).
///   Decrypt → print.
/// - `CONTEXT_KEEPALIVE` (0xFA): payload должен расшифроваться в `[0xFF]`. Тихий
///   refresh `last_inbound`.
/// - `CONTEXT_LINKCLOSE` (0xFC): payload должен расшифроваться в `link_id` (proof
///   владения session key). Закрываем сессию.
///
/// При любом валидном context'е (decrypt прошёл, payload корректный) мы
/// обновляем `last_inbound` — это что keepalive watchdog ОСТАЁТСЯ счастливым.
fn handle_incoming_link_data(data: &DataPacket, registry: &mut link_state::LinkRegistry) {
    let link_id = data.destination_hash;
    let Some(key) = registry.derived_key(&link_id) else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "DataPacket-over-Link: нет live link (чужой или истёкший), игнор"
        );
        return;
    };
    let token = match min_crypto::Token::from_derived_key(&key[..]) {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, "Token::from_derived_key для session key упал");
            return;
        }
    };
    let plain = match token.decrypt(&data.encrypted_token) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "decrypt link data failed");
            return;
        }
    };

    let now = std::time::Instant::now();

    match data.context {
        min_packet::CONTEXT_KEEPALIVE => {
            if plain.as_slice() != [0xFFu8].as_slice() {
                tracing::warn!(
                    link_id = %hex::encode(link_id),
                    "KEEPALIVE с неверным payload (ожидался 0xFF), игнор"
                );
                return;
            }
            registry.note_inbound(&link_id, now);
            tracing::debug!(link_id = %hex::encode(link_id), "KEEPALIVE received");
        }
        min_packet::CONTEXT_LINKCLOSE => {
            if plain.as_slice() != link_id.as_slice() {
                tracing::warn!(
                    link_id = %hex::encode(link_id),
                    "LINKCLOSE с неверным payload (proof не совпал с link_id), игнор"
                );
                return;
            }
            registry.close(&link_id);
            info!(link_id = %hex::encode(link_id), "Link torn down by peer (LINKCLOSE)");
        }
        min_packet::CONTEXT_NONE => {
            registry.note_inbound(&link_id, now);
            println!(
                "[link msg] link_id={} text={}",
                hex::encode(link_id),
                String::from_utf8_lossy(&plain)
            );
        }
        other => {
            registry.note_inbound(&link_id, now);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                context = format!("0x{:02x}", other),
                "DataPacket-over-Link с неизвестным context, refresh keepalive и ignore"
            );
        }
    }
}

/// Собрать AnnouncePacket с нашим LXMF-destination и random_hash.
fn build_self_announce(
    me: &PrivateIdentity,
    identity_name: &str,
    my_lxmf_dest: &Destination,
) -> AnnouncePacket {
    AnnouncePacket::build(
        me,
        my_lxmf_dest,
        generate_random_hash(),
        identity_name.as_bytes(),
    )
}

/// Загрузить snapshot known_destinations с диска и засеять in-RAM PathTable.
/// Записи старше DEFAULT_PATH_TTL пропускаются (de facto startup-GC).
fn warm_up_path_table(store: &min_store::Store, table: &mut PathTable) {
    let now_ms = min_store::now_ms();
    let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
    let loaded = match store.known_dest_load_all() {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "known_dest_load_all failed — warm-up skipped");
            return;
        }
    };
    let mut warmed = 0usize;
    let mut stale = 0usize;
    let now_instant = std::time::Instant::now();
    for kd in loaded {
        if now_ms.saturating_sub(kd.last_seen_ms) > ttl_ms {
            stale += 1;
            continue;
        }
        let pub_id = match PublicIdentity::from_bytes(&kd.identity_pub) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "warm-up: bad identity_pub, skip");
                continue;
            }
        };
        let entry = min_path::PathEntry {
            public_identity: pub_id,
            hops: kd.hops,
            transport_id: kd.next_hop,
            app_data: Vec::new(),
            last_seen: now_instant,
        };
        table.seed(kd.dest_hash, entry);
        warmed += 1;
    }
    if warmed + stale > 0 {
        info!(warmed, stale, "PathTable warm-up from disk");
    }
}

fn handle_incoming_announce(
    announce: &AnnouncePacket,
    table: &mut PathTable,
    store: Option<&min_store::Store>,
) {
    match announce.verify() {
        Ok(pub_id) => {
            let display = if announce.app_data.is_empty() {
                String::new()
            } else {
                format!(" name={}", String::from_utf8_lossy(&announce.app_data))
            };
            println!(
                "[announce] destination={} identity={}{}",
                hex::encode(announce.destination_hash),
                pub_id.hex_hash(),
                display
            );
            // 3f Stage 4: persist в known_destinations для warm-up при следующем старте.
            if let Some(s) = store {
                let entry = min_store::known_dest::KnownDest {
                    dest_hash: announce.destination_hash,
                    identity_pub: pub_id.to_bytes().to_vec(),
                    next_hop: announce.transport_id,
                    hops: announce.hops,
                    last_seen_ms: min_store::now_ms(),
                };
                if let Err(e) = s.known_dest_upsert(&entry) {
                    warn!(error = %e, "known_dest_upsert failed");
                }
            }
            table.record(announce, pub_id);
        }
        Err(e) => warn!(error = %e, "rejected invalid announce"),
    }
}

/// Обработка входящего DATA-пакета.
///
/// Возвращает PROOF-байты для отправки обратно отправителю (через `send_to_peer`).
/// Может быть 0, 1 (только Packet-PROOF — decrypt OK, LXMF parse/verify FAIL),
/// или 2 (Packet+LXMF — полная цепочка валидна).
///
/// При `Some(store)` и успешной LXMF-верификации — пишет inbox-row.
fn handle_incoming_data(
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; 16],
    table: &PathTable,
    store: Option<&min_store::Store>,
) -> Vec<Vec<u8>> {
    let mut proofs_out: Vec<Vec<u8>> = Vec::new();
    if data.destination_hash != *my_lxmf_dest_hash {
        // Не для нас (через relay летит чужой трафик) — игнорируем.
        return proofs_out;
    }

    // Вычисляем packet_hash до decrypt, по wire-байтам.
    let raw = data.to_bytes();
    let packet_hash = match min_packet::compute_packet_hash(&raw) {
        Some(h) => h,
        None => {
            warn!("compute_packet_hash: buffer too short");
            return proofs_out;
        }
    };

    let plaintext = match min_crypto::decrypt(me, &data.encrypted_token) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "не смогли расшифровать data к нашему destination");
            return proofs_out;
        }
    };

    // Packet-PROOF: decrypt прошёл, базовая authenticity-к-получателю OK.
    proofs_out.push(
        min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, me)
            .to_bytes(),
    );

    let lxmf = match min_lxmf::parse(&plaintext) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "не смогли распарсить LXMF");
            return proofs_out;
        }
    };

    let source_pub: Option<PublicIdentity> = table
        .destinations()
        .find_map(|(_, entry)| {
            (entry.public_identity.hash() == lxmf.source_hash)
                .then(|| entry.public_identity.clone())
        });

    let verified = match &source_pub {
        Some(pub_id) => min_lxmf::verify(&lxmf, pub_id, &plaintext).is_ok(),
        None => false,
    };

    let verify_status = if verified {
        "verified"
    } else if source_pub.is_none() {
        "UNKNOWN-SOURCE"
    } else {
        "VERIFY-FAIL"
    };

    println!(
        "[lxmf {}] from={} ts={} text={}",
        verify_status,
        hex::encode(lxmf.source_hash),
        lxmf.timestamp,
        String::from_utf8_lossy(&lxmf.content)
    );

    if verified {
        // LXMF-PROOF — content signature verify прошёл.
        proofs_out.push(
            min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Lxmf, me)
                .to_bytes(),
        );
        if let Some(s) = store {
            let title: Option<&[u8]> = if lxmf.title.is_empty() {
                None
            } else {
                Some(lxmf.title.as_slice())
            };
            if let Err(e) =
                s.inbox_insert(lxmf.source_hash, title, &lxmf.content, min_store::now_ms())
            {
                warn!(error = %e, "inbox_insert failed");
            }
        }
    }

    proofs_out
}

/// Однократно отправить LXMF-сообщение к destination.
///
/// Если `to_pub_hex.is_none()` — отправляет path-request и ждёт path-response
/// (announce от relay) с матчем `destination_hash == to`. Reference RNS:
/// `Transport.py::request_path`, `PATH_REQUEST_TIMEOUT=15s`.
async fn send(
    identity_name: String,
    server: String,
    to_hex: String,
    to_pub_hex: Option<String>,
    text: String,
    path_timeout_secs: u64,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;

    let to_bytes = hex::decode(&to_hex).context("--to не hex")?;
    if to_bytes.len() != 16 {
        anyhow::bail!("--to должен быть 16 байт (32 hex chars), получено {}", to_bytes.len());
    }
    let mut to_arr = [0u8; 16];
    to_arr.copy_from_slice(&to_bytes);

    // Persistent connection: announce + (path-request) + data в одном TCP. rnsd удаляет path
    // при закрытии TCP, так что если разделить — data придёт от «unknown peer».
    let mut client = TcpAnnounceClient::connect(&server).await?;

    // 1. Свой announce — обеспечивает рreverse-path для recipient (rnsd должен знать обратный путь).
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])?;
    let initial_announce = AnnouncePacket::build(
        &me,
        &my_lxmf_dest,
        generate_random_hash(),
        identity_name.as_bytes(),
    );
    client.send_announce(&initial_announce).await.context("send sender announce")?;
    info!(my_dest = %hex::encode(my_lxmf_dest.hash), "sent sender announce");
    tokio::time::sleep(Duration::from_millis(500)).await; // дать rnsd commit

    // 2. Получить публичный ключ адресата (из CLI или через path-request).
    let recipient_pub = match to_pub_hex {
        Some(hex) => {
            let bytes = hex::decode(&hex).context("--to-pub не hex")?;
            if bytes.len() != 64 {
                anyhow::bail!("--to-pub должен быть 64 байта (128 hex chars), получено {}", bytes.len());
            }
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            PublicIdentity::from_bytes(&arr)
                .map_err(|e| anyhow::anyhow!("--to-pub не валидный PublicIdentity: {e}"))?
        }
        None => resolve_via_path_request_with_retries(
            &mut client,
            to_arr,
            Duration::from_secs(path_timeout_secs),
        )
        .await
        .context("path-request → path-response")?,
    };

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let lxmf_bytes = min_lxmf::build(&me, to_arr, timestamp, text.as_bytes());
    let envelope = min_crypto::encrypt(&recipient_pub, &lxmf_bytes);
    let packet = DataPacket::new(to_arr, envelope, 0x00);

    info!(
        from = %me.public().hex_hash(),
        to = %hex::encode(to_arr),
        bytes = lxmf_bytes.len(),
        "sending LXMF"
    );

    let wire = packet.to_bytes();
    let packet_hash = min_packet::compute_packet_hash(&wire)
        .context("compute_packet_hash на собственном wire-буфере")?;

    // 3f: outbox-first. Открываем per-identity store, фиксируем сообщение и mapping
    // packet_hash → outbox_id для входящего PROOF. claim_due сразу промоут'ит запись
    // в `in_flight` (attempts=1). Если send упадёт — mark_failed с adaptive backoff.
    let store_p = store_path(&identity_name)?;
    let mut store = min_store::Store::open(&store_p)
        .with_context(|| format!("open min-store {}", store_p.display()))?;
    let now_ms = min_store::now_ms();
    let outbox_id = store.outbox_insert(to_arr, &wire, now_ms)?;
    let _due = store.outbox_claim_due(now_ms, 16)?;
    store.proof_record_outgoing(packet_hash, outbox_id, to_arr, now_ms)?;
    info!(
        outbox_id,
        packet_hash = %hex::encode(packet_hash),
        "outbox row inserted, proof_index recorded"
    );

    info!(
        wire_bytes = wire.len(),
        flags = format!("0x{:02x}", wire[0]),
        first_24_hex = %hex::encode(&wire[..24.min(wire.len())]),
        "data packet wire preview"
    );
    if let Err(e) = client.send_data(&packet).await {
        let backoff = min_store::retry::next_backoff(1);
        let retry_at = backoff.map(|d| now_ms + d.as_millis() as i64);
        store
            .outbox_mark_failed(outbox_id, retry_at, &format!("send_data: {e}"))
            .ok();
        return Err(e).context("send data");
    }

    // PROOF-wait: ждём 5 секунд packet/lxmf PROOF на том же TCP. Receive loop matches
    // by packet_hash; mark_delivered обновляет статус. Если ничего не пришло — row
    // остаётся in_flight; будущий scheduler-tick (run_server) подберёт через next_backoff.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut got_packet = false;
    let mut got_lxmf = false;
    loop {
        if got_lxmf {
            break;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await {
            Ok(Some(IncomingPacket::Proof(proof))) if proof.packet_hash == packet_hash => {
                if !proof.verify(&recipient_pub) {
                    tracing::warn!("PROOF signature invalid against recipient_pub — ignore");
                    continue;
                }
                match proof.kind {
                    min_packet::ProofKind::Packet if !got_packet => {
                        store
                            .outbox_mark_delivered(
                                outbox_id,
                                min_store::outbox::ProofKind::Packet,
                            )
                            .ok();
                        got_packet = true;
                        info!("Packet-PROOF received → outbox in 'delivered_packet'");
                    }
                    min_packet::ProofKind::Lxmf => {
                        store
                            .outbox_mark_delivered(
                                outbox_id,
                                min_store::outbox::ProofKind::Lxmf,
                            )
                            .ok();
                        got_lxmf = true;
                        info!("LXMF-PROOF received → outbox in 'delivered_lxmf'");
                    }
                    _ => {}
                }
            }
            Ok(Some(other)) => {
                tracing::trace!(?other, "non-PROOF in send-wait loop, ignore");
            }
            Ok(None) => {}
            Err(min_transport::ClientError::PeerClosed) => break,
            Err(e) => {
                tracing::warn!(error = %e, "recv during PROOF wait");
                break;
            }
        }
    }

    if !got_packet && !got_lxmf {
        info!("LXMF sent (no PROOF within 5s — outbox stays in_flight)");
    }
    client.close().await.ok();
    Ok(())
}

/// Сгенерировать 16-байтовый случайный tag для path-request
/// (`Identity.get_random_hash()` — `TRUNCATED_HASHLENGTH/8 = 16` байт).
fn random_tag() -> [u8; 16] {
    let mut out = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

/// Reference: `RNS/Transport.py: PATHFINDER_R = 1` (числу retries; всего попыток = R+1).
pub const PATHFINDER_R: u32 = 1;
/// `PATHFINDER_G = 5` сек — grace между попытками.
pub const PATHFINDER_G: Duration = Duration::from_secs(5);
/// `PATHFINDER_RW = 0.5` сек — random jitter, чтобы избежать sync flood'а.
pub const PATHFINDER_RW_MS: u64 = 500;

/// Resolve через path-request с retries (3e Task #34, G4).
///
/// Logic: до `PATHFINDER_R + 1 = 2` попыток. Между ними sleep `PATHFINDER_G + jitter(0..RW)`.
/// Per-attempt timeout = `per_attempt`. Возвращает `PublicIdentity` первой удачной попытки
/// или ошибку, если все попытки превышены.
async fn resolve_via_path_request_with_retries(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; 16],
    per_attempt: Duration,
) -> Result<PublicIdentity> {
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..=PATHFINDER_R {
        match resolve_via_path_request(client, target_hash, per_attempt).await {
            Ok(id) => {
                if attempt > 0 {
                    info!(attempt, "path-request succeeded after retry");
                }
                return Ok(id);
            }
            Err(e) => {
                if attempt < PATHFINDER_R {
                    let jitter_ms = rand::thread_rng().gen_range(0..=PATHFINDER_RW_MS);
                    let grace = PATHFINDER_G + Duration::from_millis(jitter_ms);
                    warn!(
                        attempt,
                        next_retry_in_ms = grace.as_millis() as u64,
                        error = %e,
                        "path-request attempt failed, retrying"
                    );
                    tokio::time::sleep(grace).await;
                } else {
                    warn!(attempt, error = %e, "path-request final attempt failed");
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("path-request: no attempts ran (programming error)")))
}

/// Отправить path-request на `target_hash` и дождаться announce от relay с матчем
/// `destination_hash == target_hash`. Принимает оба context'а (NONE / PATH_RESPONSE)
/// и оба header (HEADER_1 / HEADER_2) — `verify()` + dest-match является основным gate'ом.
async fn resolve_via_path_request(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; 16],
    timeout: Duration,
) -> Result<PublicIdentity> {
    let tag = random_tag();
    let pr = min_packet::PathRequest::new(target_hash, tag);
    info!(
        target = %hex::encode(target_hash),
        tag = %hex::encode(tag),
        timeout_s = timeout.as_secs(),
        "sending path-request",
    );
    client.send_path_request(&pr).await.context("send path-request")?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            anyhow::bail!(
                "path-request timeout {}s — relay не вернул announce для {}",
                timeout.as_secs(),
                hex::encode(target_hash),
            );
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::Announce(announce)) => {
                if announce.destination_hash != target_hash {
                    tracing::debug!(
                        got = %hex::encode(announce.destination_hash),
                        want = %hex::encode(target_hash),
                        "announce от другого destination, пропускаем",
                    );
                    continue;
                }
                let verified = announce
                    .verify()
                    .map_err(|e| anyhow::anyhow!("path-response announce.verify: {e}"))?;
                info!(
                    is_path_response = announce.is_path_response,
                    hops = announce.hops,
                    identity = %verified.hex_hash(),
                    "path-response received",
                );
                return Ok(verified);
            }
            Some(other) => {
                tracing::debug!(?other, "пакет не announce, пропускаем");
            }
            None => {
                anyhow::bail!(
                    "path-request timeout {}s (recv_packet returned None)",
                    timeout.as_secs()
                );
            }
        }
    }
}

/// Обработка входящего PROOF-пакета: lookup в proof_index, verify подписи, mark_delivered.
///
/// Tolerant к шуму: незнакомые PROOFs (наш proof_index не содержит этот packet_hash)
/// — тихо игнорируем (это нормально, PROOFs могут прилетать «соседям» через broadcast'ы).
fn handle_incoming_proof(
    proof: &min_packet::ProofPacket,
    store: &min_store::Store,
    path_table: &PathTable,
) {
    let outbox_id = match store.proof_lookup(proof.packet_hash) {
        Ok(Some(id)) => id,
        Ok(None) => {
            tracing::trace!(
                packet_hash = %hex::encode(proof.packet_hash),
                "PROOF для неизвестного packet_hash — игнор"
            );
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "proof_lookup failed");
            return;
        }
    };

    let outbox = match store.outbox_get(outbox_id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            tracing::warn!(outbox_id, "proof_index указывает на отсутствующий outbox row");
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "outbox_get failed");
            return;
        }
    };

    let entry = match path_table.get(&outbox.dest_hash) {
        Some(e) => e,
        None => {
            tracing::debug!(
                dest = %hex::encode(outbox.dest_hash),
                outbox_id,
                "нет identity в path-table для verify PROOF — игнор"
            );
            return;
        }
    };

    if !proof.verify(&entry.public_identity) {
        tracing::warn!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            kind = ?proof.kind,
            "PROOF signature invalid"
        );
        return;
    }

    let store_kind = match proof.kind {
        min_packet::ProofKind::Packet => min_store::outbox::ProofKind::Packet,
        min_packet::ProofKind::Lxmf => min_store::outbox::ProofKind::Lxmf,
    };
    match store.outbox_mark_delivered(outbox_id, store_kind) {
        Ok(()) => {
            tracing::info!(
                outbox_id,
                kind = ?proof.kind,
                dest = %hex::encode(outbox.dest_hash),
                "PROOF verified → outbox marked delivered"
            );
        }
        Err(e) => tracing::warn!(error = %e, outbox_id, "outbox_mark_delivered failed"),
    }
}

fn generate_random_hash() -> [u8; 10] {
    // 5 случайных байт + 5 байт UNIX time (big-endian) — формат reference RNS.
    let mut out = [0u8; 10];
    rand::thread_rng().fill_bytes(&mut out[..5]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let bytes = now.to_be_bytes();
    out[5..].copy_from_slice(&bytes[3..8]); // последние 5 байт big-endian секунд
    out
}
