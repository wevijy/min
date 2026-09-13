//! `min` — CLI для Min (privacy-first mesh-мессенджер).
//!
//! Subcommands:
//! - `identity-create` — сгенерировать persistent identity, сохранить в `~/.config/min/<name>.identity`.
//! - `identity-show` — показать hash identity (по имени из файла или эфемерной).
//! - `announce` — подключиться к серверу, отправить announce, закрыть.
//! - `listen` — подключиться к серверу, печатать входящие announce.
//! - `run` — длинноживущий процесс: announce + listen + decrypt incoming LXMF.
//! - `send` — однократная отправка LXMF-сообщения к destination.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::ADDRESS_LEN;
use std::io::IsTerminal;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use min_identity::storage::{load_identity, save_identity};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::handlers::{
    build_self_announce, generate_random_hash, handle_incoming_announce, handle_incoming_data,
};
use min_node::pathfinder::resolve_via_path_request_with_retries;
use min_node::{node_loop, NodeContext};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkRequest, MODE_AES256_CBC, RNS_MTU,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_transport::{Iface, IncomingPacket, MultiTransport, TcpAnnounceClient};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Канонический путь конфига на десктопе: `$XDG_CONFIG_HOME/min/config.toml`.
fn xdg_config_path() -> Result<PathBuf> {
    let base =
        dirs::config_dir().ok_or_else(|| anyhow::anyhow!("не удалось определить config dir"))?;
    Ok(base.join("min").join("config.toml"))
}

#[derive(Parser, Debug)]
#[command(
    name = "min",
    version,
    about = "Min — privacy-first mesh-мессенджер (Шаг 1c CLI)"
)]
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
        /// Печатать мнемонику, даже когда stdout не терминал (CI/скрипт:
        /// 12 слов уедут в лог вместе с выводом).
        #[arg(long, default_value_t = false)]
        allow_non_tty: bool,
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
        /// Запустить AutoInterface (multicast peer discovery). Every suitable
        /// interface is adopted; `--device` pins a single one.
        /// Mutually exclusive c `--server` и `--listen`.
        #[arg(long, default_value_t = false, conflicts_with_all = ["server", "listen"])]
        auto: bool,
        /// Имя сетевого интерфейса для AutoInterface (например, `wlan0`).
        /// `IFACE-AUTO-LIMITS` п.2: optional — without it every suitable
        /// interface is adopted (`iface::select_all_auto_interfaces`).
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
    /// `PROP-NODE-STATS-ABSENT`: снимок propagation-очереди по запросу —
    /// сколько строк лежит, сколько байт, скольким получателям, когда
    /// пришла самая старая. Раньше единственный способ был читать
    /// tracing-лог `"propagation queue"` (GC-тик, раз в цикл); здесь то же
    /// число сразу. "Кто заливает" не отвечается — таблица `propagation_queue`
    /// эту метадату не хранит по построению.
    PropagationStats {
        /// Имя persistent identity, чья БД читается
        /// (`~/.config/min/<name>/messages.db`).
        #[arg(long)]
        identity: String,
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
        Command::IdentityCreate {
            name,
            force,
            allow_non_tty,
        } => identity_create(name, force, allow_non_tty),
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
            (None, Some(l), false) => run_server(identity, l, aspect, seconds, cfg.clone()).await,
            (None, None, true) => run_auto(identity, device, aspect, seconds, cfg.clone()).await,
            (None, None, false) => Err(anyhow::anyhow!(
                "одно из --server, --listen или --auto обязательно"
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
        Command::PropagationStats { identity } => propagation_stats_cmd(identity, &cfg),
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

/// Куда позволено печатать 12-словную мнемонику. Перенаправленный stdout
/// неотличим от терминала для печатающего, а в CI или под супервизором он —
/// файл лога. Решение принимается ДО генерации: фразу после неё не
/// восстановить (sealed-entropy CLI не персистит).
fn check_mnemonic_sink(stdout_is_terminal: bool, allow_non_tty: bool) -> Result<()> {
    if stdout_is_terminal || allow_non_tty {
        return Ok(());
    }
    Err(anyhow::anyhow!(
        "stdout не терминал: 12-словная мнемоника уехала бы в лог, \
         а identity без неё не восстановить. Запустите в терминале либо \
         передайте --allow-non-tty, если вывод пишется осознанно."
    ))
}

fn identity_create(name: String, force: bool, allow_non_tty: bool) -> Result<()> {
    check_mnemonic_sink(std::io::stdout().is_terminal(), allow_non_tty)?;
    let path = identity_path(&name)?;
    let (id, phrase) = PrivateIdentity::generate_with_mnemonic();
    save_identity(&path, &id, force)
        .with_context(|| format!("сохранение identity в {}", path.display()))?;
    println!("created identity: {}", id.public().hex_hash());
    println!("path: {}", path.display());
    // CLI = dev-инструмент без device-DEK: sealed-entropy НЕ персистим
    // (plaintext entropy at-rest недопустим). Мнемонику печатаем сейчас —
    // единственный момент её получить через CLI.
    println!(
        "\nBACKUP MNEMONIC (12 words) — write it down now, it is the ONLY way\nto recover this identity (not stored by the CLI):\n  {phrase}"
    );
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
        None => (
            PrivateIdentity::generate(),
            "ephemeral (not saved)".to_string(),
        ),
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

    let mut client = TcpAnnounceClient::connect(&server, None)
        .await
        .with_context(|| format!("connect {server}"))?;
    client
        .send_announce(&packet)
        .await
        .context("send announce")?;

    // Дадим серверу время обработать перед закрытием.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.close().await.ok();

    info!("announce sent");
    Ok(())
}

async fn listen(server: String, seconds: u64) -> Result<()> {
    let mut client = TcpAnnounceClient::connect(&server, None)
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
            // ANNOUNCE-A5: `min listen` — наблюдательный режим без store'а и
            // path-table'а, проверять адрес нечем (`None`). Печатаемый
            // `identity` — хеш core-ключей визитки, НЕ адрес: адрес рядом,
            // в `destination`.
            Ok(Some(packet)) => match packet.verify(None) {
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
                if deadline
                    .map(|d| tokio::time::Instant::now() >= d)
                    .unwrap_or(false)
                {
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

    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;
    let mut client = TcpAnnounceClient::connect(&server, ifac)
        .await
        .with_context(|| format!("connect {server}"))?;

    // Initial self-announce при подключении: handshake-like, чтобы peer мог
    // нам сразу слать LXMF без ожидания periodic-цикла.
    let initial_announce = build_self_announce(
        &me,
        &min_node::profile::encode(&identity_name, "", None),
        &my_lxmf_dest,
    );
    client
        .send_announce(&initial_announce)
        .await
        .context("send initial announce")?;
    let mut last_announce = tokio::time::Instant::now();

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        "started run loop"
    );

    let mut path_table = PathTable::new();
    // Replay-кэш живёт НАД циклом: пере-создание на каждой итерации обнулило
    // бы память и сделало проверку бессмысленной.
    let mut nonce_tracker = min_node::nonce_cache::NonceTracker::new();
    // `PKT-F10b`: политика приёма в propagation-очередь. У `run_client` нет
    // store'а ⇒ конверт дропается раньше самой проверки, но гейт строится из
    // того же конфига, что у узла: политика не должна расходиться по путям.
    let gate = min_node::propagation::PropagationGate::from_config(&cfg.propagation);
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
                let _ = handle_incoming_announce(
                    min_node::Clock::real(),
                    &announce,
                    &mut path_table,
                    None,
                );
            }
            Ok(Some(IncomingPacket::Data(data))) => {
                // run_client не открывает Store — без inbox-write и без PROOF emit.

                let _ = handle_incoming_data(
                    min_node::Clock::real(),
                    &data,
                    &me,
                    &my_lxmf_dest.hash,
                    None,
                    &path_table,
                    None,
                    true, // FT-net4: background_delivery (CLI без locked-store)
                    &gate,
                    &mut nonce_tracker,
                );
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
            Ok(Some(IncomingPacket::PreauthFragment(_))) => {
                // S6-A4c: pre-Link PQ-handshake фрагмент — обрабатывается только
                // полным node_loop'ом (PreauthGuard), не CLI client-mode.
                tracing::debug!("PreauthFragment в client-mode не поддерживается, игнор");
            }
            Ok(None) => {} // recv-таймаут, продолжаем — проверим пора ли ре-announce
            Err(min_transport::ClientError::PeerClosed) => {
                warn!("peer closed connection, exiting run");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }

        if last_announce.elapsed() >= self_announce_interval {
            let announce = build_self_announce(
                &me,
                &min_node::profile::encode(&identity_name, "", None),
                &my_lxmf_dest,
            );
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
    cfg: Config,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let store_p = store_path(&identity_name)?;
    let store = min_node::node::open_store(&store_p)?;

    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;
    let server = min_transport::serve(&listen_addr, ifac)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        listen = %server.local_addr,
        store = %store_p.display(),
        "started run-server loop"
    );

    let my_propagation_dest = if cfg.propagation.enabled {
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).ok()
    } else {
        None
    };
    node_loop(
        MultiTransport::new(vec![Iface::Server(server)]),
        NodeContext {
            clock: Default::default(),
            identity_name,
            me,
            my_lxmf_dest,
            my_propagation_dest,
            store,
            seconds,
            config: cfg,
            events_tx: None,
            shutdown: None,
            commands: None,
        },
    )
    .await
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
    device: Option<String>,
    aspect: String,
    seconds: u64,
    app_cfg: Config,
) -> Result<()> {
    use min_transport::auto_iface::{
        discovery_config_for, find_all_auto_interfaces, find_link_local, start_auto_interface,
    };

    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let store_p = store_path(&identity_name)?;
    let store = min_node::node::open_store(&store_p)?;

    // `IFACE-AUTO-LIMITS` п.2 / `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: имя
    // интерфейса больше не обязано приходить от человека, а без явного имени
    // адаптируются ВСЕ пригодные, а не один. Явный `--device` остаётся и
    // имеет приоритет — это эквивалент `allowed_interfaces` эталона, только
    // сужающий список ровно до одного имени.
    let adopted: Vec<(String, Ipv6Addr, u32)> = match device {
        Some(name) => {
            let (addr, idx) = find_link_local(&name)
                .with_context(|| format!("find link-local IPv6 on {name}"))?;
            vec![(name, addr, idx)]
        }
        None => find_all_auto_interfaces().context("подобрать интерфейсы для AutoInterface")?,
    };

    // `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: группа из `[auto_iface]`, а не
    // из публичной константы RNS. Не задана — провод прежний.
    let group_id = app_cfg.auto_iface_group_id();
    let cfgs: Vec<_> = adopted
        .iter()
        .map(|(name, addr, idx)| discovery_config_for(&group_id, name.clone(), *idx, *addr))
        .collect();

    // Снимаем ДО передачи: `start_auto_interface` конфиги забирает, а в лог
    // они нужны — по ним видно, на какой группе и каких интерфейсах стоит узел.
    let device_names: Vec<&str> = adopted.iter().map(|(name, _, _)| name.as_str()).collect();
    let mcast_addr = cfgs[0].mcast_addr;

    // IFAC на data-плече Wi-Fi (`IFACE-AUTO-LIMITS` п.1) — тот же резолв из
    // конфига, что у TCP-плеч (:422, :549). Без `[interface.*]` c network_name
    // или passphrase это `None`, и провод не меняется.
    let ifac = app_cfg.resolve_ifac().context("resolve IFAC segment")?;
    let handle = start_auto_interface(cfgs, ifac)
        .with_context(|| format!("start AutoInterface on {device_names:?}"))?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        devices = ?device_names,
        mcast = %mcast_addr,
        "started run-auto loop"
    );

    let my_propagation_dest = if app_cfg.propagation.enabled {
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).ok()
    } else {
        None
    };
    node_loop(
        MultiTransport::new(vec![Iface::Auto(handle)]),
        NodeContext {
            clock: Default::default(),
            identity_name,
            me,
            my_lxmf_dest,
            my_propagation_dest,
            store,
            seconds,
            config: app_cfg,
            events_tx: None,
            shutdown: None,
            commands: None,
        },
    )
    .await
}

/// `PROP-NODE-STATS-ABSENT`: человекочитаемый снимок propagation-очереди.
/// Форматирование отделено от I/O (как [`link_established_report`]) — тест
/// не открывает Store. "Кто заливает" сюда не входит и входить не может:
/// таблица `propagation_queue` колонки загружающего не имеет (см. док
/// [`min_store::propagation::PropagationStats`]).
fn format_propagation_stats(
    enabled: bool,
    max_queue_bytes: i64,
    stats: &min_store::propagation::PropagationStats,
) -> String {
    let oldest = match stats.oldest_received_at_ms {
        Some(ms) => ms.to_string(),
        None => "-- (очередь пуста)".to_string(),
    };
    format!(
        "propagation queue\n\
         enabled   : {enabled}\n\
         rows      : {}\n\
         bytes     : {} / {max_queue_bytes} (max_queue_bytes)\n\
         dests     : {}\n\
         oldest_ms : {oldest}\n",
        stats.rows, stats.bytes, stats.dests,
    )
}

/// `PROP-NODE-STATS-ABSENT`: прочитать propagation-очередь по запросу.
/// Тот же путь Store, что у `run_server`/`send` (SQLite WAL + `busy_timeout`
/// закрывают гонку с работающим узлом) — не нужен отдельный wire-протокол,
/// снимок нужен оператору локально, на той же машине, где лежит БД.
fn propagation_stats_cmd(identity_name: String, cfg: &Config) -> Result<()> {
    let store_p = store_path(&identity_name)?;
    let store = min_node::node::open_store(&store_p)
        .with_context(|| format!("open min-store {}", store_p.display()))?;
    let stats = store.propagation_stats().context("propagation_stats")?;
    print!(
        "{}",
        format_propagation_stats(
            cfg.propagation.enabled,
            cfg.propagation.max_queue_bytes,
            &stats
        )
    );
    Ok(())
}

/// Блок «link established» для stdout. Секретов не несёт: session key печатать
/// нельзя — кто прочитал вывод, расшифровал трафик этого Link'а. Сверку сторон
/// даёт само тестовое сообщение: оно запечатано этим же ключом, и разбор его
/// на responder'е доказывает совпадение сильнее, чем печать hex'а.
fn link_established_report(link_id: &[u8], derived_key: &[u8], sig_len: usize) -> String {
    format!(
        "[link established]\nlink_id     : {}\nsession_key : <redacted, {} bytes>\nsignature   : verified ({sig_len} bytes)\n",
        hex::encode(link_id),
        derived_key.len(),
    )
}

/// Initiator side: установить Link с responder'ом.
///
/// 1. Сгенерировать ephemeral identity (X25519 + Ed25519 — для LR обе нужны).
/// 2. Собрать LR с pinned dest_hash и отправить через TCP.
/// 3. Ждать LP (с timeout'ом).
/// 4. Verify подписи через **long-term** Ed25519 pub key responder'а (`--to-pub`).
/// 5. derive_session_key(ECDH(my_ephemeral, responder_x25519_pub), link_id).
/// 6. Печатаем link_id и факт verify; session key наружу не выводим.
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
    if to_bytes.len() != ADDRESS_LEN {
        anyhow::bail!(
            "--to должен быть {ADDRESS_LEN} байт, получено {}",
            to_bytes.len()
        );
    }
    let mut to_dest = [0u8; ADDRESS_LEN];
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
        restore_marker: None,
        initiator_mlkem_ek: None, // S6-A4b: PQ-leg wiring в Link-SM
    };
    let expected_link_id = compute_link_id(&lr);
    info!(
        from = %me.public().hex_hash(),
        to = %hex::encode(to_dest),
        link_id = %hex::encode(expected_link_id),
        "sending LINK_REQUEST"
    );

    let mut client = TcpAnnounceClient::connect(&server, None)
        .await
        .with_context(|| format!("connect {server}"))?;

    // Сразу шлём свой identity announce — responder должен знать кто мы для будущего обмена.
    // (Здесь не критично для самого handshake — proof валидируется через --to-pub, не наш.)
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])?;
    let initial_announce = build_self_announce(
        &me,
        &min_node::profile::encode(&identity_name, "", None),
        &my_lxmf_dest,
    );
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

    print!(
        "{}",
        link_established_report(&expected_link_id, &derived_key, lp.signature.len())
    );

    info!(
        link_id = %hex::encode(expected_link_id),
        "Link established (initiator side)"
    );

    // 6. Отправить тестовое сообщение через established Link.
    // S4 (WIRE-CRYPTO-2): `seal_link` (XChaCha20-Poly1305) вместо Token+WireToken.
    // Мы — инициатор Link ⇒ dir=Initiator (anti-reflection); flags=0 (не ratchet).
    let plaintext = format!(
        "hello over Link from {} ({}!)",
        identity_name,
        me.public().hex_hash()
    );
    let cipher = min_crypto::seal_link(
        &derived_key,
        &expected_link_id,
        min_crypto::LINK_DIR_INITIATOR,
        0,
        plaintext.as_bytes(),
    );
    let link_data = DataPacket::new_for_link(expected_link_id, cipher, 0x00);
    client
        .send_data(&link_data)
        .await
        .context("send link data")?;
    println!(
        "link_msg    : {} bytes plaintext отправлено через Link",
        plaintext.len()
    );

    // Дать responder'у время decrypt'ить и напечатать до закрытия соединения.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.close().await.ok();
    Ok(())
}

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
    if to_bytes.len() != ADDRESS_LEN {
        anyhow::bail!(
            "--to должен быть {ADDRESS_LEN} байт ({} hex chars), получено {}",
            ADDRESS_LEN * 2,
            to_bytes.len()
        );
    }
    let mut to_arr = [0u8; ADDRESS_LEN];
    to_arr.copy_from_slice(&to_bytes);

    // Persistent connection: announce + (path-request) + data в одном TCP. rnsd удаляет path
    // при закрытии TCP, так что если разделить — data придёт от «unknown peer».
    let mut client = TcpAnnounceClient::connect(&server, None).await?;

    // 1. Свой announce — обеспечивает рreverse-path для recipient (rnsd должен знать обратный путь).
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])?;
    let initial_announce = AnnouncePacket::build(
        &me,
        &my_lxmf_dest,
        generate_random_hash(),
        // Четвёртый сайт того же класса, что закрыл `CLI-ANNOUNCE-RAW-NAME-NO-CAP`
        // на путях `run_client`/`run_auto`: сырое имя мимо `profile::encode` не
        // только обходит потолок, но и разбирается у приёмника ДРУГОЙ веткой
        // (legacy-fallback), то есть визитка одного и того же узла зависела от
        // того, каким подкомандой он представился.
        &min_node::profile::encode(&identity_name, "", None),
    );
    client
        .send_announce(&initial_announce)
        .await
        .context("send sender announce")?;
    info!(my_dest = %hex::encode(my_lxmf_dest.hash), "sent sender announce");
    tokio::time::sleep(Duration::from_millis(500)).await; // дать rnsd commit

    // 2. Получить публичный ключ адресата (из CLI или через path-request).
    let recipient_pub = match to_pub_hex {
        Some(hex) => {
            let bytes = hex::decode(&hex).context("--to-pub не hex")?;
            if bytes.len() != 64 {
                anyhow::bail!(
                    "--to-pub должен быть 64 байта (128 hex chars), получено {}",
                    bytes.len()
                );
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
    let mut store = min_store::Store::open(&store_p, None)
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
                            .outbox_mark_delivered(outbox_id, min_store::outbox::ProofKind::Packet)
                            .ok();
                        got_packet = true;
                        info!("Packet-PROOF received → outbox in 'delivered_packet'");
                    }
                    min_packet::ProofKind::Lxmf => {
                        store
                            .outbox_mark_delivered(outbox_id, min_store::outbox::ProofKind::Lxmf)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Отчёт об установленном Link не несёт session key: кто прочитал stdout
    /// (редирект, tmux-скроллбек, `script`, journal под systemd) — расшифровал
    /// трафик этого Link'а.
    #[test]
    fn link_report_carries_no_session_key() {
        let link_id = [0xAAu8; 16];
        let key = [0x5Cu8; 64];
        let report = link_established_report(&link_id, &key, 64);
        // Справка об исполнении: строка про session_key в отчёте ЕСТЬ,
        // иначе тест зеленел бы на пустом отчёте мимо механизма.
        assert!(report.contains("session_key"), "report: {report}");
        assert!(report.contains(&hex::encode(link_id)), "link_id: {report}");
        assert!(
            !report.contains(&hex::encode(key)),
            "session key утёк в stdout: {report}"
        );
        assert!(
            !report.contains(&hex::encode(&key[..8])),
            "превью ключа утекло в stdout: {report}"
        );
    }

    /// Перенаправленный stdout не отличается от терминала, поэтому решение
    /// принимается до генерации: восстановить фразу после неё нечем.
    #[test]
    fn mnemonic_sink_refuses_non_tty() {
        assert!(check_mnemonic_sink(true, false).is_ok(), "терминал");
        assert!(check_mnemonic_sink(true, true).is_ok(), "терминал + флаг");
        assert!(check_mnemonic_sink(false, true).is_ok(), "явное разрешение");
        assert!(
            check_mnemonic_sink(false, false).is_err(),
            "не-TTY без --allow-non-tty обязан быть отказом"
        );
    }

    /// `PROP-NODE-STATS-ABSENT`: отчёт называет все четыре числа снимка
    /// (перепутанные местами колонки видны, а не гасят друг друга).
    #[test]
    fn propagation_stats_report_shows_queue_snapshot() {
        let stats = min_store::propagation::PropagationStats {
            rows: 3,
            bytes: 900,
            dests: 2,
            oldest_received_at_ms: Some(5_000),
        };
        let report = format_propagation_stats(true, 50_000_000, &stats);
        assert!(report.contains("rows      : 3"), "{report}");
        assert!(report.contains("bytes     : 900 / 50000000"), "{report}");
        assert!(report.contains("dests     : 2"), "{report}");
        assert!(report.contains("oldest_ms : 5000"), "{report}");
    }

    /// Пустая очередь отличается от очереди с эпохой 0 — тот же инвариант,
    /// что у `PropagationStats::oldest_received_at_ms` в `min-store`, здесь
    /// проверен на уровне текста отчёта, а не только структуры.
    #[test]
    fn propagation_stats_report_distinguishes_empty_from_epoch_zero() {
        let stats = min_store::propagation::PropagationStats {
            rows: 0,
            bytes: 0,
            dests: 0,
            oldest_received_at_ms: None,
        };
        let report = format_propagation_stats(false, 0, &stats);
        assert!(report.contains("очередь пуста"), "{report}");
    }
}
