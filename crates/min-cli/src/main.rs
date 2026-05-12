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
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_transport::{IncomingPacket, ServerEvent, ServerHandle, TcpAnnounceClient};
use rand::RngCore;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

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
    /// Один из `--server` (TCP-клиент к удалённому peer'у / rnsd) или `--listen`
    /// (поднять собственный TCP-сервер для входящих peer'ов) обязателен.
    Run {
        /// Имя persistent identity (`~/.config/min/<name>.identity`).
        #[arg(long)]
        identity: String,
        /// Подключиться как клиент к удалённому peer'у/rnsd. Mutually exclusive c `--listen`.
        #[arg(long, conflicts_with = "listen")]
        server: Option<String>,
        /// Поднять TCP-сервер и слушать входящих peer'ов. Mutually exclusive c `--server`.
        #[arg(long, conflicts_with = "server")]
        listen: Option<String>,
        /// Aspect destination для LXMF (по умолчанию "delivery", совместимо с Sideband/Columba).
        #[arg(long, default_value = "delivery")]
        aspect: String,
        /// Сколько секунд работать. 0 = бесконечно (до Ctrl-C или закрытия peer).
        #[arg(long, default_value_t = 0)]
        seconds: u64,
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
        /// Public key получателя (64 байта = 128 hex chars). Должен быть известен заранее
        /// (на этом этапе нет path-discovery через path-request).
        #[arg(long)]
        to_pub: String,
        /// Текст сообщения (UTF-8).
        #[arg(long)]
        text: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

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
            aspect,
            seconds,
        } => match (server, listen) {
            (Some(s), None) => run_client(identity, s, aspect, seconds).await,
            (None, Some(l)) => run_server(identity, l, aspect, seconds).await,
            (None, None) => Err(anyhow::anyhow!(
                "одно из --server или --listen обязательно"
            )),
            (Some(_), Some(_)) => unreachable!("clap conflicts_with предотвращает оба"),
        },
        Command::Send {
            identity,
            server,
            to,
            to_pub,
            text,
        } => send(identity, server, to, to_pub, text).await,
    }
}

/// Путь к persistent identity-файлу по имени.
fn identity_path(name: &str) -> Result<PathBuf> {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("не удалось определить config-директорию")?;
    Ok(base.join("min").join(format!("{name}.identity")))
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
) -> Result<()> {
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
                handle_incoming_announce(&announce, &mut path_table);
            }
            Ok(Some(IncomingPacket::Data(data))) => {
                handle_incoming_data(&data, &me, &my_lxmf_dest.hash, &path_table);
            }
            Ok(None) => {} // recv-таймаут, продолжаем — проверим пора ли ре-announce
            Err(min_transport::ClientError::PeerClosed) => {
                warn!("peer closed connection, exiting run");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }

        if last_announce.elapsed() >= SELF_ANNOUNCE_INTERVAL {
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
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, "lxmf", &lxmf_aspects)?;

    let mut server: ServerHandle = min_transport::serve(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        listen = %server.local_addr,
        "started run-server loop"
    );

    let mut path_table = PathTable::new();
    let deadline = if seconds == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(seconds))
    };

    // Periodic self-announce — wire-compat поведение reference RNS.
    // Reference приложения (Sideband, Nomadnet) вызывают `destination.announce()`
    // периодически на application-уровне; RNS только rate-limit'ит. Здесь —
    // упрощённо, фиксированный интервал. В 3e/4 — конфигурируемо.
    let mut announce_tick = tokio::time::interval(SELF_ANNOUNCE_INTERVAL);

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
                match server.outbound.send(std::sync::Arc::new(raw)) {
                    Ok(n) => tracing::debug!(receivers = n, "self-announce broadcast"),
                    Err(_) => tracing::trace!("self-announce: no subscribers yet"),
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
                    ServerEvent::Packet { from, packet } => match *packet {
                        IncomingPacket::Announce(announce) => {
                            tracing::debug!(%from, "announce from peer");
                            handle_incoming_announce(&announce, &mut path_table);
                        }
                        IncomingPacket::Data(data) => {
                            tracing::debug!(%from, "data from peer");
                            handle_incoming_data(&data, &me, &my_lxmf_dest.hash, &path_table);
                        }
                    },
                }
            }

            _ = deadline_fut => {
                info!("run-server window elapsed");
                return Ok(());
            }
        }
    }
}

/// Интервал periodic self-announce. Reference RNS rate-limit по default'у —
/// `announce_rate_target = 240` сек, но в практике приложения часто шлют чаще.
/// Для 3a тестов 10 сек — компромисс между шумом и UX (peer узнаёт нас быстро).
const SELF_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(10);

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

fn handle_incoming_announce(announce: &AnnouncePacket, table: &mut PathTable) {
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
            table.record(announce, pub_id);
        }
        Err(e) => warn!(error = %e, "rejected invalid announce"),
    }
}

fn handle_incoming_data(
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; 16],
    table: &PathTable,
) {
    if data.destination_hash != *my_lxmf_dest_hash {
        // Не для нас (через relay летит чужой трафик) — игнорируем.
        return;
    }
    let plaintext = match min_crypto::decrypt(me, &data.encrypted_token) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "не смогли расшифровать data к нашему destination");
            return;
        }
    };

    let lxmf = match min_lxmf::parse(&plaintext) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "не смогли распарсить LXMF");
            return;
        }
    };

    // Найти source identity в path table для verify.
    let source_pub: Option<PublicIdentity> = table
        .destinations()
        .find_map(|(_, entry)| (entry.public_identity.hash() == lxmf.source_hash).then(|| entry.public_identity.clone()));

    let verify_status = match &source_pub {
        Some(pub_id) => match min_lxmf::verify(&lxmf, pub_id, &plaintext) {
            Ok(()) => "verified".to_string(),
            Err(e) => format!("VERIFY-FAIL: {e}"),
        },
        None => "UNKNOWN-SOURCE (announce не получен)".to_string(),
    };

    println!(
        "[lxmf {}] from={} ts={} text={}",
        verify_status,
        hex::encode(lxmf.source_hash),
        lxmf.timestamp,
        String::from_utf8_lossy(&lxmf.content)
    );
}

/// Однократно отправить LXMF-сообщение к destination.
async fn send(
    identity_name: String,
    server: String,
    to_hex: String,
    to_pub_hex: String,
    text: String,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;

    let to_bytes = hex::decode(&to_hex).context("--to не hex")?;
    if to_bytes.len() != 16 {
        anyhow::bail!("--to должен быть 16 байт (32 hex chars), получено {}", to_bytes.len());
    }
    let mut to_arr = [0u8; 16];
    to_arr.copy_from_slice(&to_bytes);

    let to_pub_bytes = hex::decode(&to_pub_hex).context("--to-pub не hex")?;
    if to_pub_bytes.len() != 64 {
        anyhow::bail!("--to-pub должен быть 64 байта (128 hex chars), получено {}", to_pub_bytes.len());
    }
    let mut to_pub_arr = [0u8; 64];
    to_pub_arr.copy_from_slice(&to_pub_bytes);
    let recipient_pub = PublicIdentity::from_bytes(&to_pub_arr)
        .map_err(|e| anyhow::anyhow!("--to-pub не валидный PublicIdentity: {e}"))?;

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

    // Persistent connection: announce + data в одном TCP. rnsd удаляет path
    // при закрытии TCP, так что если разделить — data придёт от «unknown peer».
    let mut client = TcpAnnounceClient::connect(&server).await?;

    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])?;
    let initial_announce = AnnouncePacket::build(
        &me,
        &my_lxmf_dest,
        generate_random_hash(),
        identity_name.as_bytes(),
    );
    client.send_announce(&initial_announce).await.context("send sender announce")?;
    tokio::time::sleep(Duration::from_millis(2000)).await;

    let wire = packet.to_bytes();
    info!(
        wire_bytes = wire.len(),
        flags = format!("0x{:02x}", wire[0]),
        first_24_hex = %hex::encode(&wire[..24.min(wire.len())]),
        "data packet wire preview"
    );
    client.send_data(&packet).await.context("send data")?;
    tokio::time::sleep(Duration::from_millis(5000)).await;
    client.close().await.ok();
    info!("LXMF sent");
    Ok(())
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
