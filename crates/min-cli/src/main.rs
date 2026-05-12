//! `min` — CLI для Min (privacy-first mesh-мессенджер).
//!
//! Subcommands:
//! - `identity-create` — сгенерировать persistent identity, сохранить в `~/.config/min/<name>.identity`.
//! - `identity-show` — показать hash identity (по имени из файла или эфемерной).
//! - `announce` — подключиться к серверу, отправить announce, закрыть.
//! - `listen` — подключиться к серверу, печатать входящие announce.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use min_identity::storage::{load_identity, save_identity};
use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::TcpAnnounceClient;
use rand::RngCore;
use tracing::info;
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
