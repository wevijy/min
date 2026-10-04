// SPDX-License-Identifier: Apache-2.0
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
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use min_crypto::obfs::StaticKey;
use min_identity::storage::{load_identity, save_identity};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::handlers::{build_self_announce, generate_random_hash};
use min_node::pathfinder::resolve_via_path_request_with_retries;
use min_node::prop_peer::{DELIVERY_ASPECT, LXMF_APP_NAME, PROPAGATION_ASPECT};
use min_node::{
    node_loop, CancellationToken, EventSink, NodeCommand, NodeContext, NodeEvent, SendStatus,
};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkRequest, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_transport::tls::TlsIdentity;
use min_transport::{
    ClientObfs, Iface, IncomingPacket, MultiTransport, ObfsParams, ServerObfs, TcpAnnounceClient,
};
use tracing::info;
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
        #[arg(long, default_value = DELIVERY_ASPECT)]
        aspect: String,
        /// Сколько секунд работать. 0 = бесконечно (до Ctrl-C или закрытия peer).
        #[arg(long, default_value_t = 0)]
        seconds: u64,
        /// NET-RENDEZVOUS §3.8.4 п.6: dest-hash узла (`id=` из ссылки
        /// `min://node?…`), если она была дана. Заявлен только вместе с
        /// `--server` (клиентский режим — сверять "того, кто ответил" имеет
        /// смысл только на стороне, которая подключается). После коннекта
        /// запрашивается path к этому хешу тем же механизмом, что уже решает
        /// `send --to` без `--to-pub` (`resolve_via_path_request_with_retries`):
        /// адрес сверяется с частью А PQ-бандла по Link'у (TASK-207), так что
        /// подменивший IP MITM без приватных ключей его не подделает. Не дождались за `--id-timeout` — узел
        /// не подтверждён, `run` завершается ошибкой (fail-closed), а не
        /// продолжает молча без проверки.
        // `conflicts_with_all` рядом с `requires`, не вместо: сам по себе
        // `requires = "server"` не отклоняет `--expect-id --listen …` без
        // `--server` (проверено репродукцией на clap 4.6 — `requires` не
        // срабатывает, когда рядом уже занят конфликтующий с `server` слот),
        // а `--listen`/`--auto` с ожиданием id от ответившего не имеют
        // смысла в принципе (сверяем того, к кому подключились МЫ).
        #[arg(long, requires = "server", conflicts_with_all = ["listen", "auto"])]
        expect_id: Option<String>,
        /// Таймаут ожидания подтверждения `--expect-id` (path-response).
        #[arg(long, default_value_t = 15)]
        id_timeout: u64,
        /// Serve only through the `n1` wrapper, with the key and
        /// ranges of `<identity>.wrap` (created by `node-link --wrap`).
        #[arg(long, requires = "listen", conflicts_with_all = ["server", "auto"])]
        wrap: bool,
        /// The link's `w=` value; the connection is wrapped and
        /// fails rather than falls back to plain TCP.
        #[arg(long, requires = "server", conflicts_with_all = ["listen", "auto"])]
        wrapper: Option<String>,
        /// Serve `t1` — the `n1` wrapper inside TLS, with the
        /// certificate of `<identity>.tls` (created by `node-link --tls`).
        #[arg(long, requires = "listen", conflicts_with_all = ["server", "auto", "wrap"])]
        tls: bool,
        /// The link's `k=` — pin of the node's TLS key (`t1` only).
        #[arg(long, requires = "wrapper")]
        pin: Option<String>,
        /// The link's `s=` — TLS server name to send (`t1` only).
        #[arg(long, requires = "wrapper")]
        sni: Option<String>,
        /// The public `ip:port` this wrapped node announces,
        /// so saved links follow it when the address rotates. Needs `--wrap`
        /// or `--tls`: the client trusts it only after that key answers there.
        #[arg(long, requires = "listen")]
        public_endpoint: Option<std::net::SocketAddr>,
    },
    /// NET-RENDEZVOUS item 1: печатает ссылку `min://node?h=&p=&id=&n=` (§3.8)
    /// на текущий узел — для раздачи желающим подключиться.
    NodeLink {
        /// Имя persistent identity (`~/.config/min/<name>.identity`).
        #[arg(long)]
        identity: String,
        /// Публичный host, по которому узел слушает: IPv4, IPv6 или DNS-имя.
        #[arg(long)]
        host: String,
        /// Порт. Обязателен — дефолта нет (§3.8.2 п.1): общий дефолт сам
        /// стал бы сигнатурой, по которой Min можно было бы блокировать.
        #[arg(long)]
        port: u16,
        /// Метка `n=` — подпись того, кто даёт ссылку, НЕ имя узла (§3.8.4 п.7).
        #[arg(long)]
        label: Option<String>,
        /// Add `w=` — the `n1` wrapper of this node. The key and
        /// ranges are made once and kept in `<identity>.wrap`; serve them
        /// with `run --listen --wrap`.
        #[arg(long)]
        wrap: bool,
        /// `w=t1…&k=…` — the wrapper inside TLS. The certificate is
        /// made once for `--host` and kept in `<identity>.tls`; serve it with
        /// `run --listen --tls`.
        #[arg(long, conflicts_with = "wrap")]
        tls: bool,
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
        /// Текст сообщения (UTF-8).
        #[arg(long)]
        text: String,
        /// Seconds to wait for the delivery proof. The node finds the
        /// recipient, pulls its bundle and pairs with it within this window;
        /// past it the message stays in the outbox.
        #[arg(long, default_value_t = 60)]
        timeout: u64,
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
    // The desktop TLS stack for `t1` links.
    min_transport::install_tls_connector(std::sync::Arc::new(
        min_transport::tls::OpensslConnector::new().context("OpenSSL client")?,
    ));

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
            expect_id,
            id_timeout,
            wrap,
            wrapper,
            tls,
            pin,
            sni,
            public_endpoint,
        } => match (server, listen, auto) {
            (Some(s), None, false) => {
                let expect_id = parse_expect_id(expect_id)?;
                let wrapper = wrapper
                    .map(|w| ClientObfs::parse(&w)?.with_tls_fields(pin.as_deref(), sni.as_deref()))
                    .transpose()
                    .context("--wrapper")?;
                run_client(
                    identity,
                    s,
                    aspect,
                    seconds,
                    &cfg,
                    expect_id,
                    Duration::from_secs(id_timeout),
                    wrapper,
                )
                .await
            }
            (None, Some(l), false) => {
                let wrap = if tls {
                    Some(load_wrap_state(&identity)?.with_tls(&load_tls_identity(&identity)?)?)
                } else if wrap {
                    Some(load_wrap_state(&identity)?)
                } else {
                    None
                };
                let mut cfg = cfg.clone();
                cfg.announce.endpoint = endpoint_hint(wrap.as_ref(), public_endpoint)?;
                run_server(identity, l, aspect, seconds, cfg, wrap).await
            }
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
            text,
            timeout,
        } => send(identity, server, to, text, timeout, &cfg).await,
        Command::Link {
            identity,
            server,
            to,
            to_pub,
            timeout,
        } => link_initiator(identity, server, to, to_pub, timeout).await,
        Command::PropagationStats { identity } => propagation_stats_cmd(identity, &cfg),
        Command::NodeLink {
            identity,
            host,
            port,
            label,
            wrap,
            tls,
        } => node_link(identity, host, port, label, wrap, tls, &cfg),
    }
}

/// Путь к persistent identity-файлу по имени.
fn identity_path(name: &str) -> Result<PathBuf> {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("не удалось определить config-директорию")?;
    Ok(base.join("min").join(format!("{name}.identity")))
}

/// File of the node's `n1` wrapper state, next to its identity.
fn wrap_state_path(name: &str) -> Result<PathBuf> {
    Ok(identity_path(name)?.with_extension("wrap"))
}

/// Load the node's wrapper state; `run --listen --wrap` never makes one, so
/// the served key is always the one some link already carries.
fn load_wrap_state(name: &str) -> Result<ServerObfs> {
    let path = wrap_state_path(name)?;
    let state = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "read {} — create it with `node-link --wrap`",
            path.display()
        )
    })?;
    ServerObfs::from_state(&state).with_context(|| format!("parse {}", path.display()))
}

/// The endpoint hint of a wrapped node. A plain node has no
/// key to prove the address with, so `--public-endpoint` without a wrapper
/// is refused rather than announced unverifiable.
fn endpoint_hint(
    wrap: Option<&ServerObfs>,
    public: Option<std::net::SocketAddr>,
) -> Result<Option<min_node::profile::EndpointHint>> {
    let Some(addr) = public else {
        return Ok(None);
    };
    let wrap = wrap.context("--public-endpoint needs --wrap or --tls")?;
    Ok(Some(min_node::profile::EndpointHint {
        node_key: wrap.public_key(),
        addr,
    }))
}

/// Write a new file only its owner can read (mode 0600): it holds a
/// secret key. An existing file is never overwritten.
fn create_secret_file(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Name of the database key file, next to `messages.db`.
const DB_KEY_FILE: &str = "db.key";

/// Where the node's database key lives: next to its database.
fn db_key_path(name: &str) -> Result<PathBuf> {
    let db = store_path(name)?;
    Ok(db.with_file_name(DB_KEY_FILE))
}

/// Load the database key, or make one if there is none yet.
///
/// The file holds 64 hex characters and must be a regular file only its
/// owner can read or write: a key the group can read is refused rather
/// than used, so a mistaken `chmod` does not pass silently.
fn load_or_create_db_key(path: &std::path::Path) -> Result<[u8; 32]> {
    use std::os::unix::fs::PermissionsExt;

    if !path.exists() {
        let key: [u8; 32] = rand::random();
        create_secret_file(path, &hex::encode(key))?;
        return Ok(key);
    }
    let meta =
        std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        anyhow::bail!(
            "{} is readable by others — run `chmod 600 {}`",
            path.display(),
            path.display()
        );
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = hex::decode(text.trim()).with_context(|| format!("parse {}", path.display()))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{} must hold 64 hex characters", path.display()))
}

/// Open the node's database under its key, encrypting a plain one on the
/// way.
fn open_node_store(name: &str) -> Result<min_store::Store> {
    let key = load_or_create_db_key(&db_key_path(name)?)?;
    min_node::node::open_store(&store_path(name)?, key)
}

/// Load the node's wrapper state, or make and store a new one.
fn load_or_create_wrap_state(name: &str) -> Result<ServerObfs> {
    let path = wrap_state_path(name)?;
    if path.exists() {
        return load_wrap_state(name);
    }
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())?;
    create_secret_file(&path, &obfs.to_state())?;
    eprintln!("created wrapper state: {}", path.display());
    Ok(obfs)
}

/// File of the node's TLS key and certificate, next to its identity.
fn tls_state_path(name: &str) -> Result<PathBuf> {
    Ok(identity_path(name)?.with_extension("tls"))
}

/// Load the node's TLS key and certificate; `run --listen --tls` never
/// makes them, so the served key is the one some link pins.
fn load_tls_identity(name: &str) -> Result<TlsIdentity> {
    let path = tls_state_path(name)?;
    let pem = std::fs::read_to_string(&path)
        .with_context(|| format!("read {} — create it with `node-link --tls`", path.display()))?;
    TlsIdentity::from_pem(&pem).with_context(|| format!("parse {}", path.display()))
}

/// Load the node's TLS key and certificate, or make a self-signed pair for
/// `host` and store it.
fn load_or_create_tls_identity(name: &str, host: &str) -> Result<TlsIdentity> {
    let path = tls_state_path(name)?;
    if path.exists() {
        return load_tls_identity(name);
    }
    let identity = TlsIdentity::generate(host.trim_start_matches('[').trim_end_matches(']'))?;
    create_secret_file(&path, &identity.to_pem()?)?;
    eprintln!("created TLS certificate: {}", path.display());
    Ok(identity)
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

/// NET-RENDEZVOUS item 1: печатает `min://node?h=&p=&id=&n=` (§3.8.1) для
/// текущего узла.
///
/// `w` (`--wrap` → `n1`, `--tls` → `t1`) and, for `t1`, the pin `k` come from
/// the node's own state, so the printed link matches what `run` serves. The
/// link goes to stdout, its QR (§3.8.8) to stderr, so `> file` keeps the link
/// alone.
///
/// `id` включается только при `propagation.enabled`: по формату (§3.8.1)
/// поле означает "dest-hash узла для propagation", а без этой роли узлу
/// нечего в нём сообщать.
fn node_link(
    identity_name: String,
    host: String,
    port: u16,
    label: Option<String>,
    wrap: bool,
    tls: bool,
    cfg: &Config,
) -> Result<()> {
    if port == 0 {
        anyhow::bail!("--port обязателен и должен быть в диапазоне 1..65535 (§3.8.2 п.1)");
    }
    if host.trim().is_empty() {
        anyhow::bail!("--host не может быть пустым");
    }

    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let pub_id = me.public();

    let id_hex = if cfg.propagation.enabled {
        let dest = Destination::single_input(&pub_id, LXMF_APP_NAME, &[PROPAGATION_ASPECT])?;
        Some(dest.hex_hash())
    } else {
        None
    };

    let (wrapper, pin) = if tls {
        let identity = load_or_create_tls_identity(&identity_name, &host)?;
        let obfs = load_or_create_wrap_state(&identity_name)?.with_tls(&identity)?;
        (Some(obfs.link_value()), Some(identity.pin_hex()?))
    } else if wrap {
        (
            Some(load_or_create_wrap_state(&identity_name)?.link_value()),
            None,
        )
    } else {
        (None, None)
    };
    let link = format_node_link(
        &host,
        port,
        wrapper.as_deref(),
        pin.as_deref(),
        id_hex.as_deref(),
        label.as_deref(),
    );
    println!("{link}");
    eprintln!("{}", render_link_qr(&link)?);

    // §3.8.8: без transport=on узел path другим не отдаёт — та же настройка,
    // на которой стенд А молча ничего не доставлял.
    if cfg.transport.mode != min_node::config::TransportMode::On {
        eprintln!(
            "warning: transport.mode != \"on\" — узел не отдаёт path другим \
             участникам, ссылка как rendezvous бесполезна (§3.8.8)"
        );
    }
    if !cfg.propagation.enabled {
        eprintln!(
            "note: propagation.enabled = false — `id` в ссылку не включён \
             (роль почтового узла выключена, §3.8.1)"
        );
    }
    Ok(())
}

/// Собирает `min://node?h=&p=&id=&n=` (§3.8.1) из уже готовых частей — чистая
/// функция, отделённая от [`node_link`] ради unit-тестов без identity/FS.
fn format_node_link(
    host: &str,
    port: u16,
    wrapper: Option<&str>,
    pin: Option<&str>,
    id_hex: Option<&str>,
    label: Option<&str>,
) -> String {
    let mut uri = format!("min://node?h={}&p={port}", encode_query_value(host));
    if let Some(w) = wrapper {
        uri.push_str("&w=");
        uri.push_str(&encode_query_value(w));
    }
    if let Some(k) = pin {
        uri.push_str("&k=");
        uri.push_str(k);
    }
    if let Some(id) = id_hex {
        uri.push_str("&id=");
        uri.push_str(id);
    }
    if let Some(n) = label.filter(|n| !n.is_empty()) {
        uri.push_str("&n=");
        uri.push_str(&encode_query_value(n));
    }
    uri
}

/// The link as a terminal QR code (§3.8.8): the phone scans it in
/// "Add node" instead of retyping a 64-hex pin. Light modules are drawn,
/// so it reads on the usual dark terminal.
fn render_link_qr(link: &str) -> Result<String> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::new(link.as_bytes()).context("link does not fit a QR code")?;
    Ok(code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build())
}

/// Percent-encode значения query-параметра ссылки `min://node?…`. Симметрично
/// `URLDecoder.decode(_, "UTF-8")` на приёмнике (`NodeUri.kt`): тот трактует
/// литеральный `+` как пробел, поэтому `+` экранируется наравне с прочими
/// небезопасными байтами — не только зарезервированные символы RFC 3986.
fn encode_query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `--expect-id` (NET-RENDEZVOUS item 2) → `[u8; ADDRESS_LEN]`. Та же ширина,
/// что у `id=` в `NodeUri.kt` (`AddressWidth.HEX_CHARS`, не литерал — иначе
/// проверка соврала бы зелёным после следующего расширения адреса).
fn parse_expect_id(raw: Option<String>) -> Result<Option<[u8; ADDRESS_LEN]>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let bytes = hex::decode(&raw).context("--expect-id не hex")?;
    if bytes.len() != ADDRESS_LEN {
        anyhow::bail!(
            "--expect-id должен быть {ADDRESS_LEN} байт ({} hex chars), получено {}",
            ADDRESS_LEN * 2,
            bytes.len()
        );
    }
    let mut arr = [0u8; ADDRESS_LEN];
    arr.copy_from_slice(&bytes);
    Ok(Some(arr))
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
#[allow(clippy::too_many_arguments)]
async fn run_client(
    identity_name: String,
    server: String,
    aspect: String,
    seconds: u64,
    cfg: &Config,
    expect_id: Option<[u8; ADDRESS_LEN]>,
    id_timeout: Duration,
    wrapper: Option<ClientObfs>,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &lxmf_aspects)?;

    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;

    // NET-RENDEZVOUS item 2 (§3.8.4 п.6): `id` из ссылки задан — сверяем, что
    // на проводе действительно тот узел. Тот же механизм, что у телефона
    // (`connect_tcp_peer` в min-ffi): короткоживущий пробник ДО узла.
    // Подпись announce'а доказывает только core-ключ, поэтому адрес затем
    // сверяется с частью А PQ-бандла по Link'у (TASK-207) — подделать
    // конкретный `id`, не имея его приватных ключей, MITM-узел не может. Не
    // дождались за `id_timeout` — "узел не подтверждён", узел не стартует
    // (fail-closed), а не продолжает молча без защиты.
    if let Some(expect) = expect_id {
        let mut probe = TcpAnnounceClient::connect_obfs(&server, ifac.clone(), wrapper.as_ref())
            .await
            .with_context(|| format!("connect {server}"))?;
        let verified = resolve_via_path_request_with_retries(&mut probe, expect, id_timeout).await;
        probe.close().await.ok();
        match verified {
            Ok(responder) => info!(
                id = %hex::encode(expect),
                identity = %responder.hex_hash(),
                "NET-RENDEZVOUS: узел подтверждён — id из ссылки совпал с ответившим"
            ),
            Err(e) => anyhow::bail!(
                "узел не подтверждён: dest_hash {} из ссылки не ответил за {id_timeout:?}: {e}",
                hex::encode(expect)
            ),
        }
    }

    // A full node, as `--listen` runs: a single packet opens only under a
    // pair this node holds (TASK-170 §8), and the pairs live in its store.
    let client = min_transport::connect_supervised_obfs(&server, ifac, wrapper)
        .await
        .with_context(|| format!("connect {server}"))?;
    let store = open_node_store(&identity_name)?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        server = %server,
        store = %store_path(&identity_name)?.display(),
        "started run-client loop"
    );

    let my_propagation_dest = if cfg.propagation.enabled {
        Destination::single_input(&me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT]).ok()
    } else {
        None
    };
    node_loop(
        MultiTransport::new(vec![Iface::Client(client)]),
        NodeContext {
            clock: Default::default(),
            identity_name,
            me,
            my_lxmf_dest,
            my_propagation_dest,
            store,
            seconds,
            config: cfg.clone(),
            events_tx: None,
            shutdown: None,
            commands: None,
        },
    )
    .await
}

/// Длинноживущий процесс в режиме TCP-сервера (наш узел listen'ит, peer'ы connect'ятся к нам).
async fn run_server(
    identity_name: String,
    listen_addr: String,
    aspect: String,
    seconds: u64,
    cfg: Config,
    wrap: Option<ServerObfs>,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &lxmf_aspects)?;

    let store = open_node_store(&identity_name)?;

    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;
    let server = min_transport::serve_obfs(&listen_addr, ifac, wrap)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;

    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        listen = %server.local_addr,
        store = %store_path(&identity_name)?.display(),
        "started run-server loop"
    );

    let my_propagation_dest = if cfg.propagation.enabled {
        Destination::single_input(&me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT]).ok()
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
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &lxmf_aspects)?;

    let store = open_node_store(&identity_name)?;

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
        Destination::single_input(&me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT]).ok()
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
    let store = open_node_store(&identity_name)?;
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
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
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
    let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let initial_announce = build_self_announce(
        &me,
        &min_node::profile::encode(&identity_name, "", None),
        &my_lxmf_dest,
        min_node::Clock::real(),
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
    text: String,
    timeout_secs: u64,
    cfg: &Config,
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

    let store = open_node_store(&identity_name)?;
    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;
    let client = min_transport::tcp_client::connect_persistent(&server, ifac)
        .await
        .with_context(|| format!("connect {server}"))?;
    let outcome = send_via_node(
        identity_name,
        me,
        store,
        cfg.clone(),
        Iface::Client(client),
        to_arr,
        text,
        Duration::from_secs(timeout_secs),
    )
    .await?;
    match outcome {
        SendOutcome::Delivered(kind) => {
            println!("delivered   : {kind:?} proof");
            Ok(())
        }
        SendOutcome::StoredOnNode => {
            println!("stored      : the propagation node holds it for the recipient");
            Ok(())
        }
        SendOutcome::Failed(reason) => anyhow::bail!("send failed: {reason}"),
        SendOutcome::TimedOut(last) => anyhow::bail!(
            "no delivery proof within {timeout_secs}s (last status: {last:?}); \
             the message stays in this identity's outbox"
        ),
    }
}

/// Where a `send` ended, as the node reported it.
#[derive(Debug, PartialEq)]
enum SendOutcome {
    Delivered(min_packet::ProofKind),
    StoredOnNode,
    Failed(String),
    /// No terminal status in time; the last one seen, if any.
    TimedOut(Option<SendStatus>),
}

/// How long `send` still waits for the LXMF proof once the packet proof
/// came: the two travel back to back.
const LXMF_PROOF_GRACE: Duration = Duration::from_secs(5);

/// Send one message through a node of its own over `iface`, and stop the
/// node once the send ends or `timeout` passes.
///
/// The node does what a phone does: it pulls the recipient's bundle,
/// starts or reuses a pair and seals under it (TASK-170 §8). A classic
/// envelope, which the CLI used to build here, no longer opens anywhere.
#[allow(clippy::too_many_arguments)]
async fn send_via_node(
    identity_name: String,
    me: PrivateIdentity,
    store: min_store::Store,
    config: Config,
    iface: Iface,
    to: [u8; ADDRESS_LEN],
    text: String,
    timeout: Duration,
) -> Result<SendOutcome> {
    let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(1024);
    let (commands_tx, commands_rx) = tokio::sync::mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let node = tokio::spawn(node_loop(
        MultiTransport::new(vec![iface]),
        NodeContext {
            clock: Default::default(),
            identity_name,
            me,
            my_lxmf_dest,
            my_propagation_dest: None,
            store,
            seconds: 0,
            config,
            events_tx: Some(EventSink::test(events_tx)),
            shutdown: Some(shutdown.clone()),
            commands: Some(commands_rx),
        },
    ));

    let send_id = "cli-send".to_string();
    commands_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: to,
            title: Vec::new(),
            content: text.into_bytes(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .context("node stopped before the send")?;

    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut last = None;
    let outcome = loop {
        let event = match tokio::time::timeout_at(deadline, events_rx.recv()).await {
            Err(_) => {
                break match last {
                    Some(SendStatus::Delivered { kind }) => SendOutcome::Delivered(kind),
                    last => SendOutcome::TimedOut(last),
                }
            }
            Ok(None) => break SendOutcome::Failed("node stopped".into()),
            Ok(Some(event)) => event,
        };
        let NodeEvent::SendReceipt {
            send_id: id,
            status,
        } = event
        else {
            continue;
        };
        if id != send_id {
            continue;
        }
        info!(?status, "send status");
        match status {
            SendStatus::Delivered {
                kind: min_packet::ProofKind::Lxmf,
            } => break SendOutcome::Delivered(min_packet::ProofKind::Lxmf),
            SendStatus::Delivered { .. } => {
                deadline = deadline.min(tokio::time::Instant::now() + LXMF_PROOF_GRACE);
                last = Some(status);
            }
            SendStatus::StoredOnNode => break SendOutcome::StoredOnNode,
            SendStatus::Failed { reason } => break SendOutcome::Failed(reason),
            status => last = Some(status),
        }
    };

    shutdown.cancel();
    node.await.context("node task")??;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hint names the key of the served wrapper, and a
    /// plain node cannot announce one.
    #[test]
    fn endpoint_hint_carries_the_served_key_and_needs_a_wrapper() {
        let wrap = ServerObfs::new(
            min_crypto::obfs::StaticKey::generate(),
            min_transport::obfs::ObfsParams::random(),
        )
        .unwrap();
        let addr: std::net::SocketAddr = "198.51.100.4:4242".parse().unwrap();
        let hint = endpoint_hint(Some(&wrap), Some(addr)).unwrap().unwrap();
        assert_eq!(hint.addr, addr);
        // `w=n1.<pub>.…`: the hint names the key the link names.
        let link = wrap.link_value();
        assert_eq!(
            Some(hex::encode(hint.node_key).as_str()),
            link.split('.').nth(1)
        );
        assert!(endpoint_hint(Some(&wrap), None).unwrap().is_none());
        assert!(endpoint_hint(None, Some(addr)).is_err());
    }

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

    // NET-RENDEZVOUS item 1: `min-cli node-link`.

    /// Минимальная ссылка — без `id` (propagation выключен) и без `n`
    /// (метка не задана): §3.8.1 пример 1, "открытый TCP".
    #[test]
    fn node_link_minimal_has_no_id_or_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, None, None);
        assert_eq!(uri, "min://node?h=203.0.113.7&p=443");
    }

    /// The longest link `node-link` prints (`t1` + pin + id + label) still
    /// renders as one square code: every row the same width, two modules
    /// per row, quiet zone included.
    #[test]
    fn the_longest_node_link_renders_as_a_square_qr() {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let link = format_node_link(
            "2001:db8::1",
            65535,
            Some(&obfs.link_value()),
            Some(&"a".repeat(64)),
            Some(&"b".repeat(48)),
            Some("thirty-two-characters-label-here"),
        );
        let qr = render_link_qr(&link).unwrap();
        let rows: Vec<Vec<char>> = qr.lines().map(|l| l.chars().collect()).collect();
        let width = rows[0].len();
        assert!(rows.iter().all(|r| r.len() == width), "ragged rows");
        assert_eq!(rows.len(), width.div_ceil(2), "not square: {width} wide");
    }

    /// `id` идёт сразу после `p`, до `n` — тот же порядок, что в §3.8.1.
    #[test]
    fn node_link_carries_the_wrapper_verbatim() {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let w = obfs.link_value();
        let uri = format_node_link("203.0.113.7", 443, Some(&w), None, None, None);
        assert_eq!(uri, format!("min://node?h=203.0.113.7&p=443&w={w}"));
        let carried = uri.split("&w=").nth(1).unwrap();
        assert_eq!(
            ClientObfs::parse(carried).unwrap(),
            ClientObfs::parse(&w).unwrap()
        );
    }

    #[test]
    fn node_link_carries_the_tls_pin_after_the_wrapper() {
        let identity = TlsIdentity::generate("203.0.113.7").unwrap();
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())
            .unwrap()
            .with_tls(&identity)
            .unwrap();
        let (w, k) = (obfs.link_value(), identity.pin_hex().unwrap());
        let uri = format_node_link("203.0.113.7", 443, Some(&w), Some(&k), None, None);
        assert_eq!(uri, format!("min://node?h=203.0.113.7&p=443&w={w}&k={k}"));
        let client = ClientObfs::parse(&w)
            .unwrap()
            .with_tls_fields(Some(&k), None)
            .unwrap();
        assert_eq!(client.tls().unwrap().pin, Some(identity.pin().unwrap()));
    }

    #[test]
    fn node_link_includes_id_when_given() {
        let id = "a".repeat(min_identity::ADDRESS_LEN * 2);
        let uri = format_node_link("203.0.113.7", 443, None, None, Some(&id), None);
        assert_eq!(uri, format!("min://node?h=203.0.113.7&p=443&id={id}"));
    }

    /// Пустая метка — то же самое, что метки нет (`NodeUri.kt` тоже читает
    /// отсутствие `n=` как `label = ""`, симметрия не должна нарушаться
    /// лишним `&n=` без содержимого).
    #[test]
    fn node_link_omits_empty_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, None, Some(""));
        assert_eq!(uri, "min://node?h=203.0.113.7&p=443");
    }

    /// Не-ASCII метка (кириллица, план §3.8.1 пример "Коля") — percent-encoded
    /// UTF-8 байты, симметрично `URLDecoder.decode(_, "UTF-8")` на приёмнике.
    #[test]
    fn node_link_percent_encodes_non_ascii_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, None, Some("Коля"));
        assert_eq!(
            uri,
            "min://node?h=203.0.113.7&p=443&n=%D0%9A%D0%BE%D0%BB%D1%8F"
        );
    }

    /// IPv6-хост в `%5B…%5D` (§3.8.1: "IPv6 в ссылке в `%5B…%5D`") —
    /// `encode_query_value` не знает о хостах отдельно, но `[`/`:`/`]` не
    /// входят в unreserved-набор и потому кодируются сами по себе.
    #[test]
    fn node_link_encodes_ipv6_brackets() {
        let uri = format_node_link("[2001:db8::1]", 4242, None, None, None, None);
        assert_eq!(uri, "min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=4242");
    }

    /// `+` — единственный "безопасный по RFC 3986, но опасный для
    /// `URLDecoder`" символ: тот декодирует его как пробел
    /// (`application/x-www-form-urlencoded`), поэтому буквальный `+` в метке
    /// обязан уйти в `%2B`, а не остаться как есть.
    #[test]
    fn encode_query_value_escapes_plus() {
        assert_eq!(encode_query_value("a+b"), "a%2Bb");
    }

    /// unreserved-набор (буквы/цифры/`-_.~`) проходит без изменений.
    #[test]
    fn encode_query_value_passes_unreserved_through() {
        assert_eq!(encode_query_value("abc-XYZ_09.~"), "abc-XYZ_09.~");
    }

    // NET-RENDEZVOUS item 2: `--expect-id`.

    #[test]
    fn parse_expect_id_none_is_none() {
        assert!(parse_expect_id(None).unwrap().is_none());
    }

    #[test]
    fn parse_expect_id_accepts_address_width_hex() {
        let hex_id = "ab".repeat(min_identity::ADDRESS_LEN);
        let parsed = parse_expect_id(Some(hex_id)).unwrap().unwrap();
        assert_eq!(parsed, [0xABu8; min_identity::ADDRESS_LEN]);
    }

    /// Не `ADDRESS_LEN` (24 Б = 48 hex) — константа алгоритма адреса, не
    /// литерал 48: ловится тем же приёмом, что уже используют
    /// `ContactUriTest`/`NodeUriTest` на Kotlin-стороне.
    #[test]
    fn parse_expect_id_rejects_wrong_width() {
        assert!(parse_expect_id(Some("ab".repeat(min_identity::ADDRESS_LEN - 1))).is_err());
        assert!(parse_expect_id(Some("ab".repeat(min_identity::ADDRESS_LEN + 1))).is_err());
    }

    #[test]
    fn parse_expect_id_rejects_non_hex() {
        assert!(parse_expect_id(Some("zz".repeat(min_identity::ADDRESS_LEN))).is_err());
    }

    /// A scratch directory of its own per test.
    fn scratch_dir(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("min-cli-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// No key file yet: one is made, owner-only, and the next load returns
    /// the same key.
    #[test]
    fn db_key_is_created_owner_only_and_reloaded() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch_dir("key-create").join(DB_KEY_FILE);
        let made = load_or_create_db_key(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(load_or_create_db_key(&path).unwrap(), made);
    }

    /// A key file the group or others can read is refused, not used.
    #[test]
    fn db_key_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch_dir("key-mode").join(DB_KEY_FILE);
        load_or_create_db_key(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_or_create_db_key(&path).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }

    /// Anything but 64 hex characters is refused.
    #[test]
    fn db_key_malformed_is_refused() {
        use std::os::unix::fs::OpenOptionsExt;
        let path = scratch_dir("key-malformed").join(DB_KEY_FILE);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::fs::write(&path, "ab".repeat(31)).unwrap();
        assert!(load_or_create_db_key(&path).is_err());
    }

    /// The database opened with the key is encrypted on disk: no plain
    /// SQLite header, and it does not open without the key.
    #[test]
    fn store_opened_with_the_key_is_encrypted() {
        let dir = scratch_dir("store-key");
        let key = load_or_create_db_key(&dir.join(DB_KEY_FILE)).unwrap();
        let db = dir.join("messages.db");
        {
            let store = min_node::node::open_store(&db, key).unwrap();
            store
                .outbox_insert([7u8; min_identity::ADDRESS_LEN], b"wire", 1)
                .unwrap();
        }
        let bytes = std::fs::read(&db).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        assert!(min_store::Store::open(&db, None)
            .and_then(|s| s.outbox_list(10))
            .is_err());
    }

    /// `send` runs a node of its own (TASK-170 §8): it pulls the listening
    /// node's bundle, sends under the secure session and returns on the LXMF
    /// proof; the recipient gets the text verified. The classic envelope it
    /// used to build here opens nowhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_delivers_through_a_node() {
        let dir = scratch_dir("send-node");
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let bob_dest = bob_lxmf.hash;
        let server = min_transport::serve_obfs("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let addr = server.local_addr.to_string();
        let (bob_tx, mut bob_rx) = tokio::sync::mpsc::channel(1024);
        let bob_node = tokio::spawn(node_loop(
            MultiTransport::new(vec![Iface::Server(server)]),
            NodeContext {
                clock: Default::default(),
                identity_name: "bob".into(),
                me: bob,
                my_lxmf_dest: bob_lxmf,
                my_propagation_dest: None,
                store: min_store::Store::open(dir.join("bob.db"), None).unwrap(),
                seconds: 0,
                config: Config::default(),
                events_tx: Some(min_node::EventSink::test(bob_tx)),
                shutdown: None,
                commands: None,
            },
        ));

        let alice_db = dir.join("alice.db");
        let client = min_transport::tcp_client::connect_persistent(&addr, None)
            .await
            .unwrap();
        let outcome = send_via_node(
            "alice".into(),
            PrivateIdentity::generate(),
            min_store::Store::open(&alice_db, None).unwrap(),
            Config::default(),
            Iface::Client(client),
            bob_dest,
            "through a node".into(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SendOutcome::Delivered(min_packet::ProofKind::Lxmf));

        let mut received = Vec::new();
        while let Ok(event) = bob_rx.try_recv() {
            if let min_node::NodeEvent::LxmfReceived {
                content, verified, ..
            } = event
            {
                received.push((content, verified));
            }
        }
        assert_eq!(received, vec![(b"through a node".to_vec(), true)]);

        bob_node.abort();
    }
}
