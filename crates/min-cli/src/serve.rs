// SPDX-License-Identifier: Apache-2.0
//! TASK-627: `min serve` — a Min node on a VPS in one command, as a
//! Telegram proxy is.
//!
//! Everything the node is lives in one directory (`--home`): its identity,
//! the keys of its wrapper and TLS, its database and the database key, the
//! port and the role it was first started with, and the link it hands out.
//! The first start makes what is missing; a later start finds the same node
//! and prints the same link. Flags given on a start are remembered, so the
//! next start needs none.
//!
//! The node relays the traffic of others, announces itself and answers on
//! its permanent address ([`Config::into_service`]); in the `mail` role it
//! also holds sealed mail for clients who are away.

use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use min_identity::storage::{load_identity, save_identity};
use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, ServiceRole};
use min_node::propagation::peer::{DELIVERY_ASPECT, LXMF_APP_NAME, PROPAGATION_ASPECT};
use min_node::{node_loop, CancellationToken, NodeContext};
use min_transport::{Iface, MultiTransport, ServerObfs};

use super::link_profiles::AlsoProfile;
use tracing::info;

/// `min serve`.
#[derive(clap::Args, Debug)]
pub(crate) struct ServeArgs {
    /// The node's directory: identity, keys, database, port, role, link.
    /// Back it up — it is the node. `~/.local/share/min/serve` by default.
    #[arg(long)]
    home: Option<PathBuf>,
    /// The public address phones reach the node on: IPv4, IPv6 or a DNS
    /// name. Found from the default route when the machine has a public
    /// address; required otherwise.
    #[arg(long)]
    host: Option<String>,
    /// The port; remembered. Without it the first start picks a random
    /// high one: a common default would be a signature to block Min by.
    #[arg(long)]
    port: Option<u16>,
    /// TASK-776: another road to the node in its link,
    /// `[host:]port[/wifi|/cell]`; repeatable and remembered (given again,
    /// the list is replaced). Without a host the node listens on that port
    /// too; with one, the road is the operator's (a second address, a
    /// forward). `--also 443/wifi` serves closed Wi-Fi that lets only 443
    /// out, while the random high port stays first.
    #[arg(long, value_parser = AlsoProfile::parse)]
    also: Vec<AlsoProfile>,
    /// What the node does besides relaying; remembered. `relay` at first.
    #[arg(long, value_enum)]
    role: Option<RoleArg>,
    /// Serve plain TCP instead of the wrapper inside TLS (`t1`): a test
    /// stand, not a node on the internet.
    #[arg(long, default_value_t = false)]
    plain: bool,
    /// The `n=` label of the link: who hands it out, not the node's name.
    #[arg(long)]
    label: Option<String>,
    /// Print the link of the node in `--home`, with its QR on a terminal,
    /// and exit without running.
    #[arg(long, default_value_t = false)]
    show_link: bool,
}

/// `--role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum RoleArg {
    /// Forwards the traffic of others and keeps nothing.
    Relay,
    /// Also holds sealed mail for clients who are away.
    Mail,
}

impl RoleArg {
    fn service(self) -> ServiceRole {
        match self {
            Self::Relay => ServiceRole::Relay,
            Self::Mail => ServiceRole::Mail,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Mail => "mail",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "relay" => Some(Self::Relay),
            "mail" => Some(Self::Mail),
            _ => None,
        }
    }
}

/// The ports a first start picks from: high, and below Linux's ephemeral
/// range (32768–60999), where outgoing connections take theirs.
const RANDOM_PORT_FIRST: u16 = 10_000;
const RANDOM_PORT_LAST: u16 = 32_767;

/// The files of the node's directory.
struct NodeHome {
    dir: PathBuf,
}

impl NodeHome {
    fn at(dir: PathBuf) -> Result<Self> {
        super::create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn default_dir() -> Result<PathBuf> {
        let base = dirs::data_dir()
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .context("failed to determine the data directory; pass --home")?;
        Ok(base.join("min").join("serve"))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn identity(&self) -> PathBuf {
        self.file("node.identity")
    }
    fn wrap(&self) -> PathBuf {
        self.file("node.wrap")
    }
    fn tls(&self) -> PathBuf {
        self.file("node.tls")
    }
    fn db(&self) -> PathBuf {
        self.file("messages.db")
    }
    fn db_key(&self) -> PathBuf {
        self.file(super::DB_KEY_FILE)
    }
    fn port(&self) -> PathBuf {
        self.file("port")
    }
    fn also(&self) -> PathBuf {
        self.file("also")
    }
    fn role(&self) -> PathBuf {
        self.file("role")
    }
    fn host(&self) -> PathBuf {
        self.file("host")
    }
    fn link(&self) -> PathBuf {
        self.file("link.txt")
    }
    fn config(&self) -> PathBuf {
        self.file("config.toml")
    }
}

/// Everything a start settles before the node runs.
struct Prepared {
    me: PrivateIdentity,
    port: u16,
    /// TASK-776: the link's other roads.
    also: Vec<AlsoProfile>,
    role: RoleArg,
    host: String,
    wrap: Option<ServerObfs>,
    link: String,
    cfg: Config,
    /// The identity was made on this start.
    created: bool,
}

/// `min serve`.
pub(crate) async fn serve(args: ServeArgs) -> Result<()> {
    let dir = match &args.home {
        Some(dir) => dir.clone(),
        None => NodeHome::default_dir()?,
    };
    let home = NodeHome::at(dir)?;
    if args.show_link {
        let link = std::fs::read_to_string(home.link()).with_context(|| {
            format!("read {} — start the node once first", home.link().display())
        })?;
        // TASK-876: the QR too, as a start shows it — on a terminal only.
        if std::io::stderr().is_terminal() {
            eprintln!("{}", super::render_link_qr(link.trim())?);
        }
        println!("{}", link.trim());
        return Ok(());
    }
    let prepared = prepare(&home, &args, detect_public_ip())?;
    // Caught before the link is out: whoever reads the link may stop the
    // node at once (`serve_stop.rs`).
    let shutdown = catch_stop_signals()?;
    announce_start(&home, &prepared)?;
    run(&home, prepared, shutdown).await
}

/// Load or make the node's state and its link. `detected` is the public
/// address found on the machine, taken when `--host` is not given.
fn prepare(home: &NodeHome, args: &ServeArgs, detected: Option<IpAddr>) -> Result<Prepared> {
    let host = node_host(home, args.host.as_deref(), detected)?;
    let (me, created) = load_or_create_identity(&home.identity())?;
    let port = remembered(home.port(), args.port, random_port, |t| {
        t.trim().parse::<u16>().ok().filter(|p| *p != 0)
    })?;
    if port == 0 {
        anyhow::bail!("--port must be in the range 1..65535");
    }
    let role = remembered(home.role(), args.role, || RoleArg::Relay, RoleArg::parse)?;
    let also = remembered_also(&home.also(), &args.also)?;
    super::link_profiles::check_wrapped(&also, !args.plain).context("--plain")?;

    let (wrap, wrapper, pin) = if args.plain {
        (None, None, None)
    } else {
        let tls = super::load_or_create_tls_identity_at(&home.tls(), &host)?;
        let obfs = super::load_or_create_wrap_state_at(&home.wrap())?.with_tls(&tls)?;
        let value = obfs.link_value()?;
        (Some(obfs), Some(value), Some(tls.pin_hex()?))
    };
    let id_hex = match role {
        RoleArg::Mail => Some(
            Destination::single_input(&me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT])?
                .hex_hash(),
        ),
        RoleArg::Relay => None,
    };
    let link = super::format_node_link(
        &host,
        port,
        wrapper.as_deref(),
        pin.as_deref(),
        &also,
        id_hex.as_deref(),
        args.label.as_deref(),
    );

    let mut cfg = Config::load_or_default(&home.config())
        .context("load the node's config.toml")?
        .into_service(role.service());
    let public = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port));
    cfg.announce.endpoint = match (&wrap, public) {
        (Some(_), Some(addr)) => super::endpoint_hint(wrap.as_ref(), Some(addr))?,
        _ => None,
    };
    Ok(Prepared {
        me,
        port,
        also,
        role,
        host,
        wrap,
        link,
        cfg,
        created,
    })
}

/// The node's identity at `path`, made on the first start. `true` when made
/// now. The directory is the backup: a server has nobody to read 24 words.
fn load_or_create_identity(path: &Path) -> Result<(PrivateIdentity, bool)> {
    if path.exists() {
        let me = load_identity(path).with_context(|| format!("load {}", path.display()))?;
        return Ok((me, false));
    }
    let me = PrivateIdentity::generate();
    save_identity(path, &me, false).with_context(|| format!("save {}", path.display()))?;
    Ok((me, true))
}

/// A setting a start remembers in `path`: the flag when given, else what an
/// earlier start left, else `fresh()`. Whatever is used is written back.
/// The address in the link: `--host` (remembered), else the one remembered
/// from an earlier `--host`, else the public address found on the machine.
/// A found address is not written: a VPS whose address changes is found
/// anew, while one the operator named stays named.
fn node_host(home: &NodeHome, given: Option<&str>, detected: Option<IpAddr>) -> Result<String> {
    if let Some(host) = given {
        let host = host.trim();
        if host.is_empty() {
            anyhow::bail!("--host must not be empty");
        }
        let path = home.host();
        std::fs::write(&path, format!("{host}\n"))
            .with_context(|| format!("write {}", path.display()))?;
        return Ok(host.to_owned());
    }
    let path = home.host();
    if path.exists() {
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let host = text.trim();
        if host.is_empty() {
            anyhow::bail!("{} holds no valid value", path.display());
        }
        return Ok(host.to_owned());
    }
    match detected {
        Some(ip) => Ok(ip.to_string()),
        None => anyhow::bail!(
            "this machine has no public address of its own (behind NAT or in a \
             container): pass --host with the address phones reach the node on"
        ),
    }
}

/// TASK-776: the `--also` roads: those given, else those an earlier start
/// left, else none. Given ones are written back, one per line.
fn remembered_also(path: &Path, given: &[AlsoProfile]) -> Result<Vec<AlsoProfile>> {
    let also = if !given.is_empty() {
        let text: String = given.iter().map(|p| format!("{p}\n")).collect();
        std::fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
        given.to_vec()
    } else if path.exists() {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(AlsoProfile::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?
    } else {
        Vec::new()
    };
    super::link_profiles::check_count(&also)?;
    Ok(also)
}

/// The ports this node listens on: its own, then each `--also` without a
/// host, once each.
fn listen_ports(p: &Prepared) -> Vec<u16> {
    let mut ports = vec![p.port];
    for road in p.also.iter().filter(|r| r.host.is_none()) {
        if !ports.contains(&road.port) {
            ports.push(road.port);
        }
    }
    ports
}

fn remembered<T: Copy + Remembered>(
    path: PathBuf,
    given: Option<T>,
    fresh: impl FnOnce() -> T,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T> {
    let value = match given {
        Some(value) => value,
        None if path.exists() => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            parse(&text).with_context(|| format!("{} holds no valid value", path.display()))?
        }
        None => fresh(),
    };
    std::fs::write(&path, format!("{}\n", value.text()))
        .with_context(|| format!("write {}", path.display()))?;
    Ok(value)
}

/// How a remembered setting is written.
trait Remembered {
    fn text(&self) -> String;
}

impl Remembered for u16 {
    fn text(&self) -> String {
        self.to_string()
    }
}

impl Remembered for RoleArg {
    fn text(&self) -> String {
        self.name().to_owned()
    }
}

impl std::fmt::Display for RoleArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn random_port() -> u16 {
    let span = u32::from(RANDOM_PORT_LAST - RANDOM_PORT_FIRST) + 1;
    let offset = rand::random::<u32>() % span;
    RANDOM_PORT_FIRST + u16::try_from(offset).expect("offset within the span")
}

/// The machine's own public address: the source address of its default
/// route. Connecting a UDP socket sends nothing; it only asks the kernel
/// which address would be used. `None` when that address is not public —
/// behind NAT, in a container — and no outside service is asked.
fn detect_public_ip() -> Option<IpAddr> {
    // Documentation addresses (RFC 5737, RFC 3849): routable in form,
    // reached by nobody.
    const PROBES: [(&str, &str); 2] = [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")];
    PROBES.iter().find_map(|(bind, probe)| {
        let socket = UdpSocket::bind(bind).ok()?;
        socket.connect(probe).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        is_public(ip).then_some(ip)
    })
}

/// Whether phones on the internet could reach `ip`.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b); // RFC 6598, carrier NAT
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || shared
                || v4 == Ipv4Addr::new(0, 0, 0, 0))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let unique_local = first & 0xfe00 == 0xfc00;
            let link_local = first & 0xffc0 == 0xfe80;
            let documentation = first == 0x2001 && v6.segments()[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || unique_local
                || link_local
                || documentation)
        }
    }
}

/// What a start prints: the link (stdout, and `link.txt`), its QR on a
/// terminal, what the operator sees, and what to back up.
fn announce_start(home: &NodeHome, p: &Prepared) -> Result<()> {
    std::fs::write(home.link(), format!("{}\n", p.link))
        .with_context(|| format!("write {}", home.link().display()))?;
    if p.created {
        eprintln!("created a new node in {}", home.dir.display());
    }
    eprintln!(
        "role: {} · port: {} · host: {}{}",
        p.role,
        p.port,
        p.host,
        if p.wrap.is_none() {
            " · plain TCP (no wrapper)"
        } else {
            ""
        }
    );
    eprintln!(
        "this server sees the IP addresses of the devices that connect to it and \
         when they are online; it cannot read their messages"
    );
    let ports: Vec<String> = listen_ports(p).iter().map(u16::to_string).collect();
    eprintln!(
        "back up {} — it is the node; open TCP port {} in the firewall",
        home.dir.display(),
        ports.join(", ")
    );
    if std::io::stderr().is_terminal() {
        eprintln!("{}", super::render_link_qr(&p.link)?);
    }
    println!("{}", p.link);
    Ok(())
}

/// Run the node until it is stopped.
async fn run(home: &NodeHome, p: Prepared, shutdown: CancellationToken) -> Result<()> {
    let ifac = p.cfg.resolve_ifac().context("resolve IFAC segment")?;
    // TASK-776: one listener per port of the link's own roads, all with the
    // node's one wrapper and certificate.
    let mut servers = Vec::new();
    for port in listen_ports(&p) {
        let listen = if p.host.contains(':') {
            format!("[::]:{port}")
        } else {
            format!("0.0.0.0:{port}")
        };
        let server = min_transport::serve_obfs(&listen, ifac.clone(), p.wrap.clone())
            .await
            .with_context(|| format!("bind {listen} — is the port taken? pass --port"))?;
        servers.push(server);
    }
    let key = super::load_or_create_db_key(&home.db_key())?;
    let store = min_node::node::open_store(&home.db(), key)?;
    let my_pub = p.me.public();
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let my_propagation_dest = match p.role {
        RoleArg::Mail => Some(Destination::single_input(
            &my_pub,
            LXMF_APP_NAME,
            &[PROPAGATION_ASPECT],
        )?),
        RoleArg::Relay => None,
    };
    for server in &servers {
        info!(
            identity = %my_pub.hex_hash(),
            listen = %server.local_addr,
            role = %p.role,
            "TASK-627: serving"
        );
    }
    node_loop(
        MultiTransport::new(servers.into_iter().map(Iface::Server).collect()),
        NodeContext {
            clock: Default::default(),
            identity_name: "node".to_owned(),
            me: p.me,
            my_lxmf_dest,
            my_propagation_dest,
            store,
            seconds: 0,
            config: p.cfg,
            events_tx: None,
            shutdown: Some(shutdown),
            commands: None,
        },
    )
    .await?;
    Ok(())
}

/// SIGTERM (a container stopping, systemd) and SIGINT (Ctrl-C) cancel the
/// returned token, caught from the moment this returns — the handlers are
/// installed here, not when a task first runs.
///
/// TASK-628: in a container the node is PID 1, which has no default action
/// for SIGTERM: a signal before the handler is dropped, and `docker stop`
/// waits out its timeout and kills.
pub(crate) fn catch_stop_signals() -> Result<CancellationToken> {
    let shutdown = CancellationToken::new();
    let on_signal = shutdown.clone();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).context("catch SIGTERM")?;
        let mut int = signal(SignalKind::interrupt()).context("catch SIGINT")?;
        tokio::spawn(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            info!("TASK-628: stop signal, shutting down");
            on_signal.cancel();
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("TASK-628: stop signal, shutting down");
        on_signal.cancel();
    });
    Ok(shutdown)
}

#[cfg(test)]
mod tests;
