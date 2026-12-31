// SPDX-License-Identifier: Apache-2.0
//! `min` — CLI for Min (privacy-first mesh messenger).
//!
//! Subcommands:
//! - `identity-create` — generate a persistent identity, save it in a new account
//!   `~/.config/min/<id>/` named by its nickname only (TASK-775, [`account`]).
//! - `identity-show` — show the identity hash (by name from the file, or an ephemeral one).
//! - `announce` — connect to a server, send an announce, close.
//! - `listen` — connect to a server, print incoming announces.
//! - `run` — long-lived process: announce + listen + decrypt incoming LXMF.
//! - `send` — one-shot sending of an LXMF message to a destination.
//! - `card-show` / `card-add` — the contact card a phone scans, and a phone's
//!   card taken in (TASK-458).
//! - `verify-release` — the post-quantum signature of a node release, for
//!   `deploy/install.sh` (TASK-97).

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in libraries" (workspace lint
// print_stdout) does not apply to it, so it is lifted locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod account;
mod card;
mod chat;
mod contacts;
mod link_profiles;
mod release;
mod serve;

use link_profiles::AlsoProfile;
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
use min_node::events::FileUploadStatus;
use min_node::handlers::{build_self_announce, generate_random_hash};
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::pathfinder::resolve_via_path_request_with_retries;
use min_node::propagation::peer::{DELIVERY_ASPECT, LXMF_APP_NAME, PROPAGATION_ASPECT};
use min_node::{
    node_loop, CancellationToken, EventSink, NodeCommand, NodeContext, NodeEvent, SendStatus,
};
use min_packet::{AnnouncePacket, DataPacket};
#[cfg(feature = "ble")]
use min_transport::ble::bluez::{run_bluez_radio, BleRole, BluezRadioConfig};
#[cfg(feature = "ble")]
use min_transport::ble::central::CentralLinkConfig;
#[cfg(feature = "ble")]
use min_transport::ble::handshake::LabelOrder;
#[cfg(feature = "ble")]
use min_transport::start_ble_transport;
use min_transport::tls::TlsIdentity;
use min_transport::{
    ClientObfs, Iface, IncomingPacket, MultiTransport, ObfsParams, ServerObfs, TcpAnnounceClient,
    WrapperError,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Canonical config path on desktop: `$XDG_CONFIG_HOME/min/config.toml`.
fn xdg_config_path() -> Result<PathBuf> {
    let base =
        dirs::config_dir().ok_or_else(|| anyhow::anyhow!("failed to determine config dir"))?;
    Ok(base.join("min").join("config.toml"))
}

/// `run --ble-role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum BleRoleArg {
    Both,
    Central,
    Peripheral,
}

/// `run --ble-label-order`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum LabelOrderArg {
    Before,
    After,
}

/// `run --ble` and the flags that need it (TASK-459).
#[derive(clap::Args, Debug)]
struct BleArgs {
    /// Be a BLE neighbour of the Android app through BlueZ
    /// (`bluetoothd`): advertise and serve the Min GATT profile, scan for
    /// it and dial. Mutually exclusive with `--server` and `--listen`.
    /// With `--auto` one node holds Wi-Fi and BLE at once, as the
    /// phone does, and with transport on relays between them.
    #[arg(long, default_value_t = false, conflicts_with_all = ["server", "listen"])]
    ble: bool,
    /// Which BLE roles to take (`both` by default). One role at a time
    /// shows which side of a connection fails.
    #[arg(long, value_enum, requires = "ble")]
    ble_role: Option<BleRoleArg>,
    /// The BlueZ adapter (`hci0`); the default adapter otherwise.
    #[arg(long, requires = "ble")]
    adapter: Option<String>,
    /// For testing: when this side, as the central, writes its connection
    /// label, `before` the challenge (the default) or `after` the proof.
    /// The Android app takes either.
    #[arg(long, value_enum, requires = "ble")]
    ble_label_order: Option<LabelOrderArg>,
}

#[derive(Parser, Debug)]
#[command(
    name = "min",
    version,
    about = "Min — privacy-first mesh messenger: a node, a relay and a chat in the terminal"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a new persistent identity and save it in the account `<name>`
    /// (`~/.config/min/<id>/`; the name is kept inside, in no file name).
    IdentityCreate {
        /// Identity name (the account's nickname).
        #[arg(long)]
        name: String,
        /// Overwrite an existing file (by default the operation fails).
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Print the mnemonic even when stdout is not a terminal (CI/script:
        /// the 24 words would go to the log together with the output).
        #[arg(long, default_value_t = false)]
        allow_non_tty: bool,
    },
    /// Show the identity hash and destination. If `--name` is given, load it from the file,
    /// otherwise generate an ephemeral one (for debugging only).
    IdentityShow {
        /// Name of the saved identity. If not set, a new one is generated.
        #[arg(long)]
        name: Option<String>,
        /// Application name of the destination (without a dot). With
        /// `--app lxmf --aspect delivery` the destination is the address
        /// messages are sent to.
        #[arg(long, default_value = "min")]
        app: String,
        /// Aspects of the destination (may be repeated). Without dots.
        #[arg(long)]
        aspect: Vec<String>,
    },
    /// Send one announce packet to a Min node over plain TCP and exit, for
    /// testing. It comes from a throwaway identity made for this one run.
    Announce {
        /// Node address: host:port (for example, 127.0.0.1:4242).
        #[arg(long)]
        server: String,
        /// Application name (without a dot).
        #[arg(long, default_value = "min")]
        app: String,
        /// Aspects (may be repeated). Without dots.
        #[arg(long)]
        aspect: Vec<String>,
        /// Arbitrary app_data (UTF-8 string). Empty by default.
        #[arg(long, default_value = "")]
        app_data: String,
    },
    /// Connect to a Min node over plain TCP and print incoming announces.
    Listen {
        /// Node address: host:port (for example, 127.0.0.1:4242).
        #[arg(long)]
        server: String,
        /// How many seconds to listen. 0 = forever (until Ctrl-C or the peer closes).
        #[arg(long, default_value_t = 30)]
        seconds: u64,
    },
    /// Long-lived process: announce self, listen for incoming announces and LXMF messages.
    ///
    /// One of `--server` (TCP client to a remote node), `--listen` (start our
    /// own TCP server), `--auto` (find nodes on the local network by multicast
    /// and talk to them over UDP) or `--ble` (BLE through BlueZ) is required.
    /// `--auto` and `--ble` may go together.
    Run {
        /// Name of the persistent identity (the account's nickname).
        #[arg(long)]
        identity: String,
        /// Connect as a client to a remote node, host:port. Mutually exclusive
        /// with `--listen`, `--auto` and `--ble`.
        #[arg(long, conflicts_with_all = ["listen", "auto"])]
        server: Option<String>,
        /// Start a TCP server on this ip:port and accept incoming peers.
        /// Mutually exclusive with `--server`, `--auto` and `--ble`.
        #[arg(long, conflicts_with_all = ["server", "auto"])]
        listen: Option<String>,
        /// Start AutoInterface (multicast peer discovery). Every suitable
        /// interface is adopted; `--device` pins a single one.
        /// Mutually exclusive with `--server` and `--listen`.
        #[arg(long, default_value_t = false, conflicts_with_all = ["server", "listen"])]
        auto: bool,
        // The BLE mode and its flags. Boxed: the variant is
        // large enough already (`clippy::large_enum_variant`).
        #[command(flatten)]
        ble: Box<BleArgs>,
        /// Network interface name for AutoInterface (for example, `wlan0`).
        /// Optional: without it every suitable interface is adopted.
        #[arg(long)]
        device: Option<String>,
        /// Aspect destination for LXMF (default "delivery").
        #[arg(long, default_value = DELIVERY_ASPECT)]
        aspect: String,
        /// How many seconds to run. 0 = forever (until Ctrl-C or the peer closes).
        #[arg(long, default_value_t = 0)]
        seconds: u64,
        /// The address of the node we expect behind `--server`: `id=` of its
        /// `min://node?…` link. It is asked for after connecting and checked
        /// against the node's keys, so someone who only took over the IP
        /// cannot answer for it. With no answer within `--id-timeout`, `run`
        /// fails instead of going on unverified.
        // The path request is the one `send --to` makes without `--to-pub`
        // (`resolve_via_path_request_with_retries`); the address is checked
        // against part A of the PQ bundle over the Link (TASK-207).
        // `conflicts_with_all` next to `requires`, not instead of it: on its own
        // `requires = "server"` does not reject `--expect-id --listen …` without
        // `--server` (verified by reproduction on clap 4.6 — `requires` does not
        // fire when a slot conflicting with `server` is already taken),
        // and `--listen`/`--auto` with waiting for an id from the responder have no
        // meaning at all (we check the one WE connected to).
        #[arg(long, requires = "server", conflicts_with_all = ["listen", "auto"])]
        expect_id: Option<String>,
        /// How many seconds to wait for the node named by `--expect-id` to answer.
        #[arg(long, default_value_t = 15)]
        id_timeout: u64,
        /// Bare `n1` — the wrapper without TLS. Switched off:
        /// refused with an error; serve `--tls` instead.
        #[arg(long, requires = "listen", conflicts_with_all = ["server", "auto"])]
        wrap: bool,
        /// The link's `w=` value; the connection is wrapped and
        /// fails rather than falls back to plain TCP.
        #[arg(long, requires = "server", conflicts_with_all = ["listen", "auto"])]
        wrapper: Option<String>,
        /// Serve `t1` — the `n1` wrapper inside TLS, with the
        /// certificate in the account (created by `node-link --tls`).
        #[arg(long, requires = "listen", conflicts_with_all = ["server", "auto", "wrap"])]
        tls: bool,
        /// The link's `k=` — pin of the node's TLS key (`t1` only).
        #[arg(long, requires = "wrapper")]
        pin: Option<String>,
        /// The link's `s=` — TLS server name to send (`t1` only).
        #[arg(long, requires = "wrapper")]
        sni: Option<String>,
        /// The public `ip:port` this wrapped node announces,
        /// so saved links follow it when the address rotates. Needs `--tls`:
        /// the client trusts it only after that key answers there.
        #[arg(long, requires = "listen")]
        public_endpoint: Option<std::net::SocketAddr>,
        /// Where files pulled from a peer are saved: a `card-add`
        /// contact's up to 16 MiB at once, any other on `/get`. Lines typed
        /// on stdin are sent (`/help` lists the commands).
        #[arg(long, default_value = "min-received")]
        files_dir: PathBuf,
    },
    /// Show this node's contact card — the QR frames a phone
    /// scans in "Add contact → Scan", in a loop until Ctrl-C, or the
    /// `min://intro` link with `--link`.
    CardShow {
        /// Name of the persistent identity (the account's nickname).
        #[arg(long)]
        identity: String,
        /// The name the card carries; the identity name by default. An
        /// unverified label, at most 64 bytes, as on the phone.
        #[arg(long)]
        name: Option<String>,
        /// Print the link on stdout instead of the QR loop.
        #[arg(long, default_value_t = false)]
        link: bool,
        /// How long each QR frame stays on screen, in milliseconds.
        #[arg(long, default_value_t = 300)]
        frame_ms: u64,
    },
    /// Take a phone's contact card in — the link its "Copy link" button
    /// copies (`min://intro?c=…`); `-` reads it from stdin.
    CardAdd {
        /// Name of the persistent identity (the account's nickname).
        #[arg(long)]
        identity: String,
        /// The card link, or `-` for stdin.
        link: String,
    },
    /// Check the ML-DSA-65 signature of a downloaded node release;
    /// the exit is 0 only when it is right. `install.sh` calls it on an update.
    VerifyRelease {
        /// The public key in DER (`openssl pkey -pubout -outform DER`).
        #[arg(long)]
        key: PathBuf,
        /// The signature file.
        #[arg(long)]
        signature: PathBuf,
        /// The signed file (`SHA256SUMS`).
        file: PathBuf,
    },
    /// Print the `min://node?h=&p=&id=&n=` link of this node — to hand out to those who want to connect.
    NodeLink {
        /// Name of the persistent identity (the account's nickname).
        #[arg(long)]
        identity: String,
        /// Public host the node listens on: IPv4, IPv6 or DNS name.
        #[arg(long)]
        host: String,
        /// Port. Required — there is no default: a common default would itself
        /// become a signature by which Min could be blocked.
        #[arg(long)]
        port: u16,
        /// Another road to the node, `[host:]port[/wifi|/cell]`;
        /// repeatable, tried in the order given after `--host`/`--port`. The
        /// host defaults to `--host`; the mark limits the road to one kind of
        /// network. Example: `--also 443/wifi` for closed Wi-Fi that lets
        /// only 443 out. Needs `--tls`.
        #[arg(long, value_parser = AlsoProfile::parse)]
        also: Vec<AlsoProfile>,
        /// The `n=` label: a signature of who gives the link, NOT the node name.
        #[arg(long)]
        label: Option<String>,
        /// Bare `n1` — the wrapper without TLS. Switched off:
        /// refused with an error; give `--tls` instead.
        #[arg(long)]
        wrap: bool,
        /// `w=t1…&k=…` — the wrapper inside TLS. The certificate is
        /// made once for `--host` and kept in the account; serve it with
        /// `run --listen --tls`.
        #[arg(long, conflicts_with = "wrap")]
        tls: bool,
    },
    /// Set up a Link with a node, for testing: send the link request, check the
    /// signature of the proof that comes back, derive the session key and send
    /// one test message. Goes over a direct plain TCP connection to the node.
    Link {
        /// Name of the initiator's persistent identity (our identity).
        #[arg(long)]
        identity: String,
        /// Address of the node: host:port (`min run --listen` there).
        #[arg(long)]
        server: String,
        /// Hex destination_hash of the responder (24 bytes = 48 hex chars), from `min run` there.
        #[arg(long)]
        to: String,
        /// Responder's long-term public key (64 bytes = 128 hex chars), to verify the signature:
        /// `public_bytes` of `min identity-show --name …` there.
        #[arg(long)]
        to_pub: String,
        /// How many seconds to wait for the proof.
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// Send a one-off LXMF message to a recipient destination.
    Send {
        /// Name of the sender's persistent identity.
        #[arg(long)]
        identity: String,
        /// The node to send through: host:port, plain TCP.
        #[arg(long)]
        server: String,
        /// Hex destination_hash of the recipient (24 bytes = 48 hex chars). Taken from `min run`
        /// output on the recipient's side.
        #[arg(long)]
        to: String,
        /// Message text (UTF-8); with `--file`, the file's caption.
        #[arg(long, required_unless_present_any = ["file", "voice", "image"])]
        text: Option<String>,
        /// Send this file the way the app does — sealed into
        /// this identity's files and named in the message by reference
        /// (`min:file`). The recipient pulls it from this node, so the
        /// command waits until the recipient says it has the file whole.
        #[arg(long, conflicts_with_all = ["voice", "image"])]
        file: Option<PathBuf>,
        /// Send this recorded voice note (an .ogg Opus file) the
        /// way the app does — inside the message, marked `min:voice`.
        #[arg(long, conflicts_with = "image")]
        voice: Option<PathBuf>,
        /// Send this photo (.png, .webp or .jpg) the way the
        /// app sends a photo — inside the message, with `--text` as its
        /// caption.
        #[arg(long)]
        image: Option<PathBuf>,
        /// Seconds to wait for the delivery proof — and, with `--file`, for
        /// the recipient's pull to end. The node finds the recipient, pulls
        /// its bundle and pairs with it within this window; past it the
        /// message stays in the outbox.
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },
    /// A snapshot of the queue of a storage node: how many messages wait, how
    /// many bytes, for how many recipients, and when the oldest arrived. Who
    /// sent them is not shown: the node does not store it.
    PropagationStats {
        /// Name of the persistent identity whose DB is read
        /// (`messages.db` in the account's directory).
        #[arg(long)]
        identity: String,
    },
    /// Run a node on a server in one command — a relay, or with
    /// `--role mail` a mail node too. The first start makes the node in
    /// `--home` and prints the link and QR for phones; later starts find it.
    Serve(serve::ServeArgs),
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // TASK-628: `serve` prints its link on stdout alone, so a container's
    // log and a script's `$(min serve …)` can tell the two apart.
    init_tracing(matches!(cli.command, Command::Serve(_)));
    // The desktop TLS stack for `t1` links.
    min_transport::install_tls_connector(std::sync::Arc::new(
        min_transport::tls::OpensslConnector::new().context("OpenSSL client")?,
    ));

    let cfg_path = xdg_config_path().context("resolve config path")?;
    let mut cfg = Config::load_or_default(&cfg_path).context("load config")?;
    // TASK-592: only a service announces its address unasked — a storage
    // node here, a listening node below. A person's node stays silent.
    cfg.announce.personal = cfg.propagation.enabled;
    cfg.announce.answers_permanent = cfg.announce.personal;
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
            ble,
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
            files_dir,
        } => match (server, listen, auto, ble.ble) {
            (Some(s), None, false, false) => {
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
                    files_dir,
                )
                .await
            }
            (None, Some(l), false, false) => {
                let wrap = if tls {
                    Some(load_wrap_state(&identity)?.with_tls(&load_tls_identity(&identity)?)?)
                } else if wrap {
                    return Err(WrapperError::BareN1Off).context("--wrap");
                } else {
                    None
                };
                let mut cfg = cfg.clone();
                cfg.announce.endpoint = endpoint_hint(wrap.as_ref(), public_endpoint)?;
                cfg.announce.personal = true;
                cfg.announce.answers_permanent = true;
                run_server(identity, l, aspect, seconds, cfg, wrap, files_dir).await
            }
            (None, None, true, false) => {
                let also = Vec::new();
                run_auto(
                    identity,
                    device,
                    aspect,
                    seconds,
                    cfg.clone(),
                    files_dir,
                    also,
                )
                .await
            }
            // TASK-821 (643 AC#3): the PC as a bridge, Wi-Fi and BLE in one
            // node. The radio is held until the node loop ends.
            #[cfg(feature = "ble")]
            (None, None, true, true) => {
                let BleArgs {
                    ble_role,
                    adapter,
                    ble_label_order,
                    ..
                } = *ble;
                bridge_allowed(&cfg)?;
                let radio = ble_radio_config(ble_role, adapter, ble_label_order);
                let (ble, radio) = start_ble_leg(radio).await?;
                let ran = run_auto(
                    identity,
                    device,
                    aspect,
                    seconds,
                    cfg.clone(),
                    files_dir,
                    vec![ble],
                )
                .await;
                radio.stop().await;
                ran
            }
            #[cfg(feature = "ble")]
            (None, None, false, true) => {
                let BleArgs {
                    ble_role,
                    adapter,
                    ble_label_order,
                    ..
                } = *ble;
                let radio = ble_radio_config(ble_role, adapter, ble_label_order);
                run_ble(identity, aspect, seconds, cfg.clone(), files_dir, radio).await
            }
            // TASK-628: a server build carries no BLE (no adapter on a VPS).
            #[cfg(not(feature = "ble"))]
            (None, None, _, true) => Err(anyhow::anyhow!(
                "this build of min has no BLE; build it with the `ble` feature"
            )),
            (None, None, false, false) => Err(anyhow::anyhow!(
                "one of --server, --listen, --auto or --ble is required"
            )),
            _ => unreachable!("clap conflicts_with_all prevents combinations"),
        },
        Command::Send {
            identity,
            server,
            to,
            text,
            file,
            voice,
            image,
            timeout,
        } => {
            let attach = Attach { file, voice, image };
            send(identity, server, to, text, attach, timeout, &cfg).await
        }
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
            also,
            label,
            wrap,
            tls,
        } => node_link(identity, host, port, also, label, wrap, tls, &cfg),
        Command::CardShow {
            identity,
            name,
            link,
            frame_ms,
        } => {
            let path = identity_path(&identity)?;
            let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
            let store = open_node_store(&identity)?;
            let label = name.unwrap_or_else(|| identity.clone());
            card::show(&me, &store, &label, link, Duration::from_millis(frame_ms)).await
        }
        Command::CardAdd { identity, link } => card_add(&identity, link),
        Command::VerifyRelease {
            key,
            signature,
            file,
        } => release::verify_files(&key, &signature, &file),
        Command::Serve(args) => serve::serve(args).await,
    }
}

/// `card-add`: the phone becomes a known, PQ-bound address in this node's
/// store and a contact (the account's contacts file); a running `run`
/// finds both.
fn card_add(identity_name: &str, link: String) -> Result<()> {
    let link = if link == "-" {
        std::io::read_to_string(std::io::stdin()).context("read the link from stdin")?
    } else {
        link
    };
    let store = open_node_store(identity_name)?;
    let me = load_identity(&identity_path(identity_name)?)?;
    let bound = card::add_card(&store, &link, min_store::now_ms(), &card::own_address(&me)?)?;
    contacts::remember(
        &contacts::path_for(&identity_path(identity_name)?),
        &bound.dest_hash,
    )?;
    println!("added       : {}", hex::encode(bound.dest_hash));
    println!(
        "card name   : {} (unverified label)",
        chat::printable(&bound.display_name)
    );
    println!(
        "chat        : `/to {}` in `min run`",
        hex::encode(bound.dest_hash)
    );
    Ok(())
}

/// Run the node with the terminal chat on it (TASK-458): stdin lines go
/// out as messages and commands, the node's events are printed.
async fn run_node_with_chat(
    transport: MultiTransport,
    mut ctx: NodeContext,
    files_dir: PathBuf,
) -> Result<()> {
    let (events_tx, events_rx) = tokio::sync::mpsc::channel(CHAT_EVENTS_BUFFER);
    let (commands_tx, commands_rx) = tokio::sync::mpsc::channel(CHAT_COMMANDS_BUFFER);
    ctx.events_tx = Some(EventSink::test(events_tx));
    ctx.commands = Some(commands_rx);
    // TASK-866: a stop signal ends the loop, which then writes the pairs that
    // still wait for their debounce; its default action would lose them.
    ctx.shutdown = Some(serve::catch_stop_signals()?);
    let identity = ctx.identity_name.clone();
    let contacts = contacts::path_for(&identity_path(&identity)?);
    let open: chat::StoreOpener = std::sync::Arc::new(move || open_node_store(&identity));
    let me = load_identity(&identity_path(&ctx.identity_name)?)?;
    let label = ctx.identity_name.clone();
    let own = card::own_address(&me)?;
    let card: chat::CardMaker = std::sync::Arc::new(move |store| {
        let now_secs = u64::try_from(min_store::now_ms() / 1000).unwrap_or(0);
        card::mint_card(&me, store, &label, now_secs)
    });
    let chat = chat::Chat::new(commands_tx, open, files_dir, contacts).with_card(card, own);
    chat.start().await?;
    println!("chat: type a line to send it, /help for commands");
    let chat = tokio::spawn(chat::run(chat, events_rx, chat::stdin_lines(), |line| {
        println!("{line}")
    }));
    let result = node_loop(transport, ctx).await;
    chat.abort();
    Ok(result?)
}

/// The chat's event lane; the node drops on overflow rather than wait.
const CHAT_EVENTS_BUFFER: usize = 1024;

/// Commands queued from the chat to the node.
const CHAT_COMMANDS_BUFFER: usize = 64;

/// TASK-775: the directory of the CLI's accounts, `$XDG_CONFIG_HOME/min`.
fn accounts_dir() -> Result<PathBuf> {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("failed to determine config directory")?;
    Ok(base.join("min"))
}

/// TASK-775: the account `name`, found by its nickname under
/// `~/.config/min/<id>/` ([`account::Account::open`]).
fn account(name: &str) -> Result<account::Account> {
    account::Account::open(&accounts_dir()?, name)
}

/// Path to the persistent identity file by name.
fn identity_path(name: &str) -> Result<PathBuf> {
    Ok(account(name)?.identity())
}

/// File of the node's `n1` wrapper state, next to its identity.
fn wrap_state_path(name: &str) -> Result<PathBuf> {
    Ok(identity_path(name)?.with_extension(account::WRAP_EXT))
}

/// Load the node's wrapper state; `run --listen --wrap` never makes one, so
/// the served key is always the one some link already carries.
fn load_wrap_state(name: &str) -> Result<ServerObfs> {
    load_wrap_state_at(&wrap_state_path(name)?)
}

/// [`load_wrap_state`] from the file at `path`.
fn load_wrap_state_at(path: &std::path::Path) -> Result<ServerObfs> {
    let state = std::fs::read_to_string(path)
        .with_context(|| format!("read {} — create it with `node-link --tls`", path.display()))?;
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
    let wrap = wrap.context("--public-endpoint needs --tls")?;
    Ok(Some(min_node::profile::EndpointHint {
        node_key: wrap.public_key(),
        addr,
    }))
}

/// Write a new file only its owner can read (mode 0600): it holds a
/// secret key. An existing file is never overwritten: that is an error.
///
/// TASK-702: the file appears under its name with all its bytes in it and
/// its directory entry fsynced
/// ([`min_identity::storage::create_owner_only_if_absent`]). Creating it
/// under its name first and writing it then let a second `min` process read
/// an empty key file, and a power loss leave a half-written or vanished
/// `db.key` beside a database already encrypted under it. Staging files a
/// crash left beside `path` go with the next create of `path`.
fn create_secret_file(path: &std::path::Path, contents: &str) -> Result<()> {
    let created = min_identity::storage::create_owner_only_if_absent(path, contents.as_bytes())
        .with_context(|| format!("create {}", path.display()))?;
    if !created {
        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
            .with_context(|| format!("create {}", path.display()));
    }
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
    Ok(min_node::node::open_store(&store_path(name)?, key)?)
}

/// Load the node's wrapper state, or make and store a new one.
fn load_or_create_wrap_state(name: &str) -> Result<ServerObfs> {
    load_or_create_wrap_state_at(&wrap_state_path(name)?)
}

/// [`load_or_create_wrap_state`] with the state in the file at `path`.
fn load_or_create_wrap_state_at(path: &std::path::Path) -> Result<ServerObfs> {
    if path.exists() {
        return load_wrap_state_at(path);
    }
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())?;
    create_secret_file(path, &obfs.to_state())?;
    eprintln!("created wrapper state: {}", path.display());
    Ok(obfs)
}

/// File of the node's TLS key and certificate, next to its identity.
fn tls_state_path(name: &str) -> Result<PathBuf> {
    Ok(identity_path(name)?.with_extension(account::TLS_EXT))
}

/// Load the node's TLS key and certificate; `run --listen --tls` never
/// makes them, so the served key is the one some link pins.
fn load_tls_identity(name: &str) -> Result<TlsIdentity> {
    load_tls_identity_at(&tls_state_path(name)?)
}

/// [`load_tls_identity`] from the file at `path`.
fn load_tls_identity_at(path: &std::path::Path) -> Result<TlsIdentity> {
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("read {} — create it with `node-link --tls`", path.display()))?;
    TlsIdentity::from_pem(&pem).with_context(|| format!("parse {}", path.display()))
}

/// Load the node's TLS key and certificate, or make a self-signed pair for
/// `host` and store it.
fn load_or_create_tls_identity(name: &str, host: &str) -> Result<TlsIdentity> {
    load_or_create_tls_identity_at(&tls_state_path(name)?, host)
}

/// [`load_or_create_tls_identity`] with the pair in the file at `path`.
fn load_or_create_tls_identity_at(path: &std::path::Path, host: &str) -> Result<TlsIdentity> {
    if path.exists() {
        return load_tls_identity_at(path);
    }
    let identity = TlsIdentity::generate(host.trim_start_matches('[').trim_end_matches(']'))?;
    create_secret_file(path, &identity.to_pem()?)?;
    eprintln!("created TLS certificate: {}", path.display());
    Ok(identity)
}

/// Path to the per-identity SQLite DB (`messages.db` in the account's
/// directory).
fn store_path(name: &str) -> Result<PathBuf> {
    Ok(account(name)?.store())
}

/// Make `dir` and its missing parents owner-only (TASK-270 NEW-9): the
/// default mode left the node's directory listable by everyone.
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("mkdir {}", dir.display()))
}

/// Where it is allowed to print the 24-word mnemonic. Redirected stdout
/// is indistinguishable from a terminal for the printer, while in CI or under a supervisor it is
/// a log file. The decision is made BEFORE generation: the phrase cannot be
/// recovered after it (the sealed-entropy CLI does not persist it).
fn check_mnemonic_sink(stdout_is_terminal: bool, allow_non_tty: bool) -> Result<()> {
    if stdout_is_terminal || allow_non_tty {
        return Ok(());
    }
    Err(anyhow::anyhow!(
        "stdout is not a terminal: the 24-word mnemonic would go to the log, \
         and the identity cannot be restored without it. Run it in a terminal or \
         pass --allow-non-tty if the output is written deliberately."
    ))
}

fn identity_create(name: String, force: bool, allow_non_tty: bool) -> Result<()> {
    check_mnemonic_sink(std::io::stdout().is_terminal(), allow_non_tty)?;
    let path = account::Account::open_or_create(&accounts_dir()?, &name)?.identity();
    let (id, phrase) = PrivateIdentity::generate_with_mnemonic();
    save_identity(&path, &id, force)
        .with_context(|| format!("saving identity to {}", path.display()))?;
    println!("created identity: {}", id.public().hex_hash());
    println!("path: {}", path.display());
    // CLI = dev tool without a device DEK: sealed-entropy is NOT persisted
    // (plaintext entropy at rest is not allowed). The mnemonic is printed now —
    // the only moment to get it through the CLI.
    println!(
        "\nBACKUP MNEMONIC (24 words) — write it down now, it is the ONLY way\nto recover this identity (not stored by the CLI):\n  {phrase}"
    );
    Ok(())
}

fn init_tracing(to_stderr: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt().with_env_filter(filter);
    if to_stderr {
        fmt.with_writer(std::io::stderr).init();
    } else {
        fmt.init();
    }
}

fn identity_show(name: Option<String>, app: String, aspect: Vec<String>) -> Result<()> {
    let (id, source) = match name {
        Some(n) => {
            let path = identity_path(&n)?;
            let id = load_identity(&path)
                .with_context(|| format!("loading identity from {}", path.display()))?;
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

/// NET-RENDEZVOUS item 1: prints `min://node?h=&p=&id=&n=` (§3.8.1) for the
/// current node.
///
/// `w` (`--tls` → `t1`; `--wrap`, bare `n1`, is refused since TASK-768)
/// and the pin `k` come from the node's own state, so the printed link
/// matches what `run` serves. The link goes to stdout, its QR (§3.8.8) to
/// stderr, so `> file` keeps the link alone.
///
/// `id` is included only when `propagation.enabled`: by the format (§3.8.1)
/// the field means "the dest-hash of the node for propagation", and without this role the node
/// has nothing to report in it.
#[allow(clippy::too_many_arguments)]
fn node_link(
    identity_name: String,
    host: String,
    port: u16,
    also: Vec<AlsoProfile>,
    label: Option<String>,
    wrap: bool,
    tls: bool,
    cfg: &Config,
) -> Result<()> {
    if port == 0 {
        anyhow::bail!("--port must be in the range 1..65535");
    }
    link_profiles::check_count(&also)?;
    link_profiles::check_wrapped(&also, tls)?;
    if host.trim().is_empty() {
        anyhow::bail!("--host must not be empty");
    }
    if wrap {
        return Err(WrapperError::BareN1Off).context("--wrap");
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
        (Some(obfs.link_value()?), Some(identity.pin_hex()?))
    } else {
        (None, None)
    };
    let link = format_node_link(
        &host,
        port,
        wrapper.as_deref(),
        pin.as_deref(),
        &also,
        id_hex.as_deref(),
        label.as_deref(),
    );
    println!("{link}");
    eprintln!("{}", render_link_qr(&link)?);

    // §3.8.8: without transport=on the node does not hand out path to others — the same setting
    // on which stand A silently delivered nothing.
    if cfg.transport.mode != min_node::config::TransportMode::On {
        eprintln!(
            "warning: transport.mode != \"on\" — the node does not serve the path to other \
             peers, so the link is useless as a rendezvous"
        );
    }
    if !cfg.propagation.enabled {
        eprintln!(
            "note: propagation.enabled = false — `id` is not included in the link \
             (this node holds no mail for others)"
        );
    }
    Ok(())
}

/// Assembles `min://node?h=&p=&id=&n=` (§3.8.1) from ready parts — a pure
/// function, separated from [`node_link`] for unit tests without identity/FS.
///
/// TASK-776: `also` are profiles 1…, written after profile 0 and inheriting its wrapper and pin.
fn format_node_link(
    host: &str,
    port: u16,
    wrapper: Option<&str>,
    pin: Option<&str>,
    also: &[AlsoProfile],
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
    uri.push_str(&link_profiles::link_suffix(host, also, encode_query_value));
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

/// Percent-encode a query parameter value of the `min://node?…` link. Symmetric to
/// `URLDecoder.decode(_, "UTF-8")` on the receiver (`NodeUri.kt`): that treats
/// a literal `+` as a space, so `+` is escaped along with the other
/// unsafe bytes — not only the RFC 3986 reserved characters.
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

/// `--expect-id` (NET-RENDEZVOUS item 2) → `[u8; ADDRESS_LEN]`. The same width
/// as `id=` in `NodeUri.kt` (`AddressWidth.HEX_CHARS`, not a literal — otherwise the
/// check would falsely pass after the next address extension).
fn parse_expect_id(raw: Option<String>) -> Result<Option<[u8; ADDRESS_LEN]>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let bytes = hex::decode(&raw).context("--expect-id is not hex")?;
    if bytes.len() != ADDRESS_LEN {
        anyhow::bail!(
            "--expect-id must be {ADDRESS_LEN} bytes ({} hex chars), got {}",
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

    // Give the server time to process before closing.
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
            // ANNOUNCE-A5: `min listen` is an observation mode without a store and
            // path table, there is nothing to check the address against (`None`). The printed
            // `identity` is a hash of the announce's core keys, NOT the address: the address is
            // in `destination`.
            Ok(Some(packet)) => match packet.verify(None) {
                Ok(public_identity) => {
                    let relay = if packet.relayed {
                        format!(" via relay (hops={})", packet.hops)
                    } else {
                        String::new()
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
                // Otherwise continue — a timeout on one recv, not on the whole window.
            }
            Err(min_transport::ClientError::PeerClosed) => {
                info!("peer closed connection");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Long-lived process in TCP client mode (our node connects to a server).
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
    files_dir: PathBuf,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();

    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &lxmf_aspects)?;

    let ifac = cfg.resolve_ifac().context("resolve IFAC segment")?;

    // NET-RENDEZVOUS item 2 (§3.8.4 item 6): an `id` from the link is set — we check that
    // the node on the wire really is that one. The same mechanism as on the phone
    // (`connect_tcp_peer` in min-ffi): a short-lived probe BEFORE the node.
    // The announce signature proves only the core key, so the address is then
    // checked against part A of the PQ bundle over the Link (TASK-207) — a MITM node
    // without the private keys of that specific `id` cannot forge it. If nothing answers
    // within `id_timeout` — "node not confirmed", the node does not start
    // (fail-closed), rather than continuing silently without protection.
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
                "node confirmed — the id from the link matched the responder"
            ),
            Err(e) => anyhow::bail!(
                "node not confirmed: dest_hash {} from the link did not answer within {id_timeout:?}: {e}",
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
    run_node_with_chat(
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
        files_dir,
    )
    .await
}

/// Long-lived process in TCP server mode (our node listens, peers connect to us).
async fn run_server(
    identity_name: String,
    listen_addr: String,
    aspect: String,
    seconds: u64,
    cfg: Config,
    wrap: Option<ServerObfs>,
    files_dir: PathBuf,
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
    run_node_with_chat(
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
        files_dir,
    )
    .await
}

/// AutoInterface mode: peer discovery via IPv6 link-local multicast + unicast UDP data plane.
///
/// Behaves like `run_server` (announce + listen + decrypt LXMF), but the transport differs:
/// there is no TCP: there is multicast peer discovery + per-peer unicast UDP. The periodic
/// self-announce is sent by `broadcast` to all known peers.
///
/// Known limitations of the 3d MVP: LR/LP/PathRequest arriving from AutoInterface are not handled
/// (the Link layer and path-request resolver were built for the TCP flow; UDP is 3e+).
/// AutoInterface mode; `also` — interfaces the same node holds beside it
/// (TASK-821: BLE, for `run --auto --ble`).
async fn run_auto(
    identity_name: String,
    device: Option<String>,
    aspect: String,
    seconds: u64,
    app_cfg: Config,
    files_dir: PathBuf,
    also: Vec<Iface>,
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

    // `IFACE-AUTO-LIMITS` item 2 / `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: the interface name
    // no longer has to come from a human, and without an explicit name
    // ALL suitable ones are adapted, not just one. An explicit `--device` remains and
    // takes priority — it is the equivalent of the reference `allowed_interfaces`, only
    // narrowing the list to exactly one name.
    let adopted: Vec<(String, Ipv6Addr, u32)> = match device {
        Some(name) => {
            let (addr, idx) = find_link_local(&name)
                .with_context(|| format!("find link-local IPv6 on {name}"))?;
            vec![(name, addr, idx)]
        }
        None => find_all_auto_interfaces().context("pick interfaces for AutoInterface")?,
    };

    // `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the group comes from `[auto_iface]`, not from
    // the public RNS constant. If not set, the wire stays as before.
    let group_id = app_cfg.auto_iface_group_id();
    let cfgs: Vec<_> = adopted
        .iter()
        .map(|(name, addr, idx)| discovery_config_for(&group_id, name.clone(), *idx, *addr))
        .collect();

    // Take them BEFORE the handover: `start_auto_interface` consumes the configs, and the log
    // needs them — they show which group and which interfaces the node is on.
    let device_names: Vec<&str> = adopted.iter().map(|(name, _, _)| name.as_str()).collect();
    let mcast_addr = cfgs[0].mcast_addr;

    // IFAC on the Wi-Fi data leg (`IFACE-AUTO-LIMITS` item 1) — the same resolution from
    // the config as for the TCP legs (:422, :549). Without an `[interface.*]` with network_name
    // or passphrase this is `None`, and the wire does not change.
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
    run_node_with_chat(
        MultiTransport::new(node_ifaces(Iface::Auto(handle), also)),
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
        files_dir,
    )
    .await
}

/// TASK-821: the interfaces of one `run` node — the first one and those it
/// holds beside it — in one transport, as the phone's `start_combined` holds
/// Wi-Fi and BLE (`MultiTransport` fans sends out to all and merges what
/// they receive; with transport on the node relays between them).
fn node_ifaces(first: Iface, also: Vec<Iface>) -> Vec<Iface> {
    std::iter::once(first).chain(also).collect()
}

/// TASK-821: `run --auto --ble` is refused under an IFAC segment. The BLE
/// leg carries no IFAC, so a node with transport on would relay the closed
/// Wi-Fi segment onto open BLE and back.
#[cfg(feature = "ble")]
fn bridge_allowed(cfg: &Config) -> Result<()> {
    if cfg
        .resolve_ifac()
        .context("resolve IFAC segment")?
        .is_some()
    {
        anyhow::bail!(
            "run --auto --ble: an IFAC segment is set ([interface.*] network_name or \
             passphrase in config.toml), and BLE carries no IFAC; a bridge would open the \
             closed segment. Run --auto and --ble as two nodes, or drop the segment"
        );
    }
    Ok(())
}

/// TASK-821: the BLE leg of a node — the transport and the BlueZ radio that
/// feeds it. Drop the radio guard and advertising and scanning stop.
#[cfg(feature = "ble")]
async fn start_ble_leg(
    radio: BluezRadioConfig,
) -> Result<(Iface, min_transport::ble::bluez::BluezRadio)> {
    let (handle, port) = start_ble_transport();
    let guard = run_bluez_radio(port, radio)
        .await
        .context("start the BlueZ radio (is bluetoothd running and the adapter present?)")?;
    info!("BLE leg up beside the node's other interfaces");
    Ok((Iface::Ble(handle), guard))
}

/// The radio settings that `run --ble`'s flags name.
#[cfg(feature = "ble")]
fn ble_radio_config(
    role: Option<BleRoleArg>,
    adapter: Option<String>,
    order: Option<LabelOrderArg>,
) -> BluezRadioConfig {
    let role = match role.unwrap_or(BleRoleArg::Both) {
        BleRoleArg::Both => BleRole::Both,
        BleRoleArg::Central => BleRole::Central,
        BleRoleArg::Peripheral => BleRole::Peripheral,
    };
    let label_order = match order.unwrap_or(LabelOrderArg::Before) {
        LabelOrderArg::Before => LabelOrder::BeforeChallenge,
        LabelOrderArg::After => LabelOrder::AfterProof,
    };
    BluezRadioConfig {
        adapter,
        role,
        link: CentralLinkConfig {
            label_order,
            ..Default::default()
        },
    }
}

/// TASK-459: BLE mode — the PC is a BLE neighbour of the Android app over
/// BlueZ, with the same terminal chat as `run_auto`.
#[cfg(feature = "ble")]
async fn run_ble(
    identity_name: String,
    aspect: String,
    seconds: u64,
    app_cfg: Config,
    files_dir: PathBuf,
    radio: BluezRadioConfig,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;
    let my_pub = me.public();
    let lxmf_aspects = [aspect.as_str()];
    let my_lxmf_dest = Destination::single_input(&my_pub, LXMF_APP_NAME, &lxmf_aspects)?;
    let store = open_node_store(&identity_name)?;

    let (handle, port) = start_ble_transport();
    // Held until the node loop ends.
    let radio = run_bluez_radio(port, radio)
        .await
        .context("start the BlueZ radio (is bluetoothd running and the adapter present?)")?;
    info!(
        identity = %my_pub.hex_hash(),
        lxmf_destination = %my_lxmf_dest.hex_hash(),
        "started run-ble loop"
    );

    let my_propagation_dest = if app_cfg.propagation.enabled {
        Destination::single_input(&me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT]).ok()
    } else {
        None
    };
    let ran = run_node_with_chat(
        MultiTransport::new(vec![Iface::Ble(handle)]),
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
        files_dir,
    )
    .await;
    // TASK-647: BlueZ would keep the connections after this process.
    radio.stop().await;
    ran
}

/// `PROP-NODE-STATS-ABSENT`: a human-readable snapshot of the propagation queue.
/// Formatting is separated from I/O (like [`link_established_report`]) — the test
/// does not open a Store. "Who is flooding" does not belong here and cannot:
/// the `propagation_queue` table has no column for the uploading party (see doc
/// [`min_store::propagation::PropagationStats`]).
fn format_propagation_stats(
    enabled: bool,
    max_queue_bytes: i64,
    stats: &min_store::propagation::PropagationStats,
) -> String {
    let oldest = match stats.oldest_received_at_ms {
        Some(ms) => ms.to_string(),
        None => "-- (queue empty)".to_string(),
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

/// `PROP-NODE-STATS-ABSENT`: read the propagation queue on request.
/// The same Store path as `run_server`/`send` (SQLite WAL + `busy_timeout`
/// close the race with the running node) — no separate wire protocol is needed:
/// the snapshot is needed by the operator locally, on the same machine where the DB lives.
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

/// Block "link established" for stdout. Carries no secrets: the session key must not be printed —
/// whoever read the output would decrypt this Link's traffic. The two sides are reconciled
/// by the test message itself: it is sealed with this same key, and parsing it
/// on the responder proves the match more strongly than printing hex does.
fn link_established_report(link_id: &[u8], derived_key: &[u8], sig_len: usize) -> String {
    format!(
        "[link established]\nlink_id     : {}\nsession_key : <redacted, {} bytes>\nsignature   : verified ({sig_len} bytes)\n",
        hex::encode(link_id),
        derived_key.len(),
    )
}

/// Initiator side: open a Link to the responder with the node's own
/// handshake (`min_node::link::initiator`): build the request to `--to`, send
/// it over TCP, wait for the proof, verify it against the long-term key in
/// `--to-pub` and derive the session key. Prints the link id and the verdict;
/// the session key is not printed.
async fn link_initiator(
    identity_name: String,
    server: String,
    to_hex: String,
    to_pub_hex: String,
    timeout_secs: u64,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;

    let to_bytes = hex::decode(&to_hex).context("--to is not hex")?;
    if to_bytes.len() != ADDRESS_LEN {
        anyhow::bail!("--to must be {ADDRESS_LEN} bytes, got {}", to_bytes.len());
    }
    let mut to_dest = [0u8; ADDRESS_LEN];
    to_dest.copy_from_slice(&to_bytes);

    let to_pub_bytes = hex::decode(&to_pub_hex).context("--to-pub is not hex")?;
    if to_pub_bytes.len() != 64 {
        anyhow::bail!("--to-pub must be 64 bytes, got {}", to_pub_bytes.len());
    }
    let mut to_pub_arr = [0u8; 64];
    to_pub_arr.copy_from_slice(&to_pub_bytes);
    PublicIdentity::from_bytes(&to_pub_arr)
        .map_err(|e| anyhow::anyhow!("--to-pub is not a valid PublicIdentity: {e}"))?;

    let built = build_direct_link_request(to_dest, to_pub_arr);
    let lr = built.lr;
    let expected_link_id = built.pending.expected_link_id;
    info!(
        from = %me.public().hex_hash(),
        to = %hex::encode(to_dest),
        link_id = %hex::encode(expected_link_id),
        "sending LINK_REQUEST"
    );

    let mut client = TcpAnnounceClient::connect(&server, None)
        .await
        .with_context(|| format!("connect {server}"))?;

    // Send our identity announce right away: the responder must know who we are for the exchange.
    // (Not critical here for the handshake itself — the proof is validated via --to-pub, not ours.)
    let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])?;
    let initial_announce = build_self_announce(
        &me,
        &min_node::profile::encode(&identity_name, "", None),
        &my_lxmf_dest,
        min_node::Clock::real(),
    );
    client.send_announce(&initial_announce).await.ok();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 3. Send LR and wait for LP.
    client
        .send_link_request(&lr)
        .await
        .context("send the link request")?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let lp = loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            anyhow::bail!("timeout: no link proof within {timeout_secs} s");
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::LinkProof(lp)) if lp.link_id == expected_link_id => break lp,
            Some(IncomingPacket::LinkProof(lp)) => {
                tracing::debug!(
                    received_link_id = %hex::encode(lp.link_id),
                    "LP with a foreign link_id, skipping (broadcast from the responder to all peers)"
                );
            }
            Some(_) => continue, // announce/data — ignore
            None => continue,    // timeout slice
        }
    };

    // 4. Verify the proof against the responder's long-term key, derive the
    // session key.
    let derived_key = complete_initiated_link(&built.pending, &lp).ok_or_else(|| {
        anyhow::anyhow!(
            "link proof rejected: not signed by the --to-pub key, or without the signalling bytes"
        )
    })?;

    print!(
        "{}",
        link_established_report(&expected_link_id, &derived_key, lp.signature.len())
    );

    info!(
        link_id = %hex::encode(expected_link_id),
        "Link established (initiator side)"
    );

    // 6. Send a test message over the established Link.
    // S4 (WIRE-CRYPTO-2): `seal_link` (XChaCha20-Poly1305) instead of Token+WireToken.
    // We are the Link initiator ⇒ dir=Initiator (anti-reflection); flags=0 (not ratchet).
    let plaintext = format!(
        "hello over Link from {} ({}!)",
        identity_name,
        me.public().hex_hash()
    );
    let cipher = min_crypto::seal_link(
        &derived_key,
        &expected_link_id,
        min_crypto::LINK_DIR_INITIATOR,
        min_packet::CONTEXT_NONE,
        0,
        plaintext.as_bytes(),
    );
    let link_data = DataPacket::new_for_link(expected_link_id, cipher, min_packet::CONTEXT_NONE);
    client
        .send_data(&link_data)
        .await
        .context("send link data")?;
    println!(
        "link_msg    : {} bytes plaintext sent via Link",
        plaintext.len()
    );

    // Give the responder time to decrypt and print before the connection closes.
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.close().await.ok();
    Ok(())
}

/// What `send` attaches; clap lets at most one through.
struct Attach {
    file: Option<PathBuf>,
    voice: Option<PathBuf>,
    image: Option<PathBuf>,
}

async fn send(
    identity_name: String,
    server: String,
    to_hex: String,
    text: Option<String>,
    attach: Attach,
    timeout_secs: u64,
    cfg: &Config,
) -> Result<()> {
    let path = identity_path(&identity_name)?;
    let me = load_identity(&path).with_context(|| format!("load {}", path.display()))?;

    let to_bytes = hex::decode(&to_hex).context("--to is not hex")?;
    if to_bytes.len() != ADDRESS_LEN {
        anyhow::bail!(
            "--to must be {ADDRESS_LEN} bytes ({} hex chars), got {}",
            ADDRESS_LEN * 2,
            to_bytes.len()
        );
    }
    let mut to_arr = [0u8; ADDRESS_LEN];
    to_arr.copy_from_slice(&to_bytes);

    let text = text.unwrap_or_default();
    // TASK-821 K3: the file is sealed before the connection, as the app
    // seals a picked file before it sends: a missing file fails here.
    let (outgoing, file_size) = match attach {
        Attach {
            file: None,
            voice: None,
            image: None,
        } => (Outgoing::Text(text), None),
        Attach {
            file: None,
            voice: Some(path),
            ..
        } => (Outgoing::voice_note(&path)?, None),
        Attach {
            file: None,
            image: Some(path),
            ..
        } => (Outgoing::photo(&path, text)?, None),
        Attach {
            file: Some(path), ..
        } => {
            let name = identity_name.clone();
            let open: chat::StoreOpener = std::sync::Arc::new(move || open_node_store(&name));
            let (file_id, size) =
                tokio::task::spawn_blocking(move || chat::import_file(&open, &path))
                    .await
                    .context("import task")??;
            println!("file        : {} ({size} B)", hex::encode(file_id));
            (
                Outgoing::File {
                    file_id,
                    caption: text,
                },
                Some(size),
            )
        }
    };
    let started = std::time::Instant::now();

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
        outgoing,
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
        SendOutcome::FileDownloaded => {
            println!(
                "downloaded  : the recipient has the file whole ({} B in {:.1} s)",
                file_size.unwrap_or_default(),
                started.elapsed().as_secs_f64()
            );
            Ok(())
        }
        SendOutcome::FileOnNode => {
            println!("stored      : the propagation node holds the file for the recipient");
            Ok(())
        }
        SendOutcome::Failed(reason) => anyhow::bail!("send failed: {reason}"),
        SendOutcome::TimedOut(last) => anyhow::bail!(
            "no delivery proof within {timeout_secs}s (last status: {last:?}); \
             the message stays in this identity's outbox"
        ),
        SendOutcome::FileNotPulled { pulled } => anyhow::bail!(
            "the message arrived, but the recipient did not finish pulling the file \
             within {timeout_secs}s (pulled, bytes of size: {pulled:?}); a file over the \
             recipient's auto-download threshold waits for a tap there, and a recipient \
             without this identity's card cannot reach it to pull"
        ),
    }
}

/// What one `send` carries.
#[derive(Debug)]
enum Outgoing {
    /// A text message.
    Text(String),
    /// TASK-821 K3: a photo inside the message, as the app's `send_lxmf`
    /// carries one (`image`: type and bytes).
    Photo {
        /// `png`, `webp` or `jpg`, as the app names the type.
        kind: &'static str,
        /// The picture.
        bytes: Vec<u8>,
        /// Caption; empty for none.
        caption: String,
    },
    /// TASK-821 K3: a voice note, inside the message as the app's
    /// `send_voice` puts it.
    Voice {
        /// The file name the recipient is told.
        name: String,
        /// The recorded note.
        bytes: Vec<u8>,
    },
    /// TASK-821 K3: a file imported into the sender's files
    /// ([`chat::import_file`]), sent by reference as the app sends one.
    File {
        /// The imported file.
        file_id: [u8; min_lxmf::FILE_REF_ID_LEN],
        /// Caption; empty for none.
        caption: String,
    },
}

/// The bytes at `path` for inside a message, refused over the inline cap.
fn inline_bytes(path: &std::path::Path, what: &str) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let cap = min_node::file_policy::INLINE_MAX_BYTES;
    if bytes.len() as u64 > cap {
        anyhow::bail!(
            "{what} goes inside the message: {} B is over {cap} B",
            bytes.len()
        );
    }
    Ok(bytes)
}

impl Outgoing {
    /// The photo at `path` with `caption`, typed by its extension as the
    /// app types a picture; over the inline cap it is refused (send it
    /// with `--file`).
    fn photo(path: &std::path::Path, caption: String) -> Result<Self> {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let kind = match ext.as_str() {
            "png" => "png",
            "webp" => "webp",
            "jpg" | "jpeg" => "jpg",
            _ => anyhow::bail!("--image takes a .png, .webp or .jpg file"),
        };
        let bytes = inline_bytes(path, "a photo")?;
        Ok(Self::Photo {
            kind,
            bytes,
            caption,
        })
    }

    /// The voice note at `path`, refused over the inline cap as the chat's
    /// `/voice` refuses it: a voice note never goes by reference.
    fn voice_note(path: &std::path::Path) -> Result<Self> {
        let bytes = inline_bytes(path, "a voice note")?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "voice.ogg".into());
        Ok(Self::Voice { name, bytes })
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
    /// The recipient said it has the sent file whole (`min:file_got`).
    FileDownloaded,
    /// The propagation node holds the whole sent file for the recipient.
    FileOnNode,
    /// The message with the file arrived, but its pull did not end in
    /// time; the last progress the recipient's requests told, if any, as
    /// (bytes held, size).
    FileNotPulled {
        /// Bytes the recipient held of the file's size, last told.
        pulled: Option<(u64, u64)>,
    },
}

/// How long `send` still waits for the LXMF proof once the packet proof
/// came: the two travel back to back.
const LXMF_PROOF_GRACE: Duration = Duration::from_secs(5);

/// Send one message through a node of its own over `iface`, and stop the
/// node once the send ends or `timeout` passes. A file ends when the
/// recipient has pulled it whole, or the propagation node holds it: until
/// then this node is where the recipient pulls it from.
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
    outgoing: Outgoing,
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

    // Unique per run: the outbox keeps every row under its `send_id` and the
    // column is unique, so a fixed id fails the second run (TASK-431).
    let send_id = format!("cli-send-{}", hex::encode(rand::random::<[u8; 16]>()));
    let (command, file) = match outgoing {
        Outgoing::Text(text) => (
            NodeCommand::SendLxmf {
                send_id: send_id.clone(),
                recipient_hash: to,
                title: Vec::new(),
                content: text.into_bytes(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                channel_id_hex: None,
                rel_from_hex: None,
            },
            None,
        ),
        // The command the app's `send_lxmf` gives for a photo (`min-ffi`).
        Outgoing::Photo {
            kind,
            bytes,
            caption,
        } => (
            NodeCommand::SendLxmf {
                send_id: send_id.clone(),
                recipient_hash: to,
                title: Vec::new(),
                content: caption.into_bytes(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: Some((kind.to_owned(), bytes)),
                files: Vec::new(),
                channel_id_hex: None,
                rel_from_hex: None,
            },
            None,
        ),
        // The command the app's `send_voice` gives (`min-ffi`).
        Outgoing::Voice { name, bytes } => (
            NodeCommand::SendVoice {
                send_id: send_id.clone(),
                recipient_hash: to,
                ttl_secs: None,
                reply_quote: None,
                reply_to: None,
                name,
                bytes,
            },
            None,
        ),
        // The command the app's `send_file` gives (`min-ffi`).
        Outgoing::File { file_id, caption } => (
            NodeCommand::SendFile {
                send_id: send_id.clone(),
                recipient_hash: to,
                content: caption.into_bytes(),
                ttl_secs: None,
                reply_quote: None,
                reply_to: None,
                file_id,
            },
            Some(file_id),
        ),
    };
    commands_tx
        .send(command)
        .await
        .context("node stopped before the send")?;

    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut last = None;
    let mut pulled = None;
    let outcome = loop {
        let event = match tokio::time::timeout_at(deadline, events_rx.recv()).await {
            Err(_) => {
                break match (file, last) {
                    (Some(_), Some(SendStatus::Delivered { .. })) => {
                        SendOutcome::FileNotPulled { pulled }
                    }
                    (None, Some(SendStatus::Delivered { kind })) => SendOutcome::Delivered(kind),
                    (_, last) => SendOutcome::TimedOut(last),
                }
            }
            Ok(None) => break SendOutcome::Failed("node stopped".into()),
            Ok(Some(event)) => event,
        };
        match event {
            NodeEvent::SendReceipt {
                send_id: id,
                status,
            } if id == send_id => {
                info!(?status, "send status");
                match status {
                    SendStatus::Delivered {
                        kind: min_packet::ProofKind::Lxmf,
                    } if file.is_none() => {
                        break SendOutcome::Delivered(min_packet::ProofKind::Lxmf)
                    }
                    SendStatus::Delivered { .. } => {
                        // A file still has its pull ahead; only a text
                        // ends on the proofs.
                        if file.is_none() {
                            deadline = deadline.min(tokio::time::Instant::now() + LXMF_PROOF_GRACE);
                        }
                        last = Some(status);
                    }
                    SendStatus::StoredOnNode if file.is_none() => break SendOutcome::StoredOnNode,
                    SendStatus::Failed { reason } => break SendOutcome::Failed(reason.to_string()),
                    status => last = Some(status),
                }
            }
            NodeEvent::FilePeerProgress {
                file_id,
                received,
                size,
                ..
            } if Some(file_id) == file => {
                info!(received, size, "the recipient pulls the file");
                pulled = Some((received, size));
            }
            NodeEvent::FileDownloadedByPeer { file_id, .. } if Some(file_id) == file => {
                break SendOutcome::FileDownloaded
            }
            NodeEvent::FileUpload {
                file_id,
                status: FileUploadStatus::OnNode,
            } if Some(file_id) == file => break SendOutcome::FileOnNode,
            _ => {}
        }
    };

    shutdown.cancel();
    node.await.context("node task")??;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_run(args: &[&str]) -> Result<Command, clap::Error> {
        let argv = ["min", "run", "--identity", "a"].iter().chain(args);
        Cli::try_parse_from(argv).map(|cli| cli.command)
    }

    /// TASK-821 (643 AC#3): `run --auto --ble` is one node with both
    /// interfaces: clap takes the pair (it refused it), and the node's
    /// transport holds the network leg and BLE side by side, as the phone's
    /// `start_combined` does. AutoInterface itself needs a link-local
    /// multicast interface and its fixed ports, so a TCP server stands in
    /// for the network leg here.
    #[tokio::test]
    #[cfg(feature = "ble")]
    async fn auto_and_ble_run_in_one_node() {
        let Command::Run { auto, ble, .. } = parse_run(&["--auto", "--ble"]).unwrap() else {
            panic!("not run");
        };
        assert!(auto && ble.ble, "both flags reach the node");
        assert!(parse_run(&["--listen", "127.0.0.1:0", "--ble"]).is_err());
        assert!(parse_run(&["--server", "127.0.0.1:1", "--ble"]).is_err());

        let server = min_transport::serve("127.0.0.1:0", None).await.unwrap();
        let (handle, _port) = start_ble_transport();
        let ifaces = node_ifaces(Iface::Server(server), vec![Iface::Ble(handle)]);
        let kinds: Vec<_> = ifaces.iter().map(Iface::kind).collect();
        assert_eq!(
            kinds,
            vec![
                min_transport::InterfaceKind::Tcp,
                min_transport::InterfaceKind::Ble
            ]
        );
        let _transport = MultiTransport::new(ifaces);
    }

    /// Every help text of the program and its subcommands, with its place:
    /// the commands, their arguments and the values an argument takes.
    fn help_texts() -> Vec<(String, String)> {
        fn collect(cmd: &clap::Command, out: &mut Vec<(String, String)>) {
            let mut add = |place: String, text: Option<&clap::builder::StyledStr>| {
                out.extend(text.map(|t| (place, t.to_string())));
            };
            let name = cmd.get_name().to_owned();
            add(name.clone(), cmd.get_about());
            add(name.clone(), cmd.get_long_about());
            for arg in cmd.get_arguments() {
                let place = format!("{name} --{}", arg.get_id());
                add(place.clone(), arg.get_help());
                add(place.clone(), arg.get_long_help());
                for value in arg.get_possible_values() {
                    add(format!("{place} {}", value.get_name()), value.get_help());
                }
            }
            for sub in cmd.get_subcommands() {
                collect(sub, out);
            }
        }
        let mut texts = Vec::new();
        collect(&<Cli as clap::CommandFactory>::command(), &mut texts);
        assert!(texts.len() > 60, "only {} help texts seen", texts.len());
        texts
    }

    /// Min "does not interoperate with Reticulum networks" (README.md): the
    /// help must not offer their programs as a peer.
    #[test]
    fn help_promises_no_reticulum_peers() {
        const PROGRAMS: [&str; 4] = ["rnsd", "sideband", "columba", "nomadnet"];
        let names = |text: &str| {
            let text = text.to_lowercase();
            PROGRAMS.iter().any(|p| text.contains(p))
        };
        assert!(names("(for example, the reference rnsd)"));
        let bad: Vec<_> = help_texts().into_iter().filter(|(_, t)| names(t)).collect();
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// Every argument says what it is for.
    #[test]
    fn every_argument_has_a_help_text() {
        let cli = <Cli as clap::CommandFactory>::command();
        let mut seen = 0;
        let mut bare = Vec::new();
        for sub in cli.get_subcommands() {
            for arg in sub.get_arguments() {
                seen += 1;
                if arg.get_help().is_none() {
                    bare.push(format!("{} --{}", sub.get_name(), arg.get_id()));
                }
            }
        }
        assert!(seen > 50, "only {seen} arguments seen");
        assert!(bare.is_empty(), "{bare:?}");
    }

    /// The help is read by people who run a node: it carries no task
    /// numbers and no names of our design pages.
    #[test]
    fn help_carries_no_internal_labels() {
        // `IFACE-AUTO-LIMITS` is a label, `ML-DSA-65` is not.
        fn has_label(text: &str) -> bool {
            text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .any(|word| {
                    let long = |p: &&str| p.len() >= 3 && p.bytes().all(|b| b.is_ascii_uppercase());
                    word.starts_with("TASK-") || word.split('-').filter(long).count() >= 2
                })
                || ["§", "Step ", " item "].iter().any(|m| text.contains(m))
        }
        assert!(
            has_label("see TASK-1") && has_label("IFACE-AUTO-LIMITS") && !has_label("ML-DSA-65")
        );

        let texts = help_texts();
        let bad: Vec<_> = texts.iter().filter(|(_, t)| has_label(t)).collect();
        assert!(
            bad.is_empty(),
            "{} help texts carry labels: {bad:#?}",
            bad.len()
        );
    }

    /// TASK-821: a bridge of Wi-Fi and BLE is refused under an IFAC
    /// segment, which BLE does not carry; without one it is allowed.
    #[test]
    #[cfg(feature = "ble")]
    fn auto_and_ble_are_refused_under_an_ifac_segment() {
        let closed: Config = toml::from_str(
            "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\nifac_size = 128",
        )
        .unwrap();
        let err = bridge_allowed(&closed).unwrap_err().to_string();
        assert!(err.contains("IFAC"), "{err}");
        assert!(bridge_allowed(&Config::default()).is_ok());
    }

    /// TASK-459: `--ble` alone is a mode, with both roles and the label
    /// before the challenge.
    #[test]
    #[cfg(feature = "ble")]
    fn ble_is_a_mode_with_both_roles_by_default() {
        let Command::Run { ble, .. } = parse_run(&["--ble"]).unwrap() else {
            panic!("not run");
        };
        let BleArgs {
            ble,
            ble_role,
            adapter,
            ble_label_order,
        } = *ble;
        assert!(ble);
        let cfg = ble_radio_config(ble_role, adapter, ble_label_order);
        assert_eq!(cfg.role, min_transport::ble::bluez::BleRole::Both);
        assert_eq!(cfg.adapter, None);
        assert_eq!(
            cfg.link.label_order,
            min_transport::ble::handshake::LabelOrder::BeforeChallenge
        );
    }

    /// The arms of the field measurement reach the radio.
    #[test]
    #[cfg(feature = "ble")]
    fn ble_flags_reach_the_radio_config() {
        let Command::Run { ble, .. } = parse_run(&[
            "--ble",
            "--ble-role",
            "central",
            "--adapter",
            "hci1",
            "--ble-label-order",
            "after",
        ])
        .unwrap() else {
            panic!("not run");
        };
        let cfg = ble_radio_config(ble.ble_role, ble.adapter, ble.ble_label_order);
        assert_eq!(cfg.role, min_transport::ble::bluez::BleRole::Central);
        assert_eq!(cfg.adapter.as_deref(), Some("hci1"));
        assert_eq!(
            cfg.link.label_order,
            min_transport::ble::handshake::LabelOrder::AfterProof
        );
        let peripheral = parse_run(&["--ble", "--ble-role", "peripheral"]).unwrap();
        let Command::Run { ble, .. } = peripheral else {
            panic!("not run");
        };
        assert_eq!(ble.ble_role, Some(BleRoleArg::Peripheral));
    }

    /// `--ble` is a mode: it conflicts with `--server` and `--listen`, and
    /// its flags need it. Live control: each refused line parses without the
    /// conflicting half. With `--auto` it is one node with both (TASK-821,
    /// [`auto_and_ble_run_in_one_node`]).
    #[test]
    fn ble_conflicts_with_the_other_modes_and_its_flags_need_it() {
        let refused: [&[&str]; 5] = [
            &["--ble", "--server", "127.0.0.1:4242"],
            &["--ble", "--listen", "127.0.0.1:4242"],
            &["--ble-role", "central"],
            &["--adapter", "hci0"],
            &["--ble-label-order", "after"],
        ];
        let controls: [&[&str]; 5] = [
            &["--server", "127.0.0.1:4242"],
            &["--listen", "127.0.0.1:4242"],
            &["--ble", "--ble-role", "central"],
            &["--ble", "--adapter", "hci0"],
            &["--ble", "--ble-label-order", "after"],
        ];
        let mut refused_count = 0;
        for args in refused {
            refused_count += usize::from(parse_run(args).is_err());
        }
        let mut control_count = 0;
        for args in controls {
            control_count += usize::from(parse_run(args).is_ok());
        }
        assert_eq!((refused_count, control_count), (5, 5));
    }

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
        let link = wrap.bare_n1_link_value();
        assert_eq!(
            Some(hex::encode(hint.node_key).as_str()),
            link.split('.').nth(1)
        );
        assert!(endpoint_hint(Some(&wrap), None).unwrap().is_none());
        assert!(endpoint_hint(None, Some(addr)).is_err());
    }

    /// The link-established report carries no session key: whoever reads stdout
    /// (redirect, tmux scrollback, `script`, journal under systemd) decrypts
    /// the traffic of this Link.
    #[test]
    fn link_report_carries_no_session_key() {
        let link_id = [0xAAu8; 16];
        let key = [0x5Cu8; 64];
        let report = link_established_report(&link_id, &key, 64);
        // Evidence of execution: the session_key line IS in the report,
        // otherwise the test would pass on an empty report, bypassing the mechanism.
        assert!(report.contains("session_key"), "report: {report}");
        assert!(report.contains(&hex::encode(link_id)), "link_id: {report}");
        assert!(
            !report.contains(&hex::encode(key)),
            "session key leaked into stdout: {report}"
        );
        assert!(
            !report.contains(&hex::encode(&key[..8])),
            "key preview leaked into stdout: {report}"
        );
    }

    /// Redirected stdout is indistinguishable from a terminal, so the decision
    /// is made before generation: there is no way to recover the phrase after it.
    #[test]
    fn mnemonic_sink_refuses_non_tty() {
        assert!(check_mnemonic_sink(true, false).is_ok(), "terminal");
        assert!(check_mnemonic_sink(true, true).is_ok(), "terminal + flag");
        assert!(
            check_mnemonic_sink(false, true).is_ok(),
            "explicit permission"
        );
        assert!(
            check_mnemonic_sink(false, false).is_err(),
            "non-TTY without --allow-non-tty must be refused"
        );
    }

    /// `PROP-NODE-STATS-ABSENT`: the report names all four numbers of the snapshot
    /// (swapped columns are visible, rather than cancelling each other out).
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

    /// An empty queue differs from a queue with epoch 0 — the same invariant
    /// as `PropagationStats::oldest_received_at_ms` in `min-store`, here
    /// checked at the level of the report text, not only the structure.
    #[test]
    fn propagation_stats_report_distinguishes_empty_from_epoch_zero() {
        let stats = min_store::propagation::PropagationStats {
            rows: 0,
            bytes: 0,
            dests: 0,
            oldest_received_at_ms: None,
        };
        let report = format_propagation_stats(false, 0, &stats);
        assert!(report.contains("queue empty"), "{report}");
    }

    // NET-RENDEZVOUS item 1: `min-cli node-link`.

    /// Minimal link — without `id` (propagation off) and without `n`
    /// (label not set): §3.8.1 example 1, "open TCP".
    #[test]
    fn node_link_minimal_has_no_id_or_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, &[], None, None);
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
            Some(&obfs.bare_n1_link_value()),
            Some(&"a".repeat(64)),
            &[],
            Some(&"b".repeat(48)),
            Some("thirty-two-characters-label-here"),
        );
        let qr = render_link_qr(&link).unwrap();
        let rows: Vec<Vec<char>> = qr.lines().map(|l| l.chars().collect()).collect();
        let width = rows[0].len();
        assert!(rows.iter().all(|r| r.len() == width), "ragged rows");
        assert_eq!(rows.len(), width.div_ceil(2), "not square: {width} wide");
    }

    /// `id` goes right after `p`, before `n` — the same order as in §3.8.1.
    #[test]
    fn node_link_carries_the_wrapper_verbatim() {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let w = obfs.bare_n1_link_value();
        let uri = format_node_link("203.0.113.7", 443, Some(&w), None, &[], None, None);
        assert_eq!(uri, format!("min://node?h=203.0.113.7&p=443&w={w}"));
        let carried = uri.split("&w=").nth(1).unwrap();
        assert_eq!(
            ClientObfs::parse_allowing_bare_n1(carried).unwrap(),
            ClientObfs::parse_allowing_bare_n1(&w).unwrap()
        );
    }

    /// TASK-768: `node-link --wrap` asks for bare `n1`, which is switched
    /// off: refused before any state is read or made, with the reason.
    #[test]
    fn node_link_refuses_bare_n1_before_touching_state() {
        let err = node_link(
            "task-768-no-such-identity".into(),
            "203.0.113.7".into(),
            443,
            Vec::new(),
            None,
            true,
            false,
            &Config::default(),
        )
        .expect_err("node-link --wrap issued a link");
        let text = format!("{err:#}");
        assert!(text.contains("--wrap") && text.contains("\"t1\""), "{text}");
    }

    #[test]
    fn node_link_carries_the_tls_pin_after_the_wrapper() {
        let identity = TlsIdentity::generate("203.0.113.7").unwrap();
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())
            .unwrap()
            .with_tls(&identity)
            .unwrap();
        let (w, k) = (obfs.link_value().unwrap(), identity.pin_hex().unwrap());
        let uri = format_node_link("203.0.113.7", 443, Some(&w), Some(&k), &[], None, None);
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
        let uri = format_node_link("203.0.113.7", 443, None, None, &[], Some(&id), None);
        assert_eq!(uri, format!("min://node?h=203.0.113.7&p=443&id={id}"));
    }

    /// An empty label is the same as no label (`NodeUri.kt` also reads
    /// the absence of `n=` as `label = ""`; symmetry must not break
    /// with an extra `&n=` without content).
    #[test]
    fn node_link_omits_empty_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, &[], None, Some(""));
        assert_eq!(uri, "min://node?h=203.0.113.7&p=443");
    }

    /// Non-ASCII label (a Cyrillic name, the example of plan §3.8.1) — percent-encoded
    /// UTF-8 bytes, symmetric to `URLDecoder.decode(_, "UTF-8")` on the receiver.
    #[test]
    fn node_link_percent_encodes_non_ascii_label() {
        let uri = format_node_link("203.0.113.7", 443, None, None, &[], None, Some("Коля"));
        assert_eq!(
            uri,
            "min://node?h=203.0.113.7&p=443&n=%D0%9A%D0%BE%D0%BB%D1%8F"
        );
    }

    /// IPv6 host in `%5B…%5D` (§3.8.1: "IPv6 in the link in `%5B…%5D`") —
    /// `encode_query_value` does not know about hosts separately, but `[`/`:`/`]` are not
    /// part of the unreserved set and therefore are encoded on their own.
    #[test]
    fn node_link_encodes_ipv6_brackets() {
        let uri = format_node_link("[2001:db8::1]", 4242, None, None, &[], None, None);
        assert_eq!(uri, "min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=4242");
    }

    /// TASK-776: `--also` roads follow profile 0 as numbered keys, before
    /// `id`/`n`; the wrapper and pin are not repeated (inherited, §7.1).
    #[test]
    fn node_link_carries_the_profiles_after_profile_0() {
        let also: Vec<AlsoProfile> = ["443/wifi", "[2001:db8::1]:24123", "198.51.100.9:8443/cell"]
            .iter()
            .map(|t| AlsoProfile::parse(t).unwrap())
            .collect();
        let uri = format_node_link(
            "203.0.113.7",
            24123,
            Some("t1.w"),
            Some("kk"),
            &also,
            None,
            Some("Kolya"),
        );
        assert_eq!(
            uri,
            "min://node?h=203.0.113.7&p=24123&w=t1.w&k=kk\
             &h1=203.0.113.7&p1=443&m1=w\
             &h2=%5B2001%3Adb8%3A%3A1%5D&p2=24123\
             &h3=198.51.100.9&p3=8443&m3=c&n=Kolya"
        );
    }

    /// TASK-776 §7.2: a `min serve --role mail` link with five profiles (four
    /// `--also`, their wrapper inherited) is one QR of version 15 at most, at
    /// the level `QrCode::new` picks. The numbers of the plan's table.
    #[test]
    fn a_five_profile_link_fits_qr_version_15() {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let w = obfs.bare_n1_link_value().replacen("n1", "t1", 1);
        let also: Vec<AlsoProfile> = [
            "443/wifi",
            "198.51.100.23:24123",
            "[2001:db8::17]:24123",
            "192.0.2.200:443/cell",
        ]
        .iter()
        .map(|t| AlsoProfile::parse(t).unwrap())
        .collect();
        let id = "c".repeat(min_identity::ADDRESS_LEN * 2);
        let mut sizes = Vec::new();
        for n in [1usize, 3, 5] {
            let link = format_node_link(
                "203.0.113.7",
                24123,
                Some(&w),
                Some(&"b".repeat(64)),
                &also[..n - 1],
                Some(&id),
                Some("Kolya"),
            );
            let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
            let qrcode::Version::Normal(version) = code.version() else {
                panic!("micro QR for a link")
            };
            sizes.push((n, link.len(), version));
        }
        eprintln!("profiles, bytes, QR version: {sizes:?}");
        let (_, _, five) = sizes[2];
        assert!(five <= 15, "{sizes:?}");
    }

    /// `+` is the only character that is "safe per RFC 3986, but dangerous for
    /// `URLDecoder`": that one decodes it as a space
    /// (`application/x-www-form-urlencoded`), so a literal `+` in the label
    /// must become `%2B`, not stay as it is.
    #[test]
    fn encode_query_value_escapes_plus() {
        assert_eq!(encode_query_value("a+b"), "a%2Bb");
    }

    /// the unreserved set (letters/digits/`-_.~`) passes through unchanged.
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

    /// Not `ADDRESS_LEN` (24 B = 48 hex) — the address algorithm constant, not
    /// literal 48: it is caught by the same technique already used by
    /// `ContactUriTest`/`NodeUriTest` on the Kotlin side.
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

    /// Rounds of [`a_cli_secret_file_is_never_seen_half_written`].
    const SECRET_RACE_ROUNDS: usize = 20_000;

    /// TASK-702: a second `min` process loading the database key while the
    /// first one creates it sees either no key file or the whole one — never
    /// a file under its final name before its bytes are in it (`must hold 64
    /// hex characters`). Each round removes the key file, lines both threads
    /// up on a barrier, and has the reader poll `load_or_create_db_key` once
    /// the file shows up; the key it reads must be the creator's.
    #[test]
    fn a_cli_secret_file_is_never_seen_half_written() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};

        let path = scratch_dir("key-race").join(DB_KEY_FILE);
        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        // Set once the creator has returned: a key file still absent then is
        // a failure too, and the reader must not poll forever.
        let returned = Arc::new(AtomicBool::new(false));

        let reader = {
            let (path, start, end) = (path.clone(), start.clone(), end.clone());
            let returned = returned.clone();
            std::thread::spawn(move || {
                let mut seen = Vec::new();
                for _ in 0..SECRET_RACE_ROUNDS {
                    start.wait();
                    let got = loop {
                        let gave_up = returned.load(Ordering::Acquire);
                        if !path.exists() {
                            if gave_up {
                                break Err("no key file".to_string());
                            }
                            continue;
                        }
                        break load_or_create_db_key(&path).map_err(|e| format!("{e:#}"));
                    };
                    seen.push(got);
                    end.wait();
                }
                seen
            })
        };

        let mut made = Vec::new();
        for _ in 0..SECRET_RACE_ROUNDS {
            start.wait();
            made.push(load_or_create_db_key(&path).map_err(|e| format!("{e:#}")));
            returned.store(true, Ordering::Release);
            end.wait();
            returned.store(false, Ordering::Release);
            let _ = std::fs::remove_file(&path);
        }
        let seen = reader.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        let bad: Vec<_> = made
            .iter()
            .zip(&seen)
            .enumerate()
            .filter(|(_, (made, seen))| !matches!((made, seen), (Ok(a), Ok(b)) if a == b))
            .collect();
        assert!(
            bad.is_empty(),
            "{} of {SECRET_RACE_ROUNDS} rounds saw a half-written key file, the first: {:?}",
            bad.len(),
            bad.first()
        );
    }

    /// TASK-702: a staging file a crash left beside the key file holds the
    /// key; the next create of that file removes it, and the `.tmp` older
    /// writers staged in. Files that are not staging files of this path stay.
    #[test]
    fn a_staging_file_left_by_a_crash_goes_with_the_next_secret_create() {
        let dir = scratch_dir("key-swept");
        let path = dir.join(DB_KEY_FILE);
        let left = [
            dir.join(format!("{DB_KEY_FILE}.staging-1-0")),
            dir.join(format!("{DB_KEY_FILE}.tmp")),
        ];
        let kept = [
            dir.join(format!("{DB_KEY_FILE}.bak")),
            dir.join("identity.wrap.staging-1-0"),
        ];
        for file in left.iter().chain(&kept) {
            std::fs::write(file, "ab".repeat(32)).unwrap();
        }

        load_or_create_db_key(&path).unwrap();

        let still: Vec<_> = left.iter().filter(|f| f.exists()).collect();
        let gone: Vec<_> = kept.iter().filter(|f| !f.exists()).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(still.is_empty(), "left behind: {still:?}");
        assert!(gone.is_empty(), "removed: {gone:?}");
    }

    /// A secret file that is there already is neither overwritten nor
    /// taken: creating it again is an error and its bytes stay.
    #[test]
    fn a_secret_file_is_never_overwritten() {
        let dir = scratch_dir("secret-exists");
        let path = dir.join(DB_KEY_FILE);
        create_secret_file(&path, "first").unwrap();
        let err = create_secret_file(&path, "second").unwrap_err();
        let held = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let kind = err
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind);
        assert_eq!(kind, Some(std::io::ErrorKind::AlreadyExists), "{err:#}");
        assert_eq!(held, "first");
    }

    /// The node's directory and the parents made for it are owner-only.
    #[test]
    fn store_dirs_are_created_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch_dir("private-dir");
        let dir = base.join("min").join("alice");
        create_private_dir(&dir).unwrap();
        for made in [base.join("min"), dir] {
            let mode = std::fs::metadata(&made).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", made.display());
        }
    }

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

    /// A listening node for `send` to reach: its LXMF destination, its
    /// address, its event stream and the task that runs it.
    async fn listening_bob(
        dir: &std::path::Path,
    ) -> (
        [u8; ADDRESS_LEN],
        String,
        tokio::sync::mpsc::Receiver<min_node::NodeEvent>,
        tokio::task::JoinHandle<std::result::Result<(), std::convert::Infallible>>,
    ) {
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let bob_dest = bob_lxmf.hash;
        let server = min_transport::serve_obfs("127.0.0.1:0", None, None)
            .await
            .unwrap();
        let addr = server.local_addr.to_string();
        let (bob_tx, bob_rx) = tokio::sync::mpsc::channel(1024);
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
                // A listening node is a service: it announces and answers on
                // its address, as `--listen` sets it (TASK-592).
                config: {
                    let mut c = Config::default();
                    c.announce.personal = true;
                    c.announce.answers_permanent = true;
                    c
                },
                events_tx: Some(min_node::EventSink::test(bob_tx)),
                shutdown: None,
                commands: None,
            },
        ));
        (bob_dest, addr, bob_rx, bob_node)
    }

    /// Texts the listening node has received so far, with their
    /// verification flag.
    fn received_texts(
        bob_rx: &mut tokio::sync::mpsc::Receiver<min_node::NodeEvent>,
    ) -> Vec<(Vec<u8>, bool)> {
        let mut received = Vec::new();
        while let Ok(event) = bob_rx.try_recv() {
            if let min_node::NodeEvent::LxmfReceived {
                content, verified, ..
            } = event
            {
                received.push((content, verified));
            }
        }
        received
    }

    /// TASK-431: two `send` runs in a row with one identity and one database
    /// both deliver. The outbox keeps the first run's row under its
    /// `send_id`, and that column is unique, so a second run that reused the
    /// id failed with `UNIQUE constraint failed: outbox.send_id`.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_sends_in_a_row_with_one_identity_both_deliver() {
        let dir = scratch_dir("send-twice");
        let (bob_dest, addr, mut bob_rx, bob_node) = listening_bob(&dir).await;
        let alice = PrivateIdentity::generate().private_bytes();
        let alice_db = dir.join("alice.db");

        for text in ["first", "second"] {
            // Each run is its own process: a fresh identity load, store and
            // connection, as `min send` does.
            let client = min_transport::tcp_client::connect_persistent(&addr, None)
                .await
                .unwrap();
            let outcome = send_via_node(
                "alice".into(),
                PrivateIdentity::from_private_bytes(&alice),
                min_store::Store::open(&alice_db, None).unwrap(),
                Config::default(),
                Iface::Client(client),
                bob_dest,
                Outgoing::Text(text.into()),
                Duration::from_secs(60),
            )
            .await
            .unwrap();
            assert_eq!(
                outcome,
                SendOutcome::Delivered(min_packet::ProofKind::Lxmf),
                "run {text:?}"
            );
        }
        assert_eq!(
            received_texts(&mut bob_rx),
            vec![(b"first".to_vec(), true), (b"second".to_vec(), true)]
        );

        bob_node.abort();
    }

    /// `send` runs a node of its own (TASK-170 §8): it pulls the listening
    /// node's bundle, sends under the secure session and returns on the LXMF
    /// proof; the recipient gets the text verified. The classic envelope it
    /// used to build here opens nowhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_delivers_through_a_node() {
        let dir = scratch_dir("send-node");
        let (bob_dest, addr, mut bob_rx, bob_node) = listening_bob(&dir).await;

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
            Outgoing::Text("through a node".into()),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SendOutcome::Delivered(min_packet::ProofKind::Lxmf));
        assert_eq!(
            received_texts(&mut bob_rx),
            vec![(b"through a node".to_vec(), true)]
        );

        bob_node.abort();
    }

    /// TASK-821 K3: `send --file` takes the app's path — the file sealed into
    /// the sender's files, `SendFile` by reference — and the listening node
    /// pulls it from the sending one. The send ends on the recipient's "have
    /// it whole", and the recipient reads back the same bytes.
    ///
    /// The recipient holds the sender's card, as a phone holds a contact's:
    /// the pull raises a Link to the sender, and a sender it knows nothing
    /// of (no card, no announce) leaves the pull waiting (`PeerUnknown`).
    #[tokio::test(flavor = "multi_thread")]
    async fn send_file_reaches_the_node_whole() {
        let dir = scratch_dir("send-file");
        let alice = PrivateIdentity::generate();
        let alice_db = dir.join("alice.db");
        {
            let alice_store = min_store::Store::open(&alice_db, None).unwrap();
            let now_ms = min_store::now_ms();
            let card = crate::card::own_card(
                &alice,
                &alice_store,
                "pc",
                u64::try_from(now_ms / 1000).unwrap(),
            )
            .unwrap();
            let link = min_node::intro_carrier::link(&card);
            let bob_store = min_store::Store::open(dir.join("bob.db"), None).unwrap();
            min_node::pq_bundle_session::bind_verified_intro_card(
                &min_node::intro_carrier::parse_link(&link).unwrap(),
                &bob_store,
                now_ms,
            )
            .unwrap();
        }
        let (bob_dest, addr, mut bob_rx, bob_node) = listening_bob(&dir).await;

        // Several chunks and a short last one, so the last chunk is its own.
        let len = 3 * min_crypto::file_seal::FILE_CHUNK_LEN as usize + 4_321;
        let mut seed = 0x821u32;
        let sent: Vec<u8> = (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let path = dir.join("stand.bin");
        std::fs::write(&path, &sent).unwrap();

        let open_db = alice_db.clone();
        let open: chat::StoreOpener =
            std::sync::Arc::new(move || Ok(min_store::Store::open(&open_db, None)?));
        let (file_id, size) = chat::import_file(&open, &path).unwrap();
        assert_eq!(size, len as u64);

        let client = min_transport::tcp_client::connect_persistent(&addr, None)
            .await
            .unwrap();
        let outcome = send_via_node(
            "alice".into(),
            alice,
            min_store::Store::open(&alice_db, None).unwrap(),
            Config::default(),
            Iface::Client(client),
            bob_dest,
            Outgoing::File {
                file_id,
                caption: "from the PC".into(),
            },
            Duration::from_secs(120),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SendOutcome::FileDownloaded);

        let mut offered = None;
        while let Ok(event) = bob_rx.try_recv() {
            if let min_node::NodeEvent::LxmfReceived {
                content,
                verified,
                file_id: Some(id),
                ..
            } = event
            {
                offered = Some((content, verified, id));
            }
        }
        assert_eq!(offered, Some((b"from the PC".to_vec(), true, file_id)));
        bob_node.abort();

        let bob_store = min_store::Store::open(dir.join("bob.db"), None).unwrap();
        let mut read = Vec::new();
        while read.len() < len {
            let want = min_store::files::FILE_READ_MAX.min((len - read.len()) as u64);
            read.extend(
                bob_store
                    .file_read(&file_id, read.len() as u64, want)
                    .unwrap(),
            );
        }
        assert!(read == sent, "the node reads back the bytes the PC sent");
        let info = bob_store.file_info(&file_id).unwrap().unwrap();
        assert_eq!(
            (info.name.as_str(), info.mime.as_str()),
            ("stand.bin", "application/octet-stream")
        );
    }

    /// `send --to` names the address width the code checks: `ADDRESS_LEN`
    /// bytes, twice as many hex characters (it said 16 bytes = 32 hex).
    #[test]
    fn send_help_names_the_address_width() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let help = cli
            .find_subcommand_mut("send")
            .unwrap()
            .render_long_help()
            .to_string();
        let width = format!("{ADDRESS_LEN} bytes = {} hex", ADDRESS_LEN * 2);
        assert!(help.contains(&width), "{help}");
    }

    /// `--text` is the caption with `--file` and required without it.
    #[test]
    fn send_takes_a_file_or_a_text() {
        let base = [
            "min",
            "send",
            "--identity",
            "a",
            "--server",
            "s",
            "--to",
            "t",
        ];
        let parse = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--text", "hi"]).is_ok());
        let Command::Send { text, file, .. } = parse(&["--file", "/x/a.mp4"]).unwrap().command
        else {
            panic!("not send");
        };
        assert_eq!((text, file), (None, Some(PathBuf::from("/x/a.mp4"))));
        assert!(parse(&["--voice", "/x/n.ogg"]).is_ok());
        assert!(parse(&["--file", "/x/a.mp4", "--voice", "/x/n.ogg"]).is_err());
        assert!(parse(&["--image", "/x/p.png"]).is_ok());
        assert!(parse(&["--image", "/x/p.png", "--file", "/x/a.mp4"]).is_err());
        assert!(parse(&["--image", "/x/p.png", "--voice", "/x/n.ogg"]).is_err());
    }

    /// TASK-821 K3: `send --image` puts the photo inside the message with
    /// its type and caption, as the app's photo send does.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_image_arrives_as_a_photo() {
        let dir = scratch_dir("send-image");
        let (bob_dest, addr, mut bob_rx, bob_node) = listening_bob(&dir).await;
        let picture: Vec<u8> = (0..2_000u32).map(|i| (i * 13 % 251) as u8).collect();
        let path = dir.join("stand.PNG");
        std::fs::write(&path, &picture).unwrap();

        let client = min_transport::tcp_client::connect_persistent(&addr, None)
            .await
            .unwrap();
        let outcome = send_via_node(
            "alice".into(),
            PrivateIdentity::generate(),
            min_store::Store::open(dir.join("alice.db"), None).unwrap(),
            Config::default(),
            Iface::Client(client),
            bob_dest,
            Outgoing::photo(&path, "a photo".into()).unwrap(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SendOutcome::Delivered(min_packet::ProofKind::Lxmf));

        let mut photos = Vec::new();
        while let Ok(event) = bob_rx.try_recv() {
            if let min_node::NodeEvent::LxmfReceived { content, image, .. } = event {
                photos.push((content, image));
            }
        }
        assert_eq!(
            photos,
            vec![(b"a photo".to_vec(), Some(("png".to_string(), picture)))]
        );
        bob_node.abort();

        assert!(Outgoing::photo(&dir.join("x.gif"), String::new()).is_err());
    }

    /// TASK-821 K3: `send --voice` puts the note inside the message marked
    /// as one, as the app's `send_voice` does; the recipient gets it as a
    /// voice note with the same bytes.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_voice_arrives_as_a_voice_note() {
        let dir = scratch_dir("send-voice");
        let (bob_dest, addr, mut bob_rx, bob_node) = listening_bob(&dir).await;
        let note: Vec<u8> = (0..3_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let path = dir.join("note.ogg");
        std::fs::write(&path, &note).unwrap();

        let client = min_transport::tcp_client::connect_persistent(&addr, None)
            .await
            .unwrap();
        let outcome = send_via_node(
            "alice".into(),
            PrivateIdentity::generate(),
            min_store::Store::open(dir.join("alice.db"), None).unwrap(),
            Config::default(),
            Iface::Client(client),
            bob_dest,
            Outgoing::voice_note(&path).unwrap(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(outcome, SendOutcome::Delivered(min_packet::ProofKind::Lxmf));

        let mut voices = Vec::new();
        while let Ok(event) = bob_rx.try_recv() {
            if let min_node::NodeEvent::LxmfReceived { voice, files, .. } = event {
                voices.push((voice, files));
            }
        }
        assert_eq!(voices, vec![(true, vec![("note.ogg".to_string(), note)])]);
        bob_node.abort();

        let big = dir.join("big.ogg");
        std::fs::write(
            &big,
            vec![0u8; min_node::file_policy::INLINE_MAX_BYTES as usize + 1],
        )
        .unwrap();
        assert!(Outgoing::voice_note(&big).is_err());
    }
}
