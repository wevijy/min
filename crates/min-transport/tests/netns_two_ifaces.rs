// SPDX-License-Identifier: Apache-2.0
//! `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: a node on two interfaces, measured on a
//! live kernel rather than argued from the socket API.
//!
//! The scenes live in network namespaces: `unshare -Urn` gives an
//! unprivileged process root INSIDE the namespace, so `ip link add` works
//! without sudo, and the test re-executes itself inside. Scenes with a peer
//! start a second process in its own namespace (`unshare -n` from the node's
//! namespace) and wire two veth pairs between them: node `hA`↔`pA` peer, node
//! `hB`↔`pB` peer. Two separate L2 segments, one peer address on each.
//!
//! Scenes and the pre-registered reading of both outcomes:
//! 1. [`one_receive_socket_holds_group_membership_on_both_ifindexes`] — the
//!    kernel keeps the group on both devices for ONE socket joined twice.
//!    Membership on one device only ⇒ the repeated join does not work.
//! 2. [`a_node_with_two_interfaces_finds_a_peer_on_each_and_is_heard_on_each`]
//!    — the production `start_auto_interface` with both interfaces: each peer
//!    address is `Connected` with the scope of ITS interface, the peer hears
//!    our announce and a valid reverse on each interface. A missing or
//!    cross-scoped peer ⇒ the shared receive path or the per-interface send
//!    path is broken.
//! 3. [`adopting_one_interface_misses_the_peer_behind_the_other`] —
//!    counterfactual: the pre-multi shape, one adopted interface. The peer
//!    behind `hB` must stay unseen for a window in which scene 2 sees it
//!    within a second (the peer announces every 200 ms). Seen ⇒ the scene
//!    does not separate the two shapes.
//! 4. [`per_interface_receive_sockets_on_a_reuseport_port_lose_unicast_stickily`]
//!    — counterfactual for the socket shape: per-interface receive sockets on
//!    one `SO_REUSEPORT` port, built by the production builders.
//! 5. [`on_a_shared_segment_a_dead_interface_hands_the_peer_to_the_live_one`]
//!    — `IFACE-AUTO-MULTI-REMAINDER` (1). Both node interfaces sit on ONE
//!    segment (a bridge in the peer's namespace), and the interface the peer
//!    was first heard on goes down. Within `PEERING_TIMEOUT` plus two job
//!    ticks: no `Disconnected`, no frame through the live interface, the peer
//!    hears nothing ⇒ the peer is kept alive through a dead interface (the
//!    defect). `Disconnected`, then `Connected` with the live scope, frames
//!    both ways ⇒ the peer moved to the interface that still hears it.
//!    `IFACE-AUTO-MULTI-REMAINDER` (4) reads the same window's log: no carrier
//!    loss, or one naming the live interface ⇒ the echo clock is still shared;
//!    one loss naming the dead interface ⇒ per interface. An announce failure
//!    warning without the dead interface's name, or more of them than one plus
//!    one per `ANNOUNCE_SEND_WARN_INTERVAL` ⇒ not named / not rate limited
//!    (measured before the limit: 165 in the window).
//! 6. [`a_join_refused_on_one_interface_skips_it_and_serves_the_other`] —
//!    `IFACE-AUTO-MULTI-REMAINDER` (3). The start fails ⇒ one interface's
//!    join still takes the whole start down. It succeeds, the peer behind the
//!    healthy interface is found, and one warning names the refused one ⇒ the
//!    interface is skipped, as the reference does.
//!
//! A missing instrument FAILS here instead of skipping, for the reason given in
//! `netns_ifindex.rs`: a silent `return` reads as coverage that is not there.
//! Opting out is by filter only (`--skip netns`).

// Stdout is the purpose here: it carries the peer protocol, and the arm counts
// must be visible, or a zero reads as "not seen" rather than "did not happen".
#![allow(clippy::print_stdout)]

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_packet::DataPacket;
use min_transport::auto_iface::discovery::{
    build_socket, build_unicast_socket, ANNOUNCE_SEND_WARN_INTERVAL,
};
use min_transport::auto_iface::iface::InterfaceLabel;
use min_transport::auto_iface::{
    compute_multicast_group, descope_link_local, if_nametoindex, peering_hash,
    start_auto_interface, start_discovery, unicast_discovery_port, DiscoveryConfig, DiscoveryEvent,
    MulticastAddressType, MulticastScope, PeerEvent, DEFAULT_DATA_PORT, DEFAULT_GROUP_ID,
    PEERING_HASH_LEN, PEERING_TIMEOUT, PEER_JOB_INTERVAL,
};
use min_transport::tcp_client::IncomingPacket;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::{span, Event, Metadata, Subscriber};

/// Set in the node process, inside the node's namespace.
const CHILD_ENV: &str = "MIN_NETNS_TWO_CHILD";
/// Set in the peer process, inside the peer's namespace.
const PEER_ENV: &str = "MIN_NETNS_TWO_PEER";

/// Two dummy devices with pinned MACs: a fixed MAC gives a fixed EUI-64
/// link-local.
const DUMMIES: [(&str, &str); 2] = [
    ("mtwo0", "02:00:00:00:00:11"),
    ("mtwo1", "02:00:00:00:00:12"),
];

/// Veth pairs: (node end, node MAC, peer end, peer MAC).
const VETHS: [(&str, &str, &str, &str); 2] = [
    ("hA", "02:00:00:00:00:a1", "pA", "02:00:00:00:00:b1"),
    ("hB", "02:00:00:00:00:a2", "pB", "02:00:00:00:00:b2"),
];

/// Scene 5: the bridge in the peer's namespace joining `pA` and `pB` into ONE
/// segment. The peer's single address lives on it.
const BRIDGE: (&str, &str) = ("br0", "02:00:00:00:00:c1");

const DISCOVERY_PORT: u16 = 29720;
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(200);

/// Scene 4 sizing, fixed before the run. With two sockets in a reuseport
/// group a sticky hash sends each flow wholly to one of them:
/// - P(no flow misrouted | sticky 50/50) = 2^-32 ≈ 2.3e-10 — a green "nothing
///   lost" would not be luck;
/// - P(a flow of 5 unsplit | per-datagram 50/50) = 2^-4, for all 32 flows
///   2^-128 — zero split flows rules per-datagram spreading out.
///
/// It was 16 flows of 10 (TASK-425): a gate went red with all 16 on `a`,
/// and 3200 samples under load (2000 fresh socket pairs in one scene, 1200
/// whole scenes in parallel) folded none and spread like a fair coin, so the
/// red reads as the 2^-16 chance itself. A mechanism that folds every flow
/// onto one socket does it for 32 flows as for 16; only the chance halves
/// its exponent. The datagram total stays at 160, so arm S's one socket
/// queues no more than before.
const FLOWS: usize = 32;
const PER_FLOW: usize = 5;
/// Multicast datagrams per socket in scene 4's premise check.
const MCAST_COUNT: usize = 10;
const MCAST_PORT: u16 = 29730;

// ---------------------------------------------------------------- plumbing

/// Run `node` as the scene body in the right process.
///
/// Outside any namespace: re-exec this test under `unshare -Urn` and assert
/// it passed. In the peer process: run the peer. Otherwise run `node`.
fn scene(test_name: &str, node: impl FnOnce()) {
    if std::env::var(PEER_ENV).is_ok() {
        run_peer();
        return;
    }
    if std::env::var(CHILD_ENV).is_ok() {
        node();
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    let status = Command::new("unshare")
        .args(["-Urn"])
        .arg(&exe)
        .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .status();
    match status {
        Ok(status) => assert!(
            status.success(),
            "the scene inside the netns failed; see the child output above"
        ),
        Err(e) => panic!(
            "INSTRUMENT MISSING: cannot run `unshare -Urn` ({e}). The scene needs \
             user namespaces (`/proc/sys/user/max_user_namespaces > 0`). Opt out \
             by filter only: `--skip netns`."
        ),
    }
}

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("INSTRUMENT MISSING: no `ip` ({e})"));
    assert!(
        out.status.success(),
        "ip {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Link-local of `ifname` once DAD has finished. A tentative address cannot
/// source a datagram, and a scene started before DAD would measure the wrong
/// thing.
fn settled_link_local(ifname: &str) -> Option<Ipv6Addr> {
    let out = ip(&["-o", "-6", "addr", "show", "dev", ifname, "scope", "link"]);
    if out.contains("tentative") {
        return None;
    }
    out.split_whitespace()
        .find(|t| t.starts_with("fe80"))
        .and_then(|t| t.split('/').next())
        .and_then(|t| t.parse().ok())
}

async fn wait_settled_link_local(ifname: &str) -> Ipv6Addr {
    for _ in 0..200 {
        if let Some(addr) = settled_link_local(ifname) {
            return addr;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("INSTRUMENT BROKEN: {ifname} has no settled link-local after 10 s");
}

/// Group memberships as the KERNEL holds them, not as our code believes.
///
/// `/proc/net/igmp6` is outside the mechanism under test: our own echo is
/// delivered by membership on the group, so a socket that lost a device's
/// membership would still hear itself and look healthy.
fn group_membership_ifindexes(group: Ipv6Addr) -> Vec<u32> {
    let hex: String = group.octets().iter().map(|b| format!("{b:02x}")).collect();
    let mut out: Vec<u32> = std::fs::read_to_string("/proc/net/igmp6")
        .expect("INSTRUMENT MISSING: no /proc/net/igmp6")
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let idx: u32 = f.next()?.parse().ok()?;
            let _dev = f.next()?;
            (f.next()? == hex).then_some(idx)
        })
        .collect();
    out.sort_unstable();
    out
}

fn group() -> Ipv6Addr {
    compute_multicast_group(
        DEFAULT_GROUP_ID,
        MulticastAddressType::Temporary,
        MulticastScope::Link,
    )
}

fn token_of(addr: Ipv6Addr) -> [u8; PEERING_HASH_LEN] {
    peering_hash(DEFAULT_GROUP_ID, &descope_link_local(&addr.to_string()))
}

fn scene_config(ifname: &str, ifindex: u32, own: Ipv6Addr) -> DiscoveryConfig {
    DiscoveryConfig {
        group_id: DEFAULT_GROUP_ID.to_vec(),
        mcast_addr: group(),
        ifname: ifname.to_string(),
        ifindex,
        own_link_local: own,
        discovery_port: DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// A data frame the node's parser accepts, tagged in its destination and
/// token bytes so that an arm can tell its own frames from any other.
fn data_frame(tag: u8) -> Vec<u8> {
    DataPacket::new([tag; ADDRESS_LEN], vec![tag; 64], 0).to_bytes()
}

/// Every event the node process logs, as `LEVEL field=value ...`.
///
/// A scene whose reading includes "and it was said out loud" needs the log as
/// an instrument; `tracing-subscriber` is not a dependency, and `Subscriber`
/// lives in `tracing` itself (same instrument as `min-ffi/tests/log_privacy.rs`).
static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

struct FieldSink<'a>(&'a mut String);

impl Visit for FieldSink<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _meta: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _attrs: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _id: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _id: &span::Id, _follows: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut FieldSink(&mut line));
        LOGS.lock().unwrap().push(line);
    }
    fn enter(&self, _id: &span::Id) {}
    fn exit(&self, _id: &span::Id) {}
}

/// Install [`Capture`] for the node process. Each scene runs alone in its own
/// process (`scene` re-executes one test with `--exact`), so one global
/// subscriber per process is exactly one per scene.
fn capture_logs() {
    tracing::subscriber::set_global_default(Capture).expect("one subscriber per scene process");
}

/// Captured `WARN` lines from index `from` on that contain `needle`.
fn warnings_since(from: usize, needle: &str) -> Vec<String> {
    LOGS.lock().unwrap()[from..]
        .iter()
        .filter(|line| line.starts_with("WARN") && line.contains(needle))
        .cloned()
        .collect()
}

// ------------------------------------------------------------ the peer side

/// The peer process: a deliberately independent implementation of the wire
/// (plain sockets, no `min_transport` send or receive path), so that a green
/// scene is not our code agreeing with itself.
///
/// Protocol on stdin/stdout, one line each:
/// - prints `PEER_READY` (it is inside its namespace by then);
/// - `LINKS` → brings `pA`/`pB` up, waits for DAD, prints `PEER_ADDRS <pA> <pB>`;
/// - `ANNOUNCE` → announces its token on each interface every 200 ms, and
///   prints every distinct `HEARD_MCAST|HEARD_REVERSE <src> <ifname> <valid>`;
/// - `FLOWS <port> <flows> <per_flow>` → unicast bursts from `pA` to the node's
///   `hA` address, one source port per flow; prints `FLOWS_SENT`;
/// - `MCAST <port> <count>` → multicast from `pA`; prints `MCAST_SENT`;
/// - `BRIDGE` (instead of `LINKS`) → joins `pA`/`pB` into one bridge, brings
///   everything up, waits for DAD on the bridge and makes it the peer's ONLY
///   interface; prints `PEER_ADDRS <bridge>`;
/// - `LISTEN_DATA` → listens on the data port, prints every distinct
///   `HEARD_DATA <src> <tag>`;
/// - `DATA <tag> <count> <addr>...` → `count` data frames tagged `tag` to each
///   node address through the peer's first interface; prints `DATA_SENT`;
/// - stdin EOF → exit.
fn run_peer() {
    runtime().block_on(peer_main());
}

async fn peer_main() {
    println!("PEER_READY");
    // Stdin is read by a plain thread: a blocking read must not sit on the
    // runtime.
    let (tx, mut commands) = mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { return };
            if tx.send(line).is_err() {
                return;
            }
        }
    });

    let names = [VETHS[0].2, VETHS[1].2];
    let mut own: Vec<(String, u32, Ipv6Addr)> = Vec::new();
    while let Some(line) = commands.recv().await {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [] => continue,
            ["LINKS"] => {
                for name in names {
                    ip(&["link", "set", name, "up"]);
                }
                for name in names {
                    let addr = wait_settled_link_local(name).await;
                    let idx = if_nametoindex(name).expect("peer ifindex");
                    own.push((name.to_string(), idx, addr));
                }
                println!("PEER_ADDRS {} {}", own[0].2, own[1].2);
            }
            ["BRIDGE"] => {
                let (bridge, mac) = BRIDGE;
                // Snooping off: the bridge floods the group to both ports as a
                // plain segment would, instead of learning ports from MLD
                // reports that nothing in the scene queries.
                ip(&[
                    "link",
                    "add",
                    bridge,
                    "address",
                    mac,
                    "type",
                    "bridge",
                    "mcast_snooping",
                    "0",
                ]);
                for name in names {
                    ip(&["link", "set", name, "master", bridge]);
                    ip(&["link", "set", name, "up"]);
                }
                ip(&["link", "set", bridge, "up"]);
                let addr = wait_settled_link_local(bridge).await;
                let idx = if_nametoindex(bridge).expect("bridge ifindex");
                own = vec![(bridge.to_string(), idx, addr)];
                println!("PEER_ADDRS {addr}");
            }
            ["LISTEN_DATA"] => {
                let sock = peer_listen_socket(DEFAULT_DATA_PORT, &[]);
                tokio::spawn(async move {
                    let mut reported = HashSet::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        let (n, src) = sock.recv_from(&mut buf).await.expect("peer data recv");
                        let SocketAddr::V6(src) = src else { continue };
                        let Ok(frame) = DataPacket::from_bytes(&buf[..n]) else {
                            continue;
                        };
                        let tag = frame.encrypted_token.first().copied().unwrap_or(0);
                        let line = format!("HEARD_DATA {} {tag}", src.ip());
                        if reported.insert(line.clone()) {
                            println!("{line}");
                        }
                    }
                });
            }
            ["DATA", tag, count, addrs @ ..] => {
                let (_, idx, _) = own[0];
                let frame = data_frame(tag.parse().unwrap());
                let sock = UdpSocket::bind("[::]:0").await.expect("data socket");
                for _ in 0..count.parse::<usize>().unwrap() {
                    for addr in addrs {
                        let dest =
                            SocketAddrV6::new(addr.parse().unwrap(), DEFAULT_DATA_PORT, 0, idx);
                        // A send refused by the peer's own stack is a scene
                        // fact, not a peer crash: the node side reads delivery.
                        let _ = sock.send_to(&frame, dest).await;
                    }
                }
                println!("DATA_SENT");
            }
            ["ANNOUNCE"] => peer_announce_and_listen(&own),
            ["FLOWS", port, flows, per_flow] => {
                let (_, idx, _) = own[0];
                let dest = SocketAddrV6::new(node_link_local(0), port.parse().unwrap(), 0, idx);
                let mut socks = Vec::new();
                for _ in 0..flows.parse::<usize>().unwrap() {
                    socks.push(UdpSocket::bind("[::]:0").await.expect("flow socket"));
                }
                for _ in 0..per_flow.parse::<usize>().unwrap() {
                    for sock in &socks {
                        sock.send_to(b"flow", dest).await.expect("flow send");
                    }
                }
                println!("FLOWS_SENT");
            }
            ["MCAST", port, count] => {
                let (_, idx, _) = own[0];
                let sock = peer_announce_socket(idx);
                let dest = SocketAddrV6::new(group(), port.parse().unwrap(), 0, idx);
                for _ in 0..count.parse::<usize>().unwrap() {
                    sock.send_to(b"mcast", dest).await.expect("mcast send");
                }
                println!("MCAST_SENT");
            }
            other => panic!("peer: unknown command {other:?}"),
        }
    }
}

/// The node's EUI-64 link-local on veth `i`, derived from the pinned MAC. The
/// peer cannot ask the node's namespace, and the node asserts it separately.
fn node_link_local(i: usize) -> Ipv6Addr {
    let mac: Vec<u8> = VETHS[i]
        .1
        .split(':')
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        u16::from_be_bytes([mac[0] ^ 0x02, mac[1]]),
        u16::from_be_bytes([mac[2], 0xff]),
        u16::from_be_bytes([0xfe, mac[3]]),
        u16::from_be_bytes([mac[4], mac[5]]),
    )
}

fn peer_announce_socket(ifindex: u32) -> UdpSocket {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    sock.set_only_v6(true).unwrap();
    sock.set_nonblocking(true).unwrap();
    sock.set_multicast_if_v6(ifindex).unwrap();
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())
        .unwrap();
    UdpSocket::from_std(sock.into()).unwrap()
}

fn peer_listen_socket(port: u16, join_on: &[u32]) -> UdpSocket {
    let sock = std::net::UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
        .expect("peer bind");
    for idx in join_on {
        sock.join_multicast_v6(&group(), *idx).expect("peer join");
    }
    sock.set_nonblocking(true).unwrap();
    UdpSocket::from_std(sock).unwrap()
}

fn peer_announce_and_listen(own: &[(String, u32, Ipv6Addr)]) {
    let by_index: HashMap<u32, String> = own.iter().map(|(n, i, _)| (*i, n.clone())).collect();
    let ours: HashSet<Ipv6Addr> = own.iter().map(|(_, _, a)| *a).collect();
    let indexes: Vec<u32> = own.iter().map(|(_, i, _)| *i).collect();

    let mcast = peer_listen_socket(DISCOVERY_PORT, &indexes);
    let reverse = peer_listen_socket(unicast_discovery_port(DISCOVERY_PORT).unwrap(), &[]);
    for (sock, kind) in [(mcast, "HEARD_MCAST"), (reverse, "HEARD_REVERSE")] {
        let by_index = by_index.clone();
        let ours = ours.clone();
        tokio::spawn(async move {
            let mut reported = HashSet::new();
            let mut buf = [0u8; 256];
            loop {
                let (n, src) = sock.recv_from(&mut buf).await.expect("peer recv");
                let SocketAddr::V6(src) = src else { continue };
                if ours.contains(src.ip()) {
                    continue; // own echo
                }
                let valid = n == PEERING_HASH_LEN && buf[..n] == token_of(*src.ip());
                let ifname = by_index
                    .get(&src.scope_id())
                    .cloned()
                    .unwrap_or_else(|| format!("scope{}", src.scope_id()));
                let line = format!("{kind} {} {ifname} {valid}", src.ip());
                if reported.insert(line.clone()) {
                    println!("{line}");
                }
            }
        });
    }

    for (_, idx, addr) in own {
        let sock = peer_announce_socket(*idx);
        let dest = SocketAddrV6::new(group(), DISCOVERY_PORT, 0, *idx);
        let token = token_of(*addr);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ANNOUNCE_INTERVAL);
            loop {
                ticker.tick().await;
                let _ = sock.send_to(&token, dest).await;
            }
        });
    }
}

// ------------------------------------------------------------ the node side

/// The peer process as seen from the node.
struct Peer {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::UnboundedReceiver<String>,
}

impl Peer {
    fn spawn(test_name: &str) -> Self {
        let exe = std::env::current_exe().expect("test binary path");
        let mut child = Command::new("unshare")
            .args(["-n"])
            .arg(&exe)
            .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
            .env(PEER_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("INSTRUMENT MISSING: `unshare -n` for the peer ({e})"));
        let stdout = child.stdout.take().expect("peer stdout");
        let stdin = child.stdin.take();
        let (tx, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
        }
    }

    fn send(&mut self, command: &str) {
        let stdin = self.stdin.as_mut().expect("peer stdin open");
        writeln!(stdin, "{command}").expect("write to peer");
        stdin.flush().expect("flush to peer");
    }

    /// The next marker `prefix` and the rest of its line; other lines are
    /// skipped. Matched anywhere in the line: libtest prints `test <name> ... `
    /// without a newline, so the peer's first marker lands mid-line.
    async fn expect(&mut self, prefix: &str, within: Duration) -> String {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.lines.recv()).await {
                Ok(Some(line)) => match line.find(prefix) {
                    Some(at) => return line[at..].to_string(),
                    None => continue,
                },
                Ok(None) => panic!("the peer exited before `{prefix}`"),
                Err(_) => panic!("no `{prefix}` from the peer within {within:?}"),
            }
        }
    }

    /// Every distinct `HEARD_*` line seen within `window`.
    async fn heard_within(&mut self, window: Duration) -> HashSet<String> {
        let deadline = tokio::time::Instant::now() + window;
        let mut heard = HashSet::new();
        while let Ok(Some(line)) = tokio::time::timeout_at(deadline, self.lines.recv()).await {
            if let Some(at) = line.find("HEARD_") {
                heard.insert(line[at..].to_string());
            }
        }
        heard
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One interface of the scene, both ends.
struct Wire {
    node_if: &'static str,
    node_index: u32,
    node_addr: Ipv6Addr,
    peer_if: &'static str,
    peer_addr: Ipv6Addr,
}

/// Start the peer, wire both veth pairs into its namespace and wait for DAD
/// on all four ends.
async fn wire_scene(test_name: &str) -> (Peer, [Wire; 2]) {
    wire_with(test_name, "LINKS").await
}

/// Scene 5's wiring: the same two veth pairs, but the peer bridges its ends
/// into ONE segment with ONE address. Both wires report that address.
async fn wire_bridge_scene(test_name: &str) -> (Peer, [Wire; 2]) {
    wire_with(test_name, "BRIDGE").await
}

async fn wire_with(test_name: &str, links_command: &str) -> (Peer, [Wire; 2]) {
    let mut peer = Peer::spawn(test_name);
    peer.expect("PEER_READY", Duration::from_secs(10)).await;

    let pid = peer.child.id().to_string();
    for (node_if, node_mac, peer_if, peer_mac) in VETHS {
        ip(&[
            "link", "add", node_if, "address", node_mac, "type", "veth", "peer", "name", peer_if,
            "address", peer_mac, "netns", &pid,
        ]);
        ip(&["link", "set", node_if, "up"]);
    }
    peer.send(links_command);
    let line = peer.expect("PEER_ADDRS", Duration::from_secs(15)).await;
    let mut peer_addrs: Vec<Ipv6Addr> = line
        .split_whitespace()
        .skip(1)
        .map(|a| a.parse().expect("peer address"))
        .collect();
    if peer_addrs.len() == 1 {
        peer_addrs.push(peer_addrs[0]);
    }

    let mut wires = Vec::new();
    for (i, &(node_if, _, peer_if, _)) in VETHS.iter().enumerate() {
        let node_addr = wait_settled_link_local(node_if).await;
        assert_eq!(
            node_addr,
            node_link_local(i),
            "link-local of {node_if} does not follow its pinned MAC; the peer would send elsewhere"
        );
        wires.push(Wire {
            node_if,
            node_index: if_nametoindex(node_if).expect("ifindex"),
            node_addr,
            peer_if,
            peer_addr: peer_addrs[i],
        });
    }
    let wires: [Wire; 2] = wires.try_into().ok().expect("two wires");
    // Proof of execution: two distinct devices on the node's end — otherwise
    // "a peer on each" would be about one thing twice. On the peer's end the
    // addresses are distinct for two segments and one for the bridge.
    assert_ne!(wires[0].node_index, wires[1].node_index);
    assert_eq!(
        wires[0].peer_addr == wires[1].peer_addr,
        links_command == "BRIDGE",
        "the peer's addresses do not match the wiring {links_command}"
    );
    (peer, wires)
}

/// Every `Connected` within `window`, as `addr → scope_id`.
async fn connected_within(
    events: &mut mpsc::Receiver<PeerEvent>,
    window: Duration,
) -> HashMap<Ipv6Addr, u32> {
    let deadline = tokio::time::Instant::now() + window;
    let mut seen = HashMap::new();
    while let Ok(Some(event)) = tokio::time::timeout_at(deadline, events.recv()).await {
        if let PeerEvent::Connected(state) = event {
            seen.insert(state.addr, state.scope_id);
        }
    }
    seen
}

fn heard(kind: &str, from: Ipv6Addr, on: &str) -> String {
    format!("{kind} {from} {on} true")
}

// ------------------------------------------------------------------ scenes

/// Scene 1. One receive socket, joined once per ifindex, and the kernel holds
/// the group on BOTH devices.
///
/// The positive control comes first: the scene reads "membership present or
/// not", and `/proc/net/igmp6` would show membership even if a dummy in the
/// netns carried no multicast at all. So first: the node HEARS itself.
#[test]
fn one_receive_socket_holds_group_membership_on_both_ifindexes() {
    scene(
        "one_receive_socket_holds_group_membership_on_both_ifindexes",
        || {
            runtime().block_on(async move {
                let mut cfgs = Vec::new();
                let mut indexes = Vec::new();
                for (ifname, mac) in DUMMIES {
                    ip(&["link", "add", ifname, "address", mac, "type", "dummy"]);
                    ip(&["link", "set", ifname, "up"]);
                    let own = wait_settled_link_local(ifname).await;
                    let idx = if_nametoindex(ifname).expect("ifindex");
                    cfgs.push(scene_config(ifname, idx, own));
                    indexes.push(idx);
                }
                indexes.sort_unstable();
                assert_ne!(indexes[0], indexes[1], "equal ifindexes: degenerate scene");

                // No membership before start, or "two after" would not differ
                // from "two all along".
                assert!(
                    group_membership_ifindexes(group()).is_empty(),
                    "group membership exists BEFORE start: dirty scene"
                );

                let label = Arc::new(InterfaceLabel::probe("mtwo0, mtwo1"));
                let mut discovery = start_discovery(cfgs, label).expect("discovery starts");

                let echo = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        match discovery.events.recv().await {
                            Some(DiscoveryEvent::SelfEcho { .. }) => return true,
                            Some(_) => continue,
                            None => return false,
                        }
                    }
                })
                .await;
                assert!(
                    matches!(echo, Ok(true)),
                    "INSTRUMENT BROKEN: the node did not hear itself, so this scene \
                     distinguishes nothing"
                );

                assert_eq!(
                    group_membership_ifindexes(group()),
                    indexes,
                    "the kernel holds the group on the wrong devices: one socket \
                     joined twice must hold it on both"
                );
            });
        },
    );
}

/// Scene 2. The production AutoInterface on two interfaces finds the peer
/// address behind EACH, with the scope of that interface, and is heard on
/// each: our announce and a valid reverse arrive on the right peer interface.
#[test]
fn a_node_with_two_interfaces_finds_a_peer_on_each_and_is_heard_on_each() {
    const NAME: &str = "a_node_with_two_interfaces_finds_a_peer_on_each_and_is_heard_on_each";
    scene(NAME, || {
        runtime().block_on(async move {
            let (mut peer, wires) = wire_scene(NAME).await;
            let cfgs = wires
                .iter()
                .map(|w| scene_config(w.node_if, w.node_index, w.node_addr))
                .collect();
            let mut node = start_auto_interface(cfgs, None).expect("AutoInterface starts");
            peer.send("ANNOUNCE");

            // (a) + (b): each peer address arrives through the shared socket
            // with the scope of its own interface. 3 s against a 200 ms
            // announce period.
            let connected = connected_within(&mut node.peer_events, Duration::from_secs(3)).await;
            let expected: HashMap<Ipv6Addr, u32> =
                wires.iter().map(|w| (w.peer_addr, w.node_index)).collect();
            assert_eq!(
                connected, expected,
                "a node on two interfaces must find the peer behind EACH, with the \
                 scope of that interface"
            );
            // The kernel's side of the same fact, after the behaviour, so that a
            // broken join fails the behavioural assertion above first.
            let mut members = vec![wires[0].node_index, wires[1].node_index];
            members.sort_unstable();
            assert_eq!(group_membership_ifindexes(group()), members);

            // The other direction: the peer hears our announce on each
            // interface, and a reverse carrying the token of the address that
            // interface owns. The first reverse leaves after
            // REVERSE_PEERING_INTERVAL on a PEER_JOB_INTERVAL tick (~8 s).
            let expected_heard: HashSet<String> = wires
                .iter()
                .flat_map(|w| {
                    [
                        heard("HEARD_MCAST", w.node_addr, w.peer_if),
                        heard("HEARD_REVERSE", w.node_addr, w.peer_if),
                    ]
                })
                .collect();
            let observed = peer.heard_within(Duration::from_secs(14)).await;
            assert_eq!(
                observed, expected_heard,
                "the peer must hear our announce and a valid reverse on each \
                 interface, from that interface's address only"
            );
        });
    });
}

/// Scene 3, counterfactual. One adopted interface — the shape before this
/// change. The peer behind `hB` stays unseen for 5 s (25 of its announces),
/// while scene 2 sees it within 3 s; the peer behind `hA` is the positive
/// control that the scene carries traffic at all.
#[test]
fn adopting_one_interface_misses_the_peer_behind_the_other() {
    const NAME: &str = "adopting_one_interface_misses_the_peer_behind_the_other";
    scene(NAME, || {
        runtime().block_on(async move {
            let (mut peer, wires) = wire_scene(NAME).await;
            let only = &wires[0];
            let cfg = scene_config(only.node_if, only.node_index, only.node_addr);
            let mut node = start_auto_interface(vec![cfg], None).expect("AutoInterface starts");
            peer.send("ANNOUNCE");

            let connected = connected_within(&mut node.peer_events, Duration::from_secs(5)).await;
            assert_eq!(
                connected.get(&only.peer_addr),
                Some(&only.node_index),
                "INSTRUMENT BROKEN: even the peer behind the adopted interface is unseen"
            );
            assert!(
                !connected.contains_key(&wires[1].peer_addr),
                "the peer behind the unadopted interface was found; the scene does not separate the shapes: {connected:?}"
            );

            let observed = peer.heard_within(Duration::from_secs(1)).await;
            assert!(observed.contains(&heard("HEARD_MCAST", only.node_addr, only.peer_if)));
            assert!(
                !observed
                    .iter()
                    .any(|line| line.contains(wires[1].peer_if)),
                "the node is heard behind the unadopted interface: {observed:?}"
            );
        });
    });
}

/// Drain `sock` until it stays quiet for 300 ms; `(source, scope_id)` per
/// datagram.
async fn drain(sock: &UdpSocket) -> Vec<SocketAddrV6> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    while let Ok(Ok((_, src))) =
        tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await
    {
        let SocketAddr::V6(src) = src else { continue };
        out.push(src);
    }
    out
}

/// Scene 4, counterfactual for the socket shape.
///
/// Arm R — the naive "full socket set per interface": two production
/// `build_unicast_socket` on one port, socket `a` standing for `hA`'s stack,
/// `b` for `hB`'s. `FLOWS` flows of `PER_FLOW` reverse-sized datagrams from
/// the peer on `pA`. Reading fixed in advance: every datagram arrives (the
/// kernel lost nothing — positive control), no flow is split between the
/// sockets (the hash is sticky, not per datagram), and at least one flow
/// lands wholly on `b`, whose receive loop drops a `hA` scope — a peer lost
/// for good, not now and then. See the sizing note at [`FLOWS`].
///
/// Arm S — the shape built: ONE socket takes every flow, all with `hA`'s scope.
///
/// Arm M — premise check for the multicast role: two production `build_socket`
/// sockets on one port, each joined on ONE interface (the per-interface shape
/// of the rescued WIP). Reading: each gets every datagram ⇒ multicast is not
/// hit by the sticky hash (only unicast is); fewer ⇒ multicast is hit too.
#[test]
fn per_interface_receive_sockets_on_a_reuseport_port_lose_unicast_stickily() {
    const NAME: &str = "per_interface_receive_sockets_on_a_reuseport_port_lose_unicast_stickily";
    scene(NAME, || {
        runtime().block_on(async move {
            let (mut peer, wires) = wire_scene(NAME).await;
            let reverse_port = unicast_discovery_port(DISCOVERY_PORT).unwrap();
            let flows_cmd = format!("FLOWS {reverse_port} {FLOWS} {PER_FLOW}");

            // Arm R.
            let a = build_unicast_socket(DISCOVERY_PORT).expect("socket a");
            let b = build_unicast_socket(DISCOVERY_PORT).expect("socket b");
            peer.send(&flows_cmd);
            peer.expect("FLOWS_SENT", Duration::from_secs(5)).await;
            let (on_a, on_b) = (drain(&a).await, drain(&b).await);
            drop((a, b));

            assert_eq!(
                on_a.len() + on_b.len(),
                FLOWS * PER_FLOW,
                "INSTRUMENT BROKEN: the kernel did not deliver every datagram"
            );
            assert!(
                on_a.iter()
                    .chain(&on_b)
                    .all(|s| s.scope_id() == wires[0].node_index),
                "every flow came in through hA"
            );
            let ports = |v: &[SocketAddrV6]| v.iter().map(|s| s.port()).collect::<HashSet<_>>();
            let (ports_a, ports_b) = (ports(&on_a), ports(&on_b));
            assert_eq!(
                ports_a.union(&ports_b).count(),
                FLOWS,
                "proof of execution: flows"
            );
            let split = ports_a.intersection(&ports_b).count();
            println!(
                "ARM_R flows={FLOWS} per_flow={PER_FLOW} on_a={} on_b={} split={split}",
                ports_a.len(),
                ports_b.len()
            );
            assert_eq!(
                split, 0,
                "a flow split between the sockets: the hash is not sticky"
            );
            assert!(
                !ports_b.is_empty(),
                "none of {FLOWS} flows went to the other socket (p = 2^-{FLOWS} under a \
                 sticky hash): the shape defect is not shown"
            );

            // Arm S.
            let shared = build_unicast_socket(DISCOVERY_PORT).expect("shared socket");
            peer.send(&flows_cmd);
            peer.expect("FLOWS_SENT", Duration::from_secs(5)).await;
            let on_shared = drain(&shared).await;
            println!("ARM_S datagrams={}", on_shared.len());
            assert_eq!(on_shared.len(), FLOWS * PER_FLOW);
            assert!(on_shared
                .iter()
                .all(|s| s.scope_id() == wires[0].node_index && *s.ip() == wires[0].peer_addr));
            drop(shared);

            // Arm M.
            let joined = |ifindex: u32| {
                let (sock, joins) =
                    build_socket(group(), MCAST_PORT, &[ifindex]).expect("mcast socket");
                assert!(
                    joins.iter().all(Result::is_ok),
                    "join on {ifindex}: {joins:?}"
                );
                sock
            };
            let ma = joined(wires[0].node_index);
            let mb = joined(wires[1].node_index);
            peer.send(&format!("MCAST {MCAST_PORT} {MCAST_COUNT}"));
            peer.expect("MCAST_SENT", Duration::from_secs(5)).await;
            let (got_a, got_b) = (drain(&ma).await, drain(&mb).await);
            println!("ARM_M on_a={} on_b={}", got_a.len(), got_b.len());
            assert_eq!(
                (got_a.len(), got_b.len()),
                (MCAST_COUNT, MCAST_COUNT),
                "multicast on the shared port did not reach every socket"
            );
        });
    });
}

/// The first `Connected` of `addr` within `within`, as its scope.
async fn next_connected(
    events: &mut mpsc::Receiver<PeerEvent>,
    addr: Ipv6Addr,
    within: Duration,
) -> Option<u32> {
    let deadline = tokio::time::Instant::now() + within;
    while let Ok(Some(event)) = tokio::time::timeout_at(deadline, events.recv()).await {
        if let PeerEvent::Connected(state) = event {
            if state.addr == addr {
                return Some(state.scope_id);
            }
        }
    }
    None
}

/// Scopes of every data frame tagged `tag` from `from` within `within`.
async fn data_scopes_within(
    incoming: &mut mpsc::Receiver<(Ipv6Addr, u32, IncomingPacket)>,
    from: Ipv6Addr,
    tag: u8,
    within: Duration,
) -> Vec<u32> {
    let deadline = tokio::time::Instant::now() + within;
    let mut scopes = Vec::new();
    while let Ok(Some((sender, scope, packet))) =
        tokio::time::timeout_at(deadline, incoming.recv()).await
    {
        if let IncomingPacket::Data(frame) = packet {
            if sender == from && frame.encrypted_token.first() == Some(&tag) {
                scopes.push(scope);
            }
        }
    }
    scopes
}

/// Scene 5, `IFACE-AUTO-MULTI-REMAINDER` (1). Two node interfaces on ONE
/// segment, and the interface the peer was first heard on goes down.
///
/// Which interface hears the peer first is a race, so the scene reads it from
/// the `Connected` scope and takes THAT one down. Before the failure, a
/// frame each way through it is the positive control. After it, for
/// `PEERING_TIMEOUT` plus two job ticks, every second: the peer sends a frame
/// to our address on the live interface, and the node sends one to the peer
/// on the scope it currently knows. Both readings are printed before any
/// assertion (`SHARED_L2 ...`), the defect's as much as the cure's.
///
/// The same window's log answers `IFACE-AUTO-MULTI-REMAINDER` (4): which
/// interface lost its carrier, which one fails to announce, and how often that
/// failure is said.
#[test]
fn on_a_shared_segment_a_dead_interface_hands_the_peer_to_the_live_one() {
    const NAME: &str = "on_a_shared_segment_a_dead_interface_hands_the_peer_to_the_live_one";
    const TAG_IN_BEFORE: u8 = 0x11;
    const TAG_OUT_BEFORE: u8 = 0x12;
    const TAG_IN_AFTER: u8 = 0x21;
    const TAG_OUT_AFTER: u8 = 0x22;
    scene(NAME, || {
        capture_logs();
        runtime().block_on(async move {
            let (mut peer, wires) = wire_bridge_scene(NAME).await;
            let peer_addr = wires[0].peer_addr;
            let cfgs = wires
                .iter()
                .map(|w| scene_config(w.node_if, w.node_index, w.node_addr))
                .collect();
            let mut node = start_auto_interface(cfgs, None).expect("AutoInterface starts");
            peer.send("LISTEN_DATA");
            peer.send("ANNOUNCE");

            let first = next_connected(&mut node.peer_events, peer_addr, Duration::from_secs(3))
                .await
                .expect("INSTRUMENT BROKEN: the peer on the shared segment is not found");
            let (dead, live) = match wires.iter().position(|w| w.node_index == first) {
                Some(0) => (&wires[0], &wires[1]),
                Some(_) => (&wires[1], &wires[0]),
                None => panic!("the peer came with scope {first}, which is none of ours"),
            };

            // Positive control: both directions work through `dead` first.
            peer.send(&format!("DATA {TAG_IN_BEFORE} 3 {}", dead.node_addr));
            let before = data_scopes_within(
                &mut node.incoming,
                peer_addr,
                TAG_IN_BEFORE,
                Duration::from_secs(2),
            )
            .await;
            assert!(
                before.contains(&dead.node_index),
                "INSTRUMENT BROKEN: no frame from the peer through {} before the failure: {before:?}",
                dead.node_if
            );
            node.send_to_peer(peer_addr, dead.node_index, &data_frame(TAG_OUT_BEFORE))
                .await
                .expect("INSTRUMENT BROKEN: the node cannot send before the failure");
            peer.expect(
                &format!("HEARD_DATA {} {TAG_OUT_BEFORE}", dead.node_addr),
                Duration::from_secs(2),
            )
            .await;

            let logs_from = LOGS.lock().unwrap().len();
            ip(&["link", "set", dead.node_if, "down"]);
            let down_at = tokio::time::Instant::now();
            let window = PEERING_TIMEOUT + PEER_JOB_INTERVAL * 2 + Duration::from_secs(2);

            let mut known_scope = Some(dead.node_index);
            let mut disconnected_after = None;
            let mut reconnected = None;
            let mut delivered_live = 0usize;
            let (mut sends_ok, mut sends_err) = (0usize, 0usize);
            let mut every_second = tokio::time::interval(Duration::from_secs(1));
            let frame_out = data_frame(TAG_OUT_AFTER);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(down_at + window) => break,
                    event = node.peer_events.recv() => match event {
                        Some(PeerEvent::Disconnected(state)) if state.addr == peer_addr => {
                            disconnected_after.get_or_insert(down_at.elapsed());
                            known_scope = None;
                        }
                        Some(PeerEvent::Connected(state)) if state.addr == peer_addr => {
                            reconnected.get_or_insert((down_at.elapsed(), state.scope_id));
                            known_scope = Some(state.scope_id);
                        }
                        Some(_) => {}
                        None => panic!("the node's peer events closed"),
                    },
                    packet = node.incoming.recv() => {
                        if let Some((sender, scope, IncomingPacket::Data(frame))) = packet {
                            if sender == peer_addr
                                && scope == live.node_index
                                && frame.encrypted_token.first() == Some(&TAG_IN_AFTER)
                            {
                                delivered_live += 1;
                            }
                        }
                    }
                    _ = every_second.tick() => {
                        peer.send(&format!("DATA {TAG_IN_AFTER} 1 {}", live.node_addr));
                        if let Some(scope) = known_scope {
                            match node.send_to_peer(peer_addr, scope, &frame_out).await {
                                Ok(()) => sends_ok += 1,
                                Err(_) => sends_err += 1,
                            }
                        }
                    }
                }
            }

            let heard = peer.heard_within(Duration::from_secs(1)).await;
            let heard_out = |from: Ipv6Addr| heard.contains(&format!("HEARD_DATA {from} {TAG_OUT_AFTER}"));
            let logged_over = down_at.elapsed();
            let carrier_lost = warnings_since(logs_from, "lost");
            let carrier_lost_on_dead =
                warnings_since(logs_from, &format!("on {} lost", dead.node_if)).len();
            let announce_failed = warnings_since(logs_from, "discovery announce send failed");
            let naming = |ifname: &str| {
                announce_failed
                    .iter()
                    .filter(|line| line.contains(&format!("ifname={ifname} ")))
                    .count()
            };
            println!(
                "SHARED_L2 dead={} live={} window={window:?} disconnected_after={disconnected_after:?} \
                 reconnected={reconnected:?} delivered_live={delivered_live} sends_ok={sends_ok} \
                 sends_err={sends_err} peer_heard_from_live={} peer_heard_from_dead={} \
                 carrier_lost_warnings={} carrier_lost_naming_dead={carrier_lost_on_dead} \
                 announce_send_failed_warnings={} naming_dead={} naming_live={} logged_over={logged_over:?}",
                dead.node_if,
                live.node_if,
                heard_out(live.node_addr),
                heard_out(dead.node_addr),
                carrier_lost.len(),
                announce_failed.len(),
                naming(dead.node_if),
                naming(live.node_if),
            );
            for line in carrier_lost.iter().chain(&announce_failed) {
                println!("SHARED_L2_WARN {line}");
            }

            let gone = disconnected_after.unwrap_or_else(|| {
                panic!(
                    "the peer stayed connected {window:?} after {} went down: kept alive \
                     through a dead interface",
                    dead.node_if
                )
            });
            // The entry's last refresh precedes the failure by up to one peer
            // announce (every 200 ms), so the expiry can land just under
            // `PEERING_TIMEOUT` after it — measured once at 21.997 s, other runs
            // at 25.99 s, by the phase of the job tick. A removal well before
            // that floor was not the timeout.
            let expiry_floor = PEERING_TIMEOUT - Duration::from_secs(1);
            assert!(
                gone > expiry_floor,
                "disconnected after {gone:?}, before the peering timeout: something else removed it"
            );
            assert_eq!(
                reconnected.map(|(_, scope)| scope),
                Some(live.node_index),
                "the peer must come back on the live interface"
            );
            assert!(
                delivered_live > 0,
                "no frame from the peer through {} after the move",
                live.node_if
            );
            assert!(
                heard_out(live.node_addr),
                "the peer heard nothing from our address on {}: {heard:?}",
                live.node_if
            );

            // `IFACE-AUTO-MULTI-REMAINDER` (4). The dead interface's echo stops
            // at the failure while the live one keeps echoing: exactly one loss,
            // and it names the dead interface.
            assert_eq!(
                (carrier_lost.len(), carrier_lost_on_dead),
                (1, 1),
                "one carrier loss, naming {}: {carrier_lost:?}",
                dead.node_if
            );
            // Every announce through the dead interface fails; the warning says
            // where, and says it at most once plus once per interval.
            let allowed =
                1 + (logged_over.as_secs() / ANNOUNCE_SEND_WARN_INTERVAL.as_secs()) as usize;
            assert!(
                !announce_failed.is_empty() && naming(dead.node_if) == announce_failed.len(),
                "announce failure warnings must exist and all name {}: {announce_failed:?}",
                dead.node_if
            );
            assert!(
                announce_failed.len() <= allowed,
                "{} announce failure warnings over {logged_over:?}, at most {allowed} allowed",
                announce_failed.len()
            );
        });
    });
}

/// Scene 6, `IFACE-AUTO-MULTI-REMAINDER` (3). A group join refused on ONE
/// interface skips that interface; the start and the other interface survive.
///
/// No seam is needed to make a join fail: an MTU below the IPv6 minimum (1280)
/// makes the kernel drop the device's IPv6 state, and a join on it is then
/// refused with `EINVAL` while the device and its ifindex stay. The premise
/// check below measures exactly that with a plain socket before the node
/// starts. The reference catches any per-interface failure and moves on
/// ("Could not configure the system interface ... skipping it",
/// `AutoInterface.py:309-314`).
#[test]
fn a_join_refused_on_one_interface_skips_it_and_serves_the_other() {
    const NAME: &str = "a_join_refused_on_one_interface_skips_it_and_serves_the_other";
    scene(NAME, || {
        capture_logs();
        runtime().block_on(async move {
            let (mut peer, wires) = wire_scene(NAME).await;
            let (healthy, refused) = (&wires[0], &wires[1]);
            let cfgs = wires
                .iter()
                .map(|w| scene_config(w.node_if, w.node_index, w.node_addr))
                .collect();

            ip(&["link", "set", refused.node_if, "mtu", "1000"]);
            // Premise, on a plain socket: the join is refused on `refused` and
            // accepted on `healthy`. Without the second half a scene where
            // every join fails would pass the first.
            let probe = std::net::UdpSocket::bind("[::]:0").expect("probe socket");
            let refusal = probe
                .join_multicast_v6(&group(), refused.node_index)
                .expect_err("INSTRUMENT BROKEN: the join on the MTU-1000 device was accepted");
            assert_eq!(refusal.raw_os_error(), Some(libc_einval()), "{refusal}");
            probe
                .join_multicast_v6(&group(), healthy.node_index)
                .expect("INSTRUMENT BROKEN: the join on the healthy device was refused");
            drop(probe);

            let logs_from = LOGS.lock().unwrap().len();
            let mut node = match start_auto_interface(cfgs, None) {
                Ok(node) => node,
                Err(e) => panic!(
                    "a join refused on {} took the whole start down: {e}",
                    refused.node_if
                ),
            };
            peer.send("ANNOUNCE");

            let connected = connected_within(&mut node.peer_events, Duration::from_secs(3)).await;
            assert_eq!(
                connected,
                HashMap::from([(healthy.peer_addr, healthy.node_index)]),
                "the healthy interface must be served"
            );
            assert_eq!(
                group_membership_ifindexes(group()),
                vec![healthy.node_index],
                "the kernel holds the group on the healthy device only"
            );
            let observed = peer.heard_within(Duration::from_secs(2)).await;
            assert!(
                observed.contains(&heard("HEARD_MCAST", healthy.node_addr, healthy.peer_if)),
                "the peer does not hear us on the healthy interface: {observed:?}"
            );

            let named = |ifname: &str| warnings_since(logs_from, &format!("ifname={ifname} "));
            let about_refused = named(refused.node_if);
            println!(
                "SKIP warnings_about_refused={} warnings_about_healthy={}",
                about_refused.len(),
                named(healthy.node_if).len()
            );
            assert_eq!(
                about_refused.len(),
                1,
                "exactly one warning names the skipped interface: {about_refused:?}"
            );
            assert!(
                named(healthy.node_if).is_empty(),
                "the healthy interface is named in a warning: {:?}",
                named(healthy.node_if)
            );

            // Nothing left to serve is still an error, the kernel's own:
            // skipping must not turn a start on zero interfaces into a success.
            let only_refused = vec![scene_config(
                refused.node_if,
                refused.node_index,
                refused.node_addr,
            )];
            match start_auto_interface(only_refused, None) {
                Ok(_) => panic!("a start whose every join was refused reported success"),
                Err(e) => assert_eq!(e.raw_os_error(), Some(libc_einval()), "{e}"),
            }
        });
    });
}

/// `EINVAL` on Linux; the scene only runs there (`unshare`).
fn libc_einval() -> i32 {
    22
}
