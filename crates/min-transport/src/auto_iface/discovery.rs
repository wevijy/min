// SPDX-License-Identifier: Apache-2.0
//! Discovery socket: IPv6 multicast peer detection via peering hash.
//!
//! `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: every adopted interface is served at
//! once, and the sockets are split by direction, not by interface:
//! - ONE multicast receive socket on `[::]:discovery_port`, joined to the group
//!   once per adopted ifindex ([`build_socket`]);
//! - ONE unicast socket on `discovery_port + 1` for reverse announces
//!   (`IFACE-AUTO-REVERSE-PORT`, [`build_unicast_socket`]);
//! - one send-only announce socket PER interface, each with its own
//!   `IPV6_MULTICAST_IF` ([`build_announce_socket`]).
//!
//! Why not a full socket set per interface: the receive sockets bind a fixed
//! port with `SO_REUSEPORT`, and for unicast the kernel hands each datagram to
//! ONE socket of the group by a sticky 4-tuple hash — a peer on NIC A would
//! land for good in NIC B's receive loop and be dropped by its scope check
//! (measured in `tests/netns_two_ifaces.rs`). Both receive sockets share one
//! validation ([`recv_loop`]), as in the reference, where both sockets feed one
//! `discovery_handler` (`AutoInterface.py:300-305`).
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:peer_announce` + `discovery_handler`.
//!
//! Wire-format reminder:
//! - UDP payload = exactly 32 bytes of peering_hash (no HDLC, no header).
//! - the sender is identified by `SocketAddrV6::ip()` (the link-local address).
//! - validation: `recv_hash == SHA-256(group_id || descope(sender_addr.to_string()))`.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use super::group::{
    descope_link_local, is_link_neighbour_source, peering_hash, scope_matches_interface,
    unicast_discovery_port, PEERING_HASH_LEN, PEER_JOB_INTERVAL,
};
use super::iface::{spawn_address_refresh, InterfaceLabel};

/// Parameters for starting the discovery socket.
///
/// `mcast_addr` — precomputed `compute_multicast_group(...)`.
/// `ifindex` — the result of `if_nametoindex(ifname)`.
/// `own_link_local` — our own `fe80::*` on this interface (used to
///   filter out self-echo and to NOT send an announce to our own hash). With
///   `IFACE-AUTO-LIMITS` item 3 closed, this is only the STARTING value; from then on
///   the address is re-queried by `ifname` and published via `DiscoveryHandle::own`.
/// `announce_interval` — the multicast announce period. Before item 3 this field was dead:
///   `announce_loop` took `group::ANNOUNCE_INTERVAL` directly, ignoring the config.
#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    /// Group identifier hashed into every peering hash; peers with a different
    /// one are dropped as another network. Must be equal across all configs
    /// passed to one [`start`].
    pub group_id: Vec<u8>,
    /// Multicast group address the announces are sent to and received on.
    pub mcast_addr: Ipv6Addr,
    /// Name of the network interface, used to re-query its address and index.
    pub ifname: String,
    /// Starting interface index; replaced when the interface's index changes.
    pub ifindex: u32,
    /// Our starting link-local address on this interface.
    pub own_link_local: Ipv6Addr,
    /// UDP port of the multicast discovery socket; reverse announces use the
    /// next port up.
    pub discovery_port: u16,
    /// Period between multicast announces.
    pub announce_interval: Duration,
}

/// Events from the discovery loop into the peer table (Task #25).
///
/// "Thin" variant (A): discovery only reports the fact "a valid peering_hash was heard
/// from such-and-such IPv6 at instant `at`". Telling new from refresh is the peer table's job.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// A valid peering_hash was accepted from a peer.
    PeerAlive {
        /// The peer's link-local address, taken from the datagram source.
        addr: Ipv6Addr,
        /// Scope id (interface index) of the datagram source address.
        scope_id: u32,
        /// When the datagram was received.
        at: Instant,
    },
    /// Heard our own multicast (loop-back from the kernel).
    ///
    /// `IFACE-AUTO-LIMITS` item 4: this is not only observability. The absence
    /// of our own echo for longer than `MCAST_ECHO_TIMEOUT` means no carrier, and a complete
    /// absence since start means multicast is cut by hardware or a
    /// firewall. Both diagnoses were invisible before.
    ///
    /// `at` — for the same reason as `PeerAlive`: [`super::peer_table`]
    /// deliberately has no clock, so a test can replay the window deterministically.
    ///
    /// `interface` — the echoing interface's position in
    /// [`DiscoveryHandle::adopted`] (`IFACE-AUTO-MULTI-REMAINDER` (4)). With
    /// one echo clock for all interfaces, a live interface's echo hid a dead
    /// one: scene 5 of `tests/netns_two_ifaces.rs` logged no carrier loss while
    /// an interface was down. A position, not an ifindex: the ifindex of an
    /// interface changes under us (`IFACE-AUTO-CARRY-2b`), its place does not.
    SelfEcho {
        /// Position of the echoing interface in [`DiscoveryHandle::adopted`].
        interface: usize,
        /// When the echo was received.
        at: Instant,
    },
}

/// Our own live address and ifindex on ONE adopted interface —
/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// Both halves can change under us (`IFACE-AUTO-LIMITS` item 3,
/// `IFACE-AUTO-CARRY-2b`), so they travel as `watch` receivers, not values.
/// The shared receive loops and the supervisor read the whole set: which
/// interface a datagram came in on, and which of our addresses a reverse
/// announce must carry, are both questions about the set now.
#[derive(Clone)]
pub struct OwnInterface {
    /// Our current link-local address on this interface.
    pub addr: watch::Receiver<Ipv6Addr>,
    /// The interface's current index.
    pub ifindex: watch::Receiver<u32>,
}

impl OwnInterface {
    /// Current `(address, ifindex)`. Both `watch` guards are released before
    /// returning, so the value is safe to hold across `.await`.
    pub(super) fn current(&self) -> (Ipv6Addr, u32) {
        (*self.addr.borrow(), *self.ifindex.borrow())
    }
}

/// Handle around the running discovery: the rx event channel and join handles for the
/// background tasks.
/// `sock` is exposed so the supervisor can send unicast reverse announces through the same socket.
pub struct DiscoveryHandle {
    /// Events from the receive loops, for the peer table.
    pub events: mpsc::Receiver<DiscoveryEvent>,
    /// The shared multicast receive socket (one for all adopted interfaces).
    pub sock: Arc<UdpSocket>,
    /// Names of the interfaces actually served, in the order of the configs
    /// given to [`start`]. An interface skipped at start
    /// (`IFACE-AUTO-MULTI-REMAINDER` (3)) is not here, and nothing that names
    /// the adopted set may name it.
    pub adopted: Vec<String>,
    /// One entry per adopted interface, in the order of the configs given to
    /// [`start`]. The data plane clones the addresses for its self-echo filter:
    /// it must judge "ours" by the same addresses the announces carry.
    pub own: Vec<OwnInterface>,
    /// Receive loop of the shared multicast socket.
    pub mcast_recv_task: JoinHandle<()>,
    /// One per adopted interface. Each owns that interface's announce loop and
    /// rebuilds it on an ifindex change (`IFACE-AUTO-CARRY-2b`); aborting it
    /// aborts the loop too (`McastLeg::drop`).
    pub announce_tasks: Vec<JoinHandle<()>>,
    /// One per adopted interface (`IFACE-AUTO-LIMITS` item 3).
    pub address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-REVERSE-PORT`: the recv loop of the unicast socket on
    /// `discovery_port + 1`. Without it the reference's reverses are not heard: it sends them
    /// only there (`AutoInterface.py:482`).
    pub unicast_recv_task: JoinHandle<()>,
}

/// `libc::if_nametoindex(3)` wrapper. Needed because IPv6 multicast join works
/// with the interface **index** (u32), not the name.
// The ONLY `unsafe` in the production code of the whole workspace. The workspace lint
// `unsafe_code` is enabled precisely for this: not to forbid, but to oblige every site
// to name itself aloud — a new `unsafe` added without looking would break the gate, and this one
// is exempted by address and with the justification below.
#[allow(unsafe_code)]
pub fn if_nametoindex(name: &str) -> io::Result<u32> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: c_name lives until the end of the call; libc::if_nametoindex returns 0 on error.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(idx)
    }
}

/// Build the shared multicast RECEIVE socket for every adopted interface.
///
/// Pipeline (mirrors `AutoInterface.__init__`, minus the send half):
/// 1. IPv6 UDP, IPV6_V6ONLY=1.
/// 2. SO_REUSEADDR + SO_REUSEPORT — required for two Min instances on one machine.
/// 3. IPV6_JOIN_GROUP(mcast_addr, ifindex) — once PER adopted ifindex, on this
///    one socket (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`). The kernel keeps a
///    membership per (group, ifindex) pair, and delivery reports the arrival
///    interface in `sin6_scope_id`, so one socket tells the interfaces apart.
///    A join refused on one ifindex does not fail the socket
///    (`IFACE-AUTO-MULTI-REMAINDER` (3)): the outcome of each join comes back
///    in the order of `ifindexes`, and the caller decides what a refusal means.
/// 4. bind to `[::]:port` — we listen for any incoming traffic on this port; the multicast filter
///    is provided by IGMP membership.
///
/// Sending lives in [`build_announce_socket`]: `IPV6_MULTICAST_IF` is one per
/// socket, and N interfaces need N of them.
pub fn build_socket(
    mcast_addr: Ipv6Addr,
    discovery_port: u16,
    ifindexes: &[u32],
) -> io::Result<(UdpSocket, Vec<io::Result<()>>)> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;

    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;

    let joins = ifindexes
        .iter()
        .map(|&ifindex| sock.join_multicast_v6(&mcast_addr, ifindex))
        .collect();

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, discovery_port, 0, 0);
    sock.bind(&bind_addr.into())?;

    // socket2::Socket → std::net::UdpSocket → tokio::net::UdpSocket.
    let std_sock: std::net::UdpSocket = sock.into();
    Ok((UdpSocket::from_std(std_sock)?, joins))
}

/// Build the send-only multicast socket of ONE interface.
///
/// - IPV6_MULTICAST_IF = ifindex. Measured in `tests/netns_two_ifaces.rs` by
///   mutation: the announce destination also carries `sin6_scope_id` =
///   ifindex ([`multicast_dest`]), and the kernel routes by that first and
///   falls back to this option only for scope 0. Either alone puts each
///   announce on its own interface; only removing both fails the scene. The
///   option is per socket, hence one socket per interface.
/// - IPV6_MULTICAST_LOOP=1 — the echo stays on: it comes back to the shared
///   receive socket with this interface's scope, and the carrier detector
///   (`IFACE-AUTO-LIMITS` item 4) lives on it.
/// - bound to `[::]:0` WITHOUT reuse options: the socket only sends, nobody
///   addresses it, and an ephemeral port with `SO_REUSEPORT` is exactly the
///   accidental sharing measured in `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`.
///   Nothing reads the source port: the reference sends its announces from a
///   fresh unbound socket too (`AutoInterface.py:peer_announce`).
pub fn build_announce_socket(ifindex: u32) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_nonblocking(true)?;
    sock.set_multicast_if_v6(ifindex)?;
    sock.set_multicast_loop_v6(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
    sock.bind(&bind_addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Build the unicast socket for reverse announces on `discovery_port + 1`.
///
/// `IFACE-AUTO-REVERSE-PORT`. It differs from [`build_socket`] in two ways, both on purpose:
/// no multicast (join/loop/if are not needed for this socket — it receives only
/// datagrams addressed to us) and a different port.
///
/// Bind to `[::]`, not to `link_local%ifname` as in the reference
/// (`AutoInterface.py:268`) — deliberately: our link-local changes under us
/// (`IFACE-AUTO-LIMITS` item 3), and a socket pinned to a specific address, after
/// a change would go silently deaf. `[::]` is a superset; it survives an address change.
pub fn build_unicast_socket(discovery_port: u16) -> io::Result<UdpSocket> {
    let port = unicast_discovery_port(discovery_port).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("discovery_port={discovery_port}: port discovery_port+1 does not exist"),
        )
    })?;

    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&bind_addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Multicast destination where we send our peering_hash.
fn multicast_dest(cfg: &DiscoveryConfig) -> SocketAddrV6 {
    SocketAddrV6::new(cfg.mcast_addr, cfg.discovery_port, 0, cfg.ifindex)
}

/// The peering hash we announce on our own behalf — both in the multicast announce,
/// and in the unicast reverse (`AutoInterface.py:480` and `:494` — the same token).
///
/// Computed from the CURRENT address on every send, not once at start:
/// the receiver checks it against `peering_hash(group_id, descope(src_addr))` from
/// the datagram itself (`recv_loop` below, mirrors `AutoInterface.py:365`), so
/// a frozen hash after an address change makes us invisible to all neighbours
/// at once and without a single log line.
pub(super) fn own_announce_token(group_id: &[u8], own_addr: Ipv6Addr) -> [u8; PEERING_HASH_LEN] {
    peering_hash(group_id, &descope_link_local(&own_addr.to_string()))
}

/// How often a failing announce may say so — `IFACE-AUTO-MULTI-REMAINDER` (4).
///
/// An interface that cannot send fails every announce: a WARN every
/// [`super::group::ANNOUNCE_INTERVAL`] in production, and 165 lines in 33 s in
/// scene 5 of `tests/netns_two_ifaces.rs` (200 ms announces), burying every
/// other line of the log. The first failure is said at once, then at most one
/// line per this interval, carrying the count of failures kept quiet since the
/// previous line.
pub const ANNOUNCE_SEND_WARN_INTERVAL: Duration = Duration::from_secs(30);

/// Rate limit of one repeating warning: the first occurrence is said at once,
/// then at most one per `interval`, with the count of the suppressed ones.
///
/// Clock-free, like [`super::peer_table`]: the caller passes `now`, so a test
/// plays the window without waiting for it.
#[derive(Debug)]
struct WarnThrottle {
    interval: Duration,
    last_said: Option<Instant>,
    suppressed: u64,
}

impl WarnThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_said: None,
            suppressed: 0,
        }
    }

    /// Record one occurrence at `now`. `Some(n)` — say it now; `n` occurrences
    /// were kept quiet since the previous line. `None` — keep quiet; it is
    /// counted into the next line.
    fn admit(&mut self, now: Instant) -> Option<u64> {
        let due = self
            .last_said
            .is_none_or(|said| now.duration_since(said) >= self.interval);
        if !due {
            self.suppressed += 1;
            return None;
        }
        self.last_said = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Loop: every `announce_interval` we send peering_hash to the multicast group.
///
/// `ifname` only names the interface in the failure warning: with several
/// adopted interfaces a failure that does not say where is no diagnosis.
async fn announce_loop(
    sock: Arc<UdpSocket>,
    dest: SocketAddrV6,
    group_id: Vec<u8>,
    own_addr: watch::Receiver<Ipv6Addr>,
    announce_interval: Duration,
    ifname: String,
) {
    let mut ticker = tokio::time::interval(announce_interval);
    // The first tick fires immediately — that is what we need (announce ourselves quickly).
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut send_failures = WarnThrottle::new(ANNOUNCE_SEND_WARN_INTERVAL);
    loop {
        ticker.tick().await;
        // `borrow()` holds the lock — compute the hash and release it BEFORE the await.
        let hash = own_announce_token(&group_id, *own_addr.borrow());
        match sock.send_to(&hash, SocketAddr::V6(dest)).await {
            Ok(n) if n == PEERING_HASH_LEN => {
                trace!(dest=%dest, "discovery announce sent");
            }
            Ok(n) => {
                warn!(
                    sent = n,
                    expected = PEERING_HASH_LEN,
                    "short send on discovery announce"
                );
            }
            Err(e) => {
                if let Some(suppressed) = send_failures.admit(Instant::now()) {
                    warn!(
                        ifname = %ifname,
                        error = ?e,
                        suppressed,
                        "discovery announce send failed"
                    );
                }
            }
        }
    }
}

/// Where a received datagram stands relative to our adopted interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    /// Not a neighbour on any adopted interface — dropped before anything else.
    Foreign,
    /// Our own multicast, looped back on the interface it was sent from — at
    /// this position of the adopted set.
    SelfEcho(usize),
    /// Our own address, but arriving on ANOTHER adopted interface: two of our
    /// interfaces share one L2 segment (Wi-Fi and Ethernet on the same LAN).
    /// Neither an echo (the carrier detector must not eat it) nor a peer (we
    /// would peer with ourselves). The reference never makes a peer of its own
    /// address either (`AutoInterface.py:514`).
    OwnAddressElsewhere,
    /// A neighbour on one of our segments; the peering hash decides the rest.
    Neighbour,
}

/// Classify a datagram by its source against every adopted interface.
///
/// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: the socket listens on `[::]` (the reason is in
/// `build_unicast_socket`: our link-local changes under us, and a socket
/// pinned to an address would go silently deaf), so the segment boundary lives HERE.
/// The reference gets it from the bind (`AutoInterface.py:292-296`, `:268-269`); we
/// from the source. `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: the socket is shared by
/// all adopted interfaces, so the boundary is "one of ours", never "any".
///
/// Self-echo is judged per interface: our address counts as an echo only when
/// it arrived on the interface that owns it. An "echo" from a foreign interface is not
/// our echo but a foreign datagram with our source address, and feeding it
/// to the carrier detector is not allowed. We check against the CURRENT address (item 3);
/// with the old one,
/// our own echo would stop being recognised, and the carrier detector (item 4) would report
/// `Lost` where only the address had changed.
fn classify_arrival(
    sender: Ipv6Addr,
    scope_id: u32,
    own: impl IntoIterator<Item = (Ipv6Addr, u32)>,
) -> Arrival {
    if !is_link_neighbour_source(sender) {
        return Arrival::Foreign;
    }
    let mut on_our_segment = false;
    let mut own_address = false;
    for (position, (own_addr, own_ifindex)) in own.into_iter().enumerate() {
        let arrived_here = scope_matches_interface(sender, scope_id, own_ifindex);
        if sender == own_addr {
            if arrived_here {
                return Arrival::SelfEcho(position);
            }
            own_address = true;
        }
        on_our_segment |= arrived_here;
    }
    match (on_our_segment, own_address) {
        (true, true) => Arrival::OwnAddressElsewhere,
        (true, false) => Arrival::Neighbour,
        (false, _) => Arrival::Foreign,
    }
}

/// Loop: we accept UDP datagrams and validate `recv_hash == peering_hash(group_id, sender_addr)`.
///
/// `own` — every adopted interface ([`classify_arrival`]); one loop serves
/// them all, because the socket under it does.
async fn recv_loop(
    sock: Arc<UdpSocket>,
    group_id: Vec<u8>,
    own: Vec<OwnInterface>,
    tx: mpsc::Sender<DiscoveryEvent>,
) {
    let mut buf = [0u8; 128];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!(error=?e, "discovery recv failed");
                continue;
            }
        };

        let SocketAddr::V6(src_v6) = src else {
            continue; // not v6 — ignore
        };

        let sender_addr = *src_v6.ip();

        match classify_arrival(
            sender_addr,
            src_v6.scope_id(),
            own.iter().map(OwnInterface::current),
        ) {
            Arrival::Foreign => {
                trace!(
                    %sender_addr,
                    scope_id = src_v6.scope_id(),
                    "drop: source is a neighbour on none of our links"
                );
                continue;
            }
            Arrival::OwnAddressElsewhere => {
                trace!(
                    %sender_addr,
                    scope_id = src_v6.scope_id(),
                    "drop: our own address arriving on another of our interfaces"
                );
                continue;
            }
            // Self-echo: the kernel hands our own multicast back to us, because
            // IPV6_MULTICAST_LOOP=1.
            Arrival::SelfEcho(interface) => {
                let _ = tx
                    .send(DiscoveryEvent::SelfEcho {
                        interface,
                        at: Instant::now(),
                    })
                    .await;
                continue;
            }
            Arrival::Neighbour => {}
        }

        if n != PEERING_HASH_LEN {
            trace!(received = n, expected = PEERING_HASH_LEN, %sender_addr, "drop: wrong size");
            continue;
        }

        // Computed peering hash = SHA-256(group_id || descoped sender addr).
        let addr_str = descope_link_local(&sender_addr.to_string());
        let expected = peering_hash(&group_id, &addr_str);
        if buf[..PEERING_HASH_LEN] != expected[..] {
            // Hash mismatch — a different `group_id` or a forgery. Silently drop:
            // in the reference RNS these are different "networks" living on one mcast address.
            trace!(%sender_addr, "drop: peering hash mismatch");
            continue;
        }

        // TASK-357: every beacon of every neighbour, ~80 lines a minute on
        // the stand; a new neighbour is logged once as `peer connected`.
        trace!(%sender_addr, scope_id = src_v6.scope_id(), "discovery: peer alive");
        let _ = tx
            .send(DiscoveryEvent::PeerAlive {
                addr: sender_addr,
                scope_id: src_v6.scope_id(),
                at: Instant::now(),
            })
            .await;
    }
}

/// The announce loop of one interface, living and dying as ONE thing.
///
/// `IFACE-AUTO-CARRY-2b`. Rebuilding the socket must stop exactly the task
/// that holds the old one, and no foreign one. Aborting the owner task does NOT
/// kill its children — a dropped `JoinHandle` detaches, it does not cancel
/// (`IFACE-AUTO-CARRY-FOUR` item 3, the same lesson). Here ownership is explicit, and `Drop`
/// is a guard in the language, not in attentiveness.
struct McastLeg {
    announce: JoinHandle<()>,
}

impl Drop for McastLeg {
    fn drop(&mut self) {
        self.announce.abort();
    }
}

/// Start the announce loop over a ready send-only socket.
fn spawn_mcast_leg(
    sock: Arc<UdpSocket>,
    cfg: &DiscoveryConfig,
    own_addr: watch::Receiver<Ipv6Addr>,
) -> McastLeg {
    let announce = tokio::spawn(announce_loop(
        sock,
        multicast_dest(cfg),
        cfg.group_id.clone(),
        own_addr,
        cfg.announce_interval,
        cfg.ifname.clone(),
    ));
    McastLeg { announce }
}

/// `IFACE-AUTO-CARRY-2b`: move one interface to its new ifindex.
///
/// What breaks here was measured in a netns, not inferred: group membership
/// goes away with the device (`/proc/net/igmp6` is empty), and sending to a
/// stale index returns `ENETUNREACH`. Both halves are repaired here:
/// - hearing: the SHARED receive socket joins the group on the new index and
///   leaves the old one. The old device is gone, but the socket still holds
///   its membership record, which costs socket option memory; leaving frees it.
///   The other interfaces' memberships on the same socket are not touched.
/// - speaking: a new send-only socket, because `IPV6_MULTICAST_IF` is taken at
///   build time. The order "build first, then stop": the reverse would leave
///   the interface with no announce at all if the build failed.
async fn rebuild_mcast_leg_on_ifindex_change(
    mut cfg: DiscoveryConfig,
    mut ifindex_rx: watch::Receiver<u32>,
    own_addr: watch::Receiver<Ipv6Addr>,
    recv_sock: Arc<UdpSocket>,
    mut leg: McastLeg,
) {
    while ifindex_rx.changed().await.is_ok() {
        let new_index = *ifindex_rx.borrow_and_update();
        // Zero never gets here: `ifindex_change` rejects it, and the same place
        // has the arm. A second guard here would be unreachable — and an unreachable
        // guard guards nothing, yet reads as protection.
        let old_index = std::mem::replace(&mut cfg.ifindex, new_index);

        let membership = socket2::SockRef::from(&*recv_sock);
        if let Err(e) = membership.join_multicast_v6(&cfg.mcast_addr, new_index) {
            warn!(
                error = ?e,
                ifname = %cfg.ifname,
                ifindex = new_index,
                "auto_iface: joining the group on the new ifindex failed; this \
                 interface stays deaf until the next change"
            );
        }
        if let Err(e) = membership.leave_multicast_v6(&cfg.mcast_addr, old_index) {
            debug!(error = ?e, ifindex = old_index, "auto_iface: old membership not left");
        }

        match build_announce_socket(new_index) {
            Ok(sock) => {
                // Stopping the old arm — via a separate `drop`, not as a side
                // effect of the assignment: the order "new raised, then old
                // stopped" is the only thing here that keeps the window with no
                // deafness open, and it must stay visible.
                let previous = std::mem::replace(
                    &mut leg,
                    spawn_mcast_leg(Arc::new(sock), &cfg, own_addr.clone()),
                );
                drop(previous);
                info!(
                    ifname = %cfg.ifname,
                    ifindex = new_index,
                    "auto_iface: multicast leg rebuilt on the new ifindex"
                );
            }
            Err(e) => warn!(
                error = ?e,
                ifname = %cfg.ifname,
                ifindex = new_index,
                "auto_iface: failed to rebuild the multicast socket; the leg stayed on \
                 the old index and will stay mute until the next change"
            ),
        }
    }
}

/// Start discovery on every adopted interface at once —
/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// `cfgs` — one per adopted interface. The receive sockets are shared, so
/// the group, the multicast address and the port must be the same in all of
/// them; an empty or disagreeing list is refused, not silently narrowed.
///
/// `label` names the whole set (`chosen` — the adopted names, `others` —
/// suitable interfaces left out); each interface's address phrases get its
/// own name with the same `others`.
///
/// All sockets are built before any task is spawned: a failure leaves nothing
/// running behind the returned error. A group join refused on one interface
/// is not such a failure: that interface is skipped with a warning
/// ([`DiscoveryHandle::adopted`] lists the served ones).
pub fn start(
    cfgs: Vec<DiscoveryConfig>,
    label: Arc<InterfaceLabel>,
) -> io::Result<DiscoveryHandle> {
    let Some(first) = cfgs.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "discovery: empty interface list, nothing to listen on",
        ));
    };
    let (group_id, mcast_addr, discovery_port) = (
        first.group_id.clone(),
        first.mcast_addr,
        first.discovery_port,
    );
    if cfgs.iter().any(|c| {
        c.group_id != group_id || c.mcast_addr != mcast_addr || c.discovery_port != discovery_port
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "discovery: interfaces with a different group or port cannot share one receive socket",
        ));
    }

    let ifindexes: Vec<u32> = cfgs.iter().map(|c| c.ifindex).collect();
    let (sock, joins) = build_socket(mcast_addr, discovery_port, &ifindexes)?;
    let sock = Arc::new(sock);

    // `IFACE-AUTO-MULTI-REMAINDER` (3): a join refused on ONE interface skips
    // that interface, not the start — the reference catches a per-interface
    // failure, logs "skipping it" and serves the rest (`AutoInterface.py:
    // 309-314`). Measured in `tests/netns_two_ifaces.rs` scene 6: a device with
    // an MTU below 1280 refuses the join with `EINVAL`, and before this the
    // healthy interface beside it went down with the start. Only when every
    // interface refuses is there nothing to serve, and the last refusal is the
    // error — for a single interface, the same error as before.
    let mut adopted_cfgs = Vec::with_capacity(cfgs.len());
    let mut refusal = None;
    for (cfg, joined) in cfgs.into_iter().zip(joins) {
        match joined {
            Ok(()) => adopted_cfgs.push(cfg),
            Err(e) => {
                warn!(
                    ifname = %cfg.ifname,
                    ifindex = cfg.ifindex,
                    error = %e,
                    "auto_iface: joining the discovery group failed; this interface is \
                     skipped, the others are served"
                );
                refusal = Some(e);
            }
        }
    }
    if let (true, Some(e)) = (adopted_cfgs.is_empty(), refusal) {
        return Err(e);
    }
    let cfgs = adopted_cfgs;
    let adopted: Vec<String> = cfgs.iter().map(|c| c.ifname.clone()).collect();

    let unicast_sock = Arc::new(build_unicast_socket(discovery_port)?);
    let announce_socks = cfgs
        .iter()
        .map(|cfg| build_announce_socket(cfg.ifindex))
        .collect::<io::Result<Vec<_>>>()?;

    let (tx, rx) = mpsc::channel(64);
    let mut own = Vec::with_capacity(cfgs.len());
    let mut announce_tasks = Vec::with_capacity(cfgs.len());
    let mut address_tasks = Vec::with_capacity(cfgs.len());

    for (cfg, announce_sock) in cfgs.into_iter().zip(announce_socks) {
        info!(
            ifname = %cfg.ifname,
            ifindex = cfg.ifindex,
            mcast = %cfg.mcast_addr,
            port = cfg.discovery_port,
            own_addr = %cfg.own_link_local,
            "discovery started on interface"
        );
        let iface_label = Arc::new(InterfaceLabel {
            chosen: cfg.ifname.clone(),
            others: label.others.clone(),
        });
        // `IFACE-AUTO-LIMITS` item 3: the address stops being a startup constant.
        let (own_addr, own_ifindex, address_task) = spawn_address_refresh(
            cfg.ifname.clone(),
            cfg.own_link_local,
            cfg.ifindex,
            PEER_JOB_INTERVAL,
            iface_label,
        );
        let leg = spawn_mcast_leg(Arc::new(announce_sock), &cfg, own_addr.clone());
        announce_tasks.push(tokio::spawn(rebuild_mcast_leg_on_ifindex_change(
            cfg,
            own_ifindex.clone(),
            own_addr.clone(),
            Arc::clone(&sock),
            leg,
        )));
        own.push(OwnInterface {
            addr: own_addr,
            ifindex: own_ifindex,
        });
        address_tasks.push(address_task);
    }

    info!(
        unicast_port = unicast_sock.local_addr().map(|a| a.port()).unwrap_or(0),
        interfaces = own.len(),
        "discovery receive sockets bound"
    );

    let mcast_recv_task = tokio::spawn(recv_loop(
        Arc::clone(&sock),
        group_id.clone(),
        own.clone(),
        tx.clone(),
    ));
    // The second receive arm: the same `recv_loop`, the same event channel, another
    // socket. The reference does exactly this (`discovery_handler(unicast_socket, ...,
    // announce=False)`), and for the same reason: validation for the reverse and the announce
    // is one and the same; only the port they arrive on differs.
    let unicast_recv_task = tokio::spawn(recv_loop(unicast_sock, group_id, own.clone(), tx));

    Ok(DiscoveryHandle {
        events: rx,
        sock,
        adopted,
        own,
        mcast_recv_task,
        announce_tasks,
        address_tasks,
        unicast_recv_task,
    })
}

#[cfg(test)]
mod tests;
