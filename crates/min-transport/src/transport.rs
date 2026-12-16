// SPDX-License-Identifier: Apache-2.0
//! Transport abstraction for `min-node::node_loop`.
//!
//! Unifies [`tcp_server::ServerHandle`] and [`auto_iface::AutoInterfaceHandle`]
//! (and in Step 6 — BLE) under a single trait, so that the event loop is not duplicated
//! per number of transports.
//!
//! [`tcp_server::ServerHandle`]: crate::tcp_server::ServerHandle
//! [`auto_iface::AutoInterfaceHandle`]: crate::auto_iface::AutoInterfaceHandle

use min_identity::ADDRESS_LEN;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::interface_kind::{InterfaceKind, InterfaceSet};
use crate::lanes::Lane;
use crate::IncomingPacket;

/// Cap on waiting for room in the per-peer outbound queue on the **addressed**
/// path ([`Transport::send_to`]). The single source of truth for this
/// number for all transports.
///
/// `F12-TX-STALL-UNBOUNDED-AWAIT`: the writer task sits in `write_all` exactly
/// as long as the peer does not read; the queue is bounded, so
/// `send().await` without a cap is an unbounded wait inside a `select!` arm
/// in `node_loop`, that is, a stall of the WHOLE node (announce,
/// path-request, delivery, keepalive) because of one half-open peer.
///
/// The magnitude: a full queue of 64 frames on the slowest supported
/// link (BLE, ~5 KB/s; 64 fragments ≈ 12 KB) drains in ~2.5 s ⇒ 5 s
/// is a two-fold margin over legitimate backpressure. Anything longer —
/// the peer has stopped consuming, not "is slow".
///
/// The broadcast path does not use the cap at all: it has best-effort
/// `try_send` + drop semantics (see `ServerSender::broadcast`).
pub const SEND_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// The address of a peer within one transport. Opaque to the caller — compared by
/// equality for anti-loop (broadcast_except) and addressed sending.
///
/// `Udp` stores `scope_id` (ifindex), because link-local IPv6 `fe80::*` without
/// a scope is not routable.
///
/// `Debug` is written by hand (TASK-464): the derived one printed a BLE key
/// as decimal bytes, which no log scrub recognises as an identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportAddr {
    /// Remote socket address of a TCP connection.
    Tcp(SocketAddr),
    /// AutoInterface peer over UDP.
    Udp {
        /// The peer's link-local IPv6 address.
        addr: Ipv6Addr,
        /// Scope id (ifindex) of the interface the peer is on.
        scope_id: u32,
    },
    /// BLE peer: the one-off label of one GATT connection
    /// ([`crate::ble::link_policy::mint_label`]), neither an identity nor
    /// the MAC/RPA. A reconnect of the same peer brings a new label, and
    /// nothing ties the two (TASK-488).
    Ble([u8; ADDRESS_LEN]),
}

/// The derived shape for `Tcp` and `Udp`; `Ble` as one hex run, so a log
/// line's scrub turns it into a pseudonym like any other address.
impl std::fmt::Debug for TransportAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => f.debug_tuple("Tcp").field(addr).finish(),
            Self::Udp { addr, scope_id } => f
                .debug_struct("Udp")
                .field("addr", addr)
                .field("scope_id", scope_id)
                .finish(),
            Self::Ble(key) => {
                f.write_str("Ble(")?;
                key.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
                f.write_str(")")
            }
        }
    }
}

/// An event that arrives up to `node_loop` from a transport.
#[derive(Debug)]
pub enum TransportEvent {
    /// A peer became reachable through this transport.
    PeerConnected(TransportAddr),
    /// A peer is no longer reachable through this transport.
    PeerDisconnected(TransportAddr),
    /// A packet parsed from a frame a peer sent.
    Packet {
        /// The peer the frame came from.
        from: TransportAddr,
        /// The parsed packet.
        packet: Box<IncomingPacket>,
    },
}

/// The common transport contract.
///
/// Send operations take `&self` (without `mut`), so that the sender can be cloned
/// into spawned handlers. `recv` takes `&mut self`, because it reads exclusively
/// from the event channel.
///
/// Stage 4 will use `tokio::select! { ev = transport.recv() => ... }`.
#[allow(async_fn_in_trait)]
pub trait Transport: Send {
    /// Broadcast `bytes` to all connected peers. Returns the number of successful sends.
    async fn broadcast(&self, bytes: Vec<u8>) -> usize;

    /// Broadcast to everyone EXCEPT `except` (anti-loop on relay).
    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize;

    /// TASK-435: [`Self::broadcast_except`] restricted to the peers whose
    /// interface lies in `egress` — the relay fan-out of a node whose power
    /// policy admits some interfaces and not others.
    ///
    /// The default is for test stubs, which cannot tell their peers'
    /// interfaces apart: they send only when `egress` admits every kind and
    /// send nothing otherwise — a stub never relays over an interface the
    /// policy refused. A production transport implements the method
    /// EXPLICITLY.
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress == InterfaceSet::ALL {
            self.broadcast_except(except, bytes).await
        } else {
            0
        }
    }

    /// TASK-743: [`Self::broadcast_except_over`] that leaves out a whole
    /// neighbour: `from` and the neighbour's addresses on other interfaces,
    /// `also`. Split-horizon by address alone sent a neighbour on BLE and
    /// TCP its own frames back over the second one.
    ///
    /// The default leaves out the first of the addresses this transport
    /// owns, else `from`: right for a handle with one address per peer.
    /// A transport that holds several interfaces (a wrapper, the simulator)
    /// implements the method EXPLICITLY, or it leaves out one address only.
    async fn broadcast_except_neighbour_over(
        &self,
        from: TransportAddr,
        also: &[TransportAddr],
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        let except = std::iter::once(&from)
            .chain(also)
            .find(|addr| self.owns(addr))
            .copied()
            .unwrap_or(from);
        self.broadcast_except_over(except, bytes, egress).await
    }

    /// Send to one peer. `Err` if the peer is not found / disconnected.
    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()>;

    /// TASK-345: send to one peer with the semantics of [`Self::broadcast`]:
    /// no waiting for room. A full queue drops the frame, counts it in
    /// [`Self::dropped_frames`] and answers `ErrorKind::WouldBlock`; any other
    /// `Err` means the peer is not reachable at `addr`.
    ///
    /// The node sends a Link's traffic here instead of to every neighbour.
    /// [`Self::send_to`] would not do: it waits up to [`SEND_ENQUEUE_TIMEOUT`]
    /// for room, and a Resource window sent through it would hold the node
    /// loop for seconds on a slow arm, where the broadcast it replaces dropped.
    ///
    /// The default waits as `send_to` does; it is for test stubs, which have
    /// no queue. A production transport implements the method EXPLICITLY.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.send_to(addr, bytes).await
    }

    /// TASK-737: [`Self::try_send_to`] in a lane of the peer's queue
    /// ([`crate::lanes`]): an [`Lane::Interactive`] frame overtakes the
    /// [`Lane::Bulk`] ones waiting there.
    ///
    /// The default ignores the lane: for test stubs and transports without
    /// a queue of their own. A transport that queues per peer implements
    /// the method EXPLICITLY, and a wrapper delegates it.
    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> io::Result<()> {
        let _ = lane;
        self.try_send_to(addr, bytes).await
    }

    /// TASK-737: [`Self::broadcast`] of a frame that may wait behind the
    /// interactive ones: the parts of a large Resource. Only a wrapper that
    /// routes a Link's frames to one peer can tell the lane down
    /// ([`Self::try_send_to_lane`]); the default broadcasts as before.
    async fn broadcast_bulk(&self, bytes: Vec<u8>) -> usize {
        self.broadcast(bytes).await
    }

    /// Whether `addr` lies in this transport's address space.
    ///
    /// The rule "`except` is not mine ⇒ full broadcast" was rewritten by hand in
    /// every impl; here it is named once. The granularity of the impls is
    /// DIFFERENT, and this is intentional: `ServerHandle` owns any `Tcp`,
    /// `TcpClientHandle` — only its own peer. So one address may
    /// belong to two transports, and [`crate::multi::MultiTransport`]
    /// iterates over all owners instead of taking the first.
    ///
    /// Default `true` — for test stubs with a single address space.
    fn owns(&self, addr: &TransportAddr) -> bool {
        let _ = addr;
        true
    }

    /// The next event. `None` = the transport has closed.
    async fn recv(&mut self) -> Option<TransportEvent>;

    /// `F12-BROADCAST-DROP-UNCOUNTED`: how many frames the transport dropped on
    /// full queues over its lifetime. Grows monotonically.
    ///
    /// The drop is intentional (`try_send` instead of `send().await` —
    /// `F12-TX-STALL-UNBOUNDED-AWAIT`), but before this only a
    /// reduced number of successful sends went outward, and "three of five" was
    /// indistinguishable from "only three peers in total". A zero without a discriminator reads as
    /// "there were no losses", which means there was no instrument at all.
    ///
    /// Default `0` — for test stubs that have no queue at all.
    ///
    /// `QUEUE-2`: a production transport must implement this method EXPLICITLY, even
    /// when the answer is zero (see the `impl` for `AutoInterfaceHandle`). A default
    /// that is inherited is indistinguishable from a measured zero, and that is exactly how
    /// BLE answered `0` for half a year while drops were live: the `MultiTransport` breakdown on
    /// Android was `[0, 0]` — the very number it was introduced for.
    fn dropped_frames(&self) -> u64 {
        0
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: the interface's throughput, bit/s,
    /// if the transport knows it. `None` — does not know it.
    ///
    /// The announce rate limiter needs it: its budget is a percentage of the band, and until this
    /// method the band was taken ONLY from the node config
    /// (`announce.capacity_bps`, default 1 Mbit/s). On a slow interface
    /// such a budget is overstated by orders of magnitude, that is, there is effectively
    /// no limiter there,
    /// — and it is the transport, not the config, that knows the band.
    ///
    /// `None`, not "default 1 Mbit/s": an unknown band must not be passed off as a
    /// measured one (the same argument as for [`Transport::dropped_frames`], where
    /// an inherited default zero was indistinguishable from a measured one). The choice
    /// between the transport's answer and the config value is made by the caller, and it
    /// is also obliged to name that choice in the log.
    ///
    /// A production transport implements the method EXPLICITLY — including the "don't know" case,
    /// so that "not implemented" and "measured: unknown" do not merge.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    /// `RELAY-DOES-NOT-CHECK-MTU`: the largest wire frame that this arm
    /// carries WHOLE. `None` — we do not know.
    ///
    /// **Why a separate method rather than a constant.** The cap by which the relay
    /// measures oversize today is a global RNS constant
    /// `min_packet::mtu::RELAYED_WIRE_MAX` = 499 B, and it is about a FOREIGN wire.
    /// A literal drop by it on 2026-09-01 took down group delivery entirely:
    /// standard PQ traffic fell under the cap (MLS Welcome ≈4040 B, Commit
    /// ≈575 B), which our own arms carry without a single loss. That
    /// is, 499 is not a conservative estimate but a wrong number: the MTU belongs
    /// to the ARM, and it must be asked of the arm.
    ///
    /// **`None` is an answer, not a skip** (the same argument as for
    /// [`Transport::capacity_bps`]). An arm at whose other end may
    /// be a foreign RNS node does not know its own cap: ours is
    /// 64 KiB, his is 500 B, and who is there today does not follow from the arm's type.
    /// Giving our own number in such a situation would repeat the 499 error in
    /// the opposite direction.
    ///
    /// **The composition in `MultiTransport` is NOT like that of `capacity_bps`**, and this
    /// is not a detail: there the unknown drops out of the minimum, here it zeroes
    /// the answer. The relay fan-out goes to ALL arms at once, so one arm
    /// with an unknown cap makes the shared one unknown.
    ///
    /// The method has no consumer yet — the decision to drop on the relay lives in
    /// `min-node` (`relay::oversize_for_relay`), and switching it to a per-leg
    /// cap is a separate step.
    fn mtu(&self) -> Option<usize> {
        None
    }

    /// TASK-354: the Link MTU of the hop to neighbour `addr`, the ceiling a
    /// node clamps a `LinkRequest` heard from `addr` to, and that a relay
    /// holds a Link packet to on that hop.
    ///
    /// Unlike [`Self::mtu`] it is a policy, not what the arm can carry
    /// whole: BLE reassembles 64 KiB, and still answers the Reticulum floor,
    /// because a large part on a lossy radio costs more than it saves
    /// ([`crate::interface_kind::BLE_LINK_MTU`]). On a real node the address
    /// names the interface, so the default reads it off the address; a
    /// transport whose edges differ under one address variant (the
    /// simulator) answers per edge.
    fn link_mtu_to(&self, addr: &TransportAddr) -> u32 {
        crate::InterfaceKind::of(addr).link_mtu()
    }

    /// TASK-791: the depth of the transmit queue on the hop to neighbour
    /// `addr`, frames: a Resource arriving by that hop asks for no more
    /// parts at once than it holds. A hop's two ends are the same kind, so
    /// one's own queue stands for the sender's. On a real node the address
    /// names the interface ([`crate::InterfaceKind::tx_queue_depth`]); a
    /// transport whose edges differ under one address variant (the
    /// simulator) answers per edge.
    fn tx_queue_to(&self, addr: &TransportAddr) -> usize {
        crate::InterfaceKind::of(addr).tx_queue_depth()
    }
}

// ---- impls ----

use crate::auto_iface::{AutoInterfaceHandle, PeerEvent};
use crate::tcp_client::{ClientEvent, TcpClientHandle};
use crate::tcp_server::{SendError, ServerEvent, ServerHandle};

impl Transport for ServerHandle {
    fn dropped_frames(&self) -> u64 {
        self.sender().dropped_frames()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **we do not know.** An IP socket has no band — it
    /// belongs to the medium beneath it, and its socket does not see it (Wi-Fi, cellular,
    /// a tunnel over
    /// LoRa — all of these are the same `TcpStream`). Answering "1 Gbit/s, because
    /// it is Ethernet" would pass a guess off as a measurement; the band here
    /// is set by the operator via `announce.capacity_bps`.
    ///
    /// The method is implemented EXPLICITLY, although the answer matches the trait default:
    /// otherwise
    /// "not implemented" and "measured: unknown" would become one answer.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sender().broadcast(bytes).await
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Tcp(_))
    }

    /// TASK-435: every peer here is behind one interface, [`InterfaceKind::Tcp`].
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress.admits(InterfaceKind::Tcp) {
            Transport::broadcast_except(self, except, bytes).await
        } else {
            0
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Tcp(addr) => self.sender().broadcast_except(addr, bytes).await,
            // Not our address space → full broadcast to all
            // TCP peers (correct relay fan-out on another iface).
            _ => self.sender().broadcast(bytes).await,
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Tcp(sock) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ServerHandle supports only Tcp addresses",
            ));
        };
        self.sender()
            .send_to_peer(sock, bytes)
            .await
            .map_err(SendError::into_io)
    }

    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Tcp(sock) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ServerHandle supports only Tcp addresses",
            ));
        };
        self.sender()
            .try_send_to_peer(sock, bytes)
            .map_err(SendError::into_io)
    }

    /// TASK-737: the peer's queue has two lanes.
    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> io::Result<()> {
        let TransportAddr::Tcp(sock) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ServerHandle supports only Tcp addresses",
            ));
        };
        self.sender()
            .try_send_to_peer_in(sock, bytes, lane)
            .map_err(SendError::into_io)
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        let ev = self.events.recv().await?;
        Some(match ev {
            ServerEvent::PeerConnected { from } => {
                TransportEvent::PeerConnected(TransportAddr::Tcp(from))
            }
            ServerEvent::PeerDisconnected { from } => {
                TransportEvent::PeerDisconnected(TransportAddr::Tcp(from))
            }
            ServerEvent::Packet { from, packet } => TransportEvent::Packet {
                from: TransportAddr::Tcp(from),
                packet,
            },
        })
    }
}

/// `QUEUE-2`: UDP sending failed for specific peers.
///
/// `AutoInterfaceHandle::broadcast` returns `Vec<(addr, io::Error)>`, and
/// `impl Transport` took **only the length** from it and subtracted it from `sent`.
/// That is, "the network refused five" arrived upward as just a smaller number,
/// indistinguishable from "there were fewer peers", and the error itself was printed nowhere.
fn log_send_errors(site: &str, errors: &[(std::net::Ipv6Addr, io::Error)]) {
    for (addr, e) in errors {
        tracing::debug!(
            peer = %addr,
            site,
            error = %e,
            "auto_iface: UDP send refused — frame did not go to this peer"
        );
    }
}

impl Transport for AutoInterfaceHandle {
    /// `QUEUE-2`: zero here is **an assertion, not a default**, and therefore
    /// written explicitly. `AutoInterface` writes straight to the UDP socket
    /// (`auto_iface::data::send_to`): it has no bounded queue on which
    /// it could overflow, so a drop of this class does not
    /// happen by construction.
    ///
    /// Do not confuse with `send_to` errors — those are real and are now logged
    /// (see [`log_send_errors`]), but this is a socket failure, not a dropped frame:
    /// it is cured by changing the network, not by unloading the link.
    fn dropped_frames(&self) -> u64 {
        0
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **we do not know.** `AutoInterface` — UDP over
    /// an arbitrary link-local interface (Wi-Fi, Ethernet, USB tether); the name
    /// of the interface says nothing about the band, and the kernel does not report it
    /// portably. A guess from the name would be worse than an honest "don't know": on it
    /// the limiter would compute its budget from a non-existent band.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let total = self.live_peer_count().await;
        let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
        log_send_errors("broadcast", &errors);
        total.saturating_sub(errors.len())
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Udp { .. })
    }

    /// TASK-435: every peer here is behind one interface, [`InterfaceKind::Auto`].
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress.admits(InterfaceKind::Auto) {
            Transport::broadcast_except(self, except, bytes).await
        } else {
            0
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Udp { addr, .. } => {
                let total = self.live_peer_count().await.saturating_sub(1);
                let errors = AutoInterfaceHandle::broadcast_except(self, addr, &bytes).await;
                log_send_errors("broadcast_except", &errors);
                total.saturating_sub(errors.len())
            }
            // Not our address space → full broadcast to all
            // UDP peers (correct relay fan-out on another iface).
            _ => {
                let total = self.live_peer_count().await;
                let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
                log_send_errors("broadcast(relay fan-out)", &errors);
                total.saturating_sub(errors.len())
            }
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Udp { addr, scope_id } = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AutoInterfaceHandle supports only Udp addresses",
            ));
        };
        self.send_to_peer(addr, scope_id, &bytes).await
    }

    /// TASK-345: the UDP socket has no queue to wait on, so this is
    /// [`Self::send_to`] — with one check the latter lacks: a peer that has
    /// left `live_peers` is refused, where the socket would send into the
    /// void without an error and the caller would never learn the route died.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Udp { addr, scope_id } = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AutoInterfaceHandle supports only Udp addresses",
            ));
        };
        if !self.live_peers.read().await.contains_key(&addr) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "AutoInterfaceHandle: peer is not live",
            ));
        }
        self.send_to_peer(addr, scope_id, &bytes).await
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        // BUG-2: tokio::select! cancel-safety — after the select resolves, both
        // arms are STRICTLY synchronous (no `.await`). scope_id for the packet
        // arm arrives in the tuple itself from `data::recv_loop` (= the exact ifindex
        // of the datagram source), not via a `live_peers.read().await` lookup.
        tokio::select! {
            peer_ev = self.peer_events.recv() => {
                let peer_ev = peer_ev?;
                Some(match peer_ev {
                    PeerEvent::Connected(state) => TransportEvent::PeerConnected(
                        TransportAddr::Udp { addr: state.addr, scope_id: state.scope_id },
                    ),
                    PeerEvent::Disconnected(addr) => {
                        // the peer is already removed from live_peers — fallback 0 is ok,
                        // scope is not needed
                        // for post-disconnect: send_to is not called, the anti-loop match
                        // is not run.
                        TransportEvent::PeerDisconnected(
                            TransportAddr::Udp { addr, scope_id: 0 },
                        )
                    }
                })
            }
            packet = self.incoming.recv() => {
                let (from, scope_id, pkt) = packet?;
                Some(TransportEvent::Packet {
                    from: TransportAddr::Udp { addr: from, scope_id },
                    packet: Box::new(pkt),
                })
            }
        }
    }
}

impl Transport for TcpClientHandle {
    fn dropped_frames(&self) -> u64 {
        self.sender().dropped_frames()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **we do not know** — the same reason as for
    /// [`ServerHandle::capacity_bps`]: the band belongs to the medium under the socket,
    /// and the socket does not see it.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        // The client has only one peer → broadcast ≡ send_to_peer.
        //
        // `try_send` + drop, not `send().await`: the broadcast semantics
        // are best-effort (a mirror of `ServerSender::broadcast`), and waiting
        // here hung `node_loop` forever on a peer that had stopped
        // reading (`F12-TX-STALL-UNBOUNDED-AWAIT`).
        usize::from(self.sender().try_send(bytes))
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Tcp(a) if *a == self.peer_addr())
    }

    /// TASK-435: every peer here is behind one interface, [`InterfaceKind::Tcp`].
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        if egress.admits(InterfaceKind::Tcp) {
            Transport::broadcast_except(self, except, bytes).await
        } else {
            0
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        if self.owns(&except) {
            0 // the sole peer is the excluded one
        } else {
            self.broadcast(bytes).await
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        match addr {
            TransportAddr::Tcp(a) if a == self.peer_addr() => {
                self.sender().send(bytes).await.map_err(io::Error::other)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TcpClientHandle: send_to address is not the connected peer",
            )),
        }
    }

    /// The client has one peer, so this is [`Self::broadcast`] with an
    /// address check. A refused `try_send` reads as a full queue: a closed
    /// one is followed by `PeerDisconnected`.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.try_send_to_lane(addr, bytes, Lane::Interactive).await
    }

    /// TASK-737: the connection's queue has two lanes.
    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> io::Result<()> {
        if !self.owns(&addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TcpClientHandle: send_to address is not the connected peer",
            ));
        }
        if self.sender().try_send_in(bytes, lane) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "TcpClientHandle: outbound queue full, frame dropped",
            ))
        }
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        Some(match self.events.recv().await? {
            ClientEvent::Connected { peer_addr } => {
                TransportEvent::PeerConnected(TransportAddr::Tcp(peer_addr))
            }
            ClientEvent::Packet { from, packet } => TransportEvent::Packet {
                from: TransportAddr::Tcp(from),
                packet,
            },
            ClientEvent::Disconnected { peer_addr } => {
                TransportEvent::PeerDisconnected(TransportAddr::Tcp(peer_addr))
            }
        })
    }
}
