// SPDX-License-Identifier: Apache-2.0
//! TASK-435: which kind of interface a peer sits behind, and a set of kinds.
//!
//! The relay gate of a battery node decides per **egress** interface: BLE and
//! the local AutoInterface carry foreign traffic under the battery condition
//! alone, a TCP peer additionally needs an unmetered network. The kind is read
//! off the address variant — on a real node each variant has exactly one
//! owning transport ([`crate::Iface`]), so the address is the interface.

use crate::transport::TransportAddr;

/// The kind of interface a peer is reached through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceKind {
    /// A TCP connection, server or client side: a node on the internet or LAN.
    Tcp,
    /// The IPv6 link-local AutoInterface: the local Wi-Fi/LAN segment.
    Auto,
    /// A BLE peer.
    Ble,
}

impl InterfaceKind {
    /// Every kind, for exhaustive iteration in tests and tables.
    pub const ALL: [InterfaceKind; 3] =
        [InterfaceKind::Tcp, InterfaceKind::Auto, InterfaceKind::Ble];

    /// The kind of interface that owns `addr`.
    pub fn of(addr: &TransportAddr) -> Self {
        match addr {
            TransportAddr::Tcp(_) => InterfaceKind::Tcp,
            TransportAddr::Udp { .. } => InterfaceKind::Auto,
            TransportAddr::Ble(_) => InterfaceKind::Ble,
        }
    }

    /// TASK-354: the Link MTU this kind of interface carries, the ceiling a
    /// node clamps a `LinkRequest`'s signalled MTU to on the arm it heard the
    /// request on. A hop's two ends are the same kind, so each hop is clamped
    /// by its receiver and the Link ends with the narrowest hop of its path.
    pub const fn link_mtu(self) -> u32 {
        match self {
            InterfaceKind::Tcp => TCP_LINK_MTU,
            InterfaceKind::Auto => AUTO_LINK_MTU,
            InterfaceKind::Ble => BLE_LINK_MTU,
        }
    }

    /// TASK-791: the depth of this kind's transmit queue, frames: how many
    /// packets the arm holds before it drops. A Resource window above it is
    /// cut by the queue and waits for the part timer (`plans/transfer-speed-2026-12.md`
    /// §4.8: the same code is 2.4–4× slower at a queue of 8 or 16 than at
    /// 32 or 64), so the receiver's window stays at or under it.
    pub const fn tx_queue_depth(self) -> usize {
        match self {
            InterfaceKind::Tcp => TCP_TX_QUEUE_DEPTH,
            InterfaceKind::Auto => AUTO_TX_QUEUE_DEPTH,
            InterfaceKind::Ble => BLE_TX_QUEUE_DEPTH,
        }
    }

    /// TASK-791: the narrowest transmit queue a path whose Link settled at
    /// `link_mtu` may hold: the least [`Self::tx_queue_depth`] of the kinds
    /// whose [`Self::link_mtu`] is at least `link_mtu`.
    ///
    /// Every hop clamps the Link MTU to its kind's, so each hop of the path
    /// is one of those kinds, and the path's narrowest queue is at least
    /// this: the bound is safe without the queue travelling on the wire.
    /// It is exact while the queue does not shrink as the MTU grows, which
    /// holds today ([`TX_QUEUE_FOLLOWS_LINK_MTU`]). A Link MTU above every
    /// kind's (not one this node negotiates) answers the least of all.
    pub const fn tx_queue_floor_at_link_mtu(link_mtu: u32) -> usize {
        let mut floor = usize::MAX;
        let mut least = usize::MAX;
        let mut i = 0;
        while i < Self::ALL.len() {
            let kind = Self::ALL[i];
            let depth = kind.tx_queue_depth();
            if depth < least {
                least = depth;
            }
            if kind.link_mtu() >= link_mtu && depth < floor {
                floor = depth;
            }
            i += 1;
        }
        if floor == usize::MAX {
            least
        } else {
            floor
        }
    }

    /// The largest Link MTU any kind carries: what an initiator offers, for
    /// the hops to clamp.
    pub const fn link_mtu_max() -> u32 {
        let mut max = 0;
        let mut i = 0;
        while i < Self::ALL.len() {
            let mtu = Self::ALL[i].link_mtu();
            if mtu > max {
                max = mtu;
            }
            i += 1;
        }
        max
    }

    const fn bit(self) -> u8 {
        match self {
            InterfaceKind::Tcp => 1,
            InterfaceKind::Auto => 2,
            InterfaceKind::Ble => 4,
        }
    }
}

/// TASK-354: the Link MTU of a TCP arm. Measured on `min-sim` (an 8 MiB pull
/// over one 100 Mbit/s wire, `tests/link_mtu_measure_sim.rs`): wire bytes per
/// file byte 1.1730 at 500, 1.0706 at 1200, 1.0237 at 4096, 1.0129 at
/// 16 384; transfer time 13.8 s, 7.8 s, 3.7 s, 4.2 s. 4096 takes the time
/// and almost all of the bytes; a larger part buys under 1 % of bytes and
/// costs a chat packet queued behind it (a 64 KiB part is half a second on a
/// 1 Mbit/s uplink) and the peer queue (`OUTBOUND_PEER_CAPACITY` frames).
pub const TCP_LINK_MTU: u32 = 4096;

/// TASK-354: the Link MTU of the AutoInterface, a UDP datagram that must
/// never be cut by IP: the IPv6 minimum link MTU (1280) less the IPv6 (40)
/// and UDP (8) headers and the largest IFAC token.
pub const AUTO_LINK_MTU: u32 = (1280 - 40 - 8 - crate::ifac::IFAC_MAX_SIZE_BYTES) as u32;

/// TASK-354: the Link MTU of a BLE arm stays the Reticulum floor. Measured on
/// `min-sim` (512 KiB over one BLE edge, 2 % loss per 180 B fragment, ten
/// seeds): transfer time 27.0 s at 500, 28.8 s at 1200, 61.2 s at 4096, and
/// at 16 384 none of ten finished, since one lost fragment loses the whole
/// part. A narrow, lossy radio pays for a large part in retransmits.
pub const BLE_LINK_MTU: u32 = min_packet::link::RNS_MTU;

/// TASK-791: the transmit queue of a TCP arm, frames: the peer queue of
/// the server and the client's whole-connection queue
/// (`tcp_server::OUTBOUND_PEER_CAPACITY`, `tcp_client::OUTBOUND_CAPACITY`),
/// above any Resource window.
pub const TCP_TX_QUEUE_DEPTH: usize = 512;

/// TASK-791: the transmit queue of the AutoInterface, frames. Not measured
/// on a phone yet (the socket's and the driver's); 16 until it is (our
/// decision 2026-12-15).
pub const AUTO_TX_QUEUE_DEPTH: usize = 16;

/// TASK-791: the transmit queue of a BLE arm, frames. Not measured on a
/// phone yet (our queue in `BleRadioManager` and the GATT stack's); 16 until
/// it is (decision 2026-12-15).
pub const BLE_TX_QUEUE_DEPTH: usize = 16;

/// TASK-791: no kind with a wider Link MTU has a shallower transmit queue,
/// so the kind that narrows a path's MTU also narrows its queue and
/// [`InterfaceKind::tx_queue_floor_at_link_mtu`] is exact, not only safe.
pub const TX_QUEUE_FOLLOWS_LINK_MTU: bool = {
    let mut ok = true;
    let mut i = 0;
    while i < InterfaceKind::ALL.len() {
        let mut j = 0;
        while j < InterfaceKind::ALL.len() {
            let (a, b) = (InterfaceKind::ALL[i], InterfaceKind::ALL[j]);
            if a.link_mtu() < b.link_mtu() && a.tx_queue_depth() > b.tx_queue_depth() {
                ok = false;
            }
            j += 1;
        }
        i += 1;
    }
    ok
};
const _: () = assert!(TX_QUEUE_FOLLOWS_LINK_MTU);

// An IFAC-wrapped frame is capped (`IFAC_MAX_FRAME_LEN`); a Link packet at
// the largest MTU plus the largest token must still fit it.
const _: () = assert!(
    TCP_LINK_MTU as usize + crate::ifac::IFAC_MAX_SIZE_BYTES <= crate::ifac::IFAC_MAX_FRAME_LEN
);
const _: () = assert!(AUTO_LINK_MTU >= min_packet::link::RNS_MTU);

/// A set of [`InterfaceKind`]s: the egress interfaces a relayed frame may leave by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceSet(u8);

impl InterfaceSet {
    /// No interface.
    pub const NONE: InterfaceSet = InterfaceSet(0);
    /// Every interface.
    pub const ALL: InterfaceSet = InterfaceSet(1 | 2 | 4);

    /// This set plus `kind`.
    #[must_use]
    pub const fn with(self, kind: InterfaceKind) -> Self {
        InterfaceSet(self.0 | kind.bit())
    }

    /// Whether `kind` is in the set.
    pub const fn admits(self, kind: InterfaceKind) -> bool {
        self.0 & kind.bit() != 0
    }

    /// Whether the interface owning `addr` is in the set.
    pub fn admits_addr(self, addr: &TransportAddr) -> bool {
        self.admits(InterfaceKind::of(addr))
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddr};

    #[test]
    fn the_address_variant_names_the_interface() {
        let tcp = TransportAddr::Tcp(SocketAddr::from(([10, 0, 0, 1], 4242)));
        let auto = TransportAddr::Udp {
            addr: Ipv6Addr::LOCALHOST,
            scope_id: 3,
        };
        let ble = TransportAddr::Ble([7; min_identity::ADDRESS_LEN]);
        assert_eq!(InterfaceKind::of(&tcp), InterfaceKind::Tcp);
        assert_eq!(InterfaceKind::of(&auto), InterfaceKind::Auto);
        assert_eq!(InterfaceKind::of(&ble), InterfaceKind::Ble);
    }

    #[test]
    fn the_link_mtu_is_the_floor_on_ble_and_larger_on_ip() {
        assert_eq!(InterfaceKind::Ble.link_mtu(), min_packet::link::RNS_MTU);
        assert_eq!(InterfaceKind::Auto.link_mtu(), 1168);
        assert_eq!(InterfaceKind::Tcp.link_mtu(), 4096);
        assert_eq!(InterfaceKind::link_mtu_max(), 4096);
    }

    #[test]
    fn the_queue_floor_is_the_narrowest_kind_the_link_mtu_admits() {
        assert_eq!(InterfaceKind::Ble.tx_queue_depth(), 16);
        assert_eq!(InterfaceKind::Auto.tx_queue_depth(), 16);
        assert_eq!(InterfaceKind::Tcp.tx_queue_depth(), TCP_TX_QUEUE_DEPTH);
        // A BLE hop narrows the MTU, so any kind may be on the path.
        assert_eq!(InterfaceKind::tx_queue_floor_at_link_mtu(BLE_LINK_MTU), 16);
        assert_eq!(InterfaceKind::tx_queue_floor_at_link_mtu(AUTO_LINK_MTU), 16);
        // Only TCP carries 4096: an all-TCP path.
        assert_eq!(
            InterfaceKind::tx_queue_floor_at_link_mtu(TCP_LINK_MTU),
            TCP_TX_QUEUE_DEPTH
        );
        assert_eq!(InterfaceKind::tx_queue_floor_at_link_mtu(u32::MAX), 16);
    }

    #[test]
    fn a_set_admits_exactly_what_was_added() {
        for kind in InterfaceKind::ALL {
            let one = InterfaceSet::NONE.with(kind);
            for other in InterfaceKind::ALL {
                assert_eq!(one.admits(other), other == kind, "{kind:?} vs {other:?}");
            }
            assert!(InterfaceSet::ALL.admits(kind));
            assert!(!InterfaceSet::NONE.admits(kind));
        }
        let all = InterfaceKind::ALL
            .iter()
            .fold(InterfaceSet::NONE, |s, k| s.with(*k));
        assert_eq!(all, InterfaceSet::ALL);
        assert!(InterfaceSet::NONE.is_empty());
        assert!(!InterfaceSet::ALL.is_empty());
    }
}
