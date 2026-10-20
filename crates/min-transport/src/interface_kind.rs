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

    const fn bit(self) -> u8 {
        match self {
            InterfaceKind::Tcp => 1,
            InterfaceKind::Auto => 2,
            InterfaceKind::Ble => 4,
        }
    }
}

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
