// SPDX-License-Identifier: Apache-2.0
//! TASK-345: which peer each Link's traffic goes to.
//!
//! The table [`crate::link::state::LinkRegistry`] keeps beside its sessions
//! and the node's transport reads (`node::link_route::LinkRouted`). A route
//! is learnt from the address of an inbound packet that established or
//! confirmed the Link; see the registry for when one is dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use min_packet::LINK_ID_LEN;
use min_transport::TransportAddr;

/// Where a Link was last heard.
#[derive(Clone, Copy)]
struct Bound {
    peer: TransportAddr,
    /// False once [`LinkRoutes::loosen`] took the route away: the packets go
    /// to every neighbour, and `peer` only says whose leaving strands the
    /// Link.
    open: bool,
}

/// Link id → the transport address of its peer, shared between the
/// registry (which binds) and the node's transport (which sends).
#[derive(Clone, Default)]
pub struct LinkRoutes(Arc<Mutex<HashMap<[u8; LINK_ID_LEN], Bound>>>);

impl LinkRoutes {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; LINK_ID_LEN], Bound>> {
        // The map holds plain values; a poisoned lock still holds a usable one.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The Link's packets go to `peer` from now on. True when the route had
    /// been taken away ([`Self::loosen`]) and the first answer since came
    /// from another address (TASK-914): the way before is likely dead.
    pub(crate) fn bind(&self, link_id: [u8; LINK_ID_LEN], peer: TransportAddr) -> bool {
        self.lock()
            .insert(link_id, Bound { peer, open: true })
            .is_some_and(|was| !was.open && !same_peer(&was.peer, &peer))
    }

    /// The Link's packets go to every neighbour until it is bound again. Its
    /// peer is still remembered for [`Self::bound_to`] (TASK-894): a send is
    /// refused a moment before the transport tells of the lost connection,
    /// and a Link forgotten there was not known to have lost its neighbour.
    pub(crate) fn loosen(&self, link_id: &[u8; LINK_ID_LEN]) {
        if let Some(bound) = self.lock().get_mut(link_id) {
            bound.open = false;
        }
    }

    /// The Link is gone.
    pub(crate) fn forget(&self, link_id: &[u8; LINK_ID_LEN]) {
        self.lock().remove(link_id);
    }

    /// `peer` is gone: every Link bound to it goes to every neighbour.
    /// AutoInterface reports a lost peer with scope id 0, so a UDP address
    /// matches by its IP alone.
    pub(crate) fn forget_peer(&self, peer: &TransportAddr) {
        self.lock().retain(|_, bound| !same_peer(&bound.peer, peer));
    }

    /// TASK-654: the Links last heard from `peer`, matched as
    /// [`Self::forget_peer`] matches.
    pub(crate) fn bound_to(&self, peer: &TransportAddr) -> Vec<[u8; LINK_ID_LEN]> {
        self.lock()
            .iter()
            .filter(|(_, bound)| same_peer(&bound.peer, peer))
            .map(|(link_id, _)| *link_id)
            .collect()
    }

    pub(crate) fn get(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<TransportAddr> {
        self.lock()
            .get(link_id)
            .filter(|bound| bound.open)
            .map(|bound| bound.peer)
    }
}

pub(super) fn same_peer(bound: &TransportAddr, gone: &TransportAddr) -> bool {
    match (bound, gone) {
        (TransportAddr::Udp { addr: a, .. }, TransportAddr::Udp { addr: b, .. }) => a == b,
        _ => bound == gone,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-914: with both ways alive the copy of an answer that comes second
    /// moves nothing.
    #[test]
    fn only_the_first_answer_after_a_doubt_tells_of_a_move() {
        let ble = |n| TransportAddr::Ble([n; 16]);
        let link = [1; LINK_ID_LEN];
        let routes = LinkRoutes::default();
        assert!(!routes.bind(link, ble(1)), "a new Link");
        assert!(!routes.bind(link, ble(2)), "no doubt before it");
        routes.loosen(&link);
        assert!(!routes.bind(link, ble(2)), "the way before answered");
        assert!(!routes.bind(link, ble(1)), "the second copy");
        routes.loosen(&link);
        assert!(routes.bind(link, ble(2)), "another way answered");
    }
    use std::net::{Ipv6Addr, SocketAddr};

    const LINK: [u8; LINK_ID_LEN] = [0x5A; LINK_ID_LEN];

    fn tcp(port: u16) -> TransportAddr {
        TransportAddr::Tcp(SocketAddr::from(([10, 0, 0, 1], port)))
    }

    #[test]
    fn a_loosened_link_is_still_named_when_its_peer_leaves() {
        let routes = LinkRoutes::default();
        routes.bind(LINK, tcp(1));
        routes.loosen(&LINK);
        assert_eq!(routes.get(&LINK), None, "to every neighbour");
        assert_eq!(routes.bound_to(&tcp(1)), vec![LINK]);
        routes.bind(LINK, tcp(2));
        assert_eq!(routes.get(&LINK), Some(tcp(2)), "heard elsewhere");
        assert!(routes.bound_to(&tcp(1)).is_empty());
    }

    #[test]
    fn a_lost_udp_peer_drops_its_routes_whatever_the_scope() {
        let routes = LinkRoutes::default();
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 7);
        routes.bind(
            LINK,
            TransportAddr::Udp {
                addr: ip,
                scope_id: 3,
            },
        );
        routes.bind([1; LINK_ID_LEN], tcp(2));
        routes.forget_peer(&TransportAddr::Udp {
            addr: ip,
            scope_id: 0,
        });
        assert_eq!(routes.get(&LINK), None);
        assert_eq!(routes.get(&[1; LINK_ID_LEN]), Some(tcp(2)), "others stay");
    }
}
