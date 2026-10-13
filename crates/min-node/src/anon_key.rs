// SPDX-License-Identifier: Apache-2.0
//! What an anonymous budget counts by — the previous hop, narrowed for TCP
//! (TASK-145). Shared by the PQ upgrade's budget (`link::pq`) and the bundle
//! serve budget (`bundle_serve`, TASK-170 §3.0).

use std::net::IpAddr;

use min_transport::TransportAddr;

/// Bits of an IPv6 address that name one subscriber: a network hands each
/// of its hosts a /64, and every address inside it is that host's to pick.
const IPV6_SUBSCRIBER_PREFIX_BITS: u32 = 64;

/// What the anonymous budget counts by: the previous hop, with a TCP hop
/// narrowed to its host (TASK-145). The source port, and the low half of an
/// IPv6 address, are the sender's to choose, so keying by them hands one
/// host as many windows as it opens sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnonKey {
    Hop(Option<TransportAddr>),
    TcpV4(std::net::Ipv4Addr),
    TcpV6Subscriber(u128),
}

impl AnonKey {
    pub fn of(neighbour: Option<TransportAddr>) -> Self {
        let Some(TransportAddr::Tcp(socket)) = neighbour else {
            return Self::Hop(neighbour);
        };
        // A dual-stack listener reports an IPv4 client as `::ffff:a.b.c.d`.
        match socket.ip().to_canonical() {
            IpAddr::V4(host) => Self::TcpV4(host),
            IpAddr::V6(host) => {
                Self::TcpV6Subscriber(u128::from(host) >> (128 - IPV6_SUBSCRIBER_PREFIX_BITS))
            }
        }
    }
}
