// SPDX-License-Identifier: Apache-2.0
//! TASK-345: a Link's traffic goes to the peer it came from, not to every
//! neighbour.
//!
//! The node builds a Link's packets in some fifty places and sent each with
//! `transport.broadcast`, so every connected neighbour got a copy: a node
//! beside a Link carried half its bytes, and a file over two paths went
//! out twice. RNS sends such a packet on the Link's `attached_interface`
//! (`Transport.py:1106-1112`, `:1172-1174`). Here the choke point is the
//! transport itself: [`LinkRouted`] wraps the node's transport and turns a
//! broadcast of a frame addressed to a Link with a known peer into a
//! unicast to that peer. The call sites stay as they are.
//!
//! Where the peer is comes from inbound traffic: the node loop binds a Link
//! to the address of a packet that established or confirmed it
//! ([`crate::link::state::LinkRegistry::begin_inbound`]), so the route
//! follows the path the peer's packets take. A route is dropped when its peer
//! disconnects, when the transport refuses it, and before a keepalive
//! probe: a quiet Link may have lost its path silently, and the probe goes
//! everywhere, so the peer's answer binds whichever path still works.
//! Without a route the frame goes the old way, to every neighbour.

use std::io;

use min_transport::{Lane, Transport, TransportAddr, TransportEvent};

use super::event_sink::EventSink;
use crate::link::route::LinkRoutes;
use crate::wire_ctx::WireCtx;

/// The node's transport with a Link's traffic routed to its peer.
pub(crate) struct LinkRouted<T> {
    inner: T,
    routes: LinkRoutes,
    events: Option<EventSink>,
}

impl<T> LinkRouted<T> {
    pub(crate) fn new(inner: T, routes: LinkRoutes, events: Option<EventSink>) -> Self {
        Self {
            inner,
            routes,
            events,
        }
    }
}

impl<T: Transport> LinkRouted<T> {
    /// TASK-387: the mechanism and length of a frame about to be sent, taken
    /// before the send consumes it; `None` when nothing counts.
    fn tag(&self, wire: &[u8]) -> Option<(WireCtx, usize)> {
        self.events
            .as_ref()
            .map(|_| (WireCtx::of(wire), wire.len()))
    }

    /// TASK-387: account a frame the node sent, once, whichever way it went.
    fn note_tx(&self, tag: Option<(WireCtx, usize)>, copies: usize) {
        if let (Some(sink), Some((ctx, bytes))) = (&self.events, tag) {
            sink.note_tx(ctx, bytes, copies);
        }
    }

    async fn route(&self, bytes: Vec<u8>, lane: Lane) -> usize {
        let Some(link_id) = min_packet::link_target(&bytes) else {
            return self.inner.broadcast(bytes).await;
        };
        let Some(peer) = self.routes.get(&link_id) else {
            if let Some(sink) = &self.events {
                sink.note_link_tx_unrouted();
            }
            return self.inner.broadcast(bytes).await;
        };
        // A copy for the fallback below: a route refused is the rare case,
        // but the frame must still go somewhere.
        match self.inner.try_send_to_lane(peer, bytes.clone(), lane).await {
            Ok(()) => {
                if let Some(sink) = &self.events {
                    sink.note_link_tx_unicast();
                }
                1
            }
            // Dropped on a full queue, as a broadcast drops: the peer is
            // there, and the transport counted the drop.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(sink) = &self.events {
                    sink.note_link_tx_unicast();
                }
                0
            }
            Err(e) => {
                tracing::debug!(
                    link_id = %hex::encode(link_id),
                    ?peer,
                    error = %e,
                    "Link route refused — back to every neighbour"
                );
                self.routes.forget(&link_id);
                if let Some(sink) = &self.events {
                    sink.note_link_tx_route_lost();
                }
                self.inner.broadcast(bytes).await
            }
        }
    }
}

impl<T: Transport> Transport for LinkRouted<T> {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let tag = self.tag(&bytes);
        let copies = self.route(bytes, Lane::Interactive).await;
        self.note_tx(tag, copies);
        copies
    }

    /// TASK-737: a routed frame waits in the peer's bulk lane, behind the
    /// interactive ones; an unrouted one goes as any broadcast.
    async fn broadcast_bulk(&self, bytes: Vec<u8>) -> usize {
        let tag = self.tag(&bytes);
        let copies = self.route(bytes, Lane::Bulk).await;
        self.note_tx(tag, copies);
        copies
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        let tag = self.tag(&bytes);
        let copies = self.inner.broadcast_except(except, bytes).await;
        self.note_tx(tag, copies);
        copies
    }

    /// TASK-435: a wrapper delegates — the trait default would answer `0`
    /// for any narrowed set, and a phone off Wi-Fi relayed nothing through
    /// it (measured: `min-sim/tests/relay_egress_policy_sim.rs`).
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: min_transport::InterfaceSet,
    ) -> usize {
        let tag = self.tag(&bytes);
        let copies = self
            .inner
            .broadcast_except_over(except, bytes, egress)
            .await;
        self.note_tx(tag, copies);
        copies
    }

    /// TASK-743: delegates as above; the default would leave out one
    /// address of the neighbour.
    async fn broadcast_except_neighbour_over(
        &self,
        from: TransportAddr,
        also: &[TransportAddr],
        bytes: Vec<u8>,
        egress: min_transport::InterfaceSet,
    ) -> usize {
        let tag = self.tag(&bytes);
        let copies = self
            .inner
            .broadcast_except_neighbour_over(from, also, bytes, egress)
            .await;
        self.note_tx(tag, copies);
        copies
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let tag = self.tag(&bytes);
        let sent = self.inner.send_to(addr, bytes).await;
        self.note_tx(tag, usize::from(sent.is_ok()));
        sent
    }

    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let tag = self.tag(&bytes);
        let sent = self.inner.try_send_to(addr, bytes).await;
        self.note_tx(tag, usize::from(sent.is_ok()));
        sent
    }

    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> io::Result<()> {
        let tag = self.tag(&bytes);
        let sent = self.inner.try_send_to_lane(addr, bytes, lane).await;
        self.note_tx(tag, usize::from(sent.is_ok()));
        sent
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        self.inner.owns(addr)
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        self.inner.recv().await
    }

    fn dropped_frames(&self) -> u64 {
        self.inner.dropped_frames()
    }

    fn capacity_bps(&self) -> Option<u64> {
        self.inner.capacity_bps()
    }

    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }

    fn link_mtu_to(&self, addr: &TransportAddr) -> u32 {
        self.inner.link_mtu_to(addr)
    }

    fn tx_queue_to(&self, addr: &TransportAddr) -> usize {
        self.inner.tx_queue_to(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_packet::LINK_ID_LEN;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    /// Records where each frame went; `refuse` makes every unicast fail.
    #[derive(Default)]
    struct Wire {
        sent: Mutex<Vec<(Option<TransportAddr>, Vec<u8>)>>,
        refuse: bool,
    }

    impl Transport for Wire {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push((None, bytes));
            2
        }
        async fn broadcast_except(&self, _: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
            if self.refuse {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "gone"));
            }
            self.sent.lock().unwrap().push((Some(addr), bytes));
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    const LINK: [u8; LINK_ID_LEN] = [0x5A; LINK_ID_LEN];

    fn link_frame() -> Vec<u8> {
        let flags = min_packet::PacketFlags {
            header_type: min_packet::HeaderType::Header1,
            context_flag: false,
            transport_type: min_packet::TransportType::Broadcast,
            destination_type: min_packet::PacketDestinationType::Link,
            packet_type: min_packet::PacketType::Data,
        };
        let mut frame = vec![flags.pack(), 0];
        frame.extend_from_slice(&LINK);
        frame.push(0);
        frame
    }

    fn tcp(port: u16) -> TransportAddr {
        TransportAddr::Tcp(SocketAddr::from(([10, 0, 0, 1], port)))
    }

    #[tokio::test]
    async fn a_bound_link_goes_to_its_peer_alone() {
        let routes = LinkRoutes::default();
        let wire = LinkRouted::new(Wire::default(), routes.clone(), None);
        wire.broadcast(link_frame()).await;
        routes.bind(LINK, tcp(1));
        wire.broadcast(link_frame()).await;
        wire.broadcast(vec![0x00, 0]).await;
        let sent = wire.inner.sent.lock().unwrap();
        let targets: Vec<_> = sent.iter().map(|(to, _)| *to).collect();
        assert_eq!(
            targets,
            vec![None, Some(tcp(1)), None],
            "unbound: everyone; bound: the peer; not a Link frame: everyone"
        );
    }

    #[tokio::test]
    async fn a_refused_route_is_forgotten_and_the_frame_still_goes() {
        let routes = LinkRoutes::default();
        let wire = LinkRouted::new(
            Wire {
                refuse: true,
                ..Wire::default()
            },
            routes.clone(),
            None,
        );
        routes.bind(LINK, tcp(1));
        assert_eq!(wire.broadcast(link_frame()).await, 2, "went to everyone");
        assert_eq!(routes.get(&LINK), None, "route forgotten");
    }
}
