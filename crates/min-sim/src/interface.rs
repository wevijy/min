// SPDX-License-Identifier: Apache-2.0
//! `SimInterface` — implementation of `min_transport::Transport` on top of [`crate::SimNet`].

use std::io;

use min_transport::{InterfaceSet, Lane, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;

use crate::net::{NodeId, SimNet, Unicast};

/// `Transport` wrapper over a single node of [`SimNet`].
///
/// Substituted into `min_node::node_loop::<SimInterface>` one-to-one in place of
/// `ServerHandle`/`AutoInterfaceHandle`: `node_loop` is generic over `T: Transport`
/// (`crates/min-node/src/node.rs:1688`) and does not see a difference between the real
/// TCP transport and the simulated one.
pub struct SimInterface {
    id: NodeId,
    net: SimNet,
    inbox: mpsc::UnboundedReceiver<TransportEvent>,
}

impl SimInterface {
    pub(crate) fn new(
        id: NodeId,
        net: SimNet,
        inbox: mpsc::UnboundedReceiver<TransportEvent>,
    ) -> Self {
        Self { id, net, inbox }
    }
}

impl SimInterface {
    async fn unicast(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        mode: Unicast,
        lane: Lane,
    ) -> io::Result<()> {
        let target = self.net.resolve_addr(addr).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "min-sim: TransportAddr does not belong to this SimNet",
            )
        })?;
        self.net
            .send_to_lane(self.id, target, bytes, mode, lane)
            .await
    }
}

impl Transport for SimInterface {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.net.broadcast(self.id, None, bytes).await
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        let except_hop = self.net.resolve_addr(except);
        self.net.broadcast(self.id, except_hop, bytes).await
    }

    /// TASK-435: one node's edges may stand for different interfaces
    /// ([`crate::SimNet::connect_via`]), so the filter is per edge.
    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        let except_hop = self.net.resolve_addr(except);
        self.net
            .broadcast_over(self.id, except_hop.as_slice(), bytes, egress)
            .await
    }

    /// TASK-743: every edge of the neighbour is left out, whichever
    /// interface it stands for.
    async fn broadcast_except_neighbour_over(
        &self,
        from: TransportAddr,
        also: &[TransportAddr],
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        let except: Vec<_> = std::iter::once(&from)
            .chain(also)
            .filter_map(|addr| self.net.resolve_addr(*addr))
            .collect();
        self.net
            .broadcast_over(self.id, &except, bytes, egress)
            .await
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.unicast(addr, bytes, Unicast::Wait, Lane::Interactive)
            .await
    }

    /// TASK-345: [`Self::send_to`] that never waits; TASK-652 p.4: a frame
    /// a full transmitter queue refuses answers `WouldBlock`, as a BLE or
    /// TCP handle does.
    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.unicast(addr, bytes, Unicast::Try, Lane::Interactive)
            .await
    }

    /// TASK-737: the lane of the sender's queue for the peer, as a TCP
    /// handle keeps it (`SimNet::send_to_lane`).
    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: Lane,
    ) -> io::Result<()> {
        self.unicast(addr, bytes, Unicast::Try, lane).await
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        self.inbox.recv().await
    }

    /// `SIM-INTERFACE-NO-DROPPED-FRAMES`: frames this node's transmitter queue
    /// cut (drop-tail of the medium model).
    ///
    /// Implemented explicitly, as `QUEUE-2` requires of every transport: with
    /// the trait default of `0` the node could not tell "the queue was full"
    /// from "no peers", so the group-meta fragment retry never ran in the
    /// simulator. The count is one per cut frame, whatever the number of
    /// neighbours it was addressed to.
    fn dropped_frames(&self) -> u64 {
        self.net.queue_drops(self.id)
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **known**, the scene sets the bandwidth explicitly.
    ///
    /// This is the first arm that answers not `None`: production transports do not
    /// know it (an IP socket has none at all, BLE has no connection interval), and
    /// here it is a channel-model parameter, i.e. exactly the measured quantity
    /// in terms of the scene. The narrowest of the node's edges is taken: the announce
    /// goes out as a broadcast and occupies the air of every arm.
    fn capacity_bps(&self) -> Option<u64> {
        self.net.narrowest_bandwidth_bps(self.id)
    }

    /// TASK-354: per edge, since one node's edges may carry different channel
    /// models under one address variant.
    fn link_mtu_to(&self, addr: &TransportAddr) -> u32 {
        match self.net.resolve_addr(*addr) {
            Some(hop) => self.net.link_mtu(self.id, hop),
            None => min_transport::InterfaceKind::of(addr).link_mtu(),
        }
    }

    /// TASK-791: under a medium every frame of the node waits in its one
    /// transmitter queue, so the medium's depth; without one an edge has no
    /// queue to overflow, and the kind answers as on a real node.
    fn tx_queue_to(&self, addr: &TransportAddr) -> usize {
        self.net
            .medium_queue_depth()
            .unwrap_or_else(|| min_transport::InterfaceKind::of(addr).tx_queue_depth())
    }
}
