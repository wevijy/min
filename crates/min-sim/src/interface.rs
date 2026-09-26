// SPDX-License-Identifier: Apache-2.0
//! `SimInterface` — реализация `min_transport::Transport` поверх [`crate::SimNet`].

use std::io;

use min_transport::{Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;

use crate::net::{NodeId, SimNet};

/// `Transport`-обёртка над одним узлом [`SimNet`].
///
/// Подставляется в `min_node::node_loop::<SimInterface>` один-в-один вместо
/// `ServerHandle`/`AutoInterfaceHandle` — `node_loop` дженерик по `T: Transport`
/// (`crates/min-node/src/node.rs:1688`) и не видит разницы между реальным
/// TCP-транспортом и симулированным.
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

impl Transport for SimInterface {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.net.broadcast(self.id, None, bytes).await
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        let except_id = self.net.resolve_addr(except);
        self.net.broadcast(self.id, except_id, bytes).await
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let target = self.net.resolve_addr(addr).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "min-sim: TransportAddr не принадлежит этому SimNet",
            )
        })?;
        self.net.send_to(self.id, target, bytes).await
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

    /// `ANNOUNCE-CAP-BANDWIDTH`: **знаем** — сцена задаёт полосу явно.
    ///
    /// Это первое плечо, отвечающее не `None`: продакшн-транспорты полосы не
    /// знают (у IP-сокета её нет вовсе, у BLE нет connection-interval'а), а
    /// здесь она — параметр модели канала, то есть ровно измеренная величина
    /// в терминах сцены. Берётся самая узкая среди рёбер узла: announce
    /// уходит широковещательно и занимает эфир каждого плеча.
    fn capacity_bps(&self) -> Option<u64> {
        self.net.narrowest_bandwidth_bps(self.id)
    }
}
