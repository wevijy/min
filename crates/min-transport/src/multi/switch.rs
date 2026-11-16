// SPDX-License-Identifier: Apache-2.0
//! TASK-477: switching the interfaces of a running [`MultiTransport`].
//!
//! The owner of a running node keeps an [`IfaceSwitch`]; the node loop keeps
//! polling [`MultiTransport`]'s `recv`, which applies each request between two
//! events. The node loop itself knows nothing of the switch: an interface
//! taken away reaches it as the `PeerDisconnected` of each of its peers, the
//! path a peer that leaves by itself takes.
//!
//! [`MultiTransport`]: super::MultiTransport

use tokio::sync::{mpsc, oneshot};

use crate::iface::Iface;
use crate::interface_kind::InterfaceKind;

/// One change to the interface set.
pub(super) enum IfaceChange {
    /// Add an interface (boxed: a handle is large, a kind is one byte).
    Attach(Box<Iface>),
    /// Remove every interface of this kind.
    Detach(InterfaceKind),
    /// TASK-616: remove the outbound TCP client connected to this address.
    DetachTcpClient(std::net::SocketAddr),
}

/// A change and the acknowledgement sent once it is applied.
pub(super) struct SwitchRequest {
    pub(super) change: IfaceChange,
    pub(super) applied: oneshot::Sender<()>,
}

/// The transport the switch was made for has ended: its node loop is gone.
#[derive(Debug, thiserror::Error)]
#[error("the transport is no longer running")]
pub struct TransportGone;

/// Adds and removes interfaces of a running [`MultiTransport`]; made by
/// [`MultiTransport::switch`].
///
/// A call hands its request over at once and returns an [`Applied`]; its
/// [`Applied::wait`] returns once the change is applied, so the caller knows
/// that a removed interface's handle is dropped (its sockets closed, its BLE
/// outbound channel closed). The request stands even if the wait is
/// dropped: a caller that records the change right after the call never
/// disagrees with the transport.
///
/// [`MultiTransport`]: super::MultiTransport
/// [`MultiTransport::switch`]: super::MultiTransport::switch
#[derive(Clone)]
pub struct IfaceSwitch {
    pub(super) tx: mpsc::UnboundedSender<SwitchRequest>,
}

/// A switch request already handed to the transport.
#[must_use = "the change is requested; `wait` tells when it is applied"]
pub struct Applied(Option<oneshot::Receiver<()>>);

impl Applied {
    /// Wait until the transport has applied the change.
    pub async fn wait(self) -> Result<(), TransportGone> {
        match self.0 {
            Some(done) => done.await.map_err(|_| TransportGone),
            None => Err(TransportGone),
        }
    }
}

impl IfaceSwitch {
    /// Add `iface` to the running transport.
    pub fn attach(&self, iface: Iface) -> Applied {
        self.request(IfaceChange::Attach(Box::new(iface)))
    }

    /// Remove every interface of `kind`. Each peer such an interface had
    /// reported up and not yet down is reported down once.
    pub fn detach(&self, kind: InterfaceKind) -> Applied {
        self.request(IfaceChange::Detach(kind))
    }

    /// TASK-616: remove the outbound TCP client connected to `peer`
    /// ([`TcpClientHandle::peer_addr`]); the other interfaces, the other TCP
    /// clients among them, are not touched. Its peer, if reported up and
    /// not yet down, is reported down once. No such client changes nothing.
    ///
    /// [`TcpClientHandle::peer_addr`]: crate::TcpClientHandle::peer_addr
    pub fn detach_tcp_client(&self, peer: std::net::SocketAddr) -> Applied {
        self.request(IfaceChange::DetachTcpClient(peer))
    }

    fn request(&self, change: IfaceChange) -> Applied {
        let (applied, done) = oneshot::channel();
        let sent = self.tx.send(SwitchRequest { change, applied }).is_ok();
        Applied(sent.then_some(done))
    }
}
