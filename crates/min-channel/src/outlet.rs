// SPDX-License-Identifier: Apache-2.0
//! The transport seam of the Channel. Reference: `Channel.py::ChannelOutletBase`
//! (marked upstream as *"DEPRECATED: created for testing; eventually
//! Channel will use Link directly"* — i.e. the Channel's logic is deliberately
//! separated from the Link through this trait; the mock implementation is the standard test seam).
//!
//! Sans-io difference from python: instead of `set_packet_{delivered,timeout}_
//! callback` (callback threads) the driver polls `packet_state` on
//! `tick`. The byte-for-byte contract is the same; the threads are removed.
//!
//! `: Send` in the bound — now (S2a), not retro-fitted: in S3 the outlet lives in the
//! async `node_loop` (`.await` calls the Channel methods), otherwise S3 would require
//! breaking the public API.

/// Opaque identifier of a sent packet (issued by the outlet from
/// `send`; the driver polls `packet_state` with it). `Channel.py`:
/// `outlet.get_packet_id(packet)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketId(pub u64);

/// State of a sent message. Reference: `Channel.py::MessageState`
/// (`MSGSTATE_NEW=0/SENT=1/DELIVERED=2/FAILED=3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    /// Not sent yet, or the outlet has no news of it.
    New,
    /// Sent, no proof yet.
    Sent,
    /// The receiver proved it; the only state the channel acts on.
    Delivered,
    /// The outlet gave up on it.
    Failed,
}

/// The transport abstraction under the Channel (`ChannelOutletBase`). S2a (receive-
/// only) does not call the methods — but `Channel::new` stores the outlet (faithful to
/// `Channel.__init__(self, outlet)`; the Buffer layer S4 reads `_outlet`).
/// The full method set = the documented RNS contract (not speculation);
/// the real implementation (`LinkChannelOutlet`) = S3.
pub trait ChannelOutlet: Send {
    /// Send a raw frame (it becomes the `data` of a packet `context=CHANNEL` over the
    /// Link in S3). Returns a tracking id. `ChannelOutletBase.send`.
    fn send(&mut self, raw: &[u8]) -> PacketId;

    /// Re-send a previously sent packet (retry). `.resend`.
    fn resend(&mut self, packet: PacketId);

    /// The Link's Maximum Data Unit (bytes). `.mdu`.
    fn mdu(&self) -> usize;

    /// The Link's RTT in seconds (for the adaptive window/timeout, S2b/c). `.rtt`.
    fn rtt(&self) -> f64;

    /// Whether the transport is usable for sending right now. `.is_usable`.
    fn is_usable(&self) -> bool;

    /// State of a previously sent packet (sans-io: a poll instead of
    /// callback). `.get_packet_state`.
    fn packet_state(&self, packet: PacketId) -> MessageState;

    /// Signal "retry budget exhausted" → Link teardown. `.timed_out`.
    fn timed_out(&mut self);
}
