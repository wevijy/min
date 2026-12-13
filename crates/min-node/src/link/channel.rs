// SPDX-License-Identifier: Apache-2.0
//! TASK-22 (`PKT-F13-channel-unwired`): the RNS Channel of a Link.
//!
//! `min-channel` is the sans-io core (sequence, receive ring, window, retry);
//! this module is its driver on a Link. Reference: `RNS/Link.py`
//! (`get_channel` :962-970, the `CHANNEL` receive arm :1165-1173) and
//! `RNS/Channel.py::LinkChannelOutlet` (:628-700).
//!
//! **Where the Channel lives.** In the [`LinkRegistry`], keyed by `link_id`
//! and removed at the very points a session is (eviction, `close`, the
//! watchdog), so a Channel cannot outlive its Link. Not a field of
//! `LinkSession`: that one is `Clone` and built by literal at every
//! establishment site, while a Channel holds unacknowledged frames and is
//! neither.
//!
//! **Opened, not implied.** As upstream, a Link has a Channel only once its
//! own side opened one ([`LinkRegistry::open_channel`]); a frame arriving
//! without one is dropped unproved. Proving it would tell the sender
//! "delivered" while no reader exists.
//!
//! **PQ only** (TASK-682). A Channel opens only on a Link upgraded to the PQ
//! hybrid (`LinkSecurity::Upgraded`). Every Link starts `Classical`, keyed by
//! the X25519 handshake alone, and a Channel there would be the classical
//! path the project's PQ axis calls a hole; `open_channel` refuses it with
//! [`LinkChannelError::NotUpgraded`], in `Upgrading` too.
//!
//! **MDU per Link** (TASK-682). A frame fills at most the plaintext one packet
//! of *this* Link carries, `min_packet::link_mdu_for` of the MTU it was
//! negotiated at (TASK-354), not the Reticulum floor `LINK_MDU`.
//!
//! **The one message type** is `StreamDataMessage` (`SMT_STREAM_DATA`), the
//! system type RNS `Buffer` streams ride on. A consumer with a type of its own
//! registers it when it arrives; until then this is the transport and nothing
//! more.
//!
//! **Proofs** ride in [`CHANNEL_PROOF_CONTEXT`] packets under the Link AEAD,
//! a domain tag ahead of the proved Envelope `sequence`
//! (`min_packet::CHANNEL_PROOF_TAG`: see it and that constant for why not
//! upstream's signed `PROOF`). Which frames are proved is the core's call:
//! [`min_channel::Channel::proves`].
//!
//! **What a proof means — the contract** (TASK-682). A Channel proof says
//! *the peer's Channel took the frame*: it is held in the peer's receive ring
//! or delivered from it. It does **not** say *delivered to the application*.
//! A frame that arrives ahead of a gap is held and proved at once, and is
//! released only when the gap closes; if the Link dies first, the frame dies
//! with the peer's Channel, proved and never delivered. So a consumer of the
//! Channel that needs delivery confirms it end to end itself, by a message
//! of its own; it never reads a Channel proof as a read receipt.
//!
//! **Retry exhaustion tears the Link down** (TASK-682, `TeardownLink`, as
//! `RNS/Channel.py:551-555`), not the core's opt-in `FailMessageKeepLink`.
//! Failing one frame and keeping the Link breaks an ordered Channel: the
//! peer waits for that sequence forever, and holds and proves every frame
//! after it without delivering any. Torn down, every frame then in flight
//! fails by its id (`ChannelEvent::DeliveryFailed`), the registry closes the
//! Link and its Channel, and [`ChannelTick::teardown`] carries the
//! `LINKCLOSE` that takes the peer's half too. A new Link starts both
//! Channels from sequence 0.
//!
//! **Timing.** The core's retry deadlines are checked on the node's Link
//! watchdog ([`LinkRegistry::channel_tick`]), every `WATCHDOG_MAX_SLEEP`.

use std::collections::HashMap;
use std::time::Instant;

use min_channel::{
    Channel, ChannelError, ChannelEvent, ChannelOutlet, MessageState, PacketId,
    RetryExhaustedAction,
};
use min_packet::{
    decode_channel_proof, encode_channel_proof, ChannelCodecError, DataPacket, Envelope,
    StreamDataMessage, CHANNEL_CONTEXT, CHANNEL_PROOF_CONTEXT, LINK_ID_LEN,
};
use thiserror::Error;

use super::state::{build_linkclose_packet, LinkRegistry, LinkSecurity};

/// Why a Channel send was refused.
#[derive(Debug, Error)]
pub enum LinkChannelError {
    /// No live Link with this id, or its side never opened a Channel.
    #[error("no open channel on this link")]
    NoChannel,
    /// The Link is not upgraded to the PQ hybrid (`LinkSecurity::Upgraded`):
    /// a Channel opens on no other Link.
    #[error("the link is not upgraded to the PQ hybrid")]
    NotUpgraded,
    /// The message does not encode (a `stream_id` above `STREAM_ID_MAX`).
    #[error("channel message: {0}")]
    Codec(#[from] ChannelCodecError),
    /// The Channel refused it: the window is full, or it exceeds the MDU.
    #[error("channel: {0}")]
    Channel(#[from] ChannelError),
}

/// A frame sent and not yet proved.
struct InFlight {
    sequence: u16,
    raw: Vec<u8>,
}

/// `LinkChannelOutlet` (`Channel.py:628`), sans-io: a frame the core sends
/// waits in `outbox` until the registry seals it under the Link key. A resend
/// is sealed afresh, so it carries a fresh nonce and passes the replay guard.
struct LinkOutlet {
    next_id: u64,
    outbox: Vec<Vec<u8>>,
    in_flight: HashMap<PacketId, InFlight>,
    rtt: f64,
    /// The plaintext one packet of this Link carries.
    mdu: usize,
    timed_out: bool,
    /// The frames in flight when the Channel gave the Link up, to fail by
    /// id: the core clears its ring without naming them.
    given_up: Vec<PacketId>,
}

impl ChannelOutlet for LinkOutlet {
    fn send(&mut self, raw: &[u8]) -> PacketId {
        let id = PacketId(self.next_id);
        self.next_id += 1;
        // The core framed `raw` itself, so the header parses.
        let sequence = Envelope::from_bytes(raw).map_or(0, |e| e.sequence);
        self.in_flight.insert(
            id,
            InFlight {
                sequence,
                raw: raw.to_vec(),
            },
        );
        self.outbox.push(raw.to_vec());
        id
    }

    fn resend(&mut self, packet: PacketId) {
        if let Some(frame) = self.in_flight.get(&packet) {
            self.outbox.push(frame.raw.clone());
        }
    }

    /// One Link packet's plaintext; the Channel reads it on every send.
    fn mdu(&self) -> usize {
        self.mdu
    }

    fn rtt(&self) -> f64 {
        self.rtt
    }

    fn is_usable(&self) -> bool {
        !self.timed_out
    }

    /// A proof removes the frame from here and from the core at once, so a
    /// frame still here is only sent.
    fn packet_state(&self, packet: PacketId) -> MessageState {
        if self.in_flight.contains_key(&packet) {
            MessageState::Sent
        } else {
            MessageState::New
        }
    }

    fn timed_out(&mut self) {
        self.timed_out = true;
        self.given_up = self.in_flight.drain().map(|(id, _)| id).collect();
        self.given_up.sort();
        self.outbox.clear();
    }
}

/// What one received frame gave.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ChannelReceived {
    /// Messages delivered in order by this frame: none while a gap is open,
    /// several when it closes one.
    pub messages: Vec<StreamDataMessage>,
    /// The sequence to prove back to the sender; `None` for a frame that is
    /// dropped (outside the window, undecodable).
    pub proof: Option<u16>,
}

/// The Channel of one Link.
pub struct LinkChannel {
    channel: Channel<LinkOutlet>,
}

impl LinkChannel {
    /// A Channel on a Link whose RTT is `rtt` seconds (`None`: not measured)
    /// and whose packet carries `mdu` bytes of plaintext. Retry exhaustion
    /// tears the Link down (`TeardownLink`, as `RNS/Channel.py`): see the
    /// module doc for why not the core's `FailMessageKeepLink`.
    pub fn new(rtt: Option<f64>, mdu: usize) -> Self {
        let mut channel = Channel::new(LinkOutlet {
            next_id: 0,
            outbox: Vec::new(),
            in_flight: HashMap::new(),
            rtt: rtt.unwrap_or(0.0),
            mdu,
            timed_out: false,
            given_up: Vec::new(),
        })
        // The core's default since TASK-722, named here anyway: this is the
        // only Link Channel, and its correctness must not hang on a default.
        .with_retry_policy(RetryExhaustedAction::TeardownLink);
        // Only a non-system type is ever refused (`SystemReserved`).
        let _ = channel.register_system_message_type::<StreamDataMessage>();
        Self { channel }
    }

    fn set_rtt(&mut self, rtt: Option<f64>) {
        self.channel.outlet_mut().rtt = rtt.unwrap_or(0.0);
    }

    /// Queue `message`; its frame waits in [`Self::take_outgoing`].
    pub fn send(
        &mut self,
        message: &StreamDataMessage,
        now: Instant,
    ) -> Result<PacketId, LinkChannelError> {
        message.to_bytes()?;
        Ok(self.channel.send(message, now)?)
    }

    /// Take a received frame: deliver what is in order, and say whether to
    /// prove it.
    pub fn receive(&mut self, raw: &[u8]) -> ChannelReceived {
        let sequence = Envelope::from_bytes(raw).ok().map(|e| e.sequence);
        let proves = sequence.is_some_and(|s| self.channel.proves(s));
        match self.channel.receive(raw) {
            Ok(delivered) => ChannelReceived {
                messages: delivered
                    .iter()
                    .filter_map(|m| m.as_any().downcast_ref::<StreamDataMessage>().cloned())
                    .collect(),
                proof: sequence.filter(|_| proves),
            },
            Err(e) => {
                tracing::debug!(error = %e, "channel frame dropped, not proved");
                ChannelReceived::default()
            }
        }
    }

    /// The peer proved `sequence`: the frame is delivered and leaves the
    /// window. `None` for a proof of nothing in flight (a repeat, or a frame
    /// already failed).
    pub fn on_proof(&mut self, sequence: u16) -> Option<PacketId> {
        let outlet = self.channel.outlet_mut();
        let id = outlet
            .in_flight
            .iter()
            .find(|(_, frame)| frame.sequence == sequence)
            .map(|(id, _)| *id)?;
        outlet.in_flight.remove(&id);
        self.channel.on_delivered(id);
        Some(id)
    }

    /// The core's watchdog: resends queue in [`Self::take_outgoing`]. When
    /// it gives the Link up (`LinkTimedOut`), every frame then in flight
    /// follows as `DeliveryFailed(id)`.
    pub fn tick(&mut self, now: Instant) -> Vec<ChannelEvent> {
        let mut events = self.channel.tick(now);
        for event in &events {
            if let ChannelEvent::DeliveryFailed(id) = event {
                self.channel.outlet_mut().in_flight.remove(id);
            }
        }
        let given_up = std::mem::take(&mut self.channel.outlet_mut().given_up);
        events.extend(given_up.into_iter().map(ChannelEvent::DeliveryFailed));
        events
    }

    /// Frames waiting to be sealed and sent, sends and resends alike.
    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.channel.outlet_mut().outbox)
    }

    /// Whether the window has room for another message.
    pub fn is_ready_to_send(&self) -> bool {
        self.channel.is_ready_to_send()
    }

    /// Frames sent and not yet proved or failed.
    pub fn in_flight(&self) -> usize {
        self.channel.outlet().in_flight.len()
    }
}

/// What the watchdog tick of one Link's Channel gave.
#[derive(Debug)]
pub struct ChannelTick {
    /// The Link.
    pub link_id: [u8; LINK_ID_LEN],
    /// The core's events: resends, and messages given up on.
    pub events: Vec<ChannelEvent>,
    /// The resends, sealed, to send.
    pub packets: Vec<DataPacket>,
    /// The Channel gave up and the Link is torn down: its `LINKCLOSE`,
    /// sealed, to send. The session and its Channel are gone already.
    pub teardown: Option<DataPacket>,
}

impl LinkRegistry {
    /// Open the Channel of a live Link (`Link.get_channel`); an open one is
    /// kept. Refused on a Link not upgraded to the PQ hybrid.
    pub fn open_channel(&mut self, link_id: &[u8; LINK_ID_LEN]) -> Result<(), LinkChannelError> {
        let s = self.get(link_id).ok_or(LinkChannelError::NoChannel)?;
        if !matches!(s.pq.security, LinkSecurity::Upgraded(_)) {
            return Err(LinkChannelError::NotUpgraded);
        }
        let (rtt, mdu) = (s.rtt, min_packet::link_mdu_for(s.mtu as usize));
        self.channels
            .entry(*link_id)
            .or_insert_with(|| LinkChannel::new(rtt, mdu));
        Ok(())
    }

    /// Whether the Link has an open Channel.
    pub fn has_channel(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.channels.contains_key(link_id)
    }

    /// The open Channel of a Link, to read its state.
    pub fn channel(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<&LinkChannel> {
        self.channels.get(link_id)
    }

    /// Send `message` on the Link's Channel: its id, to match the proof or the
    /// failure, and the packet to put on the wire.
    pub fn channel_send(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        message: &StreamDataMessage,
        now: Instant,
    ) -> Result<(PacketId, Vec<DataPacket>), LinkChannelError> {
        let rtt = self.get(link_id).ok_or(LinkChannelError::NoChannel)?.rtt;
        let channel = self
            .channels
            .get_mut(link_id)
            .ok_or(LinkChannelError::NoChannel)?;
        channel.set_rtt(rtt);
        let id = channel.send(message, now)?;
        let frames = channel.take_outgoing();
        Ok((id, self.seal_frames(link_id, frames)))
    }

    /// A [`CHANNEL_CONTEXT`] frame opened on the Link. `None`: its side has
    /// no Channel.
    pub(crate) fn channel_receive(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        raw: &[u8],
    ) -> Option<ChannelReceived> {
        Some(self.channels.get_mut(link_id)?.receive(raw))
    }

    /// A [`CHANNEL_PROOF_CONTEXT`] body opened on the Link: the proved
    /// message, if one was in flight.
    pub(crate) fn channel_proved(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        body: &[u8],
    ) -> Result<Option<PacketId>, ChannelCodecError> {
        let sequence = decode_channel_proof(body)?;
        Ok(self
            .channels
            .get_mut(link_id)
            .and_then(|c| c.on_proof(sequence)))
    }

    /// The proof of frame `sequence`, sealed for the peer.
    pub fn channel_proof_packet(
        &self,
        link_id: &[u8; LINK_ID_LEN],
        sequence: u16,
    ) -> Option<DataPacket> {
        let s = self.get(link_id)?;
        let cipher = min_crypto::seal_link(
            &s.derived_key,
            link_id,
            s.role.tx_dir(),
            CHANNEL_PROOF_CONTEXT,
            0,
            &encode_channel_proof(sequence),
        );
        Some(DataPacket::new_for_link(
            *link_id,
            cipher,
            CHANNEL_PROOF_CONTEXT,
        ))
    }

    /// Run every open Channel's retry watchdog. Only Channels with something
    /// to report are listed. A Channel that gives its Link up closes it here,
    /// and its tick carries the `LINKCLOSE`.
    pub fn channel_tick(&mut self, now: Instant) -> Vec<ChannelTick> {
        let ids: Vec<[u8; LINK_ID_LEN]> = self.channels.keys().copied().collect();
        let mut ticks = Vec::new();
        for link_id in ids {
            let rtt = self.get(&link_id).and_then(|s| s.rtt);
            let Some(channel) = self.channels.get_mut(&link_id) else {
                continue;
            };
            channel.set_rtt(rtt);
            let events = channel.tick(now);
            let frames = channel.take_outgoing();
            if events.is_empty() && frames.is_empty() {
                continue;
            }
            let packets = self.seal_frames(&link_id, frames);
            let teardown = if events.contains(&ChannelEvent::LinkTimedOut) {
                self.close(&link_id)
                    .map(|s| build_linkclose_packet(link_id, &s.derived_key, s.role.tx_dir()))
            } else {
                None
            };
            ticks.push(ChannelTick {
                link_id,
                events,
                packets,
                teardown,
            });
        }
        ticks
    }

    /// Seal Channel frames under the Link's key, in our direction.
    fn seal_frames(&self, link_id: &[u8; LINK_ID_LEN], frames: Vec<Vec<u8>>) -> Vec<DataPacket> {
        let Some(s) = self.get(link_id) else {
            return Vec::new();
        };
        frames
            .iter()
            .map(|raw| {
                let cipher = min_crypto::seal_link(
                    &s.derived_key,
                    link_id,
                    s.role.tx_dir(),
                    CHANNEL_CONTEXT,
                    0,
                    raw,
                );
                DataPacket::new_for_link(*link_id, cipher, CHANNEL_CONTEXT)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
