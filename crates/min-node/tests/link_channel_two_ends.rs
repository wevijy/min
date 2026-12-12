#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! TASK-22: a Link's Channel between its two ends.
//!
//! Each end is the node's own Link registry and its own receive handler
//! (`handle_incoming_link_data`); the wire between them is a function that
//! hands sealed packets across, or, when the Link drops, does not. Every
//! packet is sealed and opened under the Link AEAD exactly as on the air,
//! replay guard included.

use std::time::{Duration, Instant};

use min_channel::{ChannelEvent, PacketId, MAX_TRIES, PACKET_TIMEOUT_MAX};
use min_node::config::PropagationConfig;
use min_node::events::LinkRole;
use min_node::handlers::{handle_incoming_link_data, LinkDataOutcome};
use min_node::link::channel::LinkChannelError;
use min_node::link::state::{LinkRegistry, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, StreamDataMessage};
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x22; 16];
const KEY: [u8; 64] = [0x5A; 64];

/// One end of the Link: its registry and its replay guard.
struct End {
    registry: LinkRegistry,
    nonces: NonceTracker,
}

impl End {
    fn new(role: LinkRole, now: Instant) -> Self {
        let mut registry = LinkRegistry::new();
        let _ = registry.insert(LinkSession {
            established_hops: None,
            link_id: LINK_ID,
            derived_key: Zeroizing::new(KEY),
            role,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: now,
            last_inbound: now,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: Some(0.05),
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
            mtu: min_packet::RNS_MTU,
        });
        assert!(registry.open_channel(&LINK_ID), "scene: the Link is live");
        Self {
            registry,
            nonces: NonceTracker::new(),
        }
    }

    fn take(&mut self, pkt: &DataPacket) -> LinkDataOutcome {
        let gate = PropagationGate::from_config(&PropagationConfig::default());
        handle_incoming_link_data(
            min_node::Clock::real(),
            pkt,
            &mut self.registry,
            None,
            &mut self.nonces,
            1000,
            &gate,
        )
    }

    fn send(&mut self, data: &[u8], now: Instant) -> (PacketId, Vec<DataPacket>) {
        self.registry
            .channel_send(&LINK_ID, &message(data), now)
            .unwrap()
    }

    /// The proof the receive handler asked for, sealed for the peer.
    fn proof_of(&self, outcome: &LinkDataOutcome) -> DataPacket {
        let sequence = outcome.channel_proof.expect("the frame is proved");
        self.registry
            .channel_proof_packet(&LINK_ID, sequence)
            .unwrap()
    }
}

fn message(data: &[u8]) -> StreamDataMessage {
    StreamDataMessage {
        stream_id: 3,
        eof: false,
        compressed: false,
        data: data.to_vec(),
    }
}

fn single(packets: Vec<DataPacket>) -> DataPacket {
    assert_eq!(packets.len(), 1, "one frame, one packet");
    packets.into_iter().next().unwrap()
}

/// A message crosses the Link, its proof comes back, and the proof is what
/// moves the sender's window.
#[test]
fn a_channel_message_crosses_the_link_and_is_proved() {
    let now = Instant::now();
    let mut a = End::new(LinkRole::Initiator, now);
    let mut b = End::new(LinkRole::Responder, now);

    // The starting window is two: two in flight, the third waits for a proof.
    let (first, p1) = a.send(b"one", now);
    let (_, p2) = a.send(b"two", now);
    assert!(matches!(
        a.registry.channel_send(&LINK_ID, &message(b"three"), now),
        Err(LinkChannelError::Channel(_))
    ));

    let at_b = b.take(&single(p1));
    assert_eq!(at_b.channel_messages, vec![message(b"one")], "delivered");
    let at_a = a.take(&b.proof_of(&at_b));
    assert_eq!(
        at_a.channel_proved,
        Some(first),
        "the proof names the message"
    );
    let (_, p3) = a
        .registry
        .channel_send(&LINK_ID, &message(b"three"), now)
        .expect("the proof reopened the window");

    // The third overtakes the second on the air: held, then released in order.
    let early = b.take(&single(p3));
    assert!(early.channel_messages.is_empty(), "held behind the gap");
    let late = b.take(&single(p2));
    assert_eq!(
        late.channel_messages,
        vec![message(b"two"), message(b"three")],
        "in order"
    );
}

/// The proof is lost on the way back; the sender's resend reaches a receiver
/// that already delivered the message. It is proved again and not delivered
/// twice — without the second proof the sender would retry a delivered
/// message into a false failure.
#[test]
fn a_lost_proof_is_healed_by_the_resend() {
    let now = Instant::now();
    let mut a = End::new(LinkRole::Initiator, now);
    let mut b = End::new(LinkRole::Responder, now);

    let (id, pkts) = a.send(b"once", now);
    let original = single(pkts);
    let at_b = b.take(&original);
    assert_eq!(at_b.channel_messages.len(), 1);
    // The proof is dropped on the air.

    let ticks = a.registry.channel_tick(now + PACKET_TIMEOUT_MAX);
    assert_eq!(ticks.len(), 1, "the resend is due");
    let resend = single(ticks.into_iter().next().unwrap().packets);
    assert_ne!(
        resend.to_bytes(),
        original.to_bytes(),
        "sealed afresh: a byte copy would be dropped as a replay"
    );
    let again = b.take(&resend);
    assert!(again.channel_messages.is_empty(), "not delivered twice");
    assert_eq!(a.take(&b.proof_of(&again)).channel_proved, Some(id));
}

/// The mesh case: the path dies with two messages in the window, the first
/// already delivered and proved. Nothing reaches the receiver any more; the
/// Link's own watchdog has not noticed (it waits `STALE_TIME`). The Channel
/// gives the unproved message up after `MAX_TRIES` sends, says so by its id,
/// and frees the window. No message goes silently missing.
#[test]
fn the_link_drops_mid_window_and_the_unproved_message_fails_by_name() {
    let start = Instant::now();
    let mut a = End::new(LinkRole::Initiator, start);
    let mut b = End::new(LinkRole::Responder, start);

    let (first, p1) = a.send(b"before the drop", start);
    let (second, _lost) = a.send(b"lost with the path", start);
    let at_b = b.take(&single(p1));
    assert_eq!(a.take(&b.proof_of(&at_b)).channel_proved, Some(first));

    // From here on nothing crosses. Each tick is past the retry ceiling, so
    // every tick expires the deadline of the one frame left.
    let mut retried = 0;
    let mut failed = Vec::new();
    let mut resends = 0;
    for k in 1..=MAX_TRIES {
        let at = start + PACKET_TIMEOUT_MAX * k + Duration::from_secs(1);
        for tick in a.registry.channel_tick(at) {
            resends += tick.packets.len();
            for event in tick.events {
                match event {
                    ChannelEvent::Retried(id) => {
                        assert_eq!(id, second);
                        retried += 1;
                    }
                    ChannelEvent::DeliveryFailed(id) => failed.push(id),
                    ChannelEvent::LinkTimedOut => panic!("the policy keeps the Link"),
                }
            }
        }
    }
    println!(
        "MEASURE drop mid-window: retried={retried} resends={resends} failed={failed:?} \
         (second={second:?})"
    );
    assert_eq!(
        retried,
        MAX_TRIES - 1,
        "a resend for every try but the first"
    );
    assert_eq!(resends as u32, retried, "every retry went to the wire");
    assert_eq!(failed, vec![second], "only the unproved message, by its id");
    let channel = a.registry.channel(&LINK_ID).unwrap();
    assert_eq!(channel.in_flight(), 0, "nothing left hanging");
    assert!(channel.is_ready_to_send(), "the window is free again");

    // The path comes back. The receiver never saw the failed message, and the
    // Channel delivers only in order: what follows waits behind that gap.
    // Measured here, not endorsed — see the task file (TASK-22).
    let (_, p3) = a.send(b"after the heal", start);
    let at_b = b.take(&single(p3));
    println!(
        "MEASURE after the heal: delivered={} proof={:?}",
        at_b.channel_messages.len(),
        at_b.channel_proof
    );
    assert!(
        at_b.channel_messages.is_empty(),
        "the stream waits behind the given-up message"
    );
    assert_eq!(
        at_b.channel_proof,
        Some(2),
        "and the held frame is proved: its sender reads it as delivered"
    );
}

/// The context byte travels in clear and is not in the Link AAD, so an
/// on-path attacker can relabel any genuine packet of the peer as a Channel
/// proof. The peer's upload verdict (`PROPAGATION_VERDICT_CONTEXT`) has a
/// 2-byte body; relabelled, it must not ack the frame its bytes spell as a
/// sequence — that frame was never received, and a false ack ends its resends.
#[test]
fn a_relabelled_two_byte_packet_does_not_ack_a_channel_frame() {
    let now = Instant::now();
    let mut a = End::new(LinkRole::Initiator, now);
    let mut b = End::new(LinkRole::Responder, now);
    let verdict = min_node::propagation::UploadVerdict::Accepted;
    let spelled = u16::from_be_bytes(min_node::propagation::encode_upload_verdict(verdict));

    // Bring the sender's next sequence to the one the verdict's body spells.
    for _ in 0..spelled {
        let (_, pkts) = a.send(b"filler", now);
        let at_b = b.take(&single(pkts));
        assert!(a.take(&b.proof_of(&at_b)).channel_proved.is_some(), "scene");
    }
    let (target, _never_arrives) = a.send(b"target", now);

    let genuine = min_node::propagation::build_upload_verdict_packet(
        LINK_ID,
        &KEY,
        LinkRole::Responder.tx_dir(),
        verdict,
    );
    let relabelled = DataPacket::new_for_link(
        LINK_ID,
        genuine.encrypted_token.clone(),
        min_packet::CHANNEL_PROOF_CONTEXT,
    );
    let at_a = a.take(&relabelled);
    println!(
        "MEASURE relabelled verdict (sequence 0x{spelled:04x}) ⇒ channel_proved={:?}, \
         target={target:?}",
        at_a.channel_proved
    );
    assert_eq!(at_a.channel_proved, None, "a forged ack acked {target:?}");
    assert_eq!(
        a.registry.channel(&LINK_ID).unwrap().in_flight(),
        1,
        "the target stays in flight, so it is resent"
    );
}

/// A Link that closes takes its Channel along: nothing outlives the session,
/// and a send names the reason.
#[test]
fn a_closed_link_takes_its_channel_with_it() {
    let now = Instant::now();
    let mut a = End::new(LinkRole::Initiator, now);
    let mut b = End::new(LinkRole::Responder, now);
    let (_, _in_flight) = a.send(b"in flight", now);

    let closing =
        min_node::link::state::build_linkclose_packet(LINK_ID, &KEY, LinkRole::Initiator.tx_dir());
    assert_eq!(b.take(&closing).closed_link_id, Some(LINK_ID), "scene");
    assert!(!b.registry.has_channel(&LINK_ID), "LINKCLOSE took it");

    assert!(a.registry.close(&LINK_ID).is_some(), "scene");
    assert!(!a.registry.has_channel(&LINK_ID), "close took it");
    assert!(matches!(
        a.registry.channel_send(&LINK_ID, &message(b"late"), now),
        Err(LinkChannelError::NoChannel)
    ));
    assert!(
        a.registry.channel_tick(now + PACKET_TIMEOUT_MAX).is_empty(),
        "no resend for a Link that is gone"
    );
}
