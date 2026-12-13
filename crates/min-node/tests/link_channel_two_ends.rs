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

use min_channel::{ChannelError, ChannelEvent, PacketId, MAX_TRIES, PACKET_TIMEOUT_MAX};
use min_node::config::PropagationConfig;
use min_node::events::LinkRole;
use min_node::handlers::{handle_incoming_link_data, LinkDataOutcome};
use min_node::link::channel::LinkChannelError;
use min_node::link::state::{
    LinkPq, LinkRegistry, LinkSecurity, LinkSession, LinkState, LinkTargetKind, UpgradeStage,
};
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

/// A live Link session in `security`, negotiated at `mtu`.
fn session(role: LinkRole, now: Instant, security: LinkSecurity, mtu: u32) -> LinkSession {
    LinkSession {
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
        pq: LinkPq {
            security,
            ..Default::default()
        },
        mtu,
    }
}

/// The state a finished PQ upgrade leaves: the peer proved by both
/// signatures.
fn upgraded() -> LinkSecurity {
    LinkSecurity::Upgraded(Box::new(min_ratchet::link_upgrade::VerifiedPeer {
        address: [0x5E; min_identity::ADDRESS_LEN],
        identity: min_identity::PrivateIdentity::generate().public(),
    }))
}

impl End {
    fn new(role: LinkRole, now: Instant) -> Self {
        Self::at_mtu(role, now, min_packet::RNS_MTU)
    }

    /// An End on an upgraded Link negotiated at `mtu`, its Channel open.
    fn at_mtu(role: LinkRole, now: Instant, mtu: u32) -> Self {
        let mut registry = LinkRegistry::new();
        let _ = registry.insert(session(role, now, upgraded(), mtu));
        registry
            .open_channel(&LINK_ID)
            .expect("scene: the Link is live and upgraded");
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

/// TASK-682 AC#1. The mesh case: the path dies with frames in the window,
/// the first already delivered and proved. Nothing reaches the receiver any
/// more; the Link's own watchdog has not noticed (it waits `STALE_TIME`).
///
/// Failing only the exhausted frame and keeping the Link (the core's
/// `FailMessageKeepLink`) breaks an ordered Channel: the receiver waits for
/// that sequence forever, and holds and proves what follows without
/// delivering it (measured on the old policy: `delivered=0 proof=Some(2)`).
/// So, as `RNS/Channel.py`, the Channel tears its Link down: every unproved
/// frame fails by its id, the Link and its Channel are gone at this end, and
/// the `LINKCLOSE` takes the peer's half too.
#[test]
fn channel_retry_exhaustion_tears_the_link_down() {
    let start = Instant::now();
    let mut a = End::new(LinkRole::Initiator, start);
    let mut b = End::new(LinkRole::Responder, start);

    let (first, p1) = a.send(b"before the drop", start);
    let at_b = b.take(&single(p1));
    assert_eq!(a.take(&b.proof_of(&at_b)).channel_proved, Some(first));
    // The proof widened the window to three: two more go out and are lost.
    let (second, _lost) = a.send(b"lost with the path", start);
    let (third, _lost_too) = a.send(b"lost behind it", start);

    // From here on nothing crosses. Each tick is past the retry ceiling, so
    // every tick expires the deadline of every frame left.
    let mut retried = 0;
    let mut failed = Vec::new();
    let mut timed_out = 0;
    let mut teardown = None;
    for k in 1..=MAX_TRIES {
        let at = start + PACKET_TIMEOUT_MAX * k + Duration::from_secs(1);
        for tick in a.registry.channel_tick(at) {
            for event in tick.events {
                match event {
                    ChannelEvent::Retried(_) => retried += 1,
                    ChannelEvent::DeliveryFailed(id) => failed.push(id),
                    ChannelEvent::LinkTimedOut => timed_out += 1,
                }
            }
            if tick.teardown.is_some() {
                teardown = tick.teardown;
            }
        }
    }
    println!(
        "MEASURE retry exhaustion: retried={retried} timed_out={timed_out} failed={failed:?} \
         teardown={} link_left={} channel_left={}",
        teardown.is_some(),
        a.registry.get(&LINK_ID).is_some(),
        a.registry.has_channel(&LINK_ID),
    );
    assert_eq!(timed_out, 1, "the Channel gave the Link up, once");
    failed.sort();
    assert_eq!(failed, vec![second, third], "every unproved frame, by id");
    assert!(a.registry.get(&LINK_ID).is_none(), "the Link is torn down");
    assert!(!a.registry.has_channel(&LINK_ID), "and its Channel with it");
    assert!(matches!(
        a.registry.channel_send(&LINK_ID, &message(b"late"), start),
        Err(LinkChannelError::NoChannel)
    ));

    // The peer's half goes too: it held nothing for a Link that is gone.
    let closing = teardown.expect("the LINKCLOSE to send");
    assert_eq!(b.take(&closing).closed_link_id, Some(LINK_ID));
    assert!(
        !b.registry.has_channel(&LINK_ID),
        "the peer's Channel is gone"
    );
}

/// TASK-682 AC#2. A Channel opens only on a Link upgraded to the PQ hybrid:
/// a Link still on its classical X25519 handshake (`Classical`), or in the
/// upgrade's quarantine (`Upgrading`), is refused by name. The `Upgraded`
/// arm is the control: the refusal is the security's doing, not "no Link".
#[test]
fn a_channel_does_not_open_on_a_classic_link() {
    let now = Instant::now();
    for (security, opens) in [
        (LinkSecurity::Classical, false),
        (LinkSecurity::Upgrading(UpgradeStage::AwaitAck), false),
        (upgraded(), true),
    ] {
        let name = format!("{security:?}");
        let mut registry = LinkRegistry::new();
        let _ = registry.insert(session(
            LinkRole::Initiator,
            now,
            security,
            min_packet::RNS_MTU,
        ));
        let outcome = registry.open_channel(&LINK_ID);
        println!("MEASURE open_channel on {name:.24} ⇒ {outcome:?}");
        if opens {
            assert!(outcome.is_ok(), "{name}: {outcome:?}");
            assert!(registry.has_channel(&LINK_ID));
        } else {
            assert!(
                matches!(outcome, Err(LinkChannelError::NotUpgraded)),
                "{name}: {outcome:?}"
            );
            assert!(!registry.has_channel(&LINK_ID), "{name}: nothing opened");
        }
    }
}

/// TASK-682 AC#3. After TASK-354 a Link carries the MTU it was negotiated
/// at, and its Channel frames take that Link's MDU, not the Reticulum floor
/// `LINK_MDU`. A message too big for the floor crosses a wide Link whole; the
/// same message on a floor Link is refused by size, so the wide arm is the
/// MDU's doing.
#[test]
fn channel_frames_use_the_link_mdu() {
    const WIDE: u32 = 1024;
    let now = Instant::now();
    let wide_mdu = min_packet::link_mdu_for(WIDE as usize);
    // The largest message the wide Link's Channel takes: its frame fills the
    // Link MDU exactly.
    let overhead = min_packet::Envelope {
        msgtype: min_packet::SMT_STREAM_DATA,
        sequence: 0,
        data: message(b"").to_bytes().unwrap(),
    }
    .to_bytes()
    .len();
    let big = vec![0xB1; wide_mdu - overhead];
    assert!(big.len() > min_packet::LINK_MDU, "scene: beyond the floor");

    let mut narrow = End::new(LinkRole::Initiator, now);
    let refused = narrow.registry.channel_send(&LINK_ID, &message(&big), now);
    println!(
        "MEASURE {} B on a floor Link (LINK_MDU={}) ⇒ {:?}",
        big.len(),
        min_packet::LINK_MDU,
        refused.as_ref().err()
    );
    assert!(
        matches!(
            refused,
            Err(LinkChannelError::Channel(ChannelError::TooBig { .. }))
        ),
        "control: the floor Link refuses it by size"
    );

    let mut a = End::at_mtu(LinkRole::Initiator, now, WIDE);
    let mut b = End::at_mtu(LinkRole::Responder, now, WIDE);
    let (id, pkts) = a.send(&big, now);
    let pkt = single(pkts);
    println!(
        "MEASURE {} B on a {WIDE} B Link (MDU={wide_mdu}) ⇒ wire={} B",
        big.len(),
        pkt.to_bytes().len()
    );
    assert!(
        pkt.to_bytes().len() <= WIDE as usize,
        "within the Link's MTU"
    );
    let at_b = b.take(&pkt);
    assert_eq!(
        at_b.channel_messages,
        vec![message(&big)],
        "delivered whole"
    );
    assert_eq!(a.take(&b.proof_of(&at_b)).channel_proved, Some(id));
    // One byte more does not fit even the wide Link.
    let over = vec![0xB1; big.len() + 1];
    assert!(matches!(
        a.registry.channel_send(&LINK_ID, &message(&over), now),
        Err(LinkChannelError::Channel(ChannelError::TooBig { .. }))
    ));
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
