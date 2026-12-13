#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `PKT-F13-channel-unwired` (TASK-22) — the instrument for the record's claim,
//! turned from "the packet falls through" into "the packet reaches the
//! Link's Channel".
//!
//! Until the wiring this file measured the fall-through: a `CHANNEL_CONTEXT`
//! packet on a live Link landed in the catch-all (`unknown_context =
//! Some(0x0E)`). The arm now exists, so the same scene asserts the opposite,
//! and the catch-all keeps a control of its own (an unknown context still
//! reaches it), so a green run cannot mean "every packet is swallowed".
//!
//! The file name is the old one on purpose: renaming is not decided here.

use min_node::config::PropagationConfig;
use min_node::events::LinkRole;
use min_node::handlers::{handle_incoming_link_data, LinkDataOutcome};
use min_node::link::state::{LinkRegistry, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::channel::{Envelope, StreamDataMessage, CHANNEL_CONTEXT, SMT_STREAM_DATA};
use min_packet::DataPacket;
use min_store::Store;
use std::time::Instant;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];
/// RNS `Packet.COMMAND` — a context no arm of Min decodes: the catch-all's control.
const UNHANDLED_CONTEXT: u8 = 0x0C;

fn gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
        established_hops: None,
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

fn link_packet(context: u8, plain: &[u8]) -> DataPacket {
    let encrypted = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.rx_dir(),
        context,
        0,
        plain,
    );
    DataPacket::new_for_link(LINK_ID, encrypted, context)
}

fn stream_message() -> StreamDataMessage {
    StreamDataMessage {
        stream_id: 1,
        eof: false,
        compressed: false,
        data: b"channel bytes".to_vec(),
    }
}

/// Envelope `sequence` carrying [`stream_message`], as a sending Channel frames it.
fn channel_frame(sequence: u16) -> Vec<u8> {
    Envelope {
        msgtype: SMT_STREAM_DATA,
        sequence,
        data: stream_message().to_bytes().unwrap(),
    }
    .to_bytes()
}

fn deliver(reg: &mut LinkRegistry, pkt: &DataPacket) -> LinkDataOutcome {
    let store = Store::open_in_memory().unwrap();
    let mut tracker = NonceTracker::new();
    handle_incoming_link_data(
        min_node::Clock::real(),
        pkt,
        reg,
        Some(&store),
        &mut tracker,
        1000,
        &gate(),
    )
}

/// A Channel packet over a live Link with an open Channel reaches that
/// Channel: the message is delivered in order and the frame is proved.
///
/// A live Link is half of the claim: without it the arm would measure "no
/// session", not "the Channel", so `no_live_link` is checked separately.
#[test]
fn a_channel_packet_reaches_the_link_channel() {
    let mut reg = LinkRegistry::new();
    let mut live = session();
    // TASK-682: a Channel opens only on a Link upgraded to the PQ hybrid.
    live.pq.security = min_node::link::state::LinkSecurity::Upgraded(Box::new(
        min_ratchet::link_upgrade::VerifiedPeer {
            address: [0x5E; min_identity::ADDRESS_LEN],
            identity: min_identity::PrivateIdentity::generate().public(),
        },
    ));
    let _ = reg.insert(live);
    reg.open_channel(&LINK_ID)
        .expect("scene: the Link is live and upgraded");

    let out = deliver(&mut reg, &link_packet(CHANNEL_CONTEXT, &channel_frame(0)));

    println!(
        "MEASURE CHANNEL_CONTEXT=0x{CHANNEL_CONTEXT:02x} on a live Link ⇒ \
         unknown_context={:?} messages={} proof={:?} no_live_link={}",
        out.unknown_context,
        out.channel_messages.len(),
        out.channel_proof,
        out.no_live_link
    );
    assert!(!out.no_live_link, "proof of execution: the Link is alive");
    assert_eq!(out.unknown_context, None, "the packet has an arm now");
    assert_eq!(
        out.channel_messages,
        vec![stream_message()],
        "the Channel delivered the message"
    );
    assert_eq!(
        out.channel_proof,
        Some(0),
        "the frame is proved by its sequence"
    );
}

/// A Channel packet on a Link whose Channel nobody opened is dropped, counted,
/// and NOT proved: a proof would tell the sender "delivered" while no reader
/// exists (`Link.py:1165-1167` drops it the same way).
#[test]
fn a_channel_packet_without_an_open_channel_is_not_proved() {
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());

    let out = deliver(&mut reg, &link_packet(CHANNEL_CONTEXT, &channel_frame(0)));

    assert!(!out.no_live_link, "proof of execution: the Link is alive");
    assert!(out.channel_not_open, "the drop is counted");
    assert_eq!(
        out.unknown_context, None,
        "the arm is the Channel's, not the catch-all"
    );
    assert_eq!(out.channel_proof, None);
    assert!(out.channel_messages.is_empty());
}

/// Control of the catch-all: a context nobody decodes still reaches it, so
/// `unknown_context = None` above is the Channel arm's doing.
#[test]
fn an_unhandled_context_still_reaches_the_catch_all() {
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());

    let out = deliver(&mut reg, &link_packet(UNHANDLED_CONTEXT, b"bytes"));
    assert_eq!(out.unknown_context, Some(UNHANDLED_CONTEXT));
}

/// Positive control of the instrument: a known context does NOT fall into the catch-all.
#[test]
fn a_known_context_does_not_reach_the_catch_all() {
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());

    let out = deliver(
        &mut reg,
        &link_packet(min_packet::CONTEXT_KEEPALIVE, &[0xFF]),
    );
    println!(
        "MEASURE control: CONTEXT_KEEPALIVE ⇒ unknown_context={:?}",
        out.unknown_context
    );
    assert_eq!(
        out.unknown_context, None,
        "a known context must be handled by its own arm"
    );
}
