#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `PKT-F13-channel-unwired` — the instrument for the record's claim.
//!
//! The record says: "there is no receiving arm for `CHANNEL_CONTEXT` in `min-node` ⇒
//! the packet **would fall through** to the catch-all". The subjunctive here is not
//! accidental: on the branch there stood a single `tracing::debug!`, i.e. no run
//! could either confirm or refute the claim. The barrier requires
//! naming the instrument — here it is.
//!
//! The arm does NOT wire `min-channel` and does not pretend that it did.
//! Wiring is separate work with its own consumer: without it the
//! receiving arm would route packets into a `Channel` that nobody
//! reads, which is exactly the speculative code the project rules forbid. Here the
//! subjunctive is removed and a number is set down.
//!
//! Both outcomes were read BEFORE the run:
//! · the packet reaches the catch-all ⇒ the record's claim is correct and now
//!   observable, and the line waits for its consumer;
//! · the packet does NOT reach it ⇒ something stops it earlier, and the record must be
//!   rewritten, because it points at the wrong mechanism.

use min_node::config::PropagationConfig;
use min_node::events::LinkRole;
use min_node::handlers::handle_incoming_link_data;
use min_node::link_state::{LinkRegistry, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::channel::CHANNEL_CONTEXT;
use min_packet::DataPacket;
use min_store::Store;
use std::time::Instant;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

fn gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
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
    }
}

fn link_packet(context: u8, plain: &[u8]) -> DataPacket {
    let encrypted = min_crypto::seal_link(&KEY, &LINK_ID, LinkRole::Responder.rx_dir(), 0, plain);
    DataPacket::new_for_link(LINK_ID, encrypted, context)
}

/// A Channel packet over a LIVE Link reaches the catch-all and is now counted.
///
/// A live Link is half of the claim, without which the arm would measure "no
/// session", not "no arm": `no_live_link` is checked separately.
#[test]
fn a_channel_packet_on_a_live_link_reaches_the_catch_all() {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    let pkt = link_packet(CHANNEL_CONTEXT, b"channel envelope bytes");
    let out = handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &gate(),
    );

    println!(
        "MEASURE CHANNEL_CONTEXT=0x{CHANNEL_CONTEXT:02x} по живому Link'у ⇒ \
         unknown_context={:?} no_live_link={}",
        out.unknown_context, out.no_live_link
    );
    assert!(
        !out.no_live_link,
        "proof of execution: the Link is alive — otherwise the arm would measure the absence \
         of a session, not the absence of an arm"
    );
    assert_eq!(
        out.unknown_context,
        Some(CHANNEL_CONTEXT),
        "assertion of the record: the packet falls through to the catch-all"
    );
}

/// Positive control of the instrument: a known context does NOT fall into the catch-all.
///
/// Without it, `Some(_)` would read as "everything falls in here", and the number
/// would say nothing about `min-channel`.
#[test]
fn a_known_context_does_not_reach_the_catch_all() {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    let pkt = link_packet(min_packet::CONTEXT_KEEPALIVE, &[0xFF]);
    let out = handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &gate(),
    );
    println!(
        "MEASURE контроль: CONTEXT_KEEPALIVE ⇒ unknown_context={:?}",
        out.unknown_context
    );
    assert_eq!(
        out.unknown_context, None,
        "a known context must be handled by its own arm"
    );
}
