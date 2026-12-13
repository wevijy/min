// SPDX-License-Identifier: Apache-2.0
//! TASK-22: the node loop's two lines of Channel wiring — the proof of a
//! received frame leaves through the transport, and the watchdog puts the
//! Channel's resends on the wire. The Channel logic itself is measured in
//! `link::channel` and `tests/link_channel_two_ends.rs`; here only that the
//! loop carries it.

use super::tests::queue_rebuild_refuses_multi_file::minimal_state;
use super::*;
use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_packet::{DataTarget, StreamDataMessage, CHANNEL_CONTEXT, CHANNEL_PROOF_CONTEXT};
use min_ratchet::prekey_rotation::OfflinePrekeyStore;
use std::sync::Mutex;
use std::time::Instant;

const LINK_ID: [u8; 16] = [0x3C; 16];
const KEY: [u8; 64] = [0x91; 64];

/// What the loop handed its transport: `send_to` and `broadcast` apart.
#[derive(Default)]
struct Capture {
    sent_to: Mutex<Vec<(TransportAddr, Vec<u8>)>>,
    broadcast: Mutex<Vec<Vec<u8>>>,
}

impl Transport for Capture {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcast.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
        self.broadcast.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.sent_to.lock().unwrap().push((addr, bytes));
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

fn state_with_channel(role: LinkRole) -> (NodeLoopState, PrivateIdentity, Destination) {
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut state = minimal_state(dest.hash);
    let now = Instant::now();
    let _ = state.link_registry.insert(LinkSession {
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
        // TASK-682: a Channel opens only on a Link upgraded to the PQ hybrid.
        pq: crate::link::state::LinkPq {
            security: crate::link::state::LinkSecurity::Upgraded(Box::new(
                min_ratchet::link_upgrade::VerifiedPeer {
                    address: [0x5E; min_identity::ADDRESS_LEN],
                    identity: PrivateIdentity::generate().public(),
                },
            )),
            ..Default::default()
        },
        mtu: min_packet::RNS_MTU,
    });
    state
        .link_registry
        .open_channel(&LINK_ID)
        .expect("scene: the Link is live and upgraded");
    (state, me, dest)
}

fn message() -> StreamDataMessage {
    StreamDataMessage {
        stream_id: 1,
        eof: false,
        compressed: false,
        data: b"over the link".to_vec(),
    }
}

#[tokio::test]
async fn a_channel_frame_is_proved_back_the_way_it_came() {
    let (mut state, me, dest) = state_with_channel(LinkRole::Responder);
    let frame = min_packet::Envelope {
        msgtype: min_packet::SMT_STREAM_DATA,
        sequence: 0,
        data: message().to_bytes().unwrap(),
    }
    .to_bytes();
    let sealed = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Initiator.tx_dir(),
        CHANNEL_CONTEXT,
        0,
        &frame,
    );
    let data = DataPacket::new_for_link(LINK_ID, sealed, CHANNEL_CONTEXT);
    let from = TransportAddr::Tcp("127.0.0.1:7".parse().unwrap());
    let config = Config::default();
    let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
    let mut own_prekeys = OfflinePrekeyStore::new(Clock::real().unix_secs());
    let out = Capture::default();

    on_link_data(
        data,
        from,
        Clock::real(),
        &config,
        &Arc::new(me),
        &dest,
        &None,
        &mut own_prekeys,
        &gate,
        &out,
        &None,
        &mut state,
    )
    .await;

    let sent = out.sent_to.lock().unwrap();
    assert_eq!(sent.len(), 1, "one proof, nothing else");
    let (to, wire) = &sent[0];
    assert_eq!(*to, from, "back where the frame came from");
    let proof = DataPacket::from_bytes(wire).unwrap();
    assert_eq!(proof.context, CHANNEL_PROOF_CONTEXT);
    let (_, body) = min_crypto::open_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.tx_dir(),
        proof.context,
        &proof.encrypted_token,
    )
    .expect("sealed under the Link key, in the responder's direction");
    assert_eq!(min_packet::decode_channel_proof(&body), Ok(0));
}

#[tokio::test]
async fn the_watchdog_puts_a_channel_resend_on_the_wire() {
    let (mut state, me, dest) = state_with_channel(LinkRole::Initiator);
    // Sent long enough ago that its retry deadline has passed.
    let long_ago = Instant::now()
        .checked_sub(min_channel::PACKET_TIMEOUT_MAX * 2)
        .expect("the test host has been up that long");
    let (_, first) = state
        .link_registry
        .channel_send(&LINK_ID, &message(), long_ago)
        .unwrap();
    assert_eq!(first.len(), 1, "scene: the first send");

    let config = Config::default();
    let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
    let pathfinder = PathfinderConfig::default();
    let (dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&[7; 32]);
    let me = Arc::new(me);
    let env = LoopEnv {
        clock: Clock::real(),
        config: &config,
        delivery_policy: DeliveryPolicy::from_config(&config.outbox),
        identity_name: "test",
        me: &me,
        my_lxmf_dest: &dest,
        my_propagation_dest: &None,
        pathfinder_cfg: &pathfinder,
        legacy_offline_dk: &dk,
        propagation_gate: &gate,
        events_tx: &None,
    };
    let out = Capture::default();

    ticks::on_watchdog(&env, &out, &mut state).await;

    let resends: Vec<DataPacket> = out
        .broadcast
        .lock()
        .unwrap()
        .iter()
        .filter_map(|w| DataPacket::from_bytes(w).ok())
        .filter(|p| p.context == CHANNEL_CONTEXT)
        .collect();
    assert_eq!(resends.len(), 1, "the one unproved frame, resent");
    assert_ne!(
        resends[0].encrypted_token, first[0].encrypted_token,
        "sealed afresh"
    );
}

/// TASK-682 AC#1, the loop's half: when the Channel gives its Link up, the
/// watchdog puts the `LINKCLOSE` on the wire and the Link is gone, so the
/// peer does not keep a half-open Link holding frames nobody will resend.
#[tokio::test]
async fn the_watchdog_closes_a_link_whose_channel_gave_up() {
    let (mut state, me, dest) = state_with_channel(LinkRole::Initiator);
    // Sent long enough ago that every retry but the last has run, and the
    // last deadline has passed too.
    let long_ago = Instant::now()
        .checked_sub(min_channel::PACKET_TIMEOUT_MAX * (min_channel::MAX_TRIES + 1))
        .expect("the test host has been up that long");
    state
        .link_registry
        .channel_send(&LINK_ID, &message(), long_ago)
        .unwrap();
    for k in 1..min_channel::MAX_TRIES {
        let at = long_ago + min_channel::PACKET_TIMEOUT_MAX * k + std::time::Duration::from_secs(1);
        let ticks = state.link_registry.channel_tick(at);
        assert!(ticks.iter().all(|t| t.teardown.is_none()), "scene: try {k}");
    }

    let config = Config::default();
    let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
    let pathfinder = PathfinderConfig::default();
    let (dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&[7; 32]);
    let me = Arc::new(me);
    let env = LoopEnv {
        clock: Clock::real(),
        config: &config,
        delivery_policy: DeliveryPolicy::from_config(&config.outbox),
        identity_name: "test",
        me: &me,
        my_lxmf_dest: &dest,
        my_propagation_dest: &None,
        pathfinder_cfg: &pathfinder,
        legacy_offline_dk: &dk,
        propagation_gate: &gate,
        events_tx: &None,
    };
    let out = Capture::default();

    ticks::on_watchdog(&env, &out, &mut state).await;

    let closes = out
        .broadcast
        .lock()
        .unwrap()
        .iter()
        .filter_map(|w| DataPacket::from_bytes(w).ok())
        .filter(|p| {
            p.context == min_packet::CONTEXT_LINKCLOSE && p.target == DataTarget::Link(LINK_ID)
        })
        .count();
    assert_eq!(closes, 1, "the LINKCLOSE went to the wire");
    assert!(
        state.link_registry.get(&LINK_ID).is_none(),
        "the Link is gone"
    );
}
