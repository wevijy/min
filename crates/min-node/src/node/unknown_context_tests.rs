// SPDX-License-Identifier: Apache-2.0
//! TASK-695 (`plans/user-data-migration.md` §4.2 item 4): an old node and a
//! packet of a newer build. What this build does not know is refused, quietly
//! for the network, and counted.

// The examined counts are printed: a zero reads with what was examined.
#![allow(clippy::print_stdout)]

use super::tests::queue_rebuild_refuses_multi_file::minimal_state;
use super::*;
use min_ratchet::pair_registry::{InboundPair, SenderTrust};
use std::sync::Mutex;

const SEED: [u8; 32] = [0x5A; 32];

/// What the loop handed its transport.
#[derive(Default)]
struct Capture {
    sent_to: Mutex<Vec<Vec<u8>>>,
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
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.sent_to.lock().unwrap().push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

fn from() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:7".parse().unwrap())
}

/// Bob's node with an inbound pair from Alice, whose card it holds.
struct SingleScene {
    alice: PrivateIdentity,
    bob: Arc<PrivateIdentity>,
    bob_lxmf: Destination,
    state: NodeLoopState,
    metrics: Arc<Metrics>,
    sink: Option<EventSink>,
    events: tokio::sync::mpsc::Receiver<NodeEvent>,
    out: Capture,
}

impl SingleScene {
    fn new() -> Self {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut state = minimal_state(bob_lxmf.hash);
        state.paths.path_table.record(
            &min_packet::AnnouncePacket::build(
                &alice,
                &alice_lxmf,
                crate::handlers::past_stamp(0x11),
                b"",
            ),
            alice.public(),
        );
        state.pairs.registry.accept_inbound(
            InboundPair {
                sender: alice_lxmf.hash,
                seed: Zeroizing::new(SEED),
                established_at: 0,
                expires_at: u64::MAX,
                trust: SenderTrust::Contact,
                last_used: 0,
            },
            0,
        );
        let metrics = Arc::new(Metrics::default());
        let (tx, events) = tokio::sync::mpsc::channel(1024);
        Self {
            alice,
            bob: Arc::new(bob),
            bob_lxmf,
            state,
            sink: Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
            metrics,
            events,
            out: Capture::default(),
        }
    }

    /// Alice's message `body`, sealed under the pair, on `context`.
    fn under_pair(&self, body: &str, context: u8) -> DataPacket {
        let lxmf = min_lxmf::build_with_ttl(
            &self.alice,
            self.bob_lxmf.hash,
            Clock::real().unix_secs() as f64,
            body.as_bytes(),
            None,
        );
        let token = min_crypto::pair_envelope::seal(
            &self.bob.public(),
            &SEED,
            min_lxmf::opportunistic_body(&lxmf),
        );
        DataPacket::new(self.bob_lxmf.hash, token, context)
    }

    async fn take(&mut self, data: DataPacket) {
        let gate = crate::handlers::no_stamp_gate();
        on_nonlink_data(
            data,
            from(),
            Clock::real(),
            &self.bob,
            &self.bob_lxmf,
            &None,
            &gate,
            &self.out,
            &self.sink,
            &mut self.state,
        )
        .await;
    }

    /// `LxmfReceived` events emitted since the last call.
    fn delivered(&mut self) -> usize {
        let mut n = 0;
        while let Ok(ev) = self.events.try_recv() {
            n += usize::from(matches!(ev, NodeEvent::LxmfReceived { .. }));
        }
        n
    }

    fn proofs(&self) -> usize {
        self.out.sent_to.lock().unwrap().len()
    }
}

/// The contexts a single packet to one of the node's addresses is read on,
/// past the dispatcher: the envelope under a pair and the pair ack.
/// `CONTEXT_NEARBY` stops at the dispatcher (`recv.rs`) before this path.
const READ_HERE: [u8; 2] = [min_packet::CONTEXT_NONE, min_packet::CONTEXT_PAIR_ACK];

#[tokio::test]
async fn a_single_packet_with_an_unknown_context_is_refused_even_if_it_opens() {
    let mut scene = SingleScene::new();

    // Control: the same body on `CONTEXT_NONE` opens, is delivered and proved.
    scene
        .take(scene.under_pair("control", min_packet::CONTEXT_NONE))
        .await;
    let control_delivered = scene.delivered();
    let control_proofs = scene.proofs();
    println!("control (0x00): delivered {control_delivered}, proofs {control_proofs}");
    assert_eq!(control_delivered, 1, "scene: the body opens under the pair");
    assert_eq!(control_proofs, 1, "scene: a delivered message is proved");

    // Every context this path does not read, each under a body that opens.
    let unknown: Vec<u8> = (0..=u8::MAX)
        .filter(|c| !READ_HERE.contains(c) && *c != min_packet::CONTEXT_NEARBY)
        .collect();
    let mut taken = Vec::new();
    for &context in &unknown {
        scene
            .take(scene.under_pair(&format!("ctx {context:#04x}"), context))
            .await;
        if scene.delivered() > 0 {
            taken.push(context);
        }
    }
    let proofs = scene.proofs() - control_proofs;
    let snap = scene.metrics.snapshot();
    println!("unknown contexts sent        : {}", unknown.len());
    println!("  delivered as LXMF          : {}", taken.len());
    println!("  proved                     : {proofs}");
    println!(
        "  data_refused_unknown_context: {}",
        snap.data_refused_unknown_context
    );
    println!(
        "  pair_envelope_opened       : {}",
        snap.pair_envelope_opened
    );
    assert_eq!(unknown.len(), 253, "scene: 256 bytes less the three read");
    assert!(
        taken.is_empty(),
        "{} unknown contexts were delivered as LXMF: {taken:02x?}",
        taken.len()
    );
    assert_eq!(proofs, 0, "a refused packet is not proved");
    assert_eq!(
        snap.data_refused_unknown_context,
        unknown.len() as u64,
        "every refusal counted, under its own counter"
    );
    assert_eq!(snap.pair_envelope_opened, 1, "only the control opened");

    // The contexts read here pass as before: a pair ack is taken as an ack,
    // and the envelope still opens after the refusals.
    let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
    scene
        .take(DataPacket::new(
            scene.bob_lxmf.hash,
            ack.to_vec(),
            min_packet::CONTEXT_PAIR_ACK,
        ))
        .await;
    scene
        .take(scene.under_pair("after", min_packet::CONTEXT_NONE))
        .await;
    let after = scene.metrics.snapshot();
    assert_eq!(after.pair_ack_unmatched, snap.pair_ack_unmatched + 1);
    assert_eq!(scene.delivered(), 1, "the envelope on 0x00 still delivers");
    assert_eq!(
        after.data_refused_unknown_context, snap.data_refused_unknown_context,
        "a context read here is not counted as unknown"
    );
}

const LINK_ID: [u8; 16] = [0x3C; 16];
const KEY: [u8; 64] = [0x91; 64];

/// A node with one active Link it answered (`Responder`), with a Resource
/// context on it.
fn state_with_link() -> (NodeLoopState, Arc<PrivateIdentity>, Destination) {
    use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut state = minimal_state(dest.hash);
    let now = std::time::Instant::now();
    let evicted = state.link_registry.insert(LinkSession {
        established_hops: None,
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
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
    assert!(evicted.is_none(), "scene: room for the Link");
    state.resources.resource_links.insert(
        LINK_ID,
        ResourceLinkContext::new(KEY, LINK_ID, LinkRole::Responder, min_packet::RNS_MTU),
    );
    (state, Arc::new(me), dest)
}

/// `plain` sealed as the far end (the Link's initiator) seals it for `context`.
fn sealed_by_far_end(context: u8, plain: &[u8]) -> Vec<u8> {
    let dir = crate::link::state::LinkRole::Initiator.tx_dir();
    min_crypto::seal_link(&KEY, &LINK_ID, dir, context, 0, plain)
}

/// The plaintext of a valid advertisement the far end would send for `data`.
fn advertisement(data: &[u8]) -> min_packet::resource::ResourceAdvertisement {
    let mut far = ResourceLinkContext::new(
        KEY,
        LINK_ID,
        crate::link::state::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let (ctx, sealed) = far
        .start_send_untracked(data, &[0x01; 4], &[0x02; 4])
        .expect("send starts")
        .expect("an advertisement");
    assert_eq!(ctx, min_packet::RESOURCE_ADV_CONTEXT, "scene");
    let dir = crate::link::state::LinkRole::Initiator.tx_dir();
    let (_, plain) = min_crypto::open_link(&KEY, &LINK_ID, dir, ctx, &sealed).expect("scene");
    min_packet::resource::ResourceAdvertisement::unpack(&plain).expect("scene")
}

#[tokio::test]
async fn unknown_link_context_and_reserved_adv_bits_are_counted() {
    /// A context no arm of `handle_incoming_link_data` decodes.
    const UNKNOWN: u8 = 0x7F;
    let (mut state, me, dest) = state_with_link();
    let metrics = Arc::new(Metrics::default());
    let (tx, _events) = tokio::sync::mpsc::channel(64);
    let sink = Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics)));
    let config = Config::default();
    let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
    let mut own_prekeys =
        min_ratchet::prekey_rotation::OfflinePrekeyStore::new(Clock::real().unix_secs());
    let (legacy_dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&[7; 32]);
    let out = Capture::default();

    // Link: an unknown context that opens is counted; one that does not open
    // is no packet of this Link, and a known context is not counted.
    let frames = [
        (UNKNOWN, sealed_by_far_end(UNKNOWN, b"newer build")),
        (UNKNOWN, vec![0xA5; 96]),
        (
            min_packet::CONTEXT_KEEPALIVE,
            sealed_by_far_end(min_packet::CONTEXT_KEEPALIVE, &[0xFF]),
        ),
    ];
    for (context, token) in frames {
        on_link_data(
            DataPacket::new_for_link(LINK_ID, token, context),
            from(),
            Clock::real(),
            &config,
            &me,
            &dest,
            &None,
            &mut own_prekeys,
            &gate,
            &out,
            &sink,
            &mut state,
        )
        .await;
    }
    let link = metrics.snapshot();
    println!(
        "link frames: 3 (unknown opened, unknown forged, keepalive); \
         link_data_unknown_context {}",
        link.link_data_unknown_context
    );
    assert_eq!(link.link_data_unknown_context, 1);

    // Resource: two advertisements with a reserved bit (6, 7) and a control
    // of the same shape with none.
    let mut advs = Vec::new();
    for (i, reserved) in [0x40u8, 0x80, 0x00].into_iter().enumerate() {
        let mut adv = advertisement(&[i as u8; 64]);
        adv.f |= reserved;
        advs.push(sealed_by_far_end(
            min_packet::RESOURCE_ADV_CONTEXT,
            &adv.pack(0),
        ));
    }
    let broadcast_before = out.broadcast.lock().unwrap().len();
    for (i, sealed) in advs.into_iter().enumerate() {
        super::recv_resource::on_resource_data(
            DataPacket::new_for_link(LINK_ID, sealed, min_packet::RESOURCE_ADV_CONTEXT),
            LINK_ID,
            Clock::real(),
            &config,
            &me,
            &None,
            &legacy_dk,
            &own_prekeys,
            &gate,
            &out,
            &sink,
            &mut state,
        )
        .await;
        if i == 1 {
            assert_eq!(
                out.broadcast.lock().unwrap().len(),
                broadcast_before,
                "a refused advertisement is not answered"
            );
        }
    }
    let res = metrics.snapshot();
    println!(
        "advertisements: 3 (bit 6, bit 7, control); refused_reserved {}, accepted {}",
        res.resource_rx_refused_reserved, res.resource_rx_accepted
    );
    assert_eq!(res.resource_rx_refused_reserved, 2);
    assert_eq!(res.resource_rx_accepted, 1, "the control is accepted");

    // The upgrade quarantine comes after the refusal: a reserved bit on an
    // upgrading Link is counted as such, not as a quarantine drop.
    let mut gated = ResourceLinkContext::new(
        KEY,
        LINK_ID,
        crate::link::state::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    gated.set_upgrade_gate(vec![64]);
    let mut adv = advertisement(&[9; 64]);
    adv.f |= 0x40;
    let r = gated.on_link_packet(
        min_packet::RESOURCE_ADV_CONTEXT,
        &sealed_by_far_end(min_packet::RESOURCE_ADV_CONTEXT, &adv.pack(0)),
        1.0,
    );
    assert!(r.opened, "scene: the advertisement opened");
    assert_eq!((r.refused_reserved, r.quarantine_drops), (1, 0));
    assert!(r.sends.is_empty(), "no RESOURCE_RCL");
}
