// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §5: a one-packet envelope under an inbound pair — opened
//! only under a live pair, only for its sender, spent once like any
//! single packet. A classic envelope opens nothing (§8).
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::pair_registry::{InboundPair, SenderTrust};

const NOW_S: u64 = 1_800_000_000;
const SEED: [u8; 32] = [0x5A; 32];

struct Scene {
    alice: PrivateIdentity,
    alice_lxmf: Destination,
    bob: PrivateIdentity,
    bob_lxmf: Destination,
    table: PathTable,
    store: min_store::Store,
    registry: PairRegistry,
    nonces: NonceTracker,
}

impl Scene {
    fn new() -> Self {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x11), b""),
            alice.public(),
        );
        Self {
            alice,
            alice_lxmf,
            bob,
            bob_lxmf,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
            registry: PairRegistry::default(),
            nonces: NonceTracker::new(),
        }
    }

    fn hold_pair(&mut self, seed: [u8; 32], sender: [u8; ADDRESS_LEN], expires_at: u64) {
        self.registry.accept_inbound(
            InboundPair {
                sender,
                seed: Zeroizing::new(seed),
                established_at: NOW_S - 60,
                expires_at,
                trust: SenderTrust::Contact,
                last_used: NOW_S - 60,
            },
            NOW_S - 60,
        );
    }

    fn message(&self, body: &str) -> Vec<u8> {
        min_lxmf::build_with_ttl(
            &self.alice,
            self.bob_lxmf.hash,
            NOW_S as f64,
            body.as_bytes(),
            None,
        )
    }

    fn under_pair(&self, seed: [u8; 32], body: &str) -> DataPacket {
        let token = min_crypto::pair_envelope::seal(
            &self.bob.public(),
            &seed,
            min_lxmf::opportunistic_body(&self.message(body)),
        );
        DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE)
    }

    /// A token in the retired classic layout (§8): an ephemeral key, the
    /// suite tag, a nonce, the body and a tag, sealed under no pair. The
    /// classic sealer is gone, so random bytes of that shape stand in.
    fn classic(&self, body: &str) -> DataPacket {
        DataPacket::new(
            self.bob_lxmf.hash,
            classic_shaped(self.message(body).len()),
            min_packet::CONTEXT_NONE,
        )
    }

    fn take(&mut self, data: &DataPacket) -> DataOutcome {
        handle_incoming_data_paired(
            Clock::virtual_paused(NOW_S * 1000),
            data,
            &self.bob,
            &self.bob_lxmf.hash,
            None,
            &self.table,
            Some(&self.store),
            true,
            &no_stamp_gate(),
            &mut self.nonces,
            Some(&mut self.registry),
        )
    }
}

#[tokio::test(start_paused = true)]
async fn an_envelope_under_a_live_pair_delivers_its_senders_message() {
    let mut scene = Scene::new();
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S + 3600);
    let out = scene.take(&scene.under_pair(SEED, "под парой"));
    let lxmf = out.lxmf.expect("delivered");
    assert_eq!(lxmf.content, "под парой".as_bytes());
    assert!(lxmf.verified);
    assert!(!out.proofs.is_empty(), "a verified message is proved");
    assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeOpened));
    let id = min_crypto::pair_envelope::pair_id(&SEED);
    assert_eq!(scene.registry.inbound(&id).unwrap().last_used, NOW_S);
}

/// TASK-840: a contact known by its card has no path row; its bound
/// identity lives on disk. Its message under the pair is verified and
/// proved, not held for a binding the node already has.
#[tokio::test(start_paused = true)]
async fn an_envelope_from_a_sender_known_on_disk_only_is_verified_and_proved() {
    let mut scene = Scene::new();
    scene.table = PathTable::new();
    let alice_pub = scene.alice.public();
    assert!(alice_pub.is_pq_bound(), "scene: a PQ-bound sender");
    scene
        .store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: scene.alice_lxmf.hash,
            identity_pub: alice_pub.stored_bytes(),
            next_hop: None,
            hops: crate::pq_bundle_session::NO_PATH_HOPS,
            last_seen_ms: 0,
            prekey: None,
        })
        .unwrap();
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S + 3600);
    let out = scene.take(&scene.under_pair(SEED, "по карточке"));
    assert!(out.needs_bundle.is_none(), "not held for a binding");
    let lxmf = out.lxmf.expect("delivered");
    assert!(lxmf.verified);
    assert!(!out.proofs.is_empty(), "a verified message is proved");
}

#[tokio::test(start_paused = true)]
async fn an_envelope_from_a_source_other_than_the_pairs_sender_is_dropped() {
    let mut scene = Scene::new();
    scene.hold_pair(SEED, [0xCC; ADDRESS_LEN], NOW_S + 3600);
    let out = scene.take(&scene.under_pair(SEED, "чужой пары"));
    assert!(out.lxmf.is_none());
    assert!(out.proofs.is_empty());
    assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeSourceMismatch));
}

#[tokio::test(start_paused = true)]
async fn an_envelope_under_an_expired_or_unknown_pair_is_dropped_and_counted() {
    let mut scene = Scene::new();
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S);
    let expired = scene.take(&scene.under_pair(SEED, "истекла"));
    assert!(expired.lxmf.is_none());
    assert!(expired.proofs.is_empty());
    assert_eq!(
        expired.pair_envelope,
        Some(PairCounter::EnvelopeUnknownPair)
    );

    let unknown = scene.take(&scene.under_pair([0x77; 32], "не держим"));
    assert!(unknown.lxmf.is_none());
    assert_eq!(
        unknown.pair_envelope,
        Some(PairCounter::EnvelopeUnknownPair)
    );
}

/// TASK-231: a receiver that holds no pair at all — it restarted and
/// lost them — still names an envelope under a pair it lost; before,
/// such an envelope fell through as "not a pair" and the counter of
/// lost pairs stayed at zero on exactly the node that lost them.
#[tokio::test(start_paused = true)]
async fn an_envelope_with_no_pair_held_at_all_is_counted_as_unknown() {
    let mut scene = Scene::new();
    assert_eq!(scene.registry.inbound_len(), 0);
    let out = scene.take(&scene.under_pair(SEED, "пары нет"));
    assert!(out.lxmf.is_none());
    assert!(out.proofs.is_empty());
    assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
}

#[tokio::test(start_paused = true)]
async fn a_replayed_envelope_is_not_delivered_again_and_its_proof_is_resent() {
    let mut scene = Scene::new();
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S + 3600);
    let data = scene.under_pair(SEED, "один раз");
    assert!(scene.take(&data).lxmf.is_some());
    let again = scene.take(&data);
    assert!(again.lxmf.is_none(), "a replay delivers nothing");
    assert!(
        !again.proofs.is_empty(),
        "the proof of a proven packet is resent"
    );
}

/// §8: the classic envelope is retired; a packet sealed with it is
/// dropped unproved even while the sender holds a live pair.
#[tokio::test(start_paused = true)]
async fn a_classic_packet_is_dropped_while_pairs_are_held() {
    let mut scene = Scene::new();
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S + 3600);
    let out = scene.take(&scene.classic("классика"));
    assert!(out.lxmf.is_none());
    assert!(out.proofs.is_empty());
    // Live control: the same message under the pair is delivered.
    assert!(scene
        .take(&scene.under_pair(SEED, "классика"))
        .lxmf
        .is_some());
}

/// §8, the other half: a node holding no pair at all drops a classic
/// packet too. TASK-231: it reaches the pair open like any other node,
/// so the packet counts as under a pair it does not hold.
#[tokio::test(start_paused = true)]
async fn a_classic_packet_is_dropped_by_a_node_holding_no_pairs() {
    let mut scene = Scene::new();
    assert_eq!(scene.registry.inbound_len(), 0, "scene: no pair held");
    let out = scene.take(&scene.classic("классика"));
    assert!(out.lxmf.is_none());
    assert!(out.proofs.is_empty());
    assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
    // Live control: the scene delivers once the pair is held.
    let sender = scene.alice_lxmf.hash;
    scene.hold_pair(SEED, sender, NOW_S + 3600);
    assert!(scene
        .take(&scene.under_pair(SEED, "классика"))
        .lxmf
        .is_some());
}

/// TASK-602: Bob's rendezvous set with a secret for Alice, and the address
/// Alice puts her packets to Bob on.
fn rendezvous_with_alice(scene: &Scene) -> (crate::rendezvous::Rendezvous, [u8; ADDRESS_LEN]) {
    let clock = Clock::virtual_paused(NOW_S * 1000);
    let secret = || Zeroizing::new([0x77; 32]);
    let mut bobs = crate::rendezvous::Rendezvous::new(scene.bob_lxmf.hash, clock);
    bobs.set(scene.alice_lxmf.hash, secret());
    bobs.refresh();
    let mut alices = crate::rendezvous::Rendezvous::new(scene.alice_lxmf.hash, clock);
    alices.set(scene.bob_lxmf.hash, secret());
    let addr = alices
        .wire_address(&scene.bob_lxmf.hash)
        .expect("a pair with a secret has an address");
    (bobs, addr)
}

fn take_at(
    scene: &mut Scene,
    data: &DataPacket,
    rendezvous: &crate::rendezvous::Rendezvous,
) -> DataOutcome {
    handle_incoming_data_at(
        Clock::virtual_paused(NOW_S * 1000),
        data,
        &scene.bob,
        &scene.bob_lxmf.hash,
        None,
        &scene.table,
        Some(&scene.store),
        true,
        &no_stamp_gate(),
        &mut scene.nonces,
        Some(&mut scene.registry),
        Some(rendezvous),
    )
}

fn proved_by(out: &DataOutcome, signer: &PrivateIdentity) -> bool {
    out.proofs.iter().any(|p| {
        min_packet::ProofPacket::from_bytes(p).is_ok_and(|proof| proof.verify(&signer.public()))
    })
}

/// TASK-602: an envelope on the pair's rendezvous address is delivered and
/// proved with the key of that address, not with the node's own.
#[tokio::test(start_paused = true)]
async fn an_envelope_on_the_pairs_address_is_proved_with_that_addresss_key() {
    let mut scene = Scene::new();
    scene.hold_pair(SEED, scene.alice_lxmf.hash, NOW_S + 3600);
    let (bobs, addr) = rendezvous_with_alice(&scene);
    let mut packet = scene.under_pair(SEED, "на адрес встречи");
    packet.target = DataPacket::new(addr, Vec::new(), min_packet::CONTEXT_NONE).target;

    let out = take_at(&mut scene, &packet, &bobs);
    assert!(out.lxmf.as_ref().is_some_and(|l| l.verified));
    let key = bobs.answer_key(&addr).expect("Bob listens there");
    assert!(proved_by(&out, &key), "proved with the address's key");
    assert!(!proved_by(&out, &scene.bob), "not with the node's own");
}

/// TASK-602: the same envelope sent again to the node's permanent address is
/// neither opened nor proved — fresh or as a copy of a proved one. A proof
/// there would tell its sender that the rendezvous address and the permanent
/// one are the same node.
#[tokio::test(start_paused = true)]
async fn an_envelope_of_a_pair_with_a_secret_is_refused_on_the_permanent_address() {
    let mut scene = Scene::new();
    scene.hold_pair(SEED, scene.alice_lxmf.hash, NOW_S + 3600);
    let (bobs, addr) = rendezvous_with_alice(&scene);
    let on_permanent = scene.under_pair(SEED, "переслано");
    let mut on_pair = on_permanent.clone();
    on_pair.target = DataPacket::new(addr, Vec::new(), min_packet::CONTEXT_NONE).target;

    let fresh = take_at(&mut scene, &on_permanent, &bobs);
    assert!(
        fresh.lxmf.is_none() && fresh.proofs.is_empty(),
        "fresh copy"
    );

    assert!(!take_at(&mut scene, &on_pair, &bobs).proofs.is_empty());
    let replay = take_at(&mut scene, &on_permanent, &bobs);
    assert!(replay.proofs.is_empty(), "a copy of a proved packet");

    // The control: without a secret for Alice the permanent address takes it.
    let none = crate::rendezvous::Rendezvous::none();
    let mut plain = Scene::new();
    plain.hold_pair(SEED, plain.alice_lxmf.hash, NOW_S + 3600);
    let packet = plain.under_pair(SEED, "без секрета");
    assert!(!take_at(&mut plain, &packet, &none).proofs.is_empty());
}

/// TASK-602: an envelope on the rendezvous address of another pair is
/// refused: its proof would tie the two pairs to one node.
#[tokio::test(start_paused = true)]
async fn an_envelope_on_another_pairs_address_is_refused() {
    let mut scene = Scene::new();
    let carol = [0xCA; ADDRESS_LEN];
    scene.hold_pair(SEED, scene.alice_lxmf.hash, NOW_S + 3600);
    let clock = Clock::virtual_paused(NOW_S * 1000);
    let mut bobs = crate::rendezvous::Rendezvous::new(scene.bob_lxmf.hash, clock);
    bobs.set(carol, Zeroizing::new([0x99; 32]));
    bobs.refresh();
    let mut carols = crate::rendezvous::Rendezvous::new(carol, clock);
    carols.set(scene.bob_lxmf.hash, Zeroizing::new([0x99; 32]));
    let carols_addr = carols.wire_address(&scene.bob_lxmf.hash).unwrap();
    let mut packet = scene.under_pair(SEED, "не туда");
    packet.target = DataPacket::new(carols_addr, Vec::new(), min_packet::CONTEXT_NONE).target;

    let out = take_at(&mut scene, &packet, &bobs);
    assert!(out.lxmf.is_none() && out.proofs.is_empty());
}
