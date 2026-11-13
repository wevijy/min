// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::rendezvous::Rendezvous;
use min_identity::{Destination, PrivateIdentity};
use min_packet::LinkProof;
use std::sync::Mutex;

#[derive(Default)]
struct Sent(Mutex<Vec<Vec<u8>>>);
impl Transport for Sent {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _a: TransportAddr, b: Vec<u8>) -> std::io::Result<()> {
        self.0.lock().unwrap().push(b);
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

const BOB: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];

/// TASK-604: a Link asked on a pair's rendezvous address is keyed by the
/// X25519 share and the pair's secret together. Both ends hold the same key,
/// and it is not the one the share alone gives — what a recorder who later
/// breaks X25519 would compute.
#[tokio::test]
async fn a_pair_link_key_is_not_the_classical_one() {
    let alice = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let secret = zeroize::Zeroizing::new([0x5A; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN]);
    let mut listener = Rendezvous::new(alice_dest.hash, Clock::real());
    listener.set(BOB, secret.clone());
    let mut seeker = Rendezvous::new(BOB, Clock::real());
    seeker.set(alice_dest.hash, secret);

    let dial = seeker
        .dial(&alice_dest.hash)
        .expect("the pair has a secret");
    let mut built = crate::link::initiator::build_direct_link_request(dial.addr, dial.key);
    built.pending.pair_psk = seeker.link_psk_to(&alice_dest.hash, &dial.addr);
    assert!(
        built.pending.pair_psk.is_some(),
        "the seeker derives the psk"
    );

    let key = listener.answer_key(&dial.addr).expect("listened address");
    let psk = listener.link_psk(&dial.addr).expect("listened address");
    let sent = Sent::default();
    let mut registry = LinkRegistry::new();
    let outcome = handle_incoming_link_request_for(
        Clock::real(),
        &built.lr,
        &alice,
        &alice_dest,
        None,
        Some(AnswerKey::Rendezvous {
            key: &key,
            psk: &psk,
        }),
        &sent,
        TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
        &mut registry,
    )
    .await
    .expect("the LR is answered");
    let responder_key = **registry
        .get(&outcome.link_id)
        .map(|s| &s.derived_key)
        .expect("session registered");

    let lp_wire = sent.0.lock().unwrap().pop().expect("an LP went out");
    let lp = LinkProof::from_bytes(&lp_wire).expect("LP parses");
    let initiator_key = crate::link::initiator::complete_initiated_link(&built.pending, &lp)
        .expect("the LP verifies");
    assert_eq!(initiator_key, responder_key, "the two ends disagree");

    built.pending.pair_psk = None;
    let classical = crate::link::initiator::complete_initiated_link(&built.pending, &lp)
        .expect("the LP verifies");
    assert_ne!(
        responder_key, classical,
        "the Link's key is what the X25519 share alone gives"
    );
}
