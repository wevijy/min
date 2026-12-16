// SPDX-License-Identifier: Apache-2.0
//! TASK-788: a handshake stage already in flight as a Resource is not sent
//! as a second Resource when the receive path answers a peer's copy.
//!
//! The retransmit tick has skipped such a stage since
//! `RELAY-DOES-NOT-CHECK-MTU` (`path_retry.rs`); the receive path
//! (`apply_ratchet_actions`) did not. A RESPONSE that reaches the initiator
//! once the WELCOME's retransmit is due, while the WELCOME Resource is still
//! crossing a slow BLE hop, started a second transfer of the same WELCOME
//! (arm `no_welcome_gate` of TASK-772: the copy at 65 573 ms).

use super::ratchet_link::{apply_ratchet_actions, send_ratchet_stage};
use super::tests::queue_rebuild_refuses_multi_file::minimal_state;
use super::*;
use crate::ratchet_session::RatchetAction;
use crate::resource_session::ResourceLinkContext;
use min_crypto::wrapper::flags::F_MLS_HANDSHAKE;
use sha2::Digest as _;
use std::sync::Mutex;

const LINK: [u8; 16] = [0x5A; 16];
const KEY: [u8; 64] = [0x77; 64];
const DIR: u8 = min_crypto::LINK_DIR_INITIATOR;

/// How many packets the node put on the wire.
#[derive(Default)]
struct Count(Mutex<usize>);

impl Count {
    fn sent(&self) -> usize {
        *self.0.lock().unwrap()
    }
}

impl Transport for Count {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        *self.0.lock().unwrap() += 1;
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        *self.0.lock().unwrap() += 1;
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        *self.0.lock().unwrap() += 1;
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

/// A WELCOME too large for one Link frame, its bytes told apart by `tag`
/// and incompressible, so it travels as a Resource of several parts.
fn welcome(tag: u8) -> Vec<u8> {
    let mut plain = vec![min_ratchet::handshake::HS_TYPE_WELCOME];
    for i in 0u16..256 {
        plain.extend_from_slice(&sha2::Sha256::digest([tag, i as u8, (i >> 8) as u8]));
    }
    assert!(
        super::ratchet_link::oversized_handshake_stage(F_MLS_HANDSHAKE, &plain),
        "the scene: the stage does not fit a frame"
    );
    plain
}

/// A node with a Resource context on `LINK` whose WELCOME `plain` has
/// just left as a Resource (one advertisement on the wire).
async fn welcome_in_flight(plain: &[u8], wire: &Count) -> NodeLoopState {
    let mut state = minimal_state([0x01; ADDRESS_LEN]);
    state.resources.resource_links.insert(
        LINK,
        ResourceLinkContext::new(
            KEY,
            LINK,
            crate::events::LinkRole::Initiator,
            min_packet::RNS_MTU,
        ),
    );
    send_ratchet_stage(
        wire,
        &mut state.resources.resource_links,
        LINK,
        DIR,
        F_MLS_HANDSHAKE,
        plain,
        &KEY,
    )
    .await;
    assert_eq!(wire.sent(), 1, "the scene: the WELCOME's advertisement");
    assert!(
        state.resources.resource_links[&LINK].has_outgoing(),
        "the scene: the WELCOME is in flight"
    );
    state
}

/// The receive path answers a peer's stage with `plain` on `LINK`, as
/// `on_ratchet_data` does with the registry's actions.
async fn answer_on_receive(plain: &[u8], wire: &Count, state: &mut NodeLoopState) {
    let me = Arc::new(PrivateIdentity::generate());
    apply_ratchet_actions(
        vec![RatchetAction::SendOnLink {
            link_id: LINK,
            wrapper_flags: F_MLS_HANDSHAKE,
            plain: plain.to_vec(),
        }],
        DIR,
        &KEY,
        None,
        Clock::real(),
        &me,
        wire,
        &None,
        state,
    )
    .await;
}

/// AC#1: the WELCOME is still crossing; a RESPONSE copy makes the registry
/// hand the same WELCOME back. Nothing goes on the wire.
#[tokio::test(flavor = "current_thread")]
async fn a_stage_in_flight_is_not_sent_again_by_the_receive_path() {
    let plain = welcome(1);
    let wire = Count::default();
    let mut state = welcome_in_flight(&plain, &wire).await;
    answer_on_receive(&plain, &wire, &mut state).await;
    assert_eq!(
        wire.sent(),
        1,
        "the receive path started a second Resource of the WELCOME in flight"
    );
}

/// AC#2: the WELCOME's Resource failed (its advertisement went unanswered
/// to the cap); the next copy is answered with a new transfer.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_stage_resource_is_still_sent_again() {
    let plain = welcome(1);
    let wire = Count::default();
    let mut state = welcome_in_flight(&plain, &wire).await;
    let ctx = state.resources.resource_links.get_mut(&LINK).unwrap();
    let mut ticks = 0u32;
    while ctx.has_outgoing() && ticks < 1_000 {
        ticks += 1;
        let _ = ctx.tick(f64::from(ticks) * 60.0);
    }
    assert!(
        !ctx.has_outgoing(),
        "the scene: the WELCOME's Resource failed ({ticks} ticks)"
    );
    answer_on_receive(&plain, &wire, &mut state).await;
    assert_eq!(wire.sent(), 2, "a lost WELCOME must go out again");
}

/// Only the same stage is held back: a different one on the same Link
/// goes out beside it.
#[tokio::test(flavor = "current_thread")]
async fn another_stage_goes_out_beside_one_in_flight() {
    let wire = Count::default();
    let mut state = welcome_in_flight(&welcome(1), &wire).await;
    answer_on_receive(&welcome(2), &wire, &mut state).await;
    assert_eq!(wire.sent(), 2, "a different stage is not held back");
}

/// Why `stage_in_flight_of` looks only at started stages: a stage never
/// waits in the deferred queue (`start_untracked` defers only what is not a
/// stage, outside the `test-utils` serialize lever). Started beside another
/// Resource and beside another stage in flight, each one starts at once.
#[test]
fn a_stage_is_never_deferred_behind_what_is_in_flight() {
    let mut ctx = ResourceLinkContext::new(
        KEY,
        LINK,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let wire = |tag| crate::ratchet_session::wrap_handshake_resource(&welcome(tag));
    let other = ctx
        .start_send_untracked(&wire(9), &[1; 4], &[2; 4])
        .expect("another Resource");
    assert!(other.is_some(), "the scene: another Resource in flight");
    let mut deferred = Vec::new();
    for tag in [1u8, 2] {
        let started = ctx
            .start_send_stage(&wire(tag), &[tag; 4], &[tag; 4])
            .expect("stage");
        if started.is_none() {
            deferred.push(tag);
        }
    }
    assert!(
        deferred.is_empty(),
        "stages deferred instead of started: {deferred:?}"
    );
}
