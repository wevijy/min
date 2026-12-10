// SPDX-License-Identifier: Apache-2.0
//! TASK-692: a Link whose path moved onto a hop narrower than its MTU is
//! raised again.
//!
//! TASK-354 settles a Link's MTU on the path its LinkRequest took, and both
//! ends slice every Resource by it. A route can move later (the wire drops,
//! a keepalive probe finds the peer over BLE), and a relay carries a Link
//! packet up to the largest MTU, so the Link keeps putting 4096 B parts on
//! a 500 B hop: the transport splits each into fragments and one lost
//! fragment loses the part. Measured in `min-sim`
//! (`link_mtu_reroute_sim`, time from the send): such a Link pulls a file
//! 1.7 times slower than one raised on BLE, 3.4 times through a BLE relay.
//!
//! The MTU is signed into the LinkProof and cannot change under a live
//! Link without a new signal on the wire, so the Link goes: the initiator,
//! once its path has moved onto a narrower hop
//! ([`crate::link::state::LinkRegistry::take_narrowed`]: the neighbour it
//! heard the peer through over a wide hop has left, and for
//! [`crate::link::state::NARROW_CONFIRM`] the peer was heard over the
//! narrow hop alone; per peer behind a backoff), closes it with
//! `LINKCLOSE`, and whatever ran on it raises a
//! new one, whose LinkRequest settles at the MTU of the path it takes now.
//! A file pull on it resumes from its store at the next tick, without the
//! pause of a failure; a secure session resumes at its next send, as after
//! any closed Link.

use super::*;

/// Close every Link of ours [`LinkRegistry::take_narrowed`] names, and let
/// the file pull on it resume at once.
///
/// [`LinkRegistry::take_narrowed`]: crate::link::state::LinkRegistry::take_narrowed
pub(super) async fn raise_narrowed_again<T: Transport>(
    now: std::time::Instant,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for link_id in state.link_registry.take_narrowed(now) {
        let Some(mtu) = state.link_registry.get(&link_id).map(|s| s.mtu) else {
            continue;
        };
        info!(
            link_id = %hex::encode(link_id),
            mtu,
            "TASK-692: the Link's peer is heard over a narrower hop — Link raised again"
        );
        // `None`: no failure pause; the next tick raises the new Link.
        if let Some(pull) = state.file_pulls.end(&link_id, None) {
            info!(
                file_id = %hex::encode(pull.file_id),
                "TASK-692: pull resumes on a new Link"
            );
        }
        super::pq_upgrade::close_link(link_id, None, transport, events_tx, state, "LINK-NARROWED")
            .await;
    }
}
