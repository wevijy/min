// SPDX-License-Identifier: Apache-2.0
//! TASK-871: a contact told its clock on a connection it is proved on — a
//! Link of the pair (`node::pq_upgrade`) or next to this node
//! (`node::nearby`).
//!
//! What it says moves nothing but the addresses this node seeks that contact
//! on ([`crate::rendezvous::Rendezvous::heard_clock`]): no message, key or
//! lifetime is judged by it, and the phone's own clock is left alone.

use super::*;

/// `peer` says its clock shows `unix_secs`.
pub(super) fn heard(
    peer: [u8; ADDRESS_LEN],
    unix_secs: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(clock) = state.rendezvous.heard_clock(&peer, unix_secs) else {
        return;
    };
    if clock.off_secs != clock.was_secs {
        // A store locked now is written at the next load.
        if let Err(e) = state.store.rendezvous_set_clock_off(&peer, clock.off_secs) {
            tracing::debug!(error = %e, "TASK-871: peer clock not stored yet");
        }
    }
    if clock.is_told() {
        emit(
            events_tx,
            NodeEvent::ContactClock {
                peer,
                off_secs: clock.off_secs,
            },
        );
    }
}

/// This node's own clock was set, `by_secs` ahead (back, when negative).
pub(super) async fn own_set<T: Transport>(
    by_secs: i64,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    info!(by_secs, "TASK-871: this node's clock was set");
    for (peer, clock) in state.rendezvous.own_clock_set(by_secs, &state.store) {
        emit(
            events_tx,
            NodeEvent::ContactClock {
                peer,
                off_secs: clock.off_secs,
            },
        );
    }
    super::nearby::on_own_clock_set(transport, state).await;
}

/// On a tick: the differences the store held at the start, once, so that the
/// app shows them after a restart too.
pub(super) fn tell_stored(events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    for (peer, off_secs) in state.rendezvous.stored_clocks_once() {
        emit(events_tx, NodeEvent::ContactClock { peer, off_secs });
    }
}
