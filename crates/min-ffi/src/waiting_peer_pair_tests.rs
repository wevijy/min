// SPDX-License-Identifier: Apache-2.0
//! `OFFLINE-WAIT-NOT-DURABLE`: reading by the PAIR (status + mark).
//!
//! The `waiting_peer_since_ms` mark is cleared on exactly one transition —
//! the hand-off is assembled. On terminal exits (delivered, parked on the node,
//! died) nobody clears it: an extra UPDATE on every success would cost
//! more than a condition in one function. So a status without a mark lies
//! just as a mark without a status does, and both halves are needed here.
use super::*;
use min_store::outbox::Status;

#[test]
fn a_waiting_row_is_told_apart_from_a_sending_one() {
    // The defect itself: both rows are `in_flight`, only the mark tells them apart.
    assert_eq!(map_status(Status::InFlight, None), MsgStatus::Sending);
    assert_eq!(
        map_status(Status::InFlight, Some(1)),
        MsgStatus::WaitingForPeer
    );
    // `pending` — the same pair on the other side of the queue tick.
    assert_eq!(map_status(Status::Pending, None), MsgStatus::Sending);
    assert_eq!(
        map_status(Status::Pending, Some(1)),
        MsgStatus::WaitingForPeer
    );
}

#[test]
fn a_stale_mark_never_outvotes_a_terminal_status() {
    // This very case happens in reality: a letter waited for the addressee,
    // then arrived, and the mark was left lying there.
    for terminal in [
        Status::DeliveredPacket,
        Status::DeliveredLxmf,
        Status::StoredOnNode,
        Status::Dead,
    ] {
        assert_eq!(
            map_status(terminal, Some(1)),
            map_status(terminal, None),
            "mark survived the terminal status and overrode it"
        );
    }
}
