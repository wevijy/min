// SPDX-License-Identifier: Apache-2.0
//! TASK-922: letters left on the storage node for a peer that lost the key
//! they are sealed to.
//!
//! A peer back from a backup collects such a letter, cannot open it and drops
//! it. That it lost the key shows in the prekey it vouches for now
//! ([`crate::pq_bundle_session`] sends the letters again when one is bound),
//! but over a secure session nothing asks for that prekey: a new text arrives
//! and the older letter never does. So when a session with the peer comes up
//! and letters to it lie on the node unread, its part B is pulled once.
//!
//! TASK-923, the other way round: what the peer wrote while we did not answer
//! may have gone onto the node just before the session, so the session is a
//! cue to look into our own mailbox ([`crate::sync_debt`] keeps the pace).

use std::collections::HashSet;

use super::*;

/// Whose part B is to be asked for, and whose was, for the letters' sake.
#[derive(Default)]
pub(super) struct NodeLetters {
    /// Peers a session came up with since the last [`drive`].
    returned: HashSet<[u8; ADDRESS_LEN]>,
    /// Peers whose part B came from themselves after the last letter went
    /// onto a node: their letters there are known to be readable, or were
    /// sent again. Sessions over BLE come up many times an hour, a pull is
    /// 5 kB, and with read receipts off a letter stays unread for its term.
    checked: HashSet<[u8; ADDRESS_LEN]>,
}

impl NodeLetters {
    /// A session with `peer` came up.
    pub(super) fn note_session_up(&mut self, peer: [u8; ADDRESS_LEN]) {
        self.returned.insert(peer);
    }

    /// Part B of `peer` came from the peer itself.
    pub(super) fn note_checked(&mut self, peer: [u8; ADDRESS_LEN]) {
        self.checked.insert(peer);
    }

    /// The node took a letter. Whose, the verdict does not say, and one pull
    /// more for the other peers that come back is cheaper than a lost letter.
    pub(super) fn note_stored(&mut self) {
        self.checked.clear();
    }
}

/// Pull part B of the peers that came back to letters of ours on the node, and
/// owe our mailbox a look.
pub(super) async fn drive<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let returned = std::mem::take(&mut state.delivery.node_letters.returned);
    if !returned.is_empty() {
        state.propagation.sync_debt.session_came_up(now);
    }
    for peer in returned {
        if state.delivery.node_letters.checked.contains(&peer) {
            continue;
        }
        let since = crate::pq_bundle_session::letters_on_node_since(now_ms);
        match state.store.outbox_has_letters_on_node(peer, since) {
            Ok(true) => {
                debug!(
                    peer = %hex::encode(peer),
                    "TASK-922: a session is up and letters to the peer lie on the node — \
                     asking which key it has now"
                );
                super::ask_for_part_b(peer, now, transport, events_tx, state).await;
            }
            Ok(false) => {}
            Err(e) => warn!(error = %e, "TASK-922: letters on the node not looked up"),
        }
    }
}
