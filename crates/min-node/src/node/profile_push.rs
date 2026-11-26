// SPDX-License-Identifier: Apache-2.0
//! TASK-619: this node's profile — its name and status — to its contacts
//! over the pair, now that no announce carries it (TASK-592).
//!
//! A contact is told when a Link of the pair comes up and it was not told
//! the current profile in this run, again after the profile changes, and
//! when its request is accepted. The profile goes as one empty meta-LXMF
//! (`min:profile`) inside the pair's secure session on its Link — one
//! packet, unicast; the receiver keeps the latest by the signed timestamp. Nothing is queued while a
//! contact is away: its next Link tells it, so only the latest profile
//! ever goes. Who took this node's card and was not accepted is not told —
//! the card already named this node, and the status is for contacts.

use super::*;

/// Who is told and who is due.
#[derive(Default)]
pub(super) struct ProfilePush {
    /// Contacts told the current profile in this run.
    told: HashSet<[u8; ADDRESS_LEN]>,
    /// Contacts to tell at the next outbox tick.
    due: HashSet<[u8; ADDRESS_LEN]>,
}

impl ProfilePush {
    /// A Link of the pair with `peer` came up.
    pub(super) fn link_up(&mut self, peer: [u8; ADDRESS_LEN]) {
        if !self.told.contains(&peer) {
            self.due.insert(peer);
        }
    }

    /// The profile changed: everyone told is due again.
    pub(super) fn changed(&mut self) {
        self.due.extend(self.told.drain());
    }

    /// `peer`'s request was accepted: it hears the profile now.
    pub(super) fn accepted(&mut self, peer: [u8; ADDRESS_LEN]) {
        self.told.remove(&peer);
        self.due.insert(peer);
    }
}

/// Tell every due contact, inside the pair's secure session on its Link —
/// unicast, as a message travels, never a broadcast every neighbour hears.
/// One that cannot be told yet — no session or Link up yet, the store
/// locked — stays due; one that is no contact of a pair, or an open
/// request, is dropped.
pub(super) async fn send_due<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    identity_name: &str,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.profile_push.due.is_empty() {
        return;
    }
    let profile = crate::profile::encode_for_pair(identity_name, &state.device.profile_status);
    let due: Vec<_> = state.profile_push.due.drain().collect();
    for peer in due {
        if !state.rendezvous.has(&peer) {
            continue;
        }
        match state.store.is_contact_request(&peer) {
            Ok(false) => {}
            Ok(true) => continue,
            Err(_) => {
                state.profile_push.due.insert(peer);
                continue;
            }
        }
        // SIM-FIND-8: a dead Link is found before `encrypt_app` advances
        // the ratchet, as for any untracked secure send.
        let ready = state.ratchet_registry.is_established(&peer)
            && state
                .ratchet_registry
                .established_link_id(&peer)
                .is_some_and(|lid| state.link_registry.derived_key(&lid).is_some());
        if !ready {
            state.profile_push.due.insert(peer);
            continue;
        }
        let wire = min_lxmf::build_profile(me, peer, clock.unix_secs_f64(), &profile);
        let (store, registry) = transmit_secure_lxmf(
            clock,
            format!("{PROFILE_SEND_ID}{}", hex::encode(peer)),
            peer,
            wire,
            false,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            None,
            state,
        )
        .await;
        state.store = store;
        state.ratchet_registry = registry;
        state.profile_push.told.insert(peer);
        debug!(peer = %hex::encode(peer), "TASK-619: profile sent");
    }
}

/// The send id of a profile send: its receipts name no message.
const PROFILE_SEND_ID: &str = "profile-";
