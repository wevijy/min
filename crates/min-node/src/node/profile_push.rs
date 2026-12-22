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
//!
//! The avatar goes the same way: the app hands it over when a chat opens
//! (`NodeCommand::SendAvatar`), which is seldom when the pair's Link is up,
//! so the latest one waits here for that Link. Before, it went by the path
//! table, which no announce fills any more: it reached no contact of a pair.

use super::*;

/// Who is told and who is due.
#[derive(Default)]
pub(super) struct ProfilePush {
    /// Contacts told the current profile in this run.
    told: HashSet<[u8; ADDRESS_LEN]>,
    /// Contacts to tell at the next outbox tick.
    due: HashSet<[u8; ADDRESS_LEN]>,
    /// The latest avatar for a contact of a pair, until its Link is up.
    avatars: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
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

    /// TASK-864: `peer` was deleted here, or its pair began anew by a card:
    /// the other side may have deleted this node and its name with it, so
    /// what `peer` was told before counts no more. Its next Link tells it.
    pub(super) fn begin_anew(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.told.remove(peer);
        self.avatars.remove(peer);
    }

    /// Send `peer` the avatar once its pair can carry it; a later one
    /// replaces it.
    pub(super) fn avatar(&mut self, peer: [u8; ADDRESS_LEN], avatar: Vec<u8>) {
        self.avatars.insert(peer, avatar);
    }

    /// TASK-836: the avatar owed to `peer` went by its path; the pair's
    /// session need not carry it again.
    pub(super) fn avatar_carried(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.avatars.remove(peer);
    }
}

/// Whether `peer` is told: `Some(true)` a contact of a pair, `Some(false)`
/// none — no pair, or an open request — and `None` when the store cannot
/// say yet (locked).
pub(super) fn is_told(state: &NodeLoopState, peer: &[u8; ADDRESS_LEN]) -> Option<bool> {
    if !state.rendezvous.has(peer) {
        return Some(false);
    }
    state
        .store
        .is_contact_request(peer)
        .ok()
        .map(|request| !request)
}

/// Whether the pair's secure session with `peer` rides a live Link.
/// SIM-FIND-8: a dead Link is found before `encrypt_app` advances the
/// ratchet, as for any untracked secure send.
pub(super) fn session_ready(state: &NodeLoopState, peer: &[u8; ADDRESS_LEN]) -> bool {
    state.ratchet_registry.is_established(peer)
        && state
            .ratchet_registry
            .established_link_id(peer)
            .is_some_and(|lid| state.link_registry.derived_key(&lid).is_some())
}

/// One meta-LXMF to `peer` inside the pair's secure session, untracked.
async fn transmit<T: Transport>(
    clock: Clock,
    send_id: String,
    peer: [u8; ADDRESS_LEN],
    wire: Vec<u8>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let (store, registry) = transmit_secure_lxmf(
        clock,
        send_id,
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
    if !state.profile_push.due.is_empty() {
        let profile = crate::profile::encode_for_pair(identity_name, &state.device.profile_status);
        let due: Vec<_> = state.profile_push.due.drain().collect();
        for peer in due {
            match is_told(state, &peer) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    state.profile_push.due.insert(peer);
                    continue;
                }
            }
            if !session_ready(state, &peer) {
                state.profile_push.due.insert(peer);
                continue;
            }
            let wire = min_lxmf::build_profile(me, peer, clock.unix_secs_f64(), &profile);
            let send_id = format!("{PROFILE_SEND_ID}{}", hex::encode(peer));
            transmit(clock, send_id, peer, wire, transport, events_tx, state).await;
            // TASK-402: the version of the full photo beside the profile.
            if let Some(version) = state.photos.to_tell() {
                let wire = min_lxmf::build_photo(me, peer, clock.unix_secs_f64(), version);
                let send_id = format!("{PHOTO_SEND_ID}{}", hex::encode(peer));
                transmit(clock, send_id, peer, wire, transport, events_tx, state).await;
            }
            state.profile_push.told.insert(peer);
            debug!(peer = %hex::encode(peer), "TASK-619: profile sent");
        }
    }
    let waiting: Vec<_> = state.profile_push.avatars.keys().copied().collect();
    for peer in waiting {
        match is_told(state, &peer) {
            Some(true) => {}
            Some(false) => {
                state.profile_push.avatars.remove(&peer);
                continue;
            }
            None => continue,
        }
        if !session_ready(state, &peer) {
            continue;
        }
        let Some(avatar) = state.profile_push.avatars.remove(&peer) else {
            continue;
        };
        let wire = min_lxmf::build_avatar(me, peer, clock.unix_secs_f64(), &avatar);
        let send_id = format!("{AVATAR_SEND_ID}{}", hex::encode(peer));
        transmit(clock, send_id, peer, wire, transport, events_tx, state).await;
        // TASK-836: the session carried it; the owed row need not go.
        super::owed::forget_kind(&state.store, me, peer, super::owed::Kind::Avatar);
        debug!(peer = %hex::encode(peer), len = avatar.len(), "TASK-619: avatar sent");
    }
}

/// The send id of a profile send: its receipts name no message.
const PROFILE_SEND_ID: &str = "profile-";

/// The send id of an avatar send, likewise.
const AVATAR_SEND_ID: &str = "avatar-";

/// The send id of a photo-version send, likewise (TASK-402).
const PHOTO_SEND_ID: &str = "photo-";
