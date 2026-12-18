// SPDX-License-Identifier: Apache-2.0
//! TASK-402: the full profile photo, to contacts of a pair only.
//!
//! The micro-avatar stays the instant stand-in (one packet, `min:avatar`).
//! The full photo — at most [`MAX_PHOTO_BYTES`], cut by the app from the
//! same square — goes the way a file is pulled (`file_pull.rs`): the
//! contact asks for it itself, over the pair's Link, and gets it as a
//! Resource under the Link's AEAD and its post-quantum upgrade.
//!
//! - **Version.** With its profile (`profile_push.rs`) the node tells each
//!   contact of a pair the version of its photo, a separate meta-LXMF
//!   `min:photo`: the first [`PHOTO_HASH_LEN`] bytes of its SHA-256 and its
//!   size. Size `0` tells the photo is gone.
//! - **Pull.** A contact whose held version differs asks on the pair's Link
//!   (link request on [`PHOTO_PATH`], data = the hash) at the next outbox
//!   tick once the pair's session rides a live Link; once per version, and
//!   again only after [`ASK_WAIT`] with no answer.
//! - **Answer.** The owner serves only the Link a contact of a pair holds
//!   its session on, and only the version it holds now: a Resource of
//!   [`ANSWER_TAG`] ‖ hash ‖ photo. Anything else is met with silence.
//! - **Arrival.** The asker checks the answer against its question and the
//!   photo against the hash, then tells the app (`NodeEvent::ContactPhoto`);
//!   the app keeps the photo in its sealed files. At start the app tells
//!   the node which versions it holds ([`NodeCommand::ContactPhotoHeld`]),
//!   so a restart pulls nothing again.
//!
//! What is not here: a path through LoRa only. The node has no LoRa
//! interface of its own (`min-transport/src/interface_kind.rs`: TCP, Auto,
//! BLE), and a LoRa hop behind a TCP tunnel is invisible to the socket.

use super::*;
use min_lxmf::{PhotoVersion, MAX_PHOTO_BYTES, PHOTO_HASH_LEN};

/// The link request path of a photo pull.
pub const PHOTO_PATH: &[u8] = b"min:photo";

/// The path hash requests carry.
pub fn photo_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(PHOTO_PATH)
}

/// What an answer starts with, before the hash it answers.
const ANSWER_TAG: &[u8; 4] = b"MPH1";
/// The answer's header: the tag and the hash.
const ANSWER_HEADER_LEN: usize = ANSWER_TAG.len() + PHOTO_HASH_LEN;

/// How long an asked photo waits for its answer before it may be asked
/// again: a Resource of [`MAX_PHOTO_BYTES`] crosses Bluetooth in seconds.
const ASK_WAIT: Duration = Duration::from_secs(120);

/// The version of `photo`: its hash and size.
pub fn photo_version(photo: &[u8]) -> PhotoVersion {
    let mut hash = [0u8; PHOTO_HASH_LEN];
    hash.copy_from_slice(&min_identity::full_hash(photo)[..PHOTO_HASH_LEN]);
    PhotoVersion {
        hash,
        size: u32::try_from(photo.len()).unwrap_or(u32::MAX),
    }
}

/// The version that tells the photo is gone.
const GONE: PhotoVersion = PhotoVersion {
    hash: [0; PHOTO_HASH_LEN],
    size: 0,
};

/// A question out on a Link.
struct Asked {
    peer: [u8; ADDRESS_LEN],
    hash: [u8; PHOTO_HASH_LEN],
    at: tokio::time::Instant,
}

/// This node's photo and the photos of its contacts.
#[derive(Default)]
pub(super) struct Photos {
    /// This node's photo and its version.
    mine: Option<(Vec<u8>, PhotoVersion)>,
    /// The photo was removed in this run: contacts are told it is gone.
    gone: bool,
    /// The version of each contact's photo the app holds.
    held: HashMap<[u8; ADDRESS_LEN], [u8; PHOTO_HASH_LEN]>,
    /// Versions told by contacts and not held yet.
    wanted: HashMap<[u8; ADDRESS_LEN], PhotoVersion>,
    /// Questions out, by Link.
    asked: HashMap<[u8; min_packet::LINK_ID_LEN], Asked>,
}

impl Photos {
    /// Set this node's photo (`None` removes it). Whether it changed.
    pub(super) fn set_mine(&mut self, photo: Option<Vec<u8>>) -> bool {
        let photo = photo.filter(|p| !p.is_empty() && p.len() <= MAX_PHOTO_BYTES);
        let next = photo.map(|p| {
            let v = photo_version(&p);
            (p, v)
        });
        let changed = self.mine.as_ref().map(|(_, v)| v.hash) != next.as_ref().map(|(_, v)| v.hash);
        if changed && next.is_none() {
            self.gone = true;
        }
        if next.is_some() {
            self.gone = false;
        }
        self.mine = next;
        changed
    }

    /// What a contact is told with the profile: the version of this node's
    /// photo, that it is gone, or nothing when there never was one.
    pub(super) fn to_tell(&self) -> Option<PhotoVersion> {
        match &self.mine {
            Some((_, v)) => Some(*v),
            None => self.gone.then_some(GONE),
        }
    }

    /// The app holds `hash` of `peer`'s photo.
    pub(super) fn held(&mut self, peer: [u8; ADDRESS_LEN], hash: [u8; PHOTO_HASH_LEN]) {
        self.held.insert(peer, hash);
        if self.wanted.get(&peer).is_some_and(|v| v.hash == hash) {
            self.wanted.remove(&peer);
        }
    }

    /// `peer` told the version of its photo.
    pub(super) fn offered(
        &mut self,
        peer: [u8; ADDRESS_LEN],
        version: PhotoVersion,
        events_tx: &Option<EventSink>,
    ) {
        if version.size == 0 {
            self.wanted.remove(&peer);
            if self.held.remove(&peer).is_some() {
                emit(
                    events_tx,
                    NodeEvent::ContactPhoto {
                        peer_hash: peer,
                        photo: Vec::new(),
                    },
                );
            }
            return;
        }
        if self.held.get(&peer) == Some(&version.hash) {
            self.wanted.remove(&peer);
            return;
        }
        if version.size as usize > MAX_PHOTO_BYTES {
            debug!(peer = %hex::encode(peer), size = version.size, "TASK-402: photo over the ceiling, not pulled");
            return;
        }
        self.wanted.insert(peer, version);
    }

    /// Whether `raw`, completed on `link_id`, answers the question out on it.
    pub(super) fn claims(&self, link_id: &[u8; min_packet::LINK_ID_LEN], raw: &[u8]) -> bool {
        self.asked.get(link_id).is_some_and(|asked| {
            raw.len() >= ANSWER_HEADER_LEN
                && raw[..ANSWER_TAG.len()] == ANSWER_TAG[..]
                && raw[ANSWER_TAG.len()..ANSWER_HEADER_LEN] == asked.hash
        })
    }
}

/// Ask every contact whose photo is wanted, on its pair's Link, if that
/// Link is up and no question is out to it.
pub(super) async fn pull_due<T: Transport>(clock: Clock, transport: &T, state: &mut NodeLoopState) {
    let now = tokio::time::Instant::now();
    state
        .photos
        .asked
        .retain(|_, asked| now.duration_since(asked.at) < ASK_WAIT);
    let wanted: Vec<_> = state
        .photos
        .wanted
        .iter()
        .map(|(peer, v)| (*peer, v.hash))
        .collect();
    for (peer, hash) in wanted {
        if state.photos.asked.values().any(|a| a.peer == peer) {
            continue;
        }
        if super::profile_push::is_told(state, &peer) != Some(true)
            || !super::profile_push::session_ready(state, &peer)
        {
            continue;
        }
        let Some(link_id) = state.ratchet_registry.established_link_id(&peer) else {
            continue;
        };
        let (Some(role), Some(key)) = (
            state.link_registry.get(&link_id).map(|s| s.role),
            state.link_registry.derived_key(&link_id),
        ) else {
            continue;
        };
        // The answer comes as a Resource: the context exists before the request.
        state
            .resources
            .resource_links
            .entry(link_id)
            .or_insert_with(|| {
                ResourceLinkContext::new(
                    key.clone(),
                    link_id,
                    role,
                    state.link_registry.mtu(&link_id),
                )
            });
        let (pkt, _) = crate::link::state::build_request_packet(
            link_id,
            &key,
            role.tx_dir(),
            clock.unix_secs_f64(),
            photo_path_hash(),
            Some(hash.to_vec()),
        );
        transport.broadcast(pkt.to_bytes()).await;
        state.photos.asked.insert(
            link_id,
            Asked {
                peer,
                hash,
                at: now,
            },
        );
        info!(peer = %hex::encode(peer), "TASK-402: contact photo asked");
    }
}

/// A `min:photo` request on `link_id`: served to a contact of a pair on its
/// session's Link, for the version this node holds; silence otherwise.
pub(super) async fn serve<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    data: Option<&[u8]>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let peer = state
        .ratchet_registry
        .dest_for_link(&link_id)
        .filter(|peer| state.ratchet_registry.established_link_id(peer) == Some(link_id))
        .filter(|peer| super::profile_push::is_told(state, peer) == Some(true));
    let Some(peer) = peer else {
        debug!(link_id = %hex::encode(link_id), "TASK-402: photo asked on no contact's pair Link — silence");
        return;
    };
    let Some((photo, version)) = state.photos.mine.as_ref() else {
        return;
    };
    if data != Some(&version.hash[..]) {
        debug!(peer = %hex::encode(peer), "TASK-402: photo asked for another version — silence");
        return;
    }
    let mut wire = Vec::with_capacity(ANSWER_HEADER_LEN + photo.len());
    wire.extend_from_slice(ANSWER_TAG);
    wire.extend_from_slice(&version.hash);
    wire.extend_from_slice(photo);
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    for _ in 0..3 {
        match rctx.start_send_untracked(&wire, &random4(), &random4()) {
            Ok(Some((ctx, payload))) => {
                let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                transport.broadcast(pkt.to_bytes()).await;
                info!(peer = %hex::encode(peer), bytes = wire.len(), "TASK-402: photo served");
                return;
            }
            Ok(None) => return,
            Err(e) => warn!(error = %e, "TASK-402: photo start_send failed"),
        }
    }
}

/// The answer to this node's question on `link_id` (claimed by
/// [`Photos::claims`]): the photo, if it is the version asked.
pub(super) fn on_answer(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: &[u8],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(asked) = state.photos.asked.remove(&link_id) else {
        return;
    };
    let photo = &raw[ANSWER_HEADER_LEN..];
    if photo.is_empty() || photo.len() > MAX_PHOTO_BYTES || photo_version(photo).hash != asked.hash
    {
        warn!(peer = %hex::encode(asked.peer), "TASK-402: photo does not match its version — dropped");
        return;
    }
    state.photos.held.insert(asked.peer, asked.hash);
    if state
        .photos
        .wanted
        .get(&asked.peer)
        .is_some_and(|v| v.hash == asked.hash)
    {
        state.photos.wanted.remove(&asked.peer);
    }
    info!(peer = %hex::encode(asked.peer), bytes = photo.len(), "TASK-402: contact photo arrived");
    emit(
        events_tx,
        NodeEvent::ContactPhoto {
            peer_hash: asked.peer,
            photo: photo.to_vec(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-402: a version names its photo; a stranger's bytes or a
    /// version of another photo are no answer.
    #[test]
    fn an_answer_is_claimed_only_for_the_version_asked() {
        let photo = vec![7u8; 1000];
        let v = photo_version(&photo);
        let mut photos = Photos::default();
        let link = [1u8; 16];
        photos.asked.insert(
            link,
            Asked {
                peer: [2; ADDRESS_LEN],
                hash: v.hash,
                at: tokio::time::Instant::now(),
            },
        );
        let mut answer = ANSWER_TAG.to_vec();
        answer.extend_from_slice(&v.hash);
        answer.extend_from_slice(&photo);
        assert!(photos.claims(&link, &answer));
        assert!(!photos.claims(&[9u8; 16], &answer), "another Link");
        let other = photo_version(&[8u8; 1000]);
        let mut wrong = ANSWER_TAG.to_vec();
        wrong.extend_from_slice(&other.hash);
        assert!(!photos.claims(&link, &wrong), "another version");
    }

    /// TASK-402: a held version is not wanted again; a new one is.
    #[test]
    fn a_held_version_is_not_wanted() {
        let peer = [3u8; ADDRESS_LEN];
        let v = photo_version(&[1u8; 100]);
        let mut photos = Photos::default();
        photos.held(peer, v.hash);
        photos.offered(peer, v, &None);
        assert!(photos.wanted.is_empty());
        let next = photo_version(&[2u8; 100]);
        photos.offered(peer, next, &None);
        assert_eq!(photos.wanted.get(&peer), Some(&next));
    }
}
