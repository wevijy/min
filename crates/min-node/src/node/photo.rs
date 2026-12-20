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
//! - **Large (TASK-830).** The photo opened full screen, at most
//!   [`MAX_LARGE_PHOTO_BYTES`], cut by the app from the same square as the
//!   full photo and named by the full photo's version: nobody is told it
//!   exists, so it costs nothing until a person taps the avatar. The tap
//!   ([`NodeCommand::WantContactPhotoLarge`]) asks on the pair's Link the
//!   same way, the request data being the hash and [`ASK_LARGE`]; the
//!   answer is a Resource of [`LARGE_ANSWER_TAG`] ‖ hash ‖ photo. Once per
//!   version in a run; the app keeps it and does not ask again. An owner
//!   that has no large photo (a photo set before TASK-830, or an older
//!   build, whose `serve` takes only a bare hash) answers nothing, and the
//!   asker keeps the full photo.
//!
//! What is not here: a path through LoRa only. The node has no LoRa
//! interface of its own (`min-transport/src/interface_kind.rs`: TCP, Auto,
//! BLE), and a LoRa hop behind a TCP tunnel is invisible to the socket.

use super::*;
use min_lxmf::{PhotoVersion, MAX_LARGE_PHOTO_BYTES, MAX_PHOTO_BYTES, PHOTO_HASH_LEN};

/// The link request path of a photo pull.
pub const PHOTO_PATH: &[u8] = b"min:photo";

/// The path hash requests carry.
pub fn photo_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(PHOTO_PATH)
}

/// What an answer starts with, before the hash it answers.
const ANSWER_TAG: &[u8; 4] = b"MPH1";
/// TASK-830: what an answer with the large photo starts with.
const LARGE_ANSWER_TAG: &[u8; 4] = b"MPL1";
/// The answer's header: the tag and the hash.
const ANSWER_HEADER_LEN: usize = ANSWER_TAG.len() + PHOTO_HASH_LEN;

/// TASK-830: the byte after the hash in a request for the large photo. A
/// request of the bare hash asks for the full photo, as before.
const ASK_LARGE: u8 = 0x01;

/// Which photo a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Size {
    /// The full photo, pulled by itself once a version is told.
    Full,
    /// The large one, pulled when a person taps the avatar.
    Large,
}

impl Size {
    /// The tag its answer starts with.
    fn tag(self) -> &'static [u8; 4] {
        match self {
            Size::Full => ANSWER_TAG,
            Size::Large => LARGE_ANSWER_TAG,
        }
    }

    /// Its ceiling in bytes.
    fn ceiling(self) -> usize {
        match self {
            Size::Full => MAX_PHOTO_BYTES,
            Size::Large => MAX_LARGE_PHOTO_BYTES,
        }
    }
}

/// The data of a request for `size` of the version `hash`.
pub(super) fn ask_data(hash: [u8; PHOTO_HASH_LEN], size: Size) -> Vec<u8> {
    let mut data = hash.to_vec();
    if size == Size::Large {
        data.push(ASK_LARGE);
    }
    data
}

/// What a request's data asks for: the version and the size; `None` for
/// anything else.
pub(super) fn parse_ask(data: Option<&[u8]>) -> Option<([u8; PHOTO_HASH_LEN], Size)> {
    let data = data?;
    let size = match data.len() {
        PHOTO_HASH_LEN => Size::Full,
        n if n == PHOTO_HASH_LEN + 1 && data[PHOTO_HASH_LEN] == ASK_LARGE => Size::Large,
        _ => return None,
    };
    let mut hash = [0u8; PHOTO_HASH_LEN];
    hash.copy_from_slice(&data[..PHOTO_HASH_LEN]);
    Some((hash, size))
}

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
    size: Size,
    at: tokio::time::Instant,
}

/// This node's photo and the photos of its contacts.
#[derive(Default)]
pub(super) struct Photos {
    /// This node's photo and its version.
    mine: Option<(Vec<u8>, PhotoVersion)>,
    /// TASK-830: this node's large photo, of the same square as `mine`.
    mine_large: Option<Vec<u8>>,
    /// The photo was removed in this run: contacts are told it is gone.
    gone: bool,
    /// The version of each contact's photo the app holds.
    held: HashMap<[u8; ADDRESS_LEN], [u8; PHOTO_HASH_LEN]>,
    /// Versions told by contacts and not held yet.
    wanted: HashMap<[u8; ADDRESS_LEN], PhotoVersion>,
    /// Questions out, by Link: one at a time on a Link.
    asked: HashMap<[u8; min_packet::LINK_ID_LEN], Asked>,
    /// TASK-830: contacts whose large photo a person asked for.
    large_wanted: HashSet<[u8; ADDRESS_LEN]>,
    /// TASK-830: the version of each contact's large photo pulled in this run.
    large_held: HashMap<[u8; ADDRESS_LEN], [u8; PHOTO_HASH_LEN]>,
}

impl Photos {
    /// Set this node's photo (`None` removes it) and its large one (TASK-830;
    /// kept only beside a photo). Whether the photo changed.
    pub(super) fn set_mine(&mut self, photo: Option<Vec<u8>>, large: Option<Vec<u8>>) -> bool {
        let photo = photo.filter(|p| !p.is_empty() && p.len() <= MAX_PHOTO_BYTES);
        self.mine_large = large
            .filter(|l| !l.is_empty() && l.len() <= MAX_LARGE_PHOTO_BYTES)
            .filter(|_| photo.is_some());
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
        // TASK-830: a large photo asked for the old version is not pulled.
        self.large_wanted.remove(&peer);
        if version.size as usize > MAX_PHOTO_BYTES {
            debug!(peer = %hex::encode(peer), size = version.size, "TASK-402: photo over the ceiling, not pulled");
            return;
        }
        self.wanted.insert(peer, version);
    }

    /// TASK-830: a person asked for `peer`'s large photo — of the version
    /// whose full photo the app holds, once in a run.
    pub(super) fn want_large(&mut self, peer: [u8; ADDRESS_LEN]) {
        let Some(hash) = self.held.get(&peer) else {
            debug!(peer = %hex::encode(peer), "TASK-830: no photo held, the large one is not asked");
            return;
        };
        if self.large_held.get(&peer) == Some(hash) {
            return;
        }
        self.large_wanted.insert(peer);
    }

    /// Whether `raw`, completed on `link_id`, answers the question out on it.
    pub(super) fn claims(&self, link_id: &[u8; min_packet::LINK_ID_LEN], raw: &[u8]) -> bool {
        self.asked.get(link_id).is_some_and(|asked| {
            let tag = asked.size.tag();
            raw.len() >= ANSWER_HEADER_LEN
                && raw[..tag.len()] == tag[..]
                && raw[tag.len()..ANSWER_HEADER_LEN] == asked.hash
        })
    }

    /// What to ask now: the full photos wanted, then the large ones of the
    /// versions held (a full photo still coming goes first).
    fn due(&self) -> Vec<([u8; ADDRESS_LEN], [u8; PHOTO_HASH_LEN], Size)> {
        let full = self
            .wanted
            .iter()
            .map(|(peer, v)| (*peer, v.hash, Size::Full));
        let large = self
            .large_wanted
            .iter()
            .filter(|peer| !self.wanted.contains_key(*peer))
            .filter_map(|peer| self.held.get(peer).map(|hash| (*peer, *hash, Size::Large)));
        full.chain(large).collect()
    }
}

/// Ask every contact whose photo (or large photo, TASK-830) is wanted, on
/// its pair's Link, if that Link is up and no question is out to it.
pub(super) async fn pull_due<T: Transport>(clock: Clock, transport: &T, state: &mut NodeLoopState) {
    let now = tokio::time::Instant::now();
    state
        .photos
        .asked
        .retain(|_, asked| now.duration_since(asked.at) < ASK_WAIT);
    for (peer, hash, size) in state.photos.due() {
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
        if state.photos.asked.contains_key(&link_id) {
            continue;
        }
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
            Some(ask_data(hash, size)),
        );
        transport.broadcast(pkt.to_bytes()).await;
        state.photos.asked.insert(
            link_id,
            Asked {
                peer,
                hash,
                size,
                at: now,
            },
        );
        info!(peer = %hex::encode(peer), ?size, "TASK-402: contact photo asked");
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
    let Some((full, version)) = state.photos.mine.as_ref() else {
        return;
    };
    let Some((hash, size)) = parse_ask(data).filter(|(hash, _)| *hash == version.hash) else {
        debug!(peer = %hex::encode(peer), "TASK-402: photo asked for another version — silence");
        return;
    };
    let photo = match size {
        Size::Full => full,
        Size::Large => match state.photos.mine_large.as_ref() {
            Some(large) => large,
            None => {
                debug!(peer = %hex::encode(peer), "TASK-830: no large photo — silence");
                return;
            }
        },
    };
    let mut wire = Vec::with_capacity(ANSWER_HEADER_LEN + photo.len());
    wire.extend_from_slice(size.tag());
    wire.extend_from_slice(&hash);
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
                info!(peer = %hex::encode(peer), ?size, bytes = wire.len(), "TASK-402: photo served");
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
    if asked.size == Size::Large {
        on_large(asked, photo, events_tx, state);
        return;
    }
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

/// TASK-830: the large photo asked: kept only while the full photo of the
/// same version is the one held, so it never stands beside another face.
fn on_large(asked: Asked, photo: &[u8], events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    let photos = &mut state.photos;
    if photo.is_empty()
        || photo.len() > asked.size.ceiling()
        || photos.held.get(&asked.peer) != Some(&asked.hash)
    {
        warn!(peer = %hex::encode(asked.peer), "TASK-830: large photo of no held version — dropped");
        return;
    }
    photos.large_held.insert(asked.peer, asked.hash);
    photos.large_wanted.remove(&asked.peer);
    info!(peer = %hex::encode(asked.peer), bytes = photo.len(), "TASK-830: contact large photo arrived");
    emit(
        events_tx,
        NodeEvent::ContactPhotoLarge {
            peer_hash: asked.peer,
            version: asked.hash,
            photo: photo.to_vec(),
        },
    );
}

/// TASK-830: the answer to a large-photo request is ONE Resource of the
/// header and the photo, and a Resource carries one segment of at most
/// [`min_resource::consts::MAX_EFFICIENT_SIZE`] bytes (`sender.rs`: over
/// it, `NeedsSegmentation`). A photo at the ceiling must fit, or a photo the
/// app may set would never be served.
const _: () =
    assert!(ANSWER_HEADER_LEN + MAX_LARGE_PHOTO_BYTES <= min_resource::consts::MAX_EFFICIENT_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-830: a large photo of one byte over [`MAX_LARGE_PHOTO_BYTES`]
    /// is refused on receipt — no event, nothing held — though it is the
    /// version asked; the control, a photo at the ceiling, is taken.
    #[test]
    fn a_large_photo_over_the_ceiling_is_refused_on_receipt() {
        let peer = [7u8; ADDRESS_LEN];
        let full = photo_version(&[1u8; 100]);
        let asked = || Asked {
            peer,
            hash: full.hash,
            size: Size::Large,
            at: tokio::time::Instant::now(),
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let sink = Some(EventSink::test(tx));
        let mut state =
            crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state([0; ADDRESS_LEN]);
        state.photos.held(peer, full.hash);

        on_large(
            asked(),
            &vec![0u8; MAX_LARGE_PHOTO_BYTES + 1],
            &sink,
            &mut state,
        );
        assert!(
            rx.try_recv().is_err(),
            "one byte over the ceiling: no event"
        );
        assert!(state.photos.large_held.is_empty(), "nothing held");

        on_large(
            asked(),
            &vec![0u8; MAX_LARGE_PHOTO_BYTES],
            &sink,
            &mut state,
        );
        match rx.try_recv() {
            Ok(NodeEvent::ContactPhotoLarge { photo, .. }) => {
                assert_eq!(
                    photo.len(),
                    MAX_LARGE_PHOTO_BYTES,
                    "the control is taken whole"
                )
            }
            other => panic!("the photo at the ceiling must arrive: {other:?}"),
        }
        assert_eq!(state.photos.large_held.get(&peer), Some(&full.hash));
    }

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
                size: Size::Full,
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

    /// TASK-830: the bare hash asks for the full photo, as an older build
    /// asks; the hash and [`ASK_LARGE`] for the large one; nothing else
    /// reads as a question.
    #[test]
    fn a_request_names_the_size_it_wants() {
        let hash = [5u8; PHOTO_HASH_LEN];
        assert_eq!(parse_ask(Some(&hash)), Some((hash, Size::Full)));
        assert_eq!(ask_data(hash, Size::Full), hash.to_vec());
        let large = ask_data(hash, Size::Large);
        assert_eq!(large.len(), PHOTO_HASH_LEN + 1);
        assert_eq!(parse_ask(Some(&large)), Some((hash, Size::Large)));
        let mut odd = large.clone();
        odd[PHOTO_HASH_LEN] = 0x02;
        assert_eq!(parse_ask(Some(&odd)), None, "an unknown size");
        assert_eq!(parse_ask(Some(&hash[..15])), None, "a short hash");
        assert_eq!(parse_ask(None), None);
    }

    /// TASK-830: the large photo is wanted only for a version held, once,
    /// and its answer is claimed only by its own tag.
    #[test]
    fn the_large_photo_is_wanted_for_a_held_version_only() {
        let peer = [4u8; ADDRESS_LEN];
        let v = photo_version(&[1u8; 100]);
        let mut photos = Photos::default();
        photos.want_large(peer);
        assert!(photos.large_wanted.is_empty(), "no full photo held");
        photos.held(peer, v.hash);
        photos.want_large(peer);
        assert_eq!(photos.due(), vec![(peer, v.hash, Size::Large)]);
        photos.large_held.insert(peer, v.hash);
        photos.large_wanted.clear();
        photos.want_large(peer);
        assert!(photos.large_wanted.is_empty(), "pulled once in a run");
        let link = [6u8; 16];
        photos.asked.insert(
            link,
            Asked {
                peer,
                hash: v.hash,
                size: Size::Large,
                at: tokio::time::Instant::now(),
            },
        );
        let mut full = ANSWER_TAG.to_vec();
        full.extend_from_slice(&v.hash);
        assert!(
            !photos.claims(&link, &full),
            "a full answer to a large question"
        );
        let mut large = LARGE_ANSWER_TAG.to_vec();
        large.extend_from_slice(&v.hash);
        assert!(photos.claims(&link, &large));
    }
}
