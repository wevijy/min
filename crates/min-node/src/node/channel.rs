// SPDX-License-Identifier: Apache-2.0
//! `CHANNEL-S1`, network half: hosting a channel and fetching its
//! card (design `CHANNEL-DISCOVERY`). `CHANNEL-S2`:
//! the host keeps the channel's posts and serves them after a reader's
//! cursor on [`POSTS_PATH`]; nothing is pushed. `CHANNEL-S3`:
//! the host uploads posts to a propagation node's archive, which
//! answers the same two requests on its `lxmf.propagation` Links.
//! `CHANNEL-S4`: every channel heard, fetched or read from a
//! catalog is recorded as found; a propagation node answers [`CATALOG_PATH`]
//! with the cards of the channels it archives.
//! `CHANNEL-S5`: a private channel's host keeps its membership
//! ([`crate::channel::member::Membership`]) and answers a join, uploaded on the
//! channel Link, with its content keys or a refusal; a member keeps the keys
//! and opens pulled posts with them.
//! Hosted channels, their posts and the keys of joined channels are
//! written to the node's store on each change and restored at node start.
//!
//! The host announces the channel's `min.channel` address under the channel
//! key with a `0x04` pointer, answers a Link to it with the same key and
//! serves the card as a Resource on the request [`CARD_PATH`]. A reader opens
//! a Link to the address with the core key the announce carried, asks for the
//! card and accepts it only through [`crate::channel::card::accept_fetched`]:
//! the announce proves neither the address nor the card, the card does.
//!
//! The Link stays classical: it carries only public, hybrid-signed bytes, and
//! the address it goes to is plain in the LR already.

use super::*;
use crate::channel::archive::Verdict;
use crate::channel::card::{ChannelCard, ChannelKind, FetchExpectation};
use crate::channel::member::{ContentKey, Membership};
use crate::channel::post::{Cursor, POSTS_PATH};
use crate::channel::readers::Sketch;
use std::collections::VecDeque;

/// How long a fetch may take, from the LR to the last byte of the card.
pub(super) const CARD_FETCH_TTL: Duration = Duration::from_secs(30);
/// Channels one node hosts at most.
pub(super) const MAX_HOSTED_CHANNELS: usize = 16;
/// Card fetches and post pulls in flight at most.
pub(super) const MAX_CARD_FETCHES: usize = 16;
/// Posts one hosted channel keeps; the oldest goes first. Persistence and the
/// PN archive come with S3–S4.
pub(super) const MAX_POSTS_PER_CHANNEL: usize = 1024;
/// Request path of the card.
pub const CARD_PATH: &[u8] = b"/card";
/// Request path of a propagation node's catalog.
pub const CATALOG_PATH: &[u8] = b"/catalog";
/// Request path of an archive's reader sketch of a channel (`CHANNEL-S8`).
pub const READERS_PATH: &[u8] = b"/readers";
/// Cards one catalog answer carries at most.
pub(super) const MAX_CATALOG_CARDS: usize = 64;

type PathHash = [u8; min_packet::request::TRUNCATED_HASH_LEN];

fn card_path_hash() -> PathHash {
    min_packet::request::truncated_hash(CARD_PATH)
}

fn posts_path_hash() -> PathHash {
    min_packet::request::truncated_hash(POSTS_PATH)
}

fn catalog_path_hash() -> PathHash {
    min_packet::request::truncated_hash(CATALOG_PATH)
}

fn readers_path_hash() -> PathHash {
    min_packet::request::truncated_hash(READERS_PATH)
}

struct HostedChannel {
    key: Arc<PrivateIdentity>,
    dest: Destination,
    card: Vec<u8>,
    parsed: ChannelCard,
    pointer: Vec<u8>,
    /// Posts in publish order, at most [`MAX_POSTS_PER_CHANNEL`].
    posts: VecDeque<Vec<u8>>,
    /// Last seq per publisher.
    last_seq: HashMap<[u8; ADDRESS_LEN], u64>,
    /// Keys and members of a private channel; `None` for a public one.
    membership: Option<Membership>,
}

/// What a fetch Link is for.
enum Purpose {
    Card(FetchExpectation),
    /// Posts past a cursor, checked against `card`; `request` is the
    /// encoded channel ‖ cursor.
    Posts {
        card: Box<ChannelCard>,
        request: Vec<u8>,
        /// TASK-246: a private channel's pull that meets a post sealed under
        /// a key we lack asks for the keys again once, then pulls again.
        refresh: Option<Refresh>,
    },
    /// An upload to the archive of `node`, answered by a verdict.
    Archive {
        node: [u8; ADDRESS_LEN],
        upload: Vec<u8>,
    },
    /// The catalog of a propagation node; the fetch's `channel` is the node.
    Catalog,
    /// A join of a private channel as `me`, answered by keys or a refusal.
    Join {
        me: Arc<PrivateIdentity>,
        upload: Vec<u8>,
        /// TASK-246: the pull that asked for the keys again, answered once
        /// the keys are in or refused.
        then_pull: Option<Box<Repull>>,
    },
    /// The reader sketch the archive `node` keeps of a hosted channel.
    Readers {
        node: [u8; ADDRESS_LEN],
    },
}

/// Who asks for the keys again, and where the pull went.
struct Refresh {
    me: Arc<PrivateIdentity>,
    target: [u8; ADDRESS_LEN],
    link_key: [u8; 64],
}

/// A pull waiting on new keys: pulled again with them, or answered from
/// `raw`, the bundle it got, when the host refuses.
struct Repull {
    card: Box<ChannelCard>,
    request: Vec<u8>,
    target: [u8; ADDRESS_LEN],
    link_key: [u8; 64],
    raw: Vec<u8>,
}

/// What goes out once the Link is up.
enum Ask {
    Request(PathHash, Vec<u8>),
    Upload(Vec<u8>),
}

impl Purpose {
    fn ask(&self, channel: &[u8; ADDRESS_LEN]) -> Ask {
        match self {
            Purpose::Card(_) => Ask::Request(card_path_hash(), channel.to_vec()),
            Purpose::Posts { request, .. } => Ask::Request(posts_path_hash(), request.clone()),
            Purpose::Archive { upload, .. } | Purpose::Join { upload, .. } => {
                Ask::Upload(upload.clone())
            }
            Purpose::Catalog => Ask::Request(catalog_path_hash(), Vec::new()),
            Purpose::Readers { .. } => Ask::Request(readers_path_hash(), channel.to_vec()),
        }
    }

    /// Uploads are never merged: each carries its own post or join. Nor are
    /// sketch fetches: each asks another node.
    fn same_kind(&self, other: &Purpose) -> bool {
        matches!(
            (self, other),
            (Purpose::Card(_), Purpose::Card(_))
                | (Purpose::Posts { .. }, Purpose::Posts { .. })
                | (Purpose::Catalog, Purpose::Catalog)
        )
    }
}

fn fetch_failed(channel: [u8; ADDRESS_LEN], purpose: &Purpose, reason: String) -> NodeEvent {
    match purpose {
        Purpose::Card(_) => NodeEvent::ChannelCardFailed {
            destination_hash: channel,
            reason,
        },
        Purpose::Posts { .. } => NodeEvent::ChannelPullFailed {
            destination_hash: channel,
            reason,
        },
        Purpose::Archive { node, .. } => NodeEvent::ChannelArchiveFailed {
            destination_hash: channel,
            node: *node,
            reason,
        },
        Purpose::Catalog => NodeEvent::ChannelCatalogFailed {
            node: channel,
            reason,
        },
        Purpose::Join {
            then_pull: Some(_), ..
        } => NodeEvent::ChannelPullFailed {
            destination_hash: channel,
            reason: format!("asking for the keys again: {reason}"),
        },
        Purpose::Join { .. } => NodeEvent::ChannelJoinFailed {
            destination_hash: channel,
            reason,
        },
        Purpose::Readers { .. } => NodeEvent::ChannelReadersFailed {
            destination_hash: channel,
            reason,
        },
    }
}

enum FetchPhase {
    AwaitingLinkProof(Box<crate::link::initiator::PendingLink>),
    AwaitingAnswer {
        req_wire: Vec<u8>,
        last_req_sent: tokio::time::Instant,
        attempts: u32,
    },
}

struct Fetch {
    channel: [u8; ADDRESS_LEN],
    purpose: Purpose,
    created_at: tokio::time::Instant,
    phase: FetchPhase,
    lr_wire: Vec<u8>,
    last_lr_sent: tokio::time::Instant,
    lr_attempts: u32,
}

/// Hosted channels and card fetches of one node.
#[derive(Default)]
pub(super) struct Channels {
    hosted: HashMap<[u8; ADDRESS_LEN], HostedChannel>,
    fetches: HashMap<[u8; min_packet::LINK_ID_LEN], Fetch>,
    /// Link and path of every answer that went out: one Resource per path
    /// per Link, so a repeated request costs a packet, not another Resource.
    served: HashSet<([u8; min_packet::LINK_ID_LEN], PathHash)>,
    /// Content keys of private channels this node joined, newest first.
    member_keys: HashMap<[u8; ADDRESS_LEN], Zeroizing<Vec<ContentKey>>>,
    /// Week tokens of readers who pulled a channel from this node, hosted
    /// or archived (`CHANNEL-S8`). In memory only.
    readers: HashMap<[u8; ADDRESS_LEN], Sketch>,
    /// Sketches of hosted channels fetched from archives, by archive node:
    /// a newer fetch from the same node replaces its sketch.
    remote_readers: HashMap<[u8; ADDRESS_LEN], HashMap<[u8; ADDRESS_LEN], Sketch>>,
}

impl Channels {
    pub(super) fn hosts(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.hosted.contains_key(dest)
    }

    pub(super) fn key_for(&self, dest: &[u8; ADDRESS_LEN]) -> Option<&PrivateIdentity> {
        self.hosted.get(dest).map(|h| h.key.as_ref())
    }

    /// `Some(verifies)` when `lp` answers a fetch of ours.
    pub(super) fn lp_matches(&self, lp: &min_packet::link::LinkProof) -> Option<bool> {
        self.fetches.get(&lp.link_id).map(|f| match &f.phase {
            FetchPhase::AwaitingLinkProof(pending) => {
                crate::link::initiator::complete_initiated_link(pending, lp).is_some()
            }
            // A duplicate LP: the pending half is spent, the arm keeps the fetch.
            FetchPhase::AwaitingAnswer { .. } => true,
        })
    }

    pub(super) fn awaits_fetch(&self, link_id: &[u8; min_packet::LINK_ID_LEN]) -> bool {
        self.fetches.contains_key(link_id)
    }
}

/// `NodeCommand::HostChannel`: host `card` under `key` and announce it.
pub(super) async fn host<T: Transport>(
    key: Arc<PrivateIdentity>,
    card: Vec<u8>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let refuse = |reason: String| {
        warn!(%reason, "CHANNEL-S1: channel not hosted");
        emit(events_tx, NodeEvent::ChannelHostRefused { reason });
    };
    let parsed = match crate::channel::card::verify_card(&card) {
        Ok(parsed) => parsed,
        Err(e) => return refuse(e.to_string()),
    };
    if parsed.channel.hash() != key.hash() {
        return refuse("the card is of another channel key".into());
    }
    let dest = parsed.destination();
    if !state.channels.hosts(&dest.hash) && state.channels.hosted.len() >= MAX_HOSTED_CHANNELS {
        return refuse(format!("{MAX_HOSTED_CHANNELS} channels are hosted already"));
    }
    let pointer = crate::channel::card::encode_pointer(&parsed, &card);
    info!(
        channel = %hex::encode(dest.hash),
        card_bytes = card.len(),
        "CHANNEL-S1: channel hosted"
    );
    let dest_hash = dest.hash;
    // A new card of a hosted channel keeps its posts, counters and members.
    let (posts, last_seq, membership, dropped) = state
        .channels
        .hosted
        .remove(&dest_hash)
        .map(|h| {
            let dropped = dropped_publishers(&h.parsed, &parsed);
            (h.posts, h.last_seq, h.membership, dropped)
        })
        .unwrap_or_default();
    let now_s = clock.unix_secs();
    let mut membership = match parsed.kind {
        ChannelKind::Private => Some(membership.unwrap_or_else(|| Membership::new(now_s))),
        ChannelKind::Public => None,
    };
    // CHANNEL-S6: an admin taken off the list stops being a member too, and
    // the key rotates, so it reads nothing that follows.
    let mut rotated = None;
    if let Some(membership) = membership.as_mut() {
        let mut removed = false;
        for lxmf in &dropped {
            removed |= membership.remove(lxmf, now_s);
        }
        if removed {
            rotated = Some(membership.member_count());
        }
    }
    state.channels.hosted.insert(
        dest_hash,
        HostedChannel {
            key,
            dest,
            card,
            parsed,
            pointer,
            posts,
            last_seq,
            membership,
        },
    );
    store_hosted(&dest_hash, state);
    emit(
        events_tx,
        NodeEvent::ChannelHosted {
            destination_hash: dest_hash,
        },
    );
    if let Some(members) = rotated {
        info!(channel = %hex::encode(dest_hash), "CHANNEL-S6: admin removed, key rotated");
        emit(
            events_tx,
            NodeEvent::ChannelKeyRotated {
                destination_hash: dest_hash,
                members,
            },
        );
    }
    announce(Some(dest_hash), clock, transport, events_tx, state).await;
}

/// `lxmf.delivery` addresses of the publishers `old` lists and `new` does not.
fn dropped_publishers(old: &ChannelCard, new: &ChannelCard) -> Vec<[u8; ADDRESS_LEN]> {
    old.publishers
        .iter()
        .filter(|p| new.publishers.iter().all(|n| n.hash() != p.hash()))
        .filter_map(|p| Destination::single_input(p, "lxmf", &["delivery"]).ok())
        .map(|d| d.hash)
        .collect()
}

/// Announce hosted channels: `only` one of them, or all on the announce tick.
/// Under the node's one announce limiter.
pub(super) async fn announce<T: Transport>(
    only: Option<[u8; ADDRESS_LEN]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let wires: Vec<Vec<u8>> = state
        .channels
        .hosted
        .values()
        .filter(|h| only.is_none_or(|d| d == h.dest.hash))
        .map(|h| {
            crate::handlers::announce_wire_observed(
                &build_self_announce(&h.key, &h.pointer, &h.dest, clock),
                "channel",
            )
        })
        .collect();
    for raw in wires {
        let bytes = raw.len() as u64;
        let now = clock.now();
        if !state.announce.announce_limiter.can_send(now, bytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            warn!("announce rate-cap hit, skipping channel announce");
            continue;
        }
        if transport.broadcast(raw).await > 0 {
            state.announce.announce_limiter.record_sent(now, bytes);
        }
    }
}

/// `NodeCommand::PublishChannelPost`: add a post by `publisher` to a hosted
/// channel. It waits there for pulls; nothing is sent.
pub(super) fn publish(
    channel: [u8; ADDRESS_LEN],
    publisher: &PrivateIdentity,
    body: &[u8],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let refuse = |reason: String| {
        warn!(%reason, "CHANNEL-S2: post not published");
        emit(
            events_tx,
            NodeEvent::ChannelPostRefused {
                destination_hash: channel,
                reason,
            },
        );
    };
    let Some(hosted) = state.channels.hosted.get_mut(&channel) else {
        return refuse("the channel is not hosted here".into());
    };
    let publisher_hash = publisher.hash();
    let seq = hosted.last_seq.get(&publisher_hash).copied().unwrap_or(0) + 1;
    let created_at = clock.unix_secs();
    let sealed = match &hosted.membership {
        Some(membership) => crate::channel::post::seal_post_with_key(
            &hosted.parsed,
            membership.current_key(),
            publisher,
            seq,
            created_at,
            body,
        ),
        None => crate::channel::post::seal_post(&hosted.parsed, publisher, seq, created_at, body),
    };
    let post = match sealed {
        Ok(post) => post,
        Err(e) => return refuse(e.to_string()),
    };
    hosted.last_seq.insert(publisher_hash, seq);
    if hosted.posts.len() >= MAX_POSTS_PER_CHANNEL {
        hosted.posts.pop_front();
    }
    hosted.posts.push_back(post.clone());
    store_post(&channel, &post, state);
    info!(
        channel = %hex::encode(channel),
        seq,
        bytes = post.len(),
        "CHANNEL-S2: post published"
    );
    emit(
        events_tx,
        NodeEvent::ChannelPostPublished {
            destination_hash: channel,
            publisher: publisher_hash,
            seq,
            post,
        },
    );
}

/// `NodeCommand::FetchChannelCard`: open a Link to `channel` and ask for the
/// card the pointer named by `card_hash`.
pub(super) async fn fetch<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    card_hash: [u8; 32],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(link_key) = state
        .paths
        .path_table
        .get(&channel)
        .map(|e| e.public_identity.to_bytes())
    else {
        emit(
            events_tx,
            NodeEvent::ChannelCardFailed {
                destination_hash: channel,
                reason: "no announce of this channel".into(),
            },
        );
        return;
    };
    let expect = FetchExpectation {
        channel_hash: channel,
        link_key,
        card_hash,
    };
    start(
        channel,
        channel,
        link_key,
        Purpose::Card(expect),
        transport,
        events_tx,
        state,
    )
    .await;
}

/// `NodeCommand::PullChannelPosts`: open a Link to the channel of `card`, or
/// to the archive `from`, and ask for the posts after `cursor`. The card
/// names the host's Link key, so no announce of the channel is needed; an
/// archive's key comes from its announce.
#[allow(clippy::too_many_arguments)]
pub(super) async fn pull<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    cursor: &Cursor,
    from: Option<[u8; ADDRESS_LEN]>,
    me: &Arc<PrivateIdentity>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let fail = |reason: String| {
        emit(
            events_tx,
            NodeEvent::ChannelPullFailed {
                destination_hash: channel,
                reason,
            },
        );
    };
    let card = match crate::channel::card::verify_card(card) {
        Ok(card) => card,
        Err(e) => return fail(e.to_string()),
    };
    if card.destination().hash != channel {
        return fail("the card is of another channel".into());
    }
    // CHANNEL-S8: the week token is counted wherever the posts come from.
    let token = crate::channel::readers::week_token(
        &crate::channel::readers::reader_secret(me),
        &channel,
        crate::channel::readers::week_of(clock.unix_secs()),
    );
    let Some(request) = crate::channel::post::encode_posts_request(&channel, cursor, Some(&token))
    else {
        return fail("the cursor is too long".into());
    };
    let (target, link_key) = match from {
        None => (channel, card.channel.to_bytes()),
        Some(node) => match state.paths.path_table.get(&node) {
            Some(entry) => (node, entry.public_identity.to_bytes()),
            None => return fail("no announce of the archive node".into()),
        },
    };
    let refresh = (card.kind == ChannelKind::Private).then(|| Refresh {
        me: me.clone(),
        target,
        link_key,
    });
    let purpose = Purpose::Posts {
        card: Box::new(card),
        request,
        refresh,
    };
    start(
        channel, target, link_key, purpose, transport, events_tx, state,
    )
    .await;
}

/// `NodeCommand::ArchiveChannelPost`: upload a post of a hosted channel to
/// the archive of `node`, stamped at the price the node announced (our own
/// `stamp_cost` when it announced none).
pub(super) fn archive(
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    post: Vec<u8>,
    propagation: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let fail = |reason: String| {
        warn!(%reason, "CHANNEL-S3: post not archived");
        emit(
            events_tx,
            NodeEvent::ChannelArchiveFailed {
                destination_hash: channel,
                node,
                reason,
            },
        );
    };
    let Some(hosted) = state.channels.hosted.get(&channel) else {
        return fail("the channel is not hosted here".into());
    };
    if let Err(e) = crate::channel::post::verify_post(&post, &hosted.parsed) {
        return fail(e.to_string());
    }
    let body = crate::channel::archive::upload_body(&hosted.card, &post);
    let Some(entry) = state.paths.path_table.get(&node) else {
        return fail("no announce of the archive node".into());
    };
    let link_key = entry.public_identity.to_bytes();
    let announced = crate::pn_announce::decode(&entry.app_data);
    if announced.as_ref().is_some_and(|pn| !pn.enabled) {
        return fail("the node keeps no mail".into());
    }
    let cost = announced.map_or(propagation.stamp_cost, |pn| pn.stamp_cost);
    // A cost from a stranger's announce: above the ceiling the stamp search
    // would not end (see the offline upload in `node.rs`).
    if cost > crate::config::MAX_ACCEPTED_STAMP_COST {
        return fail(format!("the node asks for stamp cost {cost}"));
    }
    // TASK-279: the work is done off the loop; `finish_archive` uploads.
    let material = crate::stamp::envelope_stamp_material(&body);
    let archive = StampedArchive {
        channel,
        node,
        link_key,
        body,
    };
    state
        .propagation
        .stamps
        .spawn(vec![material], cost, FollowUp::Archive(archive));
}

/// TASK-279: an archive upload waiting for its stamp.
pub(super) struct StampedArchive {
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    link_key: [u8; 64],
    body: Vec<u8>,
}

/// The stamp of `archive` is worked: upload the stamped body to the node.
pub(super) async fn finish_archive<T: Transport>(
    archive: StampedArchive,
    stamps: Result<Vec<[u8; crate::stamp::STAMP_SIZE]>, String>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let StampedArchive {
        channel,
        node,
        link_key,
        mut body,
    } = archive;
    let stamp = match stamps.as_deref() {
        Ok([stamp]) => *stamp,
        other => {
            let reason = format!("stamp work failed: {:?}", other.err());
            warn!(%reason, "CHANNEL-S3: post not archived");
            emit(
                events_tx,
                NodeEvent::ChannelArchiveFailed {
                    destination_hash: channel,
                    node,
                    reason,
                },
            );
            return;
        }
    };
    body.extend_from_slice(&stamp);
    let purpose = Purpose::Archive { node, upload: body };
    start(
        channel, node, link_key, purpose, transport, events_tx, state,
    )
    .await;
}

/// `NodeCommand::FetchChannelCatalog`: open a Link to the propagation node
/// `node` and ask for the cards it archives.
pub(super) async fn fetch_catalog<T: Transport>(
    node: [u8; ADDRESS_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(link_key) = state
        .paths
        .path_table
        .get(&node)
        .map(|e| e.public_identity.to_bytes())
    else {
        emit(
            events_tx,
            NodeEvent::ChannelCatalogFailed {
                node,
                reason: "no announce of the node".into(),
            },
        );
        return;
    };
    start(
        node,
        node,
        link_key,
        Purpose::Catalog,
        transport,
        events_tx,
        state,
    )
    .await;
}

/// `NodeCommand::JoinChannel`: open a Link to the private channel of `card`
/// and upload a join signed as `me`. The card names the host's Link key.
pub(super) async fn join<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    invite: Option<&[u8]>,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let fail = |reason: String| {
        emit(
            events_tx,
            NodeEvent::ChannelJoinFailed {
                destination_hash: channel,
                reason,
            },
        );
    };
    let card = match crate::channel::card::verify_card(card) {
        Ok(card) => card,
        Err(e) => return fail(e.to_string()),
    };
    if card.destination().hash != channel {
        return fail("the card is of another channel".into());
    }
    if card.kind != ChannelKind::Private {
        return fail("the channel is not private".into());
    }
    let purpose = Purpose::Join {
        me: me.clone(),
        upload: crate::channel::member::build_join(me, &channel, invite),
        then_pull: None,
    };
    let link_key = card.channel.to_bytes();
    start(
        channel, channel, link_key, purpose, transport, events_tx, state,
    )
    .await;
}

/// `NodeCommand::RemoveChannelMember`: remove a member of a private channel
/// hosted here and rotate its key.
pub(super) fn remove_member(
    channel: [u8; ADDRESS_LEN],
    member: &[u8; ADDRESS_LEN],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let membership = state
        .channels
        .hosted
        .get_mut(&channel)
        .and_then(|h| h.membership.as_mut());
    let Some(membership) = membership else {
        emit(
            events_tx,
            NodeEvent::ChannelMemberRemoveFailed {
                destination_hash: channel,
                reason: "no private channel of this address is hosted here".into(),
            },
        );
        return;
    };
    let event = if membership.remove(member, clock.unix_secs()) {
        info!(channel = %hex::encode(channel), "CHANNEL-S5: member removed, key rotated");
        let members = membership.member_count();
        store_state(&channel, state);
        NodeEvent::ChannelKeyRotated {
            destination_hash: channel,
            members,
        }
    } else {
        NodeEvent::ChannelMemberRemoveFailed {
            destination_hash: channel,
            reason: "not a member".into(),
        }
    };
    emit(events_tx, event);
}

/// Open a Link to `target` (the channel, or an archive node) for `purpose`.
#[allow(clippy::too_many_arguments)]
async fn start<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    target: [u8; ADDRESS_LEN],
    link_key: [u8; 64],
    purpose: Purpose,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state
        .channels
        .fetches
        .values()
        .any(|f| f.channel == channel && f.purpose.same_kind(&purpose))
    {
        debug!(channel = %hex::encode(channel), "CHANNEL-S1: fetch already in flight");
        return;
    }
    if state.channels.fetches.len() >= MAX_CARD_FETCHES {
        emit(
            events_tx,
            fetch_failed(
                channel,
                &purpose,
                "too many channel fetches in flight".into(),
            ),
        );
        return;
    }
    let built = crate::link::initiator::build_direct_link_request(target, link_key);
    let link_id = built.pending.expected_link_id;
    let lr_wire = built.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let now = tokio::time::Instant::now();
    state.channels.fetches.insert(
        link_id,
        Fetch {
            channel,
            purpose,
            created_at: now,
            phase: FetchPhase::AwaitingLinkProof(Box::new(built.pending)),
            lr_wire,
            last_lr_sent: now,
            lr_attempts: 0,
        },
    );
    info!(
        channel = %hex::encode(channel),
        link_id = %hex::encode(link_id),
        "CHANNEL-S1: channel fetch → Link initiated"
    );
}

/// The LP of a fetch Link (checked by [`Channels::lp_matches`]): the Link is
/// up, ask for the card.
pub(super) async fn on_link_proof<T: Transport>(
    lp: &min_packet::link::LinkProof,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(mut fetch) = state.channels.fetches.remove(&lp.link_id) else {
        return;
    };
    let FetchPhase::AwaitingLinkProof(pending) = &fetch.phase else {
        // Duplicate LP: the request is out already.
        state.channels.fetches.insert(lp.link_id, fetch);
        return;
    };
    let Some(dk) = crate::link::initiator::complete_initiated_link(pending, lp) else {
        return;
    };
    let link_id = pending.expected_link_id;
    let now = clock.now();
    let _ = state.link_registry.insert(crate::link::state::LinkSession {
        link_id,
        derived_key: Zeroizing::new(dk),
        role: crate::link::state::LinkRole::Initiator,
        target_kind: crate::link::state::LinkTargetKind::Channel {
            dest: fetch.channel,
        },
        state: crate::link::state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
    });
    note_and_send_link_rtt(
        transport,
        link_id,
        handshake_rtt_secs(fetch.last_lr_sent),
        state,
    )
    .await;
    emit(
        events_tx,
        NodeEvent::LinkEstablished {
            link_id,
            role: crate::events::LinkRole::Initiator,
        },
    );
    // The answer comes as a Resource: the context exists before the request.
    state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator)
        });
    let req_wire = match fetch.purpose.ask(&fetch.channel) {
        Ask::Request(path_hash, data) => {
            let (pkt, _) = crate::link::state::build_request_packet(
                link_id,
                &dk,
                crate::events::LinkRole::Initiator.tx_dir(),
                clock.unix_secs_f64(),
                path_hash,
                Some(data),
            );
            pkt.to_bytes()
        }
        // The advertisement goes once; the Resource's own ARQ carries the
        // parts, and a lost advertisement ends in the fetch timeout.
        Ask::Upload(upload) => {
            let Some(rctx) = state.resources.resource_links.get_mut(&link_id) else {
                return;
            };
            rctx.set_rtt(state.link_registry.rtt(&link_id));
            match rctx.start_send_untracked(&upload, &random4(), &random4()) {
                Ok(Some((ctx, payload))) => {
                    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                    transport.broadcast(pkt.to_bytes()).await;
                }
                Ok(None) => {}
                Err(e) => {
                    emit(
                        events_tx,
                        fetch_failed(fetch.channel, &fetch.purpose, e.to_string()),
                    );
                    close(link_id, transport, events_tx, state).await;
                    return;
                }
            }
            Vec::new()
        }
    };
    if !req_wire.is_empty() {
        transport.broadcast(req_wire.clone()).await;
    }
    fetch.phase = FetchPhase::AwaitingAnswer {
        req_wire,
        last_req_sent: tokio::time::Instant::now(),
        attempts: 0,
    };
    state.channels.fetches.insert(link_id, fetch);
    info!(link_id = %hex::encode(link_id), "CHANNEL-S1: Link up → request sent");
}

/// A REQUEST on a Link. `true`: it was a card or posts request on a channel
/// Link, or on a Link to this node's archive (`archive`: this node is a
/// propagation node and the Link came to its `lxmf.propagation`), and handled
/// here.
pub(super) async fn on_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    req: &min_packet::request::Request,
    archive: bool,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let paths = [
        card_path_hash(),
        posts_path_hash(),
        catalog_path_hash(),
        readers_path_hash(),
    ];
    if !paths.contains(&req.path_hash) {
        return false;
    }
    let week = crate::channel::readers::week_of(clock.unix_secs());
    let answer = match state.link_registry.get(&link_id).map(|s| s.target_kind) {
        Some(crate::link::state::LinkTargetKind::Channel { dest }) => {
            let Some(hosted) = state.channels.hosted.get(&dest) else {
                debug!(channel = %hex::encode(dest), "CHANNEL-S1: request to a channel no longer hosted");
                return true;
            };
            let answer = host_answer(hosted, req);
            count_reader(dest, req, week, state);
            answer
        }
        Some(crate::link::state::LinkTargetKind::Propagation) if archive => {
            let answer = archive_answer(&state.store, &state.channels.readers, week, req);
            if let Some(channel) = req
                .data
                .as_deref()
                .filter(|_| req.path_hash == posts_path_hash())
                .and_then(crate::channel::post::decode_posts_request)
                .map(|r| r.channel)
                // TASK-192: only a channel the archive holds is counted; a
                // Link to it is unauthenticated, and any other channel id
                // would grow the sketch map and the table for free.
                .filter(|c| matches!(state.store.channel_archive_card(c), Ok(Some(_))))
            {
                count_reader(channel, req, week, state);
            }
            answer
        }
        _ => return false,
    };
    let Some(answer) = answer else {
        debug!(link_id = %hex::encode(link_id), "CHANNEL-S2: request not answered");
        return true;
    };
    if !state.channels.served.insert((link_id, req.path_hash)) {
        debug!(link_id = %hex::encode(link_id), "CHANNEL-S1: already served on this Link");
        return true;
    }
    if !send_resource(link_id, &answer, transport, state).await {
        state.channels.served.remove(&(link_id, req.path_hash));
    }
    true
}

/// Count the week token of a posts request for `channel`, if it carries one,
/// and write the sketch through when it changed.
fn count_reader(
    channel: [u8; ADDRESS_LEN],
    req: &min_packet::request::Request,
    week: u32,
    state: &mut NodeLoopState,
) {
    if req.path_hash != posts_path_hash() {
        return;
    }
    let Some(request) = req
        .data
        .as_deref()
        .and_then(crate::channel::post::decode_posts_request)
    else {
        return;
    };
    let (Some(token), true) = (request.token, request.channel == channel) else {
        return;
    };
    let sketch = state
        .channels
        .readers
        .entry(channel)
        .or_insert_with(|| Sketch::new(week));
    if sketch.week() < week {
        *sketch = Sketch::new(week);
    }
    if !sketch.insert(&token) {
        return;
    }
    if let Err(e) = state.store.channel_readers_save(&channel, &sketch.encode()) {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: reader sketch not stored");
    }
}

/// A hosted channel's answer: its card, or its posts past the cursor. A
/// channel has no catalog, and its owner reads its own sketch locally.
fn host_answer(hosted: &HostedChannel, req: &min_packet::request::Request) -> Option<Vec<u8>> {
    if req.path_hash == card_path_hash() {
        return Some(hosted.card.clone());
    }
    if req.path_hash == catalog_path_hash() || req.path_hash == readers_path_hash() {
        return None;
    }
    let request = req
        .data
        .as_deref()
        .and_then(crate::channel::post::decode_posts_request)?;
    (request.channel == hosted.dest.hash)
        .then(|| bundle_after(hosted.posts.iter(), &request.cursor))
}

/// The archive's answer: the catalog, the stored card, or the stored posts
/// past the cursor. The card and posts requests name the channel.
fn archive_answer(
    store: &min_store::Store,
    readers: &HashMap<[u8; ADDRESS_LEN], Sketch>,
    week: u32,
    req: &min_packet::request::Request,
) -> Option<Vec<u8>> {
    if req.path_hash == catalog_path_hash() {
        let cards = store
            .channel_archive_cards(MAX_CATALOG_CARDS)
            .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
            .ok()?;
        return Some(crate::channel::post::encode_bundle(
            cards.iter().map(Vec::as_slice),
        ));
    }
    let data = req.data.as_deref()?;
    if req.path_hash == card_path_hash() {
        let channel: [u8; ADDRESS_LEN] = data.try_into().ok()?;
        return store
            .channel_archive_card(&channel)
            .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
            .ok()
            .flatten();
    }
    if req.path_hash == readers_path_hash() {
        let channel: [u8; ADDRESS_LEN] = data.try_into().ok()?;
        // No pull this week: an empty sketch of the week, not silence.
        let sketch = readers
            .get(&channel)
            .filter(|s| s.week() == week)
            .cloned()
            .unwrap_or_else(|| Sketch::new(week));
        return Some(sketch.encode());
    }
    let request = crate::channel::post::decode_posts_request(data)?;
    let posts = store
        .channel_archive_posts(&request.channel)
        .inspect_err(|e| warn!(error = %e, "channel archive unreadable — request unanswered"))
        .ok()?;
    Some(bundle_after(posts.iter(), &request.cursor))
}

fn bundle_after<'a>(posts: impl Iterator<Item = &'a Vec<u8>>, cursor: &Cursor) -> Vec<u8> {
    crate::channel::post::encode_bundle(
        posts
            .filter(|post| {
                crate::channel::post::post_position(post)
                    .is_some_and(|(p, seq)| !crate::channel::post::cursor_covers(cursor, &p, seq))
            })
            .map(Vec::as_slice),
    )
}

/// Start `bytes` as a Resource on `link_id`. `false` when it could not start.
async fn send_resource<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    bytes: &[u8],
    transport: &T,
    state: &mut NodeLoopState,
) -> bool {
    let Some(rctx) = state.resources.resource_links.get_mut(&link_id) else {
        return false;
    };
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    match rctx.start_send_untracked(bytes, &random4(), &random4()) {
        Ok(Some((ctx, payload))) => {
            let pkt = DataPacket::new_for_link(link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
            info!(
                link_id = %hex::encode(link_id),
                bytes = bytes.len(),
                "CHANNEL-S1: answer served"
            );
            true
        }
        // Queued behind another transfer on this Link.
        Ok(None) => true,
        Err(e) => {
            warn!(error = %e, "CHANNEL-S1: answer start_send failed");
            false
        }
    }
}

/// A Resource completed on a Link. Returns it back unless it belongs to a
/// channel Link — the card, posts or verdict we fetch, or anything a reader
/// pushes to a hosted channel, which is dropped — or is an archive upload to
/// this propagation node, answered with a verdict.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_resource<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: Vec<u8>,
    config: &Config,
    propagation_gate: &crate::propagation::PropagationGate,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let Some(fetch) = state.channels.fetches.remove(&link_id) else {
        match state.link_registry.get(&link_id).map(|s| s.target_kind) {
            Some(crate::link::state::LinkTargetKind::Channel { dest })
                if crate::channel::member::is_join(&raw) =>
            {
                join_upload(link_id, dest, &raw, clock, transport, state).await;
                return None;
            }
            Some(crate::link::state::LinkTargetKind::Channel { .. }) => {
                debug!(link_id = %hex::encode(link_id), "CHANNEL-S1: Resource pushed to a channel — drop");
                return None;
            }
            Some(crate::link::state::LinkTargetKind::Propagation)
                if config.propagation.enabled && crate::channel::archive::is_upload(&raw) =>
            {
                archive_upload(
                    link_id,
                    &raw,
                    config,
                    propagation_gate,
                    clock,
                    transport,
                    state,
                )
                .await;
                return None;
            }
            _ => return Some(raw),
        }
    };
    let channel = fetch.channel;
    let now_ms = clock.unix_ms_i64();
    let stamp_cost = config.channels.card_stamp_cost;
    match fetch.purpose {
        Purpose::Card(expect) => {
            card_arrived(channel, raw, &expect, stamp_cost, now_ms, events_tx, state)
        }
        Purpose::Catalog => catalog_arrived(channel, &raw, stamp_cost, now_ms, events_tx, state),
        Purpose::Posts {
            card,
            request,
            refresh,
        } => {
            let keys = state.channels.member_keys.get(&channel);
            let bundle = open_bundle(&raw, &card, keys.map(|k| k.as_slice()));
            let held_keys = keys.is_some();
            match refresh {
                Some(refresh) if held_keys && bundle.as_ref().is_some_and(|b| b.lacks_key) => {
                    info!(channel = %hex::encode(channel), "TASK-246: a post past our keys — asking for them again");
                    let join_key = card.channel.to_bytes();
                    let purpose = Purpose::Join {
                        upload: crate::channel::member::build_join(&refresh.me, &channel, None),
                        me: refresh.me,
                        then_pull: Some(Box::new(Repull {
                            card,
                            request,
                            target: refresh.target,
                            link_key: refresh.link_key,
                            raw,
                        })),
                    };
                    start(
                        channel, channel, join_key, purpose, transport, events_tx, state,
                    )
                    .await;
                }
                _ => emit_posts(channel, bundle, events_tx),
            }
        }
        Purpose::Archive { node, .. } => verdict_arrived(channel, node, &raw, events_tx),
        Purpose::Join { me, then_pull, .. } => {
            let granted = grant_arrived(channel, &me, then_pull.is_some(), &raw, events_tx, state);
            if let Some(repull) = then_pull {
                if granted {
                    let purpose = Purpose::Posts {
                        card: repull.card,
                        request: repull.request,
                        refresh: None,
                    };
                    start(
                        channel,
                        repull.target,
                        repull.link_key,
                        purpose,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                } else {
                    let keys = state.channels.member_keys.get(&channel);
                    let bundle = open_bundle(&repull.raw, &repull.card, keys.map(|k| k.as_slice()));
                    emit_posts(channel, bundle, events_tx);
                }
            }
        }
        Purpose::Readers { node } => {
            let now_s = clock.unix_secs();
            readers_arrived(channel, node, &raw, now_s, events_tx, state)
        }
    }
    close(link_id, transport, events_tx, state).await;
    None
}

/// `NodeCommand::CountChannelReaders`: report the readers of a hosted
/// channel now, or after fetching the sketch of the archive `from`.
pub(super) async fn count_readers<T: Transport>(
    channel: [u8; ADDRESS_LEN],
    from: Option<[u8; ADDRESS_LEN]>,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let fail = |reason: String| {
        emit(
            events_tx,
            NodeEvent::ChannelReadersFailed {
                destination_hash: channel,
                reason,
            },
        );
    };
    if !state.channels.hosts(&channel) {
        return fail("the channel is not hosted here".into());
    }
    let Some(node) = from else {
        let week = crate::channel::readers::week_of(clock.unix_secs());
        return emit(events_tx, readers_counted(channel, week, &state.channels));
    };
    let Some(link_key) = state
        .paths
        .path_table
        .get(&node)
        .map(|e| e.public_identity.to_bytes())
    else {
        return fail("no announce of the archive node".into());
    };
    let purpose = Purpose::Readers { node };
    start(
        channel, node, link_key, purpose, transport, events_tx, state,
    )
    .await;
}

/// The count over this node's sketch and the archives' sketches of `week`;
/// a sketch of another week is left out.
fn readers_counted(channel: [u8; ADDRESS_LEN], week: u32, channels: &Channels) -> NodeEvent {
    let mut union = Sketch::new(week);
    let remote = channels
        .remote_readers
        .get(&channel)
        .into_iter()
        .flat_map(|m| m.values());
    for sketch in channels.readers.get(&channel).into_iter().chain(remote) {
        if sketch.week() == week {
            union.merge(sketch);
        }
    }
    NodeEvent::ChannelReadersCounted {
        destination_hash: channel,
        week,
        estimate: union.estimate(),
    }
}

/// Owner side of a sketch fetch: keep it in place of the node's last one
/// and report the count.
fn readers_arrived(
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    now_s: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(sketch) = Sketch::decode(raw) else {
        return emit(
            events_tx,
            NodeEvent::ChannelReadersFailed {
                destination_hash: channel,
                reason: "the archive's sketch does not parse".into(),
            },
        );
    };
    state
        .channels
        .remote_readers
        .entry(channel)
        .or_default()
        .insert(node, sketch);
    let week = crate::channel::readers::week_of(now_s);
    let event = readers_counted(channel, week, &state.channels);
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S8: readers counted");
    emit(events_tx, event);
}

/// Host side of a join: admit, or hand a member the keys again, or refuse.
async fn join_upload<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    channel: [u8; ADDRESS_LEN],
    raw: &[u8],
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(hosted) = state.channels.hosted.get_mut(&channel) else {
        debug!(channel = %hex::encode(channel), "CHANNEL-S5: join to a channel no longer hosted");
        return;
    };
    let Some(membership) = hosted.membership.as_mut() else {
        debug!(channel = %hex::encode(channel), "CHANNEL-S5: join to a public channel — drop");
        return;
    };
    let answer = membership.answer(raw, &hosted.parsed, clock.unix_secs());
    info!(
        channel = %hex::encode(channel),
        members = membership.member_count(),
        "CHANNEL-S5: join answered"
    );
    store_state(&channel, state);
    send_resource(link_id, &answer, transport, state).await;
}

/// Reader side of a join: keep the keys, or report why there are none.
/// Keys or a refusal for a join; `true` when keys came. A refusal of a
/// pull's asking again (`refreshing`) is that pull's to report, not a join's.
fn grant_arrived(
    channel: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    refreshing: bool,
    raw: &[u8],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let event = match crate::channel::member::open_grant(me, &channel, raw) {
        Ok(keys) => {
            let count = keys.len();
            state
                .channels
                .member_keys
                .insert(channel, Zeroizing::new(keys));
            store_joined(&channel, state);
            NodeEvent::ChannelJoined {
                destination_hash: channel,
                keys: count,
            }
        }
        Err(e) => NodeEvent::ChannelJoinFailed {
            destination_hash: channel,
            reason: e.to_string(),
        },
    };
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S5: join outcome");
    let granted = matches!(event, NodeEvent::ChannelJoined { .. });
    if granted || !refreshing {
        emit(events_tx, event);
    }
    granted
}

/// Node side of an upload: check, archive, answer with a verdict.
async fn archive_upload<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    raw: &[u8],
    config: &Config,
    propagation_gate: &crate::propagation::PropagationGate,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let (policy, _) = propagation_gate.for_link_uploader(
        state.link_registry.verified_identity(&link_id),
        state.link_registry.classic_peer_core(&link_id),
    );
    let verdict = crate::channel::archive::ingest_upload(
        &state.store,
        raw,
        clock.unix_ms_i64(),
        policy,
        config.propagation.archive_limits(),
        config.channels.card_stamp_cost,
        &mut propagation_gate.stamp_work(),
    );
    info!(link_id = %hex::encode(link_id), ?verdict, "CHANNEL-S3: archive upload");
    send_resource(
        link_id,
        &crate::channel::archive::encode_verdict(verdict),
        transport,
        state,
    )
    .await;
}

fn verdict_arrived(
    channel: [u8; ADDRESS_LEN],
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    events_tx: &Option<EventSink>,
) {
    let event = match crate::channel::archive::decode_verdict(raw) {
        Some(Verdict::Accepted | Verdict::Duplicate) => NodeEvent::ChannelPostArchived {
            destination_hash: channel,
            node,
        },
        Some(Verdict::Refused(why)) => NodeEvent::ChannelArchiveFailed {
            destination_hash: channel,
            node,
            reason: why.to_string(),
        },
        None => NodeEvent::ChannelArchiveFailed {
            destination_hash: channel,
            node,
            reason: "not a verdict".into(),
        },
    };
    info!(channel = %hex::encode(channel), ?event, "CHANNEL-S3: archive verdict");
    emit(events_tx, event);
}

/// Record a verified card as found (`CHANNEL-S4`), unless its stamp does
/// not pay `stamp_cost` (`CHANNEL-S7`); `false` then.
fn record_found(
    card: &ChannelCard,
    raw: &[u8],
    stamp_cost: u32,
    now_ms: i64,
    state: &NodeLoopState,
) -> bool {
    let channel = card.destination().hash;
    if !crate::channel::card::card_stamp_valid(&channel, &card.stamp, stamp_cost) {
        info!(channel = %hex::encode(channel), "CHANNEL-S7: card stamp short of the cost — not found");
        return false;
    }
    let card_hash = crate::channel::card::card_hash(raw);
    let owner_lxmf = card.owner.as_ref().and_then(|owner| {
        Destination::single_input(owner, "lxmf", &["delivery"])
            .ok()
            .map(|d| d.hash)
    });
    let entry = min_store::channel_discovered::VerifiedCard {
        channel: &channel,
        kind: card.kind.to_byte(),
        card_hash: &card_hash,
        name: &card.name,
        card: raw,
        owner_lxmf: owner_lxmf.as_ref(),
        issued_at: card.issued_at,
    };
    if let Err(e) = state.store.channel_discovered_card(&entry, now_ms) {
        warn!(channel = %hex::encode(channel), error = %e, "CHANNEL-S4: found card not recorded");
    }
    true
}

/// A catalog from the propagation node `node`: each card is checked here,
/// the node is trusted with nothing but availability.
fn catalog_arrived(
    node: [u8; ADDRESS_LEN],
    raw: &[u8],
    stamp_cost: u32,
    now_ms: i64,
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) {
    let Some((cards, _more)) = crate::channel::post::decode_bundle(raw) else {
        emit(
            events_tx,
            NodeEvent::ChannelCatalogFailed {
                node,
                reason: "not a card bundle".into(),
            },
        );
        return;
    };
    let mut channels = Vec::new();
    let mut rejected = 0;
    for raw_card in &cards {
        match crate::channel::card::verify_card(raw_card) {
            Ok(card) if record_found(&card, raw_card, stamp_cost, now_ms, state) => {
                channels.push(card.destination().hash);
            }
            _ => rejected += 1,
        }
    }
    info!(
        node = %hex::encode(node),
        accepted = channels.len(),
        rejected,
        "CHANNEL-S4: catalog fetched"
    );
    emit(
        events_tx,
        NodeEvent::ChannelCatalogFetched {
            node,
            channels,
            rejected,
        },
    );
}

fn card_arrived(
    channel: [u8; ADDRESS_LEN],
    raw: Vec<u8>,
    expect: &FetchExpectation,
    stamp_cost: u32,
    now_ms: i64,
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) {
    match crate::channel::card::accept_fetched(&raw, expect) {
        Ok(card) => {
            info!(
                channel = %hex::encode(channel),
                name = %card.name,
                "CHANNEL-S1: card verified"
            );
            // Asked for by address, so delivered even without the stamp;
            // only the found list is guarded.
            record_found(&card, &raw, stamp_cost, now_ms, state);
            emit(
                events_tx,
                NodeEvent::ChannelCardFetched {
                    destination_hash: channel,
                    card: raw,
                },
            );
        }
        Err(e) => {
            warn!(channel = %hex::encode(channel), error = %e, "CHANNEL-S1: card refused");
            emit(
                events_tx,
                NodeEvent::ChannelCardFailed {
                    destination_hash: channel,
                    reason: e.to_string(),
                },
            );
        }
    }
}

/// Posts of a bundle opened against the reader's own card.
struct Bundle {
    posts: Vec<crate::events::PulledPost>,
    rejected: Vec<String>,
    more: bool,
    /// A post that verified but opened under none of our keys (TASK-246).
    lacks_key: bool,
}

/// Each post is checked against the reader's own card: the host is trusted
/// with nothing but availability. A private channel's posts open with the
/// keys a join granted (`keys`); without them every post is rejected.
/// `None`: not a post bundle.
fn open_bundle(raw: &[u8], card: &ChannelCard, keys: Option<&[ContentKey]>) -> Option<Bundle> {
    let (envelopes, more) = crate::channel::post::decode_bundle(raw)?;
    let mut bundle = Bundle {
        posts: Vec::new(),
        rejected: Vec::new(),
        more,
        lacks_key: false,
    };
    for envelope in envelopes {
        let opened = match card.kind {
            ChannelKind::Private => {
                crate::channel::post::open_post_with_keys(&envelope, card, keys.unwrap_or_default())
            }
            ChannelKind::Public => crate::channel::post::open_post(&envelope, card),
        };
        match opened {
            Ok(post) => bundle
                .posts
                .push(crate::events::PulledPost { post, envelope }),
            Err(e) => {
                bundle.lacks_key |= matches!(e, crate::channel::post::PostError::Decrypt);
                bundle.rejected.push(e.to_string());
            }
        }
    }
    Some(bundle)
}

/// The outcome of a pull: its posts, or that the answer was no bundle.
fn emit_posts(channel: [u8; ADDRESS_LEN], bundle: Option<Bundle>, events_tx: &Option<EventSink>) {
    let Some(bundle) = bundle else {
        warn!(channel = %hex::encode(channel), "CHANNEL-S2: not a post bundle");
        emit(
            events_tx,
            NodeEvent::ChannelPullFailed {
                destination_hash: channel,
                reason: "not a post bundle".into(),
            },
        );
        return;
    };
    info!(
        channel = %hex::encode(channel),
        accepted = bundle.posts.len(),
        rejected = bundle.rejected.len(),
        more = bundle.more,
        "CHANNEL-S2: posts pulled"
    );
    emit(
        events_tx,
        NodeEvent::ChannelPostsPulled {
            destination_hash: channel,
            posts: bundle.posts,
            rejected: bundle.rejected,
            more: bundle.more,
        },
    );
}

/// Retransmits and expiry of fetches; forgets served marks of gone Links;
/// rotates the key of a private channel whose week is up (`now_s`, unix
/// seconds).
pub(super) async fn on_tick<T: Transport>(
    now: tokio::time::Instant,
    now_s: u64,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let mut rotated = Vec::new();
    for (channel, hosted) in state.channels.hosted.iter_mut() {
        let Some(membership) = hosted.membership.as_mut() else {
            continue;
        };
        if membership.rotation_due(now_s) {
            membership.rotate(now_s);
            rotated.push(*channel);
            info!(channel = %hex::encode(channel), "CHANNEL-S5: planned key rotation");
            emit(
                events_tx,
                NodeEvent::ChannelKeyRotated {
                    destination_hash: *channel,
                    members: membership.member_count(),
                },
            );
        }
    }
    for channel in &rotated {
        store_state(channel, state);
    }
    let expired: Vec<_> = state
        .channels
        .fetches
        .iter()
        .filter(|(_, f)| now.saturating_duration_since(f.created_at) >= CARD_FETCH_TTL)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired {
        if let Some(fetch) = state.channels.fetches.remove(&link_id) {
            emit(
                events_tx,
                fetch_failed(fetch.channel, &fetch.purpose, "timeout".into()),
            );
            close(link_id, transport, events_tx, state).await;
        }
    }
    for (link_id, fetch) in state.channels.fetches.iter_mut() {
        match &mut fetch.phase {
            FetchPhase::AwaitingLinkProof(_) => {
                if lr_retransmit_due(now, fetch.last_lr_sent, fetch.lr_attempts) {
                    transport.broadcast(fetch.lr_wire.clone()).await;
                    fetch.lr_attempts += 1;
                    fetch.last_lr_sent = now;
                }
            }
            FetchPhase::AwaitingAnswer {
                req_wire,
                last_req_sent,
                attempts,
            } => {
                // Once the advertisement is in, the Resource's ARQ heals holes.
                let adv_arrived = state
                    .resources
                    .resource_links
                    .get(link_id)
                    .is_some_and(|r| r.incoming_parts().1 > 0);
                if !req_wire.is_empty()
                    && !adv_arrived
                    && lr_retransmit_due(now, *last_req_sent, *attempts)
                {
                    transport.broadcast(req_wire.clone()).await;
                    *attempts += 1;
                    *last_req_sent = now;
                }
            }
        }
    }
    let registry = &state.link_registry;
    state
        .channels
        .served
        .retain(|(link_id, _)| registry.get(link_id).is_some());
}

async fn close<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if let Some(session) = state.link_registry.close(&link_id) {
        let pkt = crate::link::state::build_linkclose_packet(
            link_id,
            &session.derived_key,
            session.role.tx_dir(),
        );
        transport.broadcast(pkt.to_bytes()).await;
    }
    forget_link_satellites(
        &link_id,
        &mut state.resources.resource_links,
        &mut state.resources.resource_budget,
        &mut state.bundles.bundle_served,
        &mut state.propagation.sync_links,
        &mut state.resources.tracked_uploads,
        &mut state.ratchet_registry,
        &mut state.link_pq,
        &state.store,
        events_tx,
        "channel fetch done",
    );
}

/// Write a hosted channel whole — key, card and state; its posts
/// are written one by one ([`store_post`]).
fn store_hosted(channel: &[u8; ADDRESS_LEN], state: &NodeLoopState) {
    let Some(hosted) = state.channels.hosted.get(channel) else {
        return;
    };
    let snapshot = crate::channel::state::encode(&hosted.last_seq, hosted.membership.as_ref());
    if let Err(e) = state.store.channel_hosted_save(
        channel,
        &hosted.key.private_bytes(),
        &hosted.card,
        &snapshot,
    ) {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: hosted channel not stored");
    }
}

/// Write the state of a hosted channel after its members or keys
/// changed.
fn store_state(channel: &[u8; ADDRESS_LEN], state: &NodeLoopState) {
    let Some(hosted) = state.channels.hosted.get(channel) else {
        return;
    };
    let snapshot = crate::channel::state::encode(&hosted.last_seq, hosted.membership.as_ref());
    if let Err(e) = state.store.channel_hosted_set_state(channel, &snapshot) {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: channel state not stored");
    }
}

/// Write a new post of a hosted channel with the seq it advanced.
fn store_post(channel: &[u8; ADDRESS_LEN], post: &[u8], state: &NodeLoopState) {
    let Some(hosted) = state.channels.hosted.get(channel) else {
        return;
    };
    let snapshot = crate::channel::state::encode(&hosted.last_seq, hosted.membership.as_ref());
    if let Err(e) =
        state
            .store
            .channel_hosted_add_post(channel, post, &snapshot, MAX_POSTS_PER_CHANNEL)
    {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: channel post not stored");
    }
}

/// Write the content keys of a joined private channel.
fn store_joined(channel: &[u8; ADDRESS_LEN], state: &NodeLoopState) {
    let Some(keys) = state.channels.member_keys.get(channel) else {
        return;
    };
    let joined = Zeroizing::new(keys.concat());
    if let Err(e) = state.store.channel_joined_save(channel, &joined) {
        warn!(channel = %hex::encode(channel), error = %e, "TASK-164: channel keys not stored");
    }
}

/// At node start, host again every channel the store holds and
/// take back the keys of joined private channels. A row that does not check
/// out is skipped with a warning; the announce tick announces the rest.
pub(super) fn restore(events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    let hosted = match state.store.channel_hosted_list() {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "TASK-164: hosted channels not read");
            Vec::new()
        }
    };
    for row in hosted {
        let channel = row.channel;
        let Some(restored) = restore_hosted(row) else {
            warn!(channel = %hex::encode(channel), "TASK-164: stored channel does not check out — skipped");
            continue;
        };
        if state.channels.hosted.len() >= MAX_HOSTED_CHANNELS {
            warn!(channel = %hex::encode(channel), "TASK-164: hosted channel cap reached — skipped");
            continue;
        }
        info!(
            channel = %hex::encode(channel),
            posts = restored.posts.len(),
            "TASK-164: hosted channel restored"
        );
        state.channels.hosted.insert(channel, restored);
        emit(
            events_tx,
            NodeEvent::ChannelHosted {
                destination_hash: channel,
            },
        );
    }
    let joined = match state.store.channel_joined_list() {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "TASK-164: joined channels not read");
            Vec::new()
        }
    };
    for row in joined {
        let chunks = row.keys.chunks_exact(crate::channel::card::CONTENT_KEY_LEN);
        if row.keys.is_empty() || !chunks.remainder().is_empty() {
            warn!(channel = %hex::encode(row.channel), "TASK-164: stored channel keys do not check out — skipped");
            continue;
        }
        let keys = chunks
            .map(|key| key.try_into().expect("chunks_exact"))
            .collect();
        state
            .channels
            .member_keys
            .insert(row.channel, Zeroizing::new(keys));
    }
    let sketches = match state.store.channel_readers_list() {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "TASK-164: reader sketches not read");
            Vec::new()
        }
    };
    for (channel, bytes) in sketches {
        let Some(sketch) = Sketch::decode(&bytes) else {
            warn!(channel = %hex::encode(channel), "TASK-164: stored reader sketch does not parse — skipped");
            continue;
        };
        state.channels.readers.insert(channel, sketch);
    }
}

fn restore_hosted(row: min_store::channel_hosted::HostedRow) -> Option<HostedChannel> {
    let key = PrivateIdentity::from_private_bytes(&row.key);
    let parsed = crate::channel::card::verify_card(&row.card).ok()?;
    let dest = parsed.destination();
    if parsed.channel.hash() != key.hash() || dest.hash != row.channel {
        return None;
    }
    let (last_seq, membership) = crate::channel::state::decode(&row.state)?;
    if membership.is_some() != (parsed.kind == ChannelKind::Private) {
        return None;
    }
    let pointer = crate::channel::card::encode_pointer(&parsed, &row.card);
    let skip = row.posts.len().saturating_sub(MAX_POSTS_PER_CHANNEL);
    Some(HostedChannel {
        key: Arc::new(key),
        dest,
        card: row.card,
        parsed,
        pointer,
        posts: row.posts.into_iter().skip(skip).collect(),
        last_seq,
        membership,
    })
}
