// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0, step 4c: bundles a node holds for others.
//!
//! A client pushes its own bundle onto its storage node over the sync Link,
//! and the node answers `want = Cached` about that client to anyone with a
//! Link, so a first contact reaches a client that is offline. The bundle is
//! self-verifying, so neither side trusts the other: the node keeps only what
//! verifies for the address the Link proved, and an asker binds only what
//! verifies for the address it asked about.
//!
//! Sans-io: the store comes in, bytes go out; the node half is
//! `crate::node::bundle_relay`.

use std::collections::HashMap;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_ratchet::pair_secret::prekey_fits_pair;
use min_ratchet::pq_bundle::{
    PqBundleCached, PqBundleError, PqBundlePartA, PqBundlePartB, FRESHNESS_LEN,
    PQ_BUNDLE_CACHED_PREFIX, PQ_BUNDLE_CACHED_WIRE_LEN,
};
use min_ratchet::prekey_rotation::{OfflinePrekeyStore, PREKEY_ROTATION_PERIOD_SECS};
use min_store::bundle_cache::{BundleCacheLimits, BundleCachePut, BundleSource, CachedBundle};
use min_store::propagation::MAILBOX_EPOCH_LEN;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::Instant;

use crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL;
use crate::resource_session::WATCH_TOKEN_LEN;

/// Rows of the bundle cache on a phone (about 7 MB).
pub const BUNDLE_CACHE_MAX_PHONE: usize = 1024;

/// Rows of the bundle cache in the propagation role (about 57 MB).
pub const BUNDLE_CACHE_MAX_NODE: usize = 8192;

/// The bounds of a put at `now`. In the propagation role a client that
/// pushed within the rotation period `T` keeps its row against pushes of
/// others; a phone shields nothing.
pub fn cache_limits(propagation: bool, now: u64) -> BundleCacheLimits {
    if propagation {
        BundleCacheLimits {
            max_rows: BUNDLE_CACHE_MAX_NODE,
            pushed_after: now.saturating_sub(PREKEY_ROTATION_PERIOD_SECS),
        }
    } else {
        BundleCacheLimits {
            max_rows: BUNDLE_CACHE_MAX_PHONE,
            pushed_after: u64::MAX,
        }
    }
}

/// Whether `raw` has the shape of a cache answer (`0xC9`, exact length).
/// Only a demux: what is kept is decided by [`take_client_push`].
pub fn is_cached_wire(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_CACHED_WIRE_LEN && raw[0] == PQ_BUNDLE_CACHED_PREFIX
}

/// Why a client's push was not kept.
#[derive(Debug, Error)]
pub enum PushRefused {
    #[error("push not parsed: {0}")]
    Parse(PqBundleError),
    /// Not a bundle of the address the Link proved.
    #[error("push does not verify for the client's address: {0}")]
    Verify(PqBundleError),
    #[error("part B valid until {valid_until}, past the future ceiling {ceiling}")]
    Future { valid_until: u64, ceiling: u64 },
    /// The table is full of rows of clients that pushed within `T`.
    #[error("bundle cache full of recent clients")]
    Full,
    #[error("store: {0}")]
    Store(String),
}

/// Keep `raw` as the push of `client`, the address the sync Link proved, at
/// `now` (Unix seconds). A push replaces the client's row whatever its
/// `valid_until` (§3.0 exception), past the signature and the future ceiling.
pub fn take_client_push(
    raw: &[u8],
    client: &[u8; ADDRESS_LEN],
    store: &min_store::Store,
    now: u64,
) -> Result<BundleCachePut, PushRefused> {
    let cached = PqBundleCached::from_bytes(raw).map_err(PushRefused::Parse)?;
    let (_, prekey) = cached.verify(client).map_err(PushRefused::Verify)?;
    let ceiling = crate::pq_bundle_session::part_b_ceiling(now);
    if prekey.valid_until > ceiling {
        return Err(PushRefused::Future {
            valid_until: prekey.valid_until,
            ceiling,
        });
    }
    let row = CachedBundle {
        dest_hash: *client,
        core_pub: cached.core_pub,
        part_a: cached.part_a.to_bytes(),
        part_b: cached.part_b.to_bytes(),
        valid_until: prekey.valid_until,
    };
    match store.bundle_cache_put(&row, BundleSource::ClientPush, now, cache_limits(true, now)) {
        Ok(BundleCachePut::Full) => Err(PushRefused::Full),
        Ok(put) => Ok(put),
        Err(e) => Err(PushRefused::Store(e.to_string())),
    }
}

/// The cache answer about `wanted`, a client of this node, at `now`: only
/// while a sender would take its part B (§3.0, the §3.1 rule), so a cache
/// hands out nothing a sender refuses and no loop of pulls follows.
pub fn client_answer(
    store: &min_store::Store,
    wanted: &[u8; ADDRESS_LEN],
    now: u64,
) -> Option<Vec<u8>> {
    answer_of(
        store
            .bundle_cache_get_pushed(wanted, now)
            .inspect_err(
                |e| tracing::warn!(error = %e, "bundle cache unreadable — no cached answer"),
            )
            .ok()
            .flatten()?,
        now,
    )
}

/// The cache answer about `wanted`, a member of a group this node shares
/// with the asker (the caller settles that), from whatever row it keeps.
pub fn member_answer(
    store: &min_store::Store,
    wanted: &[u8; ADDRESS_LEN],
    now: u64,
) -> Option<Vec<u8>> {
    let held = store
        .bundle_cache_get(wanted, now)
        .inspect_err(|e| tracing::warn!(error = %e, "bundle cache unreadable — no cached answer"))
        .ok()
        .flatten()?;
    answer_of(held, now)
}

/// `held` as a cache answer, while a sender would take its part B.
fn answer_of(held: CachedBundle, now: u64) -> Option<Vec<u8>> {
    if !prekey_fits_pair(held.valid_until, now) {
        return None;
    }
    let answer = PqBundleCached {
        core_pub: held.core_pub,
        part_a: PqBundlePartA::from_bytes(&held.part_a).ok()?,
        part_b: PqBundlePartB::from_bytes(&held.part_b).ok()?,
    };
    Some(answer.to_bytes())
}

/// Keep a bundle this node verified and bound, whatever its source (§3.0
/// "what is kept"): the owner's own answer replaces the held row, any other
/// moves it forward only, as at the bind.
pub fn keep_bound(
    store: &min_store::Store,
    row: &CachedBundle,
    from_owner: bool,
    propagation: bool,
    now: u64,
) -> Result<BundleCachePut, String> {
    let source = if from_owner {
        BundleSource::Owner
    } else {
        BundleSource::Relayed
    };
    store
        .bundle_cache_put(row, source, now, cache_limits(propagation, now))
        .map_err(|e| e.to_string())
}

/// This node's own bundle as a cache answer, signed once per epoch for the
/// push onto its storage node.
#[derive(Debug, Clone)]
pub struct OwnCached {
    pub wire: Vec<u8>,
    /// SHA-256 of part B: names this build, whose freshness is random.
    pub digest: [u8; 32],
    /// The SPK it carries; a new current epoch makes it stale.
    spk_x25519: [u8; 32],
}

impl OwnCached {
    /// Sign the current epoch of `own` for `my_dest`. The `freshness` is
    /// random: a push answers no challenge.
    pub fn build(me: &PrivateIdentity, my_dest: &Destination, own: &OfflinePrekeyStore) -> Self {
        let spk = own.current();
        let freshness = crate::pq_bundle_session::new_pull_challenge();
        let part_b = PqBundlePartB::build(me, my_dest, &spk, freshness);
        let digest = Sha256::digest(part_b.to_bytes()).into();
        let wire = PqBundleCached {
            core_pub: me.public().to_bytes(),
            part_a: PqBundlePartA::build(me, my_dest),
            part_b,
        }
        .to_bytes();
        Self {
            wire,
            digest,
            spk_x25519: spk.x25519_pub,
        }
    }

    /// Whether `own` has moved to an epoch this answer does not carry.
    pub fn is_stale(&self, own: &OfflinePrekeyStore) -> bool {
        self.spk_x25519 != own.current().x25519_pub
    }

    /// TASK-827: the signed prekey this answer carries (its X25519 half),
    /// what a storage node is remembered to hold: every build of the same
    /// epoch carries it, whatever its freshness.
    pub fn spk(&self) -> [u8; 32] {
        self.spk_x25519
    }

    /// TASK-827: the token the push of this build onto `node` is watched
    /// under, so the node's proof names the node and the build.
    pub fn push_token(&self, node: &[u8; ADDRESS_LEN]) -> [u8; WATCH_TOKEN_LEN] {
        let mut token = [0u8; WATCH_TOKEN_LEN];
        let hash = Sha256::new()
            .chain_update(self.digest)
            .chain_update(node)
            .finalize();
        token.copy_from_slice(&hash[..WATCH_TOKEN_LEN]);
        token
    }
}

/// The node's state of step 4c.
#[derive(Debug, Default)]
pub struct RelayState {
    /// This node's own answer, rebuilt when its epoch moves.
    pub own: Option<OwnCached>,
    /// TASK-827: the push owed to a storage node, by the sync Link it is
    /// owed on: it goes once the node answers the list request yes, so a
    /// node that refuses this client is not handed the bundle.
    owed: Option<([u8; 16], [u8; ADDRESS_LEN])>,
    /// TASK-827: pushes waiting for the node's proof, by watch token: the
    /// node and the prekey. Only a proved push is remembered, on disk
    /// (`Store::own_bundle_pushed`): a push lost on the way goes again at
    /// the next sync instead of waiting out the epoch.
    proving: HashMap<[u8; WATCH_TOKEN_LEN], ([u8; ADDRESS_LEN], [u8; 32])>,
    /// TASK-827: per storage node, the numbering epoch heard in its news
    /// since the sync that owed the push began; what a proved push is
    /// stored with.
    node_epoch: HashMap<[u8; ADDRESS_LEN], [u8; MAILBOX_EPOCH_LEN]>,
    /// The storage node's sync Link, the leg the node is asked on.
    pub sync_link: Option<[u8; 16]>,
    /// Questions to the storage node, by the address asked about.
    asked: HashMap<[u8; ADDRESS_LEN], CachedAsk>,
    /// Owners that answered this node's direct pull "busy", until when.
    owner_busy: HashMap<[u8; ADDRESS_LEN], Instant>,
    /// Questions to members of shared groups (§3.0, order item 3).
    pub members: crate::member_pull::MemberPulls,
    /// Peers a 1-1 send waits on for their bundle, since when
    /// (`FIRST-SEND-NEVER-ASKS-STORAGE-NODE`).
    send_waits: HashMap<[u8; ADDRESS_LEN], Instant>,
}

impl RelayState {
    /// The push owed to a node that holds the bundle with the prekey
    /// `held`: this node's answer, unless it carries that prekey.
    pub fn push_for(&self, held: Option<[u8; 32]>) -> Option<&OwnCached> {
        self.own.as_ref().filter(|own| held != Some(own.spk_x25519))
    }

    /// TASK-827: the push to `node` is owed on its sync Link `link_id`, once
    /// the node answers yes; an earlier debt on another Link is dropped.
    pub fn owe_push(&mut self, link_id: [u8; 16], node: [u8; ADDRESS_LEN]) {
        self.owed = Some((link_id, node));
        // An epoch heard before this sync is not this sync's: a proof that
        // comes before the news is stored without one.
        self.node_epoch.remove(&node);
    }

    /// TASK-827: `node` told its numbering epoch in its news.
    pub fn heard_epoch(&mut self, node: [u8; ADDRESS_LEN], epoch: [u8; MAILBOX_EPOCH_LEN]) {
        self.node_epoch.insert(node, epoch);
    }

    /// TASK-827: the epoch `node` told since the sync that owed the push.
    pub fn epoch_of(&self, node: &[u8; ADDRESS_LEN]) -> Option<[u8; MAILBOX_EPOCH_LEN]> {
        self.node_epoch.get(node).copied()
    }

    /// TASK-827: the node the push is owed to on `link_id`, once: the debt
    /// is paid by taking it.
    pub fn take_owed(&mut self, link_id: &[u8; 16]) -> Option<[u8; ADDRESS_LEN]> {
        let (owed_on, node) = self.owed?;
        (owed_on == *link_id).then(|| {
            self.owed = None;
            node
        })
    }

    /// TASK-827: the push of the bundle with prekey `spk` onto `node` went
    /// out under `token`; an earlier unproved push to `node` is given up.
    pub fn note_pushed(
        &mut self,
        node: [u8; ADDRESS_LEN],
        token: [u8; WATCH_TOKEN_LEN],
        spk: [u8; 32],
    ) {
        self.proving.retain(|_, (to, _)| *to != node);
        self.proving.insert(token, (node, spk));
    }

    /// TASK-827: the node and the prekey of the push `token` watched, once
    /// its node proved it; `None` for a token of another send.
    pub fn on_push_proved(
        &mut self,
        token: &[u8; WATCH_TOKEN_LEN],
    ) -> Option<([u8; ADDRESS_LEN], [u8; 32])> {
        self.proving.remove(token)
    }

    /// A 1-1 send to `peer` waits for its bundle from `now`; an earlier
    /// start of the same wait is kept.
    pub fn note_send_waits(&mut self, peer: [u8; ADDRESS_LEN], now: Instant) {
        self.send_waits.entry(peer).or_insert(now);
    }

    /// Since when a 1-1 send to `peer` waits for its bundle.
    pub fn send_waits_since(&self, peer: &[u8; ADDRESS_LEN]) -> Option<Instant> {
        self.send_waits.get(peer).copied()
    }

    /// The peers a 1-1 send waits on for their bundle.
    pub fn send_waiters(&self) -> impl Iterator<Item = &[u8; ADDRESS_LEN]> {
        self.send_waits.keys()
    }

    /// The 1-1 sends to `peer` wait for its bundle no more.
    pub fn end_send_wait(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.send_waits.remove(peer);
    }

    /// Whether the storage node may be asked about `peer` at `now`: never
    /// asked, asked [`CACHED_ASK_WINDOW`] ago or longer, or past the wait a
    /// "busy" answer named.
    pub fn may_ask(&self, peer: &[u8; ADDRESS_LEN], now: Instant) -> bool {
        self.asked.get(peer).is_none_or(|ask| now >= ask.retry_at)
    }

    /// The storage node was asked about `peer` on `link_id` with `challenge`.
    pub fn note_asked(
        &mut self,
        peer: [u8; ADDRESS_LEN],
        link_id: [u8; 16],
        challenge: [u8; FRESHNESS_LEN],
        now: Instant,
    ) {
        self.asked.retain(|_, ask| now < ask.retry_at);
        self.asked.insert(
            peer,
            CachedAsk {
                link_id,
                challenge,
                asked_at: now,
                retry_at: now + CACHED_ASK_WINDOW,
                answered: false,
                busy: false,
            },
        );
    }

    /// The storage node answered "busy" on `link_id`: each open question on
    /// it may be asked again at `until`, and the waits they serve made
    /// progress. The addresses of those questions. A member of a shared
    /// group answering "busy" passes its questions on to the next member
    /// ([`crate::member_pull::MemberPulls::note_busy_on_link`]).
    pub fn note_busy_on_link(
        &mut self,
        link_id: &[u8; 16],
        until: Instant,
    ) -> Vec<[u8; ADDRESS_LEN]> {
        let mut peers: Vec<_> = self
            .asked
            .iter_mut()
            .filter(|(_, ask)| ask.link_id == *link_id && !ask.answered)
            .map(|(peer, ask)| {
                ask.retry_at = until;
                ask.busy = true;
                *peer
            })
            .collect();
        peers.extend(self.members.note_busy_on_link(link_id, until));
        peers
    }

    /// Whether the storage node may still answer about `peer` at `now`: a
    /// question on its live sync Link, not answered, not "busy", and asked
    /// less than [`PQ_BUNDLE_PULL_TTL`] ago. Until then the next source in
    /// the order waits.
    pub fn storage_node_pending(&self, peer: &[u8; ADDRESS_LEN], now: Instant) -> bool {
        self.sync_link.is_some_and(|sync| {
            self.asked.get(peer).is_some_and(|ask| {
                ask.link_id == sync
                    && !ask.answered
                    && !ask.busy
                    && now < ask.asked_at + PQ_BUNDLE_PULL_TTL
            })
        })
    }

    /// The owner `peer` answered this node's direct pull "busy" until `until`.
    pub fn note_owner_busy(&mut self, peer: [u8; ADDRESS_LEN], now: Instant, until: Instant) {
        self.owner_busy.retain(|_, at| now < *at);
        self.owner_busy.insert(peer, until);
    }

    /// Whether the owner `peer` said "busy" and its wait has not run out.
    pub fn is_owner_busy(&self, peer: &[u8; ADDRESS_LEN], now: Instant) -> bool {
        self.owner_busy.get(peer).is_some_and(|until| now < *until)
    }

    /// The challenge of the question an answer about `peer` on `link_id`
    /// closes, once: a second answer, or one on another Link, closes nothing.
    /// The question stands for its window either way, so a refused answer
    /// is not asked for again at once. A question to a member of a shared
    /// group is closed the same way.
    pub fn take_answer(
        &mut self,
        link_id: &[u8; 16],
        peer: &[u8; ADDRESS_LEN],
    ) -> Option<[u8; FRESHNESS_LEN]> {
        let Some(ask) = self
            .asked
            .get_mut(peer)
            .filter(|ask| ask.link_id == *link_id && !ask.answered)
        else {
            return self.members.take_answer(link_id, peer);
        };
        ask.answered = true;
        Some(ask.challenge)
    }
}

/// How long a question to the storage node about one address stands,
/// answered or not, before it may be asked again: a node that holds nothing
/// stays silent, and the question would repeat on every tick.
pub const CACHED_ASK_WINDOW: Duration = Duration::from_secs(10 * 60);

/// A question to the storage node about one address (§3.0, order item 2).
#[derive(Debug)]
struct CachedAsk {
    link_id: [u8; 16],
    challenge: [u8; FRESHNESS_LEN],
    asked_at: Instant,
    /// When it may be asked again: a window after asking, or when a "busy"
    /// answer said.
    retry_at: Instant,
    answered: bool,
    busy: bool,
}

/// Whether a peer that waits for its bundle is asked of the storage node
/// (§3.0 order): when no direct pull can reach it, without a path, when the
/// direct pull made no progress for [`PQ_BUNDLE_PULL_TTL`], or when the
/// owner answered it "busy" — the next source, not a missing bundle.
pub fn wants_storage_node(has_path: bool, stalled: Duration, owner_busy: bool) -> bool {
    !has_path || stalled >= PQ_BUNDLE_PULL_TTL || owner_busy
}

/// A counter of the relay; each feeds one metric
/// (`EventSink::note_bundle_relay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCounter {
    /// The storage node asked about a waiting peer.
    CachedAsked,
    /// A cache answer bound.
    CachedBound,
    /// Part B refused past the future ceiling, any source.
    PartBFuture,
    /// Part B refused as older than the held one, any source.
    PartBRollback,
    /// A client's push refused: the table is full of recent clients.
    CacheRefusedFull,
    /// A request within the right answered "busy" (`0xCA`).
    BusySent,
    /// A "busy" taken on a Link of this node's pull or question.
    BusyHeard,
    /// A member of a shared group asked about a waiting peer.
    MemberAsked,
    /// TASK-827: this node's own bundle pushed onto its storage node.
    OwnPushed,
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const NODE: [u8; ADDRESS_LEN] = [0x77; ADDRESS_LEN];

    struct Client {
        me: PrivateIdentity,
        dest: Destination,
        own: OfflinePrekeyStore,
    }

    fn client() -> Client {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        Client {
            me,
            dest,
            own: OfflinePrekeyStore::new(NOW),
        }
    }

    fn store() -> min_store::Store {
        min_store::Store::open_in_memory().unwrap()
    }

    #[test]
    fn a_push_for_the_address_the_link_proved_is_kept_and_served() {
        let c = client();
        let store = store();
        let push = OwnCached::build(&c.me, &c.dest, &c.own);
        assert!(is_cached_wire(&push.wire));
        assert_eq!(
            take_client_push(&push.wire, &c.dest.hash, &store, NOW).unwrap(),
            BundleCachePut::Stored
        );
        let answer = client_answer(&store, &c.dest.hash, NOW).expect("a client's bundle");
        assert_eq!(answer, push.wire, "served byte for byte");
        let (_, prekey) = PqBundleCached::from_bytes(&answer)
            .unwrap()
            .verify(&c.dest.hash)
            .expect("verifies for the client");
        assert_eq!(prekey.x25519_pub, c.own.current().x25519_pub);
    }

    #[test]
    fn a_push_for_another_address_is_refused_and_keeps_nothing() {
        let c = client();
        let other = client();
        let store = store();
        let push = OwnCached::build(&c.me, &c.dest, &c.own);
        assert!(matches!(
            take_client_push(&push.wire, &other.dest.hash, &store, NOW),
            Err(PushRefused::Verify(_))
        ));
        assert_eq!(store.bundle_cache_len().unwrap(), 0);
    }

    #[test]
    fn a_push_from_beyond_the_future_ceiling_is_refused() {
        let mut c = client();
        // The client's clock runs past the ceiling of the node's.
        c.own = OfflinePrekeyStore::new(NOW + PREKEY_ROTATION_PERIOD_SECS);
        let push = OwnCached::build(&c.me, &c.dest, &c.own);
        let store = store();
        let early = NOW - min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS - 1;
        assert!(matches!(
            take_client_push(&push.wire, &c.dest.hash, &store, early),
            Err(PushRefused::Future { .. })
        ));
        assert_eq!(store.bundle_cache_len().unwrap(), 0);
    }

    #[test]
    fn only_a_clients_bundle_a_sender_would_take_is_served() {
        let c = client();
        let store = store();
        let push = OwnCached::build(&c.me, &c.dest, &c.own);
        take_client_push(&push.wire, &c.dest.hash, &store, NOW).unwrap();
        let valid_until = c.own.current().valid_until;
        let last = (NOW..)
            .step_by(3600)
            .take_while(|now| prekey_fits_pair(valid_until, *now))
            .last()
            .unwrap();
        assert!(client_answer(&store, &c.dest.hash, last).is_some());
        assert_eq!(client_answer(&store, &c.dest.hash, last + 3600), None);

        // A bundle this node only relayed is not a client's.
        let stranger = client();
        let relayed = PqBundleCached::from_bytes(
            &OwnCached::build(&stranger.me, &stranger.dest, &stranger.own).wire,
        )
        .unwrap();
        store
            .bundle_cache_put(
                &CachedBundle {
                    dest_hash: stranger.dest.hash,
                    core_pub: relayed.core_pub,
                    part_a: relayed.part_a.to_bytes(),
                    part_b: relayed.part_b.to_bytes(),
                    valid_until: stranger.own.current().valid_until,
                },
                BundleSource::Relayed,
                NOW,
                cache_limits(true, NOW),
            )
            .unwrap();
        assert_eq!(client_answer(&store, &stranger.dest.hash, NOW), None);
    }

    #[test]
    fn a_bound_bundle_is_kept_forward_only_unless_the_owner_answers() {
        let c = client();
        let store = store();
        let row_of = |own: &OfflinePrekeyStore| {
            let cached =
                PqBundleCached::from_bytes(&OwnCached::build(&c.me, &c.dest, own).wire).unwrap();
            CachedBundle {
                dest_hash: c.dest.hash,
                core_pub: cached.core_pub,
                part_a: cached.part_a.to_bytes(),
                part_b: cached.part_b.to_bytes(),
                valid_until: own.current().valid_until,
            }
        };
        let newer = row_of(&OfflinePrekeyStore::new(NOW + 3600));
        let older = row_of(&c.own);
        assert_eq!(
            keep_bound(&store, &newer, false, false, NOW),
            Ok(BundleCachePut::Stored)
        );
        assert_eq!(
            keep_bound(&store, &older, false, false, NOW),
            Ok(BundleCachePut::Rollback)
        );
        assert_eq!(
            keep_bound(&store, &older, true, false, NOW),
            Ok(BundleCachePut::Stored),
            "the owner's own answer"
        );
        let held = store.bundle_cache_get(&c.dest.hash, NOW).unwrap().unwrap();
        assert_eq!(held.valid_until, older.valid_until);
        assert!(
            store
                .bundle_cache_get_pushed(&c.dest.hash, NOW)
                .unwrap()
                .is_none(),
            "a bound bundle is not a client's push"
        );
    }

    #[test]
    fn a_node_is_pushed_once_per_part_b_and_again_after_rotation() {
        let mut c = client();
        let mut relay = RelayState::default();
        assert!(relay.push_for(None).is_none(), "nothing built yet");
        relay.own = Some(OwnCached::build(&c.me, &c.dest, &c.own));
        let own = relay.push_for(None).expect("first push").clone();
        let token = own.push_token(&NODE);
        relay.note_pushed(NODE, token, own.spk());
        assert_eq!(relay.on_push_proved(&token), Some((NODE, own.spk())));
        assert_eq!(relay.on_push_proved(&token), None, "proved once");
        let held = Some(own.spk());
        assert!(relay.push_for(held).is_none(), "the node holds it");
        relay.own = Some(OwnCached::build(&c.me, &c.dest, &c.own));
        assert!(
            relay.push_for(held).is_none(),
            "a rebuild of the same epoch, as after a restart"
        );

        let own = relay.own.as_ref().unwrap();
        assert!(!own.is_stale(&c.own));
        c.own.rotate_if_due(NOW + PREKEY_ROTATION_PERIOD_SECS);
        assert!(own.is_stale(&c.own), "a new epoch");
        relay.own = Some(OwnCached::build(&c.me, &c.dest, &c.own));
        assert!(relay.push_for(held).is_some(), "a new part B is pushed");
    }

    /// TASK-827: the push is owed on the sync Link it was owed on, once.
    #[test]
    fn a_push_is_owed_once_on_its_own_link() {
        let mut relay = RelayState::default();
        let (link, other) = ([1; 16], [2; 16]);
        assert_eq!(relay.take_owed(&link), None, "nothing owed");
        relay.owe_push(link, NODE);
        assert_eq!(relay.take_owed(&other), None, "another Link");
        assert_eq!(relay.take_owed(&link), Some(NODE));
        assert_eq!(relay.take_owed(&link), None, "paid");
        relay.owe_push(link, NODE);
        relay.owe_push(other, NODE);
        assert_eq!(relay.take_owed(&link), None, "a later Link took it over");
        assert_eq!(relay.take_owed(&other), Some(NODE));
    }

    #[test]
    fn a_waiting_peer_goes_to_the_storage_node_without_a_path_or_a_moving_pull() {
        assert!(wants_storage_node(false, Duration::ZERO, false), "no path");
        assert!(!wants_storage_node(
            true,
            PQ_BUNDLE_PULL_TTL - Duration::from_secs(1),
            false
        ));
        assert!(
            wants_storage_node(true, PQ_BUNDLE_PULL_TTL, false),
            "the direct pull stalled"
        );
        assert!(
            wants_storage_node(true, Duration::ZERO, true),
            "the owner is busy"
        );
    }

    #[test]
    fn the_storage_node_holds_a_peer_until_it_answers_is_silent_or_busy() {
        let mut relay = RelayState::default();
        let peer = [0x31; ADDRESS_LEN];
        let (sync, t0) = ([0x41; 16], Instant::now());
        assert!(!relay.storage_node_pending(&peer, t0), "not asked");
        relay.sync_link = Some(sync);
        relay.note_asked(peer, sync, [1; FRESHNESS_LEN], t0);
        assert!(relay.storage_node_pending(&peer, t0));
        assert!(
            !relay.storage_node_pending(&peer, t0 + PQ_BUNDLE_PULL_TTL),
            "silent"
        );
        relay.sync_link = None;
        assert!(!relay.storage_node_pending(&peer, t0), "the Link is gone");
        relay.sync_link = Some(sync);
        relay.note_busy_on_link(&sync, t0 + Duration::from_secs(60));
        assert!(!relay.storage_node_pending(&peer, t0), "busy");

        let other = [0x32; ADDRESS_LEN];
        relay.note_asked(other, sync, [2; FRESHNESS_LEN], t0);
        assert!(relay.take_answer(&sync, &other).is_some());
        assert!(!relay.storage_node_pending(&other, t0), "answered");
    }

    #[test]
    fn a_question_to_a_member_is_answered_and_told_busy_through_the_relay() {
        let mut relay = RelayState::default();
        let (peer, member, link, t0) = (
            [0x31; ADDRESS_LEN],
            [0x3C; ADDRESS_LEN],
            [0x43; 16],
            Instant::now(),
        );
        relay.members.note_opened(peer, member, t0);
        relay
            .members
            .note_asked(&peer, member, link, [7; FRESHNESS_LEN], t0);
        assert_eq!(relay.take_answer(&link, &peer), Some([7; FRESHNESS_LEN]));
        relay.members.note_opened(peer, [0x3D; ADDRESS_LEN], t0);
        relay
            .members
            .note_asked(&peer, [0x3D; ADDRESS_LEN], link, [8; FRESHNESS_LEN], t0);
        assert_eq!(
            relay.note_busy_on_link(&link, t0 + Duration::from_secs(5)),
            vec![peer]
        );
    }

    #[test]
    fn a_peer_is_asked_once_per_window_and_its_answer_taken_once() {
        let mut relay = RelayState::default();
        let peer = [0x31; ADDRESS_LEN];
        let link = [0x41; 16];
        let t0 = Instant::now();
        assert!(relay.may_ask(&peer, t0));
        relay.note_asked(peer, link, [7; FRESHNESS_LEN], t0);
        assert!(!relay.may_ask(&peer, t0 + CACHED_ASK_WINDOW - Duration::from_secs(1)));
        assert_eq!(relay.take_answer(&[0x42; 16], &peer), None, "another Link");
        assert_eq!(
            relay.take_answer(&link, &[0x32; ADDRESS_LEN]),
            None,
            "not asked"
        );
        assert_eq!(relay.take_answer(&link, &peer), Some([7; FRESHNESS_LEN]));
        assert_eq!(relay.take_answer(&link, &peer), None, "answered");
        assert!(
            !relay.may_ask(&peer, t0 + Duration::from_secs(1)),
            "an answered question stands its window"
        );
        assert!(relay.may_ask(&peer, t0 + CACHED_ASK_WINDOW));
    }

    #[test]
    fn a_busy_storage_node_is_asked_again_when_it_said() {
        let mut relay = RelayState::default();
        let (open, answered, elsewhere) = (
            [0x31; ADDRESS_LEN],
            [0x32; ADDRESS_LEN],
            [0x33; ADDRESS_LEN],
        );
        let link = [0x41; 16];
        let t0 = Instant::now();
        relay.note_asked(open, link, [1; FRESHNESS_LEN], t0);
        relay.note_asked(answered, link, [2; FRESHNESS_LEN], t0);
        relay.note_asked(elsewhere, [0x42; 16], [3; FRESHNESS_LEN], t0);
        relay.take_answer(&link, &answered).unwrap();
        let until = t0 + Duration::from_secs(30);
        assert_eq!(
            relay.note_busy_on_link(&link, until),
            vec![open],
            "only the open question on that Link"
        );
        assert!(!relay.may_ask(&open, until - Duration::from_secs(1)));
        assert!(relay.may_ask(&open, until));
        assert!(!relay.may_ask(&answered, until), "its window stands");
        assert!(!relay.may_ask(&elsewhere, until));
        assert!(
            relay.note_busy_on_link(&[0x43; 16], until).is_empty(),
            "no question there"
        );
    }

    #[test]
    fn a_busy_owner_is_passed_over_until_its_wait_runs_out() {
        let mut relay = RelayState::default();
        let peer = [0x31; ADDRESS_LEN];
        let t0 = Instant::now();
        assert!(!relay.is_owner_busy(&peer, t0));
        relay.note_owner_busy(peer, t0, t0 + Duration::from_secs(5));
        assert!(relay.is_owner_busy(&peer, t0 + Duration::from_secs(4)));
        assert!(!relay.is_owner_busy(&peer, t0 + Duration::from_secs(5)));
    }

    #[test]
    fn a_send_wait_keeps_its_first_start_until_it_ends() {
        let mut relay = RelayState::default();
        let peer = [0x32; ADDRESS_LEN];
        let t0 = Instant::now();
        relay.note_send_waits(peer, t0);
        relay.note_send_waits(peer, t0 + Duration::from_secs(20));
        assert_eq!(relay.send_waits_since(&peer), Some(t0));
        assert_eq!(relay.send_waiters().collect::<Vec<_>>(), vec![&peer]);
        relay.end_send_wait(&peer);
        assert_eq!(relay.send_waits_since(&peer), None);
    }
}
