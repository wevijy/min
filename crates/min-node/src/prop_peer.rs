// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-ABSENT`, layer 2: the state of a neighbouring propagation node.
//!
//! Layer 1 ([`crate::config::PropagationConfig::peers`]) gives the raw list written by
//! the operator. Here it turns into a table that can be polled: who is a neighbour, whether
//! it answered last time, and when to go to it again.
//!
//! Pure logic: no sockets, no tokio, no clock inside. Time arrives as the argument
//! `now_ms` — on the same axis the rest of the node uses (`min_store::now_ms()`), and under
//! `Clock::virtual_paused` the comparison stays
//! between the same clock.
//!
//! # A peer is NEVER dropped from the list, and this follows from the decision
//!
//! The reference has `MAX_UNREACHABLE` (14 days, `LXMPeer.py:39`), after which a peer
//! is removed. But there the removal stands under an explicit condition
//! **`if not peer_id in self.static_peers`** (`LXMRouter.py:2034-2035`): a peer
//! entered by the operator by hand is not dropped by the reference under any
//! unreachability. It drops only the peers COLLECTED by autopeering — that is,
//! exactly the half that we do not have, by the decision of 2026-09-03.
//!
//! Therefore there is no analogue of `MAX_UNREACHABLE` here, and it must not be added: with
//! an operator-supplied list it would gate nothing and would be a tombstone. Removing
//! a peer from the table is an edit of `config.toml`, not a timer. The only thing that
//! unreachability does is spread attempts out in time
//! ([`backoff_ms`]).
//!
//! The discriminator, should this ever become wrong: a source of peers appears that is
//! distinct from the config. Then the question of the record's lifetime returns too.
//!
//! # What is deliberately absent here
//!
//! - **`peering_key` / `peering_cost`** — the PoW key with which the reference limits
//!   autopeering (`LXMPeer.py:227-265`). There is no point limiting a list typed by hand
//!   with work: admission is set by the operator having typed the line.
//! - **`max_peers`** — protection against auto-collection, see the doc block of the `peers` field.
//! - **`unhandled_messages` / `peer_distribution`** — the queue of "what has not yet been
//!   handed to this peer". This is layer 3 (the sync itself), and it runs into the blockers named
//!   in the backlog line: there is not one "node→node" direction on the wire, and the
//!   second layer of dedup (`locally_processed_transient_ids`) does not exist at all.

use min_identity::{Destination, PublicIdentity, ADDRESS_LEN};

/// App name of a propagation node's destination. With [`PROPAGATION_ASPECT`]
/// it is the pair a node builds its own `my_propagation_dest` from, and the one
/// the reference uses to recompute a peer's address from its identity
/// (`LXMRouter.py:2098,2149`).
pub const LXMF_APP_NAME: &str = "lxmf";

/// Aspect of a propagation node's destination, see [`LXMF_APP_NAME`].
pub const PROPAGATION_ASPECT: &str = "propagation";

/// Aspect of a node's own delivery destination (`my_lxmf_dest`), see
/// [`LXMF_APP_NAME`].
pub const DELIVERY_ASPECT: &str = "delivery";

/// `PROP-PEER-KEY-FROM-BUNDLE`: the `lxmf.propagation` address of a proved
/// identity.
///
/// `None` for a core-only identity: without the ML-DSA key its hash is not an
/// address ([`PublicIdentity::hash`]), and an address recomputed from it would
/// name nobody. Such an identity has to be proved by part A of its bundle
/// first.
pub fn propagation_dest_of(identity: &PublicIdentity) -> Option<[u8; ADDRESS_LEN]> {
    if !identity.is_pq_bound() {
        return None;
    }
    Destination::single_input(identity, LXMF_APP_NAME, &[PROPAGATION_ASPECT])
        .ok()
        .map(|d| d.hash)
}

/// What an incoming node is to this table, judged by the identity it proved
/// (`PROP-PEER-KEY-FROM-BUNDLE`, side B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAdmission {
    /// Its propagation address, recomputed from its keys, is on the list.
    Peer([u8; ADDRESS_LEN]),
    /// Proved, but its propagation address is not on the list.
    NotListed([u8; ADDRESS_LEN]),
    /// Core-only: there is no address to recompute until part A binds it.
    Unproved,
}

/// The step by which attempts are spread out after each consecutive failure.
///
/// Parity with the reference: `LXMPeer.SYNC_BACKOFF_STEP = 12*60` seconds
/// (`LXMPeer.py:45`), growth is linear — `sync_backoff += STEP` on each
/// failed Link (`LXMPeer.py:321-322`), reset to zero on success
/// (`LXMPeer.py:330`).
pub const PEER_SYNC_BACKOFF_STEP_MS: u64 = 12 * 60 * 1_000;

/// The ceiling of the interval between attempts. **The reference has no ceiling** — there
/// linear growth is not bounded by anything.
///
/// # Why the ceiling appeared with us in particular
///
/// It appeared together with the decision "peers only from the config". Without a ceiling
/// linear growth is exactly the mechanism of retirement: a peer that was down for a day
/// is polled again only after another day, and a neighbour that came back is noticed
/// a day later. In the reference this is tolerable, because there an unreachable peer is
/// eventually removed (`MAX_UNREACHABLE`); with us it is never removed, and
/// unbounded growth would mean a silent eternal reference instead of a retirement.
///
/// The price of the ceiling is one Link attempt per hour per peer. The list of peers is written
/// by hand and is therefore small, so the price does not scale; with autopeering, where the list
/// grows by itself, the same ceiling would be wrong.
///
/// **The number was chosen for the property, not measured by an instrument:** the property is "the
/// time to notice a returning neighbour is bounded from above", and it holds for any
/// finite ceiling. The specific hour is refuted by an operator's observation
/// "the neighbour came back, but the queue stood longer than tolerable"; there is no
/// instrument today that would name what is tolerable.
pub const PEER_SYNC_BACKOFF_MAX_MS: u64 = 60 * 60 * 1_000;

/// How long to wait before going to a peer after `consecutive_failures` failures in a row.
///
/// `0` failures — go immediately: this is either a new peer or one that has just
/// answered.
pub fn backoff_ms(consecutive_failures: u32) -> u64 {
    u64::from(consecutive_failures)
        .saturating_mul(PEER_SYNC_BACKOFF_STEP_MS)
        .min(PEER_SYNC_BACKOFF_MAX_MS)
}

/// What the node remembers about a neighbouring propagation node.
///
/// The fields are closed not out of taste: `next_attempt_ms` is derived from
/// `consecutive_failures`, and it is recalculated in exactly two transitions
/// ([`PropPeer::record_reachable`] / [`PropPeer::record_unreachable`]).
/// An open field would allow shifting the deadline without touching the counter, and then
/// "how many times in a row it did not answer" would stop answering for "when we go".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropPeer {
    dest_hash: [u8; ADDRESS_LEN],
    alive: bool,
    last_heard_ms: Option<u64>,
    consecutive_failures: u32,
    next_attempt_ms: u64,
    serving: bool,
}

impl PropPeer {
    /// A new peer: not yet heard even once, one may go to it immediately.
    ///
    /// `alive = false`, not `true`: "not checked" and "answers" are different
    /// things, and an optimistic start would lie to the operator in the very first report.
    pub fn new(dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self {
            dest_hash,
            alive: false,
            last_heard_ms: None,
            consecutive_failures: 0,
            next_attempt_ms: 0,
            // While the card has not arrived, the peer counts as working: otherwise a node
            // started earlier than its neighbour would never go to it, and "did not
            // declare itself switched off" and "declared itself switched off" are
            // different things.
            serving: true,
        }
    }

    /// The peer's destination hash — where to dial it.
    pub fn dest_hash(&self) -> &[u8; ADDRESS_LEN] {
        &self.dest_hash
    }

    /// Whether the peer answered the last attempt. `false` for a new peer means
    /// "not checked", not "down"; [`Self::last_heard_ms`] tells them apart.
    pub fn is_alive(&self) -> bool {
        self.alive
    }

    /// When the peer last answered. `None` — it has never answered for the whole
    /// lifetime of the table.
    pub fn last_heard_ms(&self) -> Option<u64> {
        self.last_heard_ms
    }

    /// How many failures in a row. This is the unreachability counter: it gates
    /// [`Self::next_attempt_ms`], not the lifetime of the record — a peer from the operator's list
    /// is never retired (see the module header).
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Not before what moment to go to the peer again.
    pub fn next_attempt_ms(&self) -> u64 {
        self.next_attempt_ms
    }

    /// Whether it is time to go to the peer.
    pub fn is_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_attempt_ms
    }

    /// The peer answered: the backoff is lifted entirely, the next attempt is not deferred.
    pub fn record_reachable(&mut self, now_ms: u64) {
        self.alive = true;
        self.last_heard_ms = Some(now_ms);
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms;
    }

    /// The peer did not answer: the counter grows, the next attempt is pushed out by
    /// [`backoff_ms`] from the current moment.
    pub fn record_unreachable(&mut self, now_ms: u64) {
        self.alive = false;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.next_attempt_ms = now_ms.saturating_add(backoff_ms(self.consecutive_failures));
    }

    /// `PROP-PEER-SYNC-DRIVER`: the peer answered `Throttled` — "you are sending too often".
    ///
    /// The third transition that changes [`Self::next_attempt_ms`], and it deliberately does NOT
    /// touch [`Self::consecutive_failures`]: the peer answered, that is, it is reachable,
    /// and the unreachability counter would lie here. The pause is parity with
    /// `PN_STAMP_THROTTLE` (`LXMRouter.py:60`, the reaction in `LXMPeer.py:417-421`),
    /// and it is not about this envelope, but about this moment.
    pub fn record_throttled(&mut self, now_ms: u64, pause_ms: u64) {
        self.alive = true;
        self.last_heard_ms = Some(now_ms);
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms.saturating_add(pause_ms);
    }

    /// Step 9 of the plan: the peer's card arrived (the announce of its `lxmf.propagation`).
    ///
    /// Two halves, and both are from parity with the reference
    /// (`LXMRouter.py:1904-1918` via `Handlers.py:68-77`):
    ///
    /// 1. **The backoff is zeroed.** The peer is heard on the air, so there is no point spreading
    ///    attempts any further: a neighbour that came back a minute ago would otherwise wait for
    ///    its hour ([`PEER_SYNC_BACKOFF_MAX_MS`]).
    /// 2. **The working flag is remembered** ([`Self::is_serving`]): a card with
    ///    `enabled = false` means "I am not accepting mail right now", and there is no point
    ///    going to such a peer. It is not dropped from the table at that — the list is
    ///    edited by the operator, not by the air (see the module header).
    ///
    /// [`Self::alive`] is NOT set here: the card proves that the peer speaks, not that our Link
    /// to it comes up — and `alive` answers precisely for the last attempt.
    ///
    /// The cost of the stamp from the card (`pn_announce::PnAnnounce::stamp_cost`)
    /// is deliberately not stored: A forwards a foreign envelope as is, and does not recompute
    /// the peer's stamp (decision F2 — the envelope's author pays, and the receiver checks
    /// against its own price). A field that nobody reads would be a tombstone.
    pub fn note_card(&mut self, now_ms: u64, enabled: bool) {
        self.serving = enabled;
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms;
    }

    /// Whether the peer declared, in its last card, that it accepts mail. `true` for a peer
    /// whose card we have not yet heard (see [`Self::new`]).
    pub fn is_serving(&self) -> bool {
        self.serving
    }

    /// How long the peer has been silent as of `now_ms`.
    ///
    /// `None` — either the peer is alive, or it has never been heard: "silent 0 ms" and
    /// "has never answered" are different answers, and folding them into one number
    /// would lose the one that interests the operator.
    pub fn unreachable_for_ms(&self, now_ms: u64) -> Option<u64> {
        if self.alive {
            return None;
        }
        Some(now_ms.saturating_sub(self.last_heard_ms?))
    }
}

/// The neighbours with which the operator has allowed syncing the queue.
///
/// The order is as in the config: the list is typed by hand, and rearranging it would make it
/// harder for the operator to check against what they entered.
#[derive(Debug, Clone, Default)]
pub struct PeerTable {
    peers: Vec<PropPeer>,
}

impl PeerTable {
    /// Build the table from the parsed [`crate::config::PropagationConfig::peer_hashes`].
    ///
    /// Two decisions that config parsing could not make, because it does not know
    /// its own address:
    ///
    /// 1. **The node's own address is discarded.** It gets into the list not through
    ///    carelessness, but when one `config.toml` is rolled out to a fleet of nodes.
    ///    Left in place, it would give the node a sync with itself: a Link to its own
    ///    `lxmf.propagation`, and each of its own records would be "new" for a peer
    ///    which the node itself is.
    /// 2. **Duplicates are removed.** One neighbour entered twice would get two
    ///    independent state records: two failure counters, two deadlines
    ///    for the next attempt, twice as many Links to one address.
    ///
    /// `own_propagation_dest` = `None` means "the node is not running as a propagation
    /// node". Then there is nothing to discard — but the table is not needed either;
    /// the decision "whether to build it at all" is made by the caller.
    pub fn from_config(
        entries: &[[u8; ADDRESS_LEN]],
        own_propagation_dest: Option<&[u8; ADDRESS_LEN]>,
    ) -> Self {
        let mut peers: Vec<PropPeer> = Vec::with_capacity(entries.len());
        for hash in entries {
            if own_propagation_dest.is_some_and(|own| own == hash) {
                tracing::warn!(
                    entry = %hex::encode(hash),
                    "propagation.peers: the node's own address — entry is ignored"
                );
                continue;
            }
            if peers.iter().any(|p| p.dest_hash() == hash) {
                tracing::warn!(
                    entry = %hex::encode(hash),
                    "propagation.peers: address repeated — entry is ignored"
                );
                continue;
            }
            peers.push(PropPeer::new(*hash));
        }
        Self { peers }
    }

    /// How many neighbours are in the table.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether the table is empty — that is, whether peering is switched off.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Whether the address is listed as a neighbour. This is also the receive discriminator
    /// for layer 3: an inbound peer presenting its identity becomes a peer only if its
    /// propagation destination is in the operator's list (an analogue of
    /// `from_static_only`, `LXMRouter.py:2101`).
    pub fn contains(&self, dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.peers.iter().any(|p| p.dest_hash() == dest_hash)
    }

    /// Side B of `PROP-PEER-KEY-FROM-BUNDLE`: admit an incoming node by the
    /// identity it proved, as the reference does (`LXMRouter.py:2098,2149`) —
    /// recompute its propagation address from its keys and look that up in
    /// the list, never an address the node names itself.
    ///
    /// `presented` must be an identity the node has shown it holds (the peer
    /// session's job); this only maps proved keys to the operator's list. A
    /// core-only identity is [`PeerAdmission::Unproved`], even when its core
    /// keys belong to a listed node.
    pub fn admit(&self, presented: &PublicIdentity) -> PeerAdmission {
        let Some(dest) = propagation_dest_of(presented) else {
            return PeerAdmission::Unproved;
        };
        if self.contains(&dest) {
            PeerAdmission::Peer(dest)
        } else {
            PeerAdmission::NotListed(dest)
        }
    }

    /// The neighbours in config order.
    pub fn iter(&self) -> impl Iterator<Item = &PropPeer> {
        self.peers.iter()
    }

    /// The neighbour for recording the outcome of an attempt.
    pub fn get_mut(&mut self, dest_hash: &[u8; ADDRESS_LEN]) -> Option<&mut PropPeer> {
        self.peers.iter_mut().find(|p| p.dest_hash() == dest_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; ADDRESS_LEN] = [0xAA; ADDRESS_LEN];
    const B: [u8; ADDRESS_LEN] = [0xBB; ADDRESS_LEN];

    #[test]
    fn new_peer_is_due_immediately_and_not_claimed_alive() {
        let p = PropPeer::new(A);
        assert!(p.is_due(0), "a new peer is contacted right away");
        assert!(!p.is_alive(), "'not checked' is not the same as 'responds'");
        assert_eq!(p.last_heard_ms(), None);
        assert_eq!(p.consecutive_failures(), 0);
        assert_eq!(
            p.unreachable_for_ms(1_000),
            None,
            "a peer never heard from is silent not for '0 ms', but for an unknown amount"
        );
    }

    /// A reference for the "did not answer" transition: it checks not that the
    /// call did not fail, but that the counter GREW and the deadline of the next attempt SHIFTED,
    /// and by exactly one reference step.
    #[test]
    fn each_failure_grows_the_counter_and_moves_the_deadline() {
        let mut p = PropPeer::new(A);
        let mut seen = Vec::new();
        for step in 1..=3u64 {
            let now = step * 1_000;
            p.record_unreachable(now);
            seen.push((p.consecutive_failures(), p.next_attempt_ms() - now));
            assert!(!p.is_alive());
            assert!(
                !p.is_due(now),
                "it is too early to go right after a refusal"
            );
        }
        assert_eq!(
            seen,
            vec![
                (1, PEER_SYNC_BACKOFF_STEP_MS),
                (2, 2 * PEER_SYNC_BACKOFF_STEP_MS),
                (3, 3 * PEER_SYNC_BACKOFF_STEP_MS),
            ],
            "growth is linear and steps by the reference — three transitions really executed"
        );
    }

    /// Step 9: the peer's card lifts the backoff instead of waiting for its hour. The arm
    /// asserts that the transition was EXECUTED: the peer is pushed to the ceiling (an hour), and
    /// after the card it can be approached right now.
    #[test]
    fn a_card_clears_the_backoff_of_a_peer_that_was_in_the_hour_long_wait() {
        let mut p = PropPeer::new(A);
        for step in 1..=10u64 {
            p.record_unreachable(step * 1_000);
        }
        let now = 10_000;
        assert_eq!(
            p.next_attempt_ms() - now,
            PEER_SYNC_BACKOFF_MAX_MS,
            "scene: the peer sits at the maximum interval"
        );
        assert!(!p.is_due(now));

        p.note_card(now, true);
        assert!(
            p.is_due(now),
            "the card put the peer back in the queue immediately"
        );
        assert_eq!(p.consecutive_failures(), 0);
        assert!(p.is_serving());
        assert!(
            !p.is_alive(),
            "a card means 'the peer speaks', not 'our Link came up'"
        );
    }

    /// A card with `enabled = false` does not remove the peer — it skips it.
    /// The discriminator: the record is in place, and the working flag is cleared.
    #[test]
    fn a_card_that_says_not_serving_skips_the_peer_without_removing_it() {
        let mut table = PeerTable::from_config(&[A, B], None);
        assert_eq!(table.len(), 2);
        table
            .get_mut(&A)
            .expect("peer A in the table")
            .note_card(5_000, false);
        assert!(!table.get_mut(&A).expect("A is in place").is_serving());
        assert!(
            table.get_mut(&B).expect("B is in place").is_serving(),
            "control: a card from A does not touch the neighbour"
        );
        assert_eq!(
            table.len(),
            2,
            "a peer does not drop out of the operator's list"
        );
    }

    /// `Throttled` is a pause, not a failure: the deadline of the next attempt moves by
    /// the named pause, and the unreachability counter stays at zero, because
    /// the peer ANSWERED.
    #[test]
    fn a_throttled_peer_waits_without_being_called_unreachable() {
        let mut p = PropPeer::new(A);
        p.record_unreachable(1_000);
        assert_eq!(
            p.consecutive_failures(),
            1,
            "scene: one refusal has already happened"
        );

        p.record_throttled(2_000, crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS);
        assert_eq!(p.consecutive_failures(), 0);
        assert!(p.is_alive(), "the peer that answered is reachable");
        assert!(!p.is_due(2_000 + crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS - 1));
        assert!(p.is_due(2_000 + crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS));
    }

    #[test]
    fn backoff_is_capped_and_the_cap_is_reached() {
        let uncapped = PEER_SYNC_BACKOFF_MAX_MS / PEER_SYNC_BACKOFF_STEP_MS;
        assert!(uncapped >= 2, "scene: the ceiling is above one step");
        assert_eq!(
            backoff_ms(u32::try_from(uncapped).expect("too few steps to the ceiling")),
            PEER_SYNC_BACKOFF_MAX_MS
        );
        assert_eq!(backoff_ms(u32::MAX), PEER_SYNC_BACKOFF_MAX_MS);
        assert_eq!(backoff_ms(0), 0);
    }

    /// A peer that answered lifts the backoff entirely: the next attempt is not deferred,
    /// the counter is zeroed. Otherwise one answer in the middle of a long silence would leave
    /// the peer on an hourly interval forever.
    #[test]
    fn answer_clears_the_whole_backoff() {
        let mut p = PropPeer::new(A);
        for step in 1..=5u64 {
            p.record_unreachable(step * 1_000);
        }
        assert_eq!(
            p.consecutive_failures(),
            5,
            "scene: the backoff really accumulated"
        );
        assert!(!p.is_due(6_000));

        p.record_reachable(6_000);
        assert!(p.is_alive());
        assert_eq!(p.consecutive_failures(), 0);
        assert_eq!(p.last_heard_ms(), Some(6_000));
        assert!(p.is_due(6_000), "after an answer one may go immediately");
        assert_eq!(p.unreachable_for_ms(6_000), None);
    }

    /// A peer silent for longer than the reference's `MAX_UNREACHABLE` stays in the table:
    /// a config edit removes it, not a timer. The arm guards precisely the
    /// property by which our branch of the fork differs from autopeering.
    #[test]
    fn long_silent_peer_stays_in_the_table() {
        const REFERENCE_MAX_UNREACHABLE_MS: u64 = 14 * 24 * 60 * 60 * 1_000;
        let mut table = PeerTable::from_config(&[A], None);
        let p = table.get_mut(&A).expect("peer created");
        p.record_reachable(0);
        p.record_unreachable(1_000);

        let long_after = REFERENCE_MAX_UNREACHABLE_MS + 1_000;
        let p = table.get_mut(&A).expect("peer in place");
        assert_eq!(
            p.unreachable_for_ms(long_after),
            Some(long_after),
            "silence is counted from the last answer"
        );
        assert_eq!(
            table.len(),
            1,
            "the silence period does not remove the peer from the list"
        );
        assert!(table.contains(&A));
        assert!(
            table.get_mut(&A).expect("peer in place").is_due(long_after),
            "we still go to a silent peer — the backoff ceiling keeps the link from becoming \
                permanent"
        );
    }

    #[test]
    fn table_drops_own_address_and_duplicates_keeping_order() {
        let table = PeerTable::from_config(&[B, A, B, A], Some(&A));
        assert_eq!(table.len(), 1);
        assert!(table.contains(&B));
        assert!(!table.contains(&A), "our own address is not a neighbour");
        assert_eq!(
            table.iter().map(|p| *p.dest_hash()).collect::<Vec<_>>(),
            vec![B]
        );
    }

    #[test]
    fn table_without_own_address_keeps_config_order() {
        let table = PeerTable::from_config(&[B, A], None);
        assert_eq!(
            table.iter().map(|p| *p.dest_hash()).collect::<Vec<_>>(),
            vec![B, A],
            "the operator's order is preserved"
        );
        assert!(!table.is_empty());
        assert!(PeerTable::default().is_empty());
    }

    fn core_only(id: &min_identity::PrivateIdentity) -> PublicIdentity {
        PublicIdentity::from_bytes(&id.public().to_bytes()).expect("core keys parse")
    }

    /// `PROP-PEER-KEY-FROM-BUNDLE`, side B: the address is recomputed from the
    /// proved keys with the app name and aspect a node builds its own
    /// `my_propagation_dest` from, and only a listed one is a peer.
    #[test]
    fn admit_recomputes_the_propagation_address_from_proved_keys() {
        let listed = min_identity::PrivateIdentity::generate();
        let stranger = min_identity::PrivateIdentity::generate();
        let listed_prop = Destination::single_input(&listed.public(), "lxmf", &["propagation"])
            .expect("destination builds")
            .hash;
        let stranger_prop = Destination::single_input(&stranger.public(), "lxmf", &["propagation"])
            .expect("destination builds")
            .hash;
        assert_eq!(propagation_dest_of(&listed.public()), Some(listed_prop));

        let table = PeerTable::from_config(&[listed_prop], None);
        assert_eq!(
            table.admit(&listed.public()),
            PeerAdmission::Peer(listed_prop)
        );
        assert_eq!(
            table.admit(&stranger.public()),
            PeerAdmission::NotListed(stranger_prop),
            "a proved identity whose address is not on the list is not a peer"
        );
    }

    /// Core keys alone recompute no address: a core-only identity is
    /// `Unproved` even when those keys are a listed node's. The core-only
    /// announce binding is TOFU, and admitting on it is what F7 rules out.
    #[test]
    fn admit_refuses_a_core_only_identity_of_a_listed_node() {
        let listed = min_identity::PrivateIdentity::generate();
        let listed_prop = propagation_dest_of(&listed.public()).expect("proved identity");
        let table = PeerTable::from_config(&[listed_prop], None);

        assert_eq!(propagation_dest_of(&core_only(&listed)), None);
        assert_eq!(table.admit(&core_only(&listed)), PeerAdmission::Unproved);
    }

    /// The operator lists propagation addresses. A node's delivery address on
    /// the list does not make it a peer: the aspect of the recomputation is
    /// fixed, not taken from whatever the list happens to hold.
    #[test]
    fn admit_does_not_take_a_listed_delivery_address_for_a_peer() {
        let node = min_identity::PrivateIdentity::generate();
        let delivery = Destination::single_input(&node.public(), "lxmf", &["delivery"])
            .expect("destination builds")
            .hash;
        let prop = propagation_dest_of(&node.public()).expect("proved identity");
        let table = PeerTable::from_config(&[delivery], None);

        assert_eq!(table.admit(&node.public()), PeerAdmission::NotListed(prop));
    }
}
