// SPDX-License-Identifier: Apache-2.0
//! TASK-598: the rendezvous addresses of this node's contact pairs
//! (`plans/unlinkable-addresses.md` §3.1, §0.1 P6, P7).
//!
//! A pair of contacts shares a secret (`min_store::rendezvous`). From it the
//! node derives, per period, the address it **listens** on for that contact
//! and the address it **seeks** the contact on; the two differ, each names
//! the one being looked for. Neither is derivable from a contact card, and
//! the addresses of two periods or two pairs share nothing.
//!
//! An address answers with a key derived from the same secret
//! ([`min_crypto::rendezvous::rendezvous_key_seed`]): the path answer and
//! the `LinkProof` are signed by it, never by the node's identity. The
//! address is the hash of that key (TASK-600), so a relay checks a path
//! answer passing through against the address, learns the key from it and
//! checks the proof with it; the seeker computes it beforehand and takes no
//! other.
//!
//! No I/O of its own: the node loop hands it the store, and the periods come
//! from the node's [`Clock`].

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use min_crypto::rendezvous::{
    listened_periods, mailbox_addr, mailbox_period, rendezvous_addr, rendezvous_key,
    rendezvous_link_psk, rendezvous_period, RendezvousLinkPsk, RendezvousSecret,
    FIRST_CONTACT_PERIOD,
};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_store::rendezvous::{
    one_time_card_expired, RendezvousSecrets, CARD_SECRETS_MAX, EARLIER_SECRETS_MAX,
};
use tokio::time::Instant;

use crate::clock::Clock;
use crate::link::state::PairLink;

/// TASK-594: how many mailbox periods back a recipient still collects from.
/// A propagation node holds an envelope for 30 days
/// (`crate::propagation::PROP_TTL_MS`); one more day covers a sender whose
/// clock ran behind when it sealed.
pub const MAILBOX_PERIODS_BACK: u64 = 31;

/// TASK-594: how many mailbox periods ahead a recipient collects from: a
/// sender whose clock ran ahead.
pub const MAILBOX_PERIODS_AHEAD: u64 = 1;

/// The address `listener` answers on at `unix_secs` for the pair holding
/// `secret`. For instruments that look for a pair's addresses on the air.
pub fn pair_address(
    secret: &[u8; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    unix_secs: u64,
) -> [u8; ADDRESS_LEN] {
    rendezvous_addr(secret, listener, rendezvous_period(unix_secs))
}

pub use min_crypto::rendezvous::RENDEZVOUS_PERIOD_SECS;

/// TASK-849 (decision 2026-12-20): how long before a rendezvous
/// period ends a node stops putting the period's addresses on the air. From
/// then on it speaks the next period's ([`speaking_period`]), which its
/// contacts already listen on ([`listened_periods`]), and its pair Links of
/// the ending period close as soon as nothing is under way on them — so no
/// frame of such a Link, its `LINKCLOSE` included, goes out after the
/// period. Two Link watchdog ticks (`WATCHDOG_MAX_SLEEP`, 5 s), the tick the
/// close runs on.
pub const SPEAK_AHEAD_SECS: u64 = 10;

/// TASK-849: the period whose addresses a node speaks at `unix_secs`: the
/// next one from [`SPEAK_AHEAD_SECS`] before a period ends.
pub fn speaking_period(unix_secs: u64) -> u64 {
    rendezvous_period(unix_secs.saturating_add(SPEAK_AHEAD_SECS))
}

/// TASK-871: from what difference between a contact's clock and this
/// phone's the app is told ([`crate::NodeEvent::ContactClock`]): the pair
/// still meets on an hour's difference, but the times under its messages are
/// already wrong for a person to notice.
pub const CLOCK_OFF_TOLD_SECS: i64 = 30 * 60;

/// TASK-871: a change of a contact's clock smaller than this is the way of
/// the packet and the crystal's drift, not another clock.
const CLOCK_OFF_STEP_SECS: i64 = 60;

/// TASK-871: how many of this node's former clocks it still answers by.
const FORMER_CLOCKS_KEPT: usize = 4;

/// Width of the core public key an address answers with.
pub const RENDEZVOUS_KEY_LEN: usize = 64;

/// TASK-600: how long a path to a rendezvous address is kept: one period,
/// the life of the address (`plans/unlinkable-addresses.md` §3.3). A relay
/// answers a foreign path request from its table no longer than that.
pub const RENDEZVOUS_PATH_TTL: Duration =
    Duration::from_secs(min_crypto::rendezvous::RENDEZVOUS_PERIOD_SECS);

/// TASK-600: whether `public_key` is the key the rendezvous address `dest`
/// answers with. Anyone can ask it of a path answer: the address is the
/// hash of the key ([`min_crypto::rendezvous::rendezvous_addr_of_key`]).
pub fn answers_for(dest: &[u8; ADDRESS_LEN], public_key: &[u8; RENDEZVOUS_KEY_LEN]) -> bool {
    min_crypto::rendezvous::rendezvous_addr_of_key(public_key) == *dest
}

/// TASK-600: how long the path to `dest` held in `entry` is kept, when the
/// rest are kept `ttl`.
pub fn path_ttl(dest: &[u8; ADDRESS_LEN], entry: &min_path::PathEntry, ttl: Duration) -> Duration {
    if answers_for(dest, &entry.public_identity.to_bytes()) {
        ttl.min(RENDEZVOUS_PATH_TTL)
    } else {
        ttl
    }
}

/// One address this node answers on.
struct Listened {
    /// The contact of the pair; `None` on an own card's address.
    peer: Option<[u8; ADDRESS_LEN]>,
    secret: RendezvousSecret,
    period: u64,
    /// TASK-871: how far the clock the period is of is off this node's.
    clock_off: i64,
}

/// One address this node asked a path for.
struct Sought {
    peer: [u8; ADDRESS_LEN],
    period: u64,
    asked_at: Instant,
    /// A `LinkRequest` waits for the answer; `false` when only a packet
    /// outside a Link asked (TASK-602).
    for_link: bool,
    /// TASK-595: the address is derived from a secret the pair keeps beside
    /// its current one ([`secret_of`]), not from the current.
    beside: Option<usize>,
    /// TASK-860: only the direct neighbours were asked. Such a request
    /// stands in for no other: a message still has its own sent everywhere.
    near_only: bool,
}

impl Sought {
    /// Whether a request sent everywhere is younger than `window` at `now`.
    fn in_flight(&self, now: Instant, window: Duration) -> bool {
        !self.near_only && now.duration_since(self.asked_at) < window
    }
}

/// TASK-871: what [`Rendezvous::heard_clock`] made of a contact's clock:
/// seconds it is ahead of this node's (behind, when negative).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeardClock {
    /// As known now.
    pub off_secs: i64,
    /// As known before.
    pub was_secs: i64,
}

impl HeardClock {
    /// Whether the app is told: the clocks differ, or no longer do.
    pub fn is_told(&self) -> bool {
        [self.off_secs, self.was_secs]
            .iter()
            .any(|off| off.saturating_abs() >= CLOCK_OFF_TOLD_SECS)
    }
}

/// TASK-871: one way to look for a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Way {
    /// TASK-595: on a secret the pair keeps beside its current one
    /// ([`secret_of`]).
    beside: Option<usize>,
    /// The period of the address.
    period: u64,
}

/// The secret of the pair a search takes: the current one, or the one at
/// `beside` among those kept beside it ([`RendezvousSecrets::kept`]). `None`
/// when that one is kept no more.
fn secret_of(secrets: &RendezvousSecrets, beside: Option<usize>) -> Option<&RendezvousSecret> {
    match beside {
        None => Some(&secrets.current),
        Some(at) => secrets.kept().nth(at),
    }
}

/// TASK-604: where a Link to a contact of a pair with a secret is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dial {
    /// The rendezvous address the `LinkRequest` names.
    pub addr: [u8; ADDRESS_LEN],
    /// The key the `LinkProof` must be signed with.
    pub key: [u8; RENDEZVOUS_KEY_LEN],
}

/// TASK-602: how long a path request sent for a packet outside a Link is
/// not repeated while unanswered. The packet itself does not wait for the
/// answer, so the request is only as urgent as the next packet.
const PACKET_SEEK_IN_FLIGHT: Duration = Duration::from_secs(60);

/// What [`Rendezvous::seek`] says about the path to a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seek {
    /// Ask for a path to this address now.
    Ask([u8; ADDRESS_LEN]),
    /// A request for this address is still in flight.
    InFlight([u8; ADDRESS_LEN]),
}

/// A verified path answer: the contact `peer` answers on `addr` with `key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    /// The contact's identity address.
    pub peer: [u8; ADDRESS_LEN],
    /// The rendezvous address the `LinkRequest` goes to.
    pub addr: [u8; ADDRESS_LEN],
    /// The key the `LinkProof` must be signed with.
    pub key: [u8; RENDEZVOUS_KEY_LEN],
    /// Whether a `LinkRequest` waits for this answer. `false`: only a packet
    /// outside a Link asked, and nothing is to be raised (TASK-602).
    pub for_link: bool,
    /// TASK-860: only the direct neighbours were asked for this answer
    /// ([`Rendezvous::seek_near`]).
    pub near: bool,
}

/// TASK-618 measurement lever: mailbox addresses node `who` also walks,
/// besides its own. A holder of a contact's card can compute that contact's
/// mailbox (`mailbox_addr(card secret, contact, period)`) and ask the
/// storage node for it; this lets a test play that holder. Process-wide,
/// set before the walk starts. Behind `test-utils`: without it the lever
/// does not exist and a node walks only its own mailboxes.
#[cfg(any(test, feature = "test-utils"))]
static PEEKED_MAILBOXES: std::sync::Mutex<Vec<([u8; ADDRESS_LEN], [u8; ADDRESS_LEN])>> =
    std::sync::Mutex::new(Vec::new());

/// See [`PEEKED_MAILBOXES`].
#[cfg(any(test, feature = "test-utils"))]
pub fn peek_mailbox_measurement(who: [u8; ADDRESS_LEN], mailbox: [u8; ADDRESS_LEN]) {
    PEEKED_MAILBOXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((who, mailbox));
}

#[cfg(any(test, feature = "test-utils"))]
fn peeked_mailboxes(who: &[u8; ADDRESS_LEN]) -> Vec<[u8; ADDRESS_LEN]> {
    PEEKED_MAILBOXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(at, _)| at == who)
        .map(|(_, mailbox)| *mailbox)
        .collect()
}

#[cfg(not(any(test, feature = "test-utils")))]
fn peeked_mailboxes(_who: &[u8; ADDRESS_LEN]) -> Vec<[u8; ADDRESS_LEN]> {
    Vec::new()
}

/// The rendezvous state of one node.
pub struct Rendezvous {
    /// This node's delivery address: the listener its contacts name.
    me: [u8; ADDRESS_LEN],
    clock: Clock,
    secrets: HashMap<[u8; ADDRESS_LEN], RendezvousSecrets>,
    /// TASK-595: the secrets of own cards nobody has used yet. The node
    /// answers on their addresses as on a pair's; the first contact proved
    /// there takes the secret as the pair's ([`Rendezvous::adopt_card`]).
    /// TASK-807: each one only until its lifetime runs out
    /// (`min_store::rendezvous::ONE_TIME_CARD_LIFETIME_MS`).
    cards: Vec<Card>,
    /// TASK-595: the secret of the public card, one every holder may use
    /// until it is revoked: its addresses stay the card's whatever pairs
    /// were born on them.
    public_card: Option<RendezvousSecret>,
    /// Cards revoked while the store may still hold their secret (it refused
    /// the erase, locked): [`Rendezvous::load`] must not bring them back and
    /// erases their rows once the store lets it.
    revoked_cards: Vec<RendezvousSecret>,
    /// The period `listened` was built for.
    built_for: Option<u64>,
    listened: HashMap<[u8; ADDRESS_LEN], Listened>,
    sought: HashMap<[u8; ADDRESS_LEN], Sought>,
    /// TASK-602: the addresses a path answer was verified for, and when:
    /// the relays on the way hold the key ([`RENDEZVOUS_PATH_TTL`]), and a
    /// packet outside a Link asks no more.
    reached: HashMap<[u8; ADDRESS_LEN], Instant>,
    /// TASK-871: how far each contact's clock is ahead of this node's,
    /// seconds, for those known to differ. A contact is sought by its own
    /// clock; what it says reaches the addresses of its own pair only.
    clock_off: HashMap<[u8; ADDRESS_LEN], i64>,
    /// TASK-871: this node's former clocks minus its present one, seconds:
    /// a contact not told yet that the clock was set seeks it by the old one.
    former_clocks: Vec<i64>,
    /// TASK-871: the stored differences were handed to the app
    /// ([`Rendezvous::stored_clocks_once`]); `None` before the first read.
    clocks_told: Option<bool>,
    /// TASK-871: by how much the clock was set while the store refused.
    unsettled_secs: i64,
    /// Contacts forgotten while the store may still hold their secret (it
    /// refused the wipe, locked): [`Rendezvous::load`] must not bring them
    /// back and erases their rows once the store lets it.
    forgotten: HashSet<[u8; ADDRESS_LEN]>,
    /// TASK-595, TASK-871: contacts not found the first way, with the place
    /// in [`Rendezvous::ways`] the next search takes.
    turn: HashMap<[u8; ADDRESS_LEN], usize>,
    /// TASK-600: the addresses derived so far, see [`memo_addr`].
    memo: AddrMemo,
}

/// TASK-595: an own one-shot card nobody has used yet.
#[derive(Debug, PartialEq, Eq)]
struct Card {
    secret: RendezvousSecret,
    /// TASK-807: when it was minted, by the store's column
    /// (`card_secrets.created_at_ms`).
    created_at_ms: i64,
}

/// TASK-600: rendezvous addresses already derived, by [`memo_key`], with
/// their period. An address is the hash of its key and costs two base-point
/// multiplications (64 µs on the dev box, 2026-11-27), and the listened set
/// is rebuilt on every change of a contact: without the memo 200 contacts
/// held the node loop 39 ms a rebuild.
type AddrMemo = std::sync::Mutex<HashMap<[u8; 32], ([u8; ADDRESS_LEN], u64)>>;

/// The memo's key for the address `listener` answers on in `period` of the
/// pair `secret`: a hash, so the memo holds no secret.
fn memo_key(secret: &RendezvousSecret, listener: &[u8; ADDRESS_LEN], period: u64) -> [u8; 32] {
    let mut tail = [0u8; ADDRESS_LEN + 8];
    tail[..ADDRESS_LEN].copy_from_slice(listener);
    tail[ADDRESS_LEN..].copy_from_slice(&period.to_be_bytes());
    min_identity::full_hash_concat(&secret[..], &tail)
}

/// [`rendezvous_addr`] through `memo`.
fn memo_addr(
    memo: &AddrMemo,
    secret: &RendezvousSecret,
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> [u8; ADDRESS_LEN] {
    let key = memo_key(secret, listener, period);
    let mut memo = memo
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    memo.entry(key)
        .or_insert_with(|| (rendezvous_addr(secret, listener, period), period))
        .0
}

impl Rendezvous {
    /// A node with the delivery address `me` and no contacts yet.
    pub fn new(me: [u8; ADDRESS_LEN], clock: Clock) -> Self {
        Self {
            me,
            clock,
            secrets: HashMap::new(),
            cards: Vec::new(),
            public_card: None,
            revoked_cards: Vec::new(),
            built_for: None,
            listened: HashMap::new(),
            sought: HashMap::new(),
            reached: HashMap::new(),
            forgotten: HashSet::new(),
            clock_off: HashMap::new(),
            former_clocks: Vec::new(),
            clocks_told: None,
            unsettled_secs: 0,
            turn: HashMap::new(),
            memo: AddrMemo::default(),
        }
    }

    /// Read every pair's secret from `store`. A locked store leaves the set
    /// as it is: the node reads again once it is unlocked.
    pub fn load(&mut self, store: &min_store::Store) {
        // TASK-595: a secret a pair moved off long enough ago is heard no
        // more. A locked store says so again at the read below.
        if let Err(e) = store.rendezvous_expire_replaced(self.clock.unix_ms_i64()) {
            tracing::debug!(error = %e, "rendezvous: replaced secrets not expired");
        }
        // TASK-807: a one-shot card past its lifetime is erased; a locked
        // store says so again at the read below.
        if let Err(e) = store.card_secrets_expire(self.clock.unix_ms_i64()) {
            tracing::debug!(error = %e, "rendezvous: expired cards not erased");
        }
        // A card revoked while the store refused: its secret dies at the
        // first read the store allows, and is not listened on in between.
        // Before the pairs are read: revoking the public card changes what
        // its pairs hold.
        self.revoked_cards.retain(|secret| {
            store
                .card_secret_revoke(secret)
                .inspect_err(|e| tracing::debug!(error = %e, "rendezvous: revoked card not erased"))
                .is_err()
        });
        if self.unsettled_secs != 0
            && store
                .rendezvous_own_clock_set(self.unsettled_secs, FORMER_CLOCKS_KEPT)
                .is_ok()
        {
            self.unsettled_secs = 0;
        }
        match store.rendezvous_all() {
            Ok(rows) => {
                let forgotten = &self.forgotten;
                self.secrets = rows
                    .into_iter()
                    .filter(|(peer, _)| !forgotten.contains(peer))
                    .collect();
                // A contact deleted while the store refused: its secret dies
                // at the first read the store allows, whatever became of the
                // contact's other rows.
                self.forgotten.retain(|peer| {
                    store
                        .rendezvous_forget(peer)
                        .inspect_err(
                            |e| tracing::warn!(error = %e, "rendezvous: forgotten secret not erased"),
                        )
                        .is_err()
                });
                match store.rendezvous_clock_offs() {
                    // What this node heard since it started is newer.
                    // What it heard while the store refused is written now.
                    Ok(offs) => {
                        let kept: HashMap<_, _> = offs.into_iter().collect();
                        let secrets = &self.secrets;
                        self.clock_off.retain(|peer, _| secrets.contains_key(peer));
                        for (peer, off) in &self.clock_off {
                            if kept.get(peer).copied().unwrap_or(0) != *off {
                                if let Err(e) = store.rendezvous_set_clock_off(peer, *off) {
                                    tracing::warn!(error = %e, "rendezvous: peer clock not stored");
                                }
                            }
                        }
                        for (peer, off) in kept {
                            self.clock_off.entry(peer).or_insert(off);
                        }
                        self.clocks_told.get_or_insert(false);
                    }
                    Err(e) => tracing::warn!(error = %e, "rendezvous: peer clocks unreadable"),
                }
                match store.rendezvous_own_clocks() {
                    Ok(former) if self.unsettled_secs == 0 => self.former_clocks = former,
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "rendezvous: own clocks unreadable"),
                }
                match store.card_secrets_dated() {
                    Ok(cards) => {
                        let revoked = &self.revoked_cards;
                        self.cards = cards
                            .into_iter()
                            .filter(|(secret, _)| !revoked.contains(secret))
                            .map(|(secret, created_at_ms)| Card {
                                secret,
                                created_at_ms,
                            })
                            .collect();
                    }
                    Err(e) => tracing::warn!(error = %e, "rendezvous: card secrets unreadable"),
                }
                match store.public_card_secret() {
                    Ok(public) => {
                        self.public_card =
                            public.filter(|secret| !self.revoked_cards.contains(secret));
                    }
                    Err(e) => tracing::warn!(error = %e, "rendezvous: public card unreadable"),
                }
                self.rebuild();
            }
            Err(min_store::StoreError::Locked) => {
                tracing::debug!("rendezvous: store locked, secrets not read yet");
            }
            Err(e) => tracing::warn!(error = %e, "rendezvous: secrets unreadable"),
        }
    }

    /// `peer` got a secret: listen for it from now on.
    pub fn set(&mut self, peer: [u8; ADDRESS_LEN], secret: RendezvousSecret) {
        self.insert(peer, secret, false);
    }

    /// `peer` got the secret of its contact card: listen for it from now
    /// on. Everyone who saw the card knows it until the pair replaces it.
    pub fn set_from_card(&mut self, peer: [u8; ADDRESS_LEN], secret: RendezvousSecret) {
        self.insert(peer, secret, true);
    }

    fn insert(&mut self, peer: [u8; ADDRESS_LEN], secret: RendezvousSecret, card_born: bool) {
        self.forgotten.remove(&peer);
        self.secrets.insert(
            peer,
            RendezvousSecrets {
                current: secret,
                candidate: None,
                earlier: Vec::new(),
                pending: None,
                card_born,
                muted: false,
            },
        );
        self.rebuild();
    }

    /// TASK-595: an own card with `secret` was handed out: listen for its
    /// first holder. Minted now by the node's clock, as the store stamps
    /// it (`contact::add_card_secret`).
    pub fn add_card(&mut self, secret: RendezvousSecret) {
        self.revoked_cards.retain(|held| *held != secret);
        if !self.holds_card(&secret) {
            self.cards.push(Card {
                secret,
                created_at_ms: self.clock.unix_ms_i64(),
            });
            // The store keeps the newest only; so does the listened set.
            let over = self.cards.len().saturating_sub(CARD_SECRETS_MAX);
            self.cards.drain(..over);
            self.rebuild();
        }
    }

    /// TASK-595: the public card carries `secret` from now on: listen for
    /// every holder of it. The caller revokes the public card held before.
    pub fn set_public_card(&mut self, secret: RendezvousSecret) {
        self.revoked_cards.retain(|held| *held != secret);
        self.cards.retain(|held| held.secret != secret);
        self.public_card = Some(secret);
        self.rebuild();
    }

    /// TASK-595: the card with `secret` is revoked: nobody is listened for
    /// on it, and no later [`Rendezvous::load`] brings it back. The caller
    /// erases the store's row and reports it with
    /// [`Rendezvous::card_erased`]; until then the revocation is remembered
    /// here.
    pub fn revoke_card(&mut self, secret: RendezvousSecret) {
        self.cards.retain(|held| held.secret != secret);
        if self.public_card.as_ref() == Some(&secret) {
            self.public_card = None;
            // What its pairs kept of it is no longer heard either; the
            // store says the same once it is read (`card_secret_revoke`).
            for held in self.secrets.values_mut() {
                if held.candidate.as_ref() == Some(&secret) {
                    held.candidate = None;
                }
                held.earlier.retain(|kept| *kept != secret);
                if held.current == secret {
                    held.muted = true;
                }
            }
        }
        if !self.revoked_cards.contains(&secret) {
            self.revoked_cards.push(secret);
        }
        self.rebuild();
    }

    /// The store no longer holds the revoked card with `secret`.
    pub fn card_erased(&mut self, secret: &RendezvousSecret) {
        self.revoked_cards.retain(|held| held != secret);
    }

    /// TASK-595: `peer` was proved on the address of the card with `secret`:
    /// the secret is the pair's from now on and no card's. `held` is what
    /// the store holds for the pair after the adoption
    /// (`Store::card_secret_adopt` decides whether the card's secret became
    /// the pair's or stands beside it).
    pub fn adopt_card(
        &mut self,
        secret: &RendezvousSecret,
        peer: [u8; ADDRESS_LEN],
        held: RendezvousSecrets,
    ) {
        self.cards.retain(|card| card.secret != *secret);
        self.forgotten.remove(&peer);
        self.secrets.insert(peer, held);
        self.rebuild();
    }

    /// TASK-620: `peer` was deleted or blocked while the store refused
    /// the wipe: its old pair is still on disk until the next
    /// [`Self::load`].
    pub fn forgot(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.forgotten.contains(peer)
    }

    /// TASK-620: whether [`Self::adopt_card_locked`] lets `peer` in on
    /// `secret`: an own card holds it, or `peer` is the one that took it.
    /// Never a peer [`Self::forgot`]: taken in from memory it would come
    /// back at the unlock as the contact it was, on the row the store has
    /// not wiped yet, and not as a request.
    pub fn card_takes(&self, secret: &RendezvousSecret, peer: &[u8; ADDRESS_LEN]) -> bool {
        !self.forgot(peer)
            && (self.public_card.as_ref() == Some(secret)
                || self.holds_live_card(secret)
                || self
                    .secrets
                    .get(peer)
                    .is_some_and(|held| held.holds(secret)))
    }

    /// TASK-620: [`Self::adopt_card`] while the store is locked, from what
    /// this node holds in memory, by the rules of `Store::card_secret_adopt`:
    /// a one-shot card is spent and its secret becomes the pair's (or stands
    /// beside the pair's a contact already has); the public card makes a
    /// pair for a peer that has none and stays. Asked only after
    /// [`Self::card_takes`]; the caller has the store write it at the unlock.
    pub fn adopt_card_locked(&mut self, secret: &RendezvousSecret, peer: [u8; ADDRESS_LEN]) {
        let has_pair = self.secrets.contains_key(&peer);
        if self.public_card.as_ref() == Some(secret) {
            if !has_pair {
                self.insert(peer, secret.clone(), true);
            }
            return;
        }
        if !self.holds_live_card(secret) {
            return;
        }
        self.cards.retain(|card| card.secret != *secret);
        match self.secrets.get_mut(&peer) {
            Some(held) if held.current != *secret => {
                let displaced = held.candidate.replace(secret.clone());
                held.earlier.splice(..0, displaced);
                held.earlier.retain(|kept| *kept != *secret);
                held.earlier.truncate(EARLIER_SECRETS_MAX);
                self.rebuild();
            }
            _ => self.insert(peer, secret.clone(), true),
        }
    }

    /// Whether an own one-shot card holds `secret`, live or not.
    fn holds_card(&self, secret: &RendezvousSecret) -> bool {
        self.cards.iter().any(|card| card.secret == *secret)
    }

    /// TASK-807: whether an own one-shot card holds `secret` and is within
    /// its lifetime by the node's clock now.
    fn holds_live_card(&self, secret: &RendezvousSecret) -> bool {
        let now_ms = self.clock.unix_ms_i64();
        self.cards.iter().any(|card| {
            card.secret == *secret && !one_time_card_expired(card.created_at_ms, now_ms)
        })
    }

    /// `peer` is deleted or blocked: its addresses are no longer ours and no
    /// answer of its is waited for.
    pub fn forget(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.secrets.remove(peer);
        self.forgotten.insert(*peer);
        self.listened.retain(|_, l| l.peer != Some(*peer));
        self.sought.retain(|_, s| s.peer != *peer);
        self.turn.remove(peer);
        self.clock_off.remove(peer);
    }

    /// TASK-871: `peer` said on a connection it is proved on that its clock
    /// shows `unix_secs` now. It is sought by that clock from now on.
    /// `None`: not a contact with a secret.
    pub fn heard_clock(&mut self, peer: &[u8; ADDRESS_LEN], unix_secs: u64) -> Option<HeardClock> {
        if !self.secrets.contains_key(peer) {
            return None;
        }
        let own = i64::try_from(self.clock.unix_secs()).unwrap_or(i64::MAX);
        let off = i64::try_from(unix_secs)
            .unwrap_or(i64::MAX)
            .saturating_sub(own);
        let known = self.clock_off.get(peer).copied().unwrap_or(0);
        let changed = off.saturating_sub(known).saturating_abs() >= CLOCK_OFF_STEP_SECS;
        if changed {
            self.clock_off.insert(*peer, off);
            self.turn.remove(peer);
        }
        Some(HeardClock {
            off_secs: if changed { off } else { known },
            was_secs: known,
        })
    }

    /// TASK-871: this node's clock was set, `by_secs` ahead (back, when
    /// negative). Every contact is now as much further off, and those not
    /// told yet still seek this node by the old clock, so it answers by that
    /// one too. The contacts the app is to be told of, as
    /// [`Rendezvous::heard_clock`] would.
    pub fn own_clock_set(
        &mut self,
        by_secs: i64,
        store: &min_store::Store,
    ) -> Vec<([u8; ADDRESS_LEN], HeardClock)> {
        if by_secs.saturating_abs() < CLOCK_OFF_STEP_SECS {
            return Vec::new();
        }
        let mut told = Vec::new();
        for peer in self.secrets.keys() {
            let off = self.clock_off.entry(*peer).or_insert(0);
            let was_secs = *off;
            *off = off.saturating_sub(by_secs);
            let heard = HeardClock {
                off_secs: *off,
                was_secs,
            };
            if heard.is_told() {
                told.push((*peer, heard));
            }
        }
        for off in &mut self.former_clocks {
            *off = off.saturating_sub(by_secs);
        }
        self.former_clocks.insert(0, by_secs.saturating_neg());
        self.former_clocks.truncate(FORMER_CLOCKS_KEPT);
        self.turn.clear();
        self.unsettled_secs = self.unsettled_secs.saturating_add(by_secs);
        self.rebuild();
        self.load(store);
        told
    }

    /// TASK-871: the contacts whose clocks were known to differ when the
    /// store was first read, for an app that has just started; once.
    pub fn stored_clocks_once(&mut self) -> Vec<([u8; ADDRESS_LEN], i64)> {
        if self.clocks_told != Some(false) {
            return Vec::new();
        }
        self.clocks_told = Some(true);
        self.clock_off
            .iter()
            .filter(|(_, off)| off.saturating_abs() >= CLOCK_OFF_TOLD_SECS)
            .map(|(peer, off)| (*peer, *off))
            .collect()
    }

    /// TASK-871: how far the clocks this node answers by are off its present
    /// one: that one, and the former ones that differ from it.
    fn own_clocks(&self) -> Vec<i64> {
        let mut offs: Vec<i64> = vec![0];
        for off in &self.former_clocks {
            if offs
                .iter()
                .all(|held| held.abs_diff(*off) >= CLOCK_OFF_STEP_SECS as u64)
            {
                offs.push(*off);
            }
        }
        offs
    }

    /// TASK-871: the emission stamp of an answer on the listened `addr`. It
    /// has only to grow from one answer on the address to the next. The
    /// hour itself would tell every relay this node's clock, and a relay
    /// whose clock is behind it would refuse the answer; so the stamp counts
    /// from when the address was first listened on. The address no clock
    /// reaches has no such time: there it is half of the Unix time, past by
    /// any clock.
    pub fn answer_stamp(&self, addr: &[u8; ADDRESS_LEN]) -> u64 {
        let now = self.clock.unix_secs();
        match self.listened.get(addr) {
            Some(listened) if listened.period != FIRST_CONTACT_PERIOD => {
                let since = listened.period.saturating_sub(1) * RENDEZVOUS_PERIOD_SECS;
                now.saturating_add_signed(listened.clock_off)
                    .saturating_sub(since)
            }
            _ => clockless_stamp(self.clock),
        }
    }

    /// TASK-871: what the clock of `peer` shows now, as far as this node
    /// knows it; its own when it does not.
    pub fn clock_of(&self, peer: &[u8; ADDRESS_LEN]) -> u64 {
        let off = self.clock_off.get(peer).copied().unwrap_or(0);
        self.clock.unix_secs().saturating_add_signed(off)
    }

    /// TASK-871: the ways to look for `peer`, in the order they are tried:
    /// by its clock; by this node's, when the two differ — the contact may
    /// have set its clock right since; without a clock, while the pair lives
    /// on a card's secret ([`FIRST_CONTACT_PERIOD`]); and on each secret kept
    /// beside the current one.
    fn ways(&self, peer: &[u8; ADDRESS_LEN]) -> Vec<Way> {
        let Some(secrets) = self.secrets.get(peer) else {
            return Vec::new();
        };
        let by_peer = speaking_period(self.clock_of(peer));
        let by_own = speaking_period(self.clock.unix_secs());
        let way = |beside, period| Way { beside, period };
        let mut ways = vec![way(None, by_peer)];
        if by_own != by_peer {
            ways.push(way(None, by_own));
        }
        if secrets.card_born {
            ways.push(way(None, FIRST_CONTACT_PERIOD));
        }
        ways.extend((0..secrets.kept().count()).map(|at| way(Some(at), by_peer)));
        ways
    }

    /// The way the next search for `peer` takes.
    fn way(&self, peer: &[u8; ADDRESS_LEN]) -> Option<Way> {
        let ways = self.ways(peer);
        let turn = self.turn.get(peer).copied().unwrap_or(0);
        ways.get(turn).or(ways.first()).copied()
    }

    /// The period a packet to `peer` is addressed in now: that of the way
    /// it is looked for, on the pair's current secret.
    fn period_to(&self, peer: &[u8; ADDRESS_LEN]) -> Option<u64> {
        match self.way(peer)? {
            Way {
                beside: Some(_), ..
            } => Some(self.ways(peer).first()?.period),
            way => Some(way.period),
        }
    }

    /// TASK-871: a path request for `peer` on `addr` that nobody answered
    /// within `in_flight` hands the turn to the next way. Not to the secret
    /// kept beside: silence is what a contact that is merely away gives,
    /// and that address is the card's, which others know.
    fn turn_on_silence(&mut self, peer: &[u8; ADDRESS_LEN], now: Instant, in_flight: Duration) {
        let Some(way) = self.way(peer) else {
            return;
        };
        let Some(secrets) = self.secrets.get(peer) else {
            return;
        };
        if way.beside.is_some() {
            return;
        }
        let addr = memo_addr(&self.memo, &secrets.current, peer, way.period);
        let silent = self
            .sought
            .get(&addr)
            .is_some_and(|sought| now.duration_since(sought.asked_at) >= in_flight);
        if !silent {
            return;
        }
        let plain = self
            .ways(peer)
            .iter()
            .filter(|way| way.beside.is_none())
            .count();
        let turn = self.turn.get(peer).copied().unwrap_or(0);
        self.turn.insert(*peer, (turn + 1) % plain.max(1));
        // The next round asks this address anew.
        self.sought.remove(&addr);
    }

    /// The periods an address of `peer` may be of: around now by its clock
    /// and by this node's, and the one no clock reaches.
    fn periods_of(&self, peer: &[u8; ADDRESS_LEN]) -> impl Iterator<Item = u64> {
        listened_periods(self.clock_of(peer))
            .into_iter()
            .chain(listened_periods(self.clock.unix_secs()))
            .chain([FIRST_CONTACT_PERIOD])
    }

    /// This node's delivery address.
    pub fn me(&self) -> [u8; ADDRESS_LEN] {
        self.me
    }

    /// Whether `peer` is reached by rendezvous address.
    pub fn has(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.secrets.contains_key(peer)
    }

    /// A node with no contact pairs, for a site that runs without a node's
    /// state: every packet it sends names the contact's own address.
    pub(crate) fn none() -> Self {
        Self::new([0; ADDRESS_LEN], Clock::default())
    }

    /// Rebuild the listened set when the clock crossed into another period.
    pub fn refresh(&mut self) {
        if self.built_for != Some(rendezvous_period(self.clock.unix_secs())) {
            self.rebuild();
        }
    }

    /// Whether `addr` is one this node answers on. The set covers the period
    /// it was built for and both neighbours, so a set one period stale still
    /// holds the current addresses.
    pub fn listens(&self, addr: &[u8; ADDRESS_LEN]) -> bool {
        self.listened.contains_key(addr)
    }

    /// The key this node answers with on `addr`; `None` when it does not
    /// listen there.
    pub fn answer_key(&self, addr: &[u8; ADDRESS_LEN]) -> Option<PrivateIdentity> {
        let listened = self.listened.get(addr)?;
        Some(key(&listened.secret, &self.me, listened.period))
    }

    /// TASK-604: what a Link answered on `addr` mixes into its key; `None`
    /// when this node does not listen there.
    pub fn link_psk(&self, addr: &[u8; ADDRESS_LEN]) -> Option<RendezvousLinkPsk> {
        let listened = self.listened.get(addr)?;
        Some(rendezvous_link_psk(
            &listened.secret,
            &self.me,
            listened.period,
        ))
    }

    /// TASK-604: what a Link asked on `addr`, an address `peer` listens on
    /// for this pair, mixes into its key. `None` when the pair has no secret
    /// or `addr` is not its address in a period near now.
    pub fn link_psk_to(
        &self,
        peer: &[u8; ADDRESS_LEN],
        addr: &[u8; ADDRESS_LEN],
    ) -> Option<RendezvousLinkPsk> {
        let (secret, period) = self.secret_at(peer, addr)?;
        Some(rendezvous_link_psk(secret, peer, period))
    }

    /// The secret of the pair with `peer` that gives `addr` as an address
    /// `peer` listens on in a period near now, and that period. The current
    /// secret first, then those kept beside it.
    fn secret_at(
        &self,
        peer: &[u8; ADDRESS_LEN],
        addr: &[u8; ADDRESS_LEN],
    ) -> Option<(&RendezvousSecret, u64)> {
        let secrets = self.secrets.get(peer)?;
        std::iter::once(&secrets.current)
            .chain(secrets.kept())
            .find_map(|secret| {
                self.periods_of(peer)
                    .find(|period| memo_addr(&self.memo, secret, peer, *period) == *addr)
                    .map(|period| (secret, period))
            })
    }

    /// TASK-595: the pair a Link to `peer` asked on `addr` belongs to, with
    /// the secret `addr` was derived from: the current one, or the one kept
    /// beside it when the contact was sought there ([`Rendezvous::seek`]).
    pub fn pair_at(&self, peer: &[u8; ADDRESS_LEN], addr: &[u8; ADDRESS_LEN]) -> Option<PairLink> {
        let (secret, period) = self.secret_at(peer, addr)?;
        Some(PairLink {
            peer: Some(*peer),
            secret: secret.clone(),
            period,
        })
    }

    /// The pair whose address `addr` this node listens on, with the secret
    /// the address was derived from.
    pub fn pair_listening(&self, addr: &[u8; ADDRESS_LEN]) -> Option<PairLink> {
        let listened = self.listened.get(addr)?;
        Some(PairLink {
            peer: listened.peer,
            secret: listened.secret.clone(),
            period: listened.period,
        })
    }

    /// TASK-602: the address a packet to `peer` is put on the air with: the
    /// one `peer` listens on for this pair now. `None` when the pair has no
    /// secret, and the packet names the contact's own address.
    pub fn wire_address(&self, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        let secret = &self.secrets.get(peer)?.current;
        let period = self.period_to(peer)?;
        Some(memo_addr(&self.memo, secret, peer, period))
    }

    /// TASK-594: the mailbox address mail for `peer` is filed under on a
    /// propagation node today: the node learns neither who it is for nor
    /// that two days' mail is for one person. `None` when the pair has no
    /// secret, and the envelope names the contact's own address.
    pub fn mailbox_to(&self, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        let secret = &self.secrets.get(peer)?.current;
        let period = mailbox_period(self.clock_of(peer));
        Some(mailbox_addr(secret, peer, period))
    }

    /// TASK-593: the secrets this node tells a direct neighbour it holds:
    /// each pair's current one, when only the pair knows it. A pair still on
    /// its card's secret is not told — whoever saw the card, every holder of
    /// a public link among them, would recognise this node by it; nor is
    /// one on a revoked public card's secret, answered on by nobody.
    pub fn nearby_speaking(&self) -> Vec<&RendezvousSecret> {
        self.secrets
            .values()
            .filter_map(Self::own_current)
            .collect()
    }

    /// TASK-593: each secret a contact may tell this node it holds, with
    /// the contact: the current one, when only the pair knows it, and the
    /// replacement offered. A card's secret — the current one not replaced
    /// yet, or the one kept beside it — is not listened for: anyone who saw
    /// the card could pass for the contact.
    pub fn nearby_listening(&self) -> Vec<([u8; ADDRESS_LEN], &RendezvousSecret)> {
        self.secrets
            .iter()
            .flat_map(|(peer, secrets)| {
                Self::own_current(secrets)
                    .into_iter()
                    .chain(secrets.pending.as_ref())
                    .map(move |secret| (*peer, secret))
            })
            .collect()
    }

    /// TASK-871: the secret this node's clock is told to the direct neighbour
    /// `peer` under: one only the pair knows.
    pub fn nearby_secret_of(&self, peer: &[u8; ADDRESS_LEN]) -> Option<&RendezvousSecret> {
        self.secrets.get(peer).and_then(Self::own_current)
    }

    /// The pair's current secret when nobody else can hold it.
    fn own_current(secrets: &RendezvousSecrets) -> Option<&RendezvousSecret> {
        (!secrets.muted && !secrets.card_born).then_some(&secrets.current)
    }

    /// TASK-594: every mailbox address mail for this node may lie under
    /// now: each secret it is listened for with (the same set as the
    /// rendezvous addresses, see [`Self::rebuild`]) in each period an
    /// envelope may still be held from.
    pub fn own_mailboxes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        let now = self.clock.unix_secs();
        let periods: std::collections::BTreeSet<u64> = self
            .own_clocks()
            .into_iter()
            .map(|off| mailbox_period(now.saturating_add_signed(off)))
            .flat_map(|day| day.saturating_sub(MAILBOX_PERIODS_BACK)..=day + MAILBOX_PERIODS_AHEAD)
            .collect();
        let pairs = self.secrets.values().flat_map(|secrets| {
            (!secrets.muted)
                .then_some(&secrets.current)
                .into_iter()
                .chain(secrets.kept())
                .chain(secrets.pending.as_ref())
        });
        self.cards
            .iter()
            .map(|card| &card.secret)
            .chain(pairs)
            .chain(self.public_card.as_ref())
            .flat_map(|secret| {
                periods
                    .iter()
                    .map(move |period| mailbox_addr(secret, &self.me, *period))
            })
            .chain(peeked_mailboxes(&self.me))
            .collect()
    }

    /// TASK-604: the address and the key a Link to `peer` is asked on: what
    /// `peer` listens on and answers with for this pair now. The seeker
    /// derives both, so it waits for no path answer to check the
    /// `LinkProof`. `None` when the pair has no secret.
    pub fn dial(&self, peer: &[u8; ADDRESS_LEN]) -> Option<Dial> {
        let secret = &self.secrets.get(peer)?.current;
        let period = self.period_to(peer)?;
        Some(Dial {
            addr: memo_addr(&self.memo, secret, peer, period),
            key: key(secret, peer, period).public_bytes(),
        })
    }

    /// TASK-602: whether `proof` is signed with the key `peer` answers with
    /// on a rendezvous address of this pair. The period the packet went out
    /// in is not kept, so the neighbouring ones count too, as they do for
    /// the listener.
    pub fn proves(&self, peer: &[u8; ADDRESS_LEN], proof: &min_packet::ProofPacket) -> bool {
        let Some(secrets) = self.secrets.get(peer) else {
            return false;
        };
        self.periods_of(peer)
            .any(|period| proof.verify(&key(&secrets.current, peer, period).public()))
    }

    /// The address to find `peer` on now; `None` when the pair has no
    /// secret. A request younger than `in_flight` is not repeated.
    ///
    /// TASK-595: after a Link nobody answered ([`Rendezvous::unanswered`])
    /// a pair that keeps a secret beside its current one is asked on that
    /// one, and back, in turn, until a Link proves the contact
    /// ([`Rendezvous::answered`]). TASK-871: so are the other ways to look
    /// for it ([`Rendezvous::ways`]), after a request nobody answered too.
    pub fn seek(&mut self, peer: &[u8; ADDRESS_LEN], in_flight: Duration) -> Option<Seek> {
        let now = Instant::now();
        self.turn_on_silence(peer, now, in_flight);
        let Way { beside, period } = self.way(peer)?;
        let secrets = self.secrets.get(peer)?;
        let secret = secret_of(secrets, beside)?;
        let addr = memo_addr(&self.memo, secret, peer, period);
        self.sought
            .retain(|_, s| now.duration_since(s.asked_at) < 2 * RENDEZVOUS_PATH_TTL);
        if let Some(sought) = self.sought.get_mut(&addr) {
            if sought.in_flight(now, in_flight) {
                // A packet's request may be the one in flight: its answer
                // must raise the Link too.
                sought.for_link = true;
                return Some(Seek::InFlight(addr));
            }
        }
        self.sought.insert(
            addr,
            Sought {
                peer: *peer,
                period,
                asked_at: now,
                for_link: true,
                beside,
                near_only: false,
            },
        );
        Some(Seek::Ask(addr))
    }

    /// TASK-906: the answer that came within `fresh` for the address `peer`
    /// is sought on now, whoever asked for it. A Link goes up on it at once:
    /// a request sent again so soon only spends the contact's answers, which
    /// are capped, and a contact past its cap is silent. `None` on the secret
    /// kept beside the current one: only a Link asks there.
    pub fn just_found(&self, peer: &[u8; ADDRESS_LEN], fresh: Duration) -> Option<Found> {
        if self.way(peer)?.beside.is_some() {
            return None;
        }
        let Dial { addr, key } = self.dial(peer)?;
        let at = self.reached.get(&addr)?;
        (Instant::now().duration_since(*at) < fresh).then_some(Found {
            peer: *peer,
            addr,
            key,
            for_link: true,
            near: false,
        })
    }

    /// TASK-595: a Link to `peer` asked on `addr` got no answer. A path
    /// answer says nothing of the contact — a relay gives it from its table
    /// — so only the Link tells that nobody listens there. A contact
    /// restored from a backup taken before the pair moved holds the earlier
    /// secret alone: the next [`Rendezvous::seek`] asks on the pair's other
    /// secret, while the pair keeps one beside the current.
    pub fn unanswered(&mut self, peer: &[u8; ADDRESS_LEN], addr: &[u8; ADDRESS_LEN]) {
        let Some(secrets) = self.secrets.get(peer) else {
            return;
        };
        let ways = self.ways(peer);
        let asked = ways
            .iter()
            .position(|way| {
                secret_of(secrets, way.beside)
                    .is_some_and(|secret| memo_addr(&self.memo, secret, peer, way.period) == *addr)
            })
            .unwrap_or(0);
        self.turn.insert(*peer, (asked + 1) % ways.len());
    }

    /// TASK-595: a Link's upgrade proved `peer` at its other end: it is
    /// sought on the pair's current secret again. Not on a `LinkProof`: the
    /// key of an address of a card's secret is known to all who saw the card.
    pub fn answered(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.turn.remove(peer);
    }

    /// TASK-602: the address to ask a path for before a packet outside a
    /// Link goes to `peer`. A relay forwards the proof of such a packet only
    /// when it holds the key of the address, and it learns the key from the
    /// path answer. `None` when the pair has no secret, the address was
    /// answered for in this period, or a request is in flight.
    pub fn seek_for_packet(&mut self, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        let now = Instant::now();
        let secret = &self.secrets.get(peer)?.current;
        let period = self.period_to(peer)?;
        let addr = memo_addr(&self.memo, secret, peer, period);
        self.reached
            .retain(|_, at| now.duration_since(*at) < RENDEZVOUS_PATH_TTL);
        if self.reached.contains_key(&addr) {
            return None;
        }
        if let Some(sought) = self.sought.get(&addr) {
            if sought.in_flight(now, PACKET_SEEK_IN_FLIGHT) {
                return None;
            }
        }
        self.sought.insert(
            addr,
            Sought {
                peer: *peer,
                period,
                asked_at: now,
                for_link: false,
                beside: None,
                near_only: false,
            },
        );
        Some(addr)
    }

    /// TASK-872: what went to `peer` past [`Rendezvous::seek_for_packet`] got
    /// no proof in time. The path answer this node holds may have come by
    /// another way, and a relay that missed its own copy has no key and drops
    /// every proof; the next send asks the path again.
    pub fn unproved(&mut self, peer: &[u8; ADDRESS_LEN]) {
        let Some(addr) = self.dial(peer).map(|dial| dial.addr) else {
            return;
        };
        self.reached.remove(&addr);
        if self.sought.get(&addr).is_some_and(|s| !s.for_link) {
            self.sought.remove(&addr);
        }
    }

    /// TASK-592: the address to ask a path for when something is owed to
    /// `peer` that nothing else sends — a read or "heard" receipt — and the
    /// contact no longer says by an announce that it is back. The verified
    /// answer is the news ([`Rendezvous::found`]). Unlike
    /// [`Rendezvous::seek_for_packet`] an address answered for in this
    /// period is asked again: the answer told where the contact was, not
    /// that it still is. `None` when the pair has no secret, or a request or
    /// an answer younger than `in_flight` is there.
    pub fn seek_for_news(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        in_flight: Duration,
    ) -> Option<[u8; ADDRESS_LEN]> {
        let now = Instant::now();
        self.turn_on_silence(peer, now, in_flight);
        let secret = &self.secrets.get(peer)?.current;
        let period = self.period_to(peer)?;
        let addr = memo_addr(&self.memo, secret, peer, period);
        // TASK-920: the answer took the request out of `sought`.
        if self
            .reached
            .get(&addr)
            .is_some_and(|at| now.duration_since(*at) < in_flight)
        {
            return None;
        }
        let for_link = match self.sought.get(&addr) {
            Some(sought) if sought.in_flight(now, in_flight) => return None,
            // A Link's request that got no answer keeps its claim on one.
            Some(sought) => sought.for_link,
            None => false,
        };
        self.sought.insert(
            addr,
            Sought {
                peer: *peer,
                period,
                asked_at: now,
                for_link,
                beside: None,
                near_only: false,
            },
        );
        Some(addr)
    }

    /// TASK-860: the address to ask the direct neighbours for `peer` on, a
    /// contact next to this node that nothing is sent to yet. `None` when the
    /// pair has no secret or any request younger than `in_flight` is out: an
    /// answer to one sent everywhere does as well.
    pub fn seek_near(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        in_flight: Duration,
    ) -> Option<[u8; ADDRESS_LEN]> {
        let now = Instant::now();
        self.turn_on_silence(peer, now, in_flight);
        let secret = &self.secrets.get(peer)?.current;
        let period = self.period_to(peer)?;
        let addr = memo_addr(&self.memo, secret, peer, period);
        let for_link = match self.sought.get(&addr) {
            Some(sought) if now.duration_since(sought.asked_at) < in_flight => return None,
            // A Link's request that got no answer keeps its claim on one.
            Some(sought) => sought.for_link,
            None => false,
        };
        self.sought.insert(
            addr,
            Sought {
                peer: *peer,
                period,
                asked_at: now,
                for_link,
                beside: None,
                near_only: true,
            },
        );
        Some(addr)
    }

    /// TASK-894: the address `peer` is sought on by a request sent within
    /// `memory` that nobody has answered yet. A packet's request counts as a
    /// Link's does: the next [`Rendezvous::seek`] waits for its answer.
    pub fn sought(&self, peer: &[u8; ADDRESS_LEN], memory: Duration) -> Option<[u8; ADDRESS_LEN]> {
        let now = Instant::now();
        self.sought
            .iter()
            .filter(|(_, s)| s.peer == *peer && s.in_flight(now, memory))
            .max_by_key(|(_, s)| s.asked_at)
            .map(|(addr, _)| *addr)
    }

    /// TASK-860: the contacts whose pair still lives on the secret of the
    /// card it met by, but one on a revoked public card's.
    pub fn on_card_secret(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.secrets
            .iter()
            .filter(|(_, held)| held.card_born && !held.muted)
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// A path answer for `addr` carrying `public_key`: the contact it finds,
    /// when this node asked for that address and the key is the pair's. The
    /// request is spent by it.
    pub fn found(
        &mut self,
        addr: &[u8; ADDRESS_LEN],
        public_key: &[u8; RENDEZVOUS_KEY_LEN],
    ) -> Option<Found> {
        let sought = self.sought.get(addr)?;
        let expected = self.expected_key(sought)?;
        if expected != *public_key {
            return None;
        }
        let (peer, for_link) = (sought.peer, sought.for_link);
        let near = sought.near_only;
        self.sought.remove(addr);
        self.reached.insert(*addr, Instant::now());
        Some(Found {
            peer,
            addr: *addr,
            key: expected,
            for_link,
            near,
        })
    }

    /// Whether a path answer for `addr` carries the pair's key: `None` when
    /// this node did not ask for `addr`. Spends nothing — the answer's
    /// signature is not checked yet.
    pub fn expects(
        &self,
        addr: &[u8; ADDRESS_LEN],
        public_key: &[u8; RENDEZVOUS_KEY_LEN],
    ) -> Option<bool> {
        let sought = self.sought.get(addr)?;
        Some(self.expected_key(sought) == Some(*public_key))
    }

    fn expected_key(&self, sought: &Sought) -> Option<[u8; RENDEZVOUS_KEY_LEN]> {
        let secrets = self.secrets.get(&sought.peer)?;
        let secret = secret_of(secrets, sought.beside)?;
        Some(key(secret, &sought.peer, sought.period).public_bytes())
    }

    fn rebuild(&mut self) {
        let unix_secs = self.clock.unix_secs();
        self.listened.clear();
        // A period is asked for by the clocks this node answers by and by
        // those of its contacts; nothing asks for one before the previous.
        let own_clocks = self.own_clocks();
        let oldest = own_clocks
            .iter()
            .chain(self.clock_off.values())
            .map(|off| rendezvous_period(unix_secs.saturating_add_signed(*off)))
            .min()
            .unwrap_or(0)
            .saturating_sub(1);
        self.memo
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, (_, period)| *period >= oldest);
        // TASK-807: a one-shot card past its lifetime is heard no more; the
        // store's row goes at the next `load`.
        let now_ms = self.clock.unix_ms_i64();
        self.cards
            .retain(|card| !one_time_card_expired(card.created_at_ms, now_ms));
        // Cards first: a pair that took a card's secret owns its addresses.
        for Card { secret, .. } in &self.cards {
            for period in card_periods(unix_secs) {
                self.listened.insert(
                    memo_addr(&self.memo, secret, &self.me, period),
                    Listened {
                        peer: None,
                        secret: secret.clone(),
                        period,
                        clock_off: 0,
                    },
                );
            }
        }
        for (peer, secrets) in &self.secrets {
            // A muted secret is a revoked public card's: sought with, not
            // answered on.
            // TASK-871: a card's secret, the current one or the one the pair
            // moved off, also on the address no clock reaches: the contact
            // may not know yet that the pair moved.
            let heard = (!secrets.muted)
                .then_some((&secrets.current, secrets.card_born))
                .into_iter()
                .chain(secrets.kept().map(|kept| (kept, true)))
                .chain(secrets.pending.as_ref().map(|next| (next, false)));
            for (secret, of_card) in heard {
                let fixed = of_card.then_some((0, FIRST_CONTACT_PERIOD));
                let periods = own_clocks
                    .iter()
                    .flat_map(|off| {
                        listened_periods(unix_secs.saturating_add_signed(*off))
                            .map(|period| (*off, period))
                    })
                    .chain(fixed);
                for (clock_off, period) in periods {
                    self.listened.insert(
                        memo_addr(&self.memo, secret, &self.me, period),
                        Listened {
                            peer: Some(*peer),
                            secret: secret.clone(),
                            period,
                            clock_off,
                        },
                    );
                }
            }
        }
        // The public card last: its addresses are for whoever holds the
        // card, the pairs born on it included.
        if let Some(secret) = &self.public_card {
            for period in card_periods(unix_secs) {
                self.listened.insert(
                    memo_addr(&self.memo, secret, &self.me, period),
                    Listened {
                        peer: None,
                        secret: secret.clone(),
                        period,
                        clock_off: 0,
                    },
                );
            }
        }
        self.built_for = Some(rendezvous_period(unix_secs));
    }
}

/// TASK-871: the emission stamp of an answer on an address that has no hour of
/// its own ([`Rendezvous::answer_stamp`]).
pub fn clockless_stamp(clock: Clock) -> u64 {
    clock.unix_secs() / 2
}

/// The periods a contact card's secret is listened on at `unix_secs`.
fn card_periods(unix_secs: u64) -> impl Iterator<Item = u64> {
    listened_periods(unix_secs)
        .into_iter()
        .chain([FIRST_CONTACT_PERIOD])
}

/// The key pair `listener` answers with in `period` of the pair `secret`.
fn key(secret: &RendezvousSecret, listener: &[u8; ADDRESS_LEN], period: u64) -> PrivateIdentity {
    rendezvous_key(secret, listener, period)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN;
    use zeroize::Zeroizing;

    const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
    const BOB: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];
    const CAROL: [u8; ADDRESS_LEN] = [0xC3; ADDRESS_LEN];
    const T0: u64 = RENDEZVOUS_PERIOD_SECS * 1000 + 17;
    /// [`T0`] in the store's milliseconds: a card minted at the tests' clock.
    const T0_MS: i64 = (T0 * 1000) as i64;

    fn clock() -> Clock {
        Clock::virtual_paused(T0 * 1000)
    }
    const IN_FLIGHT: Duration = Duration::from_secs(15);

    fn secret(byte: u8) -> RendezvousSecret {
        Zeroizing::new([byte; RENDEZVOUS_SECRET_LEN])
    }

    fn pair() -> (Rendezvous, Rendezvous) {
        let mut alice = Rendezvous::new(ALICE, clock());
        let mut bob = Rendezvous::new(BOB, clock());
        alice.set(BOB, secret(7));
        bob.set(ALICE, secret(7));
        (alice, bob)
    }

    fn ask(seeker: &mut Rendezvous, peer: &[u8; ADDRESS_LEN]) -> [u8; ADDRESS_LEN] {
        match seeker.seek(peer, IN_FLIGHT) {
            Some(Seek::Ask(addr)) => addr,
            other => panic!("expected a fresh request, got {other:?}"),
        }
    }

    const HOUR: i64 = RENDEZVOUS_PERIOD_SECS as i64;

    /// Bob's side of [`pair`] with a clock `off` seconds from Alice's.
    fn bob_off(off: i64) -> Rendezvous {
        let theirs = Clock::virtual_paused(T0.saturating_add_signed(off) * 1000);
        let mut bob = Rendezvous::new(BOB, theirs);
        bob.set(ALICE, secret(7));
        bob
    }

    /// TASK-871: a contact is sought by the clock it told, by this node's
    /// when that one is not answered, and by its own again.
    #[tokio::test(start_paused = true)]
    async fn a_contact_is_sought_by_its_own_clock_then_by_this_nodes() {
        let (mut alice, bob_on_time) = pair();
        let bob = bob_off(5 * HOUR);
        assert!(!bob.listens(&ask(&mut alice, &BOB)), "scene");
        let heard = alice
            .heard_clock(&BOB, bob.clock.unix_secs())
            .expect("a contact");
        assert_eq!((heard.off_secs, heard.was_secs), (5 * HOUR, 0));
        assert!(heard.is_told());
        assert!(alice.heard_clock(&CAROL, 0).is_none(), "no contact");

        for turn in 0..2 {
            assert!(bob.listens(&ask(&mut alice, &BOB)), "{turn}");
            tokio::time::advance(IN_FLIGHT).await;
            assert!(bob_on_time.listens(&ask(&mut alice, &BOB)), "{turn}");
            tokio::time::advance(IN_FLIGHT).await;
        }
    }

    /// TASK-871: only a pair on a card's secret speaks and hears the address
    /// no clock reaches.
    #[tokio::test(start_paused = true)]
    async fn only_a_cards_secret_has_an_address_without_an_hour() {
        let fixed = rendezvous_addr(&secret(7), &ALICE, FIRST_CONTACT_PERIOD);
        let (alice, mut bob) = pair();
        assert!(!alice.listens(&fixed), "a pair on its own secret");
        for _ in 0..3 {
            assert_ne!(ask(&mut bob, &ALICE), fixed);
            tokio::time::advance(IN_FLIGHT).await;
        }

        let mut owner = Rendezvous::new(ALICE, clock());
        owner.set_public_card(secret(7));
        assert!(owner.listens(&fixed));
        let mut holder = Rendezvous::new(BOB, clock());
        holder.set_from_card(ALICE, secret(7));
        assert_ne!(ask(&mut holder, &ALICE), fixed, "the hour's address first");
        tokio::time::advance(IN_FLIGHT).await;
        assert_eq!(ask(&mut holder, &ALICE), fixed);
    }

    /// TASK-871: an answer's stamp grows with time, is in the past by any
    /// clock and does not tell this node's.
    #[tokio::test(start_paused = true)]
    async fn an_answers_stamp_does_not_tell_the_clock() {
        let stamp_at = |off: i64| {
            let clock = Clock::virtual_paused(T0.saturating_add_signed(off) * 1000);
            let period = rendezvous_period(clock.unix_secs());
            let mut alice = Rendezvous::new(ALICE, clock);
            alice.set(BOB, secret(7));
            let addr = rendezvous_addr(&secret(7), &ALICE, period);
            assert!(alice.listens(&addr));
            alice.answer_stamp(&addr)
        };
        assert_eq!(stamp_at(0), stamp_at(5 * HOUR));
        assert_eq!(stamp_at(60), stamp_at(0) + 60);
        assert!(stamp_at(0) < 3 * RENDEZVOUS_PERIOD_SECS);
    }

    /// TASK-871: after its clock is set a node answers by the old one too,
    /// seeks its contacts where it did, and a restart keeps both.
    #[tokio::test(start_paused = true)]
    async fn a_node_whose_clock_was_set_answers_by_the_old_one() {
        let store = min_store::Store::open_in_memory().unwrap();
        store.rendezvous_set(&ALICE, &secret(7), 1).unwrap();
        let (mut alice, _) = pair();
        let old = ask(&mut alice, &BOB);

        // Bob's node, its clock moved five hours ahead already.
        let mut bob = bob_off(5 * HOUR);
        bob.load(&store);
        assert!(!bob.listens(&old), "scene");
        let told = bob.own_clock_set(5 * HOUR, &store);
        assert_eq!(told.len(), 1, "the app hears of Alice's clock");
        assert_eq!(told[0].1.off_secs, -5 * HOUR);
        assert!(bob.listens(&old));
        assert!(alice.listens(&ask(&mut bob, &ALICE)));

        let mut again = bob_off(5 * HOUR);
        again.load(&store);
        assert!(again.listens(&old), "lost in a restart");
        assert_eq!(again.clock_of(&ALICE), T0);
        assert_eq!(again.stored_clocks_once(), vec![(ALICE, -5 * HOUR)]);
        assert!(again.stored_clocks_once().is_empty(), "told twice");
        assert!(again.own_clock_set(30, &store).is_empty(), "the drift");
    }

    #[tokio::test(start_paused = true)]
    async fn the_seeker_finds_the_listener_and_checks_its_key() {
        let (alice, mut bob) = pair();
        let addr = ask(&mut bob, &ALICE);
        assert_ne!(addr, ALICE, "the identity address is not asked for");
        assert!(alice.listens(&addr));
        assert!(!bob.listens(&addr), "each side listens on its own address");

        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        let stranger = PrivateIdentity::generate().public_bytes();
        assert_eq!(bob.expects(&addr, &stranger), Some(false));
        assert_eq!(bob.expects(&ALICE, &answer), None, "not asked for");
        assert_eq!(bob.found(&addr, &stranger), None, "a foreign key");
        assert_eq!(
            bob.expects(&addr, &answer),
            Some(true),
            "asking spends nothing"
        );
        assert_eq!(
            bob.found(&addr, &answer),
            Some(Found {
                peer: ALICE,
                addr,
                key: answer,
                for_link: true,
                near: false,
            })
        );
        assert_eq!(bob.found(&addr, &answer), None, "the request is spent");
    }

    /// TASK-602: a packet outside a Link asks the path once, its answer
    /// raises nothing, and the address answered for is not asked again.
    #[tokio::test(start_paused = true)]
    async fn a_packet_asks_the_path_once_and_raises_no_link() {
        let (alice, mut bob) = pair();
        let addr = bob.seek_for_packet(&ALICE).expect("asked");
        assert!(alice.listens(&addr));
        assert_eq!(bob.seek_for_packet(&ALICE), None, "a request is in flight");
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        let found = bob.found(&addr, &answer).expect("answered");
        assert!(!found.for_link, "only a packet asked");
        assert_eq!(bob.seek_for_packet(&ALICE), None, "answered for");
        assert_eq!(bob.seek_for_packet(&[9u8; ADDRESS_LEN]), None, "no secret");
    }

    /// TASK-872: a send nobody proved makes the next one ask the path again,
    /// whether the request was answered or is still out; a Link's own request
    /// keeps its claim on the answer.
    #[tokio::test(start_paused = true)]
    async fn a_send_without_a_proof_asks_the_path_again() {
        let (alice, mut bob) = pair();
        let addr = bob.seek_for_packet(&ALICE).expect("asked");
        bob.unproved(&ALICE);
        assert_eq!(bob.seek_for_packet(&ALICE), Some(addr), "was in flight");
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        bob.found(&addr, &answer).expect("answered");
        assert_eq!(bob.seek_for_packet(&ALICE), None, "answered for");
        bob.unproved(&ALICE);
        assert_eq!(bob.seek_for_packet(&ALICE), Some(addr), "asked again");
        assert_eq!(bob.seek(&ALICE, IN_FLIGHT), Some(Seek::InFlight(addr)));
        bob.unproved(&ALICE);
        assert!(bob.found(&addr, &answer).expect("answered").for_link);
        bob.unproved(&[9u8; ADDRESS_LEN]);
    }

    /// TASK-906: the answer to a packet's request serves the Link sought right
    /// after it; an old one, one a packet went unproved past, and one of
    /// another contact do not.
    #[tokio::test(start_paused = true)]
    async fn a_link_takes_the_answer_that_has_just_come() {
        let (alice, mut bob) = pair();
        assert_eq!(bob.just_found(&ALICE, IN_FLIGHT), None, "nothing asked");
        let addr = bob.seek_for_packet(&ALICE).expect("asked");
        assert_eq!(bob.just_found(&ALICE, IN_FLIGHT), None, "no answer yet");
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        bob.found(&addr, &answer).expect("answered");
        let found = bob.just_found(&ALICE, IN_FLIGHT).expect("just came");
        assert_eq!((found.peer, found.addr, found.key), (ALICE, addr, answer));
        assert_eq!(bob.just_found(&[9u8; ADDRESS_LEN], IN_FLIGHT), None);
        tokio::time::advance(IN_FLIGHT).await;
        assert_eq!(bob.just_found(&ALICE, IN_FLIGHT), None, "old");

        let again = bob.seek_for_news(&ALICE, IN_FLIGHT).expect("asked");
        bob.found(&again, &answer).expect("answered");
        assert!(bob.just_found(&ALICE, IN_FLIGHT).is_some());
        bob.unproved(&ALICE);
        assert_eq!(bob.just_found(&ALICE, IN_FLIGHT), None, "unproved");
    }

    /// TASK-920: a contact that answered a moment ago is not asked again for
    /// what is owed to it; past the wait, or for a new neighbour (no wait),
    /// it is.
    #[tokio::test(start_paused = true)]
    async fn news_answered_a_moment_ago_is_not_sought_again() {
        let (alice, mut bob) = pair();
        let addr = bob.seek_for_news(&ALICE, IN_FLIGHT).expect("asked");
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        bob.found(&addr, &answer).expect("answered");
        assert_eq!(bob.seek_for_news(&ALICE, IN_FLIGHT), None, "just answered");
        assert_eq!(bob.seek_for_news(&ALICE, Duration::ZERO), Some(addr));
        bob.found(&addr, &answer).expect("answered");
        tokio::time::advance(IN_FLIGHT).await;
        assert_eq!(bob.seek_for_news(&ALICE, IN_FLIGHT), Some(addr), "later");
    }

    /// TASK-602: a Link asked while the packet's request is in flight takes
    /// its answer.
    #[tokio::test(start_paused = true)]
    async fn a_link_seek_takes_over_the_packets_request() {
        let (alice, mut bob) = pair();
        let addr = bob.seek_for_packet(&ALICE).expect("asked");
        assert_eq!(bob.seek(&ALICE, IN_FLIGHT), Some(Seek::InFlight(addr)));
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        assert!(bob.found(&addr, &answer).expect("answered").for_link);
    }

    /// TASK-894: a packet's request that went out with nobody near is still
    /// told as unanswered when the contact comes, so that it is asked again:
    /// a Link sought meanwhile sends no request of its own.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_of_a_packet_is_told_like_a_links() {
        let (alice, mut bob) = pair();
        assert_eq!(bob.sought(&ALICE, IN_FLIGHT), None, "nothing asked");
        let addr = bob.seek_for_packet(&ALICE).expect("asked");
        assert_eq!(bob.sought(&ALICE, IN_FLIGHT), Some(addr));
        assert_eq!(bob.seek(&ALICE, IN_FLIGHT), Some(Seek::InFlight(addr)));
        assert_eq!(bob.sought(&ALICE, IN_FLIGHT), Some(addr));
        let answer = alice.answer_key(&addr).expect("listened").public_bytes();
        bob.found(&addr, &answer).expect("answered");
        assert_eq!(bob.sought(&ALICE, IN_FLIGHT), None, "answered");
    }

    /// A contact deleted while the store refused the wipe does not come back
    /// when the store is read again, and its row is erased by that read.
    #[tokio::test(start_paused = true)]
    async fn a_forgotten_contact_is_not_reloaded_from_the_store() {
        let store = min_store::Store::open_in_memory().unwrap();
        store.rendezvous_set(&ALICE, &secret(7), 1).unwrap();
        store
            .rendezvous_set(&[0xC3; ADDRESS_LEN], &secret(8), 1)
            .unwrap();
        let mut bob = Rendezvous::new(BOB, clock());
        bob.load(&store);
        assert!(bob.has(&ALICE));

        // The node forgets in memory; the store kept the row.
        bob.forget(&ALICE);
        assert!(store.rendezvous_get(&ALICE).unwrap().is_some(), "scene");
        bob.load(&store);
        assert!(!bob.has(&ALICE), "the deleted contact is back");
        assert!(bob.has(&[0xC3; ADDRESS_LEN]), "control: the other pair");
        assert_eq!(store.rendezvous_get(&ALICE).unwrap(), None);

        // A new secret for the same contact is a new pairing.
        bob.set(ALICE, secret(9));
        store.rendezvous_set(&ALICE, &secret(9), 2).unwrap();
        bob.load(&store);
        assert!(bob.has(&ALICE));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_nobody_asked_for_finds_nothing() {
        let (alice, mut bob) = pair();
        let addr = rendezvous_addr(&secret(7), &ALICE, rendezvous_period(T0));
        let answer = alice.answer_key(&addr).unwrap().public_bytes();
        assert_eq!(bob.found(&addr, &answer), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_in_flight_is_not_repeated() {
        let (_, mut bob) = pair();
        let addr = ask(&mut bob, &ALICE);
        assert_eq!(bob.seek(&ALICE, IN_FLIGHT), Some(Seek::InFlight(addr)));
        tokio::time::advance(IN_FLIGHT).await;
        assert_eq!(ask(&mut bob, &ALICE), addr);
        assert_eq!(bob.seek(&[0xC3; ADDRESS_LEN], IN_FLIGHT), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_node_listens_a_period_either_side_and_moves_with_the_clock() {
        let (mut alice, _) = pair();
        let at = |period: u64| rendezvous_addr(&secret(7), &ALICE, period);
        let t = rendezvous_period(T0);
        for period in [t - 1, t, t + 1] {
            assert!(alice.listens(&at(period)), "period {period}");
        }
        assert!(!alice.listens(&at(t + 2)));

        tokio::time::advance(Duration::from_secs(1)).await;
        alice.refresh();
        assert!(!alice.listens(&at(t + 2)), "same period: nothing rebuilt");
        tokio::time::advance(Duration::from_secs(RENDEZVOUS_PERIOD_SECS)).await;
        alice.refresh();
        assert!(alice.listens(&at(t + 2)));
        assert!(!alice.listens(&at(t - 1)), "the old address is dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn the_key_of_an_address_survives_a_restart() {
        let (alice, _) = pair();
        let (again, _) = pair();
        let addr = rendezvous_addr(&secret(7), &ALICE, rendezvous_period(T0));
        assert_eq!(
            alice.answer_key(&addr).unwrap().public_bytes(),
            again.answer_key(&addr).unwrap().public_bytes()
        );
        let next = rendezvous_addr(&secret(7), &ALICE, rendezvous_period(T0) + 1);
        assert_ne!(
            alice.answer_key(&addr).unwrap().public_bytes(),
            alice.answer_key(&next).unwrap().public_bytes(),
            "two periods share no key"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_forgotten_contact_is_neither_listened_for_nor_awaited() {
        let (mut alice, mut bob) = pair();
        let to_alice = ask(&mut bob, &ALICE);
        let to_bob = ask(&mut alice, &BOB);
        let bob_answer = bob.answer_key(&to_bob).unwrap().public_bytes();

        alice.forget(&BOB);
        assert!(!alice.has(&BOB));
        assert!(!alice.listens(&to_alice));
        assert!(alice.answer_key(&to_alice).is_none());
        assert_eq!(alice.found(&to_bob, &bob_answer), None);
        assert_eq!(alice.seek(&BOB, IN_FLIGHT), None);
    }

    /// TASK-620: what a locked node takes in from memory is what the store
    /// writes at the unlock: a one-shot card spent on its first holder and
    /// refused to the second, standing beside the pair a contact already
    /// has; the public card making a pair for a stranger only. The control
    /// is the store itself — the node reloaded after the writes holds the
    /// same pairs and cards as the one that never read the store.
    #[tokio::test(start_paused = true)]
    async fn a_card_taken_while_locked_is_what_the_store_writes() {
        const DAVE: [u8; ADDRESS_LEN] = [0xD4; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock([7; 32]);
        store.rendezvous_set(&DAVE, &[7; 32], 1).unwrap();
        store.card_secret_add(&[0x31; 32], T0_MS + 2).unwrap();
        store.card_secret_add(&[0x33; 32], T0_MS + 3).unwrap();
        store.public_card_set(&[0x32; 32], 4).unwrap();
        let mut locked = Rendezvous::new(ALICE, clock());
        locked.load(&store);

        let takes = [
            (BOB, 0x31, true),
            (CAROL, 0x31, false),
            (BOB, 0x31, true),
            (DAVE, 0x33, true),
            (DAVE, 0x32, true),
            (CAROL, 0x32, true),
        ];
        for (peer, card, admitted) in takes {
            let in_memory = locked.card_takes(&secret(card), &peer);
            if in_memory {
                locked.adopt_card_locked(&secret(card), peer);
            }
            let written = store
                .card_secret_adopt(&[card; 32], &peer, T0_MS + 5)
                .unwrap();
            assert_eq!(
                (in_memory, written),
                (admitted, admitted),
                "{peer:02x?} on {card:#x}"
            );
        }

        let mut reloaded = Rendezvous::new(ALICE, clock());
        reloaded.load(&store);
        assert_eq!(locked.secrets, reloaded.secrets, "the pairs");
        assert_eq!(locked.cards, reloaded.cards, "the one-shot cards left");
        assert_eq!(locked.public_card, reloaded.public_card, "the public card");
        assert_eq!(locked.secrets.len(), 3, "control: BOB, CAROL and DAVE");
        assert!(
            locked.cards.is_empty(),
            "control: both one-shot cards spent"
        );
    }

    /// TASK-620, security review: a contact deleted while the store was
    /// locked keeps its pair on disk until the unlock. Taking a card from
    /// memory then would bring it back as the contact it was; it is kept out
    /// until the unlock, and after it the card makes it a request.
    #[tokio::test(start_paused = true)]
    async fn a_contact_deleted_under_the_lock_takes_no_card_until_the_unlock() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock([7; 32]);
        store.rendezvous_set(&BOB, &[7; 32], 1).unwrap();
        store.card_secret_add(&[0x31; 32], T0_MS + 2).unwrap();
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        assert!(
            alice.card_takes(&secret(0x31), &BOB),
            "control: a contact takes a card"
        );

        store.lock();
        alice.forget(&BOB);
        assert!(alice.forgot(&BOB));
        assert!(
            !alice.card_takes(&secret(0x31), &BOB),
            "a forgotten contact let in from memory"
        );

        store.unlock([7; 32]);
        alice.load(&store);
        assert!(!alice.forgot(&BOB), "the unlock wiped the old pair");
        assert!(store
            .card_secret_adopt(&[0x31; 32], &BOB, T0_MS + 3)
            .unwrap());
        assert!(
            store.is_contact_request(&BOB).unwrap(),
            "after the unlock the card makes it a request"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_candidate_is_listened_for_beside_the_secret() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock([7; 32]);
        store.rendezvous_set(&BOB, &[7; 32], 1).unwrap();
        store.rendezvous_propose(&BOB, &[8; 32]).unwrap();
        // TASK-595: a replacement this side offered is heard before the
        // other side is known to hold it.
        assert!(store.rendezvous_rekey_offer(&BOB, &[9; 32]).unwrap());
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        let t = rendezvous_period(T0);
        assert!(alice.listens(&rendezvous_addr(&secret(7), &ALICE, t)));
        assert!(alice.listens(&rendezvous_addr(&secret(8), &ALICE, t)));
        assert!(alice.listens(&rendezvous_addr(&secret(9), &ALICE, t)));
        assert!(
            !alice.listens(&rendezvous_addr(&secret(10), &ALICE, t)),
            "control: not every address is heard"
        );

        store.lock();
        alice.load(&store);
        assert!(alice.has(&BOB), "a locked store does not empty the set");
    }

    /// TASK-918: every secret the pair moved off is listened on, and the
    /// contact is sought on each in turn.
    #[tokio::test(start_paused = true)]
    async fn every_kept_secret_is_heard_and_sought() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock([7; 32]);
        store.rendezvous_set(&BOB, &[7; 32], 1).unwrap();
        let now_ms = clock().unix_ms_i64();
        for next in 8..=10 {
            let link = [next - 1; 32];
            let moved = store.rendezvous_rekey_accept(&BOB, &link, &[next; 32], now_ms);
            assert!(moved.unwrap(), "scene");
        }
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        let t = rendezvous_period(T0);
        for n in 7..=10 {
            assert!(
                alice.listens(&rendezvous_addr(&secret(n), &ALICE, t)),
                "secret {n}"
            );
        }
        for n in [10, 9, 8, 7, 10] {
            let addr = rendezvous_addr(&secret(n), &BOB, t);
            assert_eq!(
                alice.seek(&BOB, Duration::ZERO),
                Some(Seek::Ask(addr)),
                "secret {n}"
            );
            let bobs = key(&secret(n), &BOB, t).public_bytes();
            assert_eq!(alice.expects(&addr, &bobs), Some(true));
            alice.unanswered(&BOB, &addr);
        }
    }

    /// TASK-595: a Link on the pair's current secret nobody answered turns
    /// the next request to the secret kept beside it, and back; an answer
    /// returns the seeker to the current one. A pair with nothing beside its
    /// secret is asked on that secret whatever was unanswered.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_link_turns_the_seek_to_the_kept_secret() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock([7; 32]);
        store.rendezvous_set(&BOB, &[7; 32], 1).unwrap();
        store.rendezvous_propose(&BOB, &[8; 32]).unwrap();
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        let t = rendezvous_period(T0);
        let (on_current, on_kept) = (
            rendezvous_addr(&secret(7), &BOB, t),
            rendezvous_addr(&secret(8), &BOB, t),
        );
        let ask = |alice: &mut Rendezvous| match alice.seek(&BOB, Duration::ZERO) {
            Some(Seek::Ask(addr)) => addr,
            other => panic!("not asked: {other:?}"),
        };

        assert_eq!(ask(&mut alice), on_current);
        alice.unanswered(&BOB, &on_current);
        assert_eq!(ask(&mut alice), on_kept);
        let kept_key = key(&secret(8), &BOB, t).public_bytes();
        let found = alice.found(&on_kept, &kept_key).expect("the kept key");
        assert_eq!(
            alice.pair_at(&BOB, &found.addr).map(|pair| pair.secret),
            Some(secret(8)),
            "the Link belongs to the secret it was asked on"
        );
        assert!(alice.link_psk_to(&BOB, &on_kept).is_some());
        alice.unanswered(&BOB, &on_kept);
        assert_eq!(ask(&mut alice), on_current, "and back");

        alice.unanswered(&BOB, &on_current);
        alice.answered(&BOB);
        assert_eq!(ask(&mut alice), on_current, "an answer ends the turn");

        let (mut plain, _) = pair();
        let to_bob = super::tests::ask(&mut plain, &BOB);
        plain.unanswered(&BOB, &to_bob);
        tokio::time::advance(IN_FLIGHT).await;
        assert_eq!(
            plain.seek(&BOB, IN_FLIGHT),
            Some(Seek::Ask(to_bob)),
            "control: nothing kept, nowhere to turn"
        );
    }

    /// TASK-595: two who exchanged cards and dial each other at the same
    /// moment. Each is proved on the other's card before either has used
    /// what the adoption left; both must still find each other afterwards.
    #[tokio::test(start_paused = true)]
    async fn exchanged_cards_survive_a_dial_from_each_side_at_once() {
        // Each side as the two imports leave it: the other's card is the
        // pair's secret, the own card is unused.
        let side = |me, other, own: u8, taken: u8| {
            let store = min_store::Store::open_in_memory().unwrap();
            store.rendezvous_set(&other, &secret(taken), 1).unwrap();
            store.card_secret_add(&secret(own), T0_MS + 1).unwrap();
            let mut node = Rendezvous::new(me, clock());
            node.load(&store);
            (node, store)
        };
        let (mut alice, mut alice_store) = side(ALICE, BOB, 1, 2);
        let (mut bob, mut bob_store) = side(BOB, ALICE, 2, 1);

        let to_bob = alice.dial(&BOB).expect("paired").addr;
        let to_alice = bob.dial(&ALICE).expect("paired").addr;
        for (owner, addr) in [(&bob, to_bob), (&alice, to_alice)] {
            let pair = owner
                .pair_listening(&addr)
                .expect("the card is listened on");
            assert_eq!(pair.peer, None, "scene: an own card's address");
        }

        // Both Links prove their initiator before either side dials again.
        for (node, store, peer, own) in [
            (&mut bob, &mut bob_store, ALICE, 2),
            (&mut alice, &mut alice_store, BOB, 1),
        ] {
            assert!(store
                .card_secret_adopt(&secret(own), &peer, T0_MS + 2)
                .unwrap());
            let held = store.rendezvous_get(&peer).unwrap().expect("paired");
            node.adopt_card(&secret(own), peer, held);
        }

        for (seeker, owner, peer, me) in [(&alice, &bob, BOB, ALICE), (&bob, &alice, ALICE, BOB)] {
            let addr = seeker.dial(&peer).expect("paired").addr;
            let pair = owner
                .pair_listening(&addr)
                .expect("the contact is not listened for where it seeks");
            assert_eq!(pair.peer, Some(me), "the address admits the contact alone");
        }
    }

    const DAY: Duration = Duration::from_secs(24 * 3600);

    /// The address Alice answers on now for the card `secret(byte)`.
    fn now_at(clock: &Clock, byte: u8) -> [u8; ADDRESS_LEN] {
        rendezvous_addr(&secret(byte), &ALICE, rendezvous_period(clock.unix_secs()))
    }

    /// TASK-807 (decision 2026-12-17): an own one-shot card nobody
    /// has used stops being listened on `ONE_TIME_CARD_LIFETIME_MS` after
    /// its mint, by the node's clock: in memory at the next rebuild, no
    /// first holder is let in on it, and the store's row goes at the next
    /// read. The control is the same instrument the day before.
    #[tokio::test(start_paused = true)]
    async fn unused_one_time_card_expires() {
        let store = min_store::Store::open_in_memory().unwrap();
        let clock = clock();
        store
            .card_secret_add(&secret(1), clock.unix_ms_i64())
            .unwrap();
        let mut alice = Rendezvous::new(ALICE, clock);
        alice.load(&store);
        let card_mailbox = mailbox_addr(&secret(1), &ALICE, mailbox_period(clock.unix_secs()));

        tokio::time::advance(DAY * 7 - Duration::from_secs(3600)).await;
        alice.refresh();
        assert!(
            alice.listens(&now_at(&clock, 1)),
            "control: an hour before its seventh day the card is answered"
        );
        assert!(alice.card_takes(&secret(1), &BOB), "control: and taken");

        tokio::time::advance(Duration::from_secs(3600)).await;
        alice.refresh();
        assert!(
            !alice.listens(&now_at(&clock, 1)),
            "seven days on, the unused card is still answered"
        );
        assert!(
            !alice.card_takes(&secret(1), &BOB),
            "seven days on, a first holder is still let in from memory"
        );
        assert!(
            !alice.own_mailboxes().contains(&card_mailbox),
            "seven days on, the card's mailbox is still collected"
        );
        assert!(
            !store
                .card_secret_adopt(&secret(1), &BOB, clock.unix_ms_i64())
                .unwrap(),
            "seven days on, the store lets a first holder take the card"
        );

        store.card_secret_add(&secret(2), 0).unwrap();
        alice.load(&store);
        assert!(
            store.card_secrets_all().unwrap().is_empty(),
            "the read left an expired card's row"
        );
        assert!(!alice.listens(&now_at(&clock, 2)), "read back expired");
    }

    /// TASK-807: between a card's expiry and the next rebuild (up to a
    /// period) its address is still in the listened set, so a first holder
    /// may still be proved there. It is refused all the same: in memory
    /// (`card_takes`, `adopt_card_locked` — the path of a locked store) and
    /// by the store (`card_secret_adopt` — the unlocked one). The control
    /// is a card minted a day later, on its sixth day, taken the same moment.
    #[tokio::test(start_paused = true)]
    async fn an_expired_card_is_refused_before_the_next_rebuild() {
        let store = min_store::Store::open_in_memory().unwrap();
        let clock = clock();
        let mut alice = Rendezvous::new(ALICE, clock);
        store
            .card_secret_add(&secret(1), clock.unix_ms_i64())
            .unwrap();
        alice.add_card(secret(1));
        tokio::time::advance(DAY).await;
        store
            .card_secret_add(&secret(2), clock.unix_ms_i64())
            .unwrap();
        alice.add_card(secret(2));

        // The last rebuild ten minutes before the first card's seventh day;
        // twenty minutes on it has expired and nothing has rebuilt since.
        tokio::time::advance(DAY * 6 - Duration::from_secs(600)).await;
        alice.refresh();
        tokio::time::advance(Duration::from_secs(1200)).await;
        assert!(
            alice.listens(&now_at(&clock, 1)),
            "control: no rebuild since, the expired card's address is still listened on"
        );

        assert!(
            !alice.card_takes(&secret(1), &BOB),
            "the expired card lets a first holder in from memory"
        );
        assert!(
            alice.card_takes(&secret(2), &CAROL),
            "control: the six-day card lets one in"
        );
        alice.adopt_card_locked(&secret(1), BOB);
        assert!(!alice.has(&BOB), "a pair was made on the expired card");
        assert!(
            !store
                .card_secret_adopt(&secret(1), &BOB, clock.unix_ms_i64())
                .unwrap(),
            "the store let a first holder take the expired card"
        );
        assert!(store.rendezvous_get(&BOB).unwrap().is_none());

        alice.adopt_card_locked(&secret(2), CAROL);
        assert!(alice.has(&CAROL), "control: the six-day card made a pair");
        assert!(
            store
                .card_secret_adopt(&secret(2), &CAROL, clock.unix_ms_i64())
                .unwrap(),
            "control: the store let the six-day card be taken"
        );
    }

    /// TASK-807: a card taken within its lifetime is the pair's secret and
    /// no card's: the card's end on the seventh day does not reach it.
    #[tokio::test(start_paused = true)]
    async fn a_card_used_on_day_six_keeps_the_pair() {
        let store = min_store::Store::open_in_memory().unwrap();
        let clock = clock();
        store
            .card_secret_add(&secret(1), clock.unix_ms_i64())
            .unwrap();
        let mut alice = Rendezvous::new(ALICE, clock);
        alice.load(&store);

        tokio::time::advance(DAY * 6).await;
        alice.refresh();
        assert!(alice.card_takes(&secret(1), &BOB));
        assert!(
            store
                .card_secret_adopt(&secret(1), &BOB, clock.unix_ms_i64())
                .unwrap(),
            "the store refused a card taken on its sixth day"
        );
        let held = store.rendezvous_get(&BOB).unwrap().expect("paired");
        alice.adopt_card(&secret(1), BOB, held);

        tokio::time::advance(DAY * 30).await;
        alice.refresh();
        alice.load(&store);
        let pair = alice
            .pair_listening(&now_at(&clock, 1))
            .expect("the pair born on the card is not answered a month on");
        assert_eq!(pair.peer, Some(BOB), "the address is the pair's");
        assert!(alice.dial(&BOB).is_some(), "the pair is not sought");
    }

    /// TASK-807: the public card has no lifetime: a month after it was
    /// set it is answered and its row stays. The control is a one-shot
    /// card minted the same moment, gone by then.
    #[tokio::test(start_paused = true)]
    async fn a_public_card_older_than_seven_days_still_listens() {
        let store = min_store::Store::open_in_memory().unwrap();
        let clock = clock();
        store
            .public_card_set(&secret(1), clock.unix_ms_i64())
            .unwrap();
        store
            .card_secret_add(&secret(2), clock.unix_ms_i64())
            .unwrap();
        let mut alice = Rendezvous::new(ALICE, clock);
        alice.load(&store);

        tokio::time::advance(DAY * 30).await;
        alice.refresh();
        alice.load(&store);
        assert!(
            !alice.listens(&now_at(&clock, 2)),
            "control: the one-shot card of the same age is not answered"
        );
        assert!(
            alice.listens(&now_at(&clock, 1)),
            "the public card is silent a month on"
        );
        assert!(
            store.public_card_secret().unwrap().is_some(),
            "the public card's row went"
        );
        assert!(store
            .card_secret_adopt(&secret(1), &BOB, clock.unix_ms_i64())
            .unwrap());
    }

    /// TASK-807: the lifetime counts from the mint the store keeps, not
    /// from the node's start: a node restarted on the same database (a
    /// backup restore is this file verbatim) finds a card from before the
    /// lifetime gone, and erases its row. The control is a restart within
    /// the lifetime.
    #[tokio::test(start_paused = true)]
    async fn card_expiry_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("min-node-card-expiry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("messages.db");
        let _ = std::fs::remove_file(&path);
        let clock = clock();
        {
            let store = min_store::Store::open(&path, Some([7; 32])).unwrap();
            store
                .card_secret_add(&secret(1), clock.unix_ms_i64())
                .unwrap();
        }

        tokio::time::advance(DAY * 6).await;
        {
            let store = min_store::Store::open(&path, Some([7; 32])).unwrap();
            let mut alice = Rendezvous::new(ALICE, clock);
            alice.load(&store);
            assert!(
                alice.listens(&now_at(&clock, 1)),
                "control: restarted on day six the card is answered"
            );
        }

        tokio::time::advance(DAY * 2).await;
        {
            let store = min_store::Store::open(&path, Some([7; 32])).unwrap();
            let mut alice = Rendezvous::new(ALICE, clock);
            alice.load(&store);
            assert!(
                !alice.listens(&now_at(&clock, 1)),
                "restarted on day eight the card is answered: its lifetime began at the start"
            );
            assert!(
                store.card_secrets_all().unwrap().is_empty(),
                "restarted on day eight the card's row stays"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TASK-595: a card revoked while the store refuses the erase stays
    /// revoked: the next read neither brings it back nor leaves its row.
    #[tokio::test(start_paused = true)]
    async fn a_card_revoked_under_a_locked_store_stays_revoked() {
        let dek = [7u8; 32];
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock(dek);
        store.card_secret_add(&secret(1), T0_MS + 1).unwrap();
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        let addr = rendezvous_addr(&secret(1), &ALICE, rendezvous_period(clock().unix_secs()));
        assert!(alice.listens(&addr), "control: the card is listened on");

        store.lock();
        alice.revoke_card(secret(1));
        assert!(
            store.card_secret_revoke(&secret(1)).is_err(),
            "control: locked"
        );
        assert!(!alice.listens(&addr));

        store.unlock(dek);
        alice.load(&store);
        assert!(
            !alice.listens(&addr),
            "the read brought the revoked card back"
        );
        assert!(
            store.card_secrets_all().unwrap().is_empty(),
            "the row survived"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_public_card_is_silent_and_its_pairs_live() {
        let dek = [7u8; 32];
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock(dek);
        store.public_card_set(&secret(1), 1).unwrap();
        let mut alice = Rendezvous::new(ALICE, clock());
        alice.load(&store);
        let addr = rendezvous_addr(&secret(1), &ALICE, rendezvous_period(clock().unix_secs()));

        // Two holders are proved on it; the card stays everybody's.
        for peer in [BOB, CAROL] {
            assert!(store.card_secret_adopt(&secret(1), &peer, 2).unwrap());
            let held = store.rendezvous_get(&peer).unwrap().expect("paired");
            alice.adopt_card(&secret(1), peer, held);
            let pair = alice.pair_listening(&addr).expect("still listened on");
            assert_eq!(pair.peer, None, "the public card became one pair's");
        }

        // Revoked under a locked store: silent at once, and the read after
        // the unlock does not bring it back through the pairs born on it.
        store.lock();
        alice.revoke_card(secret(1));
        assert!(!alice.listens(&addr), "the revoked card is answered");
        store.unlock(dek);
        alice.load(&store);
        assert!(!alice.listens(&addr), "the read brought the card back");
        assert_eq!(store.public_card_secret().unwrap(), None);
        // The pairs are still sought with what they hold.
        for peer in [BOB, CAROL] {
            assert!(alice.dial(&peer).is_some(), "the pair was lost");
        }
    }
}
