// SPDX-License-Identifier: Apache-2.0
//! TASK-590: the rendezvous secret of each contact pair
//! (`plans/unlinkable-addresses.md` §3.1).
//!
//! One row per contact, in `messages.db`: under SQLCipher with everything
//! else, the secret itself a sealed cell. The table goes into a backup and a
//! restore keeps it, unlike `mls_state` — the secret belongs to the contact,
//! not to a session. It is erased with its contact
//! ([`Store::forget_contact`]) and when the contact is blocked
//! ([`Store::rendezvous_forget`]); a node without it neither listens for
//! that peer nor can derive the pair's addresses.
//!
//! Not the pair seeds of the one-packet envelope: those are
//! [`crate::pair_secrets`], expire and stay out of the backup.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

use crate::{cells, Result, Store, StoreError};

pub use min_crypto::rendezvous::{RendezvousSecret, RENDEZVOUS_SECRET_LEN};

/// What the store holds for one contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousSecrets {
    /// The secret both sides have agreed on.
    pub current: RendezvousSecret,
    /// A replacement not yet confirmed by both sides; the node listens on
    /// its addresses too.
    pub candidate: Option<RendezvousSecret>,
    /// TASK-918: the secrets the pair moved off before `candidate`, newest
    /// first, at most [`EARLIER_SECRETS_MAX`]; listened on as it is.
    pub earlier: Vec<RendezvousSecret>,
    /// TASK-595: the replacement this side derived on a Link of the pair
    /// and offered; listened on until the other side is known to hold it.
    pub pending: Option<RendezvousSecret>,
    /// TASK-595: `current` came from a contact card and was not replaced
    /// yet: everyone who saw the card can derive the pair's addresses.
    pub card_born: bool,
    /// TASK-595: `current` is the secret of a public card revoked since:
    /// the contact is still sought with it, nobody is answered on it.
    pub muted: bool,
}

impl RendezvousSecrets {
    /// The secrets held beside the current one: `candidate`, then `earlier`.
    pub fn kept(&self) -> impl Iterator<Item = &RendezvousSecret> {
        self.candidate.iter().chain(&self.earlier)
    }

    /// Whether `secret` is the current one or one kept beside it.
    pub fn holds(&self, secret: &[u8; RENDEZVOUS_SECRET_LEN]) -> bool {
        *self.current == *secret || self.kept().any(|kept| **kept == *secret)
    }
}

type Row = (
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    bool,
    bool,
    Option<Vec<u8>>,
);

/// TASK-918: a secret of `earlier` with the time it is dropped at.
type Replaced = (i64, RendezvousSecret);

/// The columns of a [`Row`], in its order.
const ROW_COLUMNS: &str = "secret, candidate, pending, card_born, muted, earlier";

/// TASK-595: how long the secret a pair moved off is still listened on. A
/// side restored from a backup taken before the move finds the pair on it,
/// and a second holder of the card is still told the card was taken.
/// Decision 2026-11-15.
pub const REPLACED_SECRET_GRACE_MS: i64 = 30 * 24 * 3600 * 1000;

/// TASK-918: how many secrets are kept beside the current one and the
/// candidate. Each is one restore from a backup of its own; every one is an
/// address more to listen on and to seek the contact on.
pub const EARLIER_SECRETS_MAX: usize = 3;

/// TASK-595: how many own cards nobody has used are held at once (our
/// decision 2026-11-14). A card handed out past it retires the oldest:
/// every unused card is an address the node answers on.
pub const CARD_SECRETS_MAX: usize = 64;

/// TASK-807: how long an own one-shot card nobody has used is listened on,
/// from its mint (decision 2026-12-17). A card taken before then is
/// the pair's secret and no card's; the public card has no lifetime.
pub const ONE_TIME_CARD_LIFETIME_MS: i64 = 7 * 24 * 3600 * 1000;

/// TASK-807: whether a one-shot card minted at `created_at_ms` is past
/// [`ONE_TIME_CARD_LIFETIME_MS`] at `now_ms`. The one rule for the store
/// and for a node's memory.
pub fn one_time_card_expired(created_at_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(created_at_ms) >= ONE_TIME_CARD_LIFETIME_MS
}

impl Store {
    /// Set the secret of `peer`, replacing any previous one and dropping a
    /// pending candidate.
    pub fn rendezvous_set(
        &self,
        peer: &[u8; ADDRESS_LEN],
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<()> {
        self.rendezvous_put(peer, secret, false, now_ms)
    }

    /// TASK-595: [`Self::rendezvous_set`] for a secret taken from a contact
    /// card: the pair replaces it on its next Link.
    pub fn rendezvous_set_from_card(
        &self,
        peer: &[u8; ADDRESS_LEN],
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<()> {
        self.rendezvous_put(peer, secret, true, now_ms)
    }

    fn rendezvous_put(
        &self,
        peer: &[u8; ADDRESS_LEN],
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        card_born: bool,
        now_ms: i64,
    ) -> Result<()> {
        let sealed = self.seal_col(cells::RENDEZVOUS_SECRET, secret)?;
        self.conn.execute(
            "INSERT INTO rendezvous_secrets (peer, secret, candidate, created_at_ms, card_born)
             VALUES (?1, ?2, NULL, ?3, ?4)
             ON CONFLICT(peer) DO UPDATE SET
                 secret = excluded.secret, candidate = NULL,
                 created_at_ms = excluded.created_at_ms, taken_at_ms = NULL,
                 card_born = excluded.card_born, pending = NULL,
                 candidate_until_ms = NULL, muted = 0, earlier = NULL",
            params![peer.as_slice(), sealed, now_ms, card_born],
        )?;
        Ok(())
    }

    /// TASK-595: hold `pending` as the replacement this side offered for
    /// the secret of `peer`. `false` when the peer has no secret.
    pub fn rendezvous_rekey_offer(
        &self,
        peer: &[u8; ADDRESS_LEN],
        pending: &[u8; RENDEZVOUS_SECRET_LEN],
    ) -> Result<bool> {
        let sealed = self.seal_col(cells::RENDEZVOUS_PENDING, pending)?;
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET pending = ?2 WHERE peer = ?1",
            params![peer.as_slice(), sealed],
        )?;
        Ok(rows > 0)
    }

    /// TASK-595: the other side offered `next`, derived on a Link opened
    /// with `link_secret`. The pair moves to it at once — the offerer
    /// listens on it already — and `link_secret` stays listened on for
    /// [`REPLACED_SECRET_GRACE_MS`]. An offer of this side's own is dropped:
    /// the other side's won. `false`, and nothing written, when the pair
    /// does not hold `link_secret`.
    pub fn rendezvous_rekey_accept(
        &self,
        peer: &[u8; ADDRESS_LEN],
        link_secret: &[u8; RENDEZVOUS_SECRET_LEN],
        next: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<bool> {
        let Some(held) = self.rendezvous_get(peer)? else {
            return Ok(false);
        };
        if !held.holds(link_secret) {
            return Ok(false);
        }
        self.rendezvous_move(peer, &held, next, link_secret, now_ms)?;
        Ok(true)
    }

    /// TASK-595: the other side holds the replacement this side offered: it
    /// becomes the secret of `peer`, and those it held stay listened on for
    /// [`REPLACED_SECRET_GRACE_MS`]. `link_secret` is what the Link of the
    /// offer was opened with, when known: a contact restored from a backup
    /// is sought on it first the next time (TASK-918). `false`, and nothing written,
    /// when `offered` is not what the pair holds as pending — the offer was
    /// overtaken by the other side's.
    pub fn rendezvous_rekey_done(
        &self,
        peer: &[u8; ADDRESS_LEN],
        offered: &[u8; RENDEZVOUS_SECRET_LEN],
        link_secret: Option<&[u8; RENDEZVOUS_SECRET_LEN]>,
        now_ms: i64,
    ) -> Result<bool> {
        let Some(held) = self.rendezvous_get(peer)? else {
            return Ok(false);
        };
        if !held.pending.as_ref().is_some_and(|p| **p == *offered) {
            return Ok(false);
        }
        let replaced = link_secret
            .filter(|secret| held.holds(secret))
            .unwrap_or(&held.current);
        self.rendezvous_move(peer, &held, offered, replaced, now_ms)?;
        Ok(true)
    }

    /// The pair of `peer`, `held` until now, moves to `next`; `replaced`
    /// becomes the candidate. TASK-918: whatever else the pair held stays
    /// listened on, each secret to its own deadline — a phone restored from
    /// a backup may come back on any of them, and not only once.
    fn rendezvous_move(
        &self,
        peer: &[u8; ADDRESS_LEN],
        held: &RendezvousSecrets,
        next: &[u8; RENDEZVOUS_SECRET_LEN],
        replaced: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<()> {
        let until_ms = now_ms.saturating_add(REPLACED_SECRET_GRACE_MS);
        // A pair moving off a revoked public card's secret keeps nothing of
        // it: the card must find nobody.
        let revoked = |secret: &[u8; RENDEZVOUS_SECRET_LEN]| held.muted && *secret == *held.current;
        let mut earlier = vec![(until_ms, held.current.clone())];
        earlier.extend(self.replaced_before(peer, until_ms)?);
        earlier.retain(|(_, s)| !revoked(s) && **s != *replaced && **s != *next);
        let candidate = (!revoked(replaced))
            .then(|| self.seal_col(cells::RENDEZVOUS_CANDIDATE, replaced))
            .transpose()?;
        let next = self.seal_col(cells::RENDEZVOUS_SECRET, next)?;
        self.conn.execute(
            "UPDATE rendezvous_secrets SET
                 secret = ?2, candidate = ?3, candidate_until_ms = ?4, earlier = ?5,
                 pending = NULL, card_born = 0, taken_at_ms = NULL, muted = 0
             WHERE peer = ?1",
            params![
                peer.as_slice(),
                next,
                candidate,
                candidate.as_ref().map(|_| until_ms),
                self.seal_earlier(&earlier)?
            ],
        )?;
        Ok(())
    }

    /// TASK-918: the candidate of `peer` and the secrets before it with
    /// their deadlines: what `earlier` holds once another secret takes the
    /// candidate's place. A candidate without a deadline gets `until_ms`.
    fn replaced_before(&self, peer: &[u8; ADDRESS_LEN], until_ms: i64) -> Result<Vec<Replaced>> {
        type Kept = (Option<Vec<u8>>, Option<i64>, Option<Vec<u8>>);
        let (candidate, deadline, earlier): Kept = self.conn.query_row(
            "SELECT candidate, candidate_until_ms, earlier
             FROM rendezvous_secrets WHERE peer = ?1",
            params![peer.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let mut kept = Vec::new();
        if let Some(sealed) = candidate {
            let secret = fixed(self.open_col(cells::RENDEZVOUS_CANDIDATE, &sealed)?)?;
            kept.push((deadline.unwrap_or(until_ms), secret));
        }
        kept.extend(self.open_earlier(earlier)?);
        Ok(kept)
    }

    /// The `earlier` cell of `kept`, the newest [`EARLIER_SECRETS_MAX`] of
    /// them; `None` when there is none.
    fn seal_earlier(&self, kept: &[Replaced]) -> Result<Option<Vec<u8>>> {
        if kept.is_empty() {
            return Ok(None);
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(EARLIER_SECRETS_MAX * EARLIER_ENTRY_LEN));
        for (until_ms, secret) in kept.iter().take(EARLIER_SECRETS_MAX) {
            plain.extend_from_slice(&until_ms.to_be_bytes());
            plain.extend_from_slice(&secret[..]);
        }
        self.seal_col(cells::RENDEZVOUS_EARLIER, &plain).map(Some)
    }

    fn open_earlier(&self, sealed: Option<Vec<u8>>) -> Result<Vec<Replaced>> {
        let Some(sealed) = sealed else {
            return Ok(Vec::new());
        };
        let plain = Zeroizing::new(self.open_col(cells::RENDEZVOUS_EARLIER, &sealed)?);
        if plain.len() % EARLIER_ENTRY_LEN != 0 {
            return Err(StoreError::Decrypt);
        }
        plain
            .chunks_exact(EARLIER_ENTRY_LEN)
            .map(|entry| {
                let (until_ms, secret) = entry.split_at(DEADLINE_LEN);
                let until_ms = until_ms.try_into().map_err(|_| StoreError::Decrypt)?;
                Ok((i64::from_be_bytes(until_ms), fixed(secret.to_vec())?))
            })
            .collect()
    }

    /// Write `earlier` of `peer` without the secrets `keep` refuses. Returns
    /// how many went.
    fn thin_earlier(
        &self,
        peer: &[u8],
        sealed: Vec<u8>,
        keep: impl Fn(&Replaced) -> bool,
    ) -> Result<usize> {
        let mut kept = self.open_earlier(Some(sealed))?;
        let before = kept.len();
        kept.retain(keep);
        if kept.len() < before {
            self.conn.execute(
                "UPDATE rendezvous_secrets SET earlier = ?2 WHERE peer = ?1",
                params![peer, self.seal_earlier(&kept)?],
            )?;
        }
        Ok(before - kept.len())
    }

    /// Every `earlier` cell with its peer.
    fn earlier_cells(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer, earlier FROM rendezvous_secrets WHERE earlier IS NOT NULL")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// TASK-595: stop listening on the secrets pairs moved off more than
    /// [`REPLACED_SECRET_GRACE_MS`] ago. Returns how many were dropped.
    pub fn rendezvous_expire_replaced(&self, now_ms: i64) -> Result<usize> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut dropped = self.conn.execute(
            "UPDATE rendezvous_secrets SET candidate = NULL, candidate_until_ms = NULL
             WHERE candidate_until_ms IS NOT NULL AND candidate_until_ms <= ?1",
            params![now_ms],
        )?;
        for (peer, sealed) in self.earlier_cells()? {
            dropped += self.thin_earlier(&peer, sealed, |(until_ms, _)| *until_ms > now_ms)?;
        }
        Ok(dropped)
    }

    /// Hold `candidate` beside the current secret of `peer`. `false` when
    /// the peer has no secret: a candidate replaces one, it does not start
    /// a relationship.
    pub fn rendezvous_propose(
        &self,
        peer: &[u8; ADDRESS_LEN],
        candidate: &[u8; RENDEZVOUS_SECRET_LEN],
    ) -> Result<bool> {
        let sealed = self.seal_col(cells::RENDEZVOUS_CANDIDATE, candidate)?;
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET candidate = ?2 WHERE peer = ?1",
            params![peer.as_slice(), sealed],
        )?;
        Ok(rows > 0)
    }

    /// Both sides hold the candidate: it becomes the secret of `peer` and
    /// the old one is gone. `false` when there was no candidate.
    pub fn rendezvous_confirm(&mut self, peer: &[u8; ADDRESS_LEN], now_ms: i64) -> Result<bool> {
        let Some(RendezvousSecrets {
            candidate: Some(candidate),
            ..
        }) = self.rendezvous_get(peer)?
        else {
            return Ok(false);
        };
        self.rendezvous_set(peer, &candidate, now_ms)?;
        Ok(true)
    }

    /// The secrets of `peer`, or `None` when there are none.
    pub fn rendezvous_get(&self, peer: &[u8; ADDRESS_LEN]) -> Result<Option<RendezvousSecrets>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let row: Option<Row> = self
            .conn
            .query_row(
                &format!("SELECT {ROW_COLUMNS} FROM rendezvous_secrets WHERE peer = ?1"),
                params![peer.as_slice()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(|row| self.rendezvous_open(row)).transpose()
    }

    /// Every contact with a secret: what the node builds its listened
    /// addresses from.
    pub fn rendezvous_all(&self) -> Result<Vec<([u8; ADDRESS_LEN], RendezvousSecrets)>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT peer, {ROW_COLUMNS} FROM rendezvous_secrets ORDER BY peer"
        ))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    (
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ),
                ))
            })?
            .collect::<rusqlite::Result<Vec<(Vec<u8>, Row)>>>()?;
        rows.into_iter()
            .map(|(peer, row)| {
                let peer: [u8; ADDRESS_LEN] = peer
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::Decrypt)?;
                Ok((peer, self.rendezvous_open(row)?))
            })
            .collect()
    }

    /// TASK-595: the owner of the card this pair's secret came from said
    /// somebody else used it. `secret` is the one the refused Link was
    /// dialled with: a pair that has got another secret since is not
    /// marked. `true` when the mark is new; `false` when the pair was marked
    /// already, holds another secret, or has none.
    pub fn rendezvous_mark_taken(
        &self,
        peer: &[u8; ADDRESS_LEN],
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        now_ms: i64,
    ) -> Result<bool> {
        let dialled_with_current = self
            .rendezvous_get(peer)?
            .is_some_and(|held| *held.current == *secret);
        if !dialled_with_current {
            return Ok(false);
        }
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET taken_at_ms = ?2
             WHERE peer = ?1 AND taken_at_ms IS NULL",
            params![peer.as_slice(), now_ms],
        )?;
        Ok(rows > 0)
    }

    /// Whether the secret of `peer` is marked by
    /// [`Self::rendezvous_mark_taken`]. `false` without a secret.
    pub fn rendezvous_is_taken(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let taken: Option<Option<i64>> = self
            .conn
            .query_row(
                "SELECT taken_at_ms FROM rendezvous_secrets WHERE peer = ?1",
                params![peer.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(taken.flatten().is_some())
    }

    /// TASK-581: whether the pair with `peer` is a request not accepted yet
    /// (see [`Self::card_secret_adopt`]). `false` without a row.
    pub fn is_contact_request(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let request: Option<bool> = self
            .conn
            .query_row(
                "SELECT request FROM rendezvous_secrets WHERE peer = ?1",
                params![peer.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(request.unwrap_or(false))
    }

    /// TASK-770: [`Self::is_contact_request`] that also answers under the
    /// lock: the `request` mark lies in the clear, so reading it needs no
    /// DEK. Under the lock it does not know a card adopted since the lock
    /// (the spool keeps that, TASK-620); the caller counts those itself.
    pub fn is_contact_request_in_clear(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        let request: Option<bool> = self
            .conn
            .query_row(
                "SELECT request FROM rendezvous_secrets WHERE peer = ?1",
                params![peer.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(request.unwrap_or(false))
    }

    /// TASK-581: every request not accepted yet, oldest first.
    pub fn contact_requests(&self) -> Result<Vec<[u8; ADDRESS_LEN]>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT peer FROM rendezvous_secrets WHERE request = 1
             ORDER BY created_at_ms, peer",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut peers = Vec::new();
        for row in rows {
            if let Ok(peer) = <[u8; ADDRESS_LEN]>::try_from(row?.as_slice()) {
                peers.push(peer);
            }
        }
        Ok(peers)
    }

    /// TASK-581: the request of `peer` is accepted: the pair is an ordinary
    /// contact's from now on. `false` when it was no request.
    pub fn contact_request_accept(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET request = 0 WHERE peer = ?1 AND request = 1",
            params![peer.as_slice()],
        )?;
        Ok(rows > 0)
    }

    /// TASK-871: the clock of `peer` is `off_secs` ahead of this phone's
    /// (behind, when negative). `false` when the peer has no secret.
    pub fn rendezvous_set_clock_off(
        &self,
        peer: &[u8; ADDRESS_LEN],
        off_secs: i64,
    ) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let rows = self.conn.execute(
            "UPDATE rendezvous_secrets SET clock_off_secs = ?2 WHERE peer = ?1",
            params![peer.as_slice(), off_secs],
        )?;
        Ok(rows > 0)
    }

    /// TASK-871: this phone's clock was moved by `by_secs` (back, when
    /// negative): every difference to it changes by as much, and the old
    /// clock joins those kept, the newest `keep` of them.
    pub fn rendezvous_own_clock_set(&self, by_secs: i64, keep: usize) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE rendezvous_secrets SET clock_off_secs = clock_off_secs - ?1",
            [by_secs],
        )?;
        tx.execute("UPDATE own_clocks SET off_secs = off_secs - ?1", [by_secs])?;
        tx.execute("INSERT INTO own_clocks (off_secs) VALUES (-?1)", [by_secs])?;
        tx.execute(
            "DELETE FROM own_clocks WHERE id NOT IN
                 (SELECT id FROM own_clocks ORDER BY id DESC LIMIT ?1)",
            [keep as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// TASK-871: this phone's former clocks minus its present one, seconds,
    /// newest first ([`Self::rendezvous_own_clock_set`]).
    pub fn rendezvous_own_clocks(&self) -> Result<Vec<i64>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT off_secs FROM own_clocks ORDER BY id DESC")?;
        let offs = stmt.query_map([], |row| row.get(0))?;
        Ok(offs.collect::<rusqlite::Result<_>>()?)
    }

    /// TASK-871: the contacts whose clocks are known to differ from this
    /// phone's, with [`Self::rendezvous_set_clock_off`]'s value.
    pub fn rendezvous_clock_offs(&self) -> Result<Vec<([u8; ADDRESS_LEN], i64)>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT peer, clock_off_secs FROM rendezvous_secrets WHERE clock_off_secs != 0",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get(1)?)))?;
        let mut offs = Vec::new();
        for row in rows {
            let (peer, off) = row?;
            if let Ok(peer) = <[u8; ADDRESS_LEN]>::try_from(peer.as_slice()) {
                offs.push((peer, off));
            }
        }
        Ok(offs)
    }

    /// Erase the secrets of `peer` — the block action. `true` when there
    /// was a row. A locked store refuses it like every write.
    pub fn rendezvous_forget(&self, peer: &[u8; ADDRESS_LEN]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let rows = self.conn.execute(
            "DELETE FROM rendezvous_secrets WHERE peer = ?1",
            params![peer.as_slice()],
        )?;
        Ok(rows > 0)
    }

    /// TASK-595: hold `secret` as the secret of an own card nobody has used
    /// yet. A secret already held is not held twice. Only the newest
    /// [`CARD_SECRETS_MAX`] cards are kept.
    pub fn card_secret_add(&self, secret: &[u8; RENDEZVOUS_SECRET_LEN], now_ms: i64) -> Result<()> {
        if self.card_secret_row(secret)?.is_some() {
            return Ok(());
        }
        let sealed = self.seal_col(cells::CARD_SECRET, secret)?;
        self.conn.execute(
            "INSERT INTO card_secrets (secret, created_at_ms) VALUES (?1, ?2)",
            params![sealed, now_ms],
        )?;
        self.conn.execute(
            "DELETE FROM card_secrets WHERE public = 0 AND id NOT IN
                 (SELECT id FROM card_secrets WHERE public = 0 ORDER BY id DESC LIMIT ?1)",
            params![CARD_SECRETS_MAX as i64],
        )?;
        Ok(())
    }

    /// TASK-595: hold `secret` as the secret of the public card: one that
    /// every holder may use until it is revoked. There is one public card
    /// at a time; another one held before is revoked
    /// ([`Self::card_secret_revoke`]). Not counted in [`CARD_SECRETS_MAX`].
    pub fn public_card_set(&self, secret: &[u8; RENDEZVOUS_SECRET_LEN], now_ms: i64) -> Result<()> {
        match self.public_card_secret()? {
            Some(held) if *held == *secret => return Ok(()),
            Some(held) => {
                self.card_secret_revoke(&held)?;
            }
            None => {}
        }
        // A one-shot card with the same secret becomes the public one.
        if let Some(id) = self.card_secret_row(secret)? {
            self.conn
                .execute("DELETE FROM card_secrets WHERE id = ?1", params![id.0])?;
        }
        let sealed = self.seal_col(cells::CARD_SECRET, secret)?;
        self.conn.execute(
            "INSERT INTO card_secrets (secret, created_at_ms, public) VALUES (?1, ?2, 1)",
            params![sealed, now_ms],
        )?;
        Ok(())
    }

    /// TASK-595: the secret of the public card, when there is one.
    pub fn public_card_secret(&self) -> Result<Option<RendezvousSecret>> {
        Ok(self
            .card_secret_rows()?
            .into_iter()
            .find(|row| row.public)
            .map(|row| row.secret))
    }

    /// The secrets of every own one-shot card nobody has used yet, oldest
    /// first. The public card is [`Self::public_card_secret`].
    pub fn card_secrets_all(&self) -> Result<Vec<RendezvousSecret>> {
        Ok(self
            .card_secrets_dated()?
            .into_iter()
            .map(|(secret, _)| secret)
            .collect())
    }

    /// TASK-807: [`Self::card_secrets_all`] with the time each card was
    /// minted at, the start of its [`ONE_TIME_CARD_LIFETIME_MS`].
    pub fn card_secrets_dated(&self) -> Result<Vec<(RendezvousSecret, i64)>> {
        Ok(self
            .card_secret_rows()?
            .into_iter()
            .filter(|row| !row.public)
            .map(|row| (row.secret, row.created_at_ms))
            .collect())
    }

    /// TASK-807: erase every own one-shot card past
    /// [`ONE_TIME_CARD_LIFETIME_MS`] at `now_ms`; the count erased. The
    /// public card stays. A locked store refuses it like every write.
    pub fn card_secrets_expire(&self, now_ms: i64) -> Result<usize> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        Ok(self.conn.execute(
            "DELETE FROM card_secrets WHERE public = 0 AND created_at_ms <= ?1",
            params![now_ms.saturating_sub(ONE_TIME_CARD_LIFETIME_MS)],
        )?)
    }

    /// The first verified contact on a card: its secret becomes the secret
    /// of the pair with `peer` and stops being a card's, in one transaction.
    /// `false` when no card holds `secret` — it was used by another peer
    /// or revoked — and nothing is written. `true` again for the peer that
    /// took it: a contact may open a second Link on the card's address
    /// before the first one's upgrade adopts the card, and it is the
    /// contact on both.
    ///
    /// A pair that already has another secret keeps it: the two exchanged
    /// cards, each seeks the other with the card it took, and neither knows
    /// which of the two the other will dial first. The card's secret is then
    /// held beside the pair's as the candidate — listened on, for `peer`
    /// alone — so both directions stay open whichever side writes first.
    ///
    /// The public card is not spent: every peer proved on it is its contact.
    /// One without a pair gets the card's secret as the pair's; one with a
    /// pair keeps what it has, the card listens for it as for anyone.
    pub fn card_secret_adopt(
        &self,
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
        peer: &[u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<bool> {
        // TASK-807: a one-shot card past its lifetime is no card: nobody
        // takes it, and its row goes.
        let row = match self.card_secret_row(secret)? {
            Some((id, false, created_at_ms)) if one_time_card_expired(created_at_ms, now_ms) => {
                self.conn
                    .execute("DELETE FROM card_secrets WHERE id = ?1", params![id])?;
                None
            }
            row => row,
        };
        let Some((id, public, _)) = row else {
            return Ok(self
                .rendezvous_get(peer)?
                .is_some_and(|held| held.holds(secret)));
        };
        if public {
            if self.rendezvous_get(peer)?.is_none() {
                self.rendezvous_set_from_card(peer, secret, now_ms)?;
                self.conn.execute(
                    "UPDATE rendezvous_secrets SET request = 1 WHERE peer = ?1",
                    params![peer.as_slice()],
                )?;
            }
            return Ok(true);
        }
        let beside = self
            .rendezvous_get(peer)?
            .is_some_and(|held| *held.current != *secret);
        let cell = if beside {
            cells::RENDEZVOUS_CANDIDATE
        } else {
            cells::RENDEZVOUS_SECRET
        };
        let sealed = self.seal_col(cell, secret)?;
        // TASK-918: the candidate it displaces is heard on.
        let earlier = if beside {
            let mut kept =
                self.replaced_before(peer, now_ms.saturating_add(REPLACED_SECRET_GRACE_MS))?;
            kept.retain(|(_, s)| **s != *secret);
            self.seal_earlier(&kept)?
        } else {
            None
        };
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM card_secrets WHERE id = ?1", params![id])?;
        if beside {
            tx.execute(
                "UPDATE rendezvous_secrets
                 SET candidate = ?2, candidate_until_ms = NULL, earlier = ?3
                 WHERE peer = ?1",
                params![peer.as_slice(), sealed, earlier],
            )?;
        } else {
            // A peer with no row before is no contact of this side: the
            // pair it makes is a request (TASK-581); a row it had keeps its
            // mark.
            tx.execute(
                "INSERT INTO rendezvous_secrets
                     (peer, secret, candidate, created_at_ms, card_born, request)
                 VALUES (?1, ?2, NULL, ?3, 1, 1)
                 ON CONFLICT(peer) DO UPDATE SET
                     secret = excluded.secret, candidate = NULL,
                     created_at_ms = excluded.created_at_ms, card_born = 1,
                     pending = NULL, candidate_until_ms = NULL, earlier = NULL",
                params![peer.as_slice(), sealed, now_ms],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Revoke an own card: nobody is listened for on `secret` any more.
    /// `true` when a card held it.
    ///
    /// The public card's secret is also what its pairs were born with. A
    /// pair that moved off it and still hears it for its grace stops; a pair
    /// that never moved keeps it to seek its contact with and is muted —
    /// this node answers nobody on it.
    pub fn card_secret_revoke(&self, secret: &[u8; RENDEZVOUS_SECRET_LEN]) -> Result<bool> {
        let Some((id, public, _)) = self.card_secret_row(secret)? else {
            return Ok(false);
        };
        let pairs = if public {
            self.rendezvous_all()?
        } else {
            Vec::new()
        };
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM card_secrets WHERE id = ?1", params![id])?;
        for (peer, held) in pairs {
            if held.candidate.is_some_and(|kept| *kept == *secret) {
                tx.execute(
                    "UPDATE rendezvous_secrets SET candidate = NULL, candidate_until_ms = NULL
                     WHERE peer = ?1",
                    params![peer.as_slice()],
                )?;
            }
            if *held.current == *secret {
                tx.execute(
                    "UPDATE rendezvous_secrets SET muted = 1 WHERE peer = ?1",
                    params![peer.as_slice()],
                )?;
            }
        }
        if public {
            for (peer, sealed) in self.earlier_cells()? {
                self.thin_earlier(&peer, sealed, |(_, kept)| **kept != *secret)?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    fn card_secret_rows(&self) -> Result<Vec<CardRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id, secret, public, created_at_ms FROM card_secrets ORDER BY id")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<(i64, Vec<u8>, bool, i64)>>>()?;
        rows.into_iter()
            .map(|(id, sealed, public, created_at_ms)| {
                Ok(CardRow {
                    id,
                    secret: fixed(self.open_col(cells::CARD_SECRET, &sealed)?)?,
                    public,
                    created_at_ms,
                })
            })
            .collect()
    }

    /// The row holding `secret`: its id, whether it is the public card, and
    /// its mint time. The cells are sealed with a random nonce, so the
    /// match is on the opened value; the table is a handful of rows.
    fn card_secret_row(
        &self,
        secret: &[u8; RENDEZVOUS_SECRET_LEN],
    ) -> Result<Option<(i64, bool, i64)>> {
        Ok(self
            .card_secret_rows()?
            .into_iter()
            .find(|row| *row.secret == *secret)
            .map(|row| (row.id, row.public, row.created_at_ms)))
    }

    fn rendezvous_open(
        &self,
        (secret, candidate, pending, card_born, muted, earlier): Row,
    ) -> Result<RendezvousSecrets> {
        let current = fixed(self.open_col(cells::RENDEZVOUS_SECRET, &secret)?)?;
        let candidate = candidate
            .map(|c| {
                self.open_col(cells::RENDEZVOUS_CANDIDATE, &c)
                    .and_then(fixed)
            })
            .transpose()?;
        let pending = pending
            .map(|p| self.open_col(cells::RENDEZVOUS_PENDING, &p).and_then(fixed))
            .transpose()?;
        let earlier = self
            .open_earlier(earlier)?
            .into_iter()
            .map(|(_, secret)| secret)
            .collect();
        Ok(RendezvousSecrets {
            current,
            candidate,
            earlier,
            pending,
            card_born,
            muted,
        })
    }
}

/// Width of a deadline in the `earlier` cell.
const DEADLINE_LEN: usize = size_of::<i64>();

/// Width of one secret with its deadline in the `earlier` cell.
const EARLIER_ENTRY_LEN: usize = DEADLINE_LEN + RENDEZVOUS_SECRET_LEN;

/// One row of `card_secrets`, opened.
struct CardRow {
    id: i64,
    secret: RendezvousSecret,
    public: bool,
    created_at_ms: i64,
}

/// A stored secret of the wrong width is a corrupt row, not a short key.
fn fixed(bytes: Vec<u8>) -> Result<RendezvousSecret> {
    let bytes = Zeroizing::new(bytes);
    let array: [u8; RENDEZVOUS_SECRET_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Decrypt)?;
    Ok(Zeroizing::new(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
    const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];
    const DEK: [u8; 32] = [7; 32];
    const K1: [u8; RENDEZVOUS_SECRET_LEN] = [0x51; RENDEZVOUS_SECRET_LEN];
    const K2: [u8; RENDEZVOUS_SECRET_LEN] = [0x52; RENDEZVOUS_SECRET_LEN];
    const K3: [u8; RENDEZVOUS_SECRET_LEN] = [0x53; RENDEZVOUS_SECRET_LEN];

    fn store() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        s.unlock(DEK);
        s
    }

    fn current(s: &Store, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; RENDEZVOUS_SECRET_LEN]> {
        s.rendezvous_get(peer).unwrap().map(|r| *r.current)
    }

    /// TASK-595: the mark is set once, read back, and gone when the pair
    /// gets a secret anew; a peer without a secret cannot be marked.
    #[test]
    fn a_taken_mark_lives_until_the_pair_gets_a_new_secret() {
        const FIRST: [u8; RENDEZVOUS_SECRET_LEN] = [0x41; RENDEZVOUS_SECRET_LEN];
        const NEXT: [u8; RENDEZVOUS_SECRET_LEN] = [0x42; RENDEZVOUS_SECRET_LEN];
        let store = Store::open_in_memory().unwrap();
        let peer = [0x31; ADDRESS_LEN];
        let mark = |secret, at| store.rendezvous_mark_taken(&peer, secret, at).unwrap();
        let taken = || store.rendezvous_is_taken(&peer).unwrap();
        assert!(!mark(&FIRST, 5), "no row");
        assert!(!taken());

        store.rendezvous_set(&peer, &FIRST, 10).unwrap();
        assert!(!taken(), "scene");
        assert!(mark(&FIRST, 20));
        assert!(!mark(&FIRST, 30), "marked twice");
        assert!(taken());
        let held = store.rendezvous_get(&peer).unwrap().expect("kept");
        assert_eq!(*held.current, FIRST, "the mark ate the secret");

        store.rendezvous_set(&peer, &NEXT, 40).unwrap();
        assert!(!taken(), "a new secret kept the mark");

        // A refusal that answers a Link dialled with the secret the pair
        // no longer holds says nothing about the one it holds now.
        assert!(!mark(&FIRST, 50));
        assert!(!taken(), "a stale refusal marked the pair");
        assert!(
            mark(&NEXT, 60),
            "control: the current secret is still markable"
        );
    }

    /// TASK-581: whoever took an own card without being a contact of this
    /// side is a request until accepted — on a one-shot card and on the
    /// public one. A contact already paired who takes a card is no request,
    /// and the mark goes with the pair's row.
    /// TASK-871: a contact's clock is kept with its secret, moves with this
    /// phone's own, and a replaced secret does not lose it.
    #[test]
    fn peer_clocks_move_with_the_phones_own() {
        let s = store();
        assert!(!s.rendezvous_set_clock_off(&PEER, 7_200).unwrap(), "no row");
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.rendezvous_set(&OTHER, &K2, 1).unwrap();
        assert!(s.rendezvous_set_clock_off(&PEER, 7_200).unwrap());
        s.rendezvous_set(&PEER, &K3, 2).unwrap();
        assert_eq!(s.rendezvous_clock_offs().unwrap(), vec![(PEER, 7_200)]);

        s.rendezvous_own_clock_set(7_200, 2).unwrap();
        assert_eq!(s.rendezvous_clock_offs().unwrap(), vec![(OTHER, -7_200)]);
        assert_eq!(s.rendezvous_own_clocks().unwrap(), vec![-7_200]);

        s.rendezvous_own_clock_set(-600, 2).unwrap();
        s.rendezvous_own_clock_set(100, 2).unwrap();
        assert_eq!(
            s.rendezvous_own_clocks().unwrap(),
            vec![-100, 500],
            "the newest two, counted from the present clock"
        );
    }

    #[test]
    fn a_card_taken_by_a_stranger_is_a_request_until_accepted() {
        const THIRD: [u8; ADDRESS_LEN] = [0x33; ADDRESS_LEN];
        const K4: [u8; RENDEZVOUS_SECRET_LEN] = [0x54; RENDEZVOUS_SECRET_LEN];
        let s = store();
        s.card_secret_add(&K1, 1).unwrap();
        assert!(!s.is_contact_request(&PEER).unwrap(), "no row");
        assert!(s.card_secret_adopt(&K1, &PEER, 2).unwrap());
        assert!(s.is_contact_request(&PEER).unwrap(), "a stranger on a card");

        // A contact paired before takes a card: no request.
        s.rendezvous_set(&OTHER, &K2, 3).unwrap();
        s.card_secret_add(&K3, 4).unwrap();
        assert!(s.card_secret_adopt(&K3, &OTHER, 5).unwrap());
        assert!(
            !s.is_contact_request(&OTHER).unwrap(),
            "a contact is no request"
        );

        // The public card's holder is one too.
        s.public_card_set(&K4, 6).unwrap();
        assert!(s.card_secret_adopt(&K4, &THIRD, 7).unwrap());
        assert_eq!(s.contact_requests().unwrap(), vec![PEER, THIRD]);

        assert!(s.contact_request_accept(&PEER).unwrap());
        assert!(!s.contact_request_accept(&PEER).unwrap(), "accepted twice");
        assert!(!s.is_contact_request(&PEER).unwrap());
        // The secret the request came with stays the pair's.
        assert_eq!(current(&s, &PEER), Some(K1));

        // Declined or blocked: the row and its mark go together.
        assert!(s.rendezvous_forget(&THIRD).unwrap());
        assert!(s.contact_requests().unwrap().is_empty());
    }

    /// TASK-770: the request mark lies in the clear, so it reads under the
    /// lock too, where the gated read refuses (the control).
    #[test]
    fn the_request_mark_reads_in_the_clear_under_the_lock() {
        let path =
            std::env::temp_dir().join(format!("min-store-request-clear-{}.db", std::process::id()));
        let mut s = Store::open(&path, Some([0x77; 32])).unwrap();
        s.card_secret_add(&K1, 1).unwrap();
        assert!(s.card_secret_adopt(&K1, &PEER, 2).unwrap());
        s.rendezvous_set(&OTHER, &K2, 3).unwrap();
        s.lock();
        assert!(
            matches!(s.is_contact_request(&PEER), Err(StoreError::Locked)),
            "control: the gated read refuses under the lock"
        );
        assert!(s.is_contact_request_in_clear(&PEER).unwrap(), "a request");
        assert!(!s.is_contact_request_in_clear(&OTHER).unwrap(), "a contact");
        assert!(
            !s.is_contact_request_in_clear(&[0x99; ADDRESS_LEN]).unwrap(),
            "no row"
        );
        drop(s);
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(name));
        }
    }

    /// TASK-595: a card handed out past the cap retires the oldest.
    #[test]
    fn only_the_newest_card_secrets_are_kept() {
        let store = Store::open_in_memory().unwrap();
        let card = |n: usize| {
            let mut secret = [0u8; RENDEZVOUS_SECRET_LEN];
            secret[..8].copy_from_slice(&(n as u64).to_be_bytes());
            secret
        };
        for n in 0..CARD_SECRETS_MAX {
            store.card_secret_add(&card(n), n as i64).unwrap();
        }
        let held = store.card_secrets_all().unwrap();
        assert_eq!(held.len(), CARD_SECRETS_MAX, "control: the cap is not hit");
        assert_eq!(*held[0], card(0));

        store
            .card_secret_add(&card(CARD_SECRETS_MAX), CARD_SECRETS_MAX as i64)
            .unwrap();
        let held = store.card_secrets_all().unwrap();
        assert_eq!(held.len(), CARD_SECRETS_MAX);
        assert_eq!(*held[0], card(1), "the oldest card was not retired");
        assert_eq!(*held[CARD_SECRETS_MAX - 1], card(CARD_SECRETS_MAX));
    }

    /// TASK-595: the public card is not spent by its holders, is one at a
    /// time and is not counted among the one-shot cards.
    #[test]
    fn the_public_card_serves_every_holder_until_revoked() {
        let s = store();
        s.public_card_set(&K1, 1).unwrap();
        s.public_card_set(&K1, 2).unwrap();
        assert_eq!(s.public_card_secret().unwrap().as_deref(), Some(&K1));
        assert!(s.card_secrets_all().unwrap().is_empty(), "not a one-shot");

        assert!(s.card_secret_adopt(&K1, &PEER, 3).unwrap());
        assert!(
            s.card_secret_adopt(&K1, &OTHER, 4).unwrap(),
            "a second holder"
        );
        for peer in [PEER, OTHER] {
            let held = s.rendezvous_get(&peer).unwrap().unwrap();
            assert_eq!((*held.current, held.card_born), (K1, true));
        }
        assert_eq!(s.public_card_secret().unwrap().as_deref(), Some(&K1));

        // One pair moves off the card's secret, the other never does.
        assert!(s.rendezvous_rekey_accept(&PEER, &K1, &K2, 5).unwrap());
        assert_eq!(
            s.rendezvous_get(&PEER)
                .unwrap()
                .unwrap()
                .candidate
                .as_deref(),
            Some(&K1)
        );

        assert!(s.card_secret_revoke(&K1).unwrap());
        assert_eq!(s.public_card_secret().unwrap(), None);
        let moved = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!(
            (*moved.current, moved.candidate, moved.muted),
            (K2, None, false)
        );
        let stayed = s.rendezvous_get(&OTHER).unwrap().unwrap();
        assert_eq!((*stayed.current, stayed.muted), (K1, true));
        assert!(
            !s.card_secret_adopt(&K1, &[0xEE; ADDRESS_LEN], 6).unwrap(),
            "a revoked card admits nobody new"
        );

        // The muted pair moves at last and keeps nothing of the card.
        assert!(s.rendezvous_rekey_accept(&OTHER, &K1, &K3, 7).unwrap());
        let late = s.rendezvous_get(&OTHER).unwrap().unwrap();
        assert_eq!(
            (*late.current, late.candidate, late.muted),
            (K3, None, false)
        );

        // A new public card replaces the one held.
        s.public_card_set(&K2, 8).unwrap();
        s.public_card_set(&K3, 9).unwrap();
        assert_eq!(s.public_card_secret().unwrap().as_deref(), Some(&K3));
        assert!(!s.card_secret_adopt(&K2, &[0xEE; ADDRESS_LEN], 10).unwrap());
    }

    #[test]
    fn a_card_secret_is_adopted_once() {
        let s = store();
        s.card_secret_add(&K1, 1).unwrap();
        s.card_secret_add(&K1, 2).unwrap();
        s.card_secret_add(&K2, 3).unwrap();
        let held = |s: &Store| {
            s.card_secrets_all()
                .unwrap()
                .iter()
                .map(|k| **k)
                .collect::<Vec<_>>()
        };
        assert_eq!(held(&s), vec![K1, K2]);

        assert!(s.card_secret_adopt(&K1, &PEER, 4).unwrap());
        assert_eq!(current(&s, &PEER), Some(K1));
        assert_eq!(held(&s), vec![K2]);

        assert!(!s.card_secret_adopt(&K1, &OTHER, 5).unwrap());
        assert_eq!(current(&s, &OTHER), None);

        // The peer that took the card is the contact on a second Link too
        // (opened before the first one's upgrade adopted the card).
        assert!(s.card_secret_adopt(&K1, &PEER, 5).unwrap());
        assert_eq!(current(&s, &PEER), Some(K1));
        assert_eq!(held(&s), vec![K2], "a repeated adoption ate a card");

        assert!(s.card_secret_revoke(&K2).unwrap());
        assert!(!s.card_secret_revoke(&K2).unwrap());
        assert!(!s.card_secret_adopt(&K2, &OTHER, 6).unwrap());
        assert_eq!(held(&s), Vec::<[u8; RENDEZVOUS_SECRET_LEN]>::new());
    }

    /// TASK-595: two who exchanged cards. The pair already has the secret
    /// of the card taken from `PEER`; `PEER` dialling the own card must not
    /// replace it, or a dial from each side at once leaves the two with
    /// each other's secrets swapped.
    #[test]
    fn an_own_card_used_by_a_paired_contact_is_held_beside_the_pairs_secret() {
        let s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.card_secret_add(&K2, 2).unwrap();

        assert!(s.card_secret_adopt(&K2, &PEER, 3).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().expect("paired");
        assert_eq!(*held.current, K1, "the pair's own secret was replaced");
        assert_eq!(held.candidate.map(|c| *c), Some(K2));
        assert!(
            s.card_secrets_all().unwrap().is_empty(),
            "the card is spent"
        );
    }

    /// TASK-595: the offering side. Its replacement is only listened on
    /// until the other side is known to hold it; then the pair moves and
    /// the replaced secret is listened on for the grace time.
    #[test]
    fn an_offered_replacement_becomes_the_secret_when_the_other_side_holds_it() {
        let s = store();
        assert!(!s.rendezvous_rekey_offer(&PEER, &K2).unwrap(), "no pair");
        s.rendezvous_set_from_card(&PEER, &K1, 1).unwrap();
        assert!(s.rendezvous_get(&PEER).unwrap().unwrap().card_born, "scene");

        assert!(s.rendezvous_rekey_offer(&PEER, &K2).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!(*held.current, K1, "an offer moved the pair");
        assert_eq!(held.pending.map(|p| *p), Some(K2));
        assert!(held.card_born);

        assert!(
            !s.rendezvous_rekey_done(&PEER, &K3, None, 5).unwrap(),
            "an answer to another offer moved the pair"
        );
        assert_eq!(current(&s, &PEER), Some(K1));

        assert!(s.rendezvous_rekey_done(&PEER, &K2, None, 5).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!(*held.current, K2);
        assert_eq!(
            held.candidate.map(|c| *c),
            Some(K1),
            "the replaced secret is not listened on"
        );
        assert_eq!(held.pending, None);
        assert!(!held.card_born);
        assert!(
            !s.rendezvous_rekey_done(&PEER, &K2, None, 6).unwrap(),
            "twice"
        );

        assert_eq!(
            s.rendezvous_expire_replaced(5 + REPLACED_SECRET_GRACE_MS - 1)
                .unwrap(),
            0,
            "dropped before its time"
        );
        assert_eq!(
            s.rendezvous_expire_replaced(5 + REPLACED_SECRET_GRACE_MS)
                .unwrap(),
            1
        );
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!(*held.current, K2);
        assert_eq!(held.candidate, None);
    }

    /// TASK-595: the accepting side moves at once and drops an offer of its
    /// own; an offer on a secret the pair does not hold moves nothing.
    #[test]
    fn an_accepted_replacement_moves_the_pair_and_keeps_the_link_secret_heard() {
        let s = store();
        s.card_secret_add(&K1, 1).unwrap();
        assert!(s.card_secret_adopt(&K1, &PEER, 2).unwrap());
        assert!(s.rendezvous_get(&PEER).unwrap().unwrap().card_born, "scene");
        assert!(s.rendezvous_rekey_offer(&PEER, &K3).unwrap());

        assert!(
            !s.rendezvous_rekey_accept(&PEER, &K2, &K3, 3).unwrap(),
            "a Link on a secret the pair lacks moved it"
        );
        assert!(!s.rendezvous_rekey_accept(&OTHER, &K1, &K2, 3).unwrap());
        assert_eq!(current(&s, &PEER), Some(K1));

        assert!(s.rendezvous_rekey_accept(&PEER, &K1, &K2, 3).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!(*held.current, K2);
        assert_eq!(held.candidate.map(|c| *c), Some(K1));
        assert_eq!(held.pending, None, "the own offer outlived the other's");
        assert!(!held.card_born);
        assert!(!s.rendezvous_is_taken(&PEER).unwrap());

        // An adopted card held beside the pair's secret does not expire: it
        // is not a replaced secret.
        let s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.card_secret_add(&K2, 2).unwrap();
        assert!(s.card_secret_adopt(&K2, &PEER, 3).unwrap());
        assert_eq!(s.rendezvous_expire_replaced(i64::MAX).unwrap(), 0);
        // A Link on it is the pair's, and an offer there is accepted.
        assert!(s.rendezvous_rekey_accept(&PEER, &K2, &K3, 4).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate.map(|c| *c)), (K3, Some(K2)));
    }

    fn kept(s: &Store, peer: &[u8; ADDRESS_LEN]) -> Vec<[u8; RENDEZVOUS_SECRET_LEN]> {
        let held = s.rendezvous_get(peer).unwrap().unwrap();
        held.kept().map(|k| **k).collect()
    }

    /// TASK-918: a contact restored by mistake from an old backup, on the
    /// card's secret, and then from a newer one, on the secret the pair had
    /// since. The pair is found on both, and on the old one once more.
    #[test]
    fn an_older_copy_then_a_newer_one_both_find_the_contact() {
        let s = store();
        s.rendezvous_set_from_card(&PEER, &K1, 1).unwrap();
        assert!(s.rendezvous_rekey_accept(&PEER, &K1, &K2, 2).unwrap());

        assert!(s.rendezvous_rekey_accept(&PEER, &K1, &K3, 3).unwrap());
        assert_eq!(current(&s, &PEER), Some(K3));
        assert_eq!(kept(&s, &PEER), vec![K1, K2]);

        let k4 = [0x54; RENDEZVOUS_SECRET_LEN];
        assert!(
            s.rendezvous_rekey_accept(&PEER, &K2, &k4, 4).unwrap(),
            "the newer backup's secret was dropped"
        );
        assert_eq!(kept(&s, &PEER), vec![K2, K3, K1]);

        let k5 = [0x55; RENDEZVOUS_SECRET_LEN];
        assert!(s.rendezvous_rekey_offer(&PEER, &k5).unwrap());
        assert!(s.rendezvous_rekey_done(&PEER, &k5, Some(&K1), 5).unwrap());
        assert_eq!(
            kept(&s, &PEER),
            vec![K1, k4, K2, K3],
            "the secret the contact was found on comes first"
        );

        // No more than the candidate and `EARLIER_SECRETS_MAX`, oldest out.
        let k6 = [0x56; RENDEZVOUS_SECRET_LEN];
        assert!(s.rendezvous_rekey_accept(&PEER, &k5, &k6, 6).unwrap());
        assert_eq!(kept(&s, &PEER), vec![k5, K1, k4, K2]);
    }

    /// TASK-918: each kept secret goes at its own time; a revoked public
    /// card's goes at once, and a contact deleted or added anew keeps none.
    #[test]
    fn each_replaced_secret_keeps_its_own_deadline() {
        const DAY: i64 = 24 * 3600 * 1000;
        let k4 = [0x54; RENDEZVOUS_SECRET_LEN];
        let moved = || {
            let s = store();
            s.public_card_set(&K1, 0).unwrap();
            assert!(s.card_secret_adopt(&K1, &PEER, 0).unwrap());
            assert!(s.rendezvous_rekey_accept(&PEER, &K1, &K2, 0).unwrap());
            assert!(s.rendezvous_rekey_accept(&PEER, &K2, &K3, DAY).unwrap());
            assert!(s.rendezvous_rekey_accept(&PEER, &K3, &k4, 2 * DAY).unwrap());
            assert_eq!(kept(&s, &PEER), vec![K3, K2, K1], "scene");
            s
        };

        let s = moved();
        let at = |day: i64| day * DAY + REPLACED_SECRET_GRACE_MS;
        assert_eq!(s.rendezvous_expire_replaced(at(0) - 1).unwrap(), 0);
        assert_eq!(s.rendezvous_expire_replaced(at(0)).unwrap(), 1);
        assert_eq!(kept(&s, &PEER), vec![K3, K2]);
        assert_eq!(s.rendezvous_expire_replaced(at(1)).unwrap(), 1);
        assert_eq!(kept(&s, &PEER), vec![K3]);
        assert_eq!(s.rendezvous_expire_replaced(at(2)).unwrap(), 1);
        assert!(kept(&s, &PEER).is_empty());
        assert_eq!(current(&s, &PEER), Some(k4));

        let s = moved();
        assert!(s.card_secret_revoke(&K1).unwrap());
        assert_eq!(kept(&s, &PEER), vec![K3, K2], "a revoked card is heard");

        let s = moved();
        s.rendezvous_set(&PEER, &K1, 3).unwrap();
        assert!(kept(&s, &PEER).is_empty(), "the contact was added anew");
        let s = moved();
        assert!(s.rendezvous_forget(&PEER).unwrap());
        s.rendezvous_set(&PEER, &K1, 3).unwrap();
        assert!(kept(&s, &PEER).is_empty(), "the contact was deleted");
    }

    #[test]
    fn a_secret_round_trips_per_peer() {
        let s = store();
        assert_eq!(s.rendezvous_get(&PEER).unwrap(), None);
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.rendezvous_set(&OTHER, &K2, 2).unwrap();
        assert_eq!(current(&s, &PEER), Some(K1));
        assert_eq!(current(&s, &OTHER), Some(K2));
        let all = s.rendezvous_all().unwrap();
        assert_eq!(
            all.iter()
                .map(|(p, r)| (*p, *r.current))
                .collect::<Vec<_>>(),
            vec![(PEER, K1), (OTHER, K2)]
        );
    }

    #[test]
    fn the_secret_is_sealed_in_its_cell() {
        let s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        let stored: Vec<u8> = s
            .conn
            .query_row("SELECT secret FROM rendezvous_secrets", [], |r| r.get(0))
            .unwrap();
        assert_ne!(stored, K1.to_vec());
        // A blob moved to the other column does not open there.
        s.conn
            .execute("UPDATE rendezvous_secrets SET candidate = secret", [])
            .unwrap();
        assert!(matches!(s.rendezvous_get(&PEER), Err(StoreError::Decrypt)));
    }

    #[test]
    fn a_candidate_waits_beside_the_secret_until_confirmed() {
        let mut s = store();
        assert!(
            !s.rendezvous_propose(&PEER, &K2).unwrap(),
            "no relationship"
        );
        assert!(!s.rendezvous_confirm(&PEER, 1).unwrap());
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        assert!(!s.rendezvous_confirm(&PEER, 2).unwrap(), "nothing proposed");

        assert!(s.rendezvous_propose(&PEER, &K2).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate.map(|c| *c)), (K1, Some(K2)));

        assert!(s.rendezvous_confirm(&PEER, 3).unwrap());
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate), (K2, None));
    }

    /// TASK-590 AC#2. Deleting the contact and blocking it both erase the
    /// secret, the candidate with it; another contact's stays.
    #[test]
    fn rendezvous_secret_dropped_on_block() {
        let mut s = store();
        for peer in [&PEER, &OTHER] {
            s.rendezvous_set(peer, &K1, 1).unwrap();
            s.rendezvous_propose(peer, &K2).unwrap();
        }
        // Block: the secret goes, the history is not this call's business.
        assert!(s.rendezvous_forget(&PEER).unwrap());
        assert_eq!(s.rendezvous_get(&PEER).unwrap(), None);
        assert!(!s.rendezvous_forget(&PEER).unwrap(), "idempotent");
        assert_eq!(current(&s, &OTHER), Some(K1));

        // Delete: `forget_contact` takes it with the rest of the peer.
        s.forget_contact(&OTHER).unwrap();
        assert_eq!(s.rendezvous_get(&OTHER).unwrap(), None);
        assert!(s.rendezvous_all().unwrap().is_empty());
    }

    /// TASK-590 AC#3. What a restored or rolled-back file drops is session
    /// state; the contact's secret stays, or the contact could not be found
    /// again.
    #[test]
    fn rendezvous_secret_survives_restore() {
        let mut s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.rendezvous_propose(&PEER, &K2).unwrap();
        s.mls_state_save(b"peer", b"state", None).unwrap();

        let dropped = s.forget_restored_states().unwrap();
        assert_eq!(dropped.pair_sessions, 1, "the restore path ran");
        let held = s.rendezvous_get(&PEER).unwrap().unwrap();
        assert_eq!((*held.current, held.candidate.map(|c| *c)), (K1, Some(K2)));

        s.forget_rolled_back_states().unwrap();
        assert_eq!(current(&s, &PEER), Some(K1));
    }

    #[test]
    fn a_locked_store_refuses_every_call() {
        let mut s = store();
        s.rendezvous_set(&PEER, &K1, 1).unwrap();
        s.lock();
        assert!(matches!(s.rendezvous_get(&PEER), Err(StoreError::Locked)));
        assert!(matches!(s.rendezvous_all(), Err(StoreError::Locked)));
        assert!(matches!(
            s.rendezvous_set(&PEER, &K2, 2),
            Err(StoreError::Locked)
        ));
        assert!(matches!(
            s.rendezvous_propose(&PEER, &K2),
            Err(StoreError::Locked)
        ));
        assert!(matches!(
            s.rendezvous_forget(&PEER),
            Err(StoreError::Locked)
        ));
    }
}
