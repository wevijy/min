// SPDX-License-Identifier: Apache-2.0
//! Channels this node found (`CHANNEL-S4`): heard in an announce,
//! read from a propagation node's catalog, or introduced by a link. The list
//! feeds the discovery screen; whether a channel is a stranger is decided by
//! the UI against its contacts, from `introduced` and `owner_lxmf`.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{Result, Store};

/// Length of a card hash (SHA-256 of the signed card).
pub const CARD_HASH_LEN: usize = 32;

/// TASK-267: how many found channels the list keeps, not counting the ones a
/// person introduced. Past it the least recently heard goes.
pub const DISCOVERED_CAP: i64 = 1024;

/// One found channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredChannel {
    /// Address of the channel; one row per channel.
    pub channel: [u8; ADDRESS_LEN],
    /// Channel kind byte of the card format (`0` public, `1` private).
    pub kind: u8,
    /// Hash of the card the latest pointer or recorded card names.
    pub card_hash: [u8; CARD_HASH_LEN],
    /// Channel name from the announce pointer or the card; empty for an
    /// introduced channel until its card arrives.
    pub name: String,
    /// A person handed the channel over (a link); never cleared by the air.
    pub introduced: bool,
    /// Unix milliseconds the channel was last recorded from an announce or a
    /// card (or first introduced); the list is ordered by it, newest first.
    pub heard_at_ms: i64,
    /// The verified card of `card_hash`, once fetched.
    pub card: Option<Vec<u8>>,
    /// `lxmf.delivery` address of the owner the card binds, if any.
    pub owner_lxmf: Option<[u8; ADDRESS_LEN]>,
}

/// A verified card to record.
pub struct VerifiedCard<'a> {
    /// Address of the channel the card describes.
    pub channel: &'a [u8; ADDRESS_LEN],
    /// Channel kind byte of the card format (`0` public, `1` private).
    pub kind: u8,
    /// SHA-256 of the signed card bytes.
    pub card_hash: &'a [u8; CARD_HASH_LEN],
    /// Channel name the card carries.
    pub name: &'a str,
    /// The signed card bytes.
    pub card: &'a [u8],
    /// `lxmf.delivery` address of the owner the card binds, if any.
    pub owner_lxmf: Option<&'a [u8; ADDRESS_LEN]>,
    /// The card's `issued_at`: an older card than the recorded one is ignored.
    pub issued_at: u64,
}

impl Store {
    /// Record an announce pointer from an announce emitted at `emitted`. A
    /// pointer to another card than the stored one forgets the stored card: it
    /// describes an older version. A pointer from an announce older than the
    /// recorded one is ignored.
    pub fn channel_discovered_heard(
        &self,
        channel: &[u8; ADDRESS_LEN],
        kind: u8,
        card_hash: &[u8; CARD_HASH_LEN],
        name: &str,
        emitted: u64,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_discovered
                 (channel, kind, card_hash, name, heard_at_ms, heard_emitted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(channel) DO UPDATE SET
                 kind = excluded.kind,
                 name = excluded.name,
                 heard_at_ms = excluded.heard_at_ms,
                 heard_emitted = excluded.heard_emitted,
                 card = CASE WHEN card_hash = excluded.card_hash THEN card END,
                 owner_lxmf = CASE WHEN card_hash = excluded.card_hash THEN owner_lxmf END,
                 card_hash = excluded.card_hash
             WHERE excluded.heard_emitted >= channel_discovered.heard_emitted",
            params![
                channel.as_slice(),
                kind,
                card_hash.as_slice(),
                name,
                now_ms,
                emitted as i64
            ],
        )?;
        self.channel_discovered_evict()
    }

    /// Record a verified card (fetched from the host or a catalog), unless a
    /// card issued later was recorded already.
    pub fn channel_discovered_card(&self, entry: &VerifiedCard<'_>, now_ms: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_discovered
                 (channel, kind, card_hash, name, heard_at_ms, card, owner_lxmf, card_issued_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(channel) DO UPDATE SET
                 kind = excluded.kind,
                 card_hash = excluded.card_hash,
                 name = excluded.name,
                 heard_at_ms = excluded.heard_at_ms,
                 card = excluded.card,
                 owner_lxmf = excluded.owner_lxmf,
                 card_issued_at = excluded.card_issued_at
             WHERE excluded.card_issued_at >= channel_discovered.card_issued_at",
            params![
                entry.channel.as_slice(),
                entry.kind,
                entry.card_hash.as_slice(),
                entry.name,
                now_ms,
                entry.card,
                entry.owner_lxmf.map(|o| o.as_slice()),
                entry.issued_at as i64
            ],
        )?;
        self.channel_discovered_evict()
    }

    /// Keep [`DISCOVERED_CAP`] channels heard from the air; introduced ones
    /// are not counted and never go.
    fn channel_discovered_evict(&self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM channel_discovered WHERE channel IN (
                 SELECT channel FROM channel_discovered WHERE introduced = 0
                 ORDER BY heard_at_ms DESC, channel LIMIT -1 OFFSET ?1
             )",
            [DISCOVERED_CAP],
        )?;
        Ok(())
    }

    /// A person handed the channel over. A channel not yet heard is recorded
    /// with its pointer and an empty name until its card arrives.
    pub fn channel_discovered_introduce(
        &self,
        channel: &[u8; ADDRESS_LEN],
        kind: u8,
        card_hash: &[u8; CARD_HASH_LEN],
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_discovered
                 (channel, kind, card_hash, name, introduced, heard_at_ms)
             VALUES (?1, ?2, ?3, '', 1, ?4)
             ON CONFLICT(channel) DO UPDATE SET introduced = 1",
            params![channel.as_slice(), kind, card_hash.as_slice(), now_ms],
        )?;
        Ok(())
    }

    /// Every found channel, the most recently heard first.
    pub fn channel_discovered_list(&self) -> Result<Vec<DiscoveredChannel>> {
        let mut stmt = self.conn.prepare(
            "SELECT channel, kind, card_hash, name, introduced, heard_at_ms, card, owner_lxmf
             FROM channel_discovered ORDER BY heard_at_ms DESC, channel",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u8>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, bool>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
                r.get::<_, Option<Vec<u8>>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (channel, kind, card_hash, name, introduced, heard_at_ms, card, owner) = row?;
            // Rows are written only through the methods above, with fixed
            // widths; a row of another width is skipped, not a panic, and
            // counted (TASK-303 STORE2-10).
            let (Ok(channel), Ok(card_hash)) = (channel.try_into(), card_hash.try_into()) else {
                self.note_unreadable(1);
                continue;
            };
            out.push(DiscoveredChannel {
                channel,
                kind,
                card_hash,
                name,
                introduced,
                heard_at_ms,
                card,
                owner_lxmf: owner.and_then(|o| o.try_into().ok()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: [u8; ADDRESS_LEN] = [1; ADDRESS_LEN];
    const OWNER: [u8; ADDRESS_LEN] = [2; ADDRESS_LEN];

    fn card(store: &Store, hash: &[u8; CARD_HASH_LEN]) {
        store
            .channel_discovered_card(
                &VerifiedCard {
                    channel: &CHANNEL,
                    kind: 0,
                    card_hash: hash,
                    name: "news",
                    card: b"card",
                    owner_lxmf: Some(&OWNER),
                    issued_at: 1,
                },
                5,
            )
            .unwrap();
    }

    /// TASK-303 STORE2-10: a row of the wrong width is skipped and counted,
    /// not skipped in silence.
    #[test]
    fn a_row_of_the_wrong_width_is_counted() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 1, &[9; 32], "news", 1, 7)
            .unwrap();
        store
            .channel_discovered_heard(&OWNER, 1, &[8; 32], "other", 1, 7)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE channel_discovered SET channel = x'00' WHERE name = 'other'",
                [],
            )
            .unwrap();
        assert_eq!(store.channel_discovered_list().unwrap().len(), 1);
        assert_eq!(store.unreadable_rows_skipped(), 1);
    }

    #[test]
    fn a_heard_channel_is_listed_without_a_card() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 1, &[9; 32], "news", 1, 7)
            .unwrap();
        let list = store.channel_discovered_list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "news");
        assert_eq!(list[0].kind, 1);
        assert!(!list[0].introduced && list[0].card.is_none());
    }

    #[test]
    fn the_same_pointer_keeps_the_card_and_a_new_one_drops_it() {
        let store = Store::open_in_memory().unwrap();
        card(&store, &[9; 32]);
        store
            .channel_discovered_heard(&CHANNEL, 0, &[9; 32], "news", 1, 8)
            .unwrap();
        let kept = &store.channel_discovered_list().unwrap()[0];
        assert_eq!(kept.card.as_deref(), Some(b"card".as_slice()));
        assert_eq!(kept.owner_lxmf, Some(OWNER));

        store
            .channel_discovered_heard(&CHANNEL, 0, &[8; 32], "news", 1, 9)
            .unwrap();
        let dropped = &store.channel_discovered_list().unwrap()[0];
        assert_eq!(dropped.card_hash, [8; 32]);
        assert!(dropped.card.is_none() && dropped.owner_lxmf.is_none());
    }

    fn card_at(store: &Store, name: &str, issued_at: u64) {
        store
            .channel_discovered_card(
                &VerifiedCard {
                    channel: &CHANNEL,
                    kind: 0,
                    card_hash: &[issued_at as u8; 32],
                    name,
                    card: name.as_bytes(),
                    owner_lxmf: None,
                    issued_at,
                },
                5,
            )
            .unwrap();
    }

    /// TASK-267 acceptance #1: an older card, verified as well as the newer
    /// one, does not bring back the older name.
    #[test]
    fn an_older_card_does_not_replace_a_newer_one() {
        let store = Store::open_in_memory().unwrap();
        card_at(&store, "new name", 20);
        card_at(&store, "old name", 10);
        let row = &store.channel_discovered_list().unwrap()[0];
        assert_eq!(row.name, "new name");
        assert_eq!(row.card.as_deref(), Some(b"new name".as_slice()));
        card_at(&store, "newer name", 30);
        assert_eq!(
            store.channel_discovered_list().unwrap()[0].name,
            "newer name"
        );
    }

    /// A new pointer clears the card, not the order: the older card still
    /// does not come back after it.
    #[test]
    fn a_cleared_card_keeps_its_order() {
        let store = Store::open_in_memory().unwrap();
        card_at(&store, "new name", 20);
        store
            .channel_discovered_heard(&CHANNEL, 0, &[7; 32], "pointer", 2, 6)
            .unwrap();
        card_at(&store, "old name", 10);
        assert_eq!(store.channel_discovered_list().unwrap()[0].name, "pointer");
    }

    /// A replayed older announce does not move the pointer back.
    #[test]
    fn an_older_announce_does_not_replace_a_newer_pointer() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 0, &[9; 32], "new", 200, 1)
            .unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 0, &[8; 32], "old", 100, 2)
            .unwrap();
        let row = &store.channel_discovered_list().unwrap()[0];
        assert_eq!((row.name.as_str(), row.card_hash), ("new", [9; 32]));
    }

    /// TASK-267 acceptance #2: past the cap the least recently heard goes;
    /// an introduced channel is not counted and stays.
    #[test]
    fn the_list_is_capped_and_keeps_introduced_channels() {
        let store = Store::open_in_memory().unwrap();
        let introduced = [0xEE; ADDRESS_LEN];
        store
            .channel_discovered_introduce(&introduced, 0, &[1; 32], 0)
            .unwrap();
        let cap = DISCOVERED_CAP as usize;
        for i in 0..=cap {
            let mut channel = [0; ADDRESS_LEN];
            channel[..8].copy_from_slice(&(i as u64).to_be_bytes());
            store
                .channel_discovered_heard(&channel, 0, &[2; 32], "n", 1, 10 + i as i64)
                .unwrap();
        }
        let list = store.channel_discovered_list().unwrap();
        assert_eq!(list.len(), cap + 1, "the cap plus the introduced one");
        assert!(list.iter().any(|c| c.channel == introduced));
        assert!(
            !list.iter().any(|c| c.channel == [0; ADDRESS_LEN]),
            "the least recently heard went"
        );
    }

    #[test]
    fn an_introduction_survives_later_announces() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_introduce(&CHANNEL, 0, &[9; 32], 1)
            .unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 0, &[9; 32], "news", 1, 2)
            .unwrap();
        card(&store, &[9; 32]);
        let row = &store.channel_discovered_list().unwrap()[0];
        assert!(row.introduced);
        assert_eq!(row.name, "news");
    }
}
