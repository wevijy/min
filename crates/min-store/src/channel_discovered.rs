// SPDX-License-Identifier: Apache-2.0
//! Channels this node found (`CHANNEL-S4`, TASK-159): heard in an announce,
//! read from a propagation node's catalog, or introduced by a link. The list
//! feeds the discovery screen; whether a channel is a stranger is decided by
//! the UI against its contacts, from `introduced` and `owner_lxmf`.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{Result, Store};

/// Length of a card hash (SHA-256 of the signed card).
pub const CARD_HASH_LEN: usize = 32;

/// One found channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredChannel {
    pub channel: [u8; ADDRESS_LEN],
    /// Channel kind byte of the card format (`0` public, `1` private).
    pub kind: u8,
    pub card_hash: [u8; CARD_HASH_LEN],
    pub name: String,
    /// A person handed the channel over (a link); never cleared by the air.
    pub introduced: bool,
    pub heard_at_ms: i64,
    /// The verified card of `card_hash`, once fetched.
    pub card: Option<Vec<u8>>,
    /// `lxmf.delivery` address of the owner the card binds, if any.
    pub owner_lxmf: Option<[u8; ADDRESS_LEN]>,
}

/// A verified card to record.
pub struct VerifiedCard<'a> {
    pub channel: &'a [u8; ADDRESS_LEN],
    pub kind: u8,
    pub card_hash: &'a [u8; CARD_HASH_LEN],
    pub name: &'a str,
    pub card: &'a [u8],
    pub owner_lxmf: Option<&'a [u8; ADDRESS_LEN]>,
}

impl Store {
    /// Record an announce pointer. A pointer to another card than the stored
    /// one forgets the stored card: it describes an older version.
    pub fn channel_discovered_heard(
        &self,
        channel: &[u8; ADDRESS_LEN],
        kind: u8,
        card_hash: &[u8; CARD_HASH_LEN],
        name: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_discovered (channel, kind, card_hash, name, heard_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(channel) DO UPDATE SET
                 kind = excluded.kind,
                 name = excluded.name,
                 heard_at_ms = excluded.heard_at_ms,
                 card = CASE WHEN card_hash = excluded.card_hash THEN card END,
                 owner_lxmf = CASE WHEN card_hash = excluded.card_hash THEN owner_lxmf END,
                 card_hash = excluded.card_hash",
            params![channel.as_slice(), kind, card_hash.as_slice(), name, now_ms],
        )?;
        Ok(())
    }

    /// Record a verified card (fetched from the host or a catalog).
    pub fn channel_discovered_card(&self, entry: &VerifiedCard<'_>, now_ms: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_discovered
                 (channel, kind, card_hash, name, heard_at_ms, card, owner_lxmf)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(channel) DO UPDATE SET
                 kind = excluded.kind,
                 card_hash = excluded.card_hash,
                 name = excluded.name,
                 heard_at_ms = excluded.heard_at_ms,
                 card = excluded.card,
                 owner_lxmf = excluded.owner_lxmf",
            params![
                entry.channel.as_slice(),
                entry.kind,
                entry.card_hash.as_slice(),
                entry.name,
                now_ms,
                entry.card,
                entry.owner_lxmf.map(|o| o.as_slice())
            ],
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
            // widths; a row of another width is skipped, not a panic.
            let (Ok(channel), Ok(card_hash)) = (channel.try_into(), card_hash.try_into()) else {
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
                },
                5,
            )
            .unwrap();
    }

    #[test]
    fn a_heard_channel_is_listed_without_a_card() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 1, &[9; 32], "news", 7)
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
            .channel_discovered_heard(&CHANNEL, 0, &[9; 32], "news", 8)
            .unwrap();
        let kept = &store.channel_discovered_list().unwrap()[0];
        assert_eq!(kept.card.as_deref(), Some(b"card".as_slice()));
        assert_eq!(kept.owner_lxmf, Some(OWNER));

        store
            .channel_discovered_heard(&CHANNEL, 0, &[8; 32], "news", 9)
            .unwrap();
        let dropped = &store.channel_discovered_list().unwrap()[0];
        assert_eq!(dropped.card_hash, [8; 32]);
        assert!(dropped.card.is_none() && dropped.owner_lxmf.is_none());
    }

    #[test]
    fn an_introduction_survives_later_announces() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_discovered_introduce(&CHANNEL, 0, &[9; 32], 1)
            .unwrap();
        store
            .channel_discovered_heard(&CHANNEL, 0, &[9; 32], "news", 2)
            .unwrap();
        card(&store, &[9; 32]);
        let row = &store.channel_discovered_list().unwrap()[0];
        assert!(row.introduced);
        assert_eq!(row.name, "news");
    }
}
