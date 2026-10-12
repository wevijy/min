// SPDX-License-Identifier: Apache-2.0
//! Channels a node hosts or joined: the node writes each
//! change through and reads them all back when it starts.
//!
//! The channel key and the content keys rest here, so these rows are sealed
//! only in a database opened with a DEK.

use min_identity::ADDRESS_LEN;
use zeroize::Zeroizing;

use crate::{Result, Store};

/// Length of a channel's private identity.
pub const CHANNEL_KEY_LEN: usize = 64;

/// A hosted channel as stored.
pub struct HostedRow {
    /// Address of the channel; one row per channel.
    pub channel: [u8; ADDRESS_LEN],
    /// The channel's private identity bytes.
    pub key: Zeroizing<[u8; CHANNEL_KEY_LEN]>,
    /// The channel's current signed card, as last saved.
    pub card: Vec<u8>,
    /// `min-node`'s snapshot of counters and members.
    pub state: Zeroizing<Vec<u8>>,
    /// Posts in publish order.
    pub posts: Vec<Vec<u8>>,
}

/// A joined private channel as stored.
pub struct JoinedRow {
    /// Address of the joined channel; one row per channel.
    pub channel: [u8; ADDRESS_LEN],
    /// Content keys, newest first, concatenated.
    pub keys: Zeroizing<Vec<u8>>,
}

impl Store {
    /// Record a hosted channel, or replace its key, card and state.
    pub fn channel_hosted_save(
        &self,
        channel: &[u8; ADDRESS_LEN],
        key: &[u8; CHANNEL_KEY_LEN],
        card: &[u8],
        state: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_hosted (channel, key, card, state) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(channel) DO UPDATE SET
                 key = excluded.key, card = excluded.card, state = excluded.state",
            rusqlite::params![channel.as_slice(), key.as_slice(), card, state],
        )?;
        Ok(())
    }

    /// Replace the state of a hosted channel; a channel not stored is left
    /// alone.
    pub fn channel_hosted_set_state(
        &self,
        channel: &[u8; ADDRESS_LEN],
        state: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE channel_hosted SET state = ?2 WHERE channel = ?1",
            rusqlite::params![channel.as_slice(), state],
        )?;
        Ok(())
    }

    /// Add a post of a hosted channel with its new state, keeping the newest
    /// `keep` posts.
    pub fn channel_hosted_add_post(
        &self,
        channel: &[u8; ADDRESS_LEN],
        post: &[u8],
        state: &[u8],
        keep: usize,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO channel_hosted_posts (channel, post) VALUES (?1, ?2)",
            rusqlite::params![channel.as_slice(), post],
        )?;
        tx.execute(
            "DELETE FROM channel_hosted_posts WHERE channel = ?1 AND id NOT IN (
                 SELECT id FROM channel_hosted_posts WHERE channel = ?1
                 ORDER BY id DESC LIMIT ?2
             )",
            rusqlite::params![channel.as_slice(), keep as i64],
        )?;
        tx.execute(
            "UPDATE channel_hosted SET state = ?2 WHERE channel = ?1",
            rusqlite::params![channel.as_slice(), state],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Every hosted channel with its posts. A row whose key is not
    /// [`CHANNEL_KEY_LEN`] bytes is skipped.
    pub fn channel_hosted_list(&self) -> Result<Vec<HostedRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT channel, key, card, state FROM channel_hosted ORDER BY channel")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                Zeroizing::new(r.get::<_, Vec<u8>>(1)?),
                r.get::<_, Vec<u8>>(2)?,
                Zeroizing::new(r.get::<_, Vec<u8>>(3)?),
            ))
        })?;
        let mut posts = self
            .conn
            .prepare("SELECT post FROM channel_hosted_posts WHERE channel = ?1 ORDER BY id")?;
        let mut out = Vec::new();
        for row in rows {
            let (channel, key, card, state) = row?;
            let (Ok(channel), Ok(key)) = (
                <[u8; ADDRESS_LEN]>::try_from(channel.as_slice()),
                <[u8; CHANNEL_KEY_LEN]>::try_from(key.as_slice()),
            ) else {
                // TASK-303 STORE2-10: skipped as before, but counted.
                self.note_unreadable(1);
                continue;
            };
            let channel_posts = posts
                .query_map([channel.as_slice()], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<_>>()?;
            out.push(HostedRow {
                channel,
                key: Zeroizing::new(key),
                card,
                state,
                posts: channel_posts,
            });
        }
        Ok(out)
    }

    /// Record the content keys of a joined private channel.
    pub fn channel_joined_save(&self, channel: &[u8; ADDRESS_LEN], keys: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO channel_joined (channel, keys) VALUES (?1, ?2)
             ON CONFLICT(channel) DO UPDATE SET keys = excluded.keys",
            rusqlite::params![channel.as_slice(), keys],
        )?;
        Ok(())
    }

    /// Every joined private channel.
    pub fn channel_joined_list(&self) -> Result<Vec<JoinedRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT channel, keys FROM channel_joined ORDER BY channel")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                Zeroizing::new(r.get::<_, Vec<u8>>(1)?),
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (channel, keys) = row?;
            match <[u8; ADDRESS_LEN]>::try_from(channel.as_slice()) {
                Ok(channel) => out.push(JoinedRow { channel, keys }),
                // TASK-303 STORE2-10: skipped as before, but counted.
                Err(_) => self.note_unreadable(1),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: [u8; ADDRESS_LEN] = [1; ADDRESS_LEN];
    const KEY: [u8; CHANNEL_KEY_LEN] = [9; CHANNEL_KEY_LEN];

    /// TASK-303 STORE2-10: hosted and joined rows of the wrong width are
    /// skipped and counted, not skipped in silence.
    #[test]
    fn rows_of_the_wrong_width_are_counted() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_hosted_save(&CHANNEL, &KEY, b"card", b"s0")
            .unwrap();
        store.channel_joined_save(&CHANNEL, b"keys").unwrap();
        store
            .conn
            .execute_batch(
                "UPDATE channel_hosted SET key = x'00'; UPDATE channel_joined SET channel = x'00';",
            )
            .unwrap();
        assert!(store.channel_hosted_list().unwrap().is_empty());
        assert!(store.channel_joined_list().unwrap().is_empty());
        assert_eq!(store.unreadable_rows_skipped(), 2);
    }

    #[test]
    fn a_hosted_channel_keeps_only_its_newest_posts() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_hosted_save(&CHANNEL, &KEY, b"card", b"s0")
            .unwrap();
        for n in 1..=4u8 {
            store
                .channel_hosted_add_post(&CHANNEL, &[n], &[b's', n], 3)
                .unwrap();
        }
        let rows = store.channel_hosted_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].channel, CHANNEL);
        assert_eq!(*rows[0].key, KEY);
        assert_eq!(rows[0].card, b"card");
        assert_eq!(rows[0].state.as_slice(), [b's', 4]);
        assert_eq!(rows[0].posts, [vec![2], vec![3], vec![4]]);
    }

    #[test]
    fn a_new_card_keeps_the_posts() {
        let store = Store::open_in_memory().unwrap();
        store
            .channel_hosted_save(&CHANNEL, &KEY, b"card", b"s")
            .unwrap();
        store
            .channel_hosted_add_post(&CHANNEL, b"post", b"s", 10)
            .unwrap();
        store
            .channel_hosted_save(&CHANNEL, &KEY, b"card2", b"s2")
            .unwrap();
        store.channel_hosted_set_state(&CHANNEL, b"s3").unwrap();
        let rows = store.channel_hosted_list().unwrap();
        assert_eq!(rows[0].card, b"card2");
        assert_eq!(rows[0].state.as_slice(), b"s3");
        assert_eq!(rows[0].posts, [b"post".to_vec()]);
    }

    #[test]
    fn joined_keys_are_replaced() {
        let store = Store::open_in_memory().unwrap();
        store.channel_joined_save(&CHANNEL, b"old").unwrap();
        store.channel_joined_save(&CHANNEL, b"new").unwrap();
        let rows = store.channel_joined_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].keys.as_slice(), b"new");
    }
}
