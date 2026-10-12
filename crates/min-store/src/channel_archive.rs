// SPDX-License-Identifier: Apache-2.0
//! Channel archive of a propagation node (`CHANNEL-S3`): posts kept
//! after serving, under a byte quota per channel and a TTL, plus the newest
//! card of every archived channel (the catalog).
//!
//! The node stores bytes whose signatures it has checked; it holds no key that
//! opens them, so nothing here is sealed at rest.

use min_identity::ADDRESS_LEN;
use rusqlite::OptionalExtension;

use crate::{Result, Store};

/// What [`Store::channel_archive_put`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchivePut {
    /// The post was new (not a repeat of `(channel, publisher, seq)`).
    pub inserted: bool,
    /// Posts of the channel the quota pushed out, the new one included.
    pub evicted: usize,
    /// The post is in the archive after the call.
    pub kept: bool,
    /// The archive is full: a new channel past [`ArchiveLimits::max_channels`],
    /// or growth past [`ArchiveLimits::total_bytes`]. Nothing was written.
    pub full: bool,
}

/// The caps of the archive; `0` turns a cap off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Bytes of posts per channel; the channel's oldest posts go first.
    pub per_channel_bytes: i64,
    /// Channels in the archive; a channel past it is refused.
    pub max_channels: i64,
    /// Bytes of posts of the whole archive; a post that would grow it past
    /// this is refused, and no other channel loses anything for it.
    pub total_bytes: i64,
}

/// One post to archive, with the card it was checked against.
pub struct ArchivedPost<'a> {
    /// Address of the channel the post belongs to.
    pub channel: &'a [u8; ADDRESS_LEN],
    /// The channel card's signed bytes, stored as the channel's catalog entry.
    pub card: &'a [u8],
    /// The card's `issued_at`, unix seconds: a stored card is replaced only by
    /// one issued at the same moment or later.
    pub card_issued_at: u64,
    /// Identity hash of the post's publisher.
    pub publisher: &'a [u8; ADDRESS_LEN],
    /// The publisher's post counter in this channel; with `channel` and
    /// `publisher` it makes the dedup key.
    pub seq: u64,
    /// The signed post bytes, kept as received.
    pub post: &'a [u8],
}

impl Store {
    /// Archive a post under `limits`: the oldest posts of the channel go
    /// first, and a full archive refuses rather than evicts another channel.
    /// The card replaces the stored one unless that one was issued later.
    pub fn channel_archive_put(
        &self,
        entry: &ArchivedPost<'_>,
        now_ms: i64,
        limits: ArchiveLimits,
    ) -> Result<ArchivePut> {
        const FULL: ArchivePut = ArchivePut {
            inserted: false,
            evicted: 0,
            kept: false,
            full: true,
        };
        // Dropped without a commit on every early return: nothing is written.
        let tx = self.conn.unchecked_transaction()?;
        if limits.max_channels > 0 {
            let (known, channels): (bool, i64) = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_archive_cards WHERE channel = ?1),
                        (SELECT COUNT(*) FROM channel_archive_cards)",
                [entry.channel.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if !known && channels >= limits.max_channels {
                return Ok(FULL);
            }
        }
        tx.execute(
            "INSERT INTO channel_archive_cards (channel, card, issued_at, stored_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(channel) DO UPDATE SET
                 card = excluded.card,
                 issued_at = excluded.issued_at,
                 stored_at_ms = excluded.stored_at_ms
             WHERE excluded.issued_at >= channel_archive_cards.issued_at",
            rusqlite::params![
                entry.channel.as_slice(),
                entry.card,
                entry.card_issued_at as i64,
                now_ms
            ],
        )?;
        let inserted = tx.execute(
            "INSERT INTO channel_archive_posts (channel, publisher, seq, post, stored_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(channel, publisher, seq) DO NOTHING",
            rusqlite::params![
                entry.channel.as_slice(),
                entry.publisher.as_slice(),
                entry.seq as i64,
                entry.post,
                now_ms
            ],
        )? == 1;
        let evicted = if limits.per_channel_bytes > 0 {
            // Newest first, a running total: whatever pushes it past the
            // quota, and everything older, goes.
            tx.execute(
                "DELETE FROM channel_archive_posts WHERE id IN (
                     SELECT id FROM (
                         SELECT id, SUM(length(post)) OVER (ORDER BY id DESC) AS kept_bytes
                         FROM channel_archive_posts WHERE channel = ?1
                     ) WHERE kept_bytes > ?2
                 )",
                rusqlite::params![entry.channel.as_slice(), limits.per_channel_bytes],
            )?
        } else {
            0
        };
        let kept = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM channel_archive_posts
                 WHERE channel = ?1 AND publisher = ?2 AND seq = ?3)",
            rusqlite::params![
                entry.channel.as_slice(),
                entry.publisher.as_slice(),
                entry.seq as i64
            ],
            |r| r.get::<_, i64>(0),
        )? == 1;
        if limits.total_bytes > 0 && inserted {
            let total: i64 = tx.query_row(
                "SELECT COALESCE(SUM(length(post)), 0) FROM channel_archive_posts",
                [],
                |r| r.get(0),
            )?;
            if total > limits.total_bytes {
                return Ok(FULL);
            }
        }
        tx.commit()?;
        Ok(ArchivePut {
            inserted,
            evicted,
            kept,
            full: false,
        })
    }

    /// Archived posts of a channel in arrival order.
    pub fn channel_archive_posts(&self, channel: &[u8; ADDRESS_LEN]) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT post FROM channel_archive_posts WHERE channel = ?1 ORDER BY id")?;
        let rows = stmt.query_map([channel.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest archived card of a channel.
    pub fn channel_archive_card(&self, channel: &[u8; ADDRESS_LEN]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT card FROM channel_archive_cards WHERE channel = ?1",
                [channel.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Every archived card, the most recently stored first, capped at `limit`
    /// (the catalog a reader asks for).
    pub fn channel_archive_cards(&self, limit: usize) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT card FROM channel_archive_cards ORDER BY stored_at_ms DESC, channel LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Drop posts and cards stored before `now_ms - ttl_ms`. Returns the
    /// number of posts removed.
    pub fn channel_archive_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let posts = self.conn.execute(
            "DELETE FROM channel_archive_posts WHERE stored_at_ms < ?1",
            [cutoff],
        )?;
        self.conn.execute(
            "DELETE FROM channel_archive_cards WHERE stored_at_ms < ?1",
            [cutoff],
        )?;
        Ok(posts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: [u8; ADDRESS_LEN] = [1; ADDRESS_LEN];
    const PUBLISHER: [u8; ADDRESS_LEN] = [2; ADDRESS_LEN];

    fn quota(per_channel_bytes: i64) -> ArchiveLimits {
        ArchiveLimits {
            per_channel_bytes,
            ..ArchiveLimits::default()
        }
    }

    fn put(store: &Store, seq: u64, post: &[u8], now_ms: i64, quota_bytes: i64) -> ArchivePut {
        store
            .channel_archive_put(
                &ArchivedPost {
                    channel: &CHANNEL,
                    card: b"card",
                    card_issued_at: 1,
                    publisher: &PUBLISHER,
                    seq,
                    post,
                },
                now_ms,
                quota(quota_bytes),
            )
            .unwrap()
    }

    #[test]
    fn a_served_post_stays_and_a_repeat_is_not_inserted() {
        let store = Store::open_in_memory().unwrap();
        assert!(put(&store, 1, b"one", 0, 0).inserted);
        assert_eq!(store.channel_archive_posts(&CHANNEL).unwrap(), [b"one"]);
        assert_eq!(store.channel_archive_posts(&CHANNEL).unwrap(), [b"one"]);
        let again = put(&store, 1, b"one", 1, 0);
        assert!(!again.inserted && again.kept);
    }

    #[test]
    fn the_quota_pushes_out_the_oldest_post() {
        let store = Store::open_in_memory().unwrap();
        put(&store, 1, b"aaaa", 0, 8);
        put(&store, 2, b"bbbb", 0, 8);
        assert_eq!(store.channel_archive_posts(&CHANNEL).unwrap().len(), 2);
        let third = put(&store, 3, b"c", 0, 8);
        assert_eq!(third.evicted, 1);
        assert!(third.kept);
        assert_eq!(
            store.channel_archive_posts(&CHANNEL).unwrap(),
            [b"bbbb".to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn a_post_above_the_quota_is_not_kept() {
        let store = Store::open_in_memory().unwrap();
        let big = put(&store, 1, b"too big", 0, 4);
        assert!(big.inserted && !big.kept);
        assert!(store.channel_archive_posts(&CHANNEL).unwrap().is_empty());
    }

    #[test]
    fn an_older_card_does_not_replace_a_newer_one() {
        let store = Store::open_in_memory().unwrap();
        let entry = |card: &'static [u8], issued_at| ArchivedPost {
            channel: &CHANNEL,
            card,
            card_issued_at: issued_at,
            publisher: &PUBLISHER,
            seq: issued_at,
            post: b"p",
        };
        store
            .channel_archive_put(&entry(b"new", 5), 0, quota(0))
            .unwrap();
        store
            .channel_archive_put(&entry(b"old", 4), 0, quota(0))
            .unwrap();
        assert_eq!(
            store.channel_archive_card(&CHANNEL).unwrap().as_deref(),
            Some(b"new".as_slice())
        );
    }

    #[test]
    fn the_catalog_lists_every_channel_once_under_the_limit() {
        let store = Store::open_in_memory().unwrap();
        put(&store, 1, b"a", 0, 0);
        put(&store, 2, b"b", 1, 0);
        let other = [3; ADDRESS_LEN];
        store
            .channel_archive_put(
                &ArchivedPost {
                    channel: &other,
                    card: b"other",
                    card_issued_at: 1,
                    publisher: &PUBLISHER,
                    seq: 1,
                    post: b"c",
                },
                2,
                quota(0),
            )
            .unwrap();
        assert_eq!(
            store.channel_archive_cards(16).unwrap(),
            [b"other".to_vec(), b"card".to_vec()]
        );
        assert_eq!(store.channel_archive_cards(1).unwrap().len(), 1);
    }

    fn put_to(
        store: &Store,
        channel: u8,
        seq: u64,
        post: &[u8],
        limits: ArchiveLimits,
    ) -> ArchivePut {
        store
            .channel_archive_put(
                &ArchivedPost {
                    channel: &[channel; ADDRESS_LEN],
                    card: b"card",
                    card_issued_at: 1,
                    publisher: &PUBLISHER,
                    seq,
                    post,
                },
                0,
                limits,
            )
            .unwrap()
    }

    /// TASK-265: past the channel cap a new channel is refused and leaves no
    /// card; the archived channels keep posting.
    #[test]
    fn a_new_channel_past_the_channel_cap_is_refused() {
        let store = Store::open_in_memory().unwrap();
        let limits = ArchiveLimits {
            max_channels: 2,
            ..ArchiveLimits::default()
        };
        assert!(put_to(&store, 10, 1, b"a", limits).kept);
        assert!(put_to(&store, 11, 1, b"b", limits).kept);
        let third = put_to(&store, 12, 1, b"c", limits);
        assert!(third.full && !third.kept);
        assert_eq!(
            store.channel_archive_card(&[12; ADDRESS_LEN]).unwrap(),
            None
        );
        assert!(put_to(&store, 10, 2, b"a2", limits).kept);
        assert_eq!(store.channel_archive_cards(16).unwrap().len(), 2);
    }

    /// TASK-265: a post that would grow the archive past the total cap is
    /// refused whole, and no other channel's post goes for it.
    #[test]
    fn growth_past_the_total_cap_is_refused() {
        let store = Store::open_in_memory().unwrap();
        let limits = ArchiveLimits {
            total_bytes: 8,
            ..ArchiveLimits::default()
        };
        assert!(put_to(&store, 10, 1, b"aaaa", limits).kept);
        assert!(put_to(&store, 11, 1, b"bbbb", limits).kept);
        let over = put_to(&store, 12, 1, b"c", limits);
        assert!(over.full && !over.kept);
        assert_eq!(
            store.channel_archive_card(&[12; ADDRESS_LEN]).unwrap(),
            None
        );
        assert_eq!(
            store.channel_archive_posts(&[10; ADDRESS_LEN]).unwrap(),
            [b"aaaa"]
        );
        assert_eq!(
            store.channel_archive_posts(&[11; ADDRESS_LEN]).unwrap(),
            [b"bbbb"]
        );
        // A channel at its own quota replaces its posts without growing the total.
        let both = ArchiveLimits {
            per_channel_bytes: 4,
            ..limits
        };
        assert!(put_to(&store, 10, 2, b"AAAA", both).kept);
        assert_eq!(
            store.channel_archive_posts(&[10; ADDRESS_LEN]).unwrap(),
            [b"AAAA"]
        );
    }

    #[test]
    fn gc_drops_what_outlived_the_ttl() {
        let store = Store::open_in_memory().unwrap();
        put(&store, 1, b"old", 0, 0);
        put(&store, 2, b"new", 900, 0);
        assert_eq!(store.channel_archive_gc(1_000, 500).unwrap(), 1);
        assert_eq!(store.channel_archive_posts(&CHANNEL).unwrap(), [b"new"]);
    }
}
