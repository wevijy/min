// SPDX-License-Identifier: Apache-2.0
//! TASK-836 (CB review item 8): a peer's reaction that came before its
//! message, held until the message comes (`direct_held_reactions`,
//! migration 81).
//!
//! The pair channel and the storage node bring a peer's reaction and its
//! message in any order, and a sync opens what the node holds in the node's
//! order. A reaction is held as an edit is ([`crate::held_edits`]): one per
//! message, the latest by its stamp, under the same bounds
//! ([`crate::held_edits::HELD_EDIT_TTL_MS`] from the message's stamp,
//! [`HELD_EDITS_PER_PEER`] per peer, [`HELD_EDITS_TOTAL`] in all, the same
//! eviction order), as any verified peer can react to stamps that never
//! were.
//!
//! [`Store::inbox_insert_full`] lays a held reaction into the message's
//! row; the ephemeral and retention ticks call
//! [`Store::held_reactions_gc`].

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::held_edits::{held_edit_expiry, HELD_EDITS_PER_PEER, HELD_EDITS_TOTAL};
use crate::{cells, seal_with, Result, Store};

/// A held reaction laid into its message's row: the emoji sealed for the
/// inbox (`None` = removed) and its stamp in milliseconds.
pub(crate) type HeldReaction = (Option<Vec<u8>>, i64);

impl Store {
    /// Hold the peer's reaction `emoji` (`""` removes) to its message
    /// stamped `lxmf_ts`, which is not here yet: one per message, the later
    /// by `stamp_ms`. Then trim the peer's and everyone's held reactions to
    /// their caps. `false` = the stamp is outside the window, not held.
    pub(crate) fn hold_reaction(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
        emoji: &str,
        stamp_ms: i64,
        now_ms: i64,
    ) -> Result<bool> {
        let Some(expires_at_ms) = held_edit_expiry(lxmf_ts, now_ms) else {
            return Ok(false);
        };
        let sealed = (!emoji.is_empty()).then(|| {
            seal_with(
                self.dek.as_deref(),
                cells::DIRECT_HELD_REACTION_EMOJI,
                emoji.as_bytes(),
            )
        });
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO direct_held_reactions \
             (peer, lxmf_ts, emoji, stamp_ms, held_at_ms, expires_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (peer, lxmf_ts) DO UPDATE SET emoji = excluded.emoji, \
             stamp_ms = excluded.stamp_ms \
             WHERE excluded.stamp_ms > stamp_ms",
            params![&peer[..], lxmf_ts, sealed, stamp_ms, now_ms, expires_at_ms],
        )?;
        tx.execute(
            "DELETE FROM direct_held_reactions WHERE peer = ?1 AND lxmf_ts IN ( \
               SELECT lxmf_ts FROM direct_held_reactions WHERE peer = ?1 \
               ORDER BY held_at_ms DESC, lxmf_ts DESC LIMIT -1 OFFSET ?2)",
            params![&peer[..], HELD_EDITS_PER_PEER as i64],
        )?;
        trim_total(&tx)?;
        tx.commit()?;
        Ok(true)
    }

    /// Delete the held reactions whose time ran out, and those over the
    /// total cap. Returns the rows deleted.
    pub fn held_reactions_gc(&self, now_ms: i64) -> Result<usize> {
        let expired = self.conn.execute(
            "DELETE FROM direct_held_reactions WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(expired + trim_total(&self.conn)?)
    }

    /// How many reactions are held now (diagnostics and tests).
    pub fn held_reactions_count(&self) -> Result<usize> {
        let n: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM direct_held_reactions", [], |r| {
                    r.get(0)
                })?;
        Ok(n as usize)
    }

    /// The reaction held for the peer's message stamped `lxmf_ts`, resealed
    /// for its inbox row. The held row stays until the message is stored.
    pub(crate) fn held_reaction_for_inbox(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<HeldReaction>> {
        let row: Option<(Option<Vec<u8>>, i64)> = self
            .conn
            .query_row(
                "SELECT emoji, stamp_ms FROM direct_held_reactions \
                 WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&peer[..], lxmf_ts],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sealed, stamp_ms)) = row else {
            return Ok(None);
        };
        let emoji = match sealed {
            Some(sealed) => {
                let plain = self.open_col(cells::DIRECT_HELD_REACTION_EMOJI, &sealed)?;
                Some(self.seal_col(cells::INBOX_REACTION_THEIRS, &plain)?)
            }
            None => None,
        };
        Ok(Some((emoji, stamp_ms)))
    }
}

impl Store {
    /// TASK-836: the peer's reaction on its message stamped `lxmf_ts`.
    /// `None` = none, or the message is not here. The receive path asks it
    /// of a message it has just stored, where only a held reaction can be.
    pub fn inbox_their_reaction_of(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<String>> {
        let sealed: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT CAST(reaction_theirs_emoji AS BLOB) FROM inbox \
                 WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&peer[..], lxmf_ts],
                |r| r.get(0),
            )
            .optional()?;
        self.open_text(cells::INBOX_REACTION_THEIRS, sealed.flatten())
    }
}

/// Bring the table down to [`HELD_EDITS_TOTAL`] rows, one row at a time
/// from the peer holding the most (as [`crate::held_edits`] does). Returns
/// the rows deleted.
fn trim_total(conn: &rusqlite::Connection) -> Result<usize> {
    let mut deleted = 0;
    loop {
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM direct_held_reactions", [], |r| {
            r.get(0)
        })?;
        if rows <= HELD_EDITS_TOTAL as i64 {
            return Ok(deleted);
        }
        deleted += conn.execute(
            "DELETE FROM direct_held_reactions WHERE (peer, lxmf_ts) = ( \
               SELECT h.peer, h.lxmf_ts FROM direct_held_reactions h \
               JOIN (SELECT peer, COUNT(*) AS n, MIN(held_at_ms) AS first \
                     FROM direct_held_reactions GROUP BY peer) c ON c.peer = h.peer \
               ORDER BY c.n DESC, c.first DESC, c.peer DESC, h.held_at_ms, h.lxmf_ts \
               LIMIT 1)",
            [],
        )?;
    }
}

#[cfg(test)]
mod tests;
