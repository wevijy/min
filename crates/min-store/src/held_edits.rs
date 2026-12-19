// SPDX-License-Identifier: Apache-2.0
//! TASK-436: a peer's edit that came before its message, held until the
//! message comes (`direct_held_edits`, migration 59).
//!
//! Any verified peer can send edits of stamps that never were, so what is
//! held is bounded in time and in count:
//!   - an edit lives [`HELD_EDIT_TTL_MS`] from its message's stamp (or from
//!     now, when the stamp is later), no longer than a storage node keeps the
//!     message; an edit of a stamp already outside that window is not held;
//!   - [`HELD_EDITS_PER_PEER`] per peer: the peer's row held longest ago
//!     goes first;
//!   - [`HELD_EDITS_TOTAL`] in all: a row goes from the peer holding the
//!     most, so many identities of one row each cannot push out a contact's
//!     row. Among peers holding equally many, the one that began holding last
//!     loses its oldest row: who held first keeps.
//!
//! `held_at_ms` is when the message's first edit was held; a later edit of
//! it replaces the text (LWW by stamp) but not that time, so resending an
//! edit does not move a row away from eviction.
//!
//! The ephemeral and retention ticks call [`Store::held_edits_gc`]. An edit
//! carries no timer of its own; once its message comes it lives in the
//! message's row and goes with it.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{cells, seal_with, Result, Store};

/// How long an edit waits for its message, counted from the message's
/// stamp: 30 days, the lifetime of a message on a storage node
/// (`min_node::propagation::PROP_TTL_MS`, which asserts the bound).
pub const HELD_EDIT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Held edits one peer may have at once.
pub const HELD_EDITS_PER_PEER: usize = 64;

/// Held edits of all peers together.
pub const HELD_EDITS_TOTAL: usize = 1024;

/// When an edit of the message stamped `lxmf_ts` (Unix seconds) stops being
/// held; `None` = already outside the window, not to be held.
pub(crate) fn held_edit_expiry(lxmf_ts: f64, now_ms: i64) -> Option<i64> {
    // `as` saturates, and a NaN stamp is 0: outside the window.
    let stamp_ms = (lxmf_ts * 1000.0) as i64;
    let expires = stamp_ms.min(now_ms).saturating_add(HELD_EDIT_TTL_MS);
    (expires > now_ms).then_some(expires)
}

impl Store {
    /// Hold the peer's edit of its message stamped `lxmf_ts`, which is not
    /// here yet: one per message, the later by `edit_ts`. Then trim the
    /// peer's and everyone's held edits to their caps.
    pub(crate) fn hold_edit(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
        edit_ts: f64,
        new_content: &[u8],
        now_ms: i64,
    ) -> Result<()> {
        let Some(expires_at_ms) = held_edit_expiry(lxmf_ts, now_ms) else {
            return Ok(());
        };
        let sealed = seal_with(
            self.dek.as_deref(),
            cells::DIRECT_HELD_EDIT_CONTENT,
            new_content,
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO direct_held_edits \
             (peer, lxmf_ts, edit_ts, edit_content, held_at_ms, expires_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (peer, lxmf_ts) DO UPDATE SET edit_ts = excluded.edit_ts, \
             edit_content = excluded.edit_content \
             WHERE excluded.edit_ts > edit_ts",
            params![&peer[..], lxmf_ts, edit_ts, sealed, now_ms, expires_at_ms],
        )?;
        tx.execute(
            "DELETE FROM direct_held_edits WHERE peer = ?1 AND lxmf_ts IN ( \
               SELECT lxmf_ts FROM direct_held_edits WHERE peer = ?1 \
               ORDER BY held_at_ms DESC, lxmf_ts DESC LIMIT -1 OFFSET ?2)",
            params![&peer[..], HELD_EDITS_PER_PEER as i64],
        )?;
        trim_total(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete the held edits whose time ran out, and those over the total
    /// cap. Returns the rows deleted.
    pub fn held_edits_gc(&self, now_ms: i64) -> Result<usize> {
        let expired = self.conn.execute(
            "DELETE FROM direct_held_edits WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(expired + trim_total(&self.conn)?)
    }

    /// How many edits are held now (diagnostics and tests).
    pub fn held_edits_count(&self) -> Result<usize> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM direct_held_edits", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// The edit held for the peer's message stamped `lxmf_ts`, resealed for
    /// its inbox row: `(edit_content, edit_ts)`. The held row stays until
    /// the message is stored.
    pub(crate) fn held_edit_for_inbox(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<(Vec<u8>, f64)>> {
        let row: Option<(Vec<u8>, f64)> = self
            .conn
            .query_row(
                "SELECT edit_content, edit_ts FROM direct_held_edits \
                 WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&peer[..], lxmf_ts],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sealed, edit_ts)) = row else {
            return Ok(None);
        };
        let plain = self.open_col(cells::DIRECT_HELD_EDIT_CONTENT, &sealed)?;
        Ok(Some((
            self.seal_col(cells::INBOX_EDIT_CONTENT, &plain)?,
            edit_ts,
        )))
    }
}

/// Bring the table down to [`HELD_EDITS_TOTAL`] rows, one row at a time
/// from the peer holding the most (module doc). Returns the rows deleted.
fn trim_total(conn: &rusqlite::Connection) -> Result<usize> {
    let mut deleted = 0;
    loop {
        let rows: i64 =
            conn.query_row("SELECT COUNT(*) FROM direct_held_edits", [], |r| r.get(0))?;
        if rows <= HELD_EDITS_TOTAL as i64 {
            return Ok(deleted);
        }
        deleted += conn.execute(
            "DELETE FROM direct_held_edits WHERE (peer, lxmf_ts) = ( \
               SELECT h.peer, h.lxmf_ts FROM direct_held_edits h \
               JOIN (SELECT peer, COUNT(*) AS n, MIN(held_at_ms) AS first \
                     FROM direct_held_edits GROUP BY peer) c ON c.peer = h.peer \
               ORDER BY c.n DESC, c.first DESC, c.peer DESC, h.held_at_ms, h.lxmf_ts \
               LIMIT 1)",
            [],
        )?;
    }
}

#[cfg(test)]
mod tests;
