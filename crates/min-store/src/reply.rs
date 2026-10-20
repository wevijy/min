// SPDX-License-Identifier: Apache-2.0
//! TASK-433: a reply names the message it answers, and its quote is read
//! from this device's copy of that message.
//!
//! The reference is the key the wire names a message by in a 1:1 chat:
//! whose message it is and its LXMF timestamp (`0058_reply_reference.sql`).
//! The text the sender of a reply quoted is not what this device shows: a
//! message erased here leaves nothing to quote, so a reply that arrives
//! after the erasure brings no deleted text back, and a sender cannot quote
//! words the peer never wrote. A reply in the old format, with a snippet
//! and no reference, keeps its snippet as before.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{cells, Result, Store};

/// The message a reply answers, as this device keys it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReplyTo {
    /// The target's LXMF timestamp.
    pub lxmf_ts: f64,
    /// The target is ours (`outbox`); otherwise the peer's (`inbox`).
    pub mine: bool,
}

impl ReplyTo {
    /// Read the pair of reference columns; `None` unless both are set.
    pub(crate) fn from_columns(ts: Option<f64>, mine: Option<bool>) -> Option<Self> {
        Some(Self {
            lxmf_ts: ts?,
            mine: mine?,
        })
    }
}

impl Store {
    /// The quote of a reply to `target` in the chat with `peer`, from this
    /// device's copy of the target: its edited text if it was edited, else
    /// its text, else the name of its file; empty for a target with neither.
    /// `None` when the store holds no such message: it never arrived, or it
    /// was erased.
    pub fn reply_target_text(
        &self,
        peer: [u8; ADDRESS_LEN],
        target: ReplyTo,
    ) -> Result<Option<String>> {
        let (table, peer_col, content_cell, edit_cell, name_cell) = if target.mine {
            (
                "outbox",
                "dest_hash",
                cells::OUTBOX_CONTENT,
                cells::OUTBOX_EDIT_CONTENT,
                cells::OUTBOX_FILE_NAME,
            )
        } else {
            (
                "inbox",
                "from_hash",
                cells::INBOX_CONTENT,
                cells::INBOX_EDIT_CONTENT,
                cells::INBOX_FILE_NAME,
            )
        };
        type Sealed = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<Sealed> = self
            .conn
            .query_row(
                &format!(
                    "SELECT content, edit_content, file_name FROM {table} \
                     WHERE {peer_col} = ?1 AND lxmf_timestamp_f64 = ?2 AND content IS NOT NULL \
                     LIMIT 1"
                ),
                params![&peer[..], target.lxmf_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((content, edit, name)) = row else {
            return Ok(None);
        };
        for (cell, stored) in [
            (edit_cell, edit),
            (content_cell, content),
            (name_cell, name),
        ] {
            let Some(stored) = stored else { continue };
            let text = String::from_utf8_lossy(&self.open_col(cell, &stored)?).into_owned();
            if !text.is_empty() {
                return Ok(Some(text));
            }
        }
        Ok(Some(String::new()))
    }
}

#[cfg(test)]
mod tests;
