// SPDX-License-Identifier: Apache-2.0
//! TASK-553: the draft of each chat — what the user typed and has not sent.
//!
//! It lives in `messages.db`, so it is under SQLCipher with everything else,
//! and its text and reply are sealed cells, as message bodies are. It goes
//! into a backup with the history it belongs to and is forgotten with its
//! contact ([`Store::forget_contact`]). A draft with no text and no reply is
//! no row: saving an empty one deletes it.

use rusqlite::{params, OptionalExtension};

use crate::{cells, Result, Store, StoreError};

/// Which family of chat a draft belongs to; the stored `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftKind {
    /// A 1:1 chat, by the peer's address.
    Direct,
    /// An MLS group, by its group id.
    Group,
    /// A channel, by its address.
    Channel,
}

impl DraftKind {
    pub(crate) fn code(self) -> i64 {
        match self {
            DraftKind::Direct => 1,
            DraftKind::Group => 2,
            DraftKind::Channel => 3,
        }
    }
}

/// A saved draft: its text and the opaque reply the UI encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// What is typed in the field.
    pub text: String,
    /// The message being answered, in the UI's own encoding; the store never
    /// reads it.
    pub reply: Option<String>,
}

impl Store {
    /// The draft of `chat`, or `None` when there is none.
    pub fn draft_get(&self, kind: DraftKind, chat: &[u8]) -> Result<Option<Draft>> {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT text, reply FROM drafts WHERE kind = ?1 AND chat = ?2",
                params![kind.code(), chat],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((text, reply)) = row else {
            return Ok(None);
        };
        let text = utf8(self.open_col(cells::DRAFT_TEXT, &text)?)?;
        let reply = reply
            .map(|r| self.open_col(cells::DRAFT_REPLY, &r).and_then(utf8))
            .transpose()?;
        Ok(Some(Draft { text, reply }))
    }

    /// Save the draft of `chat`; an empty text with no reply deletes it.
    pub fn draft_set(
        &self,
        kind: DraftKind,
        chat: &[u8],
        draft: &Draft,
        now_ms: i64,
    ) -> Result<()> {
        if draft.text.is_empty() && draft.reply.is_none() {
            return self.draft_clear(kind, chat);
        }
        let text = self.seal_col(cells::DRAFT_TEXT, draft.text.as_bytes())?;
        let reply = draft
            .reply
            .as_deref()
            .map(|r| self.seal_col(cells::DRAFT_REPLY, r.as_bytes()))
            .transpose()?;
        self.conn.execute(
            "INSERT INTO drafts (kind, chat, text, reply, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(kind, chat) DO UPDATE SET
                 text = excluded.text, reply = excluded.reply, updated_at_ms = excluded.updated_at_ms",
            params![kind.code(), chat, text, reply, now_ms],
        )?;
        Ok(())
    }

    /// TASK-572: the text of every draft of `kind` that has some, by chat,
    /// for the chat list's "Draft: …" line. A row that does not open is
    /// skipped, as in any listing.
    pub fn draft_texts(&self, kind: DraftKind) -> Result<Vec<(Vec<u8>, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT chat, text FROM drafts WHERE kind = ?1 ORDER BY chat")?;
        let rows = stmt
            .query_map(params![kind.code()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let texts = self.keep_readable(rows, |(chat, text)| {
            Ok((chat, utf8(self.open_col(cells::DRAFT_TEXT, &text)?)?))
        })?;
        Ok(texts.into_iter().filter(|(_, t)| !t.is_empty()).collect())
    }

    /// Delete the draft of `chat`, if any. Needs no key, but a locked store
    /// refuses it like every write.
    pub fn draft_clear(&self, kind: DraftKind, chat: &[u8]) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.conn.execute(
            "DELETE FROM drafts WHERE kind = ?1 AND chat = ?2",
            params![kind.code(), chat],
        )?;
        Ok(())
    }
}

fn utf8(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes).map_err(|_| StoreError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
    const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];
    const DEK: [u8; 32] = [7; 32];

    fn store() -> Store {
        let mut s = Store::open_in_memory().unwrap();
        s.unlock(DEK);
        s
    }

    fn draft(text: &str, reply: Option<&str>) -> Draft {
        Draft {
            text: text.into(),
            reply: reply.map(Into::into),
        }
    }

    /// TASK-572: the list reads every direct draft with text at once; a
    /// reply alone, a cleared draft and another kind's are not there.
    #[test]
    fn the_texts_of_a_kind_are_listed() {
        let s = store();
        s.draft_set(DraftKind::Direct, &PEER, &draft("half a thought", None), 1)
            .unwrap();
        s.draft_set(DraftKind::Direct, &OTHER, &draft("", Some("r")), 1)
            .unwrap();
        s.draft_set(DraftKind::Group, &[0x33; 8], &draft("group", None), 1)
            .unwrap();
        assert_eq!(
            s.draft_texts(DraftKind::Direct).unwrap(),
            vec![(PEER.to_vec(), "half a thought".to_string())]
        );
        s.draft_set(DraftKind::Direct, &PEER, &draft("", None), 2)
            .unwrap();
        assert!(s.draft_texts(DraftKind::Direct).unwrap().is_empty());
    }

    #[test]
    fn a_draft_round_trips_and_is_replaced() {
        let s = store();
        assert_eq!(s.draft_get(DraftKind::Direct, &PEER).unwrap(), None);
        s.draft_set(DraftKind::Direct, &PEER, &draft("hel", None), 1)
            .unwrap();
        s.draft_set(
            DraftKind::Direct,
            &PEER,
            &draft("hello", Some("{\"q\":\"hi\"}")),
            2,
        )
        .unwrap();
        assert_eq!(
            s.draft_get(DraftKind::Direct, &PEER).unwrap(),
            Some(draft("hello", Some("{\"q\":\"hi\"}")))
        );
    }

    #[test]
    fn kinds_and_chats_are_separate_drafts() {
        let s = store();
        s.draft_set(DraftKind::Direct, &PEER, &draft("to peer", None), 1)
            .unwrap();
        s.draft_set(DraftKind::Group, &PEER, &draft("to group", None), 1)
            .unwrap();
        assert_eq!(s.draft_get(DraftKind::Direct, &OTHER).unwrap(), None);
        assert_eq!(s.draft_get(DraftKind::Channel, &PEER).unwrap(), None);
        assert_eq!(
            s.draft_get(DraftKind::Group, &PEER).unwrap(),
            Some(draft("to group", None))
        );
    }

    #[test]
    fn an_empty_draft_is_no_row() {
        let s = store();
        s.draft_set(DraftKind::Direct, &PEER, &draft("x", None), 1)
            .unwrap();
        s.draft_set(DraftKind::Direct, &PEER, &draft("", None), 2)
            .unwrap();
        let rows: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        // A reply with no text yet is still a draft.
        s.draft_set(DraftKind::Direct, &PEER, &draft("", Some("r")), 3)
            .unwrap();
        assert_eq!(
            s.draft_get(DraftKind::Direct, &PEER).unwrap(),
            Some(draft("", Some("r")))
        );
    }

    /// TASK-697: rewrite the sealed text of `chat`'s direct draft.
    fn edit_text(s: &Store, chat: &[u8], edit: impl FnOnce(&mut Vec<u8>)) {
        let mut text: Vec<u8> = s
            .conn
            .query_row("SELECT text FROM drafts WHERE chat = ?1", [chat], |r| {
                r.get(0)
            })
            .unwrap();
        edit(&mut text);
        s.conn
            .execute(
                "UPDATE drafts SET text = ?1 WHERE chat = ?2",
                rusqlite::params![text, chat],
            )
            .unwrap();
    }

    /// TASK-697: a cell a newer Min sealed is `NewerSeal`, not `Decrypt`; a
    /// list skips its row and counts it apart from damage, and a list with
    /// nothing else to show fails as `NewerSeal`.
    #[test]
    fn a_newer_cell_is_told_apart_from_damage() {
        const VERSION_AT: usize = 4;
        const THIRD: [u8; ADDRESS_LEN] = [0x33; ADDRESS_LEN];
        let s = store();
        for chat in [&PEER, &OTHER, &THIRD] {
            s.draft_set(DraftKind::Direct, chat, &draft("text", None), 1)
                .unwrap();
        }
        edit_text(&s, &PEER, |t| t[VERSION_AT] += 1);
        edit_text(&s, &OTHER, |t| *t.last_mut().unwrap() ^= 0xFF);
        assert!(matches!(
            s.draft_get(DraftKind::Direct, &PEER),
            Err(StoreError::NewerSeal(_))
        ));
        assert!(matches!(
            s.draft_get(DraftKind::Direct, &OTHER),
            Err(StoreError::Decrypt)
        ));
        assert_eq!(
            s.draft_texts(DraftKind::Direct).unwrap(),
            vec![(THIRD.to_vec(), "text".to_string())]
        );
        assert_eq!(
            (s.newer_rows_skipped(), s.unreadable_rows_skipped()),
            (1, 1)
        );
        s.draft_clear(DraftKind::Direct, &OTHER).unwrap();
        s.draft_clear(DraftKind::Direct, &THIRD).unwrap();
        assert!(matches!(
            s.draft_texts(DraftKind::Direct),
            Err(StoreError::NewerSeal(_))
        ));
    }

    #[test]
    fn the_text_is_sealed_on_disk() {
        let s = store();
        s.draft_set(
            DraftKind::Direct,
            &PEER,
            &draft("secret plan", Some("quote")),
            1,
        )
        .unwrap();
        let (text, reply): (Vec<u8>, Vec<u8>) = s
            .conn
            .query_row("SELECT text, reply FROM drafts", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert!(
            !text.windows(6).any(|w| w == b"secret"),
            "the text is stored in the clear"
        );
        assert!(
            !reply.windows(5).any(|w| w == b"quote"),
            "the reply is stored in the clear"
        );
    }

    #[test]
    fn forgetting_a_contact_forgets_its_draft_only() {
        let mut s = store();
        s.draft_set(DraftKind::Direct, &PEER, &draft("a", None), 1)
            .unwrap();
        s.draft_set(DraftKind::Direct, &OTHER, &draft("b", None), 1)
            .unwrap();
        s.draft_set(DraftKind::Group, &PEER, &draft("c", None), 1)
            .unwrap();
        s.forget_contact(&PEER).unwrap();
        assert_eq!(s.draft_get(DraftKind::Direct, &PEER).unwrap(), None);
        assert_eq!(
            s.draft_get(DraftKind::Direct, &OTHER).unwrap(),
            Some(draft("b", None))
        );
        assert_eq!(
            s.draft_get(DraftKind::Group, &PEER).unwrap(),
            Some(draft("c", None))
        );
    }
}
