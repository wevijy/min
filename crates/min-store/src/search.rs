// SPDX-License-Identifier: Apache-2.0
//! MSGR-SEARCH: local full-text search over decrypted message bodies
//! (decode-on-query over the Tier-2 sealed inbox/outbox).
//!
//! The search works on top of the existing `inbox_list_lite`/`outbox_list_lite`:
//! they decrypt content/title (but do NOT load blob attachments into RAM), and we
//! filter by substring. No new crypto primitives or SQL: the decrypt path is reused.
//! On a locked Store (`SEC-9`) the list functions return
//! `Err(Locked)` ⇒ the search is rejected honestly too (no plaintext results).

use crate::{Result, Store};
use min_identity::ADDRESS_LEN;

/// One search match: enough to navigate to the chat and show a preview.
#[derive(Debug, Clone)]
pub struct SearchHit {
    /// `from_hash` (incoming) / `dest_hash` (outgoing): the chat key (raw
    /// `ADDRESS_LEN` bytes; hex encoding is done by the FFI layer, as in `history()`).
    pub peer_hash: [u8; ADDRESS_LEN],
    /// `false` = incoming (inbox), `true` = outgoing (outbox).
    pub mine: bool,
    /// Decrypted text of the matched message (for the preview). For an
    /// edited message, the current (edit) version.
    pub text: Vec<u8>,
    /// `received_at_ms` / `created_at_ms`: for sorting and display.
    pub timestamp_ms: i64,
    /// Identifier of the row in the chat (`MSGR-READ/REACT`), for jumping to a
    /// specific message. `None` for legacy rows without a wire ts.
    pub lxmf_timestamp_f64: Option<f64>,
}

/// How many rows of each table (inbox/outbox) to scan. A user's full history
/// is in the thousands; the cap protects against degradation on a huge DB.
/// It is large enough to cover the real volume.
///
/// The cap cuts the tables in OPPOSITE directions, measured (unit 13, a probe with
/// a cap of 1): `inbox_list_lite` returns the newest (`ORDER BY received_at_ms
/// DESC`), `outbox_list_lite` the oldest (`created_at_ms ASC`). So beyond the cap, old
/// incoming messages are invisible, but FRESH outgoing ones are not. The cap is shared by
/// all chats, so a search within one chat inherits it too. The separate backlog item
/// `HISTORY-OUTBOX-CAP-KEEPS-OLDEST` covers the same asymmetry in `history()`, where a cap
/// of 500 is reachable by an ordinary user.
const SCAN_CAP: usize = 5_000;

impl Store {
    /// MSGR-SEARCH: substring (case-insensitive) search over the bodies of incoming and
    /// outgoing messages of ALL chats. Returns matches sorted by time (freshest first), at most
    /// `limit`. Deleted messages (`deleted_at_ms`) are excluded: their content must not
    /// surface in search.
    ///
    /// `query` is normalised by trim+lowercase; an empty query → empty result.
    /// Decode-on-query: bodies are decrypted with the Tier-2 DEK at search time
    /// (reuses `*_list_lite`; blob attachments are not loaded into RAM). On a
    /// locked Store it returns `Err(Locked)` (anti-downgrade, SEC-9).
    pub fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        self.search_impl(None, query, limit)
    }

    /// Unit 13: the same, but over ONE chat. The narrowing must live here, not in the
    /// caller: `limit` cuts the results AFTER sorting by time, so filtering outside loses
    /// the wanted chat's matches as soon as fresh matches in neighbouring chats fill the
    /// whole `limit` (measured:
    /// `arm_before_narrowing_outside_loses_the_chat`).
    pub fn search_messages_in_chat(
        &self,
        peer: [u8; ADDRESS_LEN],
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        self.search_impl(Some(peer), query, limit)
    }

    /// `peer = None` means all chats, `Some(p)` only chat `p`. The only
    /// difference between the two public paths; the chat filter runs BEFORE `truncate`.
    fn search_impl(
        &self,
        peer: Option<[u8; ADDRESS_LEN]>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }

        let mut hits: Vec<SearchHit> = Vec::new();

        // Incoming. An edit overrides the original (we look for the current text).
        for e in self.inbox_list_lite(SCAN_CAP)? {
            if e.deleted_at_ms.is_some() {
                continue;
            }
            if peer.is_some_and(|p| p != e.from_hash) {
                continue;
            }
            let body = e.edit_content.as_ref().unwrap_or(&e.content);
            if matches(body, e.title.as_deref(), &needle) {
                hits.push(SearchHit {
                    peer_hash: e.from_hash,
                    mine: false,
                    text: body.clone(),
                    timestamp_ms: e.received_at_ms,
                    lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                });
            }
        }

        // Outgoing. content=None ⇒ legacy <v3 (text cannot be restored): skip.
        for e in self.outbox_list_lite(SCAN_CAP)? {
            if e.deleted_at_ms.is_some() {
                continue;
            }
            if peer.is_some_and(|p| p != e.dest_hash) {
                continue;
            }
            let body = match e.edit_content.as_ref().or(e.content.as_ref()) {
                Some(b) => b,
                None => continue,
            };
            if matches(body, e.title.as_deref(), &needle) {
                hits.push(SearchHit {
                    peer_hash: e.dest_hash,
                    mine: true,
                    text: body.clone(),
                    timestamp_ms: e.created_at_ms,
                    lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                });
            }
        }

        hits.sort_by_key(|h| std::cmp::Reverse(h.timestamp_ms));
        hits.truncate(limit);
        Ok(hits)
    }
}

/// Case-insensitive substring match against the body or the title. The body is
/// arbitrary bytes (UTF-8 message text); we compare a lossy string so as not to
/// panic on invalid UTF-8.
fn matches(body: &[u8], title: Option<&[u8]>, needle: &str) -> bool {
    if String::from_utf8_lossy(body)
        .to_lowercase()
        .contains(needle)
    {
        return true;
    }
    if let Some(t) = title {
        if String::from_utf8_lossy(t).to_lowercase().contains(needle) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::{Store, StoreError};
    use min_identity::ADDRESS_LEN;

    fn peer(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// An incoming message + setting `lxmf_timestamp_f64` (needed for the
    /// delete test keyed by `(peer, ts)`).
    fn add_inbox(store: &Store, from: [u8; ADDRESS_LEN], text: &str, ts_ms: i64, lxmf: f64) {
        let id = store
            .inbox_insert(from, None, text.as_bytes(), ts_ms)
            .unwrap();
        store.inbox_set_lxmf_timestamp(id, lxmf).unwrap();
    }

    /// An outgoing message with `content` filled in (via `_with_send_id`:
    /// a plain `outbox_insert` leaves content=NULL ⇒ it is not indexed).
    fn add_outbox(store: &Store, dest: [u8; ADDRESS_LEN], text: &str, ts_ms: i64) {
        store
            .outbox_insert_with_send_id(
                &format!("sid-{ts_ms}"),
                dest,
                b"payload",
                None,
                text.as_bytes(),
                ts_ms,
            )
            .unwrap();
    }

    #[test]
    fn finds_inbox_and_outbox_case_insensitive() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "Hello World", 1000, 1.0);
        add_inbox(&store, peer(2), "ничего интересного", 2000, 2.0);
        add_outbox(&store, peer(3), "WORLD domination plan", 3000);

        let hits = store.search_messages("world", 50).unwrap();
        assert_eq!(hits.len(), 2, "both messages with 'world' (any case)");
        let mines: Vec<bool> = hits.iter().map(|h| h.mine).collect();
        assert!(
            mines.contains(&false) && mines.contains(&true),
            "both in and out"
        );
    }

    #[test]
    fn empty_query_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "text", 1000, 1.0);
        assert!(store.search_messages("", 50).unwrap().is_empty());
        assert!(store.search_messages("   ", 50).unwrap().is_empty());
    }

    #[test]
    fn no_match_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "apples and oranges", 1000, 1.0);
        assert!(store.search_messages("banana", 50).unwrap().is_empty());
    }

    #[test]
    fn deleted_message_excluded() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "secret content", 1000, 5.0);
        store.inbox_set_deleted(peer(1), 5.0, 9999).unwrap();
        let hits = store.search_messages("secret", 50).unwrap();
        assert!(hits.is_empty(), "deleted one does not surface in search");
    }

    #[test]
    fn matches_title_too() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert(peer(1), Some(b"Important Subject"), b"body", 1000)
            .unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.0).unwrap();
        assert_eq!(store.search_messages("subject", 50).unwrap().len(), 1);
    }

    #[test]
    fn locked_store_rejects() {
        let mut store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "findme", 1000, 1.0);
        store.lock();
        assert!(matches!(
            store.search_messages("findme", 50),
            Err(StoreError::Locked)
        ));
    }

    /// How many matches the app returns for one query (`SEARCH_LIMIT`
    /// in `NodeViewModel`). The unit-13 measurement uses the same scene the user
    /// sees, not an abstract limit.
    const APP_SEARCH_LIMIT: usize = 200;

    /// Measurement scene: neighbouring chat `peer(2)` has exactly `APP_SEARCH_LIMIT` fresh
    /// matches; the wanted chat `peer(1)` has one, but an old one.
    fn scene_busy_neighbour() -> Store {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "встреча в четверг", 1_000, 1.0);
        for i in 0..APP_SEARCH_LIMIT as i64 {
            add_inbox(
                &store,
                peer(2),
                "встреча отменена",
                10_000 + i,
                100.0 + i as f64,
            );
        }
        store
    }

    /// ARM "BEFORE": narrow from the outside: take the global results and filter by
    /// chat. Exactly what the queue entry proposed ("narrow the existing
    /// searchMessages to one chat") and what the UI offers today.
    #[test]
    fn arm_before_narrowing_outside_loses_the_chat() {
        let store = scene_busy_neighbour();
        let global = store.search_messages("встреча", APP_SEARCH_LIMIT).unwrap();
        let in_chat: Vec<_> = global.iter().filter(|h| h.peer_hash == peer(1)).collect();
        assert_eq!(
            in_chat.len(),
            0,
            "narrowing from outside: a match exists in the chat but not on screen — limit cuts the results BEFORE the chat filter"
        );
    }

    /// ARM "AFTER": the same scene, the same limit, narrowing done inside.
    #[test]
    fn arm_after_narrowing_inside_finds_it() {
        let store = scene_busy_neighbour();
        let hits = store
            .search_messages_in_chat(peer(1), "встреча", APP_SEARCH_LIMIT)
            .unwrap();
        assert_eq!(hits.len(), 1, "narrowing from inside: match found");
        assert_eq!(hits[0].text, "встреча в четверг".as_bytes());
        assert!(
            hits.iter().all(|h| h.peer_hash == peer(1)),
            "a foreign chat is not mixed into the results"
        );
    }

    /// CONTROL: the global search on the same scene has not changed.
    #[test]
    fn control_global_search_unchanged() {
        let store = scene_busy_neighbour();
        let global = store.search_messages("встреча", APP_SEARCH_LIMIT).unwrap();
        assert_eq!(
            global.len(),
            APP_SEARCH_LIMIT,
            "the results limit is unchanged"
        );
        assert!(
            global.iter().all(|h| h.peer_hash == peer(2)),
            "freshest first, as before"
        );
    }

    #[test]
    fn in_chat_search_sees_both_directions() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "во сколько выезд", 1_000, 1.0);
        add_outbox(&store, peer(1), "выезд в шесть", 2_000);
        add_outbox(&store, peer(2), "выезд отменён", 3_000);

        let hits = store.search_messages_in_chat(peer(1), "выезд", 50).unwrap();
        assert_eq!(hits.len(), 2, "both incoming and outgoing of its own chat");
        let mines: Vec<bool> = hits.iter().map(|h| h.mine).collect();
        assert!(mines.contains(&false) && mines.contains(&true));
    }

    #[test]
    fn in_chat_search_keeps_the_rest_of_the_rules() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "секрет", 1_000, 5.0);
        store.inbox_set_deleted(peer(1), 5.0, 9_999).unwrap();
        assert!(
            store
                .search_messages_in_chat(peer(1), "секрет", 50)
                .unwrap()
                .is_empty(),
            "deleted one does not surface in chat search either"
        );
        assert!(
            store
                .search_messages_in_chat(peer(1), "   ", 50)
                .unwrap()
                .is_empty(),
            "empty query — empty results"
        );
    }

    #[test]
    fn limit_truncates_newest_first() {
        let store = Store::open_in_memory().unwrap();
        for i in 0..5 {
            add_inbox(&store, peer(1), "match token", 1000 + i, i as f64);
        }
        let hits = store.search_messages("token", 3).unwrap();
        assert_eq!(hits.len(), 3, "limit cuts");
        assert!(hits[0].timestamp_ms >= hits[1].timestamp_ms);
        assert!(hits[1].timestamp_ms >= hits[2].timestamp_ms);
    }
}
