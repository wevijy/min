// SPDX-License-Identifier: Apache-2.0
//! MSGR-SEARCH: local full-text search over decrypted message bodies
//! (decode-on-query over the Tier-2 sealed inbox/outbox).
//!
//! The search works on top of `inbox_list_lite`/`outbox_list_lite` (their
//! `_older_than` variants, which resume a page past a bound): they decrypt
//! content/title (but do NOT load blob attachments into RAM), and we filter by
//! substring. No new crypto primitives: the decrypt path is reused.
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

/// The page size of a search: how many rows of each table (inbox/outbox) one
/// call scans, newest first. The cap is shared by all chats, so a search
/// within one chat inherits it too.
///
/// The retention tick keeps 50 000 rows per table
/// (`MESSAGE_RETENTION_KEEP_LAST`), ten pages. A call that stops at the cap
/// says so with [`SearchPage::next`], and the caller continues on the user's
/// request. Whether one full scan is fast enough on a phone is not measured,
/// so the cap is not raised.
const SCAN_CAP: usize = 5_000;

/// A row's place in a table's scan order: newest first by timestamp, then by
/// row id, so rows sharing a millisecond still have a total order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScanPosition {
    /// `received_at_ms` (inbox) / `created_at_ms` (outbox).
    pub timestamp_ms: i64,
    /// The table's `id`.
    pub row_id: i64,
}

/// Where the next page resumes: per table, it scans the rows strictly older
/// than the position. `None` means that table has nothing left to scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchCursor {
    /// Resume point in `inbox`.
    pub inbox: Option<ScanPosition>,
    /// Resume point in `outbox`.
    pub outbox: Option<ScanPosition>,
}

/// One page of a search.
#[derive(Debug, Clone)]
pub struct SearchPage {
    /// Matches of this page, freshest first, at most `limit`.
    pub hits: Vec<SearchHit>,
    /// How many messages in scope (the chat, or all chats) this page
    /// searched: summed over pages, it is the N of "results over the last N".
    pub scanned: usize,
    /// `Some` when older messages are left unsearched: pass it back to get
    /// the next page. `None` when the search has covered everything kept.
    pub next: Option<SearchCursor>,
}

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
    ///
    /// One call is one page of at most `SCAN_CAP` rows per table: `cursor`
    /// `None` starts at the newest rows, and the page's `next` continues.
    pub fn search_messages(
        &self,
        query: &str,
        limit: usize,
        cursor: Option<SearchCursor>,
    ) -> Result<SearchPage> {
        self.search_impl(None, query, limit, cursor)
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
        cursor: Option<SearchCursor>,
    ) -> Result<SearchPage> {
        self.search_impl(Some(peer), query, limit, cursor)
    }

    /// `peer = None` means all chats, `Some(p)` only chat `p`. The only
    /// difference between the two public paths; the chat filter runs BEFORE `truncate`.
    fn search_impl(
        &self,
        peer: Option<[u8; ADDRESS_LEN]>,
        query: &str,
        limit: usize,
        cursor: Option<SearchCursor>,
    ) -> Result<SearchPage> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(SearchPage {
                hits: Vec::new(),
                scanned: 0,
                next: None,
            });
        }
        let (inbox_from, outbox_from) = match cursor {
            None => (Some(FROM_NEWEST), Some(FROM_NEWEST)),
            Some(c) => (c.inbox, c.outbox),
        };

        let mut found: Vec<Found> = Vec::new();
        let (mut inbox_seen, mut outbox_seen) = (0, 0);
        let (mut inbox_next, mut outbox_next) = (None, None);

        // Incoming. An edit overrides the original (we look for the current text).
        if let Some(from) = inbox_from {
            let rows =
                self.inbox_list_lite_older_than((from.timestamp_ms, from.row_id), SCAN_CAP)?;
            inbox_next = page_end(&rows, |e| (e.received_at_ms, e.id));
            for e in rows {
                if e.deleted_at_ms.is_some() {
                    continue;
                }
                if peer.is_some_and(|p| p != e.from_hash) {
                    continue;
                }
                let seen_before = inbox_seen;
                inbox_seen += 1;
                let body = e.edit_content.as_ref().unwrap_or(&e.content);
                if matches(body, e.title.as_deref(), &needle) {
                    found.push(Found {
                        pos: ScanPosition {
                            timestamp_ms: e.received_at_ms,
                            row_id: e.id,
                        },
                        seen_before,
                        hit: SearchHit {
                            peer_hash: e.from_hash,
                            mine: false,
                            text: body.clone(),
                            timestamp_ms: e.received_at_ms,
                            lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                        },
                    });
                }
            }
        }

        // Outgoing. content=None ⇒ legacy <v3 (text cannot be restored): skip.
        if let Some(from) = outbox_from {
            let rows =
                self.outbox_list_lite_older_than((from.timestamp_ms, from.row_id), SCAN_CAP)?;
            outbox_next = page_end(&rows, |e| (e.created_at_ms, e.id));
            // The list comes oldest first; the count below needs the scan order.
            for e in rows.into_iter().rev() {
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
                let seen_before = outbox_seen;
                outbox_seen += 1;
                if matches(body, e.title.as_deref(), &needle) {
                    found.push(Found {
                        pos: ScanPosition {
                            timestamp_ms: e.created_at_ms,
                            row_id: e.id,
                        },
                        seen_before,
                        hit: SearchHit {
                            peer_hash: e.dest_hash,
                            mine: true,
                            text: body.clone(),
                            timestamp_ms: e.created_at_ms,
                            lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                        },
                    });
                }
            }
        }

        // Freshest first; the row id breaks ties so that, within one table,
        // the order is exactly its scan order.
        found.sort_by_key(|f| std::cmp::Reverse(f.pos));
        let cut = found.split_off(limit.min(found.len()));
        // A match cut by `limit` is not searched yet: its table resumes AT it
        // (the bound is exclusive, so one id past it), and the rows from it on
        // are not counted. Oldest first, so each table ends at its newest cut.
        for f in cut.iter().rev() {
            let (next, seen) = if f.hit.mine {
                (&mut outbox_next, &mut outbox_seen)
            } else {
                (&mut inbox_next, &mut inbox_seen)
            };
            *next = Some(ScanPosition {
                timestamp_ms: f.pos.timestamp_ms,
                row_id: f.pos.row_id + 1,
            });
            *seen = f.seen_before;
        }

        let next = (inbox_next.is_some() || outbox_next.is_some()).then_some(SearchCursor {
            inbox: inbox_next,
            outbox: outbox_next,
        });
        Ok(SearchPage {
            hits: found.into_iter().map(|f| f.hit).collect(),
            scanned: inbox_seen + outbox_seen,
            next,
        })
    }
}

/// The resume point of a table's first page: past every row.
const FROM_NEWEST: ScanPosition = ScanPosition {
    timestamp_ms: crate::inbox::NEWEST.0,
    row_id: crate::inbox::NEWEST.1,
};

/// A match with its place in its table's scan.
struct Found {
    hit: SearchHit,
    pos: ScanPosition,
    /// Rows in scope this table scanned before this one.
    seen_before: usize,
}

/// Where a table's next page resumes: at its oldest fetched row when the
/// fetch filled the page, `None` when it came back short (nothing older).
fn page_end<T>(rows: &[T], key: impl Fn(&T) -> (i64, i64)) -> Option<ScanPosition> {
    if rows.len() < SCAN_CAP {
        return None;
    }
    rows.iter()
        .map(|r| {
            let (timestamp_ms, row_id) = key(r);
            ScanPosition {
                timestamp_ms,
                row_id,
            }
        })
        .min()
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
    use super::SCAN_CAP;
    use crate::erase::ChatMessage;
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

        let hits = store.search_messages("world", 50, None).unwrap().hits;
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
        assert!(store.search_messages("", 50, None).unwrap().hits.is_empty());
        assert!(store
            .search_messages("   ", 50, None)
            .unwrap()
            .hits
            .is_empty());
    }

    #[test]
    fn no_match_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "apples and oranges", 1000, 1.0);
        assert!(store
            .search_messages("banana", 50, None)
            .unwrap()
            .hits
            .is_empty());
    }

    #[test]
    fn deleted_message_excluded() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "secret content", 1000, 5.0);
        store
            .erase_direct(peer(1), &ChatMessage::ReceivedAt(5.0), false, 9999)
            .unwrap();
        let hits = store.search_messages("secret", 50, None).unwrap().hits;
        assert!(hits.is_empty(), "deleted one does not surface in search");
    }

    #[test]
    fn matches_title_too() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert(peer(1), Some(b"Important Subject"), b"body", 1000)
            .unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.0).unwrap();
        assert_eq!(
            store
                .search_messages("subject", 50, None)
                .unwrap()
                .hits
                .len(),
            1
        );
    }

    #[test]
    fn locked_store_rejects() {
        let mut store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "findme", 1000, 1.0);
        store.lock();
        assert!(matches!(
            store.search_messages("findme", 50, None),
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
        let global = store
            .search_messages("встреча", APP_SEARCH_LIMIT, None)
            .unwrap()
            .hits;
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
            .search_messages_in_chat(peer(1), "встреча", APP_SEARCH_LIMIT, None)
            .unwrap()
            .hits;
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
        let global = store
            .search_messages("встреча", APP_SEARCH_LIMIT, None)
            .unwrap()
            .hits;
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

        let hits = store
            .search_messages_in_chat(peer(1), "выезд", 50, None)
            .unwrap()
            .hits;
        assert_eq!(hits.len(), 2, "both incoming and outgoing of its own chat");
        let mines: Vec<bool> = hits.iter().map(|h| h.mine).collect();
        assert!(mines.contains(&false) && mines.contains(&true));
    }

    #[test]
    fn in_chat_search_keeps_the_rest_of_the_rules() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "секрет", 1_000, 5.0);
        store
            .erase_direct(peer(1), &ChatMessage::ReceivedAt(5.0), false, 9_999)
            .unwrap();
        assert!(
            store
                .search_messages_in_chat(peer(1), "секрет", 50, None)
                .unwrap()
                .hits
                .is_empty(),
            "deleted one does not surface in chat search either"
        );
        assert!(
            store
                .search_messages_in_chat(peer(1), "   ", 50, None)
                .unwrap()
                .hits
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
        let hits = store.search_messages("token", 3, None).unwrap().hits;
        assert_eq!(hits.len(), 3, "limit cuts");
        assert!(hits[0].timestamp_ms >= hits[1].timestamp_ms);
        assert!(hits[1].timestamp_ms >= hits[2].timestamp_ms);
    }

    /// A scene one page does not cover: in each table, one old match below
    /// `SCAN_CAP` newer non-matching rows. The inbox rows are chat `peer(1)`,
    /// the outbox rows chat `peer(2)`.
    fn scene_past_the_cap() -> Store {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "старый ключ от сарая", 1, 0.5);
        add_outbox(&store, peer(2), "ключ под ковриком", 2);
        for i in 0..SCAN_CAP as i64 {
            add_inbox(&store, peer(1), "filler", 1_000 + i, 1.0 + i as f64);
            add_outbox(&store, peer(2), "filler", 1_000 + i);
        }
        store
    }

    #[test]
    fn a_message_older_than_the_cap_is_found_on_the_next_page() {
        let store = scene_past_the_cap();

        let first = store.search_messages("ключ", 50, None).unwrap();
        assert!(
            first.hits.is_empty(),
            "the old matches lie past the first page"
        );
        assert_eq!(first.scanned, 2 * SCAN_CAP, "one full page of each table");
        assert!(
            first.next.is_some(),
            "the first page says it stopped at the cap"
        );

        let last = store.search_messages("ключ", 50, first.next).unwrap();
        let texts: Vec<&[u8]> = last.hits.iter().map(|h| h.text.as_slice()).collect();
        assert_eq!(
            texts,
            vec![
                "ключ под ковриком".as_bytes(),
                "старый ключ от сарая".as_bytes()
            ],
            "the next page finds both, freshest first"
        );
        assert_eq!(last.scanned, 2, "only the two old rows were left");
        assert!(
            last.next.is_none(),
            "nothing is left: no truncation reported"
        );
    }

    #[test]
    fn in_chat_paging_counts_only_the_chat() {
        let store = scene_past_the_cap();

        let first = store
            .search_messages_in_chat(peer(1), "ключ", 50, None)
            .unwrap();
        assert!(first.hits.is_empty());
        assert_eq!(
            first.scanned, SCAN_CAP,
            "the other chat's rows are not counted"
        );
        assert!(first.next.is_some());

        let last = store
            .search_messages_in_chat(peer(1), "ключ", 50, first.next)
            .unwrap();
        assert_eq!(last.hits.len(), 1);
        assert_eq!(last.hits[0].text, "старый ключ от сарая".as_bytes());
        assert_eq!(last.scanned, 1);
        assert!(last.next.is_none());
    }

    /// `limit` cuts a page's matches; the cut ones must come on the next page,
    /// not be skipped by a cursor that already went past them.
    #[test]
    fn matches_cut_by_the_limit_come_on_the_next_page() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "token", 1_000, 1.0);
        add_outbox(&store, peer(1), "token", 1_001);
        add_inbox(&store, peer(1), "token", 1_002, 2.0);
        add_outbox(&store, peer(1), "token", 1_003);
        add_inbox(&store, peer(1), "token", 1_004, 3.0);

        let first = store.search_messages("token", 3, None).unwrap();
        let ts: Vec<i64> = first.hits.iter().map(|h| h.timestamp_ms).collect();
        assert_eq!(ts, vec![1_004, 1_003, 1_002]);
        assert_eq!(first.scanned, 3, "the cut rows are not searched yet");
        assert!(first.next.is_some(), "the cut is a truncation too");

        let last = store.search_messages("token", 3, first.next).unwrap();
        let ts: Vec<i64> = last.hits.iter().map(|h| h.timestamp_ms).collect();
        assert_eq!(ts, vec![1_001, 1_000]);
        assert_eq!(last.scanned, 2);
        assert!(last.next.is_none());
    }
}
