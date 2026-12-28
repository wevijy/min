// SPDX-License-Identifier: Apache-2.0
//! TASK-512: the window `history()` reads on startup.
//!
//! Before the cure it was the last `limit` incoming rows across all chats and,
//! apart from them, the last `limit` outgoing ones: a chat whose incoming rows
//! were pushed out by other chats showed our old messages without the
//! answers between them, and a chat older than both windows vanished. The
//! window is now the last `limit` messages of each chat, both sides together.

use min_ffi::{HistoryItem, NodeApi};
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use min_store::outbox::{OutboxInsertFull, PayloadKind};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const A: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const B: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];
const CAROL: [u8; ADDRESS_LEN] = [0xC3; ADDRESS_LEN];
const LIMIT: u32 = 2;

fn api_with_identity(tag: &str) -> (std::sync::Arc<NodeApi>, PathBuf) {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "min-ffi-history-window-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    (api, dir)
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(
        min_ffi::account_store_path(dir, "alice", None).unwrap(),
        None,
    )
    .unwrap()
}

/// One message of the scene: its chat, side and time in seconds.
#[derive(Clone, Copy)]
struct Row {
    peer: [u8; ADDRESS_LEN],
    mine: bool,
    at_s: i64,
}

fn write(dir: &Path, rows: &[Row]) {
    let s = store(dir);
    for (i, r) in rows.iter().enumerate() {
        let text = format!("{}-{}", hex::encode(&r.peer[..1]), r.at_s);
        let ts = r.at_s as f64 + 0.5;
        if r.mine {
            s.outbox_insert_full(OutboxInsertFull {
                send_id: &format!("s-{i}"),
                dest_hash: r.peer,
                payload: b"wire",
                payload_kind: PayloadKind::SignedLxmf,
                title: None,
                content: text.as_bytes(),
                now_ms: r.at_s * 1_000,
                expires_at_ms: None,
                reply_quote: None,
                reply_to: None,
                lxmf_timestamp_f64: Some(ts),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .unwrap();
        } else {
            s.inbox_insert_full(InboxInsertFull {
                from_hash: r.peer,
                title: None,
                content: text.as_bytes(),
                received_at_ms: r.at_s * 1_000,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(ts),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
                file_id: None,
                voice: false,
                attachments_dropped: 0,
            })
            .unwrap()
            .expect("inserted");
        }
    }
}

fn shown_of(items: &[HistoryItem], peer: [u8; ADDRESS_LEN]) -> BTreeSet<(i64, bool)> {
    items
        .iter()
        .filter(|i| i.peer_hash_hex == hex::encode(peer))
        .map(|i| (i.timestamp_ms / 1_000, i.mine))
        .collect()
}

/// AC#1: three incoming from A, then a reply from B and three of ours to B,
/// newer than A's. Whatever the window, each chat it shows must show both
/// sides over the same stretch of time: no message of that chat newer than
/// the oldest one shown may be missing. The old windows showed B's reply at
/// 15 s and our messages at 21 s and 22 s, without ours at 20 s between them.
#[test]
fn history_window_is_per_peer_or_shared_in_time() {
    let (api, dir) = api_with_identity("shared");
    let mut scene = Vec::new();
    for at_s in [10, 11, 12] {
        scene.push(Row {
            peer: A,
            mine: false,
            at_s,
        });
    }
    scene.push(Row {
        peer: B,
        mine: false,
        at_s: 15,
    });
    for at_s in [20, 21, 22] {
        scene.push(Row {
            peer: B,
            mine: true,
            at_s,
        });
    }
    write(&dir, &scene);

    let items = api.history("alice".to_string(), LIMIT).unwrap();
    assert!(!items.is_empty(), "execution proof: the history read rows");
    let mut visible = 0;
    for peer in [A, B] {
        let shown = shown_of(&items, peer);
        let Some(&(oldest, _)) = shown.iter().next() else {
            continue;
        };
        visible += 1;
        let due: BTreeSet<(i64, bool)> = scene
            .iter()
            .filter(|r| r.peer == peer && r.at_s >= oldest)
            .map(|r| (r.at_s, r.mine))
            .collect();
        assert_eq!(
            shown,
            due,
            "chat {} shows a gap inside its own window",
            hex::encode(&peer[..1])
        );
    }
    assert!(visible > 0, "execution proof: a chat was checked");
}

/// AC#2, the choice: a window per chat. Each chat keeps its last `limit`
/// messages, both sides together, however busy the other chats are; a
/// chat older than all the others stays in the list.
#[test]
fn history_keeps_the_last_messages_of_every_chat() {
    let (api, dir) = api_with_identity("per-chat");
    let mut scene = vec![
        Row {
            peer: CAROL,
            mine: false,
            at_s: 1,
        },
        Row {
            peer: CAROL,
            mine: true,
            at_s: 2,
        },
        Row {
            peer: CAROL,
            mine: false,
            at_s: 3,
        },
    ];
    for at_s in [10, 11, 12] {
        scene.push(Row {
            peer: A,
            mine: false,
            at_s,
        });
    }
    for at_s in [20, 21, 22] {
        scene.push(Row {
            peer: B,
            mine: true,
            at_s,
        });
    }
    write(&dir, &scene);

    let items = api.history("alice".to_string(), LIMIT).unwrap();
    assert_eq!(
        shown_of(&items, CAROL),
        BTreeSet::from([(2, true), (3, false)])
    );
    assert_eq!(
        shown_of(&items, A),
        BTreeSet::from([(11, false), (12, false)])
    );
    assert_eq!(
        shown_of(&items, B),
        BTreeSet::from([(21, true), (22, true)])
    );
    assert_eq!(items.len(), 6, "nothing else is shown");
    assert!(
        items
            .windows(2)
            .all(|w| w[0].timestamp_ms <= w[1].timestamp_ms),
        "the list stays sorted by time"
    );
}

/// TASK-668: a search hit older than the window is reached by reading its
/// chat between the hit and the oldest message shown: both sides of that
/// chat, the bounds included, nothing of another chat and nothing outside.
#[test]
fn history_chat_between_reads_one_chat_over_a_stretch_of_time() {
    let (api, dir) = api_with_identity("between");
    let scene: Vec<Row> = (1..=12)
        .map(|at_s| Row {
            peer: if at_s % 3 == 0 { CAROL } else { A },
            mine: at_s % 2 == 0,
            at_s,
        })
        .collect();
    write(&dir, &scene);

    let items = api
        .history_chat_between("alice".to_string(), hex::encode(A), 4_000, 10_000)
        .unwrap();
    let due: BTreeSet<(i64, bool)> = scene
        .iter()
        .filter(|r| r.peer == A && (4..=10).contains(&r.at_s))
        .map(|r| (r.at_s, r.mine))
        .collect();
    assert_eq!(
        due.len(),
        5,
        "execution proof: the stretch holds rows of both sides"
    );
    assert_eq!(shown_of(&items, A), due);
    assert_eq!(items.len(), due.len(), "no row of another chat");
    assert!(
        items
            .windows(2)
            .all(|w| w[0].timestamp_ms <= w[1].timestamp_ms),
        "oldest first, as history()"
    );
}

/// TASK-537: scrolling back reads a chat page by page: each page is the last
/// `limit` messages of that chat up to the oldest one shown, both sides
/// counted together, and the pages reach its first message with none missing.
#[test]
fn history_chat_before_pages_back_to_the_first_message() {
    let (api, dir) = api_with_identity("before");
    let scene: Vec<Row> = (1..=20)
        .map(|at_s| Row {
            peer: if at_s % 4 == 0 { CAROL } else { A },
            mine: at_s % 3 == 0,
            at_s,
        })
        .collect();
    write(&dir, &scene);
    let page = |before_ms: i64| {
        api.history_chat_before("alice".to_string(), hex::encode(A), before_ms, 4)
            .unwrap()
    };

    let first = page(13_000);
    assert_eq!(
        shown_of(&first, A),
        BTreeSet::from([(9, true), (10, false), (11, false), (13, false)]),
        "the last four up to 13 s, both sides"
    );
    assert_eq!(first.len(), 4, "no row of another chat");

    let mut seen = BTreeSet::new();
    let mut before = i64::MAX;
    let mut pages = 0;
    loop {
        let items = page(before);
        assert!(
            items
                .windows(2)
                .all(|w| w[0].timestamp_ms <= w[1].timestamp_ms),
            "oldest first, as history()"
        );
        seen.extend(shown_of(&items, A));
        pages += 1;
        assert!(pages < 20, "the pages do not move back");
        if items.len() < 4 {
            break;
        }
        before = items[0].timestamp_ms;
    }
    let due: BTreeSet<(i64, bool)> = scene
        .iter()
        .filter(|r| r.peer == A)
        .map(|r| (r.at_s, r.mine))
        .collect();
    assert_eq!(due.len(), 15, "execution proof: more than one page");
    assert!(pages > 3, "execution proof: {pages} pages read");
    assert_eq!(seen, due);
}

/// TASK-537: the unread messages before the window are counted, those in it
/// are not (the app counts them from the rows), and ours never are.
#[test]
fn history_unread_older_counts_what_the_window_leaves_out() {
    let (api, dir) = api_with_identity("unread");
    let mut scene: Vec<Row> = (1..=5)
        .map(|at_s| Row {
            peer: A,
            mine: false,
            at_s,
        })
        .collect();
    scene.push(Row {
        peer: A,
        mine: true,
        at_s: 6,
    });
    scene.push(Row {
        peer: B,
        mine: false,
        at_s: 7,
    });
    write(&dir, &scene);

    let older = |limit| {
        api.history_unread_older("alice".to_string(), limit)
            .unwrap()
    };
    // The last two of A: ours at 6 s and theirs at 5 s; four unread before.
    assert_eq!(
        older(LIMIT),
        std::collections::HashMap::from([(hex::encode(A), 4)])
    );
    assert_eq!(older(100), std::collections::HashMap::new());
    store(&dir).inbox_mark_peer_read(A).unwrap();
    assert_eq!(older(LIMIT), std::collections::HashMap::new());
}
