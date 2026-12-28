// SPDX-License-Identifier: Apache-2.0
//! TASK-537: what the start-up read of the last messages of every chat costs.
//!
//! `history_cost fill <db> <chats> <per_chat>` makes the store (fast on a
//! tmpfs, the file then moves to the device); `history_cost read <db>
//! <limit> [reps]` opens it and lists the last `limit` messages of each chat,
//! as `MinNodeApi::history` does, and prints the time and the process's memory.
//! Text rows of one side only; the UniFFI copy and the app's own lists are
//! not in the numbers.

#![allow(clippy::print_stdout)]

use std::path::Path;
use std::time::Instant;

use min_store::inbox::InboxInsertFull;
use min_store::Store;

const DEK: [u8; 32] = [7u8; 32];
const USAGE: &str = "usage: history_cost fill <db> <chats> <per_chat> | read <db> <limit> [reps]";

/// `VmRSS` and `VmHWM` of this process, as the kernel prints them.
fn memory() -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn fill(db: &Path, chats: u64, per_chat: u64) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open(db, Some(DEK))?;
    let text = "A message of a usual length, about a hundred characters of text, as people write to each other. ";
    for n in 0..chats * per_chat {
        let mut from_hash = [1u8; min_identity::ADDRESS_LEN];
        from_hash[..8].copy_from_slice(&(n % chats).to_le_bytes());
        let mut msg_hash = [0u8; min_identity::TRUNCATED_HASH_LEN];
        msg_hash[..8].copy_from_slice(&n.to_le_bytes());
        store.inbox_insert_full(InboxInsertFull {
            from_hash,
            title: None,
            content: text.as_bytes(),
            received_at_ms: 1_700_000_000_000 + i64::try_from(n)?,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1_700_000_000.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: Some(&msg_hash),
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        })?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).ok_or(USAGE);
    let db = Path::new(arg(1)?);
    match arg(0)?.as_str() {
        "fill" => fill(db, arg(2)?.parse()?, arg(3)?.parse()?),
        "read" => {
            let limit: usize = arg(2)?.parse()?;
            let reps: usize = args.get(3).map_or(Ok(5), |r| r.parse())?;
            println!("before: {}", memory());
            for _ in 0..reps {
                let t = Instant::now();
                let store = Store::open(db, Some(DEK))?;
                let opened = t.elapsed();
                let rows = store.inbox_list_lite_per_chat(limit)?;
                println!(
                    "limit={limit} rows={} open={opened:?} total={:?} {}",
                    rows.len(),
                    t.elapsed(),
                    memory()
                );
                let t = Instant::now();
                let mine = store.outbox_list_lite_per_chat(limit)?.len();
                let own_side = t.elapsed();
                let t = Instant::now();
                let unread = store.inbox_unread_older_per_chat(limit)?;
                println!(
                    "  outbox rows={mine} {own_side:?}, unread older chats={} {:?}",
                    unread.len(),
                    t.elapsed()
                );
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
