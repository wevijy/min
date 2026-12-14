// SPDX-License-Identifier: Apache-2.0
//! TASK-315: how long one inbox write of an attachment takes — the write the
//! node loop makes synchronously when a Resource carries a 1-1 message.
//!
//! `cargo run --release -p min-store --example attach_write_cost -- <dir> [reps]`
//!
//! `<dir>` must be on the disk being measured: a tmpfs `/tmp` measures RAM.
//! The store is opened with a DEK, as on the device, so the cost includes the
//! at-rest seal and SQLCipher. Prints min / median / max per size.

#![allow(clippy::print_stdout)]

use std::time::{Duration, Instant};

use min_store::inbox::InboxInsertFull;
use min_store::{Store, MAX_ATTACH_BYTES};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().ok_or("usage: attach_write_cost <dir> [reps]")?);
    let reps: usize = args.next().map_or(Ok(10), |r| r.parse())?;
    for size in [64 * 1024, 1024 * 1024, MAX_ATTACH_BYTES] {
        let path = dir.join(format!("attach_write_cost_{size}.db"));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, Some([7u8; 32]))?;
        let file = vec![0x5au8; size];
        let mut took: Vec<Duration> = Vec::with_capacity(reps);
        for i in 0..reps {
            let mut msg_hash = [0u8; min_identity::TRUNCATED_HASH_LEN];
            msg_hash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let t = Instant::now();
            store.inbox_insert_full(InboxInsertFull {
                from_hash: [1u8; min_identity::ADDRESS_LEN],
                title: None,
                content: b"attachment",
                received_at_ms: 1_700_000_000_000 + i as i64,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1_700_000_000.0),
                image_bytes: None,
                image_type: None,
                file_name: Some(b"file.bin"),
                file_bytes: Some(&file),
                msg_hash: Some(&msg_hash),
                file_id: None,
                voice: false,
                attachments_dropped: 0,
            })?;
            took.push(t.elapsed());
        }
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        took.sort();
        println!(
            "size={size} reps={reps} min={:?} median={:?} max={:?}",
            took[0],
            took[reps / 2],
            took[reps - 1]
        );
    }
    Ok(())
}
