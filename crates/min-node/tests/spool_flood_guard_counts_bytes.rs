#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `SPOOL-FLOOD-GUARD-COUNTS-ROWS-NOT-BYTES` — instrument for the `UNCONFIRMED` record
//! and the red-green pair for its fix.
//!
//! The record was filed with the label: "that a 1 MiB body reaches
//! `spool_locked_inbound`, not cut off earlier on the Resource path". And there
//! the discriminator is named: an arm that drives `ingest_link_lxmf` with a large attachment
//! on the locked Store, measuring `spool_count` and the volume.
//!
//! Both outcomes were read BEFORE the run:
//! · the body reaches ⇒ the guard counts rows, while megabytes land on disk —
//!   the record's premise is right, and the guard's ceiling must be measured in bytes;
//! · the body is cut off earlier ⇒ the premise is REFUTED, and one must name WHAT
//!   exactly refuted it, rather than fix something non-existent.
//!
//! The run gave a THIRD, intermediate answer, and both halves matter:
//! **the record's number is wrong, the record's mechanism is right.** 1 MiB does not
//! reach the spool — `min_lxmf` cuts any bin/str field at `MAX_BIN_OR_STR_BYTES`
//! = 512 KiB — but 512 KiB reaches it WHOLE, and the guard's ceiling was 250 MiB, not
//! "~a few MB" as its own comment said.

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::ingest_link_lxmf;
use min_node::Clock;
use min_path::PathTable;

/// Not `MAX_EFFICIENT_SIZE` (1 MiB), as the record says, but the MEASURED ceiling of an
/// attachment that reaches the spool: `min_lxmf` `MAX_BIN_OR_STR_BYTES`
/// (`min-lxmf/src/consts.rs:403`, applied in `decode.rs:155`).
///
/// The literal is deliberate — the constant is `pub(crate)`, and the tripwire must turn red on a
/// change of value rather than follow it. The threshold is measured by the arm
/// `where_the_attachment_ceiling_actually_is` below.
const ATTACHMENT: usize = 524_288;
/// Copies of the private constants of `handlers.rs`. Literals too, for the same reason.
const MAX_SPOOL_ROWS_MIRROR: i64 = 500;
const MAX_SPOOL_BYTES_MIRROR: usize = 32 * 1024 * 1024;

struct Scene {
    me: PrivateIdentity,
    my_dest: [u8; min_identity::ADDRESS_LEN],
    sender: PrivateIdentity,
    table: PathTable,
    store: min_store::Store,
}

fn scene() -> Scene {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let sender = PrivateIdentity::generate();
    let sender_lxmf = Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();

    let mut table = PathTable::new();
    table.record(
        &min_packet::AnnouncePacket::build(&sender, &sender_lxmf, [0x42; 10], b""),
        sender.public(),
    );
    assert!(
        table
            .get(&sender_lxmf.hash)
            .is_some_and(|e| e.public_identity.is_pq_bound()),
        "setup: the sender must be bound, otherwise the hold fires instead of the spool"
    );

    let mut store = min_store::Store::open_in_memory().expect("store");
    store.lock();
    assert!(
        store.is_locked(),
        "setup: DEK collapsed — the spool path is alive"
    );
    assert_eq!(
        store.spool_count().expect("spool_count"),
        0,
        "proof of execution: the spool is empty before the run"
    );
    Scene {
        me,
        my_dest: my_lxmf.hash,
        sender,
        table,
        store,
    }
}

impl Scene {
    /// Submit `n` messages with an attachment of `attach` bytes. Returns how many
    /// were parsed (an execution proof — not how many landed in the spool).
    fn flood(&self, n: usize, attach: usize) -> usize {
        let mut parsed = 0usize;
        for i in 0..n {
            let files = if attach == 0 {
                Vec::new()
            } else {
                vec![(format!("big{i}.bin"), vec![i as u8; attach])]
            };
            let wire = min_lxmf::build_with_attachments(
                &self.sender,
                self.my_dest,
                1700.0 + i as f64,
                b"vlozhenie",
                None,
                None,
                None,
                &files,
            );
            let out = ingest_link_lxmf(
                Clock::real(),
                &wire,
                &self.table,
                Some(&self.store),
                &self.me,
                true,
                None,
            );
            assert!(out.is_some(), "message {i} must parse");
            parsed += 1;
        }
        parsed
    }

    fn spool_bytes(&self) -> usize {
        self.store
            .spool_list()
            .expect("spool_list")
            .iter()
            .map(|(_, sealed)| sealed.len())
            .sum()
    }
}

/// A fact that the record did not have exactly: the attachment reaches the spool WHOLE,
/// and one spool row weighs half a megabyte.
///
/// This is the removal of the `UNCONFIRMED` label — with the size correction.
#[test]
fn an_attachment_reaches_the_spool_whole() {
    let s = scene();
    const MESSAGES: usize = 12;
    assert_eq!(
        s.flood(MESSAGES, ATTACHMENT),
        MESSAGES,
        "proof of execution: the whole stream was submitted"
    );

    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    assert_eq!(
        rows, MESSAGES as i64,
        "proof of execution: exactly the submitted messages landed in the spool"
    );
    let per_row = bytes / rows as usize;
    println!("MEASURE attachment={ATTACHMENT} B × {MESSAGES} ⇒ rows={rows} bytes={bytes}");
    println!(
        "MEASURE bytes per row = {per_row}; at a cap of {MAX_SPOOL_ROWS_MIRROR} rows \
         and WITHOUT the byte axis this would be {} MiB",
        per_row * MAX_SPOOL_ROWS_MIRROR as usize / (1024 * 1024)
    );
    assert!(
        per_row > ATTACHMENT,
        "the attachment must reach the spool whole, not be truncated — {per_row} B per row"
    );
}

/// Green arm: a flood of large attachments hits the BYTES, not the rows.
///
/// BEFORE the fix the guard counted only rows: its own output on this scene
/// was "12 of 500", i.e. all 80 messages would have landed — 41 MiB.
#[test]
fn a_flood_of_attachments_is_bounded_in_bytes() {
    let s = scene();
    const MESSAGES: usize = 80;
    assert_eq!(
        s.flood(MESSAGES, ATTACHMENT),
        MESSAGES,
        "proof of execution: the whole stream was submitted — the refusal happened in the guard, \
         not in parsing"
    );

    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    println!(
        "MEASURE flow {MESSAGES}×{ATTACHMENT} B ⇒ rows={rows} bytes={bytes} \
         ({} MiB) at budget {} MiB",
        bytes / (1024 * 1024),
        MAX_SPOOL_BYTES_MIRROR / (1024 * 1024)
    );
    assert!(
        rows < MESSAGES as i64,
        "the guard must have refused: {rows} of {MESSAGES} landed"
    );
    assert!(
        rows < MAX_SPOOL_ROWS_MIRROR,
        "the refusal came before the row ceiling — so it comes from the byte axis, \
         not from the old one"
    );
    assert!(
        bytes <= MAX_SPOOL_BYTES_MIRROR + rows as usize * 512,
        "the budget must hold: {bytes} B"
    );
}

/// A control without which the green arm above would read as "the guard started
/// refusing everyone": small messages get the PREVIOUS row budget in full.
#[test]
fn small_messages_still_get_the_whole_row_budget() {
    let s = scene();
    let n = MAX_SPOOL_ROWS_MIRROR as usize;
    assert_eq!(
        s.flood(n, 0),
        n,
        "proof of execution: the whole stream was submitted"
    );
    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    println!(
        "MEASURE bare DMs sent={n} landed={rows} bytes={bytes} \
         ({} per row)",
        bytes / rows.max(1) as usize
    );
    assert_eq!(
        rows, MAX_SPOOL_ROWS_MIRROR,
        "the behaviour of small messages must not change with this edit"
    );

    // And item 501 is still rejected — the old axis is in place.
    assert_eq!(s.flood(1, 0), 1);
    assert_eq!(
        s.store.spool_count().expect("spool_count"),
        MAX_SPOOL_ROWS_MIRROR,
        "the row ceiling is still in place"
    );
}

/// Where the attachment ceiling actually is — and why the record's number ("1 MiB") was
/// wrong.
///
/// A side finding that is why the arm stayed in the tree: at 524_289 bytes the
/// message is parsed SUCCESSFULLY, and the attachment vanishes silently — no error, no
/// sign for the recipient. It is not the subject of this line and does not live in
/// `min-node`, but the number comes from here, and without it the guard's ceiling would look
/// twice as large as it is.
#[test]
fn where_the_attachment_ceiling_actually_is() {
    let me = PrivateIdentity::generate();
    let dst = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut probed = 0usize;
    for (n, expect_files) in [(524_288usize, 1usize), (524_289, 0), (1024 * 1024 - 1, 0)] {
        let wire = min_lxmf::build_with_attachments(
            &me,
            dst.hash,
            1700.0,
            b"c",
            None,
            None,
            None,
            &[("f.bin".to_string(), vec![7u8; n])],
        );
        let m = min_lxmf::parse(&wire).expect("the message is parsed in any case");
        println!(
            "MEASURE attach={n} wire={} files={} first_len={:?}",
            wire.len(),
            m.files.len(),
            m.files.first().map(|f| f.1.len())
        );
        assert_eq!(
            m.files.len(),
            expect_files,
            "the MAX_BIN_OR_STR_BYTES threshold moved — recompute the spool ceiling"
        );
        probed += 1;
    }
    assert_eq!(
        probed, 3,
        "proof of execution: all three points were measured"
    );
}
