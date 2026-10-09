// SPDX-License-Identifier: Apache-2.0
//! `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST` — removal of the `UNCONFIRMED` line.
//!
//! The line asserted the consequence ("a different `msg_hash`"), but marked it
//! `UNCONFIRMED`: "the hash mismatch was not removed by measurement". It also named
//! the discriminator — assemble the wire twice, with two files and with only the first, at
//! ONE `wire_ts`, and compare `truncated_hash`. Here it is.
//!
//! What this proves: the long-term queue stores exactly one file
//! (`outbox.file_name`/`file_bytes` — one pair of columns), so rebuilding a
//! message with ≥2 attachments gives a DIFFERENT wire and a different `msg_hash`, and
//! `outbox_by_msg_hash` stops finding the row by the ACK of the first attempt.
//! The rebuild's doc comment promises the opposite ("byte-identical to the first").
//!
//! The arm stays green after the fix too: the fix is an honest refusal at entry
//! (or a column for the whole list), not a change in how the list lands in the
//! wire. What is checked here is precisely the property of the wire.

use min_identity::{Destination, PrivateIdentity};
use min_lxmf::build_with_attachments;

/// One and the same moment for all assemblies: `wire_ts` is the only thing that
/// makes the rebuild byte-identical, and it must be pinned, otherwise the arm
/// would measure the clock, not the attachment list.
const WIRE_TS: f64 = 1_700_000_000.5;

fn build(me: &PrivateIdentity, dest: [u8; 24], files: &[(String, Vec<u8>)]) -> Vec<u8> {
    build_with_attachments(me, dest, WIRE_TS, b"body", None, None, None, files)
}

#[test]
fn dropping_files_beyond_the_first_changes_the_message_hash() {
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let first = ("a.txt".to_string(), b"AAAA".to_vec());
    let second = ("b.txt".to_string(), b"BBBB".to_vec());
    let both = vec![first.clone(), second];

    let wire_both = build(&me, dest, &both);
    let wire_only_first = build(&me, dest, std::slice::from_ref(&first));

    // Execution proof: both assemblies went through the attachment path — the second file
    // really reached the wire, rather than being dropped by the builder itself.
    assert!(
        wire_both.len() > wire_only_first.len(),
        "сцена: два файла обязаны дать более длинный wire ({} против {})",
        wire_both.len(),
        wire_only_first.len()
    );

    // Determinism control: the same list at the same `wire_ts` gives a
    // byte-for-byte identical wire. Without it the divergence below could be blamed
    // on a non-deterministic signature.
    assert_eq!(
        build(&me, dest, &both),
        wire_both,
        "пересборка тем же списком обязана быть байт-идентичной"
    );

    assert_ne!(
        min_identity::truncated_hash(&wire_both),
        min_identity::truncated_hash(&wire_only_first),
        "потеря второго файла обязана менять msg_hash — на нём стоит ACK"
    );
}
