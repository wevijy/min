// SPDX-License-Identifier: Apache-2.0
const LIB_RS: &str = include_str!("lib.rs");

/// Every file of the crate's library is counted, not `lib.rs` alone:
/// splitting `lib.rs` into modules (TASK-311) moves sites, and a count of
/// one file reads a move as a removal. Read at run time, so a new module
/// is counted without being listed here.
fn crate_sources() -> Vec<(String, String)> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<(String, String)> = std::fs::read_dir(&src)
        .expect("read min-ffi/src")
        .map(|entry| entry.expect("min-ffi/src entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        // Out-of-line test modules (`#[cfg(test)] mod <name>_tests;`,
        // TASK-322) are not production: this module, once in its own
        // file, names the sought substrings to parse them.
        .filter(|path| {
            !path
                .file_stem()
                .is_some_and(|s| s.to_string_lossy().ends_with("_tests"))
        })
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).expect("read a min-ffi source");
            (name, text)
        })
        .collect();
    files.sort();
    files
}

/// The name of this module, literally — the boundary by which ITS OWN
/// text is cut off before the count. Without the slice the count would include itself:
/// the prose above and the test literals `the_parser_itself_finds_…` inevitably
/// name the sought substrings, in order to describe and check the parse.
const SELF_MARKER: &str = "mod store_open_boundary_tests";

/// The known number of direct openings on 2026-09-14 (PREKEY-ROTATION S2: +1,
/// `intro_card_export`; 30 on 2026-09-10) (`self.open_store(` +
/// `min_store::Store::open(`, outside comments, outside this module) —
/// includes the `open_store` implementation itself (one `min_store::Store::open(`
/// in its body). Taken by the instrument (`direct_store_open_site_count_is_pinned`
/// is itself the instrument) — 31 from an oral estimate did not match it, even from
/// the first try (two different grep patterns were confused), corrected by measurement.
///
/// 2026-09-26, CHANNEL-S4: +2, `channels_discovered` (read) and
/// `channel_introduce` (write). `NodeLoopState` holds no mirror of
/// `channel_discovered`: the loop writes the table straight through
/// (`recv_announce`, `node/channel.rs::record_found`), and neither of its
/// upserts touches `introduced`, the only column the FFI write sets on a
/// known row — no field to go stale, no lost update.
///
/// 2026-10-08, TASK-177: +3. `rollback_anchor` (read) and
/// `set_rollback_anchor` (write) touch only the `rollback_anchor` table,
/// which `min-node` never names — no field to cross.
/// `forget_rolled_back_states` deletes `mls_state`, which the loop does
/// mirror (live sessions with their persisted version), so it crosses by
/// construction; it is refused unless the node is stopped, checked under
/// the same `state` lock a start takes.
///
/// 2026-10-12, TASK-311: +2 without a new site. The count used to read
/// `lib.rs` only, and `channels.rs` (TASK-164, `48d6079e`) had carried two
/// sites past it since 2026-09-27: `hosted_row` and `card_of`. Both read
/// (`channel_hosted_list`, `channel_discovered_list`) and write nothing,
/// so no update can be lost. The loop mirrors hosted channels
/// (`state.channels.hosted`) but writes every change through
/// (`node/channel.rs`, `store_state` / `store_post`), so the read sees the
/// last change the loop finished; `channel_discovered` has no mirror, see
/// CHANNEL-S4 above.
///
/// 2026-10-13, TASK-331: +3, `api_files.rs`: `file_import_fd` (writes a
/// `files` row), `file_read` (reads it) and `file_delete` (deletes it when
/// no message names it). `NodeLoopState` holds no mirror of `files`; the
/// loop only deletes rows in `files_gc`, and a row the import has just
/// written is younger than `UNREFERENCED_GRACE_MS`, so the GC leaves it. A
/// delete racing the GC deletes one row once; the unlink tolerates a file
/// already gone.
///
/// 2026-10-13, TASK-332: +1, `file_info` (reads a `files` row, writes
/// nothing). The loop writes `files` only through `files_gc` and
/// `file_record_reference`, both straight to the table with no mirror, so
/// the read sees the last write the loop finished. The two new offline
/// queue exports add no site: `queue_lxmf_offline`, `queue_file_offline`
/// and `queue_voice_offline` share the one opening of `queue_offline`.
///
/// 2026-10-14, TASK-338: +2, `files_usage` (reads `files`, the message
/// tables and `file_acks`) and `files_clear` (marks held files dropped,
/// resets their pulls, unlinks their content). The loop has no mirror of
/// any of them. It writes `file_acks` and `dropped_at_ms` straight to the
/// table, and a clear takes only held files, never one being downloaded,
/// so it cannot race a pull; the GC's keep-files drop and a clear on the
/// same file mark it once, the second finding it no longer held.
///
/// 2026-10-14, TASK-338: +2, the backup with files. `backup_import_apply`
/// opens the database it has just written, with no node over it (Android
/// takes the node down first), to list the held files and mark the missing
/// ones dropped. `backup_export_fd` reads the held-file list beside a
/// running node; a file the loop drops after the list is skipped when its
/// sealed file is gone, and the restore marks it dropped.
///
/// 2026-10-20, TASK-417: +2. `delete_message` opens the store only when
/// no node runs, and holds the `state` lock a start takes through the
/// write, so a start cannot load the outbox the erase is changing; with a
/// node it is a command. `delete_group_message_for_me` erases a
/// `group_inbox` row beside a running node. The loop mirrors no group row:
/// it inserts, GCs and names authors straight through, and its insert
/// checks the tombstone in the same statement, so an erase between a
/// check and an insert cannot let a copy back. A pending row of our own
/// send is the one crossing: the send queued in the loop still goes out,
/// so the app does not offer the delete on a pending row.
///
/// 2026-10-21, TASK-426: +1, `mark_voice_heard`, after `mark_chat_read`:
/// it sets `inbox.heard_at_ms` on an incoming voice beside a running node.
/// The loop has no mirror of that column and never reads or writes it
/// (min-node names only `outbox_mark_heard`); it inserts inbox rows with
/// the column NULL and erases them straight through, so a mark that meets
/// an erased row sets nothing and sends no receipt.
///
/// 2026-10-25, TASK-457: +2, notes with attachments. `note_scene` opens the
/// store for `saved_add_inline` and `saved_add_file`, which insert a
/// `local` outbox row as `saved_add` does; `saved_attachment` reads one.
/// The loop never loads a `local` row (it is not pending, so neither the
/// queue nor a retry sees it) and mirrors no `files` row. A file note
/// names a file another message already names, so the loop's `files_gc`
/// leaves it; its delete is one statement testing that no row names the
/// file, so it and the insert are ordered by SQLite either way.
///
/// 2026-11-01, TASK-492 (1): +1, `forget_contact`, as `delete_message`:
/// the store is opened only when no node runs, under the `state` lock a
/// start takes, held through the wipe, so no `NodeLoopState` exists to
/// cross; with a node it stays the `ForgetContact` command.
///
/// 2026-11-01, TASK-501 and TASK-502: +2, as `delete_message`. `send_edit`
/// with no node writes our edited row and queues the signed edit; the
/// helper `store_direct` serves `outbox_resend_offline`, `file_pause` and
/// `file_upload_cancel`. Every caller holds the `state` lock a start takes
/// through the write and opens the store only when no node runs, so no
/// `NodeLoopState` exists to cross; with a node each stays a command.
///
/// 2026-11-15, TASK-595: +2, `public_card_active` and `public_card_revoke`.
/// Both read the public card's row; the loop mirrors it
/// (`Rendezvous::public_card`) and writes every change through, so the read
/// sees the last change the loop finished. The revoke writes only when no
/// node runs, under the `state` lock a start takes; with a node it is the
/// `RevokeCardSecret` command. `public_card_export` shares the site of
/// `intro_card_export`.
///
/// 2026-11-17, TASK-593: +1, `block_contact`. It erases the pair's meeting
/// secret (`rendezvous_forget`) only when no node runs, under the `state`
/// lock a start takes, as `forget_contact` does; with a node it is the
/// `BlockContact` command, which clears `Rendezvous` in the loop as well.
///
/// 2026-11-26, TASK-581: +2. `accept_contact_request` clears the request
/// mark only when no node runs, under the `state` lock a start takes, as
/// `block_contact` does; with a node it is the `AcceptContactRequest`
/// command. `contact_requests` only reads the mark, as `pq_binding` reads
/// `known_destinations`: the node writes the row, nothing of its state is
/// written from here.
///
/// 2026-11-27, TASK-568: +1, `account_state_read`. It reads the app's
/// address-book snapshot from a store a restore has just written, before
/// the restored node starts — no node runs on that store. The node never
/// reads or writes `account_state`: no `NodeLoopState` field mirrors it.
///
/// 2026-12-07, TASK-668: +1, `history_chat_between`. It reads one chat's
/// inbox and outbox rows over a stretch of time, as `history` reads the
/// last rows of every chat and `search_messages_in_chat` reads one chat's:
/// the node writes those rows, this site writes nothing, and no
/// `NodeLoopState` field mirrors them.
///
/// 2026-12-13, TASK-691: +1, `peer_last_heard_ms`. It reads one
/// `known_destinations` row, as `pq_binding` does: the node writes the row
/// straight through (`known_dest_upsert` on an announce or a key binding),
/// this site writes nothing, and the in-memory path table's own `last_seen`
/// is a separate clock the read does not touch.
///
/// 2026-12-18, TASK-813 step 2: +1, `files_clear_kinds`, as `files_clear`
/// (TASK-338 above): the same drop of held files, of the kinds chosen. The
/// kind is read from the sealed `mime` opened here, and each file is
/// dropped under the same condition in the same transaction. The loop
/// mirrors no `files` row and writes `dropped_at_ms` straight to the
/// table, so no `NodeLoopState` field is crossed.
///
/// 2026-12-28, TASK-909: +1, `has_pair`. It reads whether the pair's
/// `rendezvous_secrets` row is there, as `contact_requests` reads its mark.
/// The loop mirrors the row (`Rendezvous`) and writes it straight through —
/// `BlockContact` erases it, a card taken in sets it — so the read sees the
/// last change the loop finished; this site writes nothing.
///
/// 2026-12-28, TASK-537: +2, `history_chat_before` and
/// `history_unread_older`. The first reads one chat's inbox and outbox rows
/// as `history_chat_between` does, by count instead of by time; the second
/// counts `inbox.read = 0` rows, which `history` reads row by row. The node
/// writes those rows, these sites write nothing, and no `NodeLoopState`
/// field mirrors them.
const KNOWN_DIRECT_STORE_OPEN_SITES: usize = 66;

/// The production text of the file WITHOUT this module — see `SELF_MARKER`.
fn production_source() -> &'static str {
    match LIB_RS.find(SELF_MARKER) {
        Some(idx) => &LIB_RS[..idx],
        None => LIB_RS,
    }
}

/// Counts occurrences outside comment lines (`//...`/`///...`). Does not strip
/// a comment that follows code on the same line — in the production part
/// of the file no site has such an occurrence (otherwise the count would diverge from
/// the pin and the test below would catch it).
fn count_direct_open_calls(src: &str) -> usize {
    src.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| {
            line.matches("self.open_store(").count()
                + line.matches("min_store::Store::open(").count()
        })
        .sum()
}

/// First the instrument, then the measurement: a parser that finds NOTHING (or
/// counts comments) would make the pin below forever-green regardless of
/// the real number of sites.
#[test]
fn the_parser_itself_finds_what_is_there_and_nothing_where_there_is_none() {
    let call_a = ["self.open_store", "(&id)?;"].concat();
    let call_b = ["min_store::Store::open", "(&p, dek)?;"].concat();
    assert_eq!(count_direct_open_calls(&format!("let s = {call_a}")), 1);
    assert_eq!(count_direct_open_calls(&format!("let s = {call_b}")), 1);
    assert_eq!(
        count_direct_open_calls(&format!(
            "        let s = {call_a} // two calls\n        let t = {call_b}"
        )),
        2
    );
    assert_eq!(
        count_direct_open_calls(&format!("/// mentions {call_a} in a doc comment")),
        0
    );
    assert_eq!(count_direct_open_calls(&format!("    // {call_b}")), 0);
    assert_eq!(count_direct_open_calls("let x = 1;"), 0);
}

#[test]
fn self_marker_is_present_verbatim() {
    assert!(
        LIB_RS.contains(SELF_MARKER),
        "SELF_MARKER not found in the file — module renamed, production_source() no longer excludes itself from the count"
    );
}

/// Execution proof for the crate-wide count: the sources read include
/// `lib.rs` and `channels.rs`, both of which carry sites.
#[test]
fn crate_sources_reach_the_modules() {
    let names: Vec<String> = crate_sources().into_iter().map(|(name, _)| name).collect();
    for expected in ["lib.rs", "channels.rs"] {
        assert!(
            names.iter().any(|name| name == expected),
            "{expected} not read: {names:?}"
        );
    }
}

#[test]
fn direct_store_open_site_count_is_pinned() {
    let found: usize = crate_sources()
        .iter()
        .map(|(name, text)| {
            if name == "lib.rs" {
                count_direct_open_calls(production_source())
            } else {
                count_direct_open_calls(text)
            }
        })
        .sum();
    assert_eq!(
        found, KNOWN_DIRECT_STORE_OPEN_SITES,
        "number of direct Store opens in min-ffi/src changed (now {found}, was {KNOWN_DIRECT_STORE_OPEN_SITES}) — new or removed site: apply the same question that closed FFI-OPENS-STORE-BEHIND-NODE (whether it intersects the NodeLoopState field in the node.rs handler, not by the 'this is a write' criterion), and update this constant with justification, not silently"
    );
}
