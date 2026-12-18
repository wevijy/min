// SPDX-License-Identifier: Apache-2.0
//! TASK-438: a Link response on a Link that carries a file pull goes to the
//! pull alone (`node/recv_data.rs`, the `file_pulls.carries` filter). That is
//! safe only while no REQUEST but the pull's own can be in flight on such a
//! Link, and the census of 2026-10-21 found exactly that: every REQUEST is
//! built by `link::state::build_request_packet`, and of its five production
//! callers only the pull rides a pull's Link.
//!
//! A pull rides only a Link raised through `client_channel::open` that is
//! idle (`client_channel::idle_link`); a Link busy with a sync, an upload, a
//! bundle pull or a pull is not idle, so neither side joins the other. The
//! remaining REQUESTs travel on Links that are never raised through the client
//! legs at all.
//!
//! This gate turns red when a REQUEST appears somewhere new — a new caller, a
//! second call in a listed file, or a packet built with `REQUEST_CONTEXT` by
//! hand. The author then answers the question this list answers for each
//! entry: can it be in flight on a Link that carries a pull? If it can, the
//! pull must take only the response to its own request id (the shape of
//! `FilePulls::claims`, TASK-421), or the new response is swallowed.
//!
//! Known limit: a file named `tests.rs` or `*_tests.rs`, or a directory named
//! `tests`, is skipped as test code; a call inside an inline `#[cfg(test)]`
//! module is counted, which can only turn the gate red, never falsely green.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Production callers of `build_request_packet(`: file, calls, why the
/// REQUEST cannot be in flight on a Link that carries a pull.
const REQUEST_SENDERS: &[(&str, usize, &str)] = &[
    (
        "crates/min-node/src/node/file_pull.rs",
        1,
        "the pull's own request (`ask_next`) — the live control of this census",
    ),
    (
        "crates/min-node/src/node/photo.rs",
        1,
        "TASK-402: a contact's photo is asked on the pair's session Link, which \
         a pull may ride too (TASK-421). Harmless to the pull: the owner never \
         answers it with a link response, only with a Resource tagged `MPH1` \
         and claimed by `Photos::claims` before the pull's own claim, or with \
         silence — so no response of it can reach `file_pull::on_response`",
    ),
    (
        "crates/min-node/src/node/channel.rs",
        1,
        "a channel fetch raises its own Link to the channel's destination \
         (`LinkTargetKind::Channel`), never through `client_channel::open`",
    ),
    (
        "crates/min-node/src/node/file_put.rs",
        1,
        "an upload rides a client leg; `idle_link` refuses a Link with a pull \
         (`file_pulls.carries`), and a pull a Link with an upload \
         (`file_uploads.carries`)",
    ),
    (
        "crates/min-node/src/node/propagation.rs",
        2,
        "a sync rides a client leg; `idle_link` refuses a Link with a pull, and \
         a pull a Link in `sync_links`; the sync's follow-up requests stay on \
         its Link while it is in `sync_links`. TASK-618 `send_mailbox_done` CAN \
         be in flight there: it goes when a mailbox body lands, often after the \
         walk left `sync_links`, and a pull may take the Link before the answer \
         comes. The answer is harmless to the pull: it is never awaited, and the \
         pull reads only a one-byte refusal, which no sync answer is \
         (`a_sync_answer_is_never_a_pull_refusal`)",
    ),
    (
        "crates/min-node/src/node/prop_offer.rs",
        1,
        "a peer offer rides a session between propagation nodes \
         (`peer_channels`), which is not raised through the client legs",
    ),
];

/// Files that name `REQUEST_CONTEXT`, and why: only `build_request_packet`
/// may put it on a packet.
const REQUEST_CONTEXT_NAMERS: &[(&str, usize, &str)] = &[
    (
        "crates/min-packet/src/request.rs",
        2,
        "the definition and its own value check",
    ),
    ("crates/min-packet/src/lib.rs", 1, "the re-export"),
    (
        "crates/min-node/src/link/state.rs",
        1,
        "`build_request_packet`, the one place a REQUEST is built",
    ),
    (
        "crates/min-node/src/handlers/link_data.rs",
        1,
        "the receive side's decode",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/min-node → crates → repo root")
        .to_path_buf()
}

fn is_test_file(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s == "tests" || s.ends_with("_tests"))
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|f| f != "tests") {
                rust_sources(&path, out);
            }
        } else if path.extension().is_some_and(|x| x == "rs") && !is_test_file(&path) {
            out.push(path);
        }
    }
}

/// Lines of `text` that are code, not a comment.
fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| {
        let code = line.trim_start();
        !(code.starts_with("//") || code.starts_with('*') || code.starts_with("/*"))
    })
}

/// Calls of `build_request_packet(`; its definition is not one.
fn request_calls(text: &str) -> usize {
    code_lines(text)
        .filter(|l| l.contains("build_request_packet(") && !l.contains("fn build_request_packet("))
        .count()
}

/// Lines naming `REQUEST_CONTEXT` itself, not `PATH_REQUEST_CONTEXT`.
fn request_context_names(text: &str) -> usize {
    code_lines(text)
        .filter(|l| {
            l.match_indices("REQUEST_CONTEXT")
                .any(|(i, _)| !l[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        })
        .count()
}

/// Per-file counts of `count` over the production sources of every crate.
fn census(count: fn(&str) -> usize) -> BTreeMap<String, usize> {
    let root = repo_root();
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(root.join("crates")).expect("crates/") {
        let src = crate_dir.expect("dir entry").path().join("src");
        rust_sources(&src, &mut files);
    }
    assert!(
        files.len() > 100,
        "the scene did not assemble: {} sources found — the gate would pass for nothing",
        files.len()
    );
    files
        .iter()
        .filter_map(|file| {
            let text = std::fs::read_to_string(file).ok()?;
            let n = count(&text);
            let rel = file.strip_prefix(&root).unwrap_or(file);
            (n > 0).then(|| (rel.display().to_string(), n))
        })
        .collect()
}

fn diff(found: &BTreeMap<String, usize>, listed: &[(&str, usize, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, n) in found {
        match listed.iter().find(|(f, _, _)| f == file) {
            Some((_, want, _)) if want == n => {}
            Some((_, want, why)) => out.push(format!("{file}: {n}, listed {want} ({why})")),
            None => out.push(format!("{file}: {n}, not listed")),
        }
    }
    for (file, want, why) in listed {
        if !found.contains_key(*file) {
            out.push(format!("{file}: 0, listed {want} ({why})"));
        }
    }
    out
}

#[test]
fn every_link_request_is_in_the_census() {
    let found = census(request_calls);
    let off = diff(&found, REQUEST_SENDERS);
    assert!(
        off.is_empty(),
        "REQUEST senders differ from the TASK-438 census:\n  {}\n\n\
         A response on a Link that carries a file pull goes to the pull alone \
         (`node/recv_data.rs`). For each new sender, say whether its REQUEST can \
         be in flight on such a Link; if it can, the pull must take only the \
         response to its own request id. Then list it here with that reason.",
        off.join("\n  ")
    );
}

#[test]
fn only_the_builder_puts_request_context_on_a_packet() {
    let found = census(request_context_names);
    let off = diff(&found, REQUEST_CONTEXT_NAMERS);
    assert!(
        off.is_empty(),
        "`REQUEST_CONTEXT` appears outside the TASK-438 census:\n  {}\n\n\
         A REQUEST built by hand bypasses `build_request_packet` and with it the \
         census of what may travel on a Link that carries a file pull.",
        off.join("\n  ")
    );
}

/// Control arm: the counters see a call and a hand-built context, and do not
/// count a definition, a comment or the path-request constant.
#[test]
fn the_counters_tell_a_request_from_its_lookalikes() {
    let sample = "pub fn build_request_packet(\n\
                  // build_request_packet( in a comment\n\
                  let (pkt, _) = crate::link::state::build_request_packet(\n\
                  DataPacket::new_for_link(id, c, min_packet::request::REQUEST_CONTEXT)\n\
                  out.push(PATH_REQUEST_CONTEXT);\n\
                  /// [`REQUEST_CONTEXT`] in a doc line\n";
    assert_eq!(request_calls(sample), 1);
    assert_eq!(request_context_names(sample), 1);
    assert!(is_test_file(Path::new("a/link_context_tests.rs")));
    assert!(is_test_file(Path::new("a/tests.rs")));
    assert!(!is_test_file(Path::new("a/file_pull.rs")));
}

/// TASK-618: the answer to a `MailboxDone` may reach a file pull that took
/// the sync's Link (see the census entry of `node/propagation.rs`). The pull
/// reads a response as its refusal only if the body is one: no answer of the
/// sync, served or refused, decodes as one, so the pull drops it.
#[test]
fn a_sync_answer_is_never_a_pull_refusal() {
    use min_node::file_pull::Refusal;
    use min_node::propagation::sync::{SyncOp, SyncResponse, SyncStatus};
    let answers = [
        SyncResponse::accepted_for(SyncOp::MailboxDone, 0),
        SyncResponse::accepted_for(SyncOp::MailboxDone, 1),
        SyncResponse::accepted_for(SyncOp::MailboxDone, 2),
        SyncResponse::error(SyncOp::MailboxDone, SyncStatus::InvalidData),
        SyncResponse::error(SyncOp::MailboxDone, SyncStatus::Throttled),
    ];
    for answer in answers {
        let body = answer.encode();
        assert!(
            Refusal::decode(&body).is_none(),
            "{answer:?} reads as a refusal: {body:?}"
        );
    }
    // Live control: the pull's own refusals do decode.
    assert_eq!(
        Refusal::decode(&Refusal::Busy.encode()),
        Some(Refusal::Busy)
    );
}
