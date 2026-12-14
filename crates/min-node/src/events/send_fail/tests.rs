// SPDX-License-Identifier: Apache-2.0
use super::SendFailReason;
use std::path::{Path, PathBuf};

/// What the scan of one source text found.
#[derive(Debug, Default)]
struct Scan {
    /// `SendStatus::Failed { … }` sites read.
    failed_sites: usize,
    /// `outbox_mark_dead*(…)` calls read.
    dead_rows: usize,
    /// Sites whose reason is free text, or a dead row written without a code.
    free_text: Vec<String>,
}

/// Text from the opening delimiter at `open` to its matching close.
fn balanced(src: &str, open: usize, l: char, r: char) -> &str {
    let mut depth = 0usize;
    for (i, c) in src[open..].char_indices() {
        if c == l {
            depth += 1;
        } else if c == r {
            depth -= 1;
            if depth == 0 {
                return &src[open..=open + i];
            }
        }
    }
    &src[open..]
}

/// A reason built from text rather than named.
fn is_free_text(body: &str) -> bool {
    [
        "\"",
        "format!",
        ".into()",
        ".to_string()",
        ".to_owned()",
        "String::",
    ]
    .iter()
    .any(|m| body.contains(m))
}

/// Scan one source text: every `Failed` receipt names a [`SendFailReason`],
/// and every row buried in `outbox` keeps a reason's `code()`.
fn scan(name: &str, src: &str) -> Scan {
    // Comments may quote old wordings; only code counts.
    let code: String = src
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = Scan::default();
    for (at, _) in code.match_indices("SendStatus::Failed {") {
        let open = at + "SendStatus::Failed ".len();
        let body = balanced(&code, open, '{', '}');
        out.failed_sites += 1;
        if is_free_text(body) {
            out.free_text
                .push(format!("{name}: SendStatus::Failed {body}"));
        }
    }
    for call in ["outbox_mark_dead(", "outbox_mark_dead_unless_queued("] {
        for (at, _) in code.match_indices(call) {
            let open = at + call.len() - 1;
            let args = balanced(&code, open, '(', ')');
            out.dead_rows += 1;
            if !args.contains(".code()") {
                out.free_text.push(format!("{name}: {call}{}", &args[1..]));
            }
        }
    }
    out
}

/// The node's own sources, its tests left out: they read receipts, they do
/// not send them.
fn node_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" {
                node_sources(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

/// TASK-728 AC#1: each place the node gives up on a send names the reason
/// from [`SendFailReason`], and each row it buries keeps the reason's code;
/// no free-form text crosses to the app as a reason.
#[test]
fn every_refusal_is_a_named_reason() {
    // Live control: the scanner catches each form a free-text reason took
    // before TASK-728, and lets a named one through.
    let control = scan(
        "control",
        r#"
        emit(tx, SendReceipt { send_id, status: SendStatus::Failed { reason: "NoPath".into() } });
        let s = SendStatus::Failed { reason: format!("store: {e}") };
        store.outbox_mark_dead(id, "NoPath exhausted");
        store.outbox_mark_dead_unless_queued(id, reject.reason());
        let ok = SendStatus::Failed { reason: SendFailReason::NoPath };
        store.outbox_mark_dead(id, SendFailReason::NoPath.code());
        // SendStatus::Failed { reason: "a comment".into() }
        "#,
    );
    assert_eq!(
        (
            control.failed_sites,
            control.dead_rows,
            control.free_text.len()
        ),
        (3, 3, 4),
        "control: the scanner sees free text where it is: {:#?}",
        control.free_text
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    node_sources(&root, &mut files);
    let mut total = Scan::default();
    for path in &files {
        let src = std::fs::read_to_string(path).expect("read source");
        let name = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        let one = scan(&name, &src);
        total.failed_sites += one.failed_sites;
        total.dead_rows += one.dead_rows;
        total.free_text.extend(one.free_text);
    }
    // Execution proof: the walk reached the emitting sites. A broken walk
    // reads zero and would pass as "no free text".
    assert!(files.len() > 100, "sources scanned: {}", files.len());
    assert!(
        total.failed_sites >= 25,
        "Failed sites read: {}",
        total.failed_sites
    );
    assert!(
        total.dead_rows >= 6,
        "dead-row writes read: {}",
        total.dead_rows
    );
    assert_eq!(
        total.free_text,
        Vec::<String>::new(),
        "reasons given as free text ({} Failed sites, {} dead-row writes in {} files)",
        total.failed_sites,
        total.dead_rows,
        files.len()
    );
}

/// A stored code reads back as the reason that wrote it; codes are distinct,
/// and text that is not a code (a pre-TASK-728 row) reads as none.
#[test]
fn a_stored_code_reads_back_as_its_reason() {
    for r in SendFailReason::ALL {
        assert_eq!(SendFailReason::from_code(r.code()), Some(r), "{r:?}");
    }
    let codes: std::collections::HashSet<_> =
        SendFailReason::ALL.iter().map(|r| r.code()).collect();
    assert_eq!(
        codes.len(),
        SendFailReason::ALL.len(),
        "two reasons share a code"
    );
    assert_eq!(SendFailReason::from_code("NoPath exhausted"), None);
    assert_eq!(SendFailReason::from_code(""), None);
}
