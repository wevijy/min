// SPDX-License-Identifier: Apache-2.0
//! The one message shape the journal cannot tell from a literal.
//!
//! [`literal_message`](super::line::literal_message) drops an interpolated
//! message by its pieces, but a message that is a single argument
//! (`warn!("{diag}")`) arrives in one piece, like a literal. Its text then
//! reaches the journal, through `scrub` only. The sites below build that text
//! from enum labels and interface names; a new site has to be read the same
//! way before it joins the list, so this test names every one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Sites whose message is a single argument, by file under `crates/`.
const KNOWN: &[(&str, usize)] = &[
    ("min-transport/src/auto_iface/data.rs", 4),
    ("min-transport/src/auto_iface/iface.rs", 2),
    ("min-transport/src/auto_iface/supervisor.rs", 2),
    ("min-transport/src/tcp_client.rs", 1),
];

/// Crates that never run inside the app: they have their own subscribers.
const NOT_IN_THE_APP: &[&str] = &["min-cli", "min-sim"];

const MACROS: &[&str] = &["trace!(", "debug!(", "info!(", "warn!(", "error!("];

#[test]
fn every_single_argument_message_is_a_known_site() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = 0usize;
    let mut macros = 0usize;
    for entry in std::fs::read_dir(&crates).unwrap() {
        let krate = entry.unwrap().path();
        let name = krate.file_name().unwrap().to_string_lossy().into_owned();
        if NOT_IN_THE_APP.contains(&name.as_str()) {
            continue;
        }
        for file in rust_files(&krate.join("src")) {
            files += 1;
            if file.ends_with("diag/lint_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            for body in macro_bodies(&text) {
                macros += 1;
                if message_of(body).is_some_and(is_single_argument) {
                    let rel = file.strip_prefix(&crates).unwrap();
                    *found.entry(rel.to_string_lossy().into_owned()).or_default() += 1;
                }
            }
        }
    }
    // Proof of execution: the scan read the workspace, not an empty tree.
    assert!(
        files > 100 && macros > 1000,
        "files={files} macros={macros}"
    );
    let known: BTreeMap<String, usize> = KNOWN.iter().map(|(f, n)| (f.to_string(), *n)).collect();
    assert_eq!(found, known, "single-argument log messages changed");
}

#[test]
fn the_scan_sees_both_shapes() {
    let src = r#"warn!(len = n, "{diag}"); info!(peer = %p, "link {x} up");
        debug!(mask = format!("{m:#06x}"), "plain");"#;
    let messages: Vec<&str> = macro_bodies(src).filter_map(message_of).collect();
    assert_eq!(messages, ["{diag}", "link {x} up", "plain"]);
    let single: Vec<bool> = messages.iter().map(|m| is_single_argument(m)).collect();
    assert_eq!(single, [true, false, false]);
}

pub(super) fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out
}

/// The text between the parentheses of each log macro in `src`.
fn macro_bodies(src: &str) -> impl Iterator<Item = &str> {
    let mut at = 0;
    std::iter::from_fn(move || loop {
        let (pos, mac) = MACROS
            .iter()
            .filter_map(|m| src[at..].find(m).map(|p| (at + p, *m)))
            .min_by_key(|(p, _)| *p)?;
        let start = pos + mac.len();
        at = start;
        // `eprintln!(` and the like end in `n!(`; a log macro name stands alone.
        let before = src[..pos].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let end = closing_paren(&src[start..])?;
        return Some(&src[start..start + end]);
    })
}

fn closing_paren(s: &str) -> Option<usize> {
    let mut depth = 1;
    let mut in_str = false;
    let mut prev = ' ';
    for (i, c) in s.char_indices() {
        match c {
            '"' if prev != '\\' => in_str = !in_str,
            '(' if !in_str => depth += 1,
            ')' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        prev = if prev == '\\' && c == '\\' { ' ' } else { c };
    }
    None
}

/// The first string literal of `body` that is not a field value and not
/// inside a nested call (`mask = format!("{mask:#06x}")`).
fn message_of(body: &str) -> Option<&str> {
    let mut depth = 0i32;
    let mut i = 0;
    while i < body.len() {
        let c = body[i..].chars().next()?;
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '"' => {
                let close = closing_quote(&body[i + 1..])?;
                let lead = body[..i].trim_end();
                if depth == 0 && !lead.ends_with(['=', '%', '?']) {
                    return Some(&body[i + 1..i + 1 + close]);
                }
                i += close + 2;
                continue;
            }
            _ => {}
        }
        i += c.len_utf8();
    }
    None
}

fn closing_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => return Some(i),
            _ => escaped = false,
        }
    }
    None
}

fn is_single_argument(message: &str) -> bool {
    message.starts_with('{')
        && message.ends_with('}')
        && !message.starts_with("{{")
        && message[1..message.len() - 1]
            .chars()
            .all(|c| c != '{' && c != '}')
}
