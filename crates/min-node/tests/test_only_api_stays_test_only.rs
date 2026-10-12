// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-CAP-DEAD-BUILDERS` + `MIN-CRYPTO-GROUP-API-DEAD`: a live
//! public API that production does not use must remain
//! a test-only tool — and this must be checked, not assumed.
//!
//! The entries used to include `build_mls_welcome` and
//! `GroupRegistry::handle_welcome`: a Welcome without the creator's anchor and
//! a join without the creator check. Since
//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` both are the production path — the
//! Welcome names its owner in its own GroupContext, and `handle_welcome`
//! checks the owner binding and the signer itself — so they left the list,
//! and `build_mls_welcome_with_owner_override` no longer exists.
//!
//! The gate stays for what remains: while these symbols have no production
//! call site the test is green; once one appears it fails, and the author of
//! the change reads why.
//!
//! ## What this gate does NOT catch, and why you need to know
//!
//! Test code is separated from production code in two ways: a whole file
//! is skipped if it is named `tests.rs` (such a file is included as
//! `#[cfg(test)] mod tests;`, and it has no marker inside), while in the others
//! files everything after the first `#[cfg(test)]` counts as test code. Hence two
//! known limits: a production function appended AFTER the test module will not be
//! noticed by the gate, nor will production code in a file named `tests.rs`,
//! either. Better to know the tool's limit than to assume it is zero.

use std::path::{Path, PathBuf};

/// Symbols that must remain test-only tools, and why.
const TEST_ONLY: &[(&str, &str)] = &[
    (
        "seal_group_message",
        "min-crypto group encryption: production encrypts via the MLS session",
    ),
    (
        "open_group_message",
        "the pair of seal_group_message, same case",
    ),
    (
        "export_group_info_for_test",
        "TASK-122: models a modified client; Min exports no GroupInfo",
    ),
    (
        "add_member_with_registry_for_test",
        "TASK-139 arm T11c: models a modified client's Add plus registry \
         rewrite in one commit; Min never builds one",
    ),
    (
        "install_role_registry_for_test",
        "TASK-136 probe: installs a registry without V; Min commits one only \
         through commit_role_registry",
    ),
    (
        "join_by_external_commit_for_test",
        "TASK-122: models an outsider's external commit; Min builds none",
    ),
    (
        "peek_owned_welcome_on_this_identity_for_test",
        "TASK-124 arm D2: stages a Welcome on the identity handed in and spends \
         its private init key; production reads a Welcome on a copy",
    ),
    (
        "prejoin_identity_for_test",
        "TASK-124 arm D2: hands the pre-join singleton out so the counterfactual \
         can spend it; production never needs it outside the registry",
    ),
    (
        "set_invite_prompt_limits_for_test",
        "TASK-124 arms D3/W2: replaces the two queue limits; production reads \
         the constants",
    ),
    (
        "set_serialize_outgoing_measurement",
        "RES-OUTGOING-NOT-SERIALIZED measurement lever, behind `test-utils`; \
         production keeps parallel outgoing Resources",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/min-node → crates → repo root")
        .to_path_buf()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs")
            && path.file_name().is_some_and(|f| f != "tests.rs")
        {
            // `tests.rs` — a file included as `#[cfg(test)] mod tests;`,
            // that is, wholly test code. It contains no `#[cfg(test)]` marker,
            // so the line-by-line cutoff does not recognize it.
            out.push(path);
        }
    }
}

/// The production half of a file: everything before the first `#[cfg(test)]`.
fn production_part(text: &str) -> &str {
    match text.find("#[cfg(test)]") {
        Some(i) => &text[..i],
        None => text,
    }
}

#[test]
fn test_only_api_has_no_production_call_sites() {
    let root = repo_root();
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(root.join("crates")).expect("crates/") {
        let src = crate_dir.expect("dir entry").path().join("src");
        if src.is_dir() {
            rust_sources(&src, &mut files);
        }
    }
    assert!(
        files.len() > 20,
        "the scene did not assemble: {} sources found — the gate would pass for nothing",
        files.len()
    );

    let mut offenders = Vec::new();
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let prod = production_part(&text);
        for (sym, why) in TEST_ONLY {
            let call = format!("{sym}(");
            let definition = format!("fn {sym}(");
            for (n, line) in prod.lines().enumerate() {
                if !line.contains(&call) || line.contains(&definition) {
                    continue;
                }
                // A reference in a comment/doc string is not a call.
                let code = line.trim_start();
                if code.starts_with("//") || code.starts_with("///") || code.starts_with("*") {
                    continue;
                }
                offenders.push(format!(
                    "{}:{} — {sym}: {why}",
                    file.strip_prefix(&root).unwrap_or(file).display(),
                    n + 1,
                ));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "test-only tooling calls appeared in production code:\n  {}\n\n\
         If the call is intended, the function is no longer test-only tooling, and that must be \
         settled by a backlog line (`WELCOME-BUILDERS-TEST-ONLY`), not silently.",
        offenders.join("\n  ")
    );
}

/// Control arm: the gate must be able to CATCH, not only turn green.
///
/// Without it "no violations" is indistinguishable from "the scanner searches for nothing"
/// — exactly the class in which a zero without a control arm reads as coverage.
#[test]
fn the_gate_actually_detects_a_call_site() {
    let sample = "fn caller() {\n    let _ = seal_group_message(&key, &pt);\n}\n\
                  #[cfg(test)]\nmod tests {\n    let _ = open_group_message(&key, &ct);\n}\n";
    let prod = production_part(sample);
    assert!(
        prod.contains("seal_group_message("),
        "the production half must contain a call from the production part"
    );
    assert!(
        !prod.contains("open_group_message("),
        "a call from the test module must be cut off"
    );
}
