// SPDX-License-Identifier: Apache-2.0
//! Where a name could enter a description field unquoted (TASK-367).
//!
//! A description field (`error`, `reason`, … — `line::TEXT_FIELDS`) keeps its
//! text after `scrub`, which replaces identifiers, addresses and quoted
//! spans, but keeps words. An error's text is its `Display`, and a runtime
//! string reaches it only through an error variant that carries a `String`
//! and interpolates it. A name inside such a string passes as words. The
//! variants below were read (2026-10-17): their strings are hex identifiers,
//! which `scrub` turns into pseudonyms, and texts of inner errors. A new one
//! has to be read the same way before it joins the list.

use std::collections::BTreeMap;
use std::path::Path;

use super::lint_tests::rust_files;

/// Error variants that carry a `String` into their message, by file under
/// `crates/`.
const KNOWN: &[(&str, usize)] = &[
    ("min-channel/src/buffer.rs", 2),
    ("min-crypto/src/backup.rs", 1),
    // TASK-697 (read 2026-12-10): `RecoveryError::Newer` carries the `MNR`
    // marker, a version number or the `at_rest` refusal text, no names.
    ("min-crypto/src/recovery.rs", 2),
    // TASK-683 (read 2026-12-10): `NeedsNewerApp` carries the text of a
    // newer-format refusal: version numbers and the `MNB<digit>` marker.
    ("min-ffi/src/lib.rs", 9),
    ("min-ffi/src/tls.rs", 1),
    ("min-identity/src/lib.rs", 2),
    ("min-identity/src/mnemonic.rs", 1),
    ("min-identity/src/storage.rs", 1),
    ("min-lxmf/src/types.rs", 1),
    ("min-node/src/bundle_relay.rs", 1),
    // `IfacUnsupported::segments`: IFAC segment names from the config, the
    // names of networks the owner typed, not of people.
    ("min-node/src/config.rs", 2),
    ("min-node/src/group/session.rs", 5),
    ("min-node/src/pq_bundle_session.rs", 4),
    ("min-node/src/propagation/offer.rs", 1),
    ("min-node/src/propagation/sync.rs", 1),
    ("min-node/src/ratchet_session.rs", 4),
    ("min-packet/src/identify.rs", 1),
    ("min-packet/src/lrrtt.rs", 1),
    ("min-packet/src/request.rs", 1),
    ("min-ratchet/src/lib.rs", 3),
    ("min-resource/src/receiver.rs", 1),
    ("min-store/src/lib.rs", 2),
    ("min-store/src/roster_invite.rs", 2),
    // TASK-459 (read 2026-10-25). `AuthInputError::InvalidPublicKey`: the
    // key parser's own text about 32 bytes off the air, no names.
    ("min-transport/src/ble/auth.rs", 1),
    // `GattError`: a GATT backend's error text (BlueZ / D-Bus names and
    // device paths, whose addresses are hex), no names.
    ("min-transport/src/ble/central.rs", 1),
    ("min-transport/src/obfs.rs", 1),
];

/// Crates that never run inside the app: they have their own subscribers.
const NOT_IN_THE_APP: &[&str] = &["min-cli", "min-sim"];

const ATTR: &str = "#[error(";

#[test]
fn every_error_that_carries_a_string_is_a_known_site() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    let mut attrs = 0usize;
    for entry in std::fs::read_dir(&crates).unwrap() {
        let krate = entry.unwrap().path();
        let name = krate.file_name().unwrap().to_string_lossy().into_owned();
        if NOT_IN_THE_APP.contains(&name.as_str()) {
            continue;
        }
        for file in rust_files(&krate.join("src")) {
            if file.ends_with("diag/error_text_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let (seen, carrying) = scan(&text);
            attrs += seen;
            if carrying > 0 {
                let rel = file.strip_prefix(&crates).unwrap();
                found.insert(rel.to_string_lossy().into_owned(), carrying);
            }
        }
    }
    // Proof of execution: the scan read the workspace's errors.
    assert!(attrs > 300, "attrs={attrs}");
    let known: BTreeMap<String, usize> = KNOWN.iter().map(|(f, n)| (f.to_string(), *n)).collect();
    assert_eq!(
        found, known,
        "errors carrying a string into their text changed"
    );
}

#[test]
fn the_scan_tells_a_carried_string_from_the_rest() {
    let src = r#"
        enum E {
            #[error("contact {0} not found")]
            NotFound(String),
            #[error("len {0}")]
            Len(usize),
            #[error("plain")]
            Plain(String),
            /// Doc between attribute and variant.
            #[error("peer {peer} refused (code {code})")]
            #[allow(dead_code)]
            Refused {
                /// Its name.
                peer: String,
                code: u8,
            },
        }
        #[error("tls: {0}")]
        pub struct Tls(pub String);
    "#;
    assert_eq!(scan(src), (5, 2 + 1));
}

/// `#[error(..)]` attributes in `src`, and how many of them interpolate into
/// a variant (or struct) that holds a `String`.
fn scan(src: &str) -> (usize, usize) {
    let (mut seen, mut carrying) = (0, 0);
    let mut rest = src;
    while let Some(at) = rest.find(ATTR) {
        seen += 1;
        let body = &rest[at + ATTR.len()..];
        let Some(end) = closing(body, '(', ')') else {
            break;
        };
        let message = &body[..end];
        rest = &body[end..];
        if message.contains('{') && holds_string(declaration(rest)) {
            carrying += 1;
        }
    }
    (seen, carrying)
}

/// The fields of the declaration that follows an attribute: the text of its
/// first `(..)` or `{..}` group, skipping further attributes and comments.
fn declaration(after_attr: &str) -> &str {
    let mut rest = after_attr.trim_start_matches([')', ']']);
    loop {
        rest = rest.trim_start();
        if rest.starts_with("//") {
            rest = rest.split_once('\n').map_or("", |(_, tail)| tail);
        } else if let Some(attr) = rest.strip_prefix("#[") {
            rest = closing(attr, '[', ']').map_or("", |end| &attr[end + 1..]);
        } else {
            break;
        }
    }
    let Some(open) = rest.find(['(', '{', ',', ';']) else {
        return "";
    };
    let (open_c, close_c) = match rest.as_bytes()[open] {
        b'(' => ('(', ')'),
        b'{' => ('{', '}'),
        _ => return "",
    };
    let inner = &rest[open + 1..];
    closing(inner, open_c, close_c).map_or("", |end| &inner[..end])
}

fn holds_string(fields: &str) -> bool {
    fields
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|word| word == "String")
}

/// Index of the `close` that ends a group opened just before `s`, skipping
/// string literals.
fn closing(s: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 1;
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_str {
            match c {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => in_str = false,
                _ => escaped = false,
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}
