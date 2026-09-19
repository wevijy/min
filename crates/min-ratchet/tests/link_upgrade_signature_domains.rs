//! U15 of `LINK-PQ-UPGRADE` (`plans/link-pq-upgrade.md` §3.3, §12): the
//! signature domains of the long-term identity key, pinned.
//!
//! Every production call that signs with the identity key is listed in
//! [`SITES`] with the row of the design's format table it produces. After the
//! upgrade the table has 16 Ed25519 formats and 4 ML-DSA sites; the three new
//! formats are 64 bytes, `label(32) ‖ hash(32)` under the prefix
//! `min-link-pq-upgrade-v1/`, which no older format starts with. A signing
//! call without an entry turns this red, and its author has to name the format
//! and check it against that table; an entry without a call turns it red too.
//!
//! "Production" is `crates/*/src` with comments and literals blanked, every
//! item under `#[cfg(test)]` cut, and a module file declared under
//! `#[cfg(test)]` skipped whole (with its own submodules).
//! `cfg(any(test, feature = …))` counts as production: a build with that
//! feature compiles it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use min_ratchet::link_upgrade::{
    CONTEXT_LINK_PQ_UPGRADE, LABEL, LABEL_INITIATOR, LABEL_PEER_CLAIM, LABEL_RESPONDER,
    LINK_PQ_UPGRADE_MAGIC, SIGNED_LABEL_LEN, SIGNED_MESSAGE_LEN,
};

/// A call that signs, or hands the signing key out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Call {
    /// `.sign(`: Ed25519, through `PrivateIdentity::sign` or the dalek key.
    Ed25519,
    /// `.mldsa_sign(`: ML-DSA-65.
    MlDsa,
    /// `.sign_key_bytes(`: the Ed25519 seed leaves the identity (openmls signs
    /// with it itself).
    KeyExport,
}

const CALLS: [(Call, &str); 3] = [
    (Call::Ed25519, ".sign("),
    (Call::MlDsa, ".mldsa_sign("),
    (Call::KeyExport, ".sign_key_bytes("),
];

/// One production call.
struct Site {
    /// Path under `crates/`.
    file: &'static str,
    call: Call,
    /// Row of the format table (§3.3); `None`: not a format of the identity key.
    format: Option<u8>,
    what: &'static str,
}

const fn site(file: &'static str, call: Call, format: Option<u8>, what: &'static str) -> Site {
    Site {
        file,
        call,
        format,
        what,
    }
}

use Call::{Ed25519, KeyExport, MlDsa};

/// Rows 1–13 are the design's table (revision 4, frame `36657373`); 14–16 are
/// this upgrade.
const SITES: &[Site] = &[
    site("min-node/src/handlers.rs", Ed25519, Some(1), "LP"),
    site(
        "min-node/src/link_state.rs",
        Ed25519,
        Some(2),
        "LINKIDENTIFY",
    ),
    site("min-lxmf/src/wire.rs", Ed25519, Some(3), "LXMF"),
    site(
        "min-crypto/src/group.rs",
        Ed25519,
        Some(4),
        "channel author",
    ),
    site("min-crypto/src/group.rs", Ed25519, Some(5), "group message"),
    site("min-packet/src/announce.rs", Ed25519, Some(6), "announce"),
    site(
        "min-packet/src/proof.rs",
        Ed25519,
        Some(7),
        "delivery proof",
    ),
    site(
        "min-ratchet/src/pq_bundle.rs",
        Ed25519,
        Some(8),
        "bundle part B",
    ),
    site(
        "min-ratchet/src/pq_bundle.rs",
        MlDsa,
        Some(8),
        "bundle part B",
    ),
    site("min-node/src/pq_link.rs", Ed25519, Some(9), "pre-auth LP"),
    site("min-node/src/pq_link.rs", MlDsa, Some(9), "pre-auth LP"),
    site(
        "min-store/src/roster_invite.rs",
        Ed25519,
        Some(10),
        "roster invite",
    ),
    site("min-ffi/src/lib.rs", Ed25519, Some(11), "BLE-auth"),
    site(
        "min-ratchet/src/lib.rs",
        Ed25519,
        Some(12),
        "role certificate (owner)",
    ),
    site(
        "min-ratchet/src/lib.rs",
        Ed25519,
        Some(12),
        "role certificate (delegated)",
    ),
    site(
        "min-ratchet/src/lib.rs",
        KeyExport,
        Some(13),
        "MLS: the key goes to openmls",
    ),
    site("min-ratchet/src/link_upgrade.rs", Ed25519, Some(14), "σ_R"),
    site("min-ratchet/src/link_upgrade.rs", MlDsa, Some(14), "σ_R"),
    site("min-ratchet/src/link_upgrade.rs", Ed25519, Some(15), "σ_I"),
    site("min-ratchet/src/link_upgrade.rs", MlDsa, Some(15), "σ_I"),
    site(
        "min-ratchet/src/link_upgrade.rs",
        Ed25519,
        Some(16),
        "σ_claim",
    ),
    // Not formats of the identity key.
    site(
        "min-identity/src/lib.rs",
        Ed25519,
        None,
        "the primitive `PrivateIdentity::sign`",
    ),
    site(
        "min-identity/src/lib.rs",
        KeyExport,
        None,
        "seed derivation, not a signature",
    ),
    site("min-ffi/src/lib.rs", Ed25519, None, "ephemeral BLE key"),
    site(
        "min-transport/src/ifac.rs",
        Ed25519,
        None,
        "IFAC: the interface key signs",
    ),
    site(
        "min-transport/src/ifac.rs",
        Ed25519,
        None,
        "IFAC: re-signed to verify",
    ),
];

/// Ed25519 formats of the identity key after the upgrade (§3.3).
const IDENTITY_ED25519_FORMATS: u8 = 16;
/// ML-DSA sites of the identity key after the upgrade (§3.3).
const IDENTITY_MLDSA_SITES: usize = 4;

// ─────────────────────────────────── scanner ──────────────────────────────────

const CFG_TEST: &str = "#[cfg(test)]";

/// The source as ASCII with comments, strings and char literals blanked to
/// spaces; newlines stay, so line numbers do too.
fn blank(src: &str) -> Vec<u8> {
    let s: Vec<char> = src.chars().collect();
    let at = |i: usize| s.get(i).copied();
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::with_capacity(s.len());
    let hide = |out: &mut Vec<u8>, c: char| out.push(if c == '\n' { b'\n' } else { b' ' });
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let after_ident = i > 0 && is_ident(s[i - 1]);
        if c == '/' && at(i + 1) == Some('/') {
            while i < s.len() && s[i] != '\n' {
                hide(&mut out, s[i]);
                i += 1;
            }
        } else if c == '/' && at(i + 1) == Some('*') {
            let mut depth = 0usize;
            while i < s.len() {
                if s[i] == '/' && at(i + 1) == Some('*') {
                    depth += 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if s[i] == '*' && at(i + 1) == Some('/') {
                    depth -= 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    hide(&mut out, s[i]);
                    i += 1;
                }
            }
        } else if !after_ident && (c == 'r' || (c == 'b' && at(i + 1) == Some('r'))) {
            // A raw string `r#"…"#` / `br"…"`, or an identifier starting with r/b.
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while at(j) == Some('#') {
                hashes += 1;
                j += 1;
            }
            if at(j) != Some('"') {
                out.push(c as u8);
                i += 1;
                continue;
            }
            j += 1;
            loop {
                match at(j) {
                    None => break,
                    Some('"') if (1..=hashes).all(|k| at(j + k) == Some('#')) => {
                        j += 1 + hashes;
                        break;
                    }
                    Some(_) => j += 1,
                }
            }
            for &ch in &s[i..j] {
                hide(&mut out, ch);
            }
            i = j;
        } else if c == '"' {
            hide(&mut out, c);
            i += 1;
            while i < s.len() && s[i] != '"' {
                if s[i] == '\\' {
                    hide(&mut out, s[i]);
                    i += 1;
                }
                if i < s.len() {
                    hide(&mut out, s[i]);
                    i += 1;
                }
            }
            if i < s.len() {
                hide(&mut out, s[i]);
                i += 1;
            }
        } else if c == '\'' && (at(i + 1) == Some('\\') || at(i + 2) == Some('\'')) {
            // A char literal; `'a` without a closing quote is a lifetime.
            let mut j = i + 1;
            if s[j] == '\\' {
                j += 2;
            } else {
                j += 1;
            }
            while at(j).is_some_and(|ch| ch != '\'') {
                j += 1;
            }
            for &ch in &s[i..=j.min(s.len() - 1)] {
                hide(&mut out, ch);
            }
            i = j + 1;
        } else {
            out.push(if c.is_ascii() { c as u8 } else { b' ' });
            i += 1;
        }
    }
    out
}

fn find(code: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    code.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// End of the item that starts at `i`: past its attributes, up to its `;` or
/// the closing brace of its body, outside `()` and `[]`.
fn item_end(code: &[u8], mut i: usize) -> usize {
    let mut depth = 0i32;
    while i < code.len() {
        match code[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b';' if depth == 0 => return i + 1,
            b'}' if depth == 0 => return i,
            b'{' if depth == 0 => {
                let mut braces = 0i32;
                while i < code.len() {
                    match code[i] {
                        b'{' => braces += 1,
                        b'}' => {
                            braces -= 1;
                            if braces == 0 {
                                return i + 1;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                return code.len();
            }
            _ => {}
        }
        i += 1;
    }
    code.len()
}

/// `name` of a `mod name;` item, attributes and visibility allowed.
fn external_mod(item: &[u8]) -> Option<String> {
    let mut text = std::str::from_utf8(item).ok()?.trim_start();
    while text.starts_with("#[") {
        let close = item_end(text.as_bytes(), 1);
        text = text.get(close..)?.trim_start();
    }
    if let Some(rest) = text.strip_prefix("pub") {
        text = rest.trim_start();
        if text.starts_with('(') {
            text = text.get(item_end(text.as_bytes(), 0)..)?.trim_start();
        }
    }
    let name = text.strip_prefix("mod ")?.trim().strip_suffix(';')?.trim();
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        .then(|| name.to_string())
}

/// Production code of one file, and the modules it declares under `#[cfg(test)]`.
fn production(src: &str) -> (Vec<u8>, Vec<String>) {
    let mut code = blank(src);
    let mut test_mods = Vec::new();
    let mut from = 0;
    while let Some(at) = find(&code, CFG_TEST.as_bytes(), from) {
        let body = at + CFG_TEST.len();
        let end = item_end(&code, body);
        test_mods.extend(external_mod(&code[body..end]));
        for b in &mut code[at..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        from = end;
    }
    (code, test_mods)
}

fn count_calls(code: &[u8]) -> BTreeMap<Call, Vec<usize>> {
    let mut found: BTreeMap<Call, Vec<usize>> = BTreeMap::new();
    for (call, needle) in CALLS {
        let mut from = 0;
        while let Some(at) = find(code, needle.as_bytes(), from) {
            let line = 1 + code[..at].iter().filter(|b| **b == b'\n').count();
            found.entry(call).or_default().push(line);
            from = at + needle.len();
        }
    }
    found
}

/// `const NAME: u8 = 0xHH;` declarations.
fn u8_consts(code: &[u8]) -> Vec<(String, u8)> {
    let text = String::from_utf8_lossy(code);
    let mut out = Vec::new();
    for (at, _) in text.match_indices("const ") {
        let rest = &text[at + "const ".len()..];
        let Some((name, value)) = rest.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let Some(hex) = value.trim_start().strip_prefix("u8 = 0x") else {
            continue;
        };
        if hex.len() < 3
            || !name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            continue;
        }
        if let Ok(byte) = u8::from_str_radix(&hex[..2], 16) {
            if hex.as_bytes()[2] == b';' {
                out.push((name.to_string(), byte));
            }
        }
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// Where `mod name;` in `file` lives: the directory of its children.
fn child_dir(file: &Path) -> PathBuf {
    let parent = file.parent().expect("a file has a directory");
    let is_root = file
        .file_name()
        .is_some_and(|n| n == "lib.rs" || n == "main.rs" || n == "mod.rs");
    if is_root {
        parent.to_path_buf()
    } else {
        parent.join(file.file_stem().expect("a .rs file has a stem"))
    }
}

#[derive(Default)]
struct Scan {
    files: usize,
    skipped: Vec<PathBuf>,
    /// `(file under crates/, call)` → lines.
    calls: BTreeMap<(String, Call), Vec<usize>>,
    /// `(file under crates/, name, value)`.
    consts: Vec<(String, String, u8)>,
}

fn scan(crates: &Path) -> Scan {
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).expect("crates/").flatten() {
        rust_files(&krate.path().join("src"), &mut files);
    }
    files.sort();
    let mut parsed = Vec::new();
    let mut test_files = Vec::new();
    let mut test_dirs = Vec::new();
    for file in files {
        let src = std::fs::read_to_string(&file).expect("readable source");
        let (code, test_mods) = production(&src);
        for name in test_mods {
            let dir = child_dir(&file);
            test_files.push(dir.join(format!("{name}.rs")));
            test_dirs.push(dir.join(&name));
        }
        parsed.push((file, code));
    }
    let mut out = Scan::default();
    for (file, code) in parsed {
        if test_files.contains(&file) || test_dirs.iter().any(|d| file.starts_with(d)) {
            out.skipped.push(file);
            continue;
        }
        out.files += 1;
        let rel = file
            .strip_prefix(crates)
            .expect("under crates/")
            .to_string_lossy()
            .into_owned();
        for (call, lines) in count_calls(&code) {
            out.calls.insert((rel.clone(), call), lines);
        }
        for (name, value) in u8_consts(&code) {
            out.consts.push((rel.clone(), name, value));
        }
    }
    out
}

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/min-ratchet → crates")
        .to_path_buf()
}

/// Differences between the scan and a pinned table, per file and call.
fn mismatches(calls: &BTreeMap<(String, Call), Vec<usize>>, sites: &[Site]) -> Vec<String> {
    let mut pinned: BTreeMap<(String, Call), Vec<&Site>> = BTreeMap::new();
    for s in sites {
        pinned
            .entry((s.file.to_string(), s.call))
            .or_default()
            .push(s);
    }
    let mut out = Vec::new();
    for (key, lines) in calls {
        let expected = pinned.get(key).map_or(0, Vec::len);
        if lines.len() != expected {
            out.push(format!(
                "{} {:?}: {} calls at lines {:?}, {} pinned",
                key.0,
                key.1,
                lines.len(),
                lines,
                expected
            ));
        }
    }
    for (key, entries) in &pinned {
        if !calls.contains_key(key) {
            let what: Vec<_> = entries.iter().map(|s| s.what).collect();
            out.push(format!("{} {:?}: pinned {what:?}, no call", key.0, key.1));
        }
    }
    out
}

// ──────────────────────────────────── U15 ─────────────────────────────────────

#[test]
fn u15_every_identity_signer_is_a_pinned_format() {
    let found = scan(&workspace_crates());
    assert!(
        found.files > 100 && found.skipped.len() >= 3,
        "proof of execution: {} files scanned, {} test module files skipped",
        found.files,
        found.skipped.len()
    );
    let diff = mismatches(&found.calls, SITES);
    assert!(
        diff.is_empty(),
        "a signing call is not pinned, or a pinned one is gone. Name its format \
         in SITES and check it against plans/link-pq-upgrade.md §3.3:\n  {}",
        diff.join("\n  ")
    );
}

#[test]
fn u15_the_table_counts_16_ed25519_formats_and_4_mldsa_sites() {
    let mut ed25519: Vec<u8> = SITES
        .iter()
        .filter(|s| s.call != MlDsa)
        .filter_map(|s| s.format)
        .collect();
    ed25519.sort_unstable();
    ed25519.dedup();
    assert_eq!(ed25519, (1..=IDENTITY_ED25519_FORMATS).collect::<Vec<_>>());

    let mldsa: Vec<u8> = SITES
        .iter()
        .filter(|s| s.call == MlDsa)
        .filter_map(|s| s.format)
        .collect();
    assert_eq!(mldsa.len(), IDENTITY_MLDSA_SITES);
    for format in mldsa {
        assert!(
            SITES
                .iter()
                .any(|s| s.call == Ed25519 && s.format == Some(format)),
            "format {format}: ML-DSA is a half of a hybrid, the Ed25519 half is pinned too"
        );
    }
}

#[test]
fn u15_new_signed_messages_are_64_bytes_under_the_upgrade_prefix() {
    assert_eq!(SIGNED_MESSAGE_LEN, 64);
    let prefix = [LABEL, b"/"].concat();
    let labels = [LABEL_RESPONDER, LABEL_INITIATOR, LABEL_PEER_CLAIM];
    for label in labels {
        assert_eq!(label.len(), SIGNED_LABEL_LEN);
        assert!(label.starts_with(&prefix), "{label:?}");
    }
    assert!(labels[0] != labels[1] && labels[1] != labels[2] && labels[0] != labels[2]);
}

#[test]
fn u15_context_0x13_and_magic_0xc7_are_unique() {
    let found = scan(&workspace_crates());
    let named = |part: &[&str], value: u8| -> Vec<(String, String)> {
        found
            .consts
            .iter()
            .filter(|(_, name, v)| *v == value && part.iter().any(|p| name.contains(p)))
            .map(|(file, name, _)| (file.clone(), name.clone()))
            .collect()
    };
    let this = "min-ratchet/src/link_upgrade.rs".to_string();
    let contexts = ["CONTEXT"];
    let prefixes = ["PREFIX", "MAGIC"];

    assert_eq!(CONTEXT_LINK_PQ_UPGRADE, 0x13);
    assert_eq!(
        named(&contexts, 0x13),
        [(this.clone(), "CONTEXT_LINK_PQ_UPGRADE".to_string())]
    );
    assert_eq!(LINK_PQ_UPGRADE_MAGIC, 0xC7);
    assert_eq!(
        named(&prefixes, 0xC7),
        [(this, "LINK_PQ_UPGRADE_MAGIC".to_string())]
    );

    // Live controls: the neighbours in other crates are seen.
    assert_eq!(
        named(&contexts, 0x12),
        [(
            "min-node/src/propagation.rs".to_string(),
            "PROPAGATION_VERDICT_CONTEXT".to_string()
        )]
    );
    assert_eq!(
        named(&prefixes, 0xC6),
        [(
            "min-node/src/ratchet_session.rs".to_string(),
            "HANDSHAKE_RESOURCE_PREFIX".to_string()
        )]
    );
}

// ────────────────────────────────── controls ──────────────────────────────────

#[test]
fn u15_control_removing_any_entry_turns_the_check_red() {
    let found = scan(&workspace_crates());
    for (i, removed) in SITES.iter().enumerate() {
        let table: Vec<Site> = SITES
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| site(s.file, s.call, s.format, s.what))
            .collect();
        let diff = mismatches(&found.calls, &table);
        assert!(
            diff.iter().any(|d| d.starts_with(removed.file)),
            "without {} ({}) the check stays green",
            removed.file,
            removed.what
        );
    }
}

/// Code, a comment, a string, a raw string, a char `'"'`, a lifetime, a
/// `#[cfg(test)]` function whose signature holds `;`, production after it, a
/// test module, and a test module in its own file.
const SAMPLE: &str = r##"
fn production(me: &Id) -> &'static str {
    let _ = me.sign(&m);
    // me.sign(&commented)
    /* me.mldsa_sign(&block) /* nested */ me.sign(&x) */
    let _ = "me.sign(&in_a_string) \" me.sign(&escaped)";
    let _ = r#"me.mldsa_sign("raw")"#;
    let _ = '"';
    let _ = '\'';
    "x"
}
#[cfg(test)]
pub(crate) fn helper() -> ([u8; 32], [u8; 32]) { me.sign(&t) }
fn after_the_helper() { me.mldsa_sign(&m) }
#[cfg(test)]
#[allow(dead_code)]
mod tests {
    fn t() { me.sign(&x); me.mldsa_sign(&x); }
}
#[cfg(test)]
mod elsewhere;
fn tail() { id.sign_key_bytes() }
"##;

#[test]
fn u15_control_the_scanner_counts_production_only() {
    let (code, test_mods) = production(SAMPLE);
    let lines = |call| count_calls(&code).get(&call).cloned().unwrap_or_default();
    assert_eq!(lines(Ed25519), [3]);
    assert_eq!(lines(MlDsa), [14]);
    assert_eq!(lines(KeyExport), [22]);
    assert_eq!(test_mods, ["elsewhere"]);
    assert_eq!(
        code.iter().filter(|b| **b == b'\n').count(),
        SAMPLE.lines().count(),
        "blanking keeps the lines"
    );
    assert_eq!(
        u8_consts(&blank(
            "const A: u8 = 0x13;\nconst S: &str = \"const B: u8 = 0x14;\";"
        )),
        [("A".to_string(), 0x13)]
    );
}

#[test]
fn u15_control_test_module_files_are_skipped() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("u15-control-crates");
    let src = root.join("fake/src");
    std::fs::create_dir_all(src.join("real")).expect("scratch tree");
    let files = [
        ("lib.rs", "#[cfg(test)]\nmod tests;\nmod real;\n"),
        ("tests.rs", "fn t() { id.sign(&x); }\n"),
        (
            "real.rs",
            "fn p() { id.sign(&x); }\n#[cfg(test)]\nmod inner;\n",
        ),
        ("real/inner.rs", "fn q() { id.sign(&y); }\n"),
    ];
    for (name, text) in files {
        std::fs::write(src.join(name), text).expect("scratch file");
    }
    let found = scan(&root);
    let calls: Vec<_> = found.calls.keys().collect();
    assert_eq!(calls, [&("fake/src/real.rs".to_string(), Ed25519)]);
    assert_eq!(found.skipped.len(), 2, "{:?}", found.skipped);
}
