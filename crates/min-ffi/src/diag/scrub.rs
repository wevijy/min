// SPDX-License-Identifier: Apache-2.0
//! The safety net under the journal's field rules: every text that reaches a
//! journal line passes through [`scrub`].
//!
//! It replaces what identifies a person or a place:
//! - a hex run that looks like an address or a hash becomes a pseudonym;
//! - IPv4 and IPv6 addresses become `<ip4>` / `<ip6>`, MAC addresses `<mac>`;
//! - a double-quoted span becomes `<q>`: `Debug` of a string quotes it, so this
//!   is where a name or a path inside an error lands;
//! - a bracketed list of decimal bytes becomes `<bytes>`: the derived `Debug`
//!   of `[u8; N]` or `Vec<u8>` prints a key or an address that way (TASK-464).
//!
//! Everything else is kept: words, small numbers, ports, punctuation.

/// A hex run this long is an identifier even if it is all digits: a decimal
/// counter of 12 digits does not occur in a log line, a hash prefix does.
const HEX_ALWAYS: usize = 12;

/// A hex run this long is an identifier when it has at least one letter:
/// `deadbeef` is a hash prefix, `12345678` is a count.
const HEX_WITH_LETTER: usize = 8;

/// A list of this many decimal bytes is bytes, not a pair of ports: the
/// shortest identifier the node logs is longer, and `[a, b]` stays legible.
const BYTE_LIST_MIN: usize = 4;

/// What a byte list becomes.
const BYTES: &str = "<bytes>";

/// Scrub `text`, naming hex identifiers with `pseudonym`.
pub(crate) fn scrub(text: &str, pseudonym: &dyn Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if c == '[' {
            if let Some(len) = byte_list_len(rest) {
                out.push_str(BYTES);
                rest = &rest[len..];
                continue;
            }
        }
        if c == '"' {
            match rest[1..].find('"') {
                Some(end) => {
                    out.push_str("<q>");
                    rest = &rest[end + 2..];
                }
                None => {
                    out.push_str("<q>");
                    rest = "";
                }
            }
            continue;
        }
        if is_token_char(c) {
            let end = rest
                .find(|ch: char| !is_token_char(ch))
                .unwrap_or(rest.len());
            scrub_token(&rest[..end], pseudonym, &mut out);
            rest = &rest[end..];
            continue;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// The length of the `[n, n, …]` list of at least [`BYTE_LIST_MIN`] values
/// up to 255 that `s` starts with, or `None`.
fn byte_list_len(s: &str) -> Option<usize> {
    let end = s.find(']')?;
    let items: Vec<&str> = s[1..end].split(',').map(str::trim).collect();
    let bytes = items.len() >= BYTE_LIST_MIN
        && items.iter().all(|i| {
            !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()) && i.parse::<u8>().is_ok()
        });
    bytes.then_some(end + 1)
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '-')
}

/// One run of `[0-9A-Za-z:.%-]`. A MAC or IPv6 address is recognised whole;
/// anything else is split on `:` into parts that may each be an IPv4
/// address, and the rest on `.` and `-` into words.
fn scrub_token(token: &str, pseudonym: &dyn Fn(&str) -> String, out: &mut String) {
    // A sentence end or a separator glued to the token is not part of it.
    let trimmed = token.trim_end_matches(['.', ':']);
    let tail = &token[trimmed.len()..];
    if is_mac(trimmed) {
        out.push_str("<mac>");
    } else if is_ipv6(trimmed) {
        out.push_str("<ip6>");
    } else if is_dashed_hex(trimmed) {
        out.push_str(&pseudonym(&trimmed.to_ascii_lowercase()));
    } else {
        for (i, part) in trimmed.split(':').enumerate() {
            if i > 0 {
                out.push(':');
            }
            if is_ipv4(part) {
                out.push_str("<ip4>");
                continue;
            }
            // `-` splits too: a UUID is hex groups joined by it.
            for piece in part.split_inclusive(['.', '-']) {
                let word = piece.trim_end_matches(['.', '-']);
                scrub_word(word, pseudonym, out);
                out.push_str(&piece[word.len()..]);
            }
        }
    }
    out.push_str(tail);
}

/// A word without separators: a hex identifier becomes a pseudonym.
fn scrub_word(word: &str, pseudonym: &dyn Fn(&str) -> String, out: &mut String) {
    let hex = word.strip_prefix("0x").unwrap_or(word);
    if is_hex_identifier(hex) {
        if hex.len() < word.len() {
            out.push_str("0x");
        }
        out.push_str(&pseudonym(&hex.to_ascii_lowercase()));
    } else {
        out.push_str(word);
    }
}

/// Whether `s` is a hex run long enough to name a node, a link or a hash.
pub(crate) fn is_hex_identifier(s: &str) -> bool {
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let has_letter = s.bytes().any(|b| b.is_ascii_alphabetic());
    s.len() >= HEX_ALWAYS || (s.len() >= HEX_WITH_LETTER && has_letter)
}

/// Hex groups joined by `-`, long enough to name something: a UUID.
fn is_dashed_hex(s: &str) -> bool {
    s.contains('-')
        && s.split('-')
            .all(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_hexdigit()))
        && s.bytes().filter(u8::is_ascii_hexdigit).count() >= HEX_ALWAYS
}

fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = if s.contains(':') {
        s.split(':').collect()
    } else {
        s.split('-').collect()
    };
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `fe80::1`, `fe80::1%wlan0`, `2001:db8:0:0:0:0:0:1`, `::ffff:1.2.3.4`.
fn is_ipv6(s: &str) -> bool {
    let addr = s.split('%').next().unwrap_or(s);
    let colons = addr.matches(':').count();
    if !(addr.contains("::") || colons >= 4) || colons < 2 {
        return false;
    }
    addr.split(':').all(|group| {
        group.is_empty()
            || (group.len() <= 4 && group.bytes().all(|b| b.is_ascii_hexdigit()))
            || is_ipv4(group)
    })
}

/// `1.2.3.4`: four decimal octets up to 255.
fn is_ipv4(s: &str) -> bool {
    let octets: Vec<&str> = s.split('.').collect();
    octets.len() == 4
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u16>().is_ok_and(|v| v <= 255))
}
