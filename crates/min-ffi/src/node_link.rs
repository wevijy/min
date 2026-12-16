// SPDX-License-Identifier: Apache-2.0
//! TASK-776: a node link's roads, read by the same rules as `NodeUri.kt`
//! (`plans/net-rendezvous.md` §3.8.4, `plans/transport-candidates-2026-12.md`
//! §7.1), so the two parsers never read one link two ways. The corpus
//! `tests/node_links_corpus.txt` is checked by both.
//!
//! [`road_agrees`] is the rule that keeps every road on the node the person
//! approved: the dialog shows profile 0 only, so a road the link adds must
//! end at the same node key and keep the pin and SNI profile 0 has. A link
//! that breaks it is refused whole, here, in `NodeUri.kt`, and at connect
//! ([`crate::tcp_peer`]).

use min_identity::ADDRESS_LEN;

/// Most profiles one link carries, profile 0 included (§7.1).
pub const MAX_NODE_PROFILES: usize = 8;
/// SPKI pin length in hex characters.
const PIN_HEX_CHARS: usize = 64;
/// Label ceiling, as `NodeUri.kt`.
const LABEL_MAX_CHARS: usize = 32;
/// RFC 1035: a full DNS name is at most 253 bytes.
const HOST_MAX_LEN: usize = 253;
const LINK_PREFIX: &str = "min://node?";

/// One road of a node link, `w`/`k`/`s` already inherited from profile 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeLinkRoad {
    /// `h` — IPv4, bracketed IPv6 or a DNS name.
    pub host: String,
    /// `p` — 1..65535.
    pub port: u16,
    /// `w` — the wrapper value.
    pub wrapper: Option<String>,
    /// `k` — the SPKI pin, 64 lowercase hex.
    pub pin: Option<String>,
    /// `s` — the SNI.
    pub sni: Option<String>,
    /// `w` (Wi-Fi only), `c` (cellular only); `None` — any network.
    pub mark: Option<char>,
}

/// The node key of a wrapper value: the `<pub>` of `t1.<pub>.…`.
fn node_key(wrapper: &str) -> Option<String> {
    wrapper.split('.').nth(1).map(str::to_ascii_lowercase)
}

/// Whether a road may stand next to profile 0 in one link: wrapped, to the
/// same node key as profile 0, and with a pin and an SNI wherever profile 0
/// has them. Each field is `(wrapper, pin, sni)`.
///
/// An unwrapped link has no node key to bind a second road to the node the
/// person approved, so it carries no second road at all: any host could
/// stand there behind profile 0 in the dialog.
pub(crate) fn road_agrees(
    first: (Option<&str>, Option<&str>, Option<&str>),
    road: (Option<&str>, Option<&str>, Option<&str>),
) -> bool {
    let (w0, k0, s0) = first;
    let (w, k, s) = road;
    match (w0, w) {
        (Some(w0), Some(w)) if node_key(w0).is_some() && node_key(w0) == node_key(w) => {}
        _ => return false,
    }
    !(k0.is_some() && k.is_none()) && !(s0.is_some() && s.is_none())
}

/// The roads of `link`, profile 0 first; `None` when any rule refuses it.
pub fn parse_node_link_roads(link: &str) -> Option<Vec<NodeLinkRoad>> {
    let query = link.trim().strip_prefix(LINK_PREFIX)?;
    let mut params: Vec<(&str, &str)> = Vec::new();
    for token in query.split('&').filter(|t| !t.is_empty()) {
        let (key, value) = token.split_once('=').unwrap_or((token, ""));
        // §3.8.4 item 2: a duplicate of any key refuses the whole link.
        if key.is_empty() || params.iter().any(|(k, _)| *k == key) {
            return None;
        }
        params.push((key, value));
    }
    let get = |key: &str| params.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);

    let host = decode(get("h")?).filter(|h| valid_host(h))?;
    let port = parse_port(get("p")?)?;
    let pin = match get("k") {
        Some(raw) => Some(valid_pin(&decode(raw)?)?),
        None => None,
    };
    if let Some(raw) = get("id") {
        let id = decode(raw)?.to_ascii_lowercase();
        if !is_hex_of_len(&id, ADDRESS_LEN * 2) {
            return None;
        }
    }
    let wrapper = match get("w") {
        Some(raw) => Some(decode(raw)?).filter(|w| !w.is_empty()),
        None => None,
    };
    let sni = match get("s") {
        Some(raw) => {
            let s = decode(raw)?;
            if s.is_empty() {
                None
            } else if valid_host(&s) {
                Some(s)
            } else {
                return None;
            }
        }
        None => None,
    };
    if let Some(raw) = get("n") {
        if decode(raw)?.chars().count() > LABEL_MAX_CHARS {
            return None;
        }
    }
    let mark = match get("m") {
        Some(raw) => Some(parse_mark(&decode(raw)?)?),
        None => None,
    };
    let first = NodeLinkRoad {
        host,
        port,
        wrapper,
        pin,
        sni,
        mark,
    };

    // Numbered keys: `[hpwksm]<n>`, n in 1..MAX without a leading zero, no gap.
    let mut numbers: Vec<usize> = Vec::new();
    for (key, _) in &params {
        let mut chars = key.chars();
        let Some(field) = chars.next() else { continue };
        let digits = chars.as_str();
        if !"hpwksm".contains(field)
            || digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        if digits.starts_with('0') {
            return None;
        }
        let n: usize = digits.parse().ok()?;
        if !(1..MAX_NODE_PROFILES).contains(&n) {
            return None;
        }
        if !numbers.contains(&n) {
            numbers.push(n);
        }
    }
    numbers.sort_unstable();
    if numbers.iter().enumerate().any(|(i, n)| *n != i + 1) {
        return None;
    }

    let mut roads = vec![first.clone()];
    for n in numbers {
        let host = decode(get(&format!("h{n}"))?).filter(|h| valid_host(h))?;
        let port = parse_port(get(&format!("p{n}"))?)?;
        let wrapper = inherited(get(&format!("w{n}")), &first.wrapper, |v| {
            Some(v.to_owned())
        })?;
        let pin = inherited(get(&format!("k{n}")), &first.pin, valid_pin)?;
        let sni = inherited(get(&format!("s{n}")), &first.sni, |v| {
            valid_host(v).then(|| v.to_owned())
        })?;
        let mark = match get(&format!("m{n}")) {
            Some(raw) => Some(parse_mark(&decode(raw)?)?),
            None => None,
        };
        let road = NodeLinkRoad {
            host,
            port,
            wrapper,
            pin,
            sni,
            mark,
        };
        if !road_agrees(fields(&first), fields(&road)) {
            return None;
        }
        roads.push(road);
    }
    Some(roads)
}

fn fields(road: &NodeLinkRoad) -> (Option<&str>, Option<&str>, Option<&str>) {
    (
        road.wrapper.as_deref(),
        road.pin.as_deref(),
        road.sni.as_deref(),
    )
}

/// A numbered field: absent is `inherit`, empty is none, else `check`ed.
/// The outer `None` refuses the link.
fn inherited(
    raw: Option<&str>,
    inherit: &Option<String>,
    check: impl Fn(&str) -> Option<String>,
) -> Option<Option<String>> {
    let Some(raw) = raw else {
        return Some(inherit.clone());
    };
    let v = decode(raw)?;
    if v.is_empty() {
        return Some(None);
    }
    Some(Some(check(&v)?))
}

fn parse_mark(v: &str) -> Option<char> {
    match v {
        "w" => Some('w'),
        "c" => Some('c'),
        _ => None,
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    decode(raw)?.parse::<u16>().ok().filter(|p| *p != 0)
}

fn valid_pin(v: &str) -> Option<String> {
    let v = v.to_ascii_lowercase();
    is_hex_of_len(&v, PIN_HEX_CHARS).then_some(v)
}

fn is_hex_of_len(v: &str, len: usize) -> bool {
    v.len() == len
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `URLDecoder.decode(_, "UTF-8")`: `%XX` bytes, `+` as a space; a broken
/// escape or bytes that are not UTF-8 refuse the value.
fn decode(v: &str) -> Option<String> {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// §3.8.4 item 4: an IPv4 literal, a bracketed IPv6 literal or a DNS name.
fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > HOST_MAX_LEN {
        return false;
    }
    if h.starts_with('[') {
        let Some(inner) = h.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
            return false;
        };
        return !inner.is_empty()
            && inner.contains(':')
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    }
    if is_ipv4(h) {
        return true;
    }
    let name = h.strip_suffix('.').unwrap_or(h);
    if name.is_empty() || name.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn is_ipv4(h: &str) -> bool {
    let parts: Vec<&str> = h.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The corpus both parsers read (`NodeUriTest.kotlin_reads_the_node_link_corpus_as_rust_does`
    /// on the Kotlin side): `ok <link>` parses, `no <link>` is refused.
    const CORPUS: &str = include_str!("../tests/node_links_corpus.txt");

    #[test]
    fn rust_reads_the_node_link_corpus_as_kotlin_does() {
        let mut seen = (0, 0);
        for line in CORPUS.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (verdict, link) = line.split_once(' ').expect("`ok|no <link>`");
            let parsed = parse_node_link_roads(link);
            match verdict {
                "ok" => {
                    assert!(parsed.is_some(), "refused: {link}");
                    seen.0 += 1;
                }
                "no" => {
                    assert!(parsed.is_none(), "accepted: {link}");
                    seen.1 += 1;
                }
                other => panic!("verdict {other:?}"),
            }
        }
        // A counter of what was read: an empty corpus would pass every line.
        assert!(seen.0 >= 5 && seen.1 >= 10, "corpus read: {seen:?}");
    }

    #[test]
    fn roads_inherit_and_carry_their_own_port() {
        let w = format!("t1.{}.16-64.0-32.0-2.15-60", "ab".repeat(32));
        let k = "9f".repeat(32);
        let roads = parse_node_link_roads(&format!(
            "min://node?h=203.0.113.7&p=24123&w={w}&k={k}&h1=198.51.100.9&p1=443&m1=w"
        ))
        .unwrap();
        assert_eq!(roads.len(), 2);
        assert_eq!(
            roads[1],
            NodeLinkRoad {
                host: "198.51.100.9".into(),
                port: 443,
                wrapper: Some(w),
                pin: Some(k),
                sni: None,
                mark: Some('w'),
            }
        );
    }
}
