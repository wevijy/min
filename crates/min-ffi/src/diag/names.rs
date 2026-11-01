// SPDX-License-Identifier: Apache-2.0
//! The pseudonym table a pair report needs (TASK-361).
//!
//! A pseudonym is `HMAC(secret, value)` cut short, and each phone has its own
//! secret, so the reports of two phones name one node differently. For a
//! pair report both sides take a code the asker sent over Min and rename
//! every pseudonym to `HMAC(code, value)`; that needs the value back. This
//! table keeps it: in memory, and on disk as records sealed under the
//! journal secret, so it survives a restart and is unreadable without the
//! Keystore. It lives exactly as long as the journal: [`super::journal`]
//! deletes it with the segments.
//!
//! TASK-497: the asker holds the code, so any value it knows (a contact, a
//! heard announce) it can rename too and look for in the report. A pair
//! report therefore renames only the asker's address and the Links the node
//! bound to it ([`Names::bind`]); everything else stays private.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use min_crypto::at_rest::{keyed_digest, seal, unseal, DEK_LEN};
use sha2::{Digest, Sha256};

/// The table file beside the segments.
pub(crate) const NAMES: &str = "diag.names";

/// Values the table keeps; past it a pseudonym stays unpaired. A week of a
/// busy mesh names a few thousand nodes and links.
pub(crate) const MAX_NAMES: usize = 16_384;

/// Seal domain of a table record.
const NAMES_DOMAIN: &[u8] = b"min-diag-v1/names";

/// Domain of the pair-pseudonym HMAC.
const PAIR_INFO: &[u8] = b"min-diag-v1/pair";

/// Domain of the key a pair code is stretched into.
const PAIR_KEY_DOMAIN: &[u8] = b"min-diag-v1/pair-key";

/// What a pair pseudonym starts with: a reader tells a renamed name from
/// one that stayed private (`@`).
pub(crate) const PAIR_MARK: char = '#';

/// Bytes of the length prefix of a record on disk.
const LEN_PREFIX: usize = 4;

/// Between the Link and the peer in a binding record. A value never holds
/// it, so a record with it is a binding.
const BIND_SEP: char = ' ';

/// Pseudonym → value, and peer → the Links bound to it.
pub(crate) struct Names {
    map: Mutex<HashMap<String, String>>,
    links: Mutex<Links>,
}

/// Peer value → Link values; `len` counts the bindings for the cap.
#[derive(Default)]
struct Links {
    by_peer: HashMap<String, HashSet<String>>,
    len: usize,
}

impl Links {
    /// Add `link` → `peer`; `false` if it was there or the cap is reached.
    fn insert(&mut self, link: &str, peer: &str) -> bool {
        if self.len >= MAX_NAMES {
            return false;
        }
        let added = self
            .by_peer
            .entry(peer.to_string())
            .or_default()
            .insert(link.to_string());
        self.len += usize::from(added);
        added
    }
}

impl Names {
    /// The table in `dir`, opened under `secret`. Reading stops at the first
    /// record that does not open: a torn tail, or a file of another secret.
    pub(crate) fn load(
        dir: &Path,
        secret: &[u8; DEK_LEN],
        pseudonym: impl Fn(&str) -> String,
    ) -> Self {
        let mut map = HashMap::new();
        let mut links = Links::default();
        let bytes = std::fs::read(dir.join(NAMES)).unwrap_or_default();
        let mut rest = bytes.as_slice();
        while rest.len() >= LEN_PREFIX && map.len() < MAX_NAMES {
            let (len, tail) = rest.split_at(LEN_PREFIX);
            let len = u32::from_be_bytes(len.try_into().expect("prefix length")) as usize;
            if tail.len() < len {
                break;
            }
            let (blob, tail) = tail.split_at(len);
            let Ok(value) = unseal(blob, secret, NAMES_DOMAIN, b"") else {
                break;
            };
            let Ok(value) = String::from_utf8(value) else {
                break;
            };
            match value.split_once(BIND_SEP) {
                Some((link, peer)) => {
                    links.insert(link, peer);
                }
                None => {
                    map.insert(pseudonym(&value), value);
                }
            }
            rest = tail;
        }
        Self {
            map: Mutex::new(map),
            links: Mutex::new(links),
        }
    }

    /// Remember `value` under `pseudonym`. A new entry returns the record to
    /// append to the table file.
    pub(crate) fn note(
        &self,
        pseudonym: &str,
        value: &str,
        secret: &[u8; DEK_LEN],
    ) -> Option<Vec<u8>> {
        let mut map = self.map.lock().ok()?;
        if map.len() >= MAX_NAMES || map.contains_key(pseudonym) {
            return None;
        }
        map.insert(pseudonym.to_string(), value.to_string());
        Some(record(value, secret))
    }

    /// TASK-497: remember that the node bound `link` to `peer`, the address
    /// its upgrade proved. A new binding returns the record to append.
    pub(crate) fn bind(&self, link: &str, peer: &str, secret: &[u8; DEK_LEN]) -> Option<Vec<u8>> {
        let mut links = self.links.lock().ok()?;
        if !links.insert(link, peer) {
            return None;
        }
        Some(record(&format!("{link}{BIND_SEP}{peer}"), secret))
    }

    /// `text` with the pseudonyms of `peer` and of the Links bound to it
    /// renamed under `code`; every other one stays as it is, private.
    pub(crate) fn pair(
        &self,
        text: &str,
        mark: char,
        hex_len: usize,
        code: &[u8],
        peer: &str,
    ) -> String {
        let (Ok(map), Ok(links)) = (self.map.lock(), self.links.lock()) else {
            return text.to_string();
        };
        let peer_links = links.by_peer.get(peer);
        let shared =
            |value: &String| value == peer || peer_links.is_some_and(|l| l.contains(value));
        let key = pair_key(code);
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find(mark) {
            out.push_str(&rest[..at]);
            let token = rest[at..].get(..mark.len_utf8() + hex_len);
            let value = token
                .filter(|t| t[mark.len_utf8()..].bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|t| map.get(t))
                .filter(|v| shared(v));
            match (token, value) {
                (Some(token), Some(value)) => {
                    let digest = keyed_digest(&key, PAIR_INFO, value.as_bytes());
                    out.push(PAIR_MARK);
                    out.push_str(&hex::encode(&digest[..hex_len / 2]));
                    rest = &rest[at + token.len()..];
                }
                _ => {
                    out.push(mark);
                    rest = &rest[at + mark.len_utf8()..];
                }
            }
        }
        out.push_str(rest);
        out
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.lock().map(|m| m.len()).unwrap_or(0)
    }
}

/// `value` sealed under `secret`, length-prefixed, as the table file holds it.
fn record(value: &str, secret: &[u8; DEK_LEN]) -> Vec<u8> {
    let blob = seal(value.as_bytes(), secret, NAMES_DOMAIN, b"");
    let mut record = Vec::with_capacity(LEN_PREFIX + blob.len());
    record.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    record.extend_from_slice(&blob);
    record
}

/// The 32-byte HMAC key a pair code stands for.
fn pair_key(code: &[u8]) -> [u8; DEK_LEN] {
    let mut h = Sha256::new();
    h.update(PAIR_KEY_DOMAIN);
    h.update(code);
    h.finalize().into()
}
