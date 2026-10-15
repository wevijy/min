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

use std::collections::HashMap;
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

/// Pseudonym → value.
pub(crate) struct Names {
    map: Mutex<HashMap<String, String>>,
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
            map.insert(pseudonym(&value), value);
            rest = tail;
        }
        Self {
            map: Mutex::new(map),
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
        let blob = seal(value.as_bytes(), secret, NAMES_DOMAIN, b"");
        let mut record = Vec::with_capacity(LEN_PREFIX + blob.len());
        record.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        record.extend_from_slice(&blob);
        Some(record)
    }

    /// `text` with every known pseudonym renamed under `code`; an unknown
    /// one stays as it is, private.
    pub(crate) fn pair(&self, text: &str, mark: char, hex_len: usize, code: &[u8]) -> String {
        let Ok(map) = self.map.lock() else {
            return text.to_string();
        };
        let key = pair_key(code);
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find(mark) {
            out.push_str(&rest[..at]);
            let token = rest[at..].get(..mark.len_utf8() + hex_len);
            let value = token
                .filter(|t| t[mark.len_utf8()..].bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|t| map.get(t));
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

/// The 32-byte HMAC key a pair code stands for.
fn pair_key(code: &[u8]) -> [u8; DEK_LEN] {
    let mut h = Sha256::new();
    h.update(PAIR_KEY_DOMAIN);
    h.update(code);
    h.finalize().into()
}
