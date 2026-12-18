// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G6**: the announce of a propagation node carries its own fields,
//! not the user's profile.
//!
//! A port of `LXMRouter.get_propagation_node_app_data` (`LXMF/LXMRouter.py:306-318`)
//! and of the validator `pn_announce_data_is_valid` (`LXMF/LXMF.py:191-216`).
//!
//! # Why
//!
//! Until now the propagation destination was announced with the same `app_data` as
//! delivery — [`crate::profile::encode`] (name + status + ML-KEM pre-key).
//! Consequences, all three from finding G6:
//! 1. the node could not say "I no longer propagate" — clients would send to it
//!    until the timeout;
//! 2. **the stamp cost was not communicated to the client**: it took it from its own
//!    config, and a node that raised the price silently rejected old clients
//!    (`PKT-F10b`, §"What this does NOT close");
//! 3. the node had no name, so the address had to be typed in by hand as hex.
//!
//! # Which fields are taken and which are not
//!
//! LXMF publishes seven fields. Three and a half are taken: **the work flag**,
//! **timebase**, **stamp cost** and **name** (metadata).
//!
//! Deliberately not taken:
//! - `propagation_per_transfer_limit` / `propagation_per_sync_limit` — we
//!   **do not enforce** them (remainder of §G4: input is limited only by the size of one
//!   Resource). Announcing a ceiling the node does not hold is lying to the client
//!   in the same way `enforce_stamps` lied before `PKT-F10`.
//! - `stamp_cost_flexibility` and `peering_cost` — we have neither a tolerance on
//!   flexibility (the validator compares against a single number), nor peering (§G3).
//!   They will appear together with the mechanisms, not before them.
//! - the legacy LXMF flag (`data[0] = False`) — we have nothing to switch with it.
//!
//! # Format (constants are integer literals)
//!
//! ```text
//! [0]      0x03            tag of PN-app_data (0x01/0x02 are taken by profile v1/v2)
//! [1]      flags           bit 0 = propagation enabled; the rest 0
//! [2..10]  u64 BE          timebase, unix seconds of the node's clock
//! [10..14] u32 BE          stamp_cost — PoW cost in bits
//! [14..22] u64 BE          max_file_bytes — largest file the node holds; 0 = none
//! [22..24] u16 BE          length of the name
//! [24..]   name            UTF-8, ≤ MAX_NODE_NAME_BYTES
//! ```
//!
//! TASK-336: `max_file_bytes` is the node's per-file limit for files it holds
//! for offline recipients; zero says it holds none. Free space is not
//! announced: it drifts, it would re-announce across the mesh, and it tells
//! everyone how loaded the node is. A full node refuses the upload instead.
//!
//! Tag `0x03` is chosen so that [`crate::profile::decode`] tells a PN card
//! apart from a profile and does not turn it into a "contact name" from garbage bytes.

/// Tag of PN `app_data`. It continues the numbering of [`crate::profile`] (`0x01` — profile
/// v1, `0x02` — v2), so a single byte separates all three formats.
pub const PN_APP_DATA_TAG: u8 = 0x03;

/// Bit "the node accepts and stores others' mail". Zero ⇒ the client must not
/// upload there (port of `node_state` from `LXMRouter.py:308`).
const FLAG_PROPAGATION_ENABLED: u8 = 0x01;

/// Ceiling on the node name in bytes (mirror of `profile::MAX_NAME_BYTES`).
const MAX_NODE_NAME_BYTES: usize = 128;

/// Minimum length of a PN card: tag + flags + timebase + cost + file limit +
/// name length.
const PN_MIN_LEN: usize = 1 + 1 + 8 + 4 + 8 + 2;

/// A parsed card of a propagation node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnAnnounce {
    /// The node accepts mail right now. `false` ⇒ do not upload.
    pub enabled: bool,
    /// Unix seconds of the node's clock at the moment the card was issued.
    pub timebase: u64,
    /// PoW cost in bits that the node requires for an upload
    /// (`config.propagation.stamp_cost`). The client must pay **that**, and not
    /// its own local number.
    pub stamp_cost: u32,
    /// TASK-336: the largest file, in plaintext bytes, the node holds for an
    /// offline recipient; 0 when it holds no files.
    pub max_file_bytes: u64,
    /// Node name for the UI. May be empty.
    pub name: String,
    /// TASK-824: the mark of the node's access policy
    /// ([`min_crypto::propagation::admission_mark`]); `None` from a node
    /// that does not carry one.
    pub admission_mark: Option<[u8; ADMISSION_MARK_LEN]>,
}

/// TASK-824: width of [`PnAnnounce::admission_mark`].
pub const ADMISSION_MARK_LEN: usize = min_crypto::propagation::ADMISSION_MARK_LEN;

/// TASK-824: a card from [`encode`] with the access mark after the name —
/// the first of the "newer build's fields" an older decoder skips
/// (TASK-685).
pub fn with_admission_mark(mut card: Vec<u8>, mark: [u8; ADMISSION_MARK_LEN]) -> Vec<u8> {
    card.extend_from_slice(&mark);
    card
}

/// Truncate at a char boundary (a copy of the approach from [`crate::profile`] — both
/// functions are local to their own formats; a shared helper would couple two wire modules).
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Assemble PN `app_data`.
pub fn encode(
    enabled: bool,
    timebase: u64,
    stamp_cost: u32,
    max_file_bytes: u64,
    name: &str,
) -> Vec<u8> {
    let name = truncate_bytes(name, MAX_NODE_NAME_BYTES).as_bytes();
    let mut out = Vec::with_capacity(PN_MIN_LEN + name.len());
    out.push(PN_APP_DATA_TAG);
    out.push(if enabled { FLAG_PROPAGATION_ENABLED } else { 0 });
    out.extend_from_slice(&timebase.to_be_bytes());
    out.extend_from_slice(&stamp_cost.to_be_bytes());
    out.extend_from_slice(&max_file_bytes.to_be_bytes());
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out
}

/// Parse PN `app_data`; bytes after the name are skipped. `None` — this is
/// **not** a PN card (a foreign tag, a short buffer, a name longer than the
/// buffer): the caller must treat it as
/// "the node said nothing about itself", and not substitute its own number. It never
/// panics — a foreign announce arrives at the input.
pub fn decode(app_data: &[u8]) -> Option<PnAnnounce> {
    if app_data.len() < PN_MIN_LEN || app_data[0] != PN_APP_DATA_TAG {
        return None;
    }
    let flags = app_data[1];
    let timebase = u64::from_be_bytes(app_data[2..10].try_into().ok()?);
    let stamp_cost = u32::from_be_bytes(app_data[10..14].try_into().ok()?);
    let max_file_bytes = u64::from_be_bytes(app_data[14..22].try_into().ok()?);
    let name_len = u16::from_be_bytes(app_data[22..24].try_into().ok()?) as usize;
    let end = PN_MIN_LEN.checked_add(name_len)?;
    // TASK-685 (M3): bytes after the name are a newer build's fields, skipped.
    if end > app_data.len() {
        return None;
    }
    let admission_mark = app_data
        .get(end..end + ADMISSION_MARK_LEN)
        .and_then(|b| <[u8; ADMISSION_MARK_LEN]>::try_from(b).ok());
    Some(PnAnnounce {
        enabled: flags & FLAG_PROPAGATION_ENABLED != 0,
        timebase,
        stamp_cost,
        max_file_bytes,
        name: String::from_utf8_lossy(&app_data[PN_MIN_LEN..end]).into_owned(),
        admission_mark,
    })
}

/// Whether the buffer is a PN card. A cheap tag check for places where
/// full parsing is unnecessary (for example [`crate::profile::decode`], so as not to
/// turn the node's card into a "contact name").
pub fn is_pn_app_data(app_data: &[u8]) -> bool {
    app_data.first() == Some(&PN_APP_DATA_TAG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_bytes_enabled_named() {
        // enabled, timebase = 0x0000_0000_6800_0000, cost = 10, name = "min"
        let enc = encode(true, 0x0000_0000_6800_0000, 10, 256 << 20, "min");
        assert_eq!(
            enc,
            vec![
                0x03, 0x01, // tag, flags
                0x00, 0x00, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, // timebase
                0x00, 0x00, 0x00, 0x0A, // stamp_cost = 10
                0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, // max_file_bytes = 256 MiB
                0x00, 0x03, b'm', b'i', b'n', // name
            ]
        );
    }

    #[test]
    fn golden_bytes_disabled_unnamed() {
        assert_eq!(
            encode(false, 0, 0, 0, ""),
            vec![
                0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn round_trip() {
        let src = PnAnnounce {
            enabled: true,
            timebase: 1_755_000_000,
            stamp_cost: 13,
            max_file_bytes: 1 << 30,
            name: "узел Ω".to_string(),
            admission_mark: None,
        };
        let dec = decode(&encode(
            src.enabled,
            src.timebase,
            src.stamp_cost,
            src.max_file_bytes,
            &src.name,
        ))
        .unwrap();
        assert_eq!(dec, src);
    }

    /// TASK-824: the access mark rides after the name, where a decoder of
    /// TASK-685 skips a newer build's fields: a card with the mark reads the
    /// same as without it, the mark aside, and is still a PN card and not a
    /// profile. The bytes are written out, not built by the same encoder.
    #[test]
    fn a_card_with_the_access_mark_reads_the_same_to_an_older_decoder() {
        let without = encode(true, 0x6800_0000, 10, 0, "min");
        let with = with_admission_mark(without.clone(), [0xA1; ADMISSION_MARK_LEN]);
        let mut golden = vec![
            0x03, 0x01, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0, 0, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
            0x03, b'm', b'i', b'n',
        ];
        assert_eq!(without, golden);
        golden.extend_from_slice(&[0xA1; ADMISSION_MARK_LEN]);
        assert_eq!(with, golden);
        let (old, new) = (decode(&without).unwrap(), decode(&with).unwrap());
        assert_eq!(new.admission_mark, Some([0xA1; ADMISSION_MARK_LEN]));
        assert_eq!(old.admission_mark, None);
        assert_eq!(
            PnAnnounce {
                admission_mark: None,
                ..new
            },
            old
        );
        assert!(is_pn_app_data(&with));
        assert_eq!(crate::profile::decode(&with).name, "", "not a contact name");
        // A newer field after the mark is skipped too.
        let mut later = with.clone();
        later.push(0x77);
        assert_eq!(
            decode(&later).unwrap().admission_mark,
            Some([0xA1; ADMISSION_MARK_LEN])
        );
    }

    /// A user profile must not be read as a PN card — otherwise a client would
    /// take a "cost" from random bytes of a foreign name.
    #[test]
    fn profile_app_data_is_not_pn() {
        let profile = crate::profile::encode("alice", "hi", None);
        assert!(decode(&profile).is_none());
        assert!(!is_pn_app_data(&profile));
    }

    /// And vice versa: a PN card must not turn into a contact name.
    #[test]
    fn pn_app_data_is_not_a_profile_name() {
        let pn = encode(true, 1, 10, 0, "node-c");
        let p = crate::profile::decode(&pn);
        assert_eq!(p.name, "", "PN card is not a contact name");
        assert_eq!(p.status, "");
        assert!(p.mlkem_prekey.is_none());
    }

    #[test]
    fn truncated_or_inconsistent_buffers_are_rejected() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[0x03]).is_none());
        // The name length exceeds the remainder of the buffer.
        let mut bad = encode(true, 1, 2, 3, "abc");
        bad[PN_MIN_LEN - 1] = 0xFF;
        assert!(decode(&bad).is_none());
        // Trailing bytes beyond the declared name are a newer build's fields,
        // not an inconsistency: `a_pn_card_with_trailing_bytes_decodes`.
    }

    /// TASK-685 (M3): a newer build may append fields after the name; the
    /// first build reads the card it knows and skips the rest.
    #[test]
    fn a_pn_card_with_trailing_bytes_decodes() {
        let card = encode(true, 1_755_000_000, 13, 1 << 30, "узел");
        let extended = [&card[..], &[0xEE, 0x00, 0xFF][..]].concat();
        assert_eq!(decode(&extended), decode(&card));
        assert!(decode(&card).is_some(), "control: the card itself parses");
    }

    #[test]
    fn name_truncation_respects_char_boundary() {
        let long = "я".repeat(100);
        let dec = decode(&encode(true, 0, 0, 0, &long)).unwrap();
        assert!(dec.name.len() <= MAX_NODE_NAME_BYTES);
        assert!(!dec.name.contains('\u{FFFD}'));
        assert!(long.starts_with(&dec.name));
    }

    /// A card must fit into one announce alongside the signature — it travels
    /// not as a separate packet.
    #[test]
    fn pn_app_data_is_small() {
        assert_eq!(
            encode(true, u64::MAX, u32::MAX, u64::MAX, "").len(),
            PN_MIN_LEN
        );
        assert!(encode(true, 1, 10, 1, &"x".repeat(200)).len() <= PN_MIN_LEN + MAX_NODE_NAME_BYTES);
        // `ANNOUNCE-SEND-NO-MTU-GATE`: the second producer of the card's `app_data` —
        // and its worst case fits the wire budget (175 + 152 = 327 at
        // 499, 475 before TASK-636). It is checked here, not by eye: the user profile's same calculation
        // diverged from the budget by 91 B and was a defect.
        let worst = PN_MIN_LEN + MAX_NODE_NAME_BYTES;
        assert!(
            min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + worst
                <= min_packet::mtu::ORIGINATOR_WIRE_MAX
        );
    }
}
