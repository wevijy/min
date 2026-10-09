// SPDX-License-Identifier: Apache-2.0
//! MSGR-PROFILE wire codec: serialisation of the self profile (display name + status
//! + PQ-BODY-1 B.3 offline ML-KEM pre-key) into the announce `app_data`.
//!
//! Format v2 (`[0x02][u16 name_len BE][name][u16 status_len BE][status]
//! [u16 prekey_len BE][prekey]`) is versioned by a tag in the first byte. `0x02` —
//! a control character that never occurs as the first byte of a UTF-8 display name, so
//! [`decode`] reliably tells the structured format apart from a legacy plain-name announce
//! (name only, no tag) and from the earlier v1 (`0x01`, no pre-key). An error/
//! length mismatch while parsing → legacy fallback (the whole buffer = the name, status
//! is empty, pre-key None) — the receiver does not panic on a broken or foreign app_data.
//!
//! **B.3 pre-key:** `prekey` = static ML-KEM-1024 encapsulation key (1568B,
//! [`min_ratchet::pqxdh::MLKEM1024_EK_LEN`]) — a public offline pre-key, by
//! which the sender seals the offline PQ envelope (P3-C). `prekey_len=0` ⇒
//! the peer did not declare a pre-key (`None`). A wrong length ⇒ the pre-key is ignored
//! (fail-safe), the profile stays valid.
//!
//! A wrapped node appends a fourth field, its
//! [`EndpointHint`]; user announces never carry it, so their bytes are unchanged.
//!
//! `encode`/`decode` are symmetric and covered by round-trip + golden-vector tests
//! (the single source of the byte form is this module).

use std::net::{IpAddr, SocketAddr};

use min_ratchet::pqxdh::MLKEM1024_EK_LEN;

/// Profile version tag v1 (display name + status, no pre-key). Accepted on
/// receive for backward compatibility; no longer emitted on send.
const PROFILE_V1: u8 = 0x01;

/// Profile version tag v2 (v1 + offline ML-KEM pre-key). Emitted on send.
const PROFILE_V2: u8 = 0x02;

/// Upper bound of the display name in bytes: truncation at a char boundary on send
/// ([`encode`]) and on ALL receive branches ([`decode`], v1 and v2).
/// `PROFILE-V2-NAME-NO-RX-CAP`: previously the ceiling stood only on send and in the
/// legacy branch, so a foreign name in v1/v2 arrived at ≈508 B — our decoder
/// was more lenient than our own format.
const MAX_NAME_BYTES: usize = 128;

/// Upper bound of the status in bytes (similar to [`MAX_NAME_BYTES`]).
const MAX_STATUS_BYTES: usize = 256;

/// Overhead bytes of profile v2: tag + three `u16` lengths.
const PROFILE_V2_OVERHEAD: usize = 1 + 2 + 2 + 2;

/// `ANNOUNCE-SEND-NO-MTU-GATE`: how much `app_data` fits into a card that the
/// relay is still able to retransmit.
///
/// Both earlier ceilings (128 for the name + 256 for the status) were chosen against the
/// RECEIVE ceiling `announce::MAX_APP_DATA_LEN` = 512, and they fit into it: 391 B.
/// But the receive ceiling answers another question: it concerns a foreign packet. The wire
/// budget is stricter: the whole card = 175 B of header + `app_data`, and the relay must
/// fit it into [`min_packet::mtu::ORIGINATOR_WIRE_MAX`] = 475 B (MTU minus
/// the IFAC byte minus 24 B of transport_id, which the relay APPENDS). 175 + 391 =
/// 566 — 91 B more than we ourselves are ready to carry further.
///
/// Computed from the constants, not written as a number: if the MTU or the card header
/// shifts, the budget shifts with it and does not silently drift apart.
const ANNOUNCE_APP_DATA_BUDGET: usize =
    min_packet::mtu::ORIGINATOR_WIRE_MAX - min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1;

/// The peer's profile, extracted from the announce `app_data`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// Display name (RNS convention for app_data). May be empty.
    pub name: String,
    /// MSGR-PROFILE: the peer's status/signature. Empty if the peer did not set it or
    /// sent a legacy plain-name announce.
    pub status: String,
    /// PQ-BODY-1 B.3: the peer's static ML-KEM-1024 offline pre-key (1568B), if
    /// it declared one in the announce (v2). `None` — legacy/v1 announce or a wrong
    /// length. The consumer (P3-C offline-seal) encrypts the offline envelope with it.
    pub mlkem_prekey: Option<Vec<u8>>,
    /// Where a wrapped node listens now, if it said so.
    pub endpoint: Option<EndpointHint>,
}

/// An endpoint hint: "the node with this `w` key listens at `addr`". It rides in
/// the signed announce, so a node whose home IP rotates stays reachable for
/// everyone who saved its link. Trust comes from the key, not the announce:
/// the client adopts `addr` only after the wrapper handshake there succeeds,
/// which only the holder of `node_key` can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointHint {
    /// The node's static wrapper key — the `<pub>` of its `w=n1.`/`w=t1.`.
    pub node_key: [u8; 32],
    /// The public address to reach it at.
    pub addr: SocketAddr,
}

/// Hint body: key + port + IPv4 / IPv6 octets.
const ENDPOINT_HINT_V4_LEN: usize = 32 + 2 + 4;
const ENDPOINT_HINT_V6_LEN: usize = 32 + 2 + 16;

impl EndpointHint {
    fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENDPOINT_HINT_V6_LEN);
        out.extend_from_slice(&self.node_key);
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        match self.addr.ip() {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
        out
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        let ip = match raw.len() {
            ENDPOINT_HINT_V4_LEN => IpAddr::from(<[u8; 4]>::try_from(&raw[34..]).ok()?),
            ENDPOINT_HINT_V6_LEN => IpAddr::from(<[u8; 16]>::try_from(&raw[34..]).ok()?),
            _ => return None,
        };
        Some(Self {
            node_key: raw[..32].try_into().ok()?,
            addr: SocketAddr::new(ip, u16::from_be_bytes([raw[32], raw[33]])),
        })
    }
}

/// Truncate `s` to at most `max` bytes at a char boundary (without a "ragged"
/// UTF-8). Returns a slice of the original string.
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    // Find the largest char boundary ≤ max.
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Write a field `[u16 len BE][bytes]` into `out`.
fn write_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encode `(name, status, mlkem_prekey)` into app_data of format v2.
/// `name`/`status` are truncated to [`MAX_NAME_BYTES`]/[`MAX_STATUS_BYTES`] at a
/// char boundary. `mlkem_prekey` (`None` ⇒ `prekey_len=0`) is the static
/// ML-KEM pre-key (exactly [`MLKEM1024_EK_LEN`] bytes are expected). The format is single
/// (the tag is always set), so all announce sites are byte-identical for
/// the same input.
pub fn encode(name: &str, status: &str, mlkem_prekey: Option<&[u8]>) -> Vec<u8> {
    encode_with_endpoint(name, status, mlkem_prekey, None)
}

/// [`encode`] plus an optional [`EndpointHint`] as a fourth `[u16 len]` field
/// after the pre-key. Without a hint the bytes are exactly [`encode`]'s; with
/// one, the status gives up the hint's bytes so the announce still fits the
/// relay budget.
pub fn encode_with_endpoint(
    name: &str,
    status: &str,
    mlkem_prekey: Option<&[u8]>,
    endpoint: Option<&EndpointHint>,
) -> Vec<u8> {
    let hint = endpoint.map(|h| h.to_bytes());
    let hint_len = hint.as_ref().map_or(0, |h| 2 + h.len());
    let name = truncate_bytes(name, MAX_NAME_BYTES).as_bytes();
    let prekey = mlkem_prekey.unwrap_or(&[]);
    // `ANNOUNCE-SEND-NO-MTU-GATE`: the status takes what is left of the wire budget
    // after the name and the pre-key. It is exactly this that is cut: the name is what
    // the counterpart recognises by, while the status is an appendix. The budget is counted
    // from the ACTUAL length of the name, not from its ceiling, so for an ordinary user
    // with a short name the status is not shortened at all.
    //
    // The pre-key is deliberately NOT in the budget: it is 1568 B long, and no
    // truncation of the status will bring a card with it back into the budget (a trap
    // for this case — in `worst_case_profile_fits_announce_app_data_cap`). Subtracting it
    // would mean silently erasing the status where that saves nothing —
    // checked by the test `round_trip_name_status_prekey`, which turned red on such a
    // revision.
    let status_budget = ANNOUNCE_APP_DATA_BUDGET
        .saturating_sub(PROFILE_V2_OVERHEAD + name.len() + hint_len)
        .min(MAX_STATUS_BYTES);
    let status = truncate_bytes(status, status_budget).as_bytes();
    let mut out =
        Vec::with_capacity(1 + 2 + name.len() + 2 + status.len() + 2 + prekey.len() + hint_len);
    out.push(PROFILE_V2);
    write_field(&mut out, name);
    write_field(&mut out, status);
    write_field(&mut out, prekey);
    if let Some(hint) = hint {
        write_field(&mut out, &hint);
    }
    out
}

/// Decode app_data into a [`Profile`]. Order: an empty buffer → an empty
/// profile; tag `0x02` → v2; tag `0x01` → v1 (pre-key `None`); otherwise (or on a
/// length mismatch) → legacy fallback (the whole buffer = the UTF-8 lossy name,
/// status empty, pre-key `None`). Never panics.
pub fn decode(app_data: &[u8]) -> Profile {
    if app_data.is_empty() {
        return Profile::default();
    }
    // `PKT-F10d` G6: a propagation-node card (tag `0x03`) is not a
    // user profile. Without this branch it would fall into the legacy fallback and become a
    // "contact name" made of garbage bytes, because the fallback accepts ANY
    // unrecognised buffer.
    if crate::pn_announce::is_pn_app_data(app_data) {
        return Profile::default();
    }
    // A channel pointer (tag `0x04`) is not a profile either.
    if crate::channel_card::is_channel_app_data(app_data) {
        return Profile::default();
    }
    match app_data[0] {
        PROFILE_V2 => {
            if let Some(p) = decode_v2(&app_data[1..]) {
                return p;
            }
        }
        PROFILE_V1 => {
            if let Some(p) = decode_v1(&app_data[1..]) {
                return p;
            }
        }
        _ => {}
    }
    // Tag not recognised / body broken — legacy fallback. The name is truncated by the same
    // ceiling as on send: in this branch there is NO field framing at all, the length of the
    // name = the length of the whole foreign buffer. `min_packet::announce::MAX_APP_DATA_LEN`
    // has already bounded it, but this branch answers for itself with its own format — `decode`
    // is public and is called on raw foreign bytes.
    //
    // `PROFILE-V2-NAME-NO-RX-CAP` (that very "separate line"): the v1/v2 branches now
    // cut with the same ceilings. The earlier argument "the name there is framed by
    // `read_field`, so it is bounded by the buffer" is true as a statement about memory,
    // but the ceiling is needed not against DoS: `MAX_NAME_BYTES` is the bound of OUR
    // format, and accepting a value that our own encoder would never
    // produce means demanding the cap from every consumer separately
    // (the Android list, CLI, a future web) — that is, the same cap in N places.
    let lossy = String::from_utf8_lossy(app_data);
    Profile {
        name: truncate_bytes(&lossy, MAX_NAME_BYTES).to_owned(),
        status: String::new(),
        mlkem_prekey: None,
        endpoint: None,
    }
}

/// Parse the v1 body (`[u16 name_len][name][u16 status_len][status]`).
/// `None` on any overrun of the buffer — the caller will do the fallback.
fn decode_v1(body: &[u8]) -> Option<Profile> {
    let mut cursor = 0usize;
    let name = read_field(body, &mut cursor)?;
    let status = read_field(body, &mut cursor)?;
    // The buffer must be consumed exactly — otherwise the format is suspicious.
    if cursor != body.len() {
        return None;
    }
    Some(Profile {
        name: capped_name(name),
        status: capped_status(status),
        mlkem_prekey: None,
        endpoint: None,
    })
}

/// Parse the v2 body (v1 fields + `[u16 prekey_len][prekey]` + optional
/// `[u16 len][endpoint hint]`). A wrong length
/// of the pre-key ⇒ `mlkem_prekey = None` (fail-safe), the profile stays valid;
/// the same for a hint of a length no address family has.
fn decode_v2(body: &[u8]) -> Option<Profile> {
    let mut cursor = 0usize;
    let name = read_field(body, &mut cursor)?;
    let status = read_field(body, &mut cursor)?;
    let prekey = read_field(body, &mut cursor)?;
    let endpoint = if cursor < body.len() {
        EndpointHint::from_bytes(read_field(body, &mut cursor)?)
    } else {
        None
    };
    if cursor != body.len() {
        return None;
    }
    let mlkem_prekey = match prekey.len() {
        0 => None,
        MLKEM1024_EK_LEN => Some(prekey.to_vec()),
        // Wrong length: ignore the pre-key, but the profile (name/status) is valid.
        _ => None,
    };
    Some(Profile {
        name: capped_name(name),
        status: capped_status(status),
        mlkem_prekey,
        endpoint,
    })
}

/// Foreign bytes → a string under our ceiling. Truncation at a char boundary, so
/// a multibyte character is not torn in half (otherwise `from_utf8_lossy` would substitute
/// U+FFFD and the "truncation" would change the last visible character).
fn capped_name(raw: &[u8]) -> String {
    truncate_bytes(&String::from_utf8_lossy(raw), MAX_NAME_BYTES).to_owned()
}

/// Mirror of [`capped_name`] for the status.
fn capped_status(raw: &[u8]) -> String {
    truncate_bytes(&String::from_utf8_lossy(raw), MAX_STATUS_BYTES).to_owned()
}

/// Read `[u16 len BE][len bytes]` from `buf` starting at `*cursor`,
/// advancing the cursor. `None` when bytes are short.
fn read_field<'a>(buf: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let start = *cursor;
    let len_end = start.checked_add(2)?;
    if len_end > buf.len() {
        return None;
    }
    let len = u16::from_be_bytes([buf[start], buf[start + 1]]) as usize;
    let data_end = len_end.checked_add(len)?;
    if data_end > buf.len() {
        return None;
    }
    *cursor = data_end;
    Some(&buf[len_end..data_end])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid pre-key placeholder (deterministic 1568 B).
    fn fake_prekey() -> Vec<u8> {
        (0..MLKEM1024_EK_LEN).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_trip_name_status_prekey() {
        let pk = fake_prekey();
        let enc = encode("Алиса", "на связи 🛰", Some(&pk));
        let dec = decode(&enc);
        assert_eq!(dec.name, "Алиса");
        assert_eq!(dec.status, "на связи 🛰");
        assert_eq!(dec.mlkem_prekey.as_deref(), Some(pk.as_slice()));
    }

    #[test]
    fn round_trip_no_prekey() {
        let enc = encode("bob", "", None);
        let dec = decode(&enc);
        assert_eq!(dec.name, "bob");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn golden_vector_v2_no_prekey() {
        // "ab" (name) + "" (status) + no prekey: tag 0x02, len=2 "ab", len=0, len=0.
        assert_eq!(
            encode("ab", "", None),
            vec![0x02, 0x00, 0x02, b'a', b'b', 0x00, 0x00, 0x00, 0x00]
        );
        // "a" + "hi" + no prekey.
        assert_eq!(
            encode("a", "hi", None),
            vec![0x02, 0x00, 0x01, b'a', 0x00, 0x02, b'h', b'i', 0x00, 0x00]
        );
    }

    #[test]
    fn golden_vector_v2_prekey_framing() {
        // A 3-byte pre-key (the test covers only length framing, not crypto).
        let enc = encode("x", "", Some(&[0xAA, 0xBB, 0xCC]));
        assert_eq!(
            enc,
            vec![0x02, 0x00, 0x01, b'x', 0x00, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC]
        );
    }

    #[test]
    fn prekey_wrong_length_ignored_profile_valid() {
        // v2 with a pre-key of wrong length (3 B ≠ 1568) ⇒ mlkem_prekey None,
        // name/status intact.
        let enc = encode("carol", "hi", Some(&[1, 2, 3]));
        let dec = decode(&enc);
        assert_eq!(dec.name, "carol");
        assert_eq!(dec.status, "hi");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn decode_v1_still_supported() {
        // The earlier v1 byte format (tag 0x01, no prekey field) is read,
        // pre-key None. We assemble v1 by hand (encode no longer emits it).
        let v1 = vec![0x01, 0x00, 0x03, b'i', b'v', b'a', 0x00, 0x00];
        let dec = decode(&v1);
        assert_eq!(dec.name, "iva");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn legacy_plain_name_fallback() {
        // Old announce: app_data = the raw UTF-8 name without a tag.
        let legacy = "carol".as_bytes();
        let dec = decode(legacy);
        assert_eq!(dec.name, "carol");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn empty_buffer_is_empty_profile() {
        assert_eq!(decode(&[]), Profile::default());
    }

    #[test]
    fn truncation_respects_char_boundary() {
        // Multibyte characters: truncation does not tear the UTF-8.
        let long_name = "я".repeat(100); // 200 B > MAX_NAME_BYTES(128)
        let enc = encode(&long_name, "", None);
        let dec = decode(&enc);
        assert!(dec.name.len() <= MAX_NAME_BYTES);
        assert!(!dec.name.contains('\u{FFFD}'));
        assert!(long_name.starts_with(&dec.name));
    }

    #[test]
    fn corrupt_v2_body_falls_back_to_legacy() {
        // Tag 0x02, but the declared name length overruns the buffer.
        let corrupt = vec![0x02, 0xFF, 0xFF, b'x'];
        let dec = decode(&corrupt);
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    /// The legacy branch truncates the name by the same ceiling as sending. Before the fix it
    /// did `from_utf8_lossy` over the WHOLE foreign buffer: "the contact name"
    /// became everything that fit into the announce (and 64 KiB fit).
    /// Assemble the profile body BY HAND, bypassing [`encode`]: it truncates on send,
    /// so an overgrown name cannot be expressed through it. This is exactly how a
    /// foreign node with a different implementation would send it.
    fn handmade(tag: u8, name: &[u8], status: &[u8], prekey: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        for f in [name, status, prekey] {
            out.extend_from_slice(&(f.len() as u16).to_be_bytes());
            out.extend_from_slice(f);
        }
        if tag == PROFILE_V1 {
            out.truncate(1 + 2 + name.len() + 2 + status.len());
        }
        out
    }

    /// `PROFILE-V2-NAME-NO-RX-CAP`: a name from a foreign v2 must be cut by the same
    /// ceiling as on send. Before the fix ≈508 B arrived here.
    #[test]
    fn v2_name_and_status_are_capped_on_receive() {
        let long_name = "n".repeat(500);
        let long_status = "s".repeat(500);
        let raw = handmade(
            PROFILE_V2,
            long_name.as_bytes(),
            long_status.as_bytes(),
            &[],
        );

        let p = decode(&raw);
        assert_eq!(
            p.name.len(),
            MAX_NAME_BYTES,
            "the name must be under the ceiling"
        );
        assert_eq!(p.status.len(), MAX_STATUS_BYTES, "the status too");
    }

    /// The same ceiling on the v1 branch: the class is common, there are two sites.
    #[test]
    fn v1_name_and_status_are_capped_on_receive() {
        let raw = handmade(
            PROFILE_V1,
            "n".repeat(400).as_bytes(),
            "s".repeat(400).as_bytes(),
            &[],
        );
        let p = decode(&raw);
        assert_eq!(p.name.len(), MAX_NAME_BYTES);
        assert_eq!(p.status.len(), MAX_STATUS_BYTES);
    }

    /// Control arm: the cap must not touch normal values. Without it
    /// "cut everything to zero" would pass the tests above.
    #[test]
    fn short_name_survives_the_receive_cap_untouched() {
        let raw = handmade(PROFILE_V2, "алиса".as_bytes(), "на связи".as_bytes(), &[]);
        let p = decode(&raw);
        assert_eq!(p.name, "алиса");
        assert_eq!(p.status, "на связи");
    }

    /// Truncating a foreign name must cut at a char boundary: otherwise the last
    /// multibyte character would turn into U+FFFD, that is, the cap would CHANGE the
    /// visible name rather than shorten it.
    #[test]
    fn receive_cap_does_not_split_a_multibyte_char() {
        // U+044F = 2 bytes; 100 of them = 200 B > 128.
        let raw = handmade(PROFILE_V2, "я".repeat(100).as_bytes(), b"", &[]);
        let p = decode(&raw);
        assert!(p.name.len() <= MAX_NAME_BYTES);
        assert!(
            !p.name.contains('\u{FFFD}'),
            "truncation split a character in half: {:?}",
            p.name
        );
        assert!(p.name.chars().all(|c| c == 'я'));
    }

    #[test]
    fn legacy_fallback_name_is_capped_at_max_name_bytes() {
        let legacy = "я".repeat(200); // 400 B of raw UTF-8 without a tag
        let dec = decode(legacy.as_bytes());
        assert_eq!(
            dec.name.len(),
            128,
            "exactly the ceiling: 64 characters of 2 bytes each"
        );
        assert!(
            !dec.name.contains('\u{FFFD}'),
            "truncation does not split UTF-8"
        );
        assert!(legacy.starts_with(&dec.name));
        assert_eq!(dec.status, "");
    }

    /// The only non-circular link between the receive ceiling of announce
    /// (`min_packet`, a crate BELOW in the dependency order — it cannot refer to us)
    /// and what our sender is actually able to emit.
    ///
    /// The numbers are spelled out: 1 B tag + (2+128) name + (2+165) status + (2+0)
    /// of pre-key = 300 B against a receive ceiling of 512. Raise [`MAX_NAME_BYTES`]
    /// by more than this margin and our own cards stop being accepted by the network;
    /// the test will say so, not the user.
    ///
    /// `ANNOUNCE-SEND-NO-MTU-GATE`: it was 391 B, because the status was cut by the
    /// ceiling of 256, chosen against the receive ceiling. Now it is cut by the
    /// WIRE BUDGET ([`ANNOUNCE_APP_DATA_BUDGET`] = 300), and the worst case hits
    /// exactly that — and `worst_case_announce_fits_the_relay_budget` guards this
    /// from the side of the assembled packet.
    #[test]
    fn worst_case_profile_fits_announce_app_data_cap() {
        let enc = encode(&"x".repeat(1000), &"y".repeat(1000), None);
        assert_eq!(enc.len(), 300);
        assert_eq!(enc.len(), ANNOUNCE_APP_DATA_BUDGET);
        assert_eq!(enc.len(), PROFILE_V2_OVERHEAD + MAX_NAME_BYTES + 165);
        assert_eq!(min_packet::announce::MAX_APP_DATA_LEN, 512);
        assert!(enc.len() < min_packet::announce::MAX_APP_DATA_LEN);

        // A short name does not shorten the status: the budget is counted from the actual
        // length of the name, so an ordinary user does not lose the former 256 B.
        let short_name = encode("ann", &"y".repeat(1000), None);
        assert_eq!(short_name.len(), PROFILE_V2_OVERHEAD + 3 + MAX_STATUS_BYTES);
        assert!(min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + short_name.len() <= 475);

        // Today's real card: 12 B app_data ⇒ 187 B on the wire
        // (measured by `line_convergence`, see `min_packet::announce`).
        assert_eq!(encode("alice", "", None).len(), 12);
        assert_eq!(
            min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + 12,
            187,
            "the ceiling must be clearly above what we send"
        );

        // A trap for the future: with a pre-key the profile does NOT fit the receive ceiling
        // (1959 > 512). Today this affects no one — the announce sites after
        // `ANNOUNCE-A5` pass `None`, and the pre-key travels in the PQ bundle. But if
        // someone returns it to the card, every recipient will reject it, and the path
        // will not be learned anywhere. Let the assert say so, not the field network.
        let with_prekey = encode("alice", "", Some(&vec![0u8; MLKEM1024_EK_LEN]));
        assert_eq!(with_prekey.len(), 1580);
        assert!(with_prekey.len() > min_packet::announce::MAX_APP_DATA_LEN);
    }

    /// `ANNOUNCE-SEND-NO-MTU-GATE`: the second non-circular link — between the profile and
    /// the WIRE BUDGET. The receive ceiling (512) answers another question: it
    /// is about a foreign packet. Here what is checked is our own: a card that
    /// we are able to emit must be carried by the relay.
    #[test]
    fn worst_case_announce_fits_the_relay_budget() {
        let me = min_identity::PrivateIdentity::generate();
        let dest =
            min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let app_data = encode(&"x".repeat(1000), &"y".repeat(1000), None);
        let wire = min_packet::AnnouncePacket::build(&me, &dest, [0x11; 10], &app_data).to_bytes();
        assert!(
            min_packet::mtu::ensure_relayable(&wire).is_ok(),
            "the maximum-profile card is {} B against a budget of {} B: we are able to emit an \
                announce that we ourselves would not re-relay",
            wire.len(),
            min_packet::mtu::ORIGINATOR_WIRE_MAX,
        );
    }

    #[test]
    fn real_prekey_length_roundtrip() {
        // A full-size (1568 B) pre-key round-trips as Some.
        let pk = fake_prekey();
        assert_eq!(pk.len(), MLKEM1024_EK_LEN);
        let dec = decode(&encode("d", "s", Some(&pk)));
        assert_eq!(dec.mlkem_prekey.as_deref(), Some(pk.as_slice()));
    }

    fn hint(addr: &str) -> EndpointHint {
        EndpointHint {
            node_key: [0x5a; 32],
            addr: addr.parse().unwrap(),
        }
    }

    /// A node's signed announce names where it listens now.
    #[test]
    fn endpoint_hint_round_trips_for_both_families() {
        for addr in ["203.0.113.7:4242", "[2001:db8::1]:65535"] {
            let enc = encode_with_endpoint("node", "up", None, Some(&hint(addr)));
            let dec = decode(&enc);
            assert_eq!(dec.name, "node");
            assert_eq!(dec.status, "up");
            assert_eq!(dec.endpoint, Some(hint(addr)), "{addr}");
        }
    }

    /// No hint ⇒ the very bytes every user announce carries today.
    #[test]
    fn no_endpoint_hint_keeps_the_profile_bytes() {
        assert_eq!(
            encode_with_endpoint("alice", "hi", None, None),
            encode("alice", "hi", None)
        );
        assert_eq!(decode(&encode("alice", "hi", None)).endpoint, None);
    }

    /// The hint comes out of the status budget, never past the relay budget.
    #[test]
    fn worst_case_profile_with_endpoint_hint_fits_the_budget() {
        let enc = encode_with_endpoint(
            &"x".repeat(1000),
            &"y".repeat(1000),
            None,
            Some(&hint("[2001:db8::1]:65535")),
        );
        assert_eq!(enc.len(), ANNOUNCE_APP_DATA_BUDGET);
        let dec = decode(&enc);
        assert_eq!(dec.name.len(), MAX_NAME_BYTES);
        assert_eq!(dec.endpoint, Some(hint("[2001:db8::1]:65535")));
    }

    /// A hint of a length no family has is dropped; the profile stays.
    #[test]
    fn malformed_endpoint_hint_is_ignored() {
        let mut enc = encode("node", "up", None);
        enc.extend_from_slice(&[0, 3, 1, 2, 3]);
        let dec = decode(&enc);
        assert_eq!(dec.name, "node");
        assert_eq!(dec.status, "up");
        assert_eq!(dec.endpoint, None);
    }
}
