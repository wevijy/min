// SPDX-License-Identifier: Apache-2.0
//! Wire of the secure path (MLS over Link) and its size gates.
//!
//! The classic single-packet builders lived here until TASK-170 step 6d: a
//! single packet now goes only under a pair (`pair::send::seal_for_peer`,
//! `plans/pq-pair-envelope.md` §8).

use min_packet::{mtu, DataPacket};
use thiserror::Error;
use tracing::warn;

/// Refusal to build a secure-path frame.
#[derive(Debug, Error)]
pub enum SenderError {
    /// `PKT-F21`: the stored ciphertext is larger than what could ever go out
    /// in one packet ⇒ the first send carried it as a Resource, and a retry must
    /// do the same: "the path was chosen wrongly", not "the packet outgrew the MTU"
    /// (an ordinary message at the gate has already outgrown it, and that is normal).
    #[error("retry frame {len} B belongs to the Resource path (single-packet cap {max} B)")]
    RetryFrameBelongsToResource {
        /// Length of the stored ciphertext, in bytes.
        len: usize,
        /// The single-packet ceiling it exceeded, [`SECURE_RETRY_FRAME_MAX`].
        max: usize,
    },
}

/// Ceiling of the LXMF BODY on the secure path (MLS-over-Link), at which sending
/// fails honestly with `Failed` instead of a silent opportunistic fallback.
///
/// This is the **attachment** gate, not the MTU, and the name now says so. The former
/// (`OPPORTUNISTIC_LXMF_MAX`) lied twice: the path is not opportunistic but secure, and
/// it was compared with something other than at the third call site: there the literal measured
/// the whole wire, here the open LXMF; these are different quantities (on the opportunistic
/// they differ by 100 B, on the secure one by 206). The constant was renamed, not
/// "updated", so the compiler would lead to all the sites: the old name survived the
/// migration of `ADDRESS_LEN` 16 → 24 precisely because it was bumped in place.
///
/// **`PKT-F12-mtu-policy`: this is NO LONGER a refusal threshold, but the branch point
/// of the transport.** Exceeding it moves the body into a Resource over the same
/// secure Link (with the same MLS ciphertext; the cryptographic class is not lowered).
/// The refusal lives on — at the ceiling of `min_resource::consts::MAX_EFFICIENT_SIZE`.
///
/// `SECURE-BODY-GATE-PAST-RELAY-MTU`: the gate is the packet budget, derived:
/// `mtu::LINK_MDU` minus the measured MLS overhead, 292 B of LXMF wire (268
/// before TASK-636 reclaimed the relay reserve). It was
/// 440 B, kept while exceeding it meant a refusal; once it meant a Resource and
/// the relay began to drop oversize packets (`RELAY-OVERSIZE`), a body of
/// 269..440 B went as one packet of 476..647 B, crossed no relay and was
/// retried forever. The packet a body at the gate makes is exactly
/// `mtu::ORIGINATOR_WIRE_MAX` (`secure_path_overhead_is_measured`).
pub const SECURE_BODY_LXMF_MAX: usize =
    mtu::LINK_MDU - crate::ratchet_session::MLS_APP_OVERHEAD_MAX;

/// Build the wire of a ratchet packet (MLS-over-Link): `seal_link` → `DataPacket`
/// to `link_id` → bytes.
///
/// The three call sites in `node_loop` repeated these two lines verbatim; merged into
/// one function not for brevity, but so that the secure path — today the main one —
/// has ONE point where anyone looks at the packet size at all. Before `PKT-F12` there
/// was not a single one, and the overhead of 206 B (Link header 19 + seal 42 + MLS
/// ≈145) was not noticed anywhere.
pub fn build_ratchet_datapacket(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Vec<u8> {
    let wrapped = min_crypto::seal_link(
        link_key,
        link_id,
        dir,
        min_packet::CONTEXT_RATCHET,
        wrapper_flags,
        plain,
    );
    let packet = DataPacket::new_for_link(*link_id, wrapped, min_packet::CONTEXT_RATCHET);
    let wire = packet.to_bytes();
    if let Err(e) = mtu::ensure_relayable(&wire) {
        warn!(
            body = plain.len(),
            len = e.len,
            budget = e.max,
            "PKT-F12: secure packet over the size budget (MLS-over-Link overhead ≈206 B)"
        );
    }
    wire
}

/// `PKT-F21`: the ceiling of the STORED ciphertext that could still go out in one
/// Link packet.
///
/// A mirror of [`SECURE_BODY_LXMF_MAX`] on the other side of encryption. The first
/// send chooses the transport by the OPEN LXMF wire (`PKT-F12-mtu-policy`:
/// above the gate — a Resource over the same secure Link), while the retry from the
/// delivery tick gets only the ciphertext, and it has no open body — it
/// lives in the sealed column; this path exists precisely for working with a locked DEK.
/// Therefore the boundary is derived via the measured MLS overhead, not guessed.
///
/// There is deliberately no margin here: a frame above the ceiling COULD NOT have been sent
/// as one packet the first time, a frame at or below the ceiling could. The boundary is exact, and
/// its only weak point is this — if the MLS overhead changes, the test
/// `secure_path_overhead_is_measured` will fail before it becomes visible on the
/// wire.
pub const SECURE_RETRY_FRAME_MAX: usize =
    SECURE_BODY_LXMF_MAX + crate::ratchet_session::MLS_APP_OVERHEAD_MAX;

/// `PKT-F21`: the same assembly as [`build_ratchet_datapacket`], but a frame that the
/// first send would have carried into a Resource — is a **refusal**, not a log entry.
///
/// It has exactly one reader — the retry path of the delivery tick. The difference from
/// direct sending is fundamental: there the choice of transport is still ahead, here it
/// has already been made, and sending the same body as one Link packet would silently
/// cancel it.
///
/// The observed cost of such a retry is not the "extra fragments" that
/// [`build_ratchet_datapacket`] deliberately neglects on the direct path. Measurement `PKT-F21`
/// (`attachment_e2e`, a 200 KB attachment): a 200 358 B frame went into `broadcast`, and
/// after 4 ms BOTH loopback TCP connections broke — and with them died the
/// Resource transfer of this same message in flight. From the outside it read as
/// "the first transfer stalled at zero".
///
/// The threshold is [`SECURE_RETRY_FRAME_MAX`], not the `mtu` budget: an ordinary message at the
/// gate yields at most the originator budget (499 B) of its wire and must be retried as
/// before. What must be rejected is not "larger than the MTU" but "was carried by a
/// Resource" — the difference between them is three orders of magnitude.
pub fn build_ratchet_datapacket_checked(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Result<Vec<u8>, SenderError> {
    if plain.len() > SECURE_RETRY_FRAME_MAX {
        return Err(SenderError::RetryFrameBelongsToResource {
            len: plain.len(),
            max: SECURE_RETRY_FRAME_MAX,
        });
    }
    Ok(build_ratchet_datapacket(
        plain,
        link_id,
        dir,
        wrapper_flags,
        link_key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    /// `PKT-F21`: the strict assembler rejects exactly what the first send
    /// would have carried as a Resource — and does not touch an ordinary message.
    ///
    /// `SECURE-BODY-GATE-PAST-RELAY-MTU`: the two thresholds now coincide. A frame
    /// at the ceiling makes a packet of exactly the relay budget, and one byte
    /// more belongs to the Resource path.
    #[test]
    fn the_checked_builder_refuses_exactly_what_resource_would_have_carried() {
        let link_id = [0x3Cu8; 16];
        let key = [0xA5u8; 64];

        // A frame at the very boundary: the gate's body plus the ceiling of MLS overhead.
        let at_cap = vec![0x11u8; SECURE_RETRY_FRAME_MAX];
        let soft = build_ratchet_datapacket(&at_cap, &link_id, 0, 0, &key);
        let hard = build_ratchet_datapacket_checked(&at_cap, &link_id, 0, 0, &key)
            .expect("a frame that already went out as one packet must be repeated the same way");
        // Byte-by-byte comparison is pointless — `seal_link` takes a random nonce;
        // what must match is the SHAPE: the same header and the same length.
        assert_eq!(soft.len(), hard.len(), "two policies, one format");
        assert_eq!(soft[..19], hard[..19], "the Link packet header is the same");
        assert_eq!(
            hard.len(),
            mtu::ORIGINATOR_WIRE_MAX,
            "the ceiling is the budget"
        );
        assert!(mtu::ensure_relayable(&hard).is_ok());

        // Exactly the class of body for which `PKT-F12-mtu-policy` set up
        // a Resource: it must not go as one Link packet on any attempt.
        let long = vec![0x22u8; 200_000];
        match build_ratchet_datapacket_checked(&long, &link_id, 0, 0, &key) {
            Err(SenderError::RetryFrameBelongsToResource { len, max }) => {
                assert_eq!(len, 200_000);
                assert_eq!(max, SECURE_RETRY_FRAME_MAX);
            }
            other => panic!("expected RetryFrameBelongsToResource, got {other:?}"),
        }
        assert!(
            build_ratchet_datapacket_checked(
                &vec![0x22u8; SECURE_RETRY_FRAME_MAX + 1],
                &link_id,
                0,
                0,
                &key
            )
            .is_err(),
            "the boundary is exact: one byte over the ceiling already belongs to the Resource path"
        );
    }

    /// `PKT-F12`. The single-packet budget under the pair, measured by assembly, and
    /// not derived by a formula: the packet overhead is exactly
    /// [`mtu::HEADER_MINSIZE_SINGLE`] plus [`mtu::SINGLE_ENVELOPE_OVERHEAD`]
    /// (envelope v3, TASK-170 §4), and the empty LXMF goes as 103 B without the
    /// destination its packet names (TASK-348; 127 B and 240 B of text before).
    #[test]
    fn single_packet_text_budget_is_measured() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let seed = [0x7E; min_crypto::pair_envelope::PAIR_SEED_LEN];

        let build = |text: &[u8]| {
            let lxmf = min_lxmf::build_with_fields(&alice, bob_dest.hash, 1.0, text, None, None);
            let token = min_crypto::pair_envelope::seal(
                &bob.public(),
                &seed,
                min_lxmf::opportunistic_body(&lxmf),
            );
            DataPacket::new(bob_dest.hash, token, min_packet::CONTEXT_NONE).to_bytes()
        };

        // The packet overhead does not depend on the text length.
        let empty_lxmf = min_lxmf::build_with_fields(&alice, bob_dest.hash, 1.0, b"", None, None);
        let empty_body = min_lxmf::opportunistic_body(&empty_lxmf).len();
        assert_eq!(empty_body, 103, "empty LXMF body without its destination");
        assert_eq!(
            build(b"").len() - empty_body,
            mtu::HEADER_MINSIZE_SINGLE + mtu::SINGLE_ENVELOPE_OVERHEAD,
        );

        // The text boundary — where the wire hits the relay-safe budget. Found by
        // search: past 255 B the text's msgpack prefix grows by a byte, so
        // `ENCRYPTED_MDU - empty_body` would overshoot it.
        let text_max = (0..mtu::ENCRYPTED_MDU)
            .take_while(|&n| mtu::ensure_relayable(&build(&vec![b'x'; n])).is_ok())
            .last()
            .expect("an empty text fits");
        // 263 while the relay reserve stood; TASK-636 gave the 24 B back.
        assert_eq!(text_max, 287);
        assert!(mtu::ensure_relayable(&build(&vec![b'x'; text_max + 1])).is_err());
    }
}
