// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-RESOURCE-CUT` — the base of the measurement: how much a group app message
//! ACTUALLY takes on the wire, and where the text ceiling runs.
//!
//! Why a separate measurement. The numbers `plaintext + 412` and '≈63 B of text' lived
//! only in comments (`node.rs` send_opportunistic,
//! `min-lxmf/src/lib.rs`, the header of `group_wire_size_gate.rs`) and were not
//! pinned by any assert. Worse: the same header next to it claims that
//! 'hello mesh' (10 B) gives a wire of 432 B, while the rule `plaintext + 412`
//! gives 422 — two numbers in one paragraph contradict each other, and from the code
//! it could not be said which of them is the lie. Here both are checked
//! by summation layer by layer, without consulting the comments themselves.
//!
//! The measurement mirrors the real send path of the group app-msg
//! (`NodeCommand::SendGroupMessage` → `send_opportunistic`):
//!   build_mls_app_msg(me, dest, ts, group_id, ciphertext)
//!     → min_lxmf::opportunistic_body(·)   // TASK-348: without the destination
//!     → min_crypto::pair_envelope::seal(recipient_pub, seed, ·) // v3 envelope
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!
//! MLS is deliberately not pulled into the measurement: `ciphertext` is fed in as a
//! synthetic one of known length, and the MLS overheads are already pinned separately
//! (`ratchet_session::secure_path_overhead_is_measured`: 145..=146 B over the
//! open body, the upper bound = `MLS_APP_OVERHEAD_MAX`). This keeps the measurement
//! non-circular and independent of `group/session.rs`.

/// TASK-170 §4: the budget carrier is the v3 envelope under a pair.
fn identity_encrypt(recipient: &min_identity::PublicIdentity, plain: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plain)
}
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::group::app::GROUP_APP_HEADER_LEN;
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// LXMF header as a single packet carries it: `source_hash ‖ ed25519_signature`;
/// the destination is the packet header's (TASK-348).
/// Assembled from the public constants of `min-lxmf` — `HEADER_LEN` itself is private, and
/// repeating '88' as a literal would lose the link to the width of the address.
const LXMF_HEADER_LEN: usize = min_lxmf::DESTINATION_LEN + min_lxmf::SIGNATURE_LEN;

/// openmls 0.8 generates a `group_id` of 16 B length (`GroupId::random`).
/// It is exactly 16, not the 32 from the doc comment of `min-lxmf`: the length goes into the
/// msgpack prefix, and lying here would lie across the whole measurement.
const GROUP_ID_LEN: usize = 16;

/// MLS overhead over the open body, upper bound; pinned in
/// `ratchet_session::secure_path_overhead_is_measured`.
const MLS_APP_OVERHEAD_MAX: usize = 146;
/// Lower bound of the same measurement.
const MLS_APP_OVERHEAD_MIN: usize = 145;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Full wire of a group app-msg with a ciphertext of length `ct_len`.
fn wire_len_for_ciphertext(ct_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let group_id = vec![0x5Au8; GROUP_ID_LEN];
    let ciphertext = vec![0xA7u8; ct_len];

    let lxmf = min_lxmf::build_mls_app_msg(&sender, dest, 1_700_000_000.0, &group_id, &ciphertext);
    let envelope = identity_encrypt(&recipient.public(), min_lxmf::opportunistic_body(&lxmf));
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Overheads of the whole path over the CIPHERTEXT (without MLS): wire − ct_len.
/// They decompose without remainder, so we measure at several lengths — if
/// somewhere a msgpack prefix shifts, the difference will show it.
#[test]
fn group_app_msg_wire_overhead_is_measured() {
    // bin8 (ct ≤ 255) and bin16 (ct > 255) — msgpack changes the length prefix,
    // and it is exactly at this boundary that the overheads grow by a byte.
    let small = wire_len_for_ciphertext(100);
    let boundary_lo = wire_len_for_ciphertext(255);
    let boundary_hi = wire_len_for_ciphertext(256);
    let large = wire_len_for_ciphertext(1000);

    let ovh_small = small - 100;
    let ovh_lo = boundary_lo - 255;
    let ovh_hi = boundary_hi - 256;
    let ovh_large = large - 1000;

    // The overheads over the ciphertext are constant within their msgpack class.
    assert_eq!(
        ovh_small, ovh_lo,
        "bin8 class: overheads do not depend on length"
    );
    assert_eq!(
        ovh_hi, ovh_large,
        "bin16 class: overheads do not depend on length"
    );
    assert_eq!(
        ovh_hi,
        ovh_lo + 1,
        "the bin8→bin16 transition costs exactly 1 B of prefix",
    );

    // The breakdown without remainder: header + identity-envelope + LXMF-header +
    // msgpack framing. The first three are named constants, the fourth
    // is obtained by subtraction and is therefore named explicitly.
    let named = mtu::HEADER_MINSIZE_SINGLE + mtu::SINGLE_ENVELOPE_OVERHEAD + LXMF_HEADER_LEN;
    let msgpack_frame = ovh_lo - named;
    assert_eq!(
        (
            mtu::HEADER_MINSIZE_SINGLE,
            mtu::SINGLE_ENVELOPE_OVERHEAD,
            LXMF_HEADER_LEN
        ),
        (27, 81, 88),
        "components of the overheads",
    );
    assert_eq!(
        ovh_lo,
        named + msgpack_frame,
        "the overheads add up with no remainder",
    );

    // The nail of the measurement: concrete numbers. If they shift, the conclusion
    // below about the text ceiling shifts too, so they are pinned here, not in a comment.
    assert_eq!(
        (ovh_lo, ovh_hi),
        (251, 252),
        "overheads over the CIPHERTEXT (bin8 / bin16)",
    );
    assert_eq!(msgpack_frame, 55, "msgpack frame fields[0xFD]+group_id");
}

/// The rule 'text + overhead': is it confirmed, and at what length.
/// `wire = text + GROUP_APP_HEADER_LEN(9) + MLS(145..=146) + ovh(251..=252)`;
/// with the destination inside (up to TASK-348) — `text + 429`, up to envelope v3
/// (TASK-170 §4) — `text + 421`, up to the header of the live message (TASK-170 §5) —
/// `text + 412`.
#[test]
fn plaintext_to_wire_rule_is_measured() {
    let ovh_bin8 = wire_len_for_ciphertext(255) - 255;
    let ovh_bin16 = wire_len_for_ciphertext(256) - 256;

    // Short text: MLS minimum + bin8.
    let rule_low = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MIN + ovh_bin8;
    // Long: MLS maximum + bin16.
    let rule_high = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MAX + ovh_bin16;

    assert_eq!(
        rule_low, 405,
        "\"text + 405\" holds for a SHORT text (ct ≤ 255 ⇒ bin8)",
    );
    assert_eq!(
        rule_high, 407,
        "for a long text the rule gives 407, not 405 — the divergence is real",
    );

    // 'hello mesh' (10 B): 439 B with the destination inside (up to TASK-348), 431 B up to
    // envelope v3, 422 B up to the header; the header of `group_wire_size_gate.rs` once
    // claimed 432.
    let hello_mesh = 10 + rule_low;
    assert_eq!(hello_mesh, 415, "\"hello mesh\" = 415 B on the wire");
}

/// The ceiling of open text that still travels in ONE packet, and how much room
/// it has. This is the goal of `GROUP-WIRE-RESOURCE-CUT`.
#[test]
fn single_packet_text_budget_is_measured() {
    let ovh_bin8 = wire_len_for_ciphertext(255) - 255;
    // At this length MLS takes its upper overhead: the content (header + text) is past
    // 63 B, and its varint length prefix grows to two bytes. With the lower one the
    // ceiling reads 70, a byte the real group session does not give
    // (`group_wire_size_gate.rs` searches it with a live MLS session).
    let per_msg = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MAX + ovh_bin8;

    // The sender's budget: the packet must survive a relay. Ours adds no byte
    // (TASK-625), so the ceiling is the relay's own, 499 (475 before TASK-636).
    let budget = mtu::ORIGINATOR_WIRE_MAX;
    assert_eq!(budget, 499, "ORIGINATOR_WIRE_MAX");

    let max_text = budget - per_msg;
    assert_eq!(
        max_text, 93,
        "text ceiling in one packet — 93 B (69 before TASK-636; 46 with the destination \
         inside, before TASK-348; \
         54 before envelope v3, 63 before the TASK-170 header)",
    );

    // The check is not by arithmetic but by assembly: 93 B of text fit, 94 do not.
    let fits = wire_len_for_ciphertext(max_text + GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MAX);
    let overflows =
        wire_len_for_ciphertext(max_text + 1 + GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MAX);
    assert!(
        mtu::ensure_relayable(&vec![0u8; fits]).is_ok(),
        "{max_text} B of text ({fits} B wire) must fit the budget",
    );
    assert!(
        mtu::ensure_relayable(&vec![0u8; overflows]).is_err(),
        "{} B of text ({overflows} B wire) must exceed the budget",
        max_text + 1,
    );

    // 69 bytes — that is less than one chat line. That is exactly why
    // 'the excess is visible but not removed' = a blocker of interop with RNS nodes
    // (LoRa/RNode, hard MTU 500), and not a cosmetic issue.
    assert!(
        max_text < 100,
        "text ceiling below 100 B ⇒ a regular message does NOT fit",
    );
}
