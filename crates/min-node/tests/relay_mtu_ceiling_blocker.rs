// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DOES-NOT-CHECK-MTU` — the blocker is lifted, the relay drops the oversized frame.
//!
//! The row waited for two predecessors. The first was the unsegmented
//! group meta (4040 B in one frame); the send half of segmentation removed it
//! (`3f96fc1`). The second and last was the 1-1 PQXDH/MLS handshake over a Link
//! (PQXDH → MLS, `min_node::ratchet_session`) — a counterfactual on the frame of `e622a90`
//! showed that after the first predecessor, the oversized frame from live traffic is produced
//! by exactly it: **4 triggers in `ble_relay_e2e`**, all of one
//! class (`target=link_id`, `context=0x10` = [`CONTEXT_RATCHET`]):
//!
//! | length at relay | token | addressee | context |
//! |---|---|---|---|
//! | 988 B | 945 | `link_id` | `0x10` |
//! | 1711 B ×2 | 1668 | `link_id` | `0x10` |
//! | 2052 B | 2009 | `link_id` | `0x10` |
//!
//! The group meta does not appear in this list: it is addressed to a destination
//! (`target=single`), and with `3f96fc1` plus `e622a90` it is cut into fragments,
//! which pass the relay normally (see [`group_meta_fragment_now_fits_the_relay_ceiling`]).
//!
//! Since TASK-366 the handshake carries no PQXDH of its own (its PSK comes from
//! the upgraded Link) and BUNDLE_REQUEST is 41 B; the lengths below are the
//! frame of `e622a90`, kept as the record of why an oversized stage travels as
//! a Resource. A KeyPackage or a Welcome still can outgrow a frame.
//!
//! # Decision (R): a Resource over the already-raised Link
//!
//! The middle row of the table decomposes without remainder and without a single "approximately"
//! (verified by the arm [`the_measured_length_decomposes_without_remainder`]):
//!
//! ```text
//!   1 + 32 + 1568  = 1601   PQXDH bundle: ML-KEM-1024 encapsulation key
//!   1 + 24 + 1601  = 1626   BUNDLE_REQUEST (subtype + dest_hash + bundle)
//!        1626 + 42 = 1668   + LINK_ENVELOPE_OVERHEAD (`seal_link`)
//!          19 + .. = 1687   HEADER_1 to `link_id`
//!        1687 + 24 = 1711   + `transport_id`, appended by the relay (until TASK-625)
//!             1687          relayed today: the relay appends nothing (TASK-625)
//! ```
//!
//! The 499 B cap is smaller than the ML-KEM-1024 key (1568 B) alone — threefold: this is
//! not "a little bit did not fit", but a structural impossibility. The PQ hybrid is our
//! baseline (`WIRE-CRYPTO-2`): a key of this length will always be on the wire, and
//! no fragmentation of the RAW relayed frame cures it (do not count here
//! `min_transport::preauth_frag`/`PreauthFragmenter` — beside the point: it sits on
//! the pre-Link path, not on this one).
//!
//! The cure is the same device as for the group meta, but one level higher: not to
//! cut, but to carry the oversized handshake stages over the Resource transport
//! (`min-resource`) on top of an already established Link
//! (`min_node::node::send_ratchet_stage`,
//! `min_node::ratchet_session::wrap_handshake_resource`). BUNDLE_REQUEST —
//! is the only stage addressed to a side without a yet-set-up
//! `dest_for_link`, so before it an empty raw marker goes out on the Link
//! (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`), telling the recipient "wait for a
//! Resource payload here"; RESPONSE_AND_KP and WELCOME do not require the marker — they
//! are always a response to something that already knows its `link_id`.
//!
//! The other two lengths (988 and 2052) are the other two subtypes of the same
//! handshake by the shape of their codecs (`WELCOME` = `1 + 4 + welcome`,
//! `RESPONSE_AND_KP` = `1 + 1601 + 4 + psk_id + 4 + key_package`); a subtype on the
//! relay is not observable — there it is already ciphertext — so the layout below pins
//! only the one whose length is FIXED by construction.
//!
//! # What these arms turn red on
//!
//! The first ([`pq_handshake_over_link_no_longer_takes_the_raw_relay_path`])
//! pins the length layout (so it is not lost together with the history), and the
//! drop on the bare relay for a frame of this length — it turns red if the drop is ever
//! removed without the Resource replacement being put in its place.
//!
//! The third ([`group_meta_fragment_now_fits_the_relay_ceiling`]) guards the already
//! lifted half: that the standard group path does not produce oversized frames.
//! The first knows nothing about it, and neither replaces the other.

// The arms print the captured lengths: that is the content of the measurement.
#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::relay::{oversize_for_relay, prepare_relayed_data};
use min_packet::{mtu, DataPacket, CONTEXT_NONE, CONTEXT_RATCHET, LINK_ID_LEN};

/// The single-packet envelope a send goes under (TASK-170 §8), under a
/// fixture pair: what is measured is its length, not its key.
fn seal_under_pair(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plaintext)
}

/// The cap of the relayed frame, hardcoded as a LITERAL (`MTU(500) - IFAC(1)`).
/// Binding by a constant's name would follow its value, and on a change of the cap
/// would not turn red; a mismatch between the literal and the budget module is caught by
/// [`the_measured_length_decomposes_without_remainder`].
const RELAY_CEILING_BYTES: usize = 499;

/// The originator's frame budget, hardcoded as a literal for the same reason.
/// Equal to the relay's since TASK-636: our relay grows no frame (475 before).
const ORIGINATOR_BUDGET_BYTES: usize = 499;

/// The length of `BUNDLE_REQUEST` on the wire — the first message of the PQXDH handshake:
/// `1 (subtype) + 24 (dest_hash) + 1601 (bundle = 1 + 32 + 1568)`.
///
/// A literal, not `min_ratchet::handshake::BUNDLE_REQUEST_WIRE_LEN`: the arm
/// must turn red on a change of value, not silently follow it.
const BUNDLE_REQUEST_WIRE_BYTES: usize = 1626;

/// The probe measurement on `e622a90` was 1711 B: the relayed copy carried the
/// relay's 24-byte `transport_id`. TASK-625: it no longer does, the relayed
/// copy weighs what the originator's frame does.
const MEASURED_RELAYED_WIRE_BYTES: usize = 1687;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// A `CONTEXT_RATCHET` frame to `link_id` with handshake payload `plain_len`,
/// built as `sender::send_ratchet_over_link` builds it: the payload
/// goes under `seal_link`, i.e. it is longer by exactly
/// [`mtu::LINK_ENVELOPE_OVERHEAD`].
fn ratchet_link_packet(plain_len: usize) -> DataPacket {
    let token = vec![0xA5u8; plain_len + mtu::LINK_ENVELOPE_OVERHEAD];
    DataPacket::new_for_link([0x7C; LINK_ID_LEN], token, CONTEXT_RATCHET)
}

/// **Blocker lifted:** the first PQXDH handshake message still would not fit
/// into a link at an honest MTU of 500 (the layout below is still true — under no
/// segmentation of the group meta would this number become smaller), but this path
/// no longer carries it. `RELAY-DOES-NOT-CHECK-MTU` (R): oversized
/// handshake stages go out as a Resource over the already-raised Link
/// (`node::send_ratchet_stage`), and the raw relay (`relay::prepare_relayed_data`)
/// honestly drops what does not fit, instead of carrying it raw.
#[test]
fn pq_handshake_over_link_no_longer_takes_the_raw_relay_path() {
    let pkt = ratchet_link_packet(BUNDLE_REQUEST_WIRE_BYTES);

    // The length layout is still true: if this stage were relayed as a raw frame
    // (which it no longer does), it would weigh exactly
    // MEASURED_RELAYED_WIRE_BYTES and exceed the cap threefold.
    let mut would_be_relayed = pkt.clone();
    would_be_relayed.hops = would_be_relayed.hops.saturating_add(1);
    would_be_relayed.relayed = true;
    println!(
        "BUNDLE_REQUEST as a raw frame would weigh: {} B at ceiling {RELAY_CEILING_BYTES} B \
         (overshoot {} B) — but such is no longer relayed",
        would_be_relayed.wire_len(),
        would_be_relayed.wire_len() - RELAY_CEILING_BYTES,
    );
    assert_eq!(
        would_be_relayed.wire_len(),
        MEASURED_RELAYED_WIRE_BYTES,
        "the length diverged from the probe measurement at `e622a90` — rerun the control arm",
    );
    assert_eq!(
        oversize_for_relay(&would_be_relayed),
        Some(MEASURED_RELAYED_WIRE_BYTES),
        "the overflow must be OBSERVABLE, not only a log line",
    );
    assert!(
        would_be_relayed.wire_len() > RELAY_CEILING_BYTES * 3,
        "the blocker was not 'just barely': a single ML-KEM-1024 key (1568 B) is already \
         three times the ceiling {RELAY_CEILING_BYTES} B",
    );

    // And that is exactly why the raw relay now drops it: for a length like this the path
    // no longer "gets through raw", but goes as a Resource over the Link.
    assert!(
        prepare_relayed_data(&pkt).is_none(),
        "an oversize frame must be dropped at the bare relay — legitimate \
         traffic of that length travels as a Resource, not as a raw relay",
    );
}

/// The length layout without remainder: 1687 is assembled from the declared widths, not
/// by repeating the measurement. Without this arm the previous one would turn green even on a
/// coincidentally matching number, and the literals would silently drift from the budget module.
#[test]
fn the_measured_length_decomposes_without_remainder() {
    assert_eq!(
        (
            mtu::HEADER_MINSIZE_LINK,
            mtu::LINK_ENVELOPE_OVERHEAD,
            mtu::RELAY_GROWTH,
            mtu::RELAYED_WIRE_MAX,
            mtu::ORIGINATOR_WIRE_MAX,
        ),
        (19, 42, 0, RELAY_CEILING_BYTES, ORIGINATOR_BUDGET_BYTES),
        "the widths changed — recompute the layout below by eye",
    );
    assert_eq!(
        mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + BUNDLE_REQUEST_WIRE_BYTES,
        MEASURED_RELAYED_WIRE_BYTES,
        "the layout does not match the probe measurement",
    );
}

/// **The split half:** the standard group path no longer produces oversized frames —
/// the cut fragment passes the relay with margin.
///
/// The LONGEST fragment is measured, not the average: `index`/`total` from 128 on
/// cost one byte more each in msgpack, and from 256 another byte, so a long
/// split would overflow the budget only in its last parts.
///
/// A proof of execution is mandatory: the assembled wire is parsed back and
/// must turn out to be `min:group_meta_frag` with the same `index`/`total`/length of
/// the chunk. Without it, "it fit" would mean "there was nothing to measure".
#[test]
fn group_meta_fragment_now_fits_the_relay_ceiling() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let chunk_len = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    let blob_id = [0x66u8; min_lxmf::GROUP_META_FRAG_ID_LEN];

    let signed = min_lxmf::build_group_meta_frag(
        &sender,
        dest,
        1_700_000_000.0,
        &blob_id,
        min_lxmf::MAX_GROUP_META_FRAG_PARTS - 2,
        min_lxmf::MAX_GROUP_META_FRAG_PARTS - 1,
        &vec![0x55u8; chunk_len],
    );

    let parsed = min_lxmf::parse(&signed).expect("the fragment must parse");
    let frag = parsed
        .group_meta_frag
        .expect("the built one must be exactly `min:group_meta_frag`");
    assert_eq!(
        (frag.index, frag.total, frag.chunk.len()),
        (
            min_lxmf::MAX_GROUP_META_FRAG_PARTS - 2,
            min_lxmf::MAX_GROUP_META_FRAG_PARTS - 1,
            chunk_len
        ),
        "a fragment other than the one built was parsed",
    );

    // TASK-348: as the sender does, without the destination the header names.
    let envelope = seal_under_pair(&recipient.public(), min_lxmf::opportunistic_body(&signed));
    let pkt = DataPacket::new(dest, envelope, CONTEXT_NONE);
    let originator_len = pkt.to_bytes().len();
    println!(
        "slice fragment: chunk={chunk_len} B, originator={originator_len} B \
         at budget {ORIGINATOR_BUDGET_BYTES} B"
    );
    assert!(
        originator_len <= ORIGINATOR_BUDGET_BYTES,
        "the split fragment of {originator_len} B overflowed the originator's budget \
         {ORIGINATOR_BUDGET_BYTES} B — the segmentation no longer fits the MTU",
    );

    let relayed = prepare_relayed_data(&pkt).expect("today the relay drops nothing");
    assert_eq!(
        relayed.wire_len(),
        originator_len,
        "TASK-625: the relay appends nothing — no `transport_id` on the wire",
    );
    assert!(
        relayed.wire_len() <= RELAY_CEILING_BYTES,
        "the relayed fragment of {} B is beyond the ceiling {RELAY_CEILING_BYTES} B — \
         with the drop enabled it would kill the group meta again",
        relayed.wire_len(),
    );
    assert_eq!(
        oversize_for_relay(&relayed),
        None,
        "a split fragment must not count as oversize",
    );
}
