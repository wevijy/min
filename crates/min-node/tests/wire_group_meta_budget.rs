#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-RESOURCE-CUT` — the second half of the base: Welcome and Commit.
//!
//! `welcome_and_commit_headroom_is_measured` measures the size of the MLS ARTIFACT
//! (`welcome_bytes` / `commit_bytes`) and checks it against the 8 KiB cap of the field.
//! What goes on the wire is not the artifact but the packet around it, and it is the packet
//! that is compared with the MTU. This second size is what gets measured here.
//!
//! The measurement deliberately does NOT touch `GroupRegistry`: the artifact is fed in as a
//! synthetic one of known length, and the overhead paths are measured. This way the test does not
//! depend on the MLS layer and stays non-circular — and the real lengths
//! of the artifacts are taken from the neighbouring measurement as an INPUT.
//!
//! The conclusion for which the measurement is made: how many Resource parts
//! each traffic class will need. This is the input to the decision 'where to cut'.

/// TASK-170 §4: the budget carrier is the v3 envelope under a pair.
fn identity_encrypt(recipient: &min_identity::PublicIdentity, plain: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plain)
}
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// Lengths of the MLS artifacts from `welcome_and_commit_headroom_is_measured`
/// (measurement of 2026-08-06). Input data, not an assertion of this test.
const WELCOME_ARTIFACT_2_MEMBERS: usize = 847;
const WELCOME_ARTIFACT_6_MEMBERS: usize = 1803;
const COMMIT_ARTIFACT_2_MEMBERS: usize = 743;
const COMMIT_ARTIFACT_6_MEMBERS: usize = 1143;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Full wire for a Welcome with an artifact of length `artifact_len`.
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: no owner anchor rides the LXMF any
/// more (the owner is bound inside the Welcome), so the Welcome is wrapped
/// exactly as production sends it.
fn welcome_wire_len(artifact_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let artifact = vec![0x11u8; artifact_len];

    let lxmf = min_lxmf::build_mls_welcome(&sender, dest, 1_700_000_000.0, &artifact)
        .expect("fits the cap");
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Full wire for a Commit with an artifact of length `artifact_len`.
fn commit_wire_len(artifact_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let artifact = vec![0x33u8; artifact_len];

    let lxmf = min_lxmf::build_mls_commit(&sender, dest, 1_700_000_000.0, &artifact)
        .expect("fits the cap");
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// How many Resource parts are needed for the payload `payload` at SDU `sdu`.
fn parts_needed(payload: usize, sdu: usize) -> usize {
    payload.div_ceil(sdu)
}

/// The Welcome/Commit overhead over the artifact is constant and decomposes.
#[test]
fn group_meta_wire_overhead_is_measured() {
    // Both artifacts are surely > 255 B ⇒ msgpack bin16 at all real
    // lengths; we measure in this class and check the constancy.
    let w_lo = welcome_wire_len(800) - 800;
    let w_hi = welcome_wire_len(2000) - 2000;
    let c_lo = commit_wire_len(700) - 700;
    let c_hi = commit_wire_len(2000) - 2000;

    assert_eq!(
        w_lo, w_hi,
        "накладные Welcome не зависят от длины артефакта"
    );
    assert_eq!(c_lo, c_hi, "накладные Commit не зависят от длины артефакта");

    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE removed the owner anchor from the
    // Welcome LXMF (it cost 124 B here: pubkey 32 + signature 64 + msgpack
    // framing). Both are now wrapped the same way; the one byte left is the
    // key name, `min:mls_welcome` against `min:mls_commit`.
    assert_eq!(
        (c_lo, w_lo),
        (256, 257),
        "накладные над артефактом: Commit / Welcome",
    );
    assert_eq!(
        w_lo - c_lo,
        "min:mls_welcome".len() - "min:mls_commit".len(),
        "Welcome дороже Commit только на длину имени ключа"
    );
}

/// Verdict: both classes are ALWAYS over budget, starting from a 2-member group.
/// This is not a risk of large groups — it is the failure of group traffic on any
/// RNS interface with a hard MTU of 500.
#[test]
fn welcome_and_commit_never_fit_one_packet() {
    let budget = mtu::ORIGINATOR_WIRE_MAX;

    let w2 = welcome_wire_len(WELCOME_ARTIFACT_2_MEMBERS);
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS);
    let c2 = commit_wire_len(COMMIT_ARTIFACT_2_MEMBERS);
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS);

    assert_eq!((w2, w6), (1104, 2060), "Welcome на проводе: 2 / 6 членов");
    assert_eq!((c2, c6), (999, 1399), "Commit на проводе: 2 / 6 членов");

    for (label, len) in [
        ("Welcome@2", w2),
        ("Welcome@6", w6),
        ("Commit@2", c2),
        ("Commit@6", c6),
    ] {
        assert!(
            len > budget,
            "{label} = {len} Б обязан быть за бюджетом {budget} — если влез, \
             пересчитай посылку GROUP-WIRE-RESOURCE-CUT",
        );
    }

    // Even the smallest group meta packet is already twice the budget.
    assert!(
        c2 > budget * 2,
        "даже минимальный Commit ({c2} Б) вдвое за бюджетом {budget}",
    );
}

/// What the cutting costs: the number of Resource parts per class.
/// Answers 'where to cut' with a number, not an opinion.
#[test]
fn resource_parts_per_class_are_measured() {
    let sdu = min_resource::consts::SDU;
    // `PKT-F12b`: the anchor of the cut is OUR Link budget, not RNS's 431.
    // The property is pinned by `min-resource`; here the number is needed only as an input.
    assert_eq!(sdu, min_packet::mtu::LINK_MDU, "SDU Resource'а");

    // A 1 KB text — an ordinary message, for which everything is built.
    let app_1k = 1024 + 412;
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS);
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS);

    assert_eq!(
        (
            parts_needed(app_1k, sdu),
            parts_needed(w6, sdu),
            parts_needed(c6, sdu),
        ),
        (4, 5, 4),
        "частей Resource'а: app-msg 1 КБ / Welcome@6 / Commit@6",
    );

    // The order of magnitude: the cut is needed for units of parts, not hundreds.
    // So the bottleneck is not the Resource's throughput, but the fact that
    // group traffic has NOTHING to launch it with: a Resource in min-node
    // lives only on top of a Link, and the group path does not bring up Links.
    assert!(
        parts_needed(w6, sdu) < 10,
        "нарезка укладывается в единицы частей",
    );
}

// ---------------------------------------------------------------------------
// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the send half — the cut.
// ---------------------------------------------------------------------------

/// Full wire of ONE fragment of the cut with a chunk of `chunk_len`.
/// `index`/`total` are inputs, not constants: in msgpack the value takes 1 byte
/// up to 127, 2 up to 255 and 3 from 256, and a long cut would otherwise overflow
/// the budget only on its last fragments.
fn frag_wire_len(chunk_len: usize, index: u16, total: u16) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let chunk = vec![0x55u8; chunk_len];
    let blob_id = [0x66u8; min_lxmf::GROUP_META_FRAG_ID_LEN];

    let lxmf = min_lxmf::build_group_meta_frag(
        &sender,
        dest,
        1_700_000_000.0,
        &blob_id,
        index,
        total,
        &chunk,
    );
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// The fragment overhead over the chunk is constant within a msgpack class and
/// differs between classes. A measurement, not arithmetic: this number is exactly what
/// `GROUP_META_FRAG_CHUNK_BYTES` was derived from.
#[test]
fn group_meta_frag_overhead_is_measured() {
    // The bin8 class of the chunk (< 256 B) — the one in which the cut works.
    let lo_small = frag_wire_len(1, 0, 1) - 1;
    let lo_big = frag_wire_len(200, 0, 1) - 200;
    assert_eq!(
        lo_small, lo_big,
        "накладные фрагмента не зависят от длины чанка внутри класса"
    );

    // The same chunk, but `index`/`total` at 127 and at 255: one byte for each
    // field at each class transition.
    let mid = frag_wire_len(200, 254, 255) - 200;
    let hi = frag_wire_len(200, 1022, 1023) - 200;
    assert_eq!(
        (lo_big, mid, hi),
        (273, 275, 277),
        "накладные фрагмента на проводе: малые / u8-большие / u16 index+total",
    );
    // Of these, 108 B are the packet header and the v3 envelope, the rest LXMF wrapping.
    assert_eq!(
        hi - mtu::HEADER_MINSIZE_SINGLE - mtu::SINGLE_ENVELOPE_OVERHEAD,
        169,
        "LXMF-обвязка фрагмента (число, из которого выведен чанк)",
    );
}

/// The verdict of the send half: a fragment with a chunk
/// [`min_node::GROUP_META_FRAG_CHUNK_BYTES`] fits the originator's budget
/// exactly at the byte, and one byte longer — no longer.
///
/// The arm guards **the number, not the name**: increasing the constant breaks the first
/// half, decreasing it breaks the second. The literal next to it is there so that a silent
/// change of value is visible in the diff.
#[test]
fn group_meta_frag_chunk_is_the_exact_boundary() {
    let chunk = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    assert_eq!(
        chunk, 198,
        "чанк нарезки (замер 2026-10-01, u16-индекс, конверт v3)"
    );

    // The worst case for indexing — we measure with it, and it is also the longest.
    let last = min_lxmf::MAX_GROUP_META_FRAG_PARTS;
    let at = frag_wire_len(chunk, last - 2, last - 1);
    let over = frag_wire_len(chunk + 1, last - 2, last - 1);
    assert_eq!(
        at,
        mtu::ORIGINATOR_WIRE_MAX,
        "фрагмент с полным чанком обязан лечь ровно в бюджет",
    );
    assert!(
        over > mtu::ORIGINATOR_WIRE_MAX,
        "чанк на байт длиннее ({over} Б) обязан вылезти за {} — иначе бюджет \
         недобран",
        mtu::ORIGINATOR_WIRE_MAX,
    );

    // The price of the cut in parts for the measured classes. The WHOLE signed wire
    // of LXMF is cut, i.e. the packet without the header and the envelope.
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS)
        - mtu::HEADER_MINSIZE_SINGLE
        - mtu::SINGLE_ENVELOPE_OVERHEAD;
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS)
        - mtu::HEADER_MINSIZE_SINGLE
        - mtu::SINGLE_ENVELOPE_OVERHEAD;
    assert_eq!(
        (parts_needed(w6, chunk), parts_needed(c6, chunk)),
        (10, 7),
        "частей нарезки: Welcome@6 / Commit@6",
    );
    // The measured classes are two orders of magnitude below the parts ceiling.
    assert!(
        parts_needed(w6, chunk) < min_node::MAX_GROUP_META_FRAG_PARTS,
        "нарезка обязана укладываться в потолок частей",
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: a burst of additions, assembled AT BOTH
/// ceilings of the wearable form, must be cut by a segmented carrier.
///
/// `const _: () = assert!` in `node.rs` checks the sum of the caps against the cut
/// capacity and does not see the LXMF overhead at all. Here a real packet is assembled
/// — Welcome exactly [`min_lxmf::MAX_WELCOME_CARRIED_BYTES`], Commit exactly
/// [`min_lxmf::MAX_COMMIT_CARRIED_BYTES`] — and its parts are counted.
///
/// Why a burst and not the Welcome alone: `GROUP-BURST-SORTS-RECIPIENTS`
/// carries the Welcome and the Commit in ONE message to all addressees, and this is the
/// longest wire the assembler is allowed to emit. If it fits, everything else fits
/// too.
#[test]
fn carried_caps_fit_the_segmented_carrier() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let target = lxmf_dest(&PrivateIdentity::generate().public());
    let welcome = vec![0x11u8; min_lxmf::MAX_WELCOME_CARRIED_BYTES as usize];
    let commit = vec![0x33u8; min_lxmf::MAX_COMMIT_CARRIED_BYTES as usize];
    let group_id = vec![0x55u8; 16];

    let signed = min_lxmf::build_mls_add_burst(
        &sender,
        dest,
        1_700_000_000.0,
        &target,
        &welcome,
        &group_id,
        &commit,
        &[dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("сборщик обязан выпускать залп РОВНО на своих потолках");

    // The burst overhead over the two artifacts — a measurement, not arithmetic.
    let overhead = signed.len() - welcome.len() - commit.len();
    println!(
        "burst at caps: signed={} B, overhead={} B, parts={}",
        signed.len(),
        overhead,
        parts_needed(signed.len(), min_node::GROUP_META_FRAG_CHUNK_BYTES) + 1,
    );
    // 220, not 218: a Welcome at the ceiling is longer than 65 535 B and sits in bin32.
    // TASK-234: +74 B of the forwarder list (3 × 24 B in one bin).
    assert_eq!(overhead, 294, "накладные залпа над Welcome+Commit (замер)");

    // One part goes to parity — and that is what we add to the data.
    let parts = parts_needed(signed.len(), min_node::GROUP_META_FRAG_CHUNK_BYTES) + 1;
    assert!(
        parts <= min_node::MAX_GROUP_META_FRAG_PARTS,
        "залп на потолках режется на {parts} частей при потолке {} — сборщик \
         выпускает то, что носитель не увезёт",
        min_node::MAX_GROUP_META_FRAG_PARTS,
    );
    // The margin is named by a number: a silent 'fits just barely' and 'fits with margin'
    // looked the same before this line.
    assert_eq!(
        (parts, min_node::MAX_GROUP_META_FRAG_PARTS - parts),
        (913, 111),
        "частей у залпа на потолках и запас до потолка индекса",
    );
}
