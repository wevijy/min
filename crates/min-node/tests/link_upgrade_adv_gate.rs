// SPDX-License-Identifier: Apache-2.0
//! U19 of `LINK-PQ-UPGRADE` on
//! real Resource advertisements: the sans-io gate of
//! `min_ratchet::link_upgrade` against what `min-resource` actually builds.
//!
//! `min-ratchet` does not depend on the Resource layer, so the gate works on
//! mirrored geometry; here the mirrors meet their owners, and the formula for
//! `t` meets the real stream cipher. Upgrade messages are built by the node's own send
//! path, `ResourceLinkContext::start_send_upgrade`; the control is the path
//! every other Resource takes (`start_send_untracked`), which compresses when
//! it wins. The node's half of the gate — the quarantine of an upgrading
//! context — is exercised here on the same real transfers.

use min_crypto::link::{open_link, seal_link, LINK_DIR_INITIATOR, LINK_DIR_RESPONDER};
use min_crypto::xor_resource_stream;
use min_node::events::LinkRole;
use min_node::resource_session::{ResourceLinkContext, ResourceRouteOutcome};
use min_packet::mtu::HEADER_MINSIZE_LINK;
use min_packet::resource::{compose_adv_flags, ResourceAdvertisement, RANDOM_HASH_SIZE};
use min_ratchet::link_upgrade::{
    adv_gate, encode_announce, encode_announce_ack, encode_m4, upgrade_parts, upgrade_stream_len,
    AdvReject, AdvShape, LINK_PQ_UPGRADE_V1, M1_LEN, M1_WITH_CLAIM_LEN, M2_V1_LEN,
    M2_V1_WITH_PART_A_LEN, M3_V1_LEN, PROPAGATION_APP_NAME, PROPAGATION_ASPECT,
    RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY, RESOURCE_RANDOM_PREFIX_LEN, RESOURCE_SDU,
};
use min_resource::consts::SDU;
use min_resource::hash::resource_hash;
use min_resource::sender::ResourceSender;

const LINK_KEY: [u8; 64] = [0x5A; 64];
const LINK_ID: [u8; 16] = [0x11; 16];
const PREFIX_RANDOM: [u8; RANDOM_HASH_SIZE] = [0xA1; RANDOM_HASH_SIZE];
const RESOURCE_RANDOM: [u8; RANDOM_HASH_SIZE] = [0xB2; RANDOM_HASH_SIZE];
const UPGRADE_LENS: [usize; 5] = [
    M1_LEN,
    M1_WITH_CLAIM_LEN,
    M2_V1_LEN,
    M2_V1_WITH_PART_A_LEN,
    M3_V1_LEN,
];

/// High-entropy bytes, like keys and signatures: xorshift64.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A Resource advertisement as the receiver unpacks it: one segment, no
/// compression, the Resource stream cipher, and `request_id` as given.
fn adv_with(payload: &[u8], request_id: Option<Vec<u8>>) -> ResourceAdvertisement {
    let stream_nonce = resource_hash(payload, &RESOURCE_RANDOM);
    let (_, adv) = ResourceSender::new(
        payload,
        payload,
        false,
        &PREFIX_RANDOM,
        &RESOURCE_RANDOM,
        SDU,
        request_id,
        |p| {
            let mut stream = p.to_vec();
            xor_resource_stream(&LINK_KEY, &stream_nonce, &mut stream);
            stream
        },
    )
    .expect("an upgrade message fits one segment");
    ResourceAdvertisement::unpack(&adv.pack(0)).expect("own ADV unpacks")
}

/// The ADV of `payload` as the node's upgrade send path builds it.
fn upgrade_adv(payload: &[u8]) -> ResourceAdvertisement {
    let mut sender =
        ResourceLinkContext::new(LINK_KEY, LINK_ID, LinkRole::Initiator, min_packet::RNS_MTU);
    let (_, wire) = sender
        .start_send_upgrade(payload, &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start_send_upgrade");
    unseal_adv(&wire, LINK_DIR_INITIATOR)
}

/// The same payload through the path every other Resource takes.
fn ordinary_adv(payload: &[u8]) -> ResourceAdvertisement {
    let mut sender =
        ResourceLinkContext::new(LINK_KEY, LINK_ID, LinkRole::Initiator, min_packet::RNS_MTU);
    let (_, wire) = sender
        .start_send_untracked(payload, &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start_send_untracked")
        .expect("not deferred");
    unseal_adv(&wire, LINK_DIR_INITIATOR)
}

fn unseal_adv(wire: &[u8], dir: u8) -> ResourceAdvertisement {
    let (_, plain) = open_link(
        &LINK_KEY,
        &LINK_ID,
        dir,
        min_packet::RESOURCE_ADV_CONTEXT,
        wire,
    )
    .expect("own seal opens");
    ResourceAdvertisement::unpack(&plain).expect("own ADV unpacks")
}

/// The fields the gate reads, as the node will fill them: the raw flag byte.
fn shape(adv: &ResourceAdvertisement) -> AdvShape {
    AdvShape {
        t: adv.t,
        d: adv.d,
        n: adv.n,
        i: adv.i,
        l: adv.l,
        f: adv.f,
        has_request_id: adv.q.is_some(),
        sdu: SDU,
    }
}

#[test]
fn u19_mirrored_geometry_equals_its_owners() {
    assert_eq!(RESOURCE_SDU, SDU);
    assert_eq!(RESOURCE_RANDOM_PREFIX_LEN, RANDOM_HASH_SIZE);
    assert_eq!(
        compose_adv_flags(true, false, false, false, false, false),
        RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY
    );
    // The name a claimed address is recomputed with (S1).
    assert_eq!(
        PROPAGATION_APP_NAME,
        min_node::propagation::peer::LXMF_APP_NAME
    );
    assert_eq!(
        PROPAGATION_ASPECT,
        min_node::propagation::peer::PROPAGATION_ASPECT
    );
}

#[test]
fn u19_real_advertisements_of_the_five_sizes_pass_the_gate() {
    for (seed, len) in (1u64..).zip(UPGRADE_LENS) {
        let adv = upgrade_adv(&noise(len, seed));
        assert_eq!(
            adv.t,
            upgrade_stream_len(len) as u64,
            "{len}: the §7.1 formula is the real stream"
        );
        assert_eq!(adv.n, upgrade_parts(upgrade_stream_len(len), SDU) as u64);
        assert_eq!(adv_gate(&shape(&adv), &[len]), Ok(len));
    }
}

#[test]
fn u19_mutated_real_advertisements_are_refused() {
    for (seed, len) in (1u64..).zip(UPGRADE_LENS) {
        let ok = shape(&upgrade_adv(&noise(len, seed)));
        let arms = [
            ("t + 16", AdvShape { t: ok.t + 16, ..ok }),
            ("t - 16", AdvShape { t: ok.t - 16, ..ok }),
            ("n + 1", AdvShape { n: ok.n + 1, ..ok }),
            (
                "compressed",
                AdvShape {
                    f: compose_adv_flags(true, true, false, false, false, false),
                    ..ok
                },
            ),
            // N8: bits no decomposition names, and a request id.
            (
                "flag bit 6",
                AdvShape {
                    f: ok.f | 1 << 6,
                    ..ok
                },
            ),
            (
                "flag bit 7",
                AdvShape {
                    f: ok.f | 1 << 7,
                    ..ok
                },
            ),
            (
                "request id",
                AdvShape {
                    has_request_id: true,
                    ..ok
                },
            ),
            ("two segments", AdvShape { l: 2, ..ok }),
            ("d + 1", AdvShape { d: ok.d + 1, ..ok }),
        ];
        for (arm, bad) in arms {
            assert!(adv_gate(&bad, &[len]).is_err(), "{len}: {arm}");
        }
    }
}

#[test]
fn u19_compressible_payload_goes_uncompressed_and_passes() {
    // Revision 4: zeros of M1's length. The upgrade path sends them as they
    // are: no compression bit, `t` by the formula, admitted.
    let zeros = vec![0u8; M1_LEN];
    let adv = upgrade_adv(&zeros);
    let upgrade = shape(&adv);
    assert_eq!(upgrade.f, RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY);
    assert_eq!(upgrade.t, upgrade_stream_len(M1_LEN) as u64);
    assert_eq!(adv_gate(&upgrade, &[M1_LEN]), Ok(M1_LEN));

    // Control: the same payload through the ordinary send path is
    // compressed, and the gate sees it.
    let compressed = shape(&ordinary_adv(&zeros));
    let compressed_flags = compose_adv_flags(true, true, false, false, false, false);
    assert_eq!(
        compressed.f, compressed_flags,
        "start_send compresses zeros"
    );
    assert_eq!(compressed.d, M1_LEN as u64);
    assert_ne!(compressed.t, upgrade.t);
    assert_eq!(
        adv_gate(&compressed, &[M1_LEN]),
        Err(AdvReject::Flags {
            f: compressed_flags
        })
    );
}

#[test]
fn u19_real_advertisement_with_a_request_id_is_refused() {
    // N8: a request's response ADV carries `q` and the same flag byte as an
    // upgrade message; only `q` tells them apart.
    let payload = noise(M1_LEN, 7);
    let with_q = adv_with(&payload, Some(vec![0x33; 16]));
    let plain = upgrade_adv(&payload);
    assert_eq!(with_q.f, plain.f, "the flags do not show the request id");
    assert_eq!(
        adv_gate(&shape(&with_q), &[M1_LEN]),
        Err(AdvReject::RequestId)
    );
    assert_eq!(adv_gate(&shape(&plain), &[M1_LEN]), Ok(M1_LEN));
}

#[test]
fn u19_upgrade_link_packets_on_the_wire() {
    // §7.2: ANNOUNCE and ANNOUNCE_ACK 66 B, M4 64 B with the Link header.
    let wire = |dir, plain: &[u8]| {
        HEADER_MINSIZE_LINK
            + seal_link(
                &LINK_KEY,
                &LINK_ID,
                dir,
                min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE,
                0,
                plain,
            )
            .len()
    };
    assert_eq!(
        wire(LINK_DIR_INITIATOR, &encode_announce(M1_LEN as u16)),
        66
    );
    assert_eq!(
        wire(LINK_DIR_RESPONDER, &encode_announce_ack(M1_LEN as u16)),
        66
    );
    assert_eq!(wire(LINK_DIR_RESPONDER, &encode_m4(LINK_PQ_UPGRADE_V1)), 64);
}

// ─────────── the node's half: quarantine of an upgrading context ───────────

/// One Link, both ends: `tx` sends the upgrade message, `rx` receives it.
fn pair() -> (ResourceLinkContext, ResourceLinkContext) {
    (
        ResourceLinkContext::new(LINK_KEY, LINK_ID, LinkRole::Initiator, min_packet::RNS_MTU),
        ResourceLinkContext::new(LINK_KEY, LINK_ID, LinkRole::Responder, min_packet::RNS_MTU),
    )
}

/// Run one transfer to its end: every packet either side emits goes to the
/// other, in order. Returns the receiver's outcomes, in order.
fn run(
    tx: &mut ResourceLinkContext,
    rx: &mut ResourceLinkContext,
    first: (u8, Vec<u8>),
) -> Vec<ResourceRouteOutcome> {
    let mut to_rx = vec![first];
    let mut outcomes = Vec::new();
    for _ in 0..200 {
        if to_rx.is_empty() {
            break;
        }
        let mut to_tx = Vec::new();
        for (ctx, wire) in to_rx.drain(..) {
            let out = rx.on_link_packet(ctx, &wire, 1.0);
            to_tx.extend(out.sends.iter().cloned());
            outcomes.push(out);
        }
        for (ctx, wire) in to_tx {
            to_rx.extend(tx.on_link_packet(ctx, &wire, 1.0).sends);
        }
    }
    outcomes
}

#[test]
fn upgrading_context_delivers_the_admitted_message_only_as_an_upgrade_message() {
    let payload = noise(M1_LEN, 21);
    let (mut tx, mut rx) = pair();
    rx.set_upgrade_gate(vec![M1_LEN]);
    let adv = tx
        .start_send_upgrade(&payload, &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start");
    let outcomes = run(&mut tx, &mut rx, adv);
    let delivered: Vec<_> = outcomes
        .iter()
        .filter_map(|o| o.upgrade_message.clone())
        .collect();
    assert_eq!(delivered, vec![payload], "the exact payload, once");
    assert!(outcomes.iter().all(|o| o.completed_lxmf.is_none()));
    assert_eq!(outcomes.iter().map(|o| o.quarantine_drops).sum::<u64>(), 0);
    assert!(outcomes.iter().all(|o| !o.upgrade_rx_failed));
}

#[test]
fn context_without_a_gate_delivers_as_before() {
    // Control of the arm above: the same transfer, no gate — an ordinary
    // completed Resource.
    let payload = noise(M1_LEN, 21);
    let (mut tx, mut rx) = pair();
    let adv = tx
        .start_send_upgrade(&payload, &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start");
    let outcomes = run(&mut tx, &mut rx, adv);
    let completed: Vec<_> = outcomes
        .iter()
        .filter_map(|o| o.completed_lxmf.clone())
        .collect();
    assert_eq!(completed, vec![payload]);
    assert!(outcomes.iter().all(|o| o.upgrade_message.is_none()));
}

#[test]
fn upgrading_context_drops_a_wrong_size_and_a_second_advertisement() {
    let (mut tx, mut rx) = pair();
    rx.set_upgrade_gate(vec![M1_LEN]);
    // Wrong size first: dropped, and it does not use up "the first ADV".
    let (ctx, wrong) = tx
        .start_send_upgrade(
            &noise(M1_WITH_CLAIM_LEN, 3),
            &PREFIX_RANDOM,
            &RESOURCE_RANDOM,
        )
        .expect("start");
    let out = rx.on_link_packet(ctx, &wrong, 1.0);
    assert_eq!(out.quarantine_drops, 1);
    assert!(out.sends.is_empty(), "no REQ for a refused advertisement");
    // The expected one is admitted.
    let (ctx, right) = tx
        .start_send_upgrade(&noise(M1_LEN, 4), &[0xC1; 4], &[0xC2; 4])
        .expect("start");
    let out = rx.on_link_packet(ctx, &right, 1.0);
    assert_eq!(out.quarantine_drops, 0);
    assert!(
        !out.sends.is_empty(),
        "the admitted advertisement is requested"
    );
    // Its readvertisement is the same transfer, not a second one.
    let again = rx.on_link_packet(ctx, &right, 1.0);
    assert_eq!(again.quarantine_drops, 0);
    // A second transfer of the right size is a second ADV in this state.
    let (ctx, second) = tx
        .start_send_upgrade(&noise(M1_LEN, 5), &[0xD1; 4], &[0xD2; 4])
        .expect("start");
    let out = rx.on_link_packet(ctx, &second, 1.0);
    assert_eq!(out.quarantine_drops, 1);
    assert!(out.sends.is_empty());
}

#[test]
fn upgrading_context_drops_packets_of_other_transfers() {
    let (_, mut rx) = pair();
    rx.set_upgrade_gate(vec![M1_LEN]);
    // A proof, a request and a cancel naming transfers the upgrade does not
    // have: each one dropped and counted.
    for context in [
        min_packet::resource::RESOURCE_PRF_CONTEXT,
        min_packet::resource::RESOURCE_REQ_CONTEXT,
        min_packet::resource::RESOURCE_ICL_CONTEXT,
        min_packet::resource::RESOURCE_RCL_CONTEXT,
        min_packet::resource::RESOURCE_HMU_CONTEXT,
    ] {
        let plain = [0x77u8; 64];
        let wire = seal_link(&LINK_KEY, &LINK_ID, LINK_DIR_INITIATOR, context, 0, &plain);
        let out = rx.on_link_packet(context, &wire, 1.0);
        assert!(out.opened);
        assert_eq!(out.quarantine_drops, 1, "context {context:#04x}");
    }
    // Control: the same packets on a context without a gate are not counted.
    let (_, mut plain_rx) = pair();
    let wire = seal_link(
        &LINK_KEY,
        &LINK_ID,
        LINK_DIR_INITIATOR,
        min_packet::resource::RESOURCE_PRF_CONTEXT,
        0,
        &[0x77u8; 64],
    );
    let out = plain_rx.on_link_packet(min_packet::resource::RESOURCE_PRF_CONTEXT, &wire, 1.0);
    assert_eq!(out.quarantine_drops, 0);
}

#[test]
fn a_cancelled_upgrade_transfer_is_a_failed_reception() {
    let (mut tx, mut rx) = pair();
    rx.set_upgrade_gate(vec![M1_LEN]);
    let (ctx, adv) = tx
        .start_send_upgrade(&noise(M1_LEN, 8), &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start");
    let out = rx.on_link_packet(ctx, &adv, 1.0);
    assert!(!out.upgrade_rx_failed);
    let hash = unseal_adv(&adv, LINK_DIR_INITIATOR).h;
    let icl = seal_link(
        &LINK_KEY,
        &LINK_ID,
        LINK_DIR_INITIATOR,
        min_packet::resource::RESOURCE_ICL_CONTEXT,
        0,
        &hash,
    );
    let out = rx.on_link_packet(min_packet::resource::RESOURCE_ICL_CONTEXT, &icl, 1.0);
    assert!(
        out.upgrade_rx_failed,
        "the sender cancelled the expected message"
    );
    let again = rx.tick(2.0);
    assert!(!again.upgrade_rx_failed, "reported once");
}
