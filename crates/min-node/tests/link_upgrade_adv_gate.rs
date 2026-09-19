//! U19 of `LINK-PQ-UPGRADE` (`plans/link-pq-upgrade.md` §3.2 item 3, §12) on
//! real Resource advertisements: the sans-io gate of
//! `min_ratchet::link_upgrade` against what `min-resource` actually builds.
//!
//! `min-ratchet` does not depend on the Resource layer, so the gate works on
//! mirrored geometry; here the mirrors meet their owners, and the formula for
//! `t` meets the real Token. The upgrade's own send path arrives with the node
//! wiring (commit 2); until then "sent without compression" is the explicit
//! `compressed = false` call of `ResourceSender::new` that path will make, and
//! the control is today's `start_send`, which compresses when it wins.

use min_crypto::link::{seal_link, LINK_DIR_INITIATOR, LINK_DIR_RESPONDER};
use min_crypto::Token;
use min_node::prop_peer;
use min_node::resource_session::ResourceLinkState;
use min_packet::mtu::HEADER_MINSIZE_LINK;
use min_packet::resource::{compose_adv_flags, ResourceAdvertisement, RANDOM_HASH_SIZE};
use min_ratchet::link_upgrade::{
    adv_gate, encode_announce, encode_announce_ack, encode_m4, upgrade_parts, upgrade_stream_len,
    AdvReject, AdvShape, LINK_PQ_UPGRADE_V1, M1_LEN, M1_WITH_CLAIM_LEN, M2_V1_LEN,
    M2_V1_WITH_PART_A_LEN, M3_V1_LEN, PROPAGATION_APP_NAME, PROPAGATION_ASPECT,
    RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY, RESOURCE_RANDOM_PREFIX_LEN, RESOURCE_SDU,
};
use min_resource::consts::SDU;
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
/// compression, the Link Token, and `request_id` as given.
fn adv_with(payload: &[u8], request_id: Option<Vec<u8>>) -> ResourceAdvertisement {
    let token = Token::from_derived_key_256(&LINK_KEY);
    let (_, adv) = ResourceSender::new(
        payload,
        payload,
        false,
        &PREFIX_RANDOM,
        &RESOURCE_RANDOM,
        SDU,
        request_id,
        |p| token.encrypt(p),
    )
    .expect("an upgrade message fits one segment");
    ResourceAdvertisement::unpack(&adv.pack(0)).expect("own ADV unpacks")
}

/// What the upgrade send path will do.
fn upgrade_adv(payload: &[u8]) -> ResourceAdvertisement {
    adv_with(payload, None)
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
    assert_eq!(PROPAGATION_APP_NAME, prop_peer::LXMF_APP_NAME);
    assert_eq!(PROPAGATION_ASPECT, prop_peer::PROPAGATION_ASPECT);
}

#[test]
fn u19_real_advertisements_of_the_five_sizes_pass_the_gate() {
    for (seed, len) in (1u64..).zip(UPGRADE_LENS) {
        let adv = upgrade_adv(&noise(len, seed));
        assert_eq!(
            adv.t,
            upgrade_stream_len(len) as u64,
            "{len}: the §7.1 formula is the real Token stream"
        );
        assert_eq!(adv.n, upgrade_parts(upgrade_stream_len(len)) as u64);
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

    // Control: the same payload through today's `start_send` is compressed,
    // and the gate sees it.
    let mut state = ResourceLinkState::new(LINK_KEY);
    let (_, (_, adv_payload)) = state
        .start_send(&zeros, &PREFIX_RANDOM, &RESOURCE_RANDOM)
        .expect("start_send");
    let compressed = shape(&ResourceAdvertisement::unpack(&adv_payload).expect("ADV"));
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
        HEADER_MINSIZE_LINK + seal_link(&LINK_KEY, &LINK_ID, dir, 0, plain).len()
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
