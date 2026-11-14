// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::prekey_rotation::{OfflinePrekeyStore, PrekeyPublic};

/// Unix seconds the test slots are issued at.
const T0: u64 = 1_800_000_000;

struct Peer {
    priv_id: PrivateIdentity,
    dest: Destination,
    /// The current SPK of a rotating store — what part B `ver=3` carries.
    spk: PrekeyPublic,
}

fn peer() -> Peer {
    let priv_id = PrivateIdentity::generate();
    let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
    let spk = OfflinePrekeyStore::new(T0).current();
    Peer { priv_id, dest, spk }
}

impl Peer {
    /// What the recipient knows about the peer from a slim announce: the address + core keys.
    fn core(&self) -> PublicIdentity {
        PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
    }
}

// ─────────── S4: split into parts A and B ───────────

impl Peer {
    fn part_a(&self) -> PqBundlePartA {
        PqBundlePartA::build(&self.priv_id, &self.dest)
    }
    /// What we know about the peer AFTER part A: the bound identity — exactly it
    /// goes into `known_destinations`, and exactly it is then received by part B.
    fn bound(&self) -> PublicIdentity {
        self.part_a().verify(&self.dest.hash, &self.core()).unwrap()
    }
    fn part_b(&self) -> PqBundlePartB {
        PqBundlePartB::build(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
    }
}

/// The reason for the slice: first contact weighs 1964 B instead of 6915 (×3.5).
#[test]
fn split_sizes_are_the_point_of_the_slice() {
    let p = peer();
    let a = p.part_a().to_bytes();
    let b = p.part_b().to_bytes();

    assert_eq!(a.len(), PQ_BUNDLE_PART_A_WIRE_LEN);
    assert_eq!(PQ_BUNDLE_PART_A_WIRE_LEN, 1964);
    assert_eq!(b.len(), PQ_BUNDLE_PART_B_WIRE_LEN);
    // PREKEY-ROTATION S2: 4963 -> 5003 = +8 `valid_until` +32 `spk_x25519`.
    assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

    // First contact — the reason for the slice: 1964 B instead of 6915 for the former
    // monolith (×3.5). The price of the split is named, not hidden: the sum of the parts
    // 6927 B = 6915 + an extra pair `prefix ‖ ver` (2 B) + the duplicated
    // `name_hash` (10 B), without which part B after a restart cannot be
    // verified. S2 adds the 40 B of the rotating SPK on top: 6967.
    assert_eq!(a.len() + b.len(), 6967);
}

#[test]
fn part_a_roundtrip_and_verify_yields_bound_identity() {
    let p = peer();
    let wire = p.part_a().to_bytes();
    let parsed = PqBundlePartA::from_bytes(&wire).expect("parse");
    assert_eq!(parsed, p.part_a());

    let bound = parsed.verify(&p.dest.hash, &p.core()).expect("verify");
    assert!(bound.is_pq_bound());
    assert_eq!(
        bound.mldsa_public().unwrap(),
        &p.priv_id.mldsa_public_bytes()
    );
}

/// Part A has no signatures — so all its protection rests on the address
/// equation. This test is the check that it does rest on it.
#[test]
fn part_a_with_swapped_key_fails_on_address() {
    let p = peer();
    let other = peer();
    let mut forged = p.part_a();
    forged.mldsa_public = other.priv_id.mldsa_public_bytes();

    assert_eq!(
        forged.verify(&p.dest.hash, &p.core()),
        Err(PqBundleError::AddressMismatch),
    );
}

/// TASK-595: a card's part B and a wire part B are told apart by what was
/// signed, with every field equal — the freshness field included. Each
/// verifies only where it was made for.
#[test]
fn a_card_part_b_and_a_wire_part_b_do_not_stand_in_for_each_other() {
    let p = peer();
    let freshness = [0x5A; FRESHNESS_LEN];
    let wire = p.part_b();
    let card = PqBundlePartB::build_for_card(&p.priv_id, &p.dest, &p.spk, freshness);
    assert_eq!(wire.freshness, card.freshness, "scene: the same fields");
    assert_eq!(wire.to_bytes().len(), card.to_bytes().len(), "scene");

    assert!(wire.verify(&p.dest.hash, &p.bound()).is_ok());
    assert!(card.verify_card(&p.dest.hash, &p.bound()).is_ok());
    assert_eq!(
        wire.verify_card(&p.dest.hash, &p.bound()).err(),
        Some(PqBundleError::BadSignature)
    );
    assert_eq!(
        card.verify(&p.dest.hash, &p.bound()).err(),
        Some(PqBundleError::BadSignature)
    );
}

#[test]
fn part_b_roundtrip_yields_prekey_under_and_gate() {
    let p = peer();
    let wire = p.part_b().to_bytes();
    let parsed = PqBundlePartB::from_bytes(&wire).expect("parse");

    let spk = parsed.verify(&p.dest.hash, &p.bound()).expect("verify");
    assert_eq!(spk.mlkem_ek, p.spk.mlkem_ek);
    assert_eq!(spk.x25519_pub, p.spk.x25519_pub);
    assert_eq!(spk.valid_until, p.spk.valid_until);
}

#[test]
fn tampered_prekey_in_part_b_is_rejected() {
    let p = peer();
    let mut b = p.part_b();
    b.spk_mlkem_ek[0] ^= 0xFF;

    assert_eq!(
        b.verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::BadSignature),
    );
}

/// Both S2 fields are signed: the X25519 half of the SPK (without it forward
/// secrecy would rest on ML-KEM alone) and `valid_until` (a sender must not
/// be talked into treating a retired key as current).
#[test]
fn tampered_spk_x25519_or_valid_until_in_part_b_is_rejected() {
    let p = peer();

    let mut x = p.part_b();
    x.spk_x25519[0] ^= 0xFF;
    assert_eq!(
        x.verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::BadSignature),
    );

    let mut until = p.part_b();
    until.valid_until += 1;
    assert_eq!(
        until.verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::BadSignature),
    );
}

/// Part B of a foreign peer is not glued to our record: its signature commits to the
/// ML-DSA key, and that one we store — from part A.
#[test]
fn part_b_of_another_peer_does_not_stick_to_our_record() {
    let p = peer();
    let other = peer();

    assert_eq!(
        other.part_b().verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::BadSignature),
    );
}

/// "A first, then B" is not a convention but a type: a core-only record has no
/// ML-DSA key, nothing to check the signature with, and this is a SEPARATE refusal
/// not a "bad signature".
#[test]
fn part_b_without_part_a_is_a_named_refusal() {
    let p = peer();
    assert_eq!(
        p.part_b().verify(&p.dest.hash, &p.core()),
        Err(PqBundleError::PeerNotBound),
    );
}

/// The sent name is not trusted: a substituted `name_hash` breaks the address
/// equation before the signatures are reached.
#[test]
fn tampered_name_hash_in_part_b_breaks_the_address() {
    let p = peer();
    let mut b = p.part_b();
    b.name_hash[0] ^= 0xFF;

    assert_eq!(
        b.verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::AddressMismatch),
    );
}

/// The version is the FIRST byte of the signed material, so a signature
/// made over the material of an older version is not a part B `ver=3`:
/// neither the monolith (`ver=1`) nor the pre-rotation split (`ver=2`).
/// The older material is assembled by hand, over the very same fields.
#[test]
fn signature_over_ver2_material_is_not_a_valid_ver3_part_b() {
    let p = peer();
    let freshness = [0x5A; FRESHNESS_LEN];
    for older in [1u8, PQ_BUNDLE_SPLIT_VER] {
        let signed_older = build_part_b_signed_data(
            PQ_BUNDLE_PART_B_WIRE_DOMAIN,
            older,
            &p.dest.hash,
            &p.priv_id.mldsa_public_bytes(),
            &p.dest.name_hash,
            &freshness,
            p.spk.valid_until,
            &p.spk.x25519_pub,
            &p.spk.mlkem_ek,
        );
        let smuggled = PqBundlePartB {
            name_hash: p.dest.name_hash,
            freshness,
            valid_until: p.spk.valid_until,
            spk_x25519: p.spk.x25519_pub,
            spk_mlkem_ek: p.spk.mlkem_ek,
            signature: p.priv_id.sign(&signed_older),
            mldsa_signature: p.priv_id.mldsa_sign(&signed_older),
        };

        assert_eq!(
            smuggled.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
            "a signature over ver={older} material verified as part B ver=3",
        );
    }
}

/// Hard cutover (plan §3 D1): a part B of the previous version is refused,
/// not half-parsed. The 4963-byte `ver=2` layout fails on length before
/// anything else; a blob of the new length carrying `ver=2` fails on the
/// version byte — the length alone must not be what tells them apart.
#[test]
fn a_ver2_part_b_is_refused_after_cutover() {
    const LEGACY_V2_PART_B_WIRE_LEN: usize = 4963;
    let p = peer();

    let mut legacy = vec![0u8; LEGACY_V2_PART_B_WIRE_LEN];
    legacy[0] = PQ_BUNDLE_PART_B_PREFIX;
    legacy[1] = PQ_BUNDLE_SPLIT_VER;
    assert_eq!(
        PqBundlePartB::from_bytes(&legacy),
        Err(PqBundleError::BadPartBLength {
            got: LEGACY_V2_PART_B_WIRE_LEN
        }),
    );

    let mut relabelled = p.part_b().to_bytes();
    relabelled[1] = PQ_BUNDLE_SPLIT_VER;
    assert_eq!(
        PqBundlePartB::from_bytes(&relabelled),
        Err(PqBundleError::UnsupportedPartBVersion {
            got: PQ_BUNDLE_SPLIT_VER
        }),
    );
}

/// Golden: the `ver=3` layout is pinned by length, by field offsets and by a
/// digest over a struct with fixed field values. Signatures are fixed bytes
/// here on purpose — the pin is about WHERE each field sits, and ML-DSA
/// signing is not byte-deterministic.
#[test]
fn part_b_v3_layout_is_pinned_by_length_and_digest() {
    use sha2::{Digest, Sha256};

    assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

    let b = PqBundlePartB {
        name_hash: [0x11; NAME_HASH_LEN],
        freshness: [0x22; FRESHNESS_LEN],
        valid_until: 0x0102_0304_0506_0708,
        spk_x25519: [0x33; SPK_X25519_LEN],
        spk_mlkem_ek: [0x44; MLKEM1024_EK_LEN],
        signature: [0x55; SIGNATURE_LEN],
        mldsa_signature: [0x66; ML_DSA_65_SIG_LEN],
    };
    let wire = b.to_bytes();
    assert_eq!(wire.len(), 5003);

    assert_eq!(wire[0], PQ_BUNDLE_PART_B_PREFIX);
    assert_eq!(wire[1], 3);
    assert_eq!(&wire[2..12], &[0x11; 10]);
    assert_eq!(&wire[12..22], &[0x22; 10]);
    assert_eq!(&wire[22..30], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&wire[30..62], &[0x33; 32]);
    assert_eq!(&wire[62..1630], &[0x44; 1568][..]);
    assert_eq!(&wire[1630..1694], &[0x55; 64][..]);
    assert_eq!(&wire[1694..], &[0x66; 3309][..]);

    // Cross-checked outside the codec: the same bytes assembled by hand from
    // the plan §4 layout in Python give the same digest prefix.
    let digest = Sha256::digest(&wire);
    assert_eq!(
        hex_short(&digest[..8]),
        "7a585fa8dfa4b32d",
        "part B v3 layout changed — this is a wire break, not a refactor",
    );

    assert_eq!(PqBundlePartB::from_bytes(&wire), Ok(b));
}

/// The parts are told apart by an EXPLICIT tag. The test also catches the reverse:
/// a monolith passed as a part is rejected by length, not parsed halfway.
#[test]
fn parts_are_told_apart_by_prefix_not_by_length() {
    let p = peer();
    let prefixes = [
        PQ_BUNDLE_REQUEST_PREFIX,
        PQ_BUNDLE_PART_A_PREFIX,
        PQ_BUNDLE_PART_B_PREFIX,
        PQ_BUNDLE_CACHED_PREFIX,
    ];
    for (i, a) in prefixes.iter().enumerate() {
        for b in &prefixes[i + 1..] {
            assert_ne!(a, b, "bundle prefixes must differ");
        }
    }

    // A foreign length (what the monolith `ver = 1` weighed) is rejected by BOTH
    // parts by length, not parsed halfway.
    let alien = vec![PQ_BUNDLE_PART_A_PREFIX; 6915];
    assert_eq!(
        PqBundlePartA::from_bytes(&alien),
        Err(PqBundleError::BadPartALength { got: 6915 }),
    );
    assert_eq!(
        PqBundlePartB::from_bytes(&alien),
        Err(PqBundleError::BadPartBLength { got: 6915 }),
    );

    // Part A given as part B: the length does not match before the prefix.
    let mut a_wire = p.part_a().to_bytes();
    assert!(matches!(
        PqBundlePartB::from_bytes(&a_wire),
        Err(PqBundleError::BadPartBLength { .. })
    ));

    // But with the right length it is the prefix that decides.
    a_wire[0] = PQ_BUNDLE_PART_B_PREFIX;
    assert_eq!(
        PqBundlePartA::from_bytes(&a_wire),
        Err(PqBundleError::BadPrefix {
            got: PQ_BUNDLE_PART_B_PREFIX
        }),
    );
}

#[test]
fn split_request_carries_address_which_part_and_challenge() {
    let p = peer();
    let challenge = [0x3C; FRESHNESS_LEN];
    for want in [
        PqBundleWant::Verify,
        PqBundleWant::Prekey,
        PqBundleWant::Cached,
    ] {
        let wire = encode_split_bundle_request(&p.dest.hash, want, &challenge);
        assert_eq!(wire.len(), PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
        assert_eq!(
            decode_split_bundle_request(&wire).expect("decode"),
            PqBundleRequest {
                wanted: p.dest.hash,
                want,
                challenge,
            },
        );
    }

    // The want byte is wire: pinned, not derived from the enum order.
    assert_eq!(PqBundleWant::Cached.to_wire(), 0x03);

    let mut bad = encode_split_bundle_request(&p.dest.hash, PqBundleWant::Verify, &challenge);
    bad[2] = 0x09;
    assert_eq!(
        decode_split_bundle_request(&bad),
        Err(PqBundleError::UnknownWant { got: 0x09 }),
    );

    // "Which part" is a field, not a guess from the length; the call goes at the tail.
    assert_eq!(
        PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN,
        3 + ADDRESS_LEN + FRESHNESS_LEN
    );
    assert_eq!(PQ_BUNDLE_REQUEST_VER, 3);
}

/// TASK-170 §3.0 S1: the request has its own version, so a request
/// without a challenge (the split-era `ver = 2`) is refused by name
/// rather than read as a shorter request.
#[test]
fn request_of_the_split_version_is_refused() {
    let p = peer();
    let mut old =
        encode_split_bundle_request(&p.dest.hash, PqBundleWant::Prekey, &[0; FRESHNESS_LEN]);
    old[1] = PQ_BUNDLE_SPLIT_VER;
    assert_eq!(
        decode_split_bundle_request(&old),
        Err(PqBundleError::UnsupportedRequestVersion {
            got: PQ_BUNDLE_SPLIT_VER
        }),
    );
}

/// Golden: the layout of part A is pinned by a digest with fixed seeds.
/// Non-circular: the address is computed independently of the codec, via
/// `compute_destination_hash_from_name_hash`, and part A is enough for
/// it to match.
#[test]
fn golden_part_a_layout_is_pinned() {
    use sha2::{Digest, Sha256};

    let priv_id = PrivateIdentity::from_seeds([0x11; 32], [0x22; 32]);
    let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
    let wire = PqBundlePartA::build(&priv_id, &dest).to_bytes();

    assert_eq!(wire[0], PQ_BUNDLE_PART_A_PREFIX);
    assert_eq!(wire[1], PQ_BUNDLE_SPLIT_VER);
    assert_eq!(
        &wire[2..2 + ML_DSA_65_PUB_LEN],
        &priv_id.mldsa_public_bytes()[..]
    );
    assert_eq!(&wire[2 + ML_DSA_65_PUB_LEN..], &dest.name_hash[..]);

    let digest = Sha256::digest(&wire);
    assert_eq!(
        hex_short(&digest[..8]),
        "2b476b38c4ce9dae",
        "part A layout changed — this is a wire break, not a refactor",
    );

    // The non-circular half: the address is computed AROUND the bundle codec, and part
    // A is enough for it to match. If the split carried away from A something
    // needed for the equation, it would break precisely here.
    assert_eq!(
        compute_destination_hash_from_name_hash(&dest.name_hash, &priv_id.public().hash()),
        dest.hash,
    );
}
// ─────────── TASK-170 §3.0: the bundle from a cache ───────────

impl Peer {
    fn cached(&self) -> PqBundleCached {
        PqBundleCached {
            core_pub: self.priv_id.public().to_bytes(),
            part_a: self.part_a(),
            part_b: self.part_b(),
        }
    }
}

/// The answer carries the core key, so a node that never heard the
/// owner's announce verifies it and ends up where parts A and B lead.
#[test]
fn cached_answer_roundtrips_and_verifies_to_the_bound_identity_and_prekey() {
    let p = peer();
    let wire = p.cached().to_bytes();
    assert_eq!(wire.len(), PQ_BUNDLE_CACHED_WIRE_LEN);
    assert_eq!(PQ_BUNDLE_CACHED_WIRE_LEN, 7034);
    assert_eq!(wire[0], PQ_BUNDLE_CACHED_PREFIX);
    assert_eq!(&wire[1..1 + CORE_PUBLIC_LEN], &p.core().to_bytes()[..]);
    assert_eq!(
        &wire[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN],
        &(PQ_BUNDLE_PART_A_WIRE_LEN as u16).to_be_bytes()[..],
    );

    let parsed = PqBundleCached::from_bytes(&wire).expect("parse");
    assert_eq!(parsed, p.cached());
    let (bound, prekey) = parsed.verify(&p.dest.hash).expect("verify");
    assert_eq!(bound, p.bound());
    assert_eq!(prekey, p.part_b().verify(&p.dest.hash, &p.bound()).unwrap());
}

/// The answer names its own address; the pull registry keys on it.
#[test]
fn cached_answer_names_its_address_and_refuses_another() {
    let p = peer();
    let other = peer();
    assert_eq!(p.cached().address(), Ok(p.dest.hash));
    assert_eq!(
        p.cached().verify(&other.dest.hash),
        Err(PqBundleError::AddressMismatch),
    );
}

/// A cache cannot glue parts of two identities: a foreign core key breaks
/// the address equation, a foreign part B breaks the signature.
#[test]
fn cached_answer_does_not_verify_with_foreign_parts() {
    let p = peer();
    let other = peer();

    let mut foreign_core = p.cached();
    foreign_core.core_pub = other.priv_id.public().to_bytes();
    assert_eq!(
        foreign_core.verify(&p.dest.hash),
        Err(PqBundleError::AddressMismatch),
    );

    let mut foreign_b = p.cached();
    foreign_b.part_b = other.part_b();
    assert_eq!(
        foreign_b.verify(&p.dest.hash),
        Err(PqBundleError::BadSignature),
    );
}

#[test]
fn malformed_cached_answers_are_refused_by_field() {
    let wire = peer().cached().to_bytes();

    assert_eq!(
        PqBundleCached::from_bytes(&wire[..wire.len() - 1]),
        Err(PqBundleError::BadCachedLength {
            got: PQ_BUNDLE_CACHED_WIRE_LEN - 1
        }),
    );

    let mut bad = wire.clone();
    bad[0] = PQ_BUNDLE_PART_A_PREFIX;
    assert_eq!(
        PqBundleCached::from_bytes(&bad),
        Err(PqBundleError::BadPrefix {
            got: PQ_BUNDLE_PART_A_PREFIX
        }),
    );

    let mut bad = wire.clone();
    bad[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(
        PqBundleCached::from_bytes(&bad),
        Err(PqBundleError::BadPartALength { got: 7 }),
    );

    let mut bad = wire.clone();
    bad[3 + CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN] = PQ_BUNDLE_PART_A_PREFIX;
    assert_eq!(
        PqBundleCached::from_bytes(&bad),
        Err(PqBundleError::BadPrefix {
            got: PQ_BUNDLE_PART_A_PREFIX
        }),
    );
}

#[test]
fn busy_answer_is_pinned_and_refuses_a_request() {
    let wire = encode_bundle_busy(0x0102);
    assert_eq!(wire, [0xCA, 0x01, 0x02]);
    assert_eq!(decode_bundle_busy(&wire), Ok(0x0102));
    assert_eq!(
        decode_bundle_busy(&wire[..2]),
        Err(PqBundleError::BadLength { got: 2 })
    );
    let request = encode_split_bundle_request(&[1; ADDRESS_LEN], PqBundleWant::Cached, &[2; 10]);
    assert_eq!(
        decode_bundle_busy(&request),
        Err(PqBundleError::BadLength { got: request.len() })
    );
    assert_eq!(
        decode_split_bundle_request(&wire),
        Err(PqBundleError::BadLength { got: 3 }),
        "a busy answer is not read as a request"
    );
}

/// Coverage No. 1 that survived the monolith's removal: substitution of the CORE keys.
/// The address equation closes on the whole triple, so a foreign X25519/Ed25519
/// with a correct ML-DSA does not match, just as the reverse substitution does not.
#[test]
fn part_a_does_not_verify_against_another_peers_core_keys() {
    let p = peer();
    let other = peer();
    assert_eq!(
        p.part_a().verify(&p.dest.hash, &other.core()),
        Err(PqBundleError::AddressMismatch),
    );
}

/// Coverage No. 2: part A, taken from someone else's exchange, does not fit
/// another address — the API does not offer "accept a part at all".
#[test]
fn part_a_does_not_verify_against_another_address() {
    let p = peer();
    let other = peer();
    assert_eq!(
        p.part_a().verify(&other.dest.hash, &p.core()),
        Err(PqBundleError::AddressMismatch),
    );
}

/// Coverage No. 3: `freshness` is part of the signed material, and a substitution
/// is caught by the signature (the address does not commit to it).
#[test]
fn tampered_freshness_in_part_b_is_rejected() {
    let p = peer();
    let mut b = p.part_b();
    b.freshness[0] ^= 0xFF;
    assert_eq!(
        b.verify(&p.dest.hash, &p.bound()),
        Err(PqBundleError::BadSignature),
    );
}
