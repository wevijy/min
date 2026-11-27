// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn identity_roundtrip_bytes() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    // 64B core roundtrip → unbound identity: the same core keys, but WITHOUT
    // ML-DSA pub ⇒ != bound pub_id and core-hash != binding-hash.
    let unbound = PublicIdentity::from_bytes(&pub_id.to_bytes()).expect("parse core");
    assert_eq!(unbound.to_bytes(), pub_id.to_bytes());
    assert!(unbound.mldsa_public().is_none());
    assert_ne!(unbound, pub_id);
    assert_ne!(unbound.hash(), pub_id.hash(), "core-hash != binding-hash");
}

#[test]
fn core_public_split_and_join_follow_the_identity_layout() {
    let pub_id = PrivateIdentity::generate().public();
    let core = pub_id.to_bytes();
    let (x25519, ed25519) = split_core_public(&core);
    assert_eq!(x25519, pub_id.encryption_pub_bytes());
    assert_eq!(ed25519, pub_id.sign_pub_bytes());
    assert_eq!(join_core_public(&x25519, &ed25519), core);
}

/// S8c: hybrid bytes (2016B) restore the bound identity byte for byte,
/// the binding hash matches; the address commits to the ML-DSA pub.
#[test]
fn identity_hybrid_roundtrip_binds_mldsa() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let hybrid = pub_id.hybrid_bytes().expect("bound → Some");
    assert_eq!(hybrid.len(), 64 + ML_DSA_65_PUB_LEN);
    let parsed = PublicIdentity::from_hybrid_bytes(&hybrid).expect("parse hybrid");
    assert_eq!(parsed, pub_id);
    assert_eq!(parsed.hash(), pub_id.hash());
    assert_eq!(
        parsed.mldsa_public().expect("bound"),
        &priv_id.mldsa_public_bytes()
    );
    // the binding hash really depends on the ML-DSA pub: by substituting the ML-DSA
    // of another identity (the same core), we get a different address.
    let other_mldsa = PrivateIdentity::generate().mldsa_public_bytes();
    let core = pub_id.to_bytes();
    let spoofed = PublicIdentity::from_core_and_mldsa(&core, &other_mldsa).expect("spoof bound");
    assert_ne!(
        spoofed.hash(),
        pub_id.hash(),
        "substituting ML-DSA changes the address"
    );
}

/// ANNOUNCE-A2: the persist representation is read by both widths, and
/// core-only honestly reports that there is no PQ key.
#[test]
fn stored_bytes_roundtrip_core_only_and_hybrid() {
    let priv_id = PrivateIdentity::generate();
    let bound = priv_id.public();
    let core_only = PublicIdentity::from_bytes(&bound.to_bytes()).expect("parse core");

    let bound_blob = bound.stored_bytes();
    assert_eq!(bound_blob.len(), HYBRID_PUBLIC_LEN);
    let parsed = PublicIdentity::from_stored_bytes(&bound_blob).expect("hybrid");
    assert_eq!(parsed, bound);
    assert!(parsed.is_pq_bound());

    let core_blob = core_only.stored_bytes();
    assert_eq!(core_blob.len(), CORE_PUBLIC_LEN);
    let parsed = PublicIdentity::from_stored_bytes(&core_blob).expect("core-only");
    assert_eq!(parsed, core_only);
    assert!(!parsed.is_pq_bound());
    // The core keys are the same — encryption and signature verify are possible already now.
    assert_eq!(parsed.to_bytes(), bound.to_bytes());
    // …but it has no address: hash() of core-only matches the core hash,
    // not the address of a bound identity.
    assert_ne!(parsed.hash(), bound.hash());
}

/// Any other length of a persist blob is an error, not "almost core".
#[test]
fn from_stored_bytes_rejects_other_lengths() {
    for len in [
        0usize,
        32,
        63,
        65,
        HYBRID_PUBLIC_LEN - 1,
        HYBRID_PUBLIC_LEN + 1,
    ] {
        let err = PublicIdentity::from_stored_bytes(&vec![0u8; len]).unwrap_err();
        assert!(
            matches!(err, IdentityError::InvalidStoredLength { got } if got == len),
            "len={len} → {err}"
        );
    }
}

#[test]
fn identity_hash_is_address_wide_and_stable() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let h1 = pub_id.hash();
    let h2 = pub_id.hash();
    assert_eq!(h1.len(), ADDRESS_LEN);
    assert_eq!(h1, h2);
}

/// The widths are fixed by values: address — 24, RNS-truncated hash — 16.
/// Their INEQUALITY itself is checked at compile time
/// ([`_ASSERT_ADDRESS_WIDER_THAN_TRUNCATED_HASH`]) — it is exactly this that
/// makes the compiler find the address sites, and if the constants
/// become equal, the build fails, not a test.
#[test]
fn address_and_truncated_hash_widths_are_pinned() {
    assert_eq!(ADDRESS_LEN, 24);
    assert_eq!(TRUNCATED_HASH_LEN, 16);
    assert_eq!(truncated_hash(b"x").len(), TRUNCATED_HASH_LEN);
}

#[test]
fn identity_signs_and_verifies() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let msg = b"hello reticulum";
    let sig = priv_id.sign(msg);
    assert!(pub_id.verify(msg, &sig));
    // tamper: should fail
    let mut bad = sig;
    bad[0] ^= 0x01;
    assert!(!pub_id.verify(msg, &bad));
}

#[test]
fn destination_hash_is_deterministic() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
    let d2 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
    assert_eq!(d1.hash, d2.hash);
    assert_eq!(d1.identity_hash, pub_id.hash());
}

#[test]
fn group_destination_address_equals_single() {
    // Anchor of the feasibility-doc correction (S-CH1, confirmed by golden vs
    // python-rns): the GROUP address is IDENTICAL to SINGLE; the PSK is orthogonal.
    // If this assert fails, someone reintroduced the wrong
    // identity_hash=SHA256(psk) logic. The type is Group in that case.
    let pub_id = PrivateIdentity::generate().public();
    let single = Destination::single_input(&pub_id, "min", &["channel"]).unwrap();
    let group = Destination::group_input(&pub_id, "min", &["channel"]).unwrap();
    assert_eq!(group.hash, single.hash, "GROUP address must == SINGLE");
    assert_eq!(group.identity_hash, single.identity_hash);
    assert_eq!(group.name_hash, single.name_hash);
    assert_eq!(group.destination_type(), DestinationType::Group);
    assert_eq!(single.destination_type(), DestinationType::Single);
}

#[test]
fn group_input_inherits_dot_validation() {
    let pub_id = PrivateIdentity::generate().public();
    assert!(matches!(
        Destination::group_input(&pub_id, "min.evil", &["c"]).unwrap_err(),
        DestinationError::DotInAppName(_)
    ));
    assert!(matches!(
        Destination::group_input(&pub_id, "min", &["a.b"]).unwrap_err(),
        DestinationError::DotInAspect(_)
    ));
}

#[test]
fn destination_hashing_name_excludes_identity_hex() {
    // Teaching point: the name for hashing must NOT contain the identity hex —
    // it goes into the hash as a separate binary argument. This test guards
    // against a regression where someone mixes hex into hashing_name.
    let name_no_aspects = build_hashing_name("min", &[]);
    assert_eq!(name_no_aspects, "min");
    let name_with = build_hashing_name("min", &["delivery", "v1"]);
    assert_eq!(name_with, "min.delivery.v1");
}

#[test]
fn destination_display_name_contains_identity_hex() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let dest = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
    assert!(dest.display_name.starts_with("min."));
    assert!(dest.display_name.ends_with(".chat"));
    assert!(dest.display_name.contains(&pub_id.hex_hash()));
}

#[test]
fn different_app_names_produce_different_destinations() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
    let d2 = Destination::single_input(&pub_id, "lxmf", &["chat"]).unwrap();
    assert_ne!(d1.hash, d2.hash);
}

#[test]
fn different_aspects_produce_different_destinations() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
    let d2 = Destination::single_input(&pub_id, "min", &["delivery"]).unwrap();
    assert_ne!(d1.hash, d2.hash);
}

#[test]
fn app_name_with_dot_is_rejected() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let err = Destination::single_input(&pub_id, "min.evil", &["chat"]).unwrap_err();
    assert!(matches!(err, DestinationError::DotInAppName(_)));
}

#[test]
fn aspect_with_dot_is_rejected() {
    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();
    let err = Destination::single_input(&pub_id, "min", &["chat.v1"]).unwrap_err();
    assert!(matches!(err, DestinationError::DotInAspect(_)));
}

/// S8: the ML-DSA-65 key is deterministic from the sign-seed (one seed ⇒ one
/// pubkey), sign/verify round-trip passes, lengths are wire-exact.
#[test]
fn mldsa_deterministic_and_roundtrip() {
    let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let pk = id.mldsa_public_bytes();
    assert_eq!(pk.len(), ML_DSA_65_PUB_LEN);
    assert_eq!(
        pk,
        id_same.mldsa_public_bytes(),
        "same seed ⇒ same ML-DSA pubkey"
    );
    let msg = b"announce signed bytes";
    let sig = id.mldsa_sign(msg);
    assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
    assert!(mldsa_verify(&pk, msg, &sig), "round-trip verify");
}

/// S8: fail-closed — tampering with a message/signature and a foreign key are rejected.
#[test]
fn mldsa_tamper_and_wrong_key_rejected() {
    let id = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
    let other = PrivateIdentity::from_seeds([3u8; 32], [4u8; 32]);
    let msg = b"hello pq world";
    let pk = id.mldsa_public_bytes();
    let mut sig = id.mldsa_sign(msg);
    assert!(mldsa_verify(&pk, msg, &sig));
    assert!(!mldsa_verify(&pk, b"hello pq w0rld", &sig), "tamper msg");
    assert!(
        !mldsa_verify(&other.mldsa_public_bytes(), msg, &sig),
        "foreign key"
    );
    sig[10] ^= 0xFF;
    assert!(!mldsa_verify(&pk, msg, &sig), "tamper sig");
}

/// P3-B.2: the ML-KEM base seed is deterministic from the identity (the same identity ⇒
/// the same seed), differs between identities, and is domain-separated from the ML-DSA
/// seed of the same identity.
#[test]
fn mlkem_derivation_seed_deterministic_and_domain_separated() {
    let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let other = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
    let seed = id.mlkem_derivation_seed();
    assert_eq!(seed.len(), 32);
    assert_eq!(
        *seed,
        *id_same.mlkem_derivation_seed(),
        "same identity ⇒ same ML-KEM seed"
    );
    assert_ne!(
        *seed,
        *other.mlkem_derivation_seed(),
        "different identities ⇒ different seeds"
    );
    // Domain separation: ML-KEM seed ≠ HKDF(sign_seed, MLDSA_SEED_INFO).
    let mut mldsa_seed = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &id.sign_key_bytes()[..])
        .expand(MLDSA_SEED_INFO, &mut mldsa_seed[..])
        .unwrap();
    assert_ne!(*seed, *mldsa_seed, "ML-KEM domain ≠ ML-DSA domain");
}

// ── `X25519-LOW-ORDER-UNCHECKED` ────────────────────────────────────────

/// Canonical small-order Curve25519 points (orders 1, 2, 4 and 8) —
/// the same set as libsodium's blacklist. Here they are the INPUT of the test, not the
/// implementation: the code checks the DH output, so the list need not be
/// complete for the check to work.
const LOW_ORDER_POINTS: [[u8; 32]; 4] = [
    // order 1 — the neutral element
    [0u8; 32],
    // order 2
    {
        let mut p = [0u8; 32];
        p[0] = 1;
        p
    },
    // order 8
    hex_point(b"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    // order 8 (second)
    hex_point(b"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
];

/// const-hex: the point literal is read by eye against the published
/// value, not assembled from decimal bytes.
const fn hex_point(hex: &[u8; 64]) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not hex"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]);
        i += 1;
    }
    out
}

#[test]
fn low_order_points_collapse_the_shared_secret_to_zero() {
    // The mechanism the check is for: with such a point ANY secret
    // gives the same zero "shared secret".
    let a = PrivateIdentity::generate();
    let b = PrivateIdentity::generate();
    let mut checked = 0usize;
    for point in LOW_ORDER_POINTS {
        assert_eq!(
            a.diffie_hellman(&point),
            [0u8; 32],
            "small-order point must yield a zero secret"
        );
        assert_eq!(a.diffie_hellman(&point), b.diffie_hellman(&point));
        assert!(x25519_pub_is_degenerate(&point));
        checked += 1;
    }
    assert_eq!(checked, LOW_ORDER_POINTS.len(), "points examined");
}

#[test]
fn honest_key_is_contributory_and_not_degenerate() {
    // Control arm: without it "everything is degenerate" is indistinguishable from "the check
    // works".
    let a = PrivateIdentity::generate();
    let b = PrivateIdentity::generate();
    let b_pub = b.public().encryption_pub_bytes();
    assert!(!x25519_pub_is_degenerate(&b_pub));
    let shared = a.diffie_hellman(&b_pub);
    assert!(x25519_shared_is_contributory(&shared));
    assert_ne!(shared, [0u8; 32]);
}

#[test]
fn from_bytes_rejects_a_degenerate_x25519_half() {
    // Type funnel: a degenerate recipient does not reach `min_crypto::pair_envelope::seal`,
    // because a `PublicIdentity` with it cannot be built.
    let good = PrivateIdentity::generate().public();
    let mut rejected = 0usize;
    for point in LOW_ORDER_POINTS {
        let mut raw = good.to_bytes();
        raw[..32].copy_from_slice(&point);
        match PublicIdentity::from_bytes(&raw) {
            Err(IdentityError::DegenerateX25519) => rejected += 1,
            other => panic!("expected DegenerateX25519, got {other:?}"),
        }
    }
    assert_eq!(rejected, LOW_ORDER_POINTS.len(), "points rejected");
    // Control: honest bytes of the same shape are accepted.
    assert!(PublicIdentity::from_bytes(&good.to_bytes()).is_ok());
}

#[test]
fn hybrid_and_stored_parsers_inherit_the_same_gate() {
    // `from_hybrid_bytes` / `from_stored_bytes` go through `from_bytes`,
    // and the check must be one for all three entry points.
    let good = PrivateIdentity::generate().public();
    let hybrid = good.hybrid_bytes().expect("own identity — hybrid");
    let mut bad = hybrid.clone();
    bad[..32].copy_from_slice(&LOW_ORDER_POINTS[2]);
    assert!(matches!(
        PublicIdentity::from_hybrid_bytes(&bad),
        Err(IdentityError::DegenerateX25519)
    ));
    assert!(matches!(
        PublicIdentity::from_stored_bytes(&bad),
        Err(IdentityError::DegenerateX25519)
    ));
    assert!(PublicIdentity::from_hybrid_bytes(&hybrid).is_ok());
    assert!(PublicIdentity::from_stored_bytes(&hybrid).is_ok());
}

/// TASK-600: the core public bytes come from the two core keys alone and
/// match those of the full public identity.
#[test]
fn public_bytes_are_the_core_of_the_public_identity() {
    for _ in 0..8 {
        let id = PrivateIdentity::generate();
        assert_eq!(id.public_bytes(), id.public().to_bytes());
    }
    let fixed = PrivateIdentity::from_seeds([3; 32], [4; 32]);
    assert_eq!(fixed.public_bytes(), fixed.public().to_bytes());
}
