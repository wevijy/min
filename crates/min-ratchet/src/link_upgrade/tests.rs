// SPDX-License-Identifier: Apache-2.0
use super::*;
use hkdf::Hkdf;
use min_crypto::link::seal_link;

const LXMF: &str = "lxmf";
const DELIVERY: &str = "delivery";
const PROPAGATION: &str = "propagation";
const LINK_ID: [u8; LINK_ID_LEN] = [0x11; LINK_ID_LEN];
const OTHER_LINK_ID: [u8; LINK_ID_LEN] = [0x12; LINK_ID_LEN];
const LR_X25519: [u8; X25519_PUB_LEN] = [0x21; X25519_PUB_LEN];
const LR_ED25519: [u8; ED25519_PUB_LEN] = [0x22; ED25519_PUB_LEN];
const LP_X25519: [u8; X25519_PUB_LEN] = [0x23; X25519_PUB_LEN];
const BASE_CLASSIC: [u8; LINK_SESSION_BASE_LEN] = [0x5A; LINK_SESSION_BASE_LEN];
const V2: u8 = LINK_PQ_UPGRADE_V1 + 1;
/// An ignorable flag bit (4–7): skipped by the codec, bound by the transcript.
const IGNORABLE_BIT: u8 = 1 << 4;
/// A critical flag bit no version defines.
const UNKNOWN_CRITICAL_BIT: u8 = 1 << 2;
/// u = 0, a low-order Curve25519 point: X25519 with it is all zeroes.
const LOW_ORDER_X25519: [u8; X25519_PUB_LEN] = [0; X25519_PUB_LEN];

struct Party {
    id: PrivateIdentity,
    delivery: Destination,
    propagation: Destination,
}

fn party(seed: u8) -> Party {
    let id = PrivateIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]);
    let public = id.public();
    Party {
        delivery: Destination::single_input(&public, LXMF, &[DELIVERY]).expect("valid name"),
        propagation: Destination::single_input(&public, LXMF, &[PROPAGATION]).expect("valid name"),
        id,
    }
}

/// R serves its propagation destination; I is a client (delivery) or, with a
/// claim, a peer (propagation).
struct Scene {
    r: Party,
    i: Party,
    tb: Tb,
}

fn scene() -> Scene {
    let r = party(0x31);
    let i = party(0x41);
    let tb = Tb::new(
        &LINK_ID,
        &r.propagation.hash,
        &LR_X25519,
        &LR_ED25519,
        &LP_X25519,
    );
    Scene { r, i, tb }
}

#[derive(Clone, Copy, Debug)]
enum Key {
    Bound,
    NeedsBundle,
}

impl Scene {
    fn responder_key(&self, key: Key) -> ResponderKey {
        match key {
            Key::Bound => ResponderKey::Bound {
                identity: self.r.id.public(),
                name_hash: self.r.propagation.name_hash,
            },
            Key::NeedsBundle => ResponderKey::NeedsBundle {
                core: PublicIdentity::from_bytes(&self.r.id.public_bytes()).expect("core"),
            },
        }
    }

    fn i_dest(&self, claim: bool) -> &Destination {
        if claim {
            &self.i.propagation
        } else {
            &self.i.delivery
        }
    }

    fn start_with(
        &self,
        supported: VersionSet,
        key: Key,
        claim: bool,
    ) -> Result<InitiatorAwaitResp, UpgradeError> {
        initiator_start(
            self.tb.clone(),
            supported,
            self.responder_key(key),
            &self.i.id,
            self.i_dest(claim),
            claim,
        )
    }

    fn start(&self, key: Key, claim: bool) -> InitiatorAwaitResp {
        self.start_with(LINK_PQ_KNOWN_VERSIONS, key, claim)
            .expect("an honest start")
    }

    /// I whose M1 offers `offered` as is. `initiator_start` offers only
    /// known versions; the arms that need an unknown one offered (another
    /// implementation's I) set the byte here and rebind the transcript.
    fn start_offering(&self, offered: VersionSet) -> InitiatorAwaitResp {
        let mut st = self.start(Key::Bound, false);
        st.m1[M1_VERSIONS_AT] = offered.bits();
        st.supported = offered;
        st.ctx = upgrade_context(&st.tb, &st.m1);
        st
    }

    fn respond_on(&self, tb: &Tb, m1: &ParsedM1) -> (ResponderAwaitFin, Vec<u8>) {
        responder_respond(
            tb,
            m1,
            LINK_PQ_KNOWN_VERSIONS,
            &self.r.id,
            &self.r.propagation,
        )
        .expect("an honest M1 is answered")
    }

    fn on_m2(
        &self,
        st: InitiatorAwaitResp,
        m2: &[u8],
    ) -> Result<(InitiatorAwaitDone, Vec<u8>), UpgradeError> {
        initiator_on_m2(st, m2, &self.i.id, &BASE_CLASSIC)
    }

    fn core_i(&self) -> [u8; CORE_PUBLIC_LEN] {
        self.i.id.public_bytes()
    }

    fn part_a_i(&self) -> Vec<u8> {
        PqBundlePartA::build(&self.i.id, &self.i.delivery).to_bytes()
    }
}

struct UpToM2 {
    st: InitiatorAwaitResp,
    m1: ParsedM1,
    r_fin: ResponderAwaitFin,
    m2: Vec<u8>,
}

fn up_to_m2(s: &Scene, key: Key, claim: bool) -> UpToM2 {
    let st = s.start(key, claim);
    let m1 = parse_m1(st.m1()).expect("an honest M1 parses");
    let (r_fin, m2) = s.respond_on(&s.tb, &m1);
    UpToM2 { st, m1, r_fin, m2 }
}

struct UpToM3 {
    m1: Vec<u8>,
    m2: Vec<u8>,
    m3: Vec<u8>,
    i_done: InitiatorAwaitDone,
    r_fin: ResponderAwaitFin,
}

fn up_to_m3(s: &Scene, key: Key, claim: bool) -> UpToM3 {
    let up = up_to_m2(s, key, claim);
    let m1 = up.m1.raw.clone();
    let (i_done, m3) = s.on_m2(up.st, &up.m2).expect("an honest M2 passes");
    UpToM3 {
        m1,
        m2: up.m2,
        m3,
        i_done,
        r_fin: up.r_fin,
    }
}

fn finish(run: UpToM3) -> (UpgradeOutcome, UpgradeOutcome) {
    let (r_out, m4) =
        responder_on_m3(run.r_fin, &run.m3, &BASE_CLASSIC).expect("an honest M3 passes");
    (on_m4(run.i_done, &m4), r_out)
}

fn on_m4(i_done: InitiatorAwaitDone, m4: &[u8]) -> UpgradeOutcome {
    match initiator_on_m4(i_done, m4) {
        Ok(DoneStep::Upgraded(out)) => out,
        other => panic!("an honest M4 upgrades: {other:?}"),
    }
}

/// R1.4–R1.5 as a malicious or broken responder would run them: any
/// version, flags, part A, a tampered response and any signer. With honest
/// arguments it is `responder_respond` (`forge_helpers_are_honest`).
fn respond_forged(
    tb: &Tb,
    m1: &ParsedM1,
    version: u8,
    flags: u8,
    part_a: Option<&PqBundlePartA>,
    tamper: impl FnOnce(&mut ResponderResponse),
    sign: impl FnOnce(&[u8; DIGEST_LEN]) -> HybridSig,
) -> (ResponderAwaitFin, Vec<u8>) {
    let ctx = upgrade_context(tb, &m1.raw);
    let (hyb, mut response) =
        pqxdh::responder_complete(&m1.bundle, &ctx).expect("an honest bundle");
    tamper(&mut response);
    let mut m2 = encode_m2_unsigned(version, &response, flags, part_a);
    let th2 = th2_of(&ctx, &m2);
    let sig_r = sign(&th2);
    sig_r.write_to(&mut m2);
    let k_hs = derive_k_hs(&hyb, &th2);
    let fin = ResponderAwaitFin {
        link_id: tb.link_id(),
        version,
        th2,
        sig_r,
        hyb,
        k_hs,
        claim_addr: m1.claim.as_ref().map(|c| c.addr),
    };
    (fin, m2)
}

/// M3 as an initiator would build it for `r_fin`, with any flags, identity
/// fields and signer.
fn forge_m3(
    r_fin: &ResponderAwaitFin,
    flags3: u8,
    core_i: &[u8; CORE_PUBLIC_LEN],
    part_a_i: &[u8],
    sign: impl FnOnce(&[u8; DIGEST_LEN]) -> HybridSig,
) -> Vec<u8> {
    let th3 = th3_of(&r_fin.th2, &r_fin.sig_r, flags3, core_i, part_a_i);
    let sig_i = sign(&th3);
    seal_m3(
        &r_fin.link_id,
        r_fin.version,
        &r_fin.k_hs,
        &encode_m3_plaintext(flags3, core_i, part_a_i, &sig_i),
    )
}

fn hybrid_sig_by(
    ed: &PrivateIdentity,
    mldsa: &PrivateIdentity,
    label: &[u8; SIGNED_LABEL_LEN],
    digest: &[u8; DIGEST_LEN],
) -> HybridSig {
    let msg = signed_message(label, digest);
    HybridSig {
        ed25519: ed.sign(&msg),
        mldsa: mldsa.mldsa_sign(&msg),
    }
}

fn no_tamper(_: &mut ResponderResponse) {}

/// M2 of a Link that is not a pair's, parsed whole: the codec's verdict on
/// its head and on the tail in the clear.
fn parse_m2(bytes: &[u8], supported: VersionSet, want_part_a: bool) -> Result<M2Head, CodecError> {
    let head = parse_m2_head(bytes, supported, want_part_a, false)?;
    parse_m2_tail(&bytes[M2_PART_A_AT..], want_part_a)?;
    Ok(head)
}

fn shorter(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len() - 1]
}

fn longer(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0]].concat()
}

fn with_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] = value;
    out
}

fn is_bad_len<T>(result: Result<T, CodecError>) -> bool {
    matches!(result, Err(CodecError::BadLength { .. }))
}

// ───────────────────────────── U1 ─────────────────────────────

#[test]
fn u01_honest_run_agrees_on_base_and_proves_both_addresses() {
    let s = scene();
    let arms = [
        (Key::Bound, false),
        (Key::NeedsBundle, false),
        (Key::Bound, true),
        (Key::NeedsBundle, true),
    ];
    for (key, claim) in arms {
        let (i_out, r_out) = finish(up_to_m3(&s, key, claim));
        assert_eq!(*i_out.base, *r_out.base, "{key:?} claim={claim}");
        assert_ne!(*i_out.base, BASE_CLASSIC, "the Link key is replaced");
        assert_eq!(i_out.peer.address, s.r.propagation.hash);
        assert_eq!(i_out.peer.identity, s.r.id.public());
        assert_eq!(r_out.peer.address, s.i_dest(claim).hash);
        assert_eq!(r_out.peer.identity, s.i.id.public());
    }
}

#[test]
fn u01_message_sizes_are_the_design_sizes() {
    // §3.2 layouts and §7.2: 1606 / 1694, 4978 / 6942, 5446; 5, 5, 3.
    let s = scene();
    let client = up_to_m3(&s, Key::Bound, false);
    assert_eq!(
        (client.m1.len(), client.m2.len(), client.m3.len()),
        (1606, 4978, 5446)
    );
    let first_contact_peer = up_to_m3(&s, Key::NeedsBundle, true);
    assert_eq!(
        (
            first_contact_peer.m1.len(),
            first_contact_peer.m2.len(),
            first_contact_peer.m3.len()
        ),
        (1694, 6942, 5446)
    );
    assert_eq!(
        (
            M1_LEN,
            M1_WITH_CLAIM_LEN,
            M2_V1_LEN,
            M2_V1_WITH_PART_A_LEN,
            M3_V1_LEN
        ),
        (1606, 1694, 4978, 6942, 5446)
    );
    let announce = encode_announce(1606);
    let ack = encode_announce_ack(1606);
    let m4 = encode_m4(LINK_PQ_UPGRADE_V1);
    assert_eq!((announce.len(), ack.len(), m4.len()), (5, 5, 3));
    assert_eq!((ANNOUNCE_LEN, ANNOUNCE_ACK_LEN, M4_V1_LEN), (5, 5, 3));
    // Under `seal_link`. The 19-byte Link header takes them to 66 / 66 / 64,
    // pinned against `min-packet` in U19's file.
    for (plain, sealed) in [(&announce, 47), (&ack, 47), (&m4, 45)] {
        let wire = seal_link(
            &BASE_CLASSIC,
            &LINK_ID,
            LINK_DIR_INITIATOR,
            CONTEXT_LINK_PQ_UPGRADE,
            0,
            plain,
        );
        assert_eq!(wire.len(), sealed);
    }
}

#[test]
fn forge_helpers_are_honest() {
    // Control for every forged arm below: with honest arguments the test
    // builders are the real path, so a refusal there is the tampering's.
    let s = scene();
    let up = up_to_m2(&s, Key::Bound, false);
    let (r_fin, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        None,
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    let (i_done, _) = s.on_m2(up.st, &m2).expect("forged-honest M2");
    let m3 = forge_m3(&r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
        sign_initiator(&s.i.id, th3)
    });
    let (r_out, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("forged-honest M3");
    let i_out = on_m4(i_done, &m4);
    assert_eq!(*i_out.base, *r_out.base);
}

// ─────────────────────────── U2–U4 ────────────────────────────

#[test]
fn u02_forged_mldsa_half_of_sigma_r_is_refused() {
    let s = scene();
    let up = up_to_m2(&s, Key::Bound, false);
    let mut m2 = up.m2;
    let last = m2.len() - 1;
    m2[last] ^= 0x01;
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::BadResponderSig
    );
}

#[test]
fn u03_forged_ed25519_half_of_sigma_r_is_refused() {
    let s = scene();
    let up = up_to_m2(&s, Key::Bound, false);
    let mut m2 = up.m2;
    let ed_at = m2.len() - HYBRID_SIG_LEN;
    m2[ed_at] ^= 0x01;
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::BadResponderSig
    );
}

#[test]
fn u04_quantum_attacker_with_real_ed25519_and_own_mldsa_is_refused() {
    // Shor gives the attacker R's Ed25519 key, not its ML-DSA key.
    let s = scene();
    let attacker = party(0x51);
    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        None,
        no_tamper,
        |th2| hybrid_sig_by(&s.r.id, &attacker.id, LABEL_RESPONDER, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::BadResponderSig
    );
}

// ─────────────────────────── U5, U6 ───────────────────────────

#[test]
fn u05_part_a_of_a_foreign_identity_in_m2_is_refused() {
    let s = scene();
    let attacker = party(0x51);
    // First contact: the attacker holds R's Ed25519 and attaches its own
    // ML-DSA key under R's name, so only the address equation can tell.
    let foreign = PqBundlePartA {
        mldsa_public: attacker.id.mldsa_public_bytes(),
        name_hash: s.r.propagation.name_hash,
    };
    let up = up_to_m2(&s, Key::NeedsBundle, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        M2_FLAG_PART_A_ATTACHED,
        Some(&foreign),
        no_tamper,
        |th2| hybrid_sig_by(&s.r.id, &attacker.id, LABEL_RESPONDER, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::ResponderAddrMismatch
    );

    // Bound: `initiator_start_checks_what_needs_nothing_from_r`.
}

#[test]
fn initiator_start_checks_what_needs_nothing_from_r() {
    // N4: I1.4 for a Bound key and the claimed address, before M1 is sent.
    let s = scene();
    let attacker = party(0x51);
    let start = |responder: ResponderKey, my_dest: &Destination, claim: bool| {
        initiator_start(
            s.tb.clone(),
            LINK_PQ_KNOWN_VERSIONS,
            responder,
            &s.i.id,
            my_dest,
            claim,
        )
        .err()
    };
    let bound = |identity: PublicIdentity, name_hash: [u8; NAME_HASH_LEN]| ResponderKey::Bound {
        identity,
        name_hash,
    };
    let core_r = PublicIdentity::from_bytes(&s.r.id.public_bytes()).expect("core");
    let mismatch = Some(UpgradeError::ResponderAddrMismatch);
    let wrong_dest = Some(UpgradeError::WrongLocalDestination);
    let name_r = s.r.propagation.name_hash;
    for (arm, key) in [
        ("foreign identity", bound(attacker.id.public(), name_r)),
        ("core-only identity", bound(core_r, name_r)),
        (
            "R's other name",
            bound(s.r.id.public(), s.r.delivery.name_hash),
        ),
    ] {
        assert_eq!(start(key, &s.i.delivery, false), mismatch, "{arm}");
    }
    let r_key = || s.responder_key(Key::Bound);
    assert_eq!(start(r_key(), &attacker.delivery, false), wrong_dest);
    assert_eq!(start(r_key(), &attacker.propagation, true), wrong_dest);
    assert_eq!(
        start(r_key(), &s.i.delivery, true),
        wrong_dest,
        "a claim is to I's own lxmf.propagation address"
    );

    // Controls: the honest starts, and the claim carries I's address.
    assert_eq!(start(r_key(), &s.i.delivery, false), None);
    assert_eq!(
        start(s.responder_key(Key::NeedsBundle), &s.i.delivery, false),
        None
    );
    let st = s.start(Key::Bound, true);
    let m1 = parse_m1(st.m1()).expect("M1");
    assert_eq!(m1.claim().map(|c| c.addr), Some(s.i.propagation.hash));

    // `me` at M2 is the identity of M1.
    let up = up_to_m2(&s, Key::Bound, false);
    assert_eq!(
        initiator_on_m2(up.st, &up.m2, &attacker.id, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::WrongLocalDestination
    );
}

#[test]
fn initiator_offers_only_versions_it_can_parse() {
    // S2, symmetric to R1.3: unknown versions never reach the wire.
    let s = scene();
    let v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1);
    for offered in [v1, v1.with(V2), VersionSet::from_bits(0xFF)] {
        let st = s
            .start_with(offered, Key::Bound, false)
            .expect("v1 is known");
        assert_eq!(st.m1()[M1_VERSIONS_AT], v1.bits(), "{offered:?}");
        assert_eq!(parse_m1(st.m1()).expect("M1").supported(), v1);
        assert_eq!(st.expected_m2_lens(), vec![M2_V1_LEN]);
    }
    for offered in [VersionSet::EMPTY.with(V2), VersionSet::EMPTY] {
        assert_eq!(
            s.start_with(offered, Key::Bound, false).err(),
            Some(UpgradeError::NoCommonVersion),
            "{offered:?}"
        );
    }
}

#[test]
fn u06_part_a_of_a_foreign_identity_in_m3_is_refused() {
    let s = scene();
    let foreign = party(0x51);
    let run = up_to_m3(&s, Key::Bound, false);
    let part_a = PqBundlePartA::build(&foreign.id, &foreign.delivery).to_bytes();
    let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &part_a, |th3| {
        sign_initiator(&s.i.id, th3)
    });
    assert_eq!(
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::BadInitiatorSig
    );
}

#[test]
fn initiator_signature_halves_are_both_required() {
    // R2.4: each half of σ_I alone is refused.
    let s = scene();
    let other = party(0x51);
    for (ed, mldsa) in [(&other.id, &s.i.id), (&s.i.id, &other.id)] {
        let run = up_to_m3(&s, Key::Bound, false);
        let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
            hybrid_sig_by(ed, mldsa, LABEL_INITIATOR, th3)
        });
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::BadInitiatorSig
        );
    }
}

// ───────────────────────────── U7 ─────────────────────────────

#[test]
fn u07_signatures_do_not_cross_roles() {
    let s = scene();
    // Right key, right transcript hash, the other role's label.
    let run = up_to_m3(&s, Key::Bound, false);
    let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
        hybrid_sig_by(&s.i.id, &s.i.id, LABEL_RESPONDER, th3)
    });
    assert_eq!(
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::BadInitiatorSig,
        "σ made with the responder label is not a σ_I"
    );

    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        None,
        no_tamper,
        |th2| hybrid_sig_by(&s.r.id, &s.r.id, LABEL_INITIATOR, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::BadResponderSig,
        "σ made with the initiator label is not a σ_R"
    );

    // At the verifier: one key, one digest, three labels.
    let digest = [0x42u8; DIGEST_LEN];
    let public = s.i.id.public();
    let sig = hybrid_sig_by(&s.i.id, &s.i.id, LABEL_RESPONDER, &digest);
    assert!(verify_hybrid(&public, LABEL_RESPONDER, &digest, &sig));
    assert!(!verify_hybrid(&public, LABEL_INITIATOR, &digest, &sig));
    assert!(!verify_hybrid(&public, LABEL_PEER_CLAIM, &digest, &sig));
}

// ───────────────────────────── U8 ─────────────────────────────

#[test]
fn u08_messages_spliced_from_another_run_are_refused() {
    let s = scene();
    let run_a = up_to_m3(&s, Key::Bound, false);
    let run_b = up_to_m3(&s, Key::Bound, false);
    assert_eq!(
        responder_on_m3(run_a.r_fin, &run_b.m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::Aead
    );

    let up_a = up_to_m2(&s, Key::Bound, false);
    let up_b = up_to_m2(&s, Key::Bound, false);
    assert_eq!(
        s.on_m2(up_a.st, &up_b.m2).unwrap_err(),
        UpgradeError::BadResponderSig
    );
}

// ───────────────────────────── U9 ─────────────────────────────

#[test]
fn u09_every_field_of_tb_binds_sigma_r() {
    // R's view of the classical handshake differs from I's in one field.
    let s = scene();
    let other = [0x99u8; 32];
    let dest = s.r.propagation.hash;
    let arms = [
        (
            "link_id",
            Tb::new(&OTHER_LINK_ID, &dest, &LR_X25519, &LR_ED25519, &LP_X25519),
        ),
        (
            "dest_R",
            Tb::new(
                &LINK_ID,
                &s.r.delivery.hash,
                &LR_X25519,
                &LR_ED25519,
                &LP_X25519,
            ),
        ),
        (
            "lr.initiator_x25519",
            Tb::new(&LINK_ID, &dest, &other, &LR_ED25519, &LP_X25519),
        ),
        (
            "lr.initiator_ed25519",
            Tb::new(&LINK_ID, &dest, &LR_X25519, &other, &LP_X25519),
        ),
        (
            "lp.responder_x25519",
            Tb::new(&LINK_ID, &dest, &LR_X25519, &LR_ED25519, &other),
        ),
    ];
    for (field, r_tb) in arms {
        assert_ne!(r_tb, s.tb, "{field}: the arm changes TB");
        let st = s.start(Key::Bound, false);
        let m1 = parse_m1(st.m1()).expect("M1");
        // R serves the destination its own view of the LR names.
        let r_dest = [&s.r.propagation, &s.r.delivery]
            .into_iter()
            .find(|d| d.hash == r_tb.dest_r())
            .expect("R's destination");
        let (_, m2) = responder_respond(&r_tb, &m1, LINK_PQ_KNOWN_VERSIONS, &s.r.id, r_dest)
            .expect("R answers its own view");
        assert_eq!(
            s.on_m2(st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig,
            "{field}"
        );
    }
}

// ───────────────────────────── U10 ────────────────────────────

#[test]
fn u10_every_message_one_byte_longer_or_shorter_is_a_codec_error() {
    let s = scene();
    let claim_run = up_to_m3(&s, Key::NeedsBundle, true);
    let plain_run = up_to_m3(&s, Key::Bound, false);
    for msg in [encode_announce(1606), encode_announce_ack(1606)] {
        for bytes in [shorter(&msg), &longer(&msg)] {
            assert!(is_bad_len(parse_announce(bytes)));
            assert!(is_bad_len(parse_announce_ack(bytes)));
        }
    }
    for m1 in [&claim_run.m1, &plain_run.m1] {
        assert!(is_bad_len(parse_m1(shorter(m1))));
        assert!(is_bad_len(parse_m1(&longer(m1))));
    }
    for (m2, want_part_a) in [(&claim_run.m2, true), (&plain_run.m2, false)] {
        let known = LINK_PQ_KNOWN_VERSIONS;
        assert!(is_bad_len(parse_m2(shorter(m2), known, want_part_a)));
        assert!(is_bad_len(parse_m2(&longer(m2), known, want_part_a)));
    }
    let k_hs = *claim_run.r_fin.k_hs;
    for m3 in [shorter(&claim_run.m3), &longer(&claim_run.m3)] {
        let err = open_m3(m3, &LINK_ID, LINK_PQ_UPGRADE_V1, &k_hs).err();
        assert!(
            matches!(err, Some(UpgradeError::Codec(CodecError::BadLength { .. }))),
            "{err:?}"
        );
    }
    let m4 = encode_m4(LINK_PQ_UPGRADE_V1);
    assert!(is_bad_len(parse_m4(shorter(&m4), LINK_PQ_UPGRADE_V1)));
    assert!(is_bad_len(parse_m4(&longer(&m4), LINK_PQ_UPGRADE_V1)));
}

#[test]
fn u10_foreign_magic_version_or_type_is_a_codec_error() {
    let s = scene();
    let run = up_to_m3(&s, Key::Bound, false);
    let k_hs = *run.r_fin.k_hs;
    let known = LINK_PQ_KNOWN_VERSIONS;
    let v1 = LINK_PQ_UPGRADE_V1;
    let announce = encode_announce(1606);
    let ack = encode_announce_ack(1606);
    let m4 = encode_m4(v1);
    let open = |m3: &[u8]| open_m3(m3, &LINK_ID, v1, &k_hs).err();

    let bad = LINK_PQ_UPGRADE_MAGIC ^ 0xFF;
    let is_magic = |e: Option<CodecError>| matches!(e, Some(CodecError::BadMagic { .. }));
    assert!(is_magic(
        parse_announce(&with_byte(&announce, 0, bad)).err()
    ));
    assert!(is_magic(parse_announce_ack(&with_byte(&ack, 0, bad)).err()));
    assert!(is_magic(parse_m1(&with_byte(&run.m1, 0, bad)).err()));
    assert!(is_magic(
        parse_m2(&with_byte(&run.m2, 0, bad), known, false).err()
    ));
    assert!(matches!(
        open(&with_byte(&run.m3, 0, bad)),
        Some(UpgradeError::Codec(CodecError::BadMagic { .. }))
    ));
    assert!(is_magic(parse_m4(&with_byte(&m4, 0, bad), v1).err()));

    let t = HEADER_TYPE_AT;
    let is_type = |e: Option<CodecError>| matches!(e, Some(CodecError::UnexpectedType { .. }));
    assert!(is_type(parse_announce(&ack).err()));
    assert!(is_type(parse_announce_ack(&announce).err()));
    assert!(is_type(
        parse_m1(&with_byte(&run.m1, t, MSG_UPG_RESP)).err()
    ));
    assert!(is_type(
        parse_m2(&with_byte(&run.m2, t, MSG_UPG_INIT), known, false).err()
    ));
    assert!(matches!(
        open(&with_byte(&run.m3, t, MSG_UPG_DONE)),
        Some(UpgradeError::Codec(CodecError::UnexpectedType { .. }))
    ));
    assert!(is_type(parse_m4(&with_byte(&m4, t, MSG_UPG_FIN), v1).err()));

    // The negotiation layer is frozen at 1; M2–M4 carry the selected version.
    let at = HEADER_VER_AT;
    let is_ver = |e: Option<CodecError>| matches!(e, Some(CodecError::UnexpectedVersion { .. }));
    assert!(is_ver(parse_announce(&with_byte(&announce, at, V2)).err()));
    assert!(is_ver(parse_announce_ack(&with_byte(&ack, at, V2)).err()));
    assert!(is_ver(parse_m1(&with_byte(&run.m1, at, V2)).err()));
    assert!(is_ver(
        parse_m2(&with_byte(&run.m2, at, V2), known, false).err()
    ));
    assert!(matches!(
        open(&with_byte(&run.m3, at, V2)),
        Some(UpgradeError::Codec(CodecError::UnexpectedVersion { .. }))
    ));
    assert!(is_ver(parse_m4(&with_byte(&m4, at, V2), v1).err()));
}

#[test]
fn u10_unknown_critical_bits_are_codec_errors() {
    let s = scene();
    let st = s.start(Key::Bound, false);
    // M1 bit 2 is the lane ticket (§17.2); bit 3 is the one left.
    let bit = UNKNOWN_CRITICAL_BIT << 1;
    let m1 = with_byte(st.m1(), M1_FLAGS_AT, bit);
    assert_eq!(
        parse_m1(&m1).unwrap_err(),
        CodecError::UnknownCriticalFlags {
            what: "M1",
            bits: bit
        }
    );

    // M2 correctly signed by R.
    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        UNKNOWN_CRITICAL_BIT,
        None,
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::UnknownCriticalFlags {
            what: "M2",
            bits: UNKNOWN_CRITICAL_BIT
        })
    );

    // M3 correctly signed by I and sealed under k_hs; version 1 defines no bit.
    let run = up_to_m3(&s, Key::Bound, false);
    let m3 = forge_m3(&run.r_fin, 1, &s.core_i(), &s.part_a_i(), |th3| {
        sign_initiator(&s.i.id, th3)
    });
    assert_eq!(
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::Codec(CodecError::UnknownCriticalFlags {
            what: "M3",
            bits: 1
        })
    );
}

#[test]
fn u10_control_ignorable_bits_parse_and_are_bound_by_the_transcript() {
    let s = scene();

    // M1: I sets bit 4 and the run completes…
    let mut st = s.start(Key::Bound, false);
    st.m1[M1_FLAGS_AT] |= IGNORABLE_BIT;
    st.ctx = upgrade_context(&st.tb, &st.m1);
    let m1 = parse_m1(st.m1()).expect("an ignorable bit parses");
    let (r_fin, m2) = s.respond_on(&s.tb, &m1);
    let (i_done, m3) = s.on_m2(st, &m2).expect("M2");
    let (_, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("M3");
    on_m4(i_done, &m4);
    // …and the bit is in T1: set on the way, σ_R no longer matches.
    let st = s.start(Key::Bound, false);
    let m1 = with_byte(st.m1(), M1_FLAGS_AT, IGNORABLE_BIT);
    let (_, m2) = s.respond_on(&s.tb, &parse_m1(&m1).expect("parses"));
    assert_eq!(s.on_m2(st, &m2).unwrap_err(), UpgradeError::BadResponderSig);

    // M2: R sets bit 4 and signs it; I accepts. Set on the way: σ_R fails.
    let up = up_to_m2(&s, Key::Bound, false);
    let (r_fin, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        IGNORABLE_BIT,
        None,
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    let (i_done, m3) = s.on_m2(up.st, &m2).expect("an ignorable bit parses");
    let (_, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("M3");
    on_m4(i_done, &m4);
    let up = up_to_m2(&s, Key::Bound, false);
    let m2 = with_byte(&up.m2, M2_FLAGS_AT, IGNORABLE_BIT);
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::BadResponderSig
    );

    // M3: I sets bit 4 and signs it; R accepts. Signed without it: σ_I fails.
    let run = up_to_m3(&s, Key::Bound, false);
    let m3 = forge_m3(
        &run.r_fin,
        IGNORABLE_BIT,
        &s.core_i(),
        &s.part_a_i(),
        |th3| sign_initiator(&s.i.id, th3),
    );
    responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).expect("an ignorable bit parses");
    let run = up_to_m3(&s, Key::Bound, false);
    let th3_without = th3_of(
        &run.r_fin.th2,
        &run.r_fin.sig_r,
        0,
        &s.core_i(),
        &s.part_a_i(),
    );
    let m3 = forge_m3(
        &run.r_fin,
        IGNORABLE_BIT,
        &s.core_i(),
        &s.part_a_i(),
        |_| sign_initiator(&s.i.id, &th3_without),
    );
    assert_eq!(
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::BadInitiatorSig
    );
}

#[test]
fn a_0x13_packet_that_is_not_m4_is_dropped_and_the_state_kept() {
    // N3, §3.2 item 5: context is outside the AAD, so any plaintext under
    // base' may arrive on a rewritten 0x13. Not an M4 ⇒ dropped, not fatal.
    let s = scene();
    let run = up_to_m3(&s, Key::Bound, false);
    let (r_out, m4) = responder_on_m3(run.r_fin, &run.m3, &BASE_CLASSIC).expect("M3");
    let lxmf_like = [0x42u8; 120];
    let mut i_done = run.i_done;
    for foreign in [
        &[LINK_PQ_UPGRADE_MAGIC][..],
        &[][..],
        &lxmf_like[..],
        shorter(&m4),
        &longer(&m4),
        &with_byte(&m4, 0, 0x00),
        &with_byte(&m4, HEADER_TYPE_AT, MSG_ANNOUNCE_ACK),
        &encode_announce_ack(1606),
        // An M4 header of another version at another length: the length
        // is checked first, so this is not an M4 rather than a wrong one.
        &[LINK_PQ_UPGRADE_MAGIC, V2, MSG_UPG_DONE, 0x00][..],
    ] {
        i_done = match initiator_on_m4(i_done, foreign) {
            Ok(DoneStep::NotM4(kept)) => kept,
            other => panic!("{foreign:02x?}: {other:?}"),
        };
    }
    // The kept state still finishes on the real M4.
    let i_out = on_m4(i_done, &m4);
    assert_eq!(*i_out.base, *r_out.base);
}

/// TASK-595: `UPG_REFUSED` in place of M4 ends the run with its reason; a
/// refusal of an unnamed reason, of another length or version is not one —
/// it is dropped like any foreign packet and the state is kept.
#[test]
fn a_refusal_in_place_of_m4_ends_the_run_with_its_reason() {
    let s = scene();
    let run = up_to_m3(&s, Key::Bound, false);
    let refused = encode_refused(LINK_PQ_UPGRADE_V1, REFUSAL_CARD_TAKEN);
    assert_eq!(refused.len(), REFUSED_V1_LEN, "scene");

    let mut i_done = run.i_done;
    for foreign in [
        &with_byte(&refused, HEADER_LEN, 0x00),
        &with_byte(&refused, HEADER_LEN, 0x7F),
        &with_byte(&refused, HEADER_VER_AT, V2),
        shorter(&refused),
        &longer(&refused),
    ] {
        i_done = match initiator_on_m4(i_done, foreign) {
            Ok(DoneStep::NotM4(kept)) => kept,
            other => panic!("{foreign:02x?}: {other:?}"),
        };
    }
    assert!(matches!(
        initiator_on_m4(i_done, &refused),
        Ok(DoneStep::Refused(REFUSAL_CARD_TAKEN))
    ));
}

/// TASK-595: the two pair-rekey messages are headers and nothing else; no
/// upgrade message, other version or longer plaintext reads as one.
#[test]
fn a_pair_rekey_message_is_a_bare_header_of_its_type() {
    for message in [PairRekey::Offer, PairRekey::Ack] {
        let plain = encode_pair_rekey(LINK_PQ_UPGRADE_V1, message);
        assert_eq!(plain.len(), HEADER_LEN);
        assert_eq!(parse_pair_rekey(&plain), Some(message));
        assert_eq!(parse_pair_rekey(&longer(&plain)), None);
        assert_eq!(parse_pair_rekey(shorter(&plain)), None);
        assert_eq!(
            parse_pair_rekey(&with_byte(&plain, HEADER_VER_AT, V2)),
            None
        );
        assert_eq!(parse_pair_rekey(&with_byte(&plain, 0, 0x00)), None);
    }
    assert_eq!(parse_pair_rekey(&encode_m4(LINK_PQ_UPGRADE_V1)), None);
    assert_eq!(
        parse_pair_rekey(&encode_refused(LINK_PQ_UPGRADE_V1, REFUSAL_CARD_TAKEN)),
        None
    );
}

// ───────────────────────────── U11 ────────────────────────────

#[test]
fn u11_degenerate_x25519_is_refused_on_both_sides() {
    let s = scene();
    // R: the initiator's bundle point is low-order.
    let st = s.start(Key::Bound, false);
    let mut m1 = st.m1().to_vec();
    let x_at = M1_BUNDLE_AT + 1;
    m1[x_at..x_at + X25519_PUB_LEN].copy_from_slice(&LOW_ORDER_X25519);
    let parsed = parse_m1(&m1).expect("the codec does not judge points");
    let err = responder_respond(
        &s.tb,
        &parsed,
        LINK_PQ_KNOWN_VERSIONS,
        &s.r.id,
        &s.r.propagation,
    )
    .unwrap_err();
    assert_eq!(err, UpgradeError::DegenerateX25519);

    // I: R signs a low-order response point; σ_R passes, the DH does not.
    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        None,
        |r| r.x25519_pub = LOW_ORDER_X25519,
        |th2| sign_responder(&s.r.id, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::DegenerateX25519
    );
}

// ───────────────────────────── U12 ────────────────────────────

#[test]
fn u12_corrupted_ciphertext_makes_the_keys_diverge() {
    // Signed as corrupted, so σ_R passes: the keys part, not the signature.
    let s = scene();
    let up = up_to_m2(&s, Key::Bound, false);
    let (r_fin, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        None,
        |r| r.mlkem_ct[0] ^= 0xFF,
        |th2| sign_responder(&s.r.id, th2),
    );
    let (_, m3) = s
        .on_m2(up.st, &m2)
        .expect("σ_R covers the corrupted ciphertext");
    assert_eq!(
        responder_on_m3(r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::Aead
    );
}

// ───────────────────────────── U13 ────────────────────────────

#[test]
fn u13_without_the_mlkem_secret_neither_k_hs_nor_base_is_derivable() {
    // HNDL: the attacker broke X25519 (knows x_ss) and holds everything
    // public (ctx, TH2, TH4, even base_classic); only mlkem_ss is guessed.
    let ctx = link_upgrade_context(&LINK_ID, SUITE_TAG_XCHACHA_PQ_HYBRID, b"T1");
    let (eph, bundle) = pqxdh::initiator_start();
    let (hyb_r, response) = pqxdh::responder_complete(&bundle, &ctx).expect("R");
    let (x_ss, mlkem_ss) = pqxdh::initiator_halves_for_test(&eph, &response);
    let th2 = [0x42u8; DIGEST_LEN];
    let th4 = [0x43u8; DIGEST_LEN];
    let k_hs = derive_k_hs(&hyb_r, &th2);
    let base = derive_link_base(&hyb_r, &BASE_CLASSIC, &th4);

    // Control: the true halves rebuild hyb, k_hs and base'.
    let rebuilt = pqxdh::combine_for_test(&x_ss, &mlkem_ss, &ctx);
    assert_eq!(*rebuilt, *hyb_r);
    assert_eq!(*derive_k_hs(&rebuilt, &th2), *k_hs);
    assert_eq!(*derive_link_base(&rebuilt, &BASE_CLASSIC, &th4), *base);

    let mut ct_prefix = [0u8; 32];
    ct_prefix.copy_from_slice(&response.mlkem_ct[..32]);
    for guess in [[0u8; 32], [0xFFu8; 32], ct_prefix, x_ss] {
        assert_ne!(guess, mlkem_ss);
        let hyb = pqxdh::combine_for_test(&x_ss, &guess, &ctx);
        assert_ne!(*derive_k_hs(&hyb, &th2), *k_hs);
        assert_ne!(*derive_link_base(&hyb, &BASE_CLASSIC, &th4), *base);
    }
}

// ───────────────────────────── U14 ────────────────────────────

#[test]
fn u14_golden_announce_ack_and_m4() {
    assert_eq!(encode_announce(1606), [0xC7, 0x01, 0x00, 0x06, 0x46]);
    assert_eq!(encode_announce(1694), [0xC7, 0x01, 0x00, 0x06, 0x9E]);
    assert_eq!(encode_announce_ack(1606), [0xC7, 0x01, 0x05, 0x06, 0x46]);
    assert_eq!(encode_m4(1), [0xC7, 0x01, 0x04]);
    assert_eq!(parse_announce(&[0xC7, 0x01, 0x00, 0x06, 0x9E]), Ok(1694));
    assert_eq!(
        parse_announce_ack(&[0xC7, 0x01, 0x05, 0x06, 0x46]),
        Ok(1606)
    );
    assert_eq!(parse_m4(&[0xC7, 0x01, 0x04], 1), Ok(()));
}

#[test]
fn u14_golden_layouts_of_m1_m2_m3() {
    // The ephemerals and the AEAD nonce come from the OS RNG inside `pqxdh`
    // and `aead`, so M1–M3 are pinned by offsets and fixed bytes (§3.2).
    let s = scene();
    let run = up_to_m3(&s, Key::NeedsBundle, true);

    let m1 = &run.m1;
    assert_eq!(&m1[..3], &[0xC7, 0x01, 0x01]);
    assert_eq!(m1[3], 0x03, "WANT_RESPONDER_PART_A | PEER_CLAIM");
    assert_eq!(m1[4], 0x01, "supported_versions = {{1}}");
    assert_eq!(m1[5], 0x02, "PQXDH wire version of the bundle");
    assert_eq!(&m1[1606..1630], &s.i.propagation.hash[..]);
    let claim_sig: [u8; 64] = m1[1630..1694].try_into().expect("64");
    let claim_msg = [
        &b"min-link-pq-upgrade-v1/peerclaim"[..],
        Sha256::digest(s.tb.as_bytes()).as_slice(),
    ]
    .concat();
    assert!(s.i.id.public().verify(&claim_msg, &claim_sig));

    let m2 = &run.m2;
    assert_eq!(&m2[..3], &[0xC7, 0x01, 0x02]);
    assert_eq!(m2[3], 0x02, "PQXDH wire version of the response");
    assert_eq!(m2[1604], 0x01, "part A attached");
    assert_eq!(&m2[1605..1607], &[0xC3, 0x02], "part A prefix and version");
    assert_eq!(
        &m2[1605..3569],
        &PqBundlePartA::build(&s.r.id, &s.r.propagation).to_bytes()[..]
    );
    let th2 = sha256(&[&upgrade_context(&s.tb, m1)[..], &m2[..3569]]);
    let sig_r = HybridSig::from_slice(&m2[3569..6942]);
    assert!(verify_hybrid(
        &s.r.id.public(),
        LABEL_RESPONDER,
        &th2,
        &sig_r
    ));

    let m3 = &run.m3;
    assert_eq!(&m3[..3], &[0xC7, 0x01, 0x03]);
    assert_eq!(m3[3], 0x02, "suite tag of the AEAD envelope");
    let aad = [&LINK_ID[..], &[0x00], &m3[..3]].concat();
    let plain = aead::open(&run.r_fin.k_hs, &aad, &m3[3..]).expect("AAD = link_id ‖ 0 ‖ header");
    assert_eq!(plain.len(), 5402);
    assert_eq!(plain[0], 0x00, "flags3");
    assert_eq!(&plain[1..65], &s.i.id.public_bytes()[..]);
    assert_eq!(
        &plain[65..2029],
        &PqBundlePartA::build(&s.i.id, &s.i.propagation).to_bytes()[..]
    );

    // N6: the client leg, M1 without a claim and M2 without part A.
    let client = up_to_m3(&s, Key::Bound, false);
    let m1 = &client.m1;
    assert_eq!(m1.len(), 1606);
    assert_eq!(&m1[..5], &[0xC7, 0x01, 0x01, 0x00, 0x01]);
    let m2 = &client.m2;
    assert_eq!(m2.len(), 4978);
    assert_eq!(&m2[..3], &[0xC7, 0x01, 0x02]);
    assert_eq!(m2[3], 0x02, "PQXDH wire version of the response");
    assert_eq!(m2[1604], 0x00, "no part A");
    let th2 = sha256(&[&upgrade_context(&s.tb, m1)[..], &m2[..1605]]);
    let sig_r = HybridSig::from_slice(&m2[1605..4978]);
    assert!(verify_hybrid(
        &s.r.id.public(),
        LABEL_RESPONDER,
        &th2,
        &sig_r
    ));
}

#[test]
fn u14_tb_context_and_signed_messages_are_the_design_layout() {
    let tb = Tb::new(&[1; 16], &[2; 24], &[3; 32], &[4; 32], &[5; 32]);
    let expected = [
        vec![1u8; 16],
        vec![2; 24],
        vec![3; 32],
        vec![4; 32],
        vec![5; 32],
    ]
    .concat();
    assert_eq!(expected.len(), 136);
    assert_eq!(&tb.as_bytes()[..], &expected[..]);

    let m1 = b"any M1";
    let ctx = upgrade_context(&tb, m1);
    assert_eq!(ctx.len(), 49);
    assert_eq!(&ctx[..16], &[1; 16]);
    assert_eq!(ctx[16], 0x02, "suite tag XChaCha / PQ hybrid");
    let t1 = [&b"min-link-pq-upgrade-v1"[..], &expected[..], &m1[..]].concat();
    assert_eq!(&ctx[17..], Sha256::digest(&t1).as_slice());

    let digest = [7u8; 32];
    for (label, text) in [
        (LABEL_RESPONDER, &b"min-link-pq-upgrade-v1/responder"[..]),
        (LABEL_INITIATOR, &b"min-link-pq-upgrade-v1/initiator"[..]),
        (LABEL_PEER_CLAIM, &b"min-link-pq-upgrade-v1/peerclaim"[..]),
    ] {
        let msg = signed_message(label, &digest);
        assert_eq!(msg.len(), 64);
        assert_eq!(&msg[..32], text);
        assert_eq!(&msg[32..], &digest);
    }
}

#[test]
fn u14_key_schedule_is_the_design_formula() {
    // Every value recomputed from the wire bytes by §3.3–§3.4 with the HKDF
    // crate directly, labels typed out rather than taken from constants.
    let s = scene();
    let run = up_to_m3(&s, Key::Bound, false);
    let hyb = *run.r_fin.hyb;

    let t1 = [&b"min-link-pq-upgrade-v1"[..], s.tb.as_bytes(), &run.m1].concat();
    let ctx = [&LINK_ID[..], &[0x02], Sha256::digest(&t1).as_slice()].concat();
    // σ_R = Ed25519 (64) ‖ ML-DSA-65 (3309) at the end of M2.
    let sig_r_at = run.m2.len() - 64 - 3309;
    let th2: [u8; 32] = Sha256::digest([&ctx[..], &run.m2[..sig_r_at]].concat()).into();
    assert_eq!(th2, run.r_fin.th2);

    let mut k_hs = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&th2[..]), &hyb)
        .expand(b"min-link-pq-upgrade-v1/hs-initiator", &mut k_hs)
        .expect("32 bytes");
    assert_eq!(k_hs, *run.r_fin.k_hs);

    let aad = [&LINK_ID[..], &[0x00], &run.m3[..3]].concat();
    let plain = aead::open(&k_hs, &aad, &run.m3[3..]).expect("M3 under k_hs");
    // flags3 (1) ‖ core_I (64) ‖ part A (1964) ‖ σ_I.
    let sig_i_at = 1 + 64 + 1964;
    let th3 = Sha256::digest([&th2[..], &run.m2[sig_r_at..], &plain[..sig_i_at]].concat());
    let th4 = Sha256::digest([&th3[..], &plain[sig_i_at..]].concat());
    let mut base = [0u8; 64];
    Hkdf::<Sha256>::new(Some(&th4[..]), &[&hyb[..], &BASE_CLASSIC[..]].concat())
        .expand(b"min-link-pq-upgrade-v1/link-base", &mut base)
        .expect("64 bytes");

    let (i_out, r_out) = finish(run);
    assert_eq!(*r_out.base, base);
    assert_eq!(*i_out.base, base);
}

// ───────────────────────────── U16 ────────────────────────────

#[test]
fn u16_truncated_supported_versions_break_sigma_r() {
    let s = scene();
    let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);

    // Control: the full set reaches R, R picks v1, I accepts.
    let st = s.start_offering(offered);
    let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
    s.on_m2(st, &m2).expect("an honest v1 answer to {1, 2}");

    let st = s.start_offering(offered);
    let only_v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).bits();
    let m1 = with_byte(st.m1(), M1_VERSIONS_AT, only_v1);
    let (_, m2) = s.respond_on(&s.tb, &parse_m1(&m1).expect("M1"));
    assert_eq!(s.on_m2(st, &m2).unwrap_err(), UpgradeError::BadResponderSig);
}

// ───────────────────────────── U17 ────────────────────────────

#[test]
fn u17_m2_version_outside_the_offered_set_is_refused() {
    // I offers only v2; R answers v1, correctly signed.
    let s = scene();
    let st = s.start_offering(VersionSet::EMPTY.with(V2));
    let m1 = parse_m1(st.m1()).expect("M1");
    let (_, m2) = respond_forged(&s.tb, &m1, LINK_PQ_UPGRADE_V1, 0, None, no_tamper, |th2| {
        sign_responder(&s.r.id, th2)
    });
    assert_eq!(
        s.on_m2(st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::UnexpectedVersion {
            what: "M2",
            got: LINK_PQ_UPGRADE_V1
        })
    );
}

#[test]
fn u17_m2_parsed_by_its_version_and_length() {
    let s = scene();
    let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);
    // A v1 body under a v2 header: offered, but no layout this codec knows.
    let st = s.start_offering(offered);
    let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
    let m2 = with_byte(&m2, HEADER_VER_AT, V2);
    assert_eq!(
        s.on_m2(st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::UnexpectedVersion {
            what: "M2",
            got: V2
        })
    );
    // The v1 header with the length of v1-with-part-A.
    let st = s.start_offering(offered);
    let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
    let long = [&m2[..], &[0u8; PQ_BUNDLE_PART_A_WIRE_LEN]].concat();
    assert!(matches!(
        s.on_m2(st, &long).unwrap_err(),
        UpgradeError::Codec(CodecError::BadLength { .. })
    ));
}

#[test]
fn u17_m3_and_m4_must_carry_the_selected_version() {
    let s = scene();
    let run = up_to_m3(&s, Key::Bound, false);
    let m3 = with_byte(&run.m3, HEADER_VER_AT, V2);
    assert_eq!(
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::Codec(CodecError::UnexpectedVersion {
            what: "M3",
            got: V2
        })
    );
    assert_eq!(
        initiator_on_m4(run.i_done, &encode_m4(V2)).unwrap_err(),
        UpgradeError::Codec(CodecError::UnexpectedVersion {
            what: "M4",
            got: V2
        })
    );
}

#[test]
fn select_version_takes_the_highest_common_known_version() {
    let v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1);
    let v2 = VersionSet::EMPTY.with(V2);
    assert_eq!(select_version(v1, v1), Ok(LINK_PQ_UPGRADE_V1));
    assert_eq!(
        select_version(v1.with(V2), v1.with(V2)),
        Ok(LINK_PQ_UPGRADE_V1),
        "v2 is common but unknown to this codec"
    );
    assert_eq!(select_version(v2, v1), Err(UpgradeError::NoCommonVersion));
    assert_eq!(select_version(v1, v2), Err(UpgradeError::NoCommonVersion));
    assert_eq!(
        select_version(VersionSet::EMPTY, v1),
        Err(UpgradeError::NoCommonVersion)
    );
    assert_eq!(
        v1.with(3)
            .with(7)
            .highest_common(VersionSet::from_bits(0xFF)),
        Some(7)
    );

    // R1.3 through the responder: I offers only v2, R accepts only v1.
    let s = scene();
    let st = s.start_offering(v2);
    let m1 = parse_m1(st.m1()).expect("M1");
    let err = responder_respond(&s.tb, &m1, v1, &s.r.id, &s.r.propagation).unwrap_err();
    assert_eq!(err, UpgradeError::NoCommonVersion);
}

// ───────────────────────────── U18 ────────────────────────────

#[test]
fn u18_peer_claim_is_checked_against_the_proved_identity() {
    let s = scene();
    let q = party(0x51);
    let proved = |addr: &[u8; ADDRESS_LEN]| {
        [&s.i, &q]
            .into_iter()
            .find(|p| p.propagation.hash == *addr)
            .map(|p| p.id.public())
    };
    let verdict = |claim: &PeerClaim| verify_peer_claim(&s.tb, claim, proved(&claim.addr).as_ref());

    // Control: the claim I puts into M1.
    let st = s.start(Key::Bound, true);
    let m1 = parse_m1(st.m1()).expect("M1");
    let honest = m1.claim().expect("claim").clone();
    assert_eq!(verdict(&honest), ClaimVerdict::Verified);

    let other_tb = Tb::new(
        &OTHER_LINK_ID,
        &s.r.propagation.hash,
        &LR_X25519,
        &LR_ED25519,
        &LP_X25519,
    );
    let arms = [
        (
            "foreign signer",
            PeerClaim {
                addr: s.i.propagation.hash,
                signature: sign_peer_claim(&q.id, &s.tb),
            },
        ),
        (
            "foreign TB",
            PeerClaim {
                addr: s.i.propagation.hash,
                signature: sign_peer_claim(&s.i.id, &other_tb),
            },
        ),
        (
            "foreign address",
            PeerClaim {
                addr: q.propagation.hash,
                signature: sign_peer_claim(&s.i.id, &s.tb),
            },
        ),
    ];
    for (arm, claim) in arms {
        assert_eq!(verdict(&claim), ClaimVerdict::Bad, "{arm}");
    }

    // No proved identity of the address: anonymous budget, whatever the
    // caller passes. S1: an identity proves only its own lxmf.propagation
    // address — refuter's p6, Q's identity on P's address, was `Verified`.
    let core_only = PublicIdentity::from_bytes(&s.i.id.public_bytes()).expect("core");
    let q_signs_for_i = PeerClaim {
        addr: s.i.propagation.hash,
        signature: sign_peer_claim(&q.id, &s.tb),
    };
    let i_claims_delivery = PeerClaim {
        addr: s.i.delivery.hash,
        signature: sign_peer_claim(&s.i.id, &s.tb),
    };
    let q_public = q.id.public();
    let i_public = s.i.id.public();
    let unverifiable = [
        ("no identity", &honest, None),
        ("core-only identity", &honest, Some(&core_only)),
        (
            "proven identity of a different address",
            &q_signs_for_i,
            Some(&q_public),
        ),
        (
            "I's identity, not a propagation address",
            &i_claims_delivery,
            Some(&i_public),
        ),
    ];
    for (arm, claim, proved) in unverifiable {
        assert_eq!(
            verify_peer_claim(&s.tb, claim, proved),
            ClaimVerdict::Unverifiable,
            "{arm}"
        );
    }
}

#[test]
fn claimed_address_must_be_the_initiators_address_in_m3() {
    // R2.3: I claims its propagation address but proves its delivery one.
    // `initiator_start` cannot build that (N4), so M3 is forged.
    let s = scene();
    let up = up_to_m2(&s, Key::Bound, true);
    assert_eq!(up.r_fin.claim_addr(), Some(s.i.propagation.hash));
    let delivery_part_a = PqBundlePartA::build(&s.i.id, &s.i.delivery).to_bytes();
    let m3 = forge_m3(&up.r_fin, 0, &s.core_i(), &delivery_part_a, |th3| {
        sign_initiator(&s.i.id, th3)
    });
    assert_eq!(
        responder_on_m3(up.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
        UpgradeError::ClaimMismatch
    );
    // Control: the same forge with the claimed address passes.
    let up = up_to_m2(&s, Key::Bound, true);
    let claimed_part_a = PqBundlePartA::build(&s.i.id, &s.i.propagation).to_bytes();
    let m3 = forge_m3(&up.r_fin, 0, &s.core_i(), &claimed_part_a, |th3| {
        sign_initiator(&s.i.id, th3)
    });
    responder_on_m3(up.r_fin, &m3, &BASE_CLASSIC).expect("the claimed address");
}

#[test]
fn responder_exposes_the_claimed_address() {
    // N2: the claim stays readable in AwaitFin, not only inside R2.3.
    let s = scene();
    assert_eq!(
        up_to_m2(&s, Key::NeedsBundle, true).r_fin.claim_addr(),
        Some(s.i.propagation.hash)
    );
    assert_eq!(up_to_m2(&s, Key::Bound, false).r_fin.claim_addr(), None);
}

#[test]
fn responder_refuses_a_destination_that_is_not_the_links() {
    // N1: `my_dest` is `me`'s and has the address dest_R of TB.
    let s = scene();
    let q = party(0x51);
    let m1 = parse_m1(s.start(Key::Bound, false).m1()).expect("M1");
    let respond = |me: &PrivateIdentity, my_dest: &Destination| {
        responder_respond(&s.tb, &m1, LINK_PQ_KNOWN_VERSIONS, me, my_dest).err()
    };
    let wrong = Some(UpgradeError::WrongLocalDestination);
    assert_eq!(
        respond(&s.r.id, &s.r.delivery),
        wrong,
        "R's other destination"
    );
    assert_eq!(
        respond(&q.id, &s.r.propagation),
        wrong,
        "a foreign identity"
    );
    assert_eq!(
        respond(&q.id, &q.propagation),
        wrong,
        "a foreign destination"
    );
    assert_eq!(respond(&s.r.id, &s.r.propagation), None, "control");
}

#[test]
fn m2_flags_must_answer_the_request() {
    let s = scene();
    let r_part_a = PqBundlePartA::build(&s.r.id, &s.r.propagation);
    // Part A flagged but absent (the length still fits the request).
    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        M2_FLAG_PART_A_ATTACHED,
        None,
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::FlagsMismatch {
            got: M2_FLAG_PART_A_ATTACHED,
            expected: 0
        })
    );
    // Part A asked for and present, the flag not set.
    let up = up_to_m2(&s, Key::NeedsBundle, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        0,
        Some(&r_part_a),
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    assert_eq!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::FlagsMismatch {
            got: 0,
            expected: M2_FLAG_PART_A_ATTACHED
        })
    );
    // Part A attached unasked.
    let up = up_to_m2(&s, Key::Bound, false);
    let (_, m2) = respond_forged(
        &s.tb,
        &up.m1,
        LINK_PQ_UPGRADE_V1,
        M2_FLAG_PART_A_ATTACHED,
        Some(&r_part_a),
        no_tamper,
        |th2| sign_responder(&s.r.id, th2),
    );
    assert!(matches!(
        s.on_m2(up.st, &m2).unwrap_err(),
        UpgradeError::Codec(CodecError::BadLength { .. })
    ));
}

#[test]
fn ack_must_echo_the_announced_m1_len() {
    assert_eq!(check_announce_ack(&encode_announce_ack(1606), 1606), Ok(()));
    assert_eq!(
        check_announce_ack(&encode_announce_ack(1694), 1606),
        Err(UpgradeError::AckMismatch {
            expected: 1606,
            got: 1694
        })
    );
    assert!(is_m1_len(1606) && is_m1_len(1694));
    assert!(!is_m1_len(1605) && !is_m1_len(1607) && !is_m1_len(0));
}

#[test]
fn expected_lengths_follow_the_offer_and_the_part_a_flag() {
    let s = scene();
    let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);
    assert_eq!(
        s.start_offering(offered).expected_m2_lens(),
        vec![M2_V1_LEN]
    );
    assert_eq!(
        s.start(Key::NeedsBundle, false).expected_m2_lens(),
        vec![M2_V1_WITH_PART_A_LEN]
    );
    assert!(s
        .start_offering(VersionSet::EMPTY.with(V2))
        .expected_m2_lens()
        .is_empty());
    let up = up_to_m2(&s, Key::Bound, false);
    assert_eq!(up.r_fin.expected_m3_len(), M3_V1_LEN);
    assert_eq!(s.start(Key::Bound, true).m1_len(), 1694);
}

// ───────────────────────── U19, sans-io ─────────────────────────

fn honest_shape(len: usize) -> AdvShape {
    let t = upgrade_stream_len(len);
    AdvShape {
        t: t as u64,
        d: len as u64,
        n: upgrade_parts(t, RESOURCE_SDU) as u64,
        i: 1,
        l: 1,
        f: RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY,
        has_request_id: false,
        sdu: RESOURCE_SDU,
    }
}

#[test]
fn u19_adv_gate_admits_the_exact_shape_only() {
    // §7.1 spot value: t(1606) = 1606 + 4 = 1610, n = ⌈1610/414⌉ = 4.
    assert_eq!(upgrade_stream_len(1606), 1610);
    assert_eq!(upgrade_parts(1610, RESOURCE_SDU), 4);
    for len in [
        M1_LEN,
        M1_WITH_CLAIM_LEN,
        M2_V1_LEN,
        M2_V1_WITH_PART_A_LEN,
        M3_V1_LEN,
    ] {
        let ok = honest_shape(len);
        assert_eq!(adv_gate(&ok, &[len]), Ok(len), "{len}");
        assert_eq!(check_assembled_len(len, len), Ok(()));

        for t in [ok.t - 16, ok.t + 16, ok.t + 1] {
            let shape = AdvShape { t, ..ok };
            assert!(
                matches!(adv_gate(&shape, &[len]), Err(AdvReject::StreamLen { .. })),
                "right d, wrong t: {len}"
            );
        }
        for n in [ok.n - 1, ok.n + 1] {
            let shape = AdvShape { n, ..ok };
            assert!(matches!(
                adv_gate(&shape, &[len]),
                Err(AdvReject::Parts { .. })
            ));
        }
        for shape in [AdvShape { l: 2, ..ok }, AdvShape { i: 2, l: 2, ..ok }] {
            assert!(matches!(
                adv_gate(&shape, &[len]),
                Err(AdvReject::Segmented { .. })
            ));
        }
        // e = bit 0, c 1, s 2, u 3, p 4, x 5; bits 6–7 are named by no
        // decomposition. N8: the byte is compared whole.
        let e = RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY;
        for f in [
            0x00,
            e | 1 << 1,
            e | 1 << 2,
            e | 1 << 3,
            e | 1 << 4,
            e | 1 << 5,
        ]
        .into_iter()
        .chain([e | 1 << 6, e | 1 << 7, 1 << 6])
        {
            let shape = AdvShape { f, ..ok };
            assert_eq!(adv_gate(&shape, &[len]), Err(AdvReject::Flags { f }));
        }
        let with_q = AdvShape {
            has_request_id: true,
            ..ok
        };
        assert_eq!(adv_gate(&with_q, &[len]), Err(AdvReject::RequestId));
        assert!(matches!(
            adv_gate(&ok, &[len + 1]),
            Err(AdvReject::DataLen { .. })
        ));
        assert!(matches!(
            check_assembled_len(len + 1, len),
            Err(AdvReject::AssembledLen { .. })
        ));
    }
    // I's union: either length of its offer is admitted, the matched one returned.
    assert_eq!(
        adv_gate(
            &honest_shape(M2_V1_LEN),
            &[M2_V1_WITH_PART_A_LEN, M2_V1_LEN]
        ),
        Ok(M2_V1_LEN)
    );
}

// ───────────────────────── §17.2, the lane ticket ─────────────────────────

const TICKET: [u8; LANE_TICKET_LEN] = [0x5a; LANE_TICKET_LEN];

fn start_with_ticket(s: &Scene) -> InitiatorAwaitResp {
    initiator_start_with_ticket(
        s.tb.clone(),
        LINK_PQ_KNOWN_VERSIONS,
        s.responder_key(Key::Bound),
        &s.i.id,
        &s.i.delivery,
        TICKET,
    )
    .expect("an honest start with a ticket")
}

#[test]
fn m1_with_a_ticket_has_the_third_length_and_carries_it() {
    let s = scene();
    let st = start_with_ticket(&s);
    assert_eq!(usize::from(st.m1_len()), M1_WITH_TICKET_LEN);
    assert!(is_m1_len(st.m1_len()));
    let m1 = parse_m1(st.m1()).expect("M1 with a ticket parses");
    assert_eq!(m1.ticket(), Some(&TICKET));
    assert!(m1.claim().is_none());
    let plain = parse_m1(s.start(Key::Bound, false).m1()).expect("M1 parses");
    assert!(plain.ticket().is_none());
}

#[test]
fn m1_ticket_flag_without_its_tail_or_with_a_claim_is_refused() {
    let s = scene();
    let mut short = s.start(Key::Bound, false).m1().to_vec();
    short[M1_FLAGS_AT] |= M1_FLAG_LANE_TICKET;
    assert!(matches!(
        parse_m1(&short),
        Err(CodecError::BadLength { .. })
    ));
    let mut both = s.start(Key::Bound, true).m1().to_vec();
    both[M1_FLAGS_AT] |= M1_FLAG_LANE_TICKET;
    assert!(matches!(parse_m1(&both), Err(CodecError::Malformed { .. })));
}

/// Both ends derive the same ticket from `base'`, and it differs from
/// one upgrade to the next.
#[test]
fn both_ends_derive_the_same_ticket_after_an_upgrade() {
    let s = scene();
    let st = start_with_ticket(&s);
    let m1 = parse_m1(st.m1()).expect("M1 parses");
    let (r_fin, m2) = s.respond_on(&s.tb, &m1);
    let (i_done, m3) = s.on_m2(st, &m2).expect("an honest M2 passes");
    let (i_out, r_out) = finish(UpToM3 {
        m1: m1.raw.clone(),
        m2,
        m3,
        i_done,
        r_fin,
    });
    assert_eq!(lane_ticket(&i_out.base), lane_ticket(&r_out.base));
    let (other, _) = finish(up_to_m3(&s, Key::Bound, false));
    assert_ne!(lane_ticket(&i_out.base), lane_ticket(&other.base));
}

// ─────────────────────── pair Link: sealed M2 (TASK-599) ──────────────────────

const PAIR: [u8; PAIR_SECRET_LEN] = [0x6B; PAIR_SECRET_LEN];
const OTHER_PAIR: [u8; PAIR_SECRET_LEN] = [0x6C; PAIR_SECRET_LEN];
/// How much of a signature or a key is searched for in a message: enough
/// that a chance match is out of the question.
const TRACE_LEN: usize = 32;

fn carries(message: &[u8], secret: &[u8]) -> bool {
    let trace = &secret[..TRACE_LEN];
    message.windows(TRACE_LEN).any(|window| window == trace)
}

/// I with `holds` of the pair's secret, R answering on a pair Link or not.
fn pair_up_to_m2(
    s: &Scene,
    key: Key,
    holds: Option<[u8; PAIR_SECRET_LEN]>,
    sealed: bool,
) -> UpToM2 {
    let mut st = s.start(key, false);
    if let Some(pair) = holds {
        st = st.on_pair_link(Zeroizing::new(pair));
    }
    let m1 = parse_m1(st.m1()).expect("an honest M1 parses");
    let (r_fin, m2) = if sealed {
        responder_respond_on_pair_link(
            &s.tb,
            &m1,
            LINK_PQ_KNOWN_VERSIONS,
            &s.r.id,
            &s.r.propagation,
            &PAIR,
        )
        .expect("an honest M1 is answered")
    } else {
        s.respond_on(&s.tb, &m1)
    };
    UpToM2 { st, m1, r_fin, m2 }
}

/// TASK-599 AC#1. Whoever opens a Link on a pair's rendezvous address
/// without the pair's secret — it ran the PQXDH itself, so it holds `hyb` —
/// gets an M2 that carries nothing it can check against R's card: neither
/// half of σ_R, nor R's ML-DSA key, and the upgrade does not pass. The
/// control arm is the same exchange on a Link that is not a pair's: there
/// all three are in M2 and the stranger's upgrade passes.
#[test]
fn link_upgrade_reveals_nothing_without_pair_secret() {
    let s = scene();
    let r_mldsa = s.r.id.mldsa_public_bytes();
    for key in [Key::Bound, Key::NeedsBundle] {
        let part_a_asked = matches!(key, Key::NeedsBundle);

        // Control: no pair, everything is readable.
        let open = pair_up_to_m2(&s, key, None, false);
        assert!(carries(&open.m2, &open.r_fin.sig_r.ed25519), "{key:?}");
        assert!(carries(&open.m2, &open.r_fin.sig_r.mldsa), "{key:?}");
        assert_eq!(carries(&open.m2, &r_mldsa), part_a_asked, "{key:?}");
        s.on_m2(open.st, &open.m2)
            .expect("control: a stranger verifies R");

        // A stranger with another secret.
        let guess = pair_up_to_m2(&s, key, Some(OTHER_PAIR), true);
        assert!(!carries(&guess.m2, &guess.r_fin.sig_r.ed25519), "{key:?}");
        assert!(!carries(&guess.m2, &guess.r_fin.sig_r.mldsa), "{key:?}");
        assert!(!carries(&guess.m2, &r_mldsa), "{key:?}");
        assert_eq!(
            s.on_m2(guess.st, &guess.m2).err(),
            Some(UpgradeError::ResponderSeal),
            "{key:?}"
        );

        // A stranger with none: the message is not even the one it expects.
        let none = pair_up_to_m2(&s, key, None, true);
        assert!(
            matches!(
                s.on_m2(none.st, &none.m2),
                Err(UpgradeError::Codec(CodecError::BadLength { .. }))
            ),
            "{key:?}"
        );

        // The pair's other half.
        let pair = pair_up_to_m2(&s, key, Some(PAIR), true);
        let (i_done, m3) = s.on_m2(pair.st, &pair.m2).expect("the pair's M2 opens");
        let (r_out, m4) =
            responder_on_m3(pair.r_fin, &m3, &BASE_CLASSIC).expect("an honest M3 passes");
        let i_out = on_m4(i_done, &m4);
        assert_eq!(*i_out.base, *r_out.base, "{key:?}");
        assert_eq!(i_out.peer.address, s.r.propagation.hash);
        assert_eq!(r_out.peer.address, s.i.delivery.hash);
    }
}

/// A pair Link takes a sealed M2 and no other: a responder that answers in
/// the clear — it holds no secret, or stands in for the one that does — is
/// refused, and so is a sealed M2 whose flag was cleared on the way.
#[test]
fn a_pair_link_refuses_an_m2_that_is_not_sealed_for_it() {
    let s = scene();
    let clear = pair_up_to_m2(&s, Key::Bound, Some(PAIR), false);
    assert_eq!(clear.st.expected_m2_lens(), vec![M2_V1_SEALED_LEN]);
    assert!(matches!(
        s.on_m2(clear.st, &clear.m2),
        Err(UpgradeError::Codec(CodecError::BadLength { .. }))
    ));

    let sealed = pair_up_to_m2(&s, Key::Bound, Some(PAIR), true);
    assert_eq!(sealed.m2.len(), M2_V1_SEALED_LEN);
    let unflagged = with_byte(&sealed.m2, M2_FLAGS_AT, 0);
    assert_eq!(
        s.on_m2(sealed.st, &unflagged).err(),
        Some(UpgradeError::Codec(CodecError::FlagsMismatch {
            got: 0,
            expected: M2_FLAG_SEALED
        }))
    );

    let with_part_a = pair_up_to_m2(&s, Key::NeedsBundle, Some(PAIR), true);
    assert_eq!(with_part_a.m2.len(), M2_V1_SEALED_WITH_PART_A_LEN);
    assert_eq!(
        with_part_a.st.expected_m2_lens(),
        vec![M2_V1_SEALED_WITH_PART_A_LEN]
    );
}

/// The seal is bound to the Link and to the transcript: an M2 sealed on one
/// Link does not open on another, and a flipped bit of the tail is refused.
#[test]
fn a_sealed_m2_is_bound_to_its_link() {
    let s = scene();
    let run = pair_up_to_m2(&s, Key::Bound, Some(PAIR), true);
    let last = run.m2.len() - 1;
    let flipped = with_byte(&run.m2, last, run.m2[last] ^ 1);
    assert_eq!(
        s.on_m2(run.st, &flipped).err(),
        Some(UpgradeError::ResponderSeal)
    );

    let ctx = upgrade_context(&s.tb, &run.m1.raw);
    assert!(open_m2_tail(&LINK_ID, &ctx, &run.m2, &run.r_fin.hyb, &PAIR).is_ok());
    assert_eq!(
        open_m2_tail(&OTHER_LINK_ID, &ctx, &run.m2, &run.r_fin.hyb, &PAIR).err(),
        Some(UpgradeError::ResponderSeal)
    );
}

/// A pair Link's lane ticket names the pair on this Link alone.
#[test]
fn a_pair_lane_ticket_is_one_per_link_and_pair() {
    let ticket = pair_lane_ticket(&PAIR, &LINK_ID);
    assert_eq!(ticket, pair_lane_ticket(&PAIR, &LINK_ID));
    assert_ne!(ticket, pair_lane_ticket(&PAIR, &OTHER_LINK_ID));
    assert_ne!(ticket, pair_lane_ticket(&OTHER_PAIR, &LINK_ID));
    assert_ne!(ticket, [0u8; LANE_TICKET_LEN]);
}

/// TASK-871: a clock comes back as it was told, and nothing else reads as one.
#[test]
fn a_pair_clock_reads_back_and_nothing_else_does() {
    let told = encode_pair_clock(LINK_PQ_UPGRADE_V1, 1_750_000_000);
    assert_eq!(parse_pair_clock(&told), Some(1_750_000_000));
    assert_eq!(parse_pair_rekey(&told), None);
    assert_eq!(parse_pair_clock(&told[..told.len() - 1]), None);
    assert_eq!(parse_pair_clock(&[&told[..], &[0]].concat()), None);
    let offer = encode_pair_rekey(LINK_PQ_UPGRADE_V1, PairRekey::Offer);
    assert_eq!(parse_pair_clock(&offer), None);
}
