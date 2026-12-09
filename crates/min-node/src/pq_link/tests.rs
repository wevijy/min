// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Full PQ handshake: build → respond → finish ⇒ both sides derive
/// the identical 64B session base.
#[test]
fn pq_handshake_roundtrip_matching_base() {
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );

    let (lp, resp_base) =
        respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    let init_base = finish_pq_link(built.pending, &lp).expect("finish");
    assert_eq!(&init_base[..], &resp_base[..], "session-base must match");
}

/// TASK-354: the PQ LinkRequest offers the largest MTU, the responder signs
/// it clamped to the hop it came by, and the initiator settles on that.
#[test]
fn a_pq_link_settles_on_the_mtu_of_its_hop() {
    let responder = PrivateIdentity::generate();
    for (hop, settled) in [
        (min_packet::RNS_MTU, min_packet::RNS_MTU),
        (1168, 1168),
        (OFFERED_MTU * 2, OFFERED_MTU),
    ] {
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        assert_eq!(built.lr.mtu(), OFFERED_MTU);
        let (lp, _) = respond_pq_link(&built.lr, &responder, hop).expect("respond");
        assert_eq!(lp.mtu(), settled, "hop {hop}");
        assert_eq!(crate::link::initiator::settled_mtu(&lp), settled);
        finish_pq_link(built.pending, &lp).expect("the settled MTU is signed, not stripped");
    }
}

/// Signature over the CT: a tampered CT ⇒ the initiator's verify fails ⇒ None.
#[test]
fn tampered_ct_fails_signature() {
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let (mut lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    // corrupt the CT: the signature over signed_data_for_proof_pq will not match
    if let Some(ct) = lp.responder_mlkem_ct.as_mut() {
        ct[0] ^= 0xFF;
    }
    assert!(finish_pq_link(built.pending, &lp).is_none());
}

/// A foreign responder long-term key ⇒ verify fails ⇒ None.
#[test]
fn wrong_responder_identity_rejected() {
    let responder = PrivateIdentity::generate();
    let attacker = PrivateIdentity::generate();
    // pending waits for the ATTACKER, but the LP is signed by the RESPONDER
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        attacker.public().to_bytes(),
        Some(Box::new(attacker.mldsa_public_bytes())),
    );
    let (lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    assert!(finish_pq_link(built.pending, &lp).is_none());
}

/// `PQLINK-MLDSA-CHECK-CONDITIONAL`: an LP without the ML-DSA half does not
/// open the Link, even when the peer's ML-DSA key is unknown to us and there is
/// nothing to check the signature against.
///
/// Red arm on the tree BEFORE the fix: `finish_pq_link` returned
/// `Some(base)`: the Ed25519 signature matched, and the ML-DSA check under
/// `if let Some(..)` simply never ran. That is, not knowing the peer's key
/// silently lowered the signature class to a single classical Ed25519, whereas
/// the neighbouring fields of the same frame (`signalling`, ML-KEM CT) sit on
/// `?` and are fail-closed.
#[test]
fn lp_without_a_bound_mldsa_key_is_rejected() {
    let responder = PrivateIdentity::generate();
    // The initiator does not know the peer's ML-DSA key; the LP itself is honest —
    // the responder signed both halves.
    let built = build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
    let (lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    assert!(
        lp.responder_mldsa_sig.is_some(),
        "test precondition: LP carries an ML-DSA signature, there is nothing to check it \
                against"
    );
    assert!(
        finish_pq_link(built.pending, &lp).is_none(),
        "the Link opened on Ed25519 alone — the hybrid requires both halves"
    );
}

/// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: initiations that nobody answered
/// do not pile up.
///
/// Numbers: before the fix the table held **200 of 200** entries (in the measurement
/// the figure was 1000 of 1000, RSS 4296 → 10660 KB, 6517 B per entry); after the fix it is
/// exactly [`MAX_INITIATED_LINKS`]. Each removed entry drops
/// `InitiatorEphemeral`, that is, it zeroes the private X25519 and ML-KEM dk;
/// without removal, `Drop` never ran.
#[test]
fn unanswered_initiations_are_capped() {
    let now = Instant::now();
    let responder = PrivateIdentity::generate();
    let lt_pub = responder.public().to_bytes();
    let mldsa_pub = responder.mldsa_public_bytes();
    let mut st = PqLinkState::new([0xC0; 32]);
    const ATTEMPTS: u32 = 200;
    for i in 0..ATTEMPTS {
        let mut dest = [0u8; ADDRESS_LEN];
        dest[..4].copy_from_slice(&i.to_be_bytes());
        st.initiate(dest, lt_pub, Some(Box::new(mldsa_pub)), [0x77; 16], now);
    }
    assert_eq!(
        st.initiated.len(),
        MAX_INITIATED_LINKS,
        "{ATTEMPTS} initiations without a single LP left the table without a ceiling"
    );
    assert_eq!(
        st.sent_at.len(),
        st.initiated.len(),
        "sent_at must go together with initiated — otherwise TTL measures the wrong thing"
    );
}

/// The same line, second half: an expired initiation is removed by TTL,
/// not only under cap pressure.
#[test]
fn stale_initiations_expire_by_ttl() {
    let now = Instant::now();
    let responder = PrivateIdentity::generate();
    let lt_pub = responder.public().to_bytes();
    let mldsa_pub = responder.mldsa_public_bytes();
    let mut st = PqLinkState::new([0xC0; 32]);
    st.initiate(
        [0x11; ADDRESS_LEN],
        lt_pub,
        Some(Box::new(mldsa_pub)),
        [0x77; 16],
        now,
    );
    assert_eq!(st.initiated.len(), 1, "first initiation recorded");
    let later = now + PQ_INITIATED_TTL + std::time::Duration::from_secs(1);
    st.initiate(
        [0x22; ADDRESS_LEN],
        lt_pub,
        Some(Box::new(mldsa_pub)),
        [0x78; 16],
        later,
    );
    assert_eq!(
        st.initiated.len(),
        1,
        "the stale initiation survived alongside the fresh one"
    );
}

/// Non-PQ LR (no ML-KEM EK) ⇒ respond fail-closed (None).
#[test]
fn non_pq_lr_rejected_fail_closed() {
    let responder = PrivateIdentity::generate();
    let mut built = build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
    built.lr.initiator_mlkem_ek = None; // classical LR
    assert!(respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).is_none());
}

/// Splice: an LP from handshake-A cannot be applied to pending-B (link_id mismatch).
#[test]
fn lp_link_id_mismatch_rejected() {
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let built_a = build_pq_link_request(
        [0x11; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let built_b = build_pq_link_request(
        [0x22; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let (lp_a, _) =
        respond_pq_link(&built_a.lr, &responder, min_packet::RNS_MTU).expect("respond A");
    // pending B + LP A ⇒ the link_id will not match
    assert!(finish_pq_link(built_b.pending, &lp_a).is_none());
}

/// `LINK-PQ-UPGRADE` §10: a node's `PqLinkState` does not answer a
/// pre-auth PQ `LinkRequest` — the LR is reassembled and addressed to it,
/// and nothing is sent back. Control: the same fragments with the responder
/// on give a LinkProof (`pq_link_state_full_glue_roundtrip`).
#[test]
fn a_node_does_not_answer_a_preauth_pq_link_request() {
    let responder = PrivateIdentity::generate();
    let now = Instant::now();
    let mut init_state = PqLinkState::new([0xC0; 32]);
    let mut resp_state = PqLinkState::new([0xC1; 32]);
    let hs_id: HandshakeId = [0x42; 16];
    let init = init_state.initiate(
        [0x42; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(responder.mldsa_public_bytes())),
        hs_id,
        now,
    );
    let from = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
    let outcomes: Vec<_> = init
        .framed_fragments
        .iter()
        .map(|framed| {
            resp_state.on_fragment(
                &framed[1..],
                from,
                min_packet::RNS_MTU,
                now,
                &responder,
                |_| true,
            )
        })
        .collect();
    assert!(
        matches!(outcomes.last(), Some(PqDispatch::ResponderDisabled)),
        "the last fragment completes the LR and meets the disabled responder"
    );
    assert!(outcomes
        .iter()
        .all(|o| !matches!(o, PqDispatch::RespondAndEstablish { .. })));
}

/// A4c glue: PqLinkState runs the full handshake through the framed fragments
/// (initiate → responder.on_fragment → initiator.on_fragment) ⇒ both
/// sides derive the identical 64B session base, and the link_id matches.
#[test]
fn pq_link_state_full_glue_roundtrip() {
    let now = Instant::now();
    let init_addr = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
    let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let dest = [0x42; ADDRESS_LEN];

    let mut init_state = PqLinkState::new([0xC0; 32]);
    let mut resp_state = PqLinkState::new([0xC1; 32]);
    resp_state.responder_enabled = true;

    // The initiator builds the PQ-LR + framed fragments.
    let hs_id: HandshakeId = [0x77; 16];
    let init = init_state.initiate(
        dest,
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
        hs_id,
        now,
    );
    assert!(
        init.framed_fragments.len() >= 4,
        "PQ-LR > MTU ⇒ ≥4 fragments"
    );
    // the marker is present on every fragment.
    assert!(init
        .framed_fragments
        .iter()
        .all(|f| f[0] == PREAUTH_FRAG_MARKER));

    // The responder reassembles the LR (the marker is stripped, as the transport parser does).
    let mut resp_out = None;
    for framed in &init.framed_fragments {
        let frag = &framed[1..];
        match resp_state.on_fragment(
            frag,
            init_addr,
            min_packet::RNS_MTU,
            now,
            &responder,
            |_| true,
        ) {
            PqDispatch::RespondAndEstablish {
                link_id,
                base,
                framed_lp_fragments,
                matched_dest,
                mtu: _,
            } => {
                assert_eq!(link_id, init.expected_link_id);
                assert_eq!(matched_dest, dest, "matched_dest = LR destination");
                resp_out = Some((link_id, base, framed_lp_fragments));
            }
            PqDispatch::Pending => {}
            PqDispatch::GuardRejected => panic!("guard rejected its own LR fragment"),
            PqDispatch::RespondBudgetExhausted => panic!("response budget cannot run out"),
            PqDispatch::FinishAndEstablish { .. } => panic!("responder does not finish"),
            PqDispatch::ResponderDisabled => panic!("the responder is enabled here"),
        }
    }
    let (resp_link_id, resp_base, lp_frags) = resp_out.expect("responder assembled LR + replied");

    // The initiator reassembles the LP → finish.
    let mut init_out = None;
    let init_me = PrivateIdentity::generate(); // LP verify needs no initiator long-term key
    for framed in &lp_frags {
        let frag = &framed[1..];
        match init_state.on_fragment(frag, resp_addr, min_packet::RNS_MTU, now, &init_me, |_| {
            true
        }) {
            PqDispatch::FinishAndEstablish {
                link_id,
                dest_hash,
                base,
                rtt,
                mtu: _,
            } => {
                assert_eq!(link_id, init.expected_link_id);
                assert_eq!(dest_hash, dest);
                assert!(rtt.is_some(), "RTT measured (initiate recorded sent_at)");
                init_out = Some((link_id, base));
            }
            PqDispatch::Pending => {}
            PqDispatch::GuardRejected => panic!("guard rejected its own LP fragment"),
            PqDispatch::RespondBudgetExhausted => panic!("initiator spends no response budget"),
            PqDispatch::RespondAndEstablish { .. } => panic!("initiator does not respond"),
            PqDispatch::ResponderDisabled => panic!("initiator does not respond"),
        }
    }
    let (init_link_id, init_base) = init_out.expect("initiator assembled LP + finished");

    assert_eq!(init_link_id, resp_link_id, "link_id matches");
    assert_eq!(&init_base[..], &resp_base[..], "session-base is identical");
}

/// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: within the window, the
/// responder pays the PQ work no more than [`PQ_RESPOND_BUDGET_PER_WINDOW`]
/// times, however many whole pre-auth LRs arrive.
///
/// The scene is chosen so that the **existing** gates do not cut the flood, and
/// the instrument zero cannot be confused with their work: each LR has its own
/// `hs_id` (the `PreauthGuard` dedup is irrelevant), each LR is fed whole before the
/// next one (the per-source cap of 4 SIMULTANEOUS buffers is irrelevant), and all
/// LRs are addressed to us (`is_for_me` is irrelevant). The only thing that
/// distinguishes them is the budget.
///
/// Both outcomes were read before the run and both were counted: 8 responses and 3 refusals
/// out of 11 submitted LRs. The count of "how many reached the gate" is a separate assert:
/// without it, zero responses would read as "the LRs did not reassemble" rather than
/// "the budget fired".
#[test]
fn respond_budget_caps_preauth_pq_work_per_window() {
    const EXTRA: u32 = 3;
    let t0 = Instant::now();
    let attacker = TransportAddr::Ble([0x9E; ADDRESS_LEN]);
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let dest = [0x42; ADDRESS_LEN];

    let mut resp_state = PqLinkState::new([0xC1; 32]);
    resp_state.responder_enabled = true;

    /// Feed the responder ONE whole pre-auth LR and return its outcome.
    /// `Pending` is not treated as terminal: it means "the fragments have not
    /// run out yet", and the arm must drive the LR to the end.
    fn feed_one_lr(
        resp_state: &mut PqLinkState,
        responder: &PrivateIdentity,
        responder_lt_pub: [u8; 64],
        dest: [u8; ADDRESS_LEN],
        from: TransportAddr,
        hs_seed: u8,
        now: Instant,
    ) -> PqDispatch {
        let mut init_state = PqLinkState::new([0xC0; 32]);
        let init = init_state.initiate(dest, responder_lt_pub, None, [hs_seed; 16], now);
        let mut outcome = PqDispatch::Pending;
        for framed in &init.framed_fragments {
            outcome = resp_state.on_fragment(
                &framed[1..],
                from,
                min_packet::RNS_MTU,
                now,
                responder,
                |_| true,
            );
        }
        outcome
    }

    let mut answered = 0u32;
    let mut refused = 0u32;
    let mut reached_gate = 0u32;
    let total = PQ_RESPOND_BUDGET_PER_WINDOW + EXTRA;
    for i in 0..total {
        let outcome = feed_one_lr(
            &mut resp_state,
            &responder,
            responder_lt_pub,
            dest,
            attacker,
            i as u8,
            t0,
        );
        match outcome {
            PqDispatch::RespondAndEstablish { .. } => {
                answered += 1;
                reached_gate += 1;
            }
            PqDispatch::RespondBudgetExhausted => {
                refused += 1;
                reached_gate += 1;
            }
            other => panic!(
                "LR #{i} did not reach the gate: {}",
                match other {
                    PqDispatch::Pending => "Pending (LR not assembled)",
                    PqDispatch::GuardRejected => "GuardRejected (the scene touches the DoS guard)",
                    _ => "FinishAndEstablish (wrong end)",
                }
            ),
        }
    }
    assert_eq!(
        reached_gate, total,
        "execution proof: all submitted LRs must reach the gate"
    );
    assert_eq!(
        answered, PQ_RESPOND_BUDGET_PER_WINDOW,
        "responses exactly at the window budget"
    );
    assert_eq!(refused, EXTRA, "the remaining LRs got no PQ response");

    // The window rolls: beyond its edge the budget is full again.
    let after = t0 + PQ_RESPOND_WINDOW + std::time::Duration::from_millis(1);
    let outcome = feed_one_lr(
        &mut resp_state,
        &responder,
        responder_lt_pub,
        dest,
        attacker,
        0xF0,
        after,
    );
    assert!(
        matches!(outcome, PqDispatch::RespondAndEstablish { .. }),
        "beyond the window the responder must answer again — otherwise the budget would be a \
                connection cut-off instead of a rate ceiling"
    );
}

/// Restore-LR PQ (R6): carries BOTH the ML-KEM EK AND restore_marker; the handshake
/// is crypto-symmetric (marker = post-LP semantic, not a trust anchor).
#[test]
fn pq_restore_lr_carries_ek_and_marker() {
    let responder = PrivateIdentity::generate();
    let fp = min_ratchet::StateFingerprint {
        epoch: 7,
        fingerprint: [0x99u8; 16],
    };
    let built = build_pq_restore_link_request(
        [0xCD; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(responder.mldsa_public_bytes())),
        fp,
    );
    assert!(
        built.lr.initiator_mlkem_ek.is_some(),
        "restore-LR carries ML-KEM EK"
    );
    let marker = built
        .lr
        .restore_marker
        .expect("restore-marker must reach the wire");
    assert_eq!(marker.epoch, 7);
    assert_eq!(
        marker.blinded,
        blind_restore_fingerprint(&[0x99u8; 16], &marker.salt),
        "blinded = SHA-256(fingerprint‖salt)[:16] over the correct fingerprint and salt from \
                the wire"
    );
    // A full handshake over the restore LR ⇒ a symmetric base.
    let (lp, resp_base) =
        respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    let init_base = finish_pq_link(built.pending, &lp).expect("finish");
    assert_eq!(&init_base[..], &resp_base[..]);
}

/// S8c-6 core (anti-PQ theatre): the Ed25519 signature is valid, but the ML-DSA pong
/// is bound to a DIFFERENT key (as with a quantum forgery of Ed25519 + substitution of
/// ML-DSA) ⇒ finish rejects it (verify against the bound key from the path table).
#[test]
fn bound_mldsa_mismatch_rejected_even_with_valid_ed25519() {
    let responder = PrivateIdentity::generate();
    let attacker = PrivateIdentity::generate();
    // pending: the responder's core (Ed25519/x25519) ⇒ the Ed25519 verify passes;
    // but the bound ML-DSA pub belongs to the attacker ⇒ the ML-DSA verify fails.
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(attacker.mldsa_public_bytes())),
    );
    let (lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    assert!(
        finish_pq_link(built.pending, &lp).is_none(),
        "Ed25519 ok, but bound ML-DSA ≠ signer ⇒ reject"
    );
}

/// S8c-6: tamper with the ML-DSA signature of LP ⇒ finish rejects it (Ed25519 intact).
#[test]
fn tampered_mldsa_sig_rejected() {
    let responder = PrivateIdentity::generate();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let (mut lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    if let Some(sig) = lp.responder_mldsa_sig.as_mut() {
        sig[0] ^= 0xFF;
    }
    assert!(finish_pq_link(built.pending, &lp).is_none());
}

/// S8c-6 fail-closed: the bound ML-DSA pub is known, but the LP has no ML-DSA signature
/// (a downgrade attempt) ⇒ finish rejects it.
#[test]
fn missing_mldsa_sig_rejected_when_bound() {
    let responder = PrivateIdentity::generate();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let (mut lp, _) = respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU).expect("respond");
    lp.responder_mldsa_sig = None; // strip PQ-proof
    assert!(finish_pq_link(built.pending, &lp).is_none());
}
