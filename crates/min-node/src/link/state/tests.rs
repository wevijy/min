// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `link_id` from the ordinal: the 16 sessions of one batch must be
/// distinguishable, and the byte order predictable (the cap's tie is broken by
/// `link_id`, and the test must know the expected winner).
fn link_id_of(n: u16) -> [u8; LINK_ID_LEN] {
    let mut link_id = [0u8; LINK_ID_LEN];
    link_id[..2].copy_from_slice(&n.to_be_bytes());
    link_id
}

fn session_of(n: u16, role: LinkRole, last_inbound: Instant) -> LinkSession {
    session_of_source(n, role, last_inbound, None)
}

/// `LINK-CAP-PER-SOURCE`: the same, but with an explicit source — only
/// it is what tells flood sessions of one source apart from another's in the tests.
fn session_of_source(
    n: u16,
    role: LinkRole,
    last_inbound: Instant,
    source: Option<TransportAddr>,
) -> LinkSession {
    LinkSession {
        established_hops: None,
        link_id: link_id_of(n),
        derived_key: Zeroizing::new([0xCD; 64]),
        role,
        target_kind: LinkTargetKind::Delivery,
        state: LinkState::Active,
        activated_at: last_inbound,
        last_inbound,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

/// A registry filled with responder sessions exactly to the cap. The `n`-th one is silent
/// longer the smaller `n` is (the zeroth has `last_inbound == t0`).
fn registry_at_cap(t0: Instant) -> LinkRegistry {
    let mut reg = LinkRegistry::new();
    for n in 0..MAX_RESPONDER_LINKS as u16 {
        let _ = reg.insert(session_of(
            n,
            LinkRole::Responder,
            t0 + Duration::from_secs(n as u64),
        ));
    }
    reg
}

fn make_session(role: LinkRole, at: Instant) -> LinkSession {
    LinkSession {
        established_hops: None,
        link_id: [0xAB; 16],
        derived_key: Zeroizing::new([0xCD; 64]),
        role,
        target_kind: LinkTargetKind::Delivery,
        state: LinkState::Active,
        activated_at: at,
        last_inbound: at,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

#[test]
fn a_session_debug_does_not_print_its_key() {
    let session = make_session(LinkRole::Initiator, Instant::now());
    let printed = format!("{session:?}");
    assert!(printed.contains("Initiator"), "control: the role prints");
    // 0xCD is the key byte; a derived `Debug` prints the key as a run of
    // "205, 205". A bare "205" also turns up in an `Instant`'s digits.
    let leak = "205, 205";
    assert!(
        format!("{:?}", session.derived_key).contains(leak),
        "control: the key itself prints as the run looked for"
    );
    assert!(!printed.contains(leak), "the Link key printed: {printed}");
}

/// An initiator's session of RTT 0.1 s: its probe interval while it
/// waits is 0.1 × 360 / 1.75 ≈ 20.6 s.
fn fast_session(role: LinkRole, at: Instant) -> (LinkSession, Duration) {
    let mut session = make_session(role, at);
    session.rtt = Some(0.1);
    (session, Duration::from_secs_f64(0.1 * 360.0 / 1.75))
}

fn has_keepalive(actions: &[TickAction]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, TickAction::SendKeepalive { .. }))
}

fn has_teardown(actions: &[TickAction]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, TickAction::SendTeardown { .. }))
}

/// TASK-233: a Link that carries nothing keeps the 360 s keepalive
/// however fast it is — probes on an idle Link cost the narrow channel.
#[test]
fn an_idle_fast_link_keeps_the_long_keepalive() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let (session, fast) = fast_session(LinkRole::Initiator, t0);
    let _ = reg.insert(session);
    assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    assert!(has_keepalive(&reg.tick(t0 + KEEPALIVE)));
}

/// TASK-233: an initiator that sent something after 300 s of quiet and
/// hears nothing probes one RTT-scaled interval after the send, goes
/// stale at two and tears down `STALE_GRACE` later — counted from the
/// send, not from the old quiet.
#[test]
fn a_link_awaiting_a_reply_probes_on_the_scale_of_its_rtt() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let (session, fast) = fast_session(LinkRole::Initiator, t0);
    let _ = reg.insert(session);
    let sent = t0 + Duration::from_secs(300);
    reg.note_awaiting_reply(&[0xAB; 16], sent);

    assert!(reg.tick(sent + Duration::from_millis(1)).is_empty());
    assert!(!has_keepalive(
        &reg.tick(sent + fast - Duration::from_millis(1))
    ));
    assert!(has_keepalive(&reg.tick(sent + fast)));
    reg.note_keepalive_sent(&[0xAB; 16], sent + fast);
    let _ = reg.tick(sent + fast * 2);
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
    assert!(has_teardown(&reg.tick(sent + fast * 2 + STALE_GRACE)));
    assert!(reg.is_empty());
}

/// TASK-233: any packet back ends the wait; the Link returns to the
/// long keepalive.
#[test]
fn an_inbound_packet_ends_the_wait() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let (session, fast) = fast_session(LinkRole::Initiator, t0);
    let _ = reg.insert(session);
    reg.note_awaiting_reply(&[0xAB; 16], t0);
    reg.note_inbound(&[0xAB; 16], t0 + Duration::from_secs(1));
    assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
}

/// TASK-828: a peer that says nothing to a request but answers the probe is
/// slow, not gone; one that answers neither is taken for gone.
#[test]
fn only_a_link_silent_since_the_request_is_unanswered() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let (session, fast) = fast_session(LinkRole::Initiator, t0);
    let _ = reg.insert(session);
    assert!(!reg.is_unanswered(&[0xAB; 16]), "nothing was asked");
    reg.note_awaiting_reply(&[0xAB; 16], t0);
    assert!(reg.is_unanswered(&[0xAB; 16]));
    assert!(has_keepalive(&reg.tick(t0 + fast)));
    reg.note_inbound(&[0xAB; 16], t0 + fast);
    assert!(!reg.is_unanswered(&[0xAB; 16]), "the probe was answered");
    assert!(reg.is_unanswered(&[0xCD; 16]), "no such Link");
}

/// TASK-233: a responder does not probe (as in `Link.py`), so its wait
/// changes nothing: a lost answer must not tear a healthy Link down.
#[test]
fn a_responder_awaiting_a_reply_keeps_the_long_timers() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let (session, fast) = fast_session(LinkRole::Responder, t0);
    let _ = reg.insert(session);
    reg.note_awaiting_reply(&[0xAB; 16], t0);
    assert!(reg.tick(t0 + fast * 3).is_empty());
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
}

/// The probe interval stays between `KEEPALIVE_MIN` and `KEEPALIVE`; an
/// RTT that is not a number keeps the long one.
#[test]
fn the_waiting_interval_stays_between_its_floor_and_its_ceiling() {
    let t0 = Instant::now();
    let with = |rtt| LinkSession {
        rtt,
        ..make_session(LinkRole::Initiator, t0)
    };
    assert_eq!(with(Some(0.001)).waiting_keepalive(), KEEPALIVE_MIN);
    assert_eq!(with(Some(-1.0)).waiting_keepalive(), KEEPALIVE_MIN);
    assert_eq!(with(Some(1.75)).waiting_keepalive(), KEEPALIVE);
    assert_eq!(with(Some(1e300)).waiting_keepalive(), KEEPALIVE);
    for rtt in [None, Some(f64::NAN), Some(f64::INFINITY)] {
        assert_eq!(with(rtt).waiting_keepalive(), KEEPALIVE, "{rtt:?}");
    }
}

fn upgraded_peer() -> min_ratchet::link_upgrade::VerifiedPeer {
    let id = min_identity::PrivateIdentity::generate();
    min_ratchet::link_upgrade::VerifiedPeer {
        address: [0x5E; min_identity::ADDRESS_LEN],
        identity: id.public(),
    }
}

/// `LINK-PQ-UPGRADE` §5.4: a classical `LINKIDENTIFY` binds on a classical
/// Link, and is refused in `Upgrading` and `Upgraded` — the refusal leaves
/// `verified_identity` as it was. Counterfactual 9 (binding in `Upgraded`)
/// turns the last two arms red.
#[test]
fn note_identified_binds_only_on_a_classical_link() {
    let t0 = Instant::now();
    let core = [0x77; 64];
    let mut reg = LinkRegistry::new();
    let link_id = [0xAB; 16];

    let _ = reg.insert(make_session(LinkRole::Responder, t0));
    assert!(reg.note_identified(&link_id, core), "classical: bound");
    assert_eq!(reg.verified_identity(&link_id), Some(core));

    for security in [
        LinkSecurity::Upgrading(UpgradeStage::AwaitInit),
        LinkSecurity::Upgraded(Box::new(upgraded_peer())),
    ] {
        let mut session = make_session(LinkRole::Responder, t0);
        session.verified_identity = Some([0x11; 64]);
        session.pq.security = security.clone();
        let _ = reg.insert(session);
        assert!(
            !reg.note_identified(&link_id, core),
            "{security:?}: refused"
        );
        assert_eq!(
            reg.verified_identity(&link_id),
            Some([0x11; 64]),
            "{security:?}: the bound core is untouched"
        );
    }
    assert!(!reg.note_identified(&[0xEE; 16], core), "unknown Link");
}

/// §3.6 I4: `verified_peer` is `Some` only in `Upgraded`; rule E reads a
/// classical binding only.
#[test]
fn verified_peer_and_rule_e_follow_the_link_security() {
    let t0 = Instant::now();
    let link_id = [0xAB; 16];
    let peer = upgraded_peer();
    for (security, want_peer) in [
        (LinkSecurity::Classical, None),
        (LinkSecurity::Upgrading(UpgradeStage::AwaitFin), None),
        (
            LinkSecurity::Upgraded(Box::new(peer.clone())),
            Some(peer.clone()),
        ),
    ] {
        let mut reg = LinkRegistry::new();
        let mut session = make_session(LinkRole::Responder, t0);
        session.pq.security = security.clone();
        let _ = reg.insert(session);
        reg.note_classic_peer_core(&link_id);
        assert_eq!(
            reg.verified_peer(&link_id).cloned(),
            want_peer,
            "{security:?}"
        );
        assert_eq!(
            reg.classic_peer_core(&link_id),
            want_peer.is_none(),
            "{security:?}: rule E applies to a classical binding only"
        );
    }
}

/// TASK-365: `proved_identity` answers for the address an `Upgraded` Link
/// proved, and for nothing else: not a classical or mid-upgrade Link, not
/// another address on an upgraded one.
#[test]
fn proved_identity_reads_an_upgraded_link_only() {
    let t0 = Instant::now();
    let peer = upgraded_peer();
    let other = [0x5A; min_identity::ADDRESS_LEN];
    assert_ne!(other, peer.address, "the control address must differ");
    for (security, proved) in [
        (LinkSecurity::Classical, false),
        (LinkSecurity::Upgrading(UpgradeStage::AwaitFin), false),
        (LinkSecurity::Upgraded(Box::new(peer.clone())), true),
    ] {
        let mut reg = LinkRegistry::new();
        let mut session = make_session(LinkRole::Responder, t0);
        session.pq.security = security.clone();
        let _ = reg.insert(session);
        assert_eq!(
            reg.proved_identity(&peer.address).cloned(),
            proved.then(|| peer.identity.clone()),
            "{security:?}"
        );
        assert!(
            reg.proved_identity(&other).is_none(),
            "{security:?}: other address"
        );
    }
}

#[test]
fn fresh_active_session_no_actions_in_first_tick() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));

    let actions = reg.tick(t0);
    assert!(actions.is_empty());
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
}

#[test]
fn initiator_emits_keepalive_after_silence() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));

    // After KEEPALIVE (360s) of silence → a keepalive must be sent.
    let t1 = t0 + KEEPALIVE;
    let actions = reg.tick(t1);
    assert_eq!(
        actions,
        vec![TickAction::SendKeepalive {
            link_id: [0xAB; 16]
        }]
    );
}

#[test]
fn responder_never_emits_keepalive() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Responder, t0));

    // After KEEPALIVE — the responder does NOT send a keepalive (only the initiator).
    let actions = reg.tick(t0 + KEEPALIVE);
    assert!(actions.is_empty());
}

#[test]
fn note_inbound_resets_silence_window() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));

    // t0 + 200s — a packet arrives, reset.
    let t_msg = t0 + Duration::from_secs(200);
    assert!(reg.note_inbound(&[0xAB; 16], t_msg));

    // t0 + 500s — there would be no keepalive (because last_inbound = t0+200,
    // not t0; 500 - 200 = 300 < 360 = KEEPALIVE).
    let actions = reg.tick(t0 + Duration::from_secs(500));
    assert!(actions.is_empty());
}

#[test]
fn after_stale_time_transitions_to_stale_no_action_yet() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));

    // t0 + STALE_TIME (720s) — STALE state, but no teardown yet.
    let t_stale = t0 + STALE_TIME;
    let actions = reg.tick(t_stale);
    // The initiator still gets one more keepalive try before stale (both branches run).
    // Main point: the state became Stale.
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
    // No SendTeardown yet (grace has not passed).
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, TickAction::SendTeardown { .. })),
        "{actions:?}"
    );
}

#[test]
fn after_stale_grace_emits_teardown_and_removes() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Responder, t0));

    // First, we go through STALE.
    reg.tick(t0 + STALE_TIME);
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

    // Then through STALE_GRACE → teardown.
    let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
    let teardowns: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            TickAction::SendTeardown { link_id, .. } => Some(*link_id),
            _ => None,
        })
        .collect();
    assert_eq!(teardowns, vec![[0xAB; 16]]);
    // The session is removed.
    assert!(reg.is_empty());
}

#[test]
fn note_inbound_revives_stale_session() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Responder, t0));

    // Silence of STALE_TIME → Stale.
    reg.tick(t0 + STALE_TIME);
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

    // Any inbound before teardown → back to Active (Link.py:983-984).
    assert!(reg.note_inbound(&[0xAB; 16], t0 + STALE_TIME + Duration::from_secs(1)));
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);

    // And the teardown by the old timer no longer happens.
    let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
    assert!(actions.is_empty(), "{actions:?}");
}

#[test]
fn explicit_close_removes_session() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));
    assert_eq!(reg.len(), 1);

    let removed = reg.close(&[0xAB; 16]);
    assert!(removed.is_some());
    assert!(reg.is_empty());
}

#[test]
fn note_keepalive_sent_postpones_next_keepalive() {
    let mut reg = LinkRegistry::new();
    let t0 = Instant::now();
    let _ = reg.insert(make_session(LinkRole::Initiator, t0));

    // t0 + KEEPALIVE → we send a keepalive
    let t1 = t0 + KEEPALIVE;
    let actions = reg.tick(t1);
    assert_eq!(actions.len(), 1);
    reg.note_keepalive_sent(&[0xAB; 16], t1);

    // t0 + KEEPALIVE + 100s — too early for the next one (last_keepalive_sent = t1,
    // 360s have not yet passed).
    let actions = reg.tick(t1 + Duration::from_secs(100));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, TickAction::SendKeepalive { .. })),
        "{actions:?}"
    );

    // t0 + 2 * KEEPALIVE — time again. But! By now since_inbound = 720s = STALE_TIME,
    // so we fall into STALE without emitting a keepalive. Check that the state became Stale.
    let _ = reg.tick(t0 + KEEPALIVE * 2);
    assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
}

// --- `LINK-COUNT-UNCAPPED`: cap on unsolicited sessions ---

#[test]
fn responder_sessions_stop_at_the_cap_instead_of_growing_without_bound() {
    let t0 = Instant::now();
    let mut reg = registry_at_cap(t0);
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

    // Ten more LRs in a row: each evicts exactly one session, and the size
    // of the registry does not change BY ONE. Before the cap it grew linearly here.
    for n in 0..10u16 {
        let evicted = reg.insert(session_of(
            1000 + n,
            LinkRole::Responder,
            t0 + Duration::from_secs(10_000 + n as u64),
        ));
        assert!(
            evicted.is_some(),
            "on a full registry the insert must evict (n={n})"
        );
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
    }
    assert_eq!(reg.len(), MAX_RESPONDER_LINKS);
}

#[test]
fn the_evicted_responder_is_the_oldest_unproven_one_not_an_arbitrary_one() {
    let t0 = Instant::now();
    let mut reg = registry_at_cap(t0);

    let evicted = reg
        .insert(session_of(
            9999,
            LinkRole::Responder,
            t0 + Duration::from_secs(99_999),
        ))
        .expect("registry full ⇒ cap triggered");

    // The zeroth is silent the longest (last_inbound == t0) — it is the one that leaves.
    assert_eq!(evicted.link_id, link_id_of(0));
    assert!(
        reg.get(&link_id_of(0)).is_none(),
        "victim removed from the registry"
    );
    assert!(
        reg.get(&link_id_of(1)).is_some(),
        "the second-quietest must remain — we evict ONE, not a batch"
    );
    assert!(reg.get(&link_id_of(9999)).is_some(), "new session accepted");
}

#[test]
fn a_tie_on_silence_is_broken_by_link_id_not_by_hashmap_traversal_order() {
    // All sessions with ONE `last_inbound`: resolving the tie by the iteration order
    // `HashMap` is not allowed — it is non-deterministic (`SIM-FIND-2`), and the victim
    // would change from run to run. Five independent registries must
    // name the same one.
    let victims: Vec<[u8; LINK_ID_LEN]> = (0..5)
        .map(|_| {
            let t0 = Instant::now();
            let mut reg = LinkRegistry::new();
            for n in 1..=MAX_RESPONDER_LINKS as u16 {
                let _ = reg.insert(session_of(n, LinkRole::Responder, t0));
            }
            reg.insert(session_of(9999, LinkRole::Responder, t0))
                .expect("cap triggered")
                .link_id
        })
        .collect();

    assert_eq!(
        victims
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        1,
        "the victim must be reproducible: {victims:?}"
    );
    assert_eq!(
        victims[0],
        link_id_of(1),
        "on a tie the smaller link_id goes"
    );
}

#[test]
fn a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones() {
    // Regression for the FALSE premise of the first revision: the victim was chosen by
    // `min last_inbound`, but during a flood the attacker's sessions are the
    // FRESHEST, and exactly the legitimate peer was evicted. Here the legitimate session
    // is old (last_inbound long ago), but confirmed: traffic had arrived on it
    // Flood sessions are hours younger than it — and they must be the ones that leave.
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();

    // Legitimate: established at t0, the incoming packet came a second later
    // (the initiator's LRRTT) ⇒ last_inbound != activated_at.
    let mut proven = session_of(1, LinkRole::Responder, t0);
    proven.last_inbound = t0 + Duration::from_secs(1);
    let _ = reg.insert(proven);

    // We fill up the cap with "quiet" sessions, each FRESHER than the legitimate one.
    let flood_base = t0 + Duration::from_secs(3600);
    for n in 2..=MAX_RESPONDER_LINKS as u16 {
        let _ = reg.insert(session_of(
            n,
            LinkRole::Responder,
            flood_base + Duration::from_secs(n as u64),
        ));
    }
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

    let evicted = reg
        .insert(session_of(
            9999,
            LinkRole::Responder,
            flood_base + Duration::from_secs(99_999),
        ))
        .expect("registry full ⇒ cap triggered");

    // The oldest UNCONFIRMED one left (n=2), not the most silent (n=1).
    assert_eq!(evicted.link_id, link_id_of(2));
    assert!(
        reg.get(&link_id_of(1)).is_some(),
        "the session carrying traffic must survive the flood"
    );
}

#[test]
fn with_every_session_proven_the_victim_is_the_latest_established_one() {
    // Second policy branch: there are no unconfirmed ones — the victim is chosen by
    // the MOMENT OF ESTABLISHMENT, not by silence.
    //
    // The scene separates the two axes in OPPOSITE directions, otherwise the test would pass
    // under both policies: the `n`-th is established the later, the larger `n` is,
    // and is silent the longer, the SMALLER `n` is. The previous order ("the most
    // silent") would have named `n=0` as the victim, the current one `n=MAX-1`.
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();
    for n in 0..MAX_RESPONDER_LINKS as u16 {
        let activated = t0 + Duration::from_secs(n as u64);
        let mut s = session_of(n, LinkRole::Responder, activated);
        // Each one received something ⇒ confirmed.
        s.last_inbound = activated + Duration::from_secs(1 + n as u64);
        let _ = reg.insert(s);
    }

    let evicted = reg
        .insert(session_of(
            9999,
            LinkRole::Responder,
            t0 + Duration::from_secs(99_999),
        ))
        .expect("cap triggered");

    assert_eq!(
        evicted.link_id,
        link_id_of(MAX_RESPONDER_LINKS as u16 - 1),
        "the latest-established goes, not the quietest"
    );
    assert!(
        reg.get(&link_id_of(0)).is_some(),
        "the quietest — which is also the oldest — must remain"
    );
}

#[test]
fn one_extra_packet_per_session_no_longer_picks_the_victim() {
    // `RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: the scene from the analysis above.
    // The eviction order was driven from outside — the attacker marked its own
    // sessions as "confirmed" with ONE extra packet per session, after which
    // the second tier ranked by silence, and the most silent one turned out to be
    // the legitimate session, silent between keepalives for up to 360 s.
    //
    // The direct discriminator: the two arms differ EXACTLY by whether the flood sent
    // one packet each. The silent arm is in the neighbouring test
    // `a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones`.
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();

    // Legitimate: established at t0, the initiator's LRRTT arrived after
    // one second ⇒ confirmed, then silent.
    let mut legit = session_of(1, LinkRole::Responder, t0);
    legit.last_inbound = t0 + Duration::from_secs(1);
    let _ = reg.insert(legit);

    // The flood an hour later: each session sends EXACTLY ONE packet right after
    // the handshake — the attacker has its own session key, so `note_inbound`
    // is reachable normally.
    let flood_base = t0 + Duration::from_secs(3600);
    for n in 2..=MAX_RESPONDER_LINKS as u16 {
        let activated = flood_base + Duration::from_millis(n as u64);
        let mut s = session_of(n, LinkRole::Responder, activated);
        s.last_inbound = activated + Duration::from_millis(1);
        let _ = reg.insert(s);
    }
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

    let newest = MAX_RESPONDER_LINKS as u16;
    let evicted = reg
        .insert(session_of(
            9999,
            LinkRole::Responder,
            flood_base + Duration::from_secs(1),
        ))
        .expect("registry full ⇒ cap triggered");

    assert_eq!(
        evicted.link_id,
        link_id_of(newest),
        "the victim must be the latest flood session, not a legitimate one"
    );
    assert!(
        reg.get(&link_id_of(1)).is_some(),
        "a legitimate session cannot be evicted by an attacker's extra packet"
    );
}

#[test]
fn a_flood_from_one_source_evicts_its_own_sessions_not_a_quiet_stranger() {
    // `LINK-CAP-PER-SOURCE`: a counterfactual for "slot reservation". Without source-aware
    // preference, the global victim in the Unproven tier is the oldest
    // unconfirmed session AT ALL, and the legitimate silent peer (B),
    // established before the flood, would be evicted first, although it had done nothing
    // wrong. With the preference, source A evicts its OWN older
    // unconfirmed sessions, while it has them.
    let addr_a = TransportAddr::Tcp("10.0.0.1:4242".parse().unwrap());
    let addr_b = TransportAddr::Tcp("10.0.0.2:4242".parse().unwrap());
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();

    // B: the single session of the legitimate, other source — the oldest
    // unconfirmed one in the table (last_inbound == activated_at).
    let _ = reg.insert(session_of_source(1, LinkRole::Responder, t0, Some(addr_b)));

    // Flood from A: all Unproven, all younger than B; fill up to the cap minus 1.
    let flood_base = t0 + Duration::from_secs(3600);
    for n in 2..=MAX_RESPONDER_LINKS as u16 {
        let activated = flood_base + Duration::from_secs(n as u64);
        let _ = reg.insert(session_of_source(
            n,
            LinkRole::Responder,
            activated,
            Some(addr_a),
        ));
    }
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

    // The registry is full ⇒ another session of the same A evicts.
    let evicted = reg
        .insert(session_of_source(
            9999,
            LinkRole::Responder,
            flood_base + Duration::from_secs(99_999),
            Some(addr_a),
        ))
        .expect("cap triggered");

    assert_eq!(
        evicted.source,
        Some(addr_a),
        "the victim must come from the SAME source as the flood, not B"
    );
    assert!(
        reg.get(&link_id_of(1)).is_some(),
        "a quiet peer from another source must not suffer from someone else's flood"
    );
}

#[test]
fn our_own_initiator_links_are_never_evicted_by_a_stranger_link_request() {
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();
    // Three of OUR outgoing Links, silent longer than all others in the registry.
    for n in 0..3u16 {
        let _ = reg.insert(session_of(n, LinkRole::Initiator, t0));
    }
    for n in 100..(100 + MAX_RESPONDER_LINKS as u16) {
        let _ = reg.insert(session_of(
            n,
            LinkRole::Responder,
            t0 + Duration::from_secs(1 + n as u64),
        ));
    }

    let evicted = reg
        .insert(session_of(
            9999,
            LinkRole::Responder,
            t0 + Duration::from_secs(99_999),
        ))
        .expect("unsolicited exactly at the ceiling ⇒ cap triggered");

    // The victim is a responder, ALTHOUGH our initiators are silent longer: otherwise
    // a foreign flood would squeeze out our own sessions.
    assert_eq!(evicted.role, LinkRole::Responder);
    for n in 0..3u16 {
        assert!(
            reg.get(&link_id_of(n)).is_some(),
            "our outgoing Link {n} must survive a foreign LR"
        );
    }
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
    assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 3);
}

#[test]
fn an_initiator_link_evicts_nobody_even_with_responders_at_the_cap() {
    let t0 = Instant::now();
    let mut reg = registry_at_cap(t0);

    let evicted = reg.insert(session_of(9999, LinkRole::Initiator, t0));

    // The cap counts ONLY unsolicited sessions — our outgoing Link
    // goes over it and touches no one.
    assert!(evicted.is_none());
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
    assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 1);
}

#[test]
fn re_inserting_a_known_link_id_at_the_cap_evicts_nobody() {
    let t0 = Instant::now();
    let mut reg = registry_at_cap(t0);

    // An idempotent duplicate LR (`SIM-FIND-4`) does not grow the session count —
    // there is nothing to evict.
    let evicted = reg.insert(session_of(
        5,
        LinkRole::Responder,
        t0 + Duration::from_secs(50_000),
    ));

    assert!(evicted.is_none());
    assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
    assert!(reg.get(&link_id_of(0)).is_some(), "the quietest is intact");
}

/// TASK-213: a teardown action carries the Link key; its `Debug` must
/// not print it.
#[test]
fn teardown_debug_does_not_print_the_link_key() {
    let action = TickAction::SendTeardown {
        link_id: [1; 16],
        derived_key: [0xAB; 64].into(),
        dir: 0,
    };
    let shown = format!("{action:?}");
    assert!(!shown.contains("171"), "key bytes in Debug: {shown}");
    assert!(shown.contains("SendTeardown"));
}

/// TASK-692: a Link of ours at the TCP MTU whose upgrade proved `peer`.
fn wide_link(
    n: u16,
    role: LinkRole,
    t0: Instant,
    peer: [u8; min_identity::ADDRESS_LEN],
) -> LinkSession {
    let mut session = LinkSession {
        mtu: min_transport::interface_kind::TCP_LINK_MTU,
        ..session_of(n, role, t0)
    };
    session.pq.security =
        LinkSecurity::Upgraded(Box::new(min_ratchet::link_upgrade::VerifiedPeer {
            address: peer,
            ..upgraded_peer()
        }));
    session
}

/// TASK-692: the wire and the radio of the scenes below, with the Link MTU
/// each hands over.
fn wire() -> (TransportAddr, u32) {
    (
        TransportAddr::Tcp("10.0.0.1:4242".parse().unwrap()),
        min_transport::interface_kind::TCP_LINK_MTU,
    )
}

fn radio() -> (TransportAddr, u32) {
    (
        TransportAddr::Tcp("10.0.0.2:4242".parse().unwrap()),
        min_transport::interface_kind::BLE_LINK_MTU,
    )
}

/// One authenticated packet of each Link in `links`, from `hop`, at `at`.
fn heard(reg: &mut LinkRegistry, hop: (TransportAddr, u32), links: &[[u8; 16]], at: Instant) {
    reg.begin_inbound(hop.0, hop.1);
    for link in links {
        assert!(reg.note_inbound(link, at));
    }
    reg.end_inbound();
}

const PEER: [u8; min_identity::ADDRESS_LEN] = [0x5E; min_identity::ADDRESS_LEN];

/// TASK-692: the wire under a Link of ours goes, and its peer is heard over
/// the radio: the Link is named once the peer has been heard there, and
/// over no wide hop, for [`NARROW_CONFIRM`]. A responder's Link and a Link
/// whose upgrade proved no peer are never named.
#[test]
fn a_link_whose_wire_went_is_named_after_the_confirm_window() {
    let t0 = Instant::now();
    let (ours, theirs, classical) = (link_id_of(1), link_id_of(2), link_id_of(3));
    let mut reg = LinkRegistry::new();
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    assert!(reg
        .insert(wide_link(2, LinkRole::Responder, t0, PEER))
        .is_none());
    let mut plain = wide_link(3, LinkRole::Initiator, t0, PEER);
    plain.pq.security = LinkSecurity::Classical;
    assert!(reg.insert(plain).is_none());

    heard(&mut reg, wire(), &[ours, theirs, classical], t0);
    assert!(
        reg.take_narrowed(t0).is_empty(),
        "a hop as wide as the Link"
    );

    reg.forget_peer(&wire().0);
    let t1 = t0 + Duration::from_secs(5);
    heard(&mut reg, radio(), &[ours, theirs, classical], t1);
    assert!(reg.take_narrowed(t1).is_empty(), "one packet is not enough");

    let t2 = t1 + NARROW_CONFIRM;
    heard(&mut reg, radio(), &[ours, theirs, classical], t2);
    assert_eq!(reg.take_narrowed(t2), vec![ours], "the initiator's, proved");
    assert!(reg.take_narrowed(t2).is_empty(), "taken");

    assert!(reg.note_inbound(&ours, t2));
    assert!(reg.take_narrowed(t2).is_empty(), "no hop handed over");
}

/// TASK-692, the security review's case: the peer is still heard over the
/// wire, and copies of its packets come over the radio too — interleaved,
/// for a long stretch alone, and across a keepalive probe that drops the
/// route. The Link is never named: while the neighbour it heard the peer
/// through over the wire stays connected, a copy over a side path starts
/// no watch, whatever its timing.
#[test]
fn copies_over_a_narrow_hop_beside_a_live_wire_do_not_narrow_the_link() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let mut reg = LinkRegistry::new();
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    heard(&mut reg, wire(), &[ours], t0);

    let mut at = t0;
    for _ in 0..20 {
        at += Duration::from_millis(700);
        heard(&mut reg, radio(), &[ours], at);
        assert!(reg.take_narrowed(at).is_empty(), "interleaved copy");
        at += Duration::from_millis(300);
        heard(&mut reg, wire(), &[ours], at);
        assert!(reg.take_narrowed(at).is_empty(), "the wire still answers");
    }
    for n in 0..30 {
        if n == 10 {
            // A keepalive probe drops the route before it goes out.
            reg.routes().loosen(&ours);
        }
        at += Duration::from_secs(1);
        heard(&mut reg, radio(), &[ours], at);
        assert!(reg.take_narrowed(at).is_empty(), "copies alone, wire up");
    }
}

/// TASK-692: the wire's neighbour leaves and comes back within
/// [`NARROW_CONFIRM`], and the peer is heard over it again: the watch the
/// radio started ends, and the Link is not named.
#[test]
fn a_wire_back_within_the_window_keeps_the_link() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let mut reg = LinkRegistry::new();
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    heard(&mut reg, wire(), &[ours], t0);
    reg.forget_peer(&wire().0);

    let t1 = t0 + Duration::from_secs(1);
    heard(&mut reg, radio(), &[ours], t1);
    reg.note_peer_connected(&wire().0);
    heard(&mut reg, wire(), &[ours], t1 + Duration::from_millis(500));
    let t2 = t1 + NARROW_CONFIRM;
    heard(&mut reg, radio(), &[ours], t2);
    assert!(reg.take_narrowed(t2).is_empty());
}

/// TASK-692: a packet still in flight from the wire's neighbour after the
/// transport reported it gone is no word from a live wide hop: the Link is
/// named after the window all the same.
#[test]
fn a_straggler_from_a_departed_wire_does_not_hold_the_link() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let mut reg = LinkRegistry::new();
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    heard(&mut reg, wire(), &[ours], t0);
    reg.forget_peer(&wire().0);

    let t1 = t0 + Duration::from_secs(1);
    heard(&mut reg, wire(), &[ours], t1);
    heard(&mut reg, radio(), &[ours], t1 + Duration::from_millis(10));
    let t2 = t1 + NARROW_CONFIRM;
    heard(&mut reg, radio(), &[ours], t2);
    assert_eq!(reg.take_narrowed(t2), vec![ours]);
}

/// TASK-692: a Link settled at the wire's MTU whose proof came over the
/// radio (the LinkRequest crossed the wire as it dropped) never heard its
/// peer over a wide hop; it is named after the window like a moved one.
#[test]
fn a_link_never_heard_over_a_wide_hop_is_named_after_the_window() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let mut reg = LinkRegistry::new();
    let (radio_addr, radio_mtu) = radio();
    reg.begin_inbound(radio_addr, radio_mtu);
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    reg.end_inbound();

    heard(&mut reg, radio(), &[ours], t0);
    assert!(reg.take_narrowed(t0).is_empty(), "the window starts");
    let t1 = t0 + NARROW_CONFIRM;
    heard(&mut reg, radio(), &[ours], t1);
    assert_eq!(reg.take_narrowed(t1), vec![ours]);
}

/// TASK-692: per peer, the second raise waits [`NARROW_BACKOFF_MIN`], the
/// third twice that; a Link held back is named at a packet after its pause.
#[test]
fn a_peer_narrowed_again_waits_out_a_doubling_backoff() {
    let t0 = Instant::now();
    let mut reg = LinkRegistry::new();
    // Each Link loses its wire at `lost` and is confirmed narrowed at
    // `lost + NARROW_CONFIRM`; returns what `take_narrowed` gives then.
    let narrow = |reg: &mut LinkRegistry, n: u16, lost: Instant| {
        let link = link_id_of(n);
        assert!(reg
            .insert(wide_link(n, LinkRole::Initiator, lost, PEER))
            .is_none());
        heard(reg, radio(), &[link], lost);
        let at = lost + NARROW_CONFIRM;
        heard(reg, radio(), &[link], at);
        (link, reg.take_narrowed(at))
    };
    let (first, raised) = narrow(&mut reg, 1, t0);
    assert_eq!(raised, vec![first], "the first time at once");
    let _ = reg.close(&first);

    let t1 = t0 + Duration::from_secs(10);
    let (second, raised) = narrow(&mut reg, 2, t1);
    assert!(raised.is_empty(), "within the first pause");
    let after = t0 + NARROW_CONFIRM + NARROW_BACKOFF_MIN;
    heard(&mut reg, radio(), &[second], after);
    assert_eq!(reg.take_narrowed(after), vec![second], "after the pause");
    let _ = reg.close(&second);

    let t2 = after + Duration::from_secs(10);
    let (third, raised) = narrow(&mut reg, 3, t2);
    assert!(raised.is_empty());
    let late = after + 2 * NARROW_BACKOFF_MIN;
    heard(&mut reg, radio(), &[third], late - Duration::from_secs(1));
    assert!(
        reg.take_narrowed(late - Duration::from_secs(1)).is_empty(),
        "the pause doubled"
    );
    heard(&mut reg, radio(), &[third], late);
    assert_eq!(reg.take_narrowed(late), vec![third]);
}

/// TASK-643: a Link counts as having lost its neighbour from the neighbour's
/// leaving until a packet comes over it or the neighbour is back.
#[test]
fn a_link_lost_its_neighbour_until_heard_again_or_the_neighbour_is_back() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let lose = || {
        let mut reg = LinkRegistry::new();
        assert!(reg
            .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
            .is_none());
        assert!(!reg.lost_its_neighbour(&ours), "never bound");
        heard(&mut reg, wire(), &[ours], t0);
        assert!(!reg.lost_its_neighbour(&ours), "bound");
        reg.forget_peer(&radio().0);
        assert!(!reg.lost_its_neighbour(&ours), "another neighbour left");
        reg.forget_peer(&wire().0);
        assert!(reg.lost_its_neighbour(&ours));
        reg
    };
    let mut heard_again = lose();
    heard(&mut heard_again, radio(), &[ours], t0);
    assert!(!heard_again.lost_its_neighbour(&ours));

    let mut back = lose();
    back.take_stranded(&wire().0);
    assert!(!back.lost_its_neighbour(&ours));
}

/// TASK-709: the Links bound to a neighbour when it left are named once
/// when it is back, and not for another neighbour.
#[test]
fn a_returning_neighbour_names_the_links_that_ran_through_it_once() {
    let t0 = Instant::now();
    let ours = link_id_of(1);
    let mut reg = LinkRegistry::new();
    assert!(reg
        .insert(wide_link(1, LinkRole::Initiator, t0, PEER))
        .is_none());
    heard(&mut reg, wire(), &[ours], t0);
    reg.forget_peer(&wire().0);

    assert!(reg.take_stranded(&radio().0).is_empty());
    assert_eq!(reg.take_stranded(&wire().0), vec![ours]);
    assert!(reg.take_stranded(&wire().0).is_empty(), "named once");
}
