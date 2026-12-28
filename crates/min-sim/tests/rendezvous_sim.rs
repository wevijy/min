// SPDX-License-Identifier: Apache-2.0
//! TASK-598: a contact is found on the rendezvous address of the pair.
//!
//! Scene: a line, the sender at one end, the target at the other, every node
//! between a relay. Nobody announces a personal address. The two ends know
//! each other's identity beforehand, as after an exchange of contact cards,
//! and the arm decides who holds the pair's rendezvous secret.
//!
//! Without the secret the sender floods a `LinkRequest` to the target's
//! permanent address and a relay drops the `LinkProof`, never having seen the
//! key that signed it (plan §0.1 P6). With it the sender asks for a path to
//! the pair's address first; the answer carries the key of that address past
//! the relays, and the Link goes up on it.

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, TransportMode};
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{
    KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology,
    Workload,
};

const SENDER: NodeId = NodeId(0);

/// The pair's secret, the same bytes at both ends.
const SECRET: [u8; 32] = [0x5A; 32];

/// When the sender's one text goes out: the secrets are in place by then.
const SEND_AT_MS: u64 = 5_000;

/// The pause between two texts of one run: longer than the first one takes
/// with its Link and post-quantum upgrade, so the next finds the pair's
/// session standing and goes the way every later text goes.
const TEXT_GAP_MS: u64 = 60_000;

/// How long before the text of [`Extra::TypingFirst`] the "typing" goes: the
/// answer to its path request is in, and no older than on the stand (0.4 s).
const JUST_BEFORE_MS: u64 = 400;

/// How long the receipts and "typing" of a chat get to cross the line.
const CHATTER_WINDOW: Duration = Duration::from_secs(30);

/// How long a text may take: several rounds of path request, Link and
/// post-quantum upgrade over three hops.
const WINDOW: Duration = Duration::from_secs(90);

/// Which ends hold the pair's secret when the text goes out.
#[derive(Clone, Copy, PartialEq)]
enum Arm {
    /// Both ends: the pair as the exchange of cards leaves it.
    Both,
    /// Neither: the pair as it was before rendezvous addresses.
    Neither,
    /// The target deleted the sender; the sender still holds the secret.
    TargetForgotSender,
}

/// What one run saw.
#[derive(Debug)]
struct Round {
    /// The text reached the target.
    received: bool,
    announces: u64,
    path_requests: u64,
    path_responses: u64,
    link_proofs: u64,
    proofs: u64,
    /// The target was told the sender is typing.
    typing_seen: bool,
    /// The sender was told the target read its texts.
    read_seen: bool,
    /// The sender bound the target's bundle it pulled.
    bundle_bound: bool,
    /// Links the sender raised to carry a pair's envelope, and the envelopes
    /// that went over one.
    carried: (u64, u64),
}

/// The air of one run and the permanent identities of its two ends.
struct Wire {
    /// Every transmission: its mechanism and its bytes.
    frames: Vec<(PktCtx, Vec<u8>)>,
    /// Sender, then target: permanent address and stored public identity.
    ends: [([u8; ADDRESS_LEN], Vec<u8>); 2],
    /// TASK-625: the public identity of every node of the run, relays too.
    all: Vec<Vec<u8>>,
}

async fn round(nodes: u32, arm: Arm) -> Round {
    round_tapped(nodes, arm, 1, Extra::None).await.0
}

/// What a run does beside its texts.
#[derive(Clone, Copy, PartialEq)]
enum Extra {
    None,
    /// After the texts the ends exchange a read receipt and "typing".
    Chatter,
    /// The sender, with no session to the target, sends "typing" and pulls
    /// the target's bundle: each raises a Link of its own.
    ServiceLinks,
    /// As [`Extra::ServiceLinks`], between ends that hold no pair yet: the
    /// "typing" has to transfer one, in an envelope a Link carries.
    Unpaired,
    /// The sender's app resolves the target as a contact added by hand.
    Resolve,
    /// TASK-906: the sender says "typing" [`JUST_BEFORE_MS`] before its
    /// first text, with no session to the target yet.
    TypingFirst,
}

/// A run with `texts` texts from the sender, [`TEXT_GAP_MS`] apart;
/// `received` means all of them arrived. With `chatter` the ends then
/// exchange a read receipt and "typing".
async fn round_tapped(nodes: u32, arm: Arm, texts: u32, extra: Extra) -> (Round, Wire) {
    let target = NodeId(nodes - 1);
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: (0..texts)
            .map(|i| ScheduledEvent {
                at_ms: SEND_AT_MS + u64::from(i) * TEXT_GAP_MS,
                action: ScheduledAction::Send {
                    who: SENDER,
                    to: target,
                    payload_bytes: 64,
                },
            })
            .collect(),
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: target,
            },
            KnownPeer {
                who: target,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if id != SENDER && id != target {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let args = SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    };
    let mut run = if extra == Extra::Unpaired {
        min_sim::spawn_scenario_unpaired(args)
    } else {
        // The arm decides who holds the secret; the harness seeds none.
        min_sim::spawn_scenario_by_bare_address(args, 0)
    }
    .expect("spawn line");
    run.net.tap_wire();
    let ends = [SENDER, target].map(|id| {
        let node = &run.nodes[id.0 as usize];
        (node.dest_hash, node.identity_pub.clone())
    });
    let all: Vec<Vec<u8>> = run.nodes.iter().map(|n| n.identity_pub.clone()).collect();
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (sender_addr, target_addr) = (address(SENDER), address(target));
    if arm != Arm::Neither {
        for (who, peer_hash) in [(SENDER, target_addr), (target, sender_addr)] {
            run.nodes[who.0 as usize]
                .cmd_tx
                .send(NodeCommand::SetRendezvousSecret {
                    peer_hash,
                    secret: SecretBytes::from(SECRET),
                })
                .await
                .expect("SetRendezvousSecret accepted");
        }
    }
    if arm == Arm::TargetForgotSender {
        run.nodes[target.0 as usize]
            .cmd_tx
            .send(NodeCommand::ForgetContact {
                peer_hash: sender_addr,
            })
            .await
            .expect("ForgetContact accepted");
    }

    if extra == Extra::TypingFirst {
        let lead = SEND_AT_MS - JUST_BEFORE_MS - run.net.now_ms();
        let settle = async { while run.next_event().await.is_some() {} };
        let _ = tokio::time::timeout(Duration::from_millis(lead), settle).await;
        run.nodes[SENDER.0 as usize]
            .cmd_tx
            .send(NodeCommand::SendTyping {
                peer_hash: target_addr,
            })
            .await
            .expect("SendTyping accepted");
    }

    let mut arrived = 0;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == target && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                arrived += 1;
                if arrived == texts {
                    break;
                }
            }
        }
    };
    let window = WINDOW + Duration::from_millis(u64::from(texts.saturating_sub(1)) * TEXT_GAP_MS);
    if texts > 0 {
        let _ = tokio::time::timeout(window, watch).await;
    } else {
        drop(watch);
    }
    let received = arrived == texts;
    let (mut typing_seen, mut read_seen) = (false, false);
    if extra == Extra::Chatter {
        // What a chat sends beside its texts, each a packet of its own: the
        // reader's cursor one way, "typing" the other.
        let to = |id: NodeId| run.nodes[id.0 as usize].cmd_tx.clone();
        to(target)
            .send(NodeCommand::SendReadReceipt {
                peer_hash: sender_addr,
                read_to_f64: f64::MAX,
            })
            .await
            .expect("SendReadReceipt accepted");
        to(SENDER)
            .send(NodeCommand::SendTyping {
                peer_hash: target_addr,
            })
            .await
            .expect("SendTyping accepted");
        let settle = async {
            while let Some((node, _, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::TypingReceived { .. } if node == target => typing_seen = true,
                    NodeEvent::ReadReceiptApplied { .. } if node == SENDER => read_seen = true,
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(CHATTER_WINDOW, settle).await;
    }
    if extra == Extra::Resolve {
        run.nodes[SENDER.0 as usize]
            .cmd_tx
            .send(NodeCommand::ResolveContact {
                dest_hash: target_addr,
            })
            .await
            .expect("ResolveContact accepted");
        let settle = async { while run.next_event().await.is_some() {} };
        let _ = tokio::time::timeout(CHATTER_WINDOW, settle).await;
    }
    let mut bundle_bound = false;
    if matches!(extra, Extra::ServiceLinks | Extra::Unpaired) {
        let to_sender = run.nodes[SENDER.0 as usize].cmd_tx.clone();
        to_sender
            .send(NodeCommand::SendTyping {
                peer_hash: target_addr,
            })
            .await
            .expect("SendTyping accepted");
        to_sender
            .send(NodeCommand::RequestPqBundle {
                dest_hash: target_addr,
            })
            .await
            .expect("RequestPqBundle accepted");
        let settle = async {
            while let Some((node, _, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::TypingReceived { .. } if node == target => typing_seen = true,
                    NodeEvent::PqBundleBound { .. } if node == SENDER => bundle_bound = true,
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(WINDOW, settle).await;
    }
    let carried = {
        let m = run.nodes[SENDER.0 as usize].metrics.snapshot();
        (m.pair_carry_link_raised, m.pair_carry_sent_direct)
    };
    let report = run.net.report();
    let frames = run.net.tapped_wire();
    run.shutdown().await;
    let sent = |ctx: PktCtx| report.tx_by_ctx.get(&ctx).copied().unwrap_or(0);
    let round = Round {
        received,
        announces: sent(PktCtx::Announce),
        path_requests: sent(PktCtx::PathRequest),
        path_responses: sent(PktCtx::PathResponse),
        link_proofs: sent(PktCtx::LinkProof),
        proofs: sent(PktCtx::ProofPacket) + sent(PktCtx::ProofLxmf),
        typing_seen,
        read_seen,
        bundle_bound,
        carried,
    };
    (round, Wire { frames, ends, all })
}

/// What of an end's permanent identity one frame gives away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Leak {
    /// The permanent address, in the clear.
    Address,
    /// The X25519 half of the permanent key.
    X25519Key,
    /// The Ed25519 half of the permanent key.
    Ed25519Key,
    /// A stretch of the ML-DSA public key (it is longer than a packet).
    MlDsaKey,
    /// A proof of delivery that verifies under the permanent key.
    ProofSignature,
    /// A `LinkProof` whose signature verifies under the permanent key: what
    /// anyone holding the contact card can check.
    LinkProofSignature,
}

/// Width of the stretch of an ML-DSA key looked for in a frame, and the step
/// between stretches: half the width, so any fragment of 48 bytes or more
/// holds a whole one.
const MLDSA_PROBE: usize = 32;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn leaks_of(frame: &[u8], address: &[u8; ADDRESS_LEN], identity_pub: &[u8]) -> Vec<Leak> {
    let (core, mldsa) = identity_pub.split_at(min_identity::CORE_PUBLIC_LEN);
    let (x25519, ed25519) = core.split_at(min_identity::X25519_PUB_LEN);
    let mut out = Vec::new();
    if contains(frame, address) {
        out.push(Leak::Address);
    }
    if contains(frame, x25519) {
        out.push(Leak::X25519Key);
    }
    if contains(frame, ed25519) {
        out.push(Leak::Ed25519Key);
    }
    if mldsa
        .windows(MLDSA_PROBE)
        .step_by(MLDSA_PROBE / 2)
        .any(|probe| contains(frame, probe))
    {
        out.push(Leak::MlDsaKey);
    }
    let signer = min_identity::PublicIdentity::from_stored_bytes(identity_pub)
        .expect("a node's own identity parses");
    if min_packet::ProofPacket::from_bytes(frame).is_ok_and(|p| p.verify(&signer)) {
        out.push(Leak::ProofSignature);
    }
    if let Ok(lp) = min_packet::LinkProof::from_bytes(frame) {
        let ed25519 = signer.sign_pub_bytes();
        let signed = match &lp.responder_mlkem_ct {
            Some(ct) => min_packet::link::signed_data_for_proof_pq(
                &lp.link_id,
                &lp.responder_x25519_pub,
                &ed25519,
                lp.signalling.as_ref(),
                ct,
            ),
            None => min_packet::signed_data_for_proof(
                &lp.link_id,
                &lp.responder_x25519_pub,
                &ed25519,
                lp.signalling.as_ref(),
            ),
        };
        if signer.verify(&signed, &lp.signature) {
            out.push(Leak::LinkProofSignature);
        }
    }
    out
}

/// Every leak of either end's permanent identity, counted by mechanism.
fn leaks(wire: &Wire) -> std::collections::BTreeMap<(String, Leak), u64> {
    let mut out = std::collections::BTreeMap::new();
    for (ctx, frame) in &wire.frames {
        for (address, identity_pub) in &wire.ends {
            for leak in leaks_of(frame, address, identity_pub) {
                *out.entry((format!("{ctx:?}"), leak)).or_default() += 1;
            }
        }
    }
    out
}

/// TASK-598 AC#1. Two neighbours that know each other, no personal announce:
/// with the pair's secret the text arrives by a path request to the pair's
/// address. The same pair without the secret asks for no path at all — so
/// the request seen here is the rendezvous one.
#[tokio::test(start_paused = true)]
async fn delivery_via_rendezvous_address() {
    let with = round(2, Arm::Both).await;
    assert!(with.received, "the text arrives: {with:?}");
    assert_eq!(
        with.announces, 0,
        "an unasked announce on the air: {with:?}"
    );
    assert!(with.path_requests > 0, "nobody asked for a path: {with:?}");
    assert!(with.path_responses > 0, "nobody answered: {with:?}");

    let without = round(2, Arm::Neither).await;
    assert!(without.received, "neighbours need no path: {without:?}");
    assert_eq!(
        without.path_requests, 0,
        "a known neighbour is not asked for by its permanent address: {without:?}"
    );
}

/// TASK-906: a text sent right after the contact answered a path request goes
/// up on that answer. Asked again, the contact may be past its cap of answers
/// and silent: on the stand the first text after a restart waited 39 s.
#[tokio::test(start_paused = true)]
async fn a_text_right_after_a_path_answer_asks_no_second_time() {
    for nodes in [2, 4] {
        let (plain, _) = round_tapped(nodes, Arm::Both, 1, Extra::None).await;
        let (typed, _) = round_tapped(nodes, Arm::Both, 1, Extra::TypingFirst).await;
        assert!(plain.received && typed.received, "nodes={nodes}: a text");
        assert_eq!(
            typed.path_requests, plain.path_requests,
            "nodes={nodes}: one request serves both"
        );
    }
}

/// TASK-598 AC#2. A known contact behind two relays that never heard its
/// announce: with the pair's secret the text arrives. The arm without the
/// secret is the defect this cures — the relays drop the `LinkProof`.
#[tokio::test(start_paused = true)]
async fn known_contact_behind_relays_without_announce() {
    let with = round(4, Arm::Both).await;
    assert!(with.received, "the text crosses two relays: {with:?}");
    assert_eq!(
        with.announces, 0,
        "an unasked announce on the air: {with:?}"
    );

    let without = round(4, Arm::Neither).await;
    assert!(
        !without.received,
        "the scene no longer shows the defect it is here for: {without:?}"
    );
    assert_eq!(without.path_requests, 0, "{without:?}");
}

/// TASK-598 AC#3. The target deleted the sender. The sender still holds the
/// secret and asks; nothing answers — no path, no `LinkProof`, no proof of
/// delivery — though the two are direct neighbours.
#[tokio::test(start_paused = true)]
async fn blocked_peer_gets_no_path_and_no_proof() {
    let blocked = round(2, Arm::TargetForgotSender).await;
    assert!(blocked.path_requests > 0, "the sender asked: {blocked:?}");
    assert_eq!(blocked.path_responses, 0, "{blocked:?}");
    assert_eq!(blocked.link_proofs, 0, "{blocked:?}");
    assert_eq!(blocked.proofs, 0, "{blocked:?}");
    assert!(!blocked.received, "{blocked:?}");
}

/// TASK-599 AC#2. A pair with the secret, two relays between: nothing on the
/// air names either end — not the permanent address, not a permanent key,
/// not a signature that checks under one. The arm without the secret is the
/// control: the same instrument must see the permanent identity there.
#[tokio::test(start_paused = true)]
async fn no_permanent_identity_on_wire() {
    let (round, wire) = round_tapped(4, Arm::Both, 3, Extra::None).await;
    assert!(round.received, "the text arrives: {round:?}");
    assert!(!wire.frames.is_empty(), "the tap saw nothing");
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (_, control) = round_tapped(2, Arm::Neither, 3, Extra::None).await;
    let seen = leaks(&control);
    assert!(
        seen.keys().any(|(_, leak)| *leak == Leak::Address),
        "the instrument is blind to a permanent address: {seen:#?}"
    );
    assert!(
        seen.keys()
            .any(|(_, leak)| *leak == Leak::LinkProofSignature),
        "the instrument is blind to a LinkProof under the permanent key: {seen:#?}"
    );
}

/// The scene above shows no key and no proof of delivery on the air in
/// either arm, so those detectors are shown live here, on frames built by
/// hand around a fresh identity.
#[test]
fn the_wire_instrument_sees_keys_and_proofs() {
    let me = min_identity::PrivateIdentity::generate();
    let identity_pub = me.public_hybrid_bytes();
    let address = [0xA7; ADDRESS_LEN];
    let around = |inner: &[u8]| [&[0x11; 9][..], inner, &[0x22; 5][..]].concat();
    let seen = |frame: &[u8]| leaks_of(frame, &address, &identity_pub);

    assert_eq!(seen(&around(&[0x33; 200])), vec![]);
    assert_eq!(seen(&around(&address)), vec![Leak::Address]);
    assert_eq!(seen(&around(&identity_pub[..32])), vec![Leak::X25519Key]);
    assert_eq!(seen(&around(&identity_pub[32..64])), vec![Leak::Ed25519Key]);
    // A fragment of the ML-DSA key as a packet would cut it: not on a probe's
    // boundary, and of the shortest length the probes promise to catch.
    let mldsa = &identity_pub[min_identity::CORE_PUBLIC_LEN..];
    assert_eq!(seen(&around(&mldsa[7..7 + 48])), vec![Leak::MlDsaKey]);
    let proof = min_packet::ProofPacket::build([0x44; 16], min_packet::ProofKind::Lxmf, &me);
    assert_eq!(seen(&proof.to_bytes()), vec![Leak::ProofSignature]);
}

/// TASK-602 AC#1. What a chat sends beside its texts goes as packets of its
/// own, outside the Link: the reader's cursor one way, "typing" the other,
/// each answered with a proof of delivery. For a pair with the secret none
/// of them names either end, across two relays. The pair without the secret
/// is the control: there the packet carries the permanent address and its
/// proof verifies under the permanent key.
#[tokio::test(start_paused = true)]
async fn no_permanent_identity_on_one_packet_path() {
    let sent = |wire: &Wire, ctx: PktCtx| wire.frames.iter().filter(|(c, _)| *c == ctx).count();

    let (round, wire) = round_tapped(4, Arm::Both, 1, Extra::Chatter).await;
    assert!(round.received, "the text arrives: {round:?}");
    assert!(round.typing_seen, "\"typing\" crosses the line: {round:?}");
    assert!(
        round.read_seen,
        "the read receipt crosses the line: {round:?}"
    );
    assert!(
        sent(&wire, PktCtx::Lxmf) > 0 && sent(&wire, PktCtx::ProofLxmf) > 0,
        "no packet outside the Link, the path under test did not run"
    );
    // Every hop a packet crosses, its proof crosses back: a relay forwards a
    // proof only when it holds the key of the address, and it holds the key
    // of a rendezvous address only after the path answer the sender asked
    // for.
    assert_eq!(
        sent(&wire, PktCtx::ProofLxmf),
        sent(&wire, PktCtx::Lxmf),
        "a proof of delivery was dropped at a relay"
    );
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (_, control) = round_tapped(2, Arm::Neither, 1, Extra::Chatter).await;
    let seen = leaks(&control);
    for leak in [
        ("Lxmf".to_string(), Leak::Address),
        ("ProofLxmf".to_string(), Leak::ProofSignature),
    ] {
        assert!(
            seen.contains_key(&leak),
            "the instrument is blind to {leak:?}: {seen:#?}"
        );
    }
}

/// TASK-604 AC#1-2. A Link raised beside the chat's own — here the pull of
/// the contact's bundle — is asked on the pair's address too: across two
/// relays the bundle arrives and nothing names either end. The pair without
/// the secret is the control: its `LinkRequest` carries the permanent
/// address and its `LinkProof` checks under the permanent key.
#[tokio::test(start_paused = true)]
async fn no_permanent_identity_on_a_bundle_pull() {
    let sent = |wire: &Wire, ctx: PktCtx| wire.frames.iter().filter(|(c, _)| *c == ctx).count();

    let (round, wire) = round_tapped(4, Arm::Both, 0, Extra::ServiceLinks).await;
    assert!(round.bundle_bound, "the bundle arrives: {round:?}");
    assert!(
        sent(&wire, PktCtx::PqBundleReq) > 0,
        "no bundle request on the air, the path under test did not run"
    );
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (round, control) = round_tapped(2, Arm::Neither, 0, Extra::ServiceLinks).await;
    assert!(round.bundle_bound, "neighbours pull directly: {round:?}");
    let seen = leaks(&control);
    for leak in [
        ("LinkRequest".to_string(), Leak::Address),
        ("LinkProof".to_string(), Leak::LinkProofSignature),
    ] {
        assert!(
            seen.contains_key(&leak),
            "the instrument is blind to {leak:?}: {seen:#?}"
        );
    }
}

/// TASK-604. Two ends that know each other and hold no pair yet: the first
/// "typing" has to transfer one. The sender pulls the bundle, a Link carries
/// the envelope with the pair, and the target answers with the pair's open
/// ack, a packet of its own. With the rendezvous secret none of it names
/// either end across two relays; without it the Links and the ack carry the
/// permanent address.
#[tokio::test(start_paused = true)]
async fn no_permanent_identity_on_a_pair_transfer() {
    let sent = |wire: &Wire, ctx: PktCtx| wire.frames.iter().filter(|(c, _)| *c == ctx).count();

    let (round, wire) = round_tapped(4, Arm::Both, 0, Extra::Unpaired).await;
    assert!(round.typing_seen, "\"typing\" arrives: {round:?}");
    assert_eq!(
        round.carried,
        (1, 1),
        "one carrying Link, one envelope over it: {round:?}"
    );
    assert!(
        sent(&wire, PktCtx::DataOther) > 0,
        "no open pair ack on the air, the path under test did not run"
    );
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (round, control) = round_tapped(2, Arm::Neither, 0, Extra::Unpaired).await;
    assert_eq!(round.carried, (1, 1), "{round:?}");
    let seen = leaks(&control);
    for leak in [
        ("LinkRequest".to_string(), Leak::Address),
        ("LinkProof".to_string(), Leak::LinkProofSignature),
        ("DataOther".to_string(), Leak::Address),
    ] {
        assert!(
            seen.contains_key(&leak),
            "the instrument is blind to {leak:?}: {seen:#?}"
        );
    }
}

/// What one run of the card scene saw.
#[derive(Debug)]
struct CardRound {
    /// Texts the owner received, by sender.
    from_first: u32,
    from_second: u32,
    /// The first holder received the owner's answer.
    answered: bool,
    /// Pair Links the owner closed because they proved somebody else.
    refused: u64,
    /// Times a holder heard from the owner that the card was used by
    /// somebody else: the first holder, the second.
    told: (u32, u32),
    /// TASK-581: who the owner was told asks for a conversation, in order.
    requests: Vec<[u8; 24]>,
    /// TASK-620: the owner was told of the first holder's request before
    /// any text of it.
    request_before_text: bool,
    /// TASK-619: the names the owner heard the first holder's profile with.
    first_profiles_at_owner: Vec<String>,
    /// TASK-619: the owner was told of the first holder's request before
    /// its first profile.
    profile_after_request: bool,
    /// TASK-619: the (name, status) the first holder heard the owner's
    /// profile with.
    owner_profiles_at_first: Vec<(String, String)>,
    /// TASK-619: the owner's avatars the first holder received.
    owner_avatars_at_first: u32,
    /// The first holder's address.
    first: [u8; 24],
}

/// TASK-595. A line of five: the first holder of a card, a relay, the card's
/// owner, a relay, a second holder of the same card. Nobody announces. Both
/// holders know the owner's identity and the card's secret, as an import of
/// the card leaves them; the owner knows neither of them and, with
/// `owner_listens`, holds the card's secret. The first holder writes, the
/// owner answers (when it listens), then the second holder writes. With
/// `from_card` the holders know their secret came from a card, as the import
/// tells them; without it the pair stays on the card's secret.
///
/// TASK-620: with `owner_locked` the owner's store is locked from before
/// the first holder writes until [`LOCKED_UNTIL_MS`], the phone in a pocket,
/// and the second holder stays silent.
///
/// TASK-619: with `accept` the owner accepts the first holder's request as
/// soon as it is told of it, before its answer, and sets its status to
/// [`OWNER_STATUS`] once the holder heard its first profile.
async fn card_round(
    owner_listens: bool,
    from_card: bool,
    owner_locked: bool,
    accept: bool,
) -> (CardRound, Wire) {
    const OWNER: NodeId = NodeId(2);
    const SECOND: NodeId = NodeId(4);
    let send = |at_ms, who, to| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed: 7,
        nodes: 5,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        // An owner that never heard the first holder has nobody to answer:
        // its send would look the holder up by permanent address, another
        // way in than the one under test.
        schedule: [
            Some(send(SEND_AT_MS, SENDER, OWNER)),
            owner_listens.then(|| send(SEND_AT_MS + TEXT_GAP_MS, OWNER, SENDER)),
            (!owner_locked).then(|| send(SEND_AT_MS + 2 * TEXT_GAP_MS, SECOND, OWNER)),
            owner_locked.then_some(ScheduledEvent {
                at_ms: SEND_AT_MS / 2,
                action: ScheduledAction::NodeLock { id: OWNER },
            }),
            owner_locked.then_some(ScheduledEvent {
                at_ms: LOCKED_UNTIL_MS,
                action: ScheduledAction::NodeUnlock { id: OWNER },
            }),
        ]
        .into_iter()
        .flatten()
        .collect(),
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: OWNER,
            },
            KnownPeer {
                who: SECOND,
                peer: OWNER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if ![SENDER, OWNER, SECOND].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    run.net.tap_wire();
    let ends = [SENDER, OWNER].map(|id| {
        let node = &run.nodes[id.0 as usize];
        (node.dest_hash, node.identity_pub.clone())
    });
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (first_addr, owner_addr, second_addr) = (address(SENDER), address(OWNER), address(SECOND));
    if owner_listens {
        run.nodes[OWNER.0 as usize]
            .cmd_tx
            .send(NodeCommand::AddCardSecret {
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("AddCardSecret accepted");
    }
    for holder in [SENDER, SECOND] {
        let (peer_hash, secret) = (owner_addr, SecretBytes::from(SECRET));
        let command = if from_card {
            NodeCommand::SetRendezvousSecretFromCard { peer_hash, secret }
        } else {
            NodeCommand::SetRendezvousSecret { peer_hash, secret }
        };
        run.nodes[holder.0 as usize]
            .cmd_tx
            .send(command)
            .await
            .expect("the pair's secret accepted");
    }

    let (mut from_first, mut from_second, mut answered) = (0, 0, false);
    let mut told = (0, 0);
    let mut requests = Vec::new();
    let mut request_before_text = false;
    let (mut first_profiles_at_owner, mut owner_profiles_at_first) = (Vec::new(), Vec::new());
    let mut profile_after_request = false;
    let mut owner_avatars_at_first = 0;
    let owner_cmd = run.nodes[OWNER.0 as usize].cmd_tx.clone();
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if let NodeEvent::ContactRequest { peer } = ev {
                assert_eq!(node, OWNER, "a request at a node that owns no card");
                if peer == first_addr && from_first == 0 {
                    request_before_text = true;
                }
                if accept && peer == first_addr {
                    owner_cmd
                        .send(NodeCommand::AcceptContactRequest { peer_hash: peer })
                        .await
                        .expect("AcceptContactRequest accepted");
                } else if peer == first_addr {
                    // The chat of an open request opened: the app hands
                    // the avatar over, and it must stay home.
                    owner_cmd
                        .send(NodeCommand::SendAvatar {
                            peer_hash: peer,
                            avatar: OWNER_AVATAR.to_vec(),
                        })
                        .await
                        .expect("SendAvatar accepted");
                }
                requests.push(peer);
                continue;
            }
            if let NodeEvent::ProfileReceived {
                peer_hash,
                name,
                status,
                ..
            } = ev
            {
                if node == OWNER && peer_hash == first_addr {
                    if first_profiles_at_owner.is_empty() {
                        profile_after_request = requests.contains(&first_addr);
                    }
                    first_profiles_at_owner.push(name);
                } else if node == SENDER && peer_hash == owner_addr {
                    if owner_profiles_at_first.is_empty() {
                        owner_cmd
                            .send(NodeCommand::SetProfileStatus {
                                status: OWNER_STATUS.to_owned(),
                            })
                            .await
                            .expect("SetProfileStatus accepted");
                        owner_cmd
                            .send(NodeCommand::SendAvatar {
                                peer_hash: first_addr,
                                avatar: OWNER_AVATAR.to_vec(),
                            })
                            .await
                            .expect("SendAvatar accepted");
                    }
                    owner_profiles_at_first.push((name, status));
                }
                continue;
            }
            if let NodeEvent::AvatarReceived { peer_hash, .. } = ev {
                if node == SENDER && peer_hash == owner_addr {
                    owner_avatars_at_first += 1;
                }
                continue;
            }
            if let NodeEvent::ContactCardTaken { peer } = ev {
                assert_eq!(peer, owner_addr, "a card of somebody else");
                match node {
                    SENDER => told.0 += 1,
                    SECOND => told.1 += 1,
                    other => panic!("{other:?} was told of a card it never held"),
                }
                continue;
            }
            let NodeEvent::LxmfReceived { source_hash, .. } = ev else {
                continue;
            };
            if node == OWNER && source_hash == first_addr {
                from_first += 1;
            } else if node == OWNER && source_hash == second_addr {
                from_second += 1;
            } else if node == SENDER && source_hash == owner_addr {
                answered = true;
            }
        }
    };
    let window = WINDOW + Duration::from_millis(2 * TEXT_GAP_MS);
    let _ = tokio::time::timeout(window, watch).await;
    let refused = run.nodes[OWNER.0 as usize]
        .metrics
        .snapshot()
        .link_pq_pair_peer_mismatch;
    let frames = run.net.tapped_wire();
    run.shutdown().await;
    (
        CardRound {
            from_first,
            from_second,
            answered,
            refused,
            told,
            requests,
            request_before_text,
            first_profiles_at_owner,
            profile_after_request,
            owner_profiles_at_first,
            owner_avatars_at_first,
            first: first_addr,
        },
        Wire {
            frames,
            ends,
            all: Vec::new(),
        },
    )
}

/// TASK-595 AC#1. The first holder of a card reaches its owner on the card's
/// address, with neither permanent identity on the air, and the owner can
/// answer: the card's secret became the pair's. The second holder of the
/// same card is then refused. An owner that does not hold the card's secret
/// hears nobody — the card's address is the only way in.
#[tokio::test(start_paused = true)]
async fn one_shot_card_dies_after_first_accept() {
    let (round, wire) = card_round(true, false, false, false).await;
    assert_eq!(round.from_first, 1, "the first holder's text: {round:?}");
    assert!(round.answered, "the owner's answer: {round:?}");
    assert_eq!(round.from_second, 0, "the second holder got in: {round:?}");
    assert!(
        round.refused > 0,
        "the second holder's Link was not refused, it never came: {round:?}"
    );
    // The second holder is told, once however often it dials; the first
    // is never told.
    assert_eq!(
        round.told,
        (0, 1),
        "who heard the card was taken: {round:?}"
    );
    // TASK-581: the owner knew neither holder, so the first one is a
    // request, told once; the refused second one is none.
    assert_eq!(
        round.requests,
        vec![round.first],
        "who the owner was told asks: {round:?}"
    );
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (control, _) = card_round(false, false, false, false).await;
    assert_eq!(
        (control.from_first, control.from_second),
        (0, 0),
        "an owner without the card's secret was reached: {control:?}"
    );
}

/// TASK-620: when the owner of the locked card scene opens its app — past
/// the first holder's text and before the owner's answer is due.
const LOCKED_UNTIL_MS: u64 = SEND_AT_MS + TEXT_GAP_MS / 2;

/// TASK-620. The owner's phone is in a pocket — its store locked — when the
/// first holder of its card writes. The Link is let in from memory instead
/// of being closed until the owner opens the app; the adoption and the text
/// wait sealed in the spool, and the unlock writes the pair, tells of the
/// request, then of the text. The owner answers on the card's pair as if it
/// had never been locked.
#[tokio::test(start_paused = true)]
async fn a_card_is_taken_while_the_owner_is_locked() {
    let (round, _) = card_round(true, false, true, false).await;
    assert_eq!(
        round.refused, 0,
        "the first holder's Link was closed while the owner was locked: {round:?}"
    );
    assert_eq!(round.from_first, 1, "the first holder's text: {round:?}");
    // Told when let in under the lock, again at the unlock — the UI keeps
    // a set; nobody else is.
    assert_eq!(
        round.requests,
        vec![round.first, round.first],
        "the request: {round:?}"
    );
    assert!(
        round.request_before_text,
        "the text was told before its request: {round:?}"
    );
    // TASK-619: the holder's profile came under the lock, after the
    // request it belongs to was told.
    assert_eq!(
        round.first_profiles_at_owner.first().map(String::as_str),
        Some("sim-0"),
        "the holder's name: {round:?}"
    );
    assert!(
        round.profile_after_request,
        "the profile came before its request was told: {round:?}"
    );
    assert!(round.answered, "the owner's answer: {round:?}");
}

/// TASK-619. Nobody announces, so names travel over the pair. The holder
/// of the owner's card tells the owner its name when their Link comes up;
/// the owner does not tell an open request its own (its card already named
/// it), and does once it accepts the request. The owner's avatar likewise.
#[tokio::test(start_paused = true)]
async fn a_name_travels_over_the_pair_and_a_request_hears_none_until_accepted() {
    let (asked, _) = card_round(true, false, false, false).await;
    assert_eq!(asked.from_first, 1, "the first holder's text: {asked:?}");
    assert_eq!(
        asked.first_profiles_at_owner.first().map(String::as_str),
        Some("sim-0"),
        "the holder's name at the owner: {asked:?}"
    );
    assert!(asked.answered, "the owner's answer: {asked:?}");
    assert!(
        asked.owner_profiles_at_first.is_empty(),
        "an open request heard the owner's profile: {asked:?}"
    );
    assert_eq!(
        asked.owner_avatars_at_first, 0,
        "an open request got the owner's avatar: {asked:?}"
    );

    let (accepted, _) = card_round(true, false, false, true).await;
    assert_eq!(
        accepted.requests,
        vec![accepted.first],
        "the request: {accepted:?}"
    );
    assert!(accepted.answered, "the owner's answer: {accepted:?}");
    let heard = &accepted.owner_profiles_at_first;
    assert_eq!(
        heard.first(),
        Some(&("sim-2".to_owned(), String::new())),
        "the accepted holder never heard the owner's name: {accepted:?}"
    );
    assert_eq!(
        heard.last(),
        Some(&("sim-2".to_owned(), OWNER_STATUS.to_owned())),
        "the owner's new status did not reach its contact: {accepted:?}"
    );
    assert_eq!(
        accepted.owner_avatars_at_first, 1,
        "the owner's avatar did not reach its contact: {accepted:?}"
    );
}

/// TASK-619: the status the owner of the card scene sets once accepted.
const OWNER_STATUS: &str = "в дороге";

/// TASK-619: the avatar the owner sends with it: a few bytes stand for a
/// picture, nobody decodes them on the way.
const OWNER_AVATAR: [u8; 64] = [0x5A; 64];

/// TASK-841: when the owner of the marks scene accepts the request: after
/// its marks were owed and its answer reached the holder.
const MARKS_ACCEPT_AT_MS: u64 = SEND_AT_MS + 2 * TEXT_GAP_MS;

/// TASK-841: how long the marks scene runs after the accept.
const MARKS_AFTER_ACCEPT_MS: u64 = 3 * 60_000;

/// TASK-841: how soon after the accept the held marks reach the holder: one
/// step of the owed ladder, plus the holder's absence in the lock arm.
const MARKS_PROMPT_MS: u64 = 60_000;

/// TASK-841: the owner's reaction to the holder's voice note.
const MARKS_EMOJI: &str = "+1";

/// TASK-841: what the holder of the marks scene saw of the owner's marks:
/// the scene time each was applied.
#[derive(Debug, Default)]
struct MarksRound {
    /// The owner received the holder's voice note.
    voice_at_owner: bool,
    /// The owner's text reached the holder: a path to it was there.
    answered: bool,
    /// Who the owner was told asks for a conversation.
    requests: Vec<[u8; 24]>,
    reads: Vec<u64>,
    heard: Vec<u64>,
    reactions: Vec<u64>,
    /// The scene time of the accept, in the arm that accepts.
    accepted_at: Option<u64>,
    /// The owner's rows still owed to the holder at the end.
    owed_left: usize,
}

/// TASK-841. The card scene with no second holder: the holder writes the
/// card's owner a voice note; the owner, its request still open, reads it,
/// plays it and reacts to it, then answers with a text. With `accept` the
/// owner accepts the request at [`MARKS_ACCEPT_AT_MS`]. With `lock` the
/// holder is out of reach at the accept, the owner locks its phone just
/// after, and the holder comes back while the owner's store stays locked:
/// the marks go from a locked phone.
async fn marks_round(accept: bool, lock: bool) -> MarksRound {
    const RELAY: NodeId = NodeId(1);
    const OWNER: NodeId = NodeId(2);
    /// The lock arm: the holder leaves this long before the accept, and
    /// comes back this long after the owner locked.
    const AWAY_MS: u64 = 1_000;
    const BACK_MS: u64 = 10_000;
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Away,
        Accept,
        Back,
    }
    /// Far past the scene: a lock that never fires, so the owner's store is
    /// on disk for the test to read.
    const NEVER_MS: u64 = 1_000_000_000;
    let scenario = Scenario {
        seed: 7,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: SEND_AT_MS + TEXT_GAP_MS,
                action: ScheduledAction::Send {
                    who: OWNER,
                    to: SENDER,
                    payload_bytes: 64,
                },
            },
            ScheduledEvent {
                at_ms: if lock {
                    MARKS_ACCEPT_AT_MS + AWAY_MS
                } else {
                    NEVER_MS
                },
                action: ScheduledAction::NodeLock { id: OWNER },
            },
        ],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer {
            who: SENDER,
            peer: OWNER,
        }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c.announce.answers_permanent = true;
        if ![SENDER, OWNER].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    let (holder, owner) = (
        run.nodes[SENDER.0 as usize].dest_hash,
        run.nodes[OWNER.0 as usize].dest_hash,
    );
    let owner_cmd = run.nodes[OWNER.0 as usize].cmd_tx.clone();
    owner_cmd
        .send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("AddCardSecret accepted");
    let holder_cmd = run.nodes[SENDER.0 as usize].cmd_tx.clone();
    holder_cmd
        .send(NodeCommand::SetRendezvousSecret {
            peer_hash: owner,
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("the pair's secret accepted");
    tokio::time::sleep(Duration::from_millis(SEND_AT_MS)).await;
    holder_cmd
        .send(NodeCommand::SendVoice {
            send_id: "841".to_owned(),
            recipient_hash: owner,
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            name: "voice.m4a".to_owned(),
            bytes: vec![0x41; 200],
        })
        .await
        .expect("SendVoice accepted");

    let mut steps: std::collections::VecDeque<(u64, Step)> = [
        lock.then_some((MARKS_ACCEPT_AT_MS - AWAY_MS, Step::Away)),
        accept.then_some((MARKS_ACCEPT_AT_MS, Step::Accept)),
        lock.then_some((MARKS_ACCEPT_AT_MS + AWAY_MS + BACK_MS, Step::Back)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut round = MarksRound::default();
    loop {
        let until = steps
            .front()
            .map_or(MARKS_ACCEPT_AT_MS + MARKS_AFTER_ACCEPT_MS, |(at, _)| *at);
        let left = until.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            let Some((_, step)) = steps.pop_front() else {
                break;
            };
            match step {
                Step::Away => run.net.disconnect(SENDER, RELAY),
                Step::Accept => {
                    owner_cmd
                        .send(NodeCommand::AcceptContactRequest { peer_hash: holder })
                        .await
                        .expect("AcceptContactRequest accepted");
                    round.accepted_at = Some(run.net.now_ms());
                }
                Step::Back => run.net.connect(SENDER, RELAY, LinkModel::preset_tcp_lan()),
            }
            continue;
        };
        match ev {
            NodeEvent::ContactRequest { peer } if node == OWNER => round.requests.push(peer),
            NodeEvent::LxmfReceived {
                source_hash,
                timestamp,
                voice: true,
                ..
            } if node == OWNER && source_hash == holder && !round.voice_at_owner => {
                round.voice_at_owner = true;
                // The chat of the open request is on screen: the owner reads
                // the note, plays it and reacts to it.
                for cmd in [
                    NodeCommand::SendReadReceipt {
                        peer_hash: holder,
                        read_to_f64: timestamp,
                    },
                    NodeCommand::SendHeardReceipt {
                        peer_hash: holder,
                        voice_ts_f64: timestamp,
                    },
                    NodeCommand::SendReaction {
                        peer_hash: holder,
                        target_ts_f64: timestamp,
                        emoji: MARKS_EMOJI.to_owned(),
                    },
                ] {
                    owner_cmd.send(cmd).await.expect("owner alive");
                }
            }
            NodeEvent::LxmfReceived { source_hash, .. }
                if node == SENDER && source_hash == owner =>
            {
                round.answered = true;
            }
            NodeEvent::ReadReceiptApplied { count, .. } if node == SENDER && count > 0 => {
                round.reads.push(at_ms);
            }
            NodeEvent::HeardReceiptApplied { count, .. } if node == SENDER && count > 0 => {
                round.heard.push(at_ms);
            }
            NodeEvent::ReactionApplied {
                side: min_store::ReactionSide::Theirs,
                emoji,
                ..
            } if node == SENDER && emoji == MARKS_EMOJI => round.reactions.push(at_ms),
            _ => {}
        }
    }
    round.owed_left = run
        .open_store(OWNER)
        .expect("durable")
        .expect("open")
        .owed_service_ladders(&holder)
        .expect("owed rows")
        .len();
    run.shutdown().await;
    round
}

/// TASK-841 (decision 2026-12-19). The read mark, the "heard" mark
/// and a reaction to a contact whose request is still open wait, as the
/// avatar does (TASK-619): they go once the request is accepted, each once,
/// with nothing more from the user.
#[tokio::test(start_paused = true)]
async fn marks_to_an_open_request_wait_until_it_is_accepted() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let open = marks_round(false, false).await;
    tracing::info!(?open, "TASK-841: the open request");
    assert!(
        open.voice_at_owner && open.answered,
        "execution: the note reached the owner and a path to the holder was there: {open:?}"
    );
    assert_eq!(open.requests.len(), 1, "the request: {open:?}");
    assert_eq!(
        (open.reads.len(), open.heard.len(), open.reactions.len()),
        (0, 0, 0),
        "an open request got the owner's marks (read, heard, reaction): {open:?}"
    );
    assert_eq!(
        open.owed_left, 3,
        "the three marks wait as owed rows: {open:?}"
    );

    // Accepted, and accepted with the phone locked just after: the
    // request mark is read in the clear, so the lock does not hold them.
    for lock in [false, true] {
        let accepted = marks_round(true, lock).await;
        tracing::info!(lock, ?accepted, "TASK-841: the accepted request");
        let at = accepted.accepted_at.expect("the arm accepts");
        assert!(accepted.answered, "execution: {accepted:?}");
        for (kind, times) in [
            ("read", &accepted.reads),
            ("heard", &accepted.heard),
            ("reaction", &accepted.reactions),
        ] {
            assert_eq!(
                times.len(),
                1,
                "{kind}: once after the accept (lock {lock}): {accepted:?}"
            );
            assert!(
                times[0] >= at,
                "{kind} went before the accept: {accepted:?}"
            );
            // Not when the ladder, stepped by the asks for a path while
            // the request was open, next comes due (95 s in this scene).
            assert!(
                times[0] - at <= MARKS_PROMPT_MS,
                "{kind}: late after the accept (lock {lock}): {accepted:?}"
            );
        }
    }
}

/// TASK-841, the storage node leg: what the holder of the via-node scene saw.
#[derive(Debug, Default)]
struct ViaNodeRound {
    /// The owner received the holder's voice note.
    voice_at_owner: bool,
    /// The owner's text reached the holder: the pair was up.
    answered: bool,
    /// Mailbox syncs of the holder that the node answered, by scene time.
    holder_syncs: Vec<u64>,
    reads: Vec<u64>,
    heard: Vec<u64>,
    reactions: Vec<u64>,
    /// TASK-846: the owner's screenshot notices and bug-report requests,
    /// held as the marks are, and its screen policies, which are not.
    screenshots: Vec<u64>,
    diags: Vec<u64>,
    policies: Vec<u64>,
    /// The owner's owed rows that never went to the holder directly and
    /// were handed to the storage node, read at the accept (or at the end,
    /// in the arm that never accepts). TASK-846: a row that went (the screen
    /// policy) may be on the node; one held may not.
    on_node_while_open: usize,
    /// The owner's owed rows that never went to the holder at all, at the
    /// same moment: those held from it.
    never_sent_while_open: usize,
}

/// TASK-846: the owner's bug-report request in the via-node scene.
const VIA_NODE_DIAG_CODE: [u8; min_node::DIAG_PAIR_CODE_LEN] = [0x36; min_node::DIAG_PAIR_CODE_LEN];

/// TASK-841: the holder of the via-node scene loses its way to the owner
/// here, after the owner's answer reached it.
const VIA_NODE_AWAY_AT_MS: u64 = SEND_AT_MS + TEXT_GAP_MS + 10_000;

/// TASK-841: when the owner of the via-node scene accepts: past
/// `owed::NODE_AFTER` (60 s) after its marks were owed, and past two online
/// pulls of the holder's mailbox (`ONLINE_PULL_EVERY`, 5 min).
const VIA_NODE_ACCEPT_AT_MS: u64 = 15 * 60_000;

/// TASK-841: how long the via-node scene runs after the accept: two more
/// online pulls.
const VIA_NODE_AFTER_ACCEPT_MS: u64 = 11 * 60_000;

/// TASK-841. The marks scene with a storage node: the holder (0) reaches the
/// card's owner (2) over a relay (1), and both are clients of a storage node
/// (3) that is no relay, so it carries no packet between them. Once the
/// owner's answer reached the holder, the holder's edge to the relay goes:
/// the owner has no way to the holder but the node. The owner reads, plays
/// and reacts to the holder's voice note while the request is open, and
/// (TASK-846) takes a screenshot of the chat, asks for a bug report and
/// forbids screenshots; with `accept` it accepts at
/// [`VIA_NODE_ACCEPT_AT_MS`].
async fn marks_via_node_round(accept: bool) -> ViaNodeRound {
    const RELAY: NodeId = NodeId(1);
    const OWNER: NodeId = NodeId(2);
    const NODE: NodeId = NodeId(3);
    const NEVER_MS: u64 = 1_000_000_000;
    let scenario = Scenario {
        seed: 7,
        nodes: 4,
        topology: Topology::Graph {
            edges: vec![
                (SENDER, RELAY),
                (RELAY, OWNER),
                (SENDER, NODE),
                (OWNER, NODE),
            ],
        },
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: SEND_AT_MS + TEXT_GAP_MS,
                action: ScheduledAction::Send {
                    who: OWNER,
                    to: SENDER,
                    payload_bytes: 64,
                },
            },
            // Never reached: the owner's store on disk for the test to read.
            ScheduledEvent {
                at_ms: NEVER_MS,
                action: ScheduledAction::NodeLock { id: OWNER },
            },
        ],
        medium: None,
        propagation: Some(min_sim::PropagationRoles::single(NODE, vec![SENDER, OWNER])),
        known_peers: vec![KnownPeer {
            who: SENDER,
            peer: OWNER,
        }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        if id == NODE {
            min_sim::met_by_announce(&mut c);
            c.announce.self_interval_secs = 2;
            c.propagation.file_disk_reserve_bytes = 0;
            return c;
        }
        c.announce.personal = false;
        c.announce.answers_permanent = true;
        if id == RELAY {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn graph");
    let (holder, owner) = (
        run.nodes[SENDER.0 as usize].dest_hash,
        run.nodes[OWNER.0 as usize].dest_hash,
    );
    let owner_cmd = run.nodes[OWNER.0 as usize].cmd_tx.clone();
    owner_cmd
        .send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("AddCardSecret accepted");
    let holder_cmd = run.nodes[SENDER.0 as usize].cmd_tx.clone();
    holder_cmd
        .send(NodeCommand::SetRendezvousSecret {
            peer_hash: owner,
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("the pair's secret accepted");
    tokio::time::sleep(Duration::from_millis(SEND_AT_MS)).await;
    holder_cmd
        .send(NodeCommand::SendVoice {
            send_id: "841-node".to_owned(),
            recipient_hash: owner,
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            name: "voice.m4a".to_owned(),
            bytes: vec![0x41; 200],
        })
        .await
        .expect("SendVoice accepted");

    #[derive(Clone, Copy, Debug)]
    enum Step {
        Away,
        Accept,
    }
    let read_owner_rows = |run: &min_sim::SimRun| {
        let store = run.open_store(OWNER).expect("durable").expect("open");
        let ladders = store.owed_service_ladders(&holder).expect("owed rows");
        let on_node = ladders
            .iter()
            .filter(|(id, l)| {
                !l.sent && store.owed_service_on_node(*id).expect("read") == Some(true)
            })
            .count();
        let never_sent = ladders.iter().filter(|(_, l)| !l.sent).count();
        (on_node, never_sent)
    };
    let mut steps: std::collections::VecDeque<(u64, Step)> = [
        Some((VIA_NODE_AWAY_AT_MS, Step::Away)),
        accept.then_some((VIA_NODE_ACCEPT_AT_MS, Step::Accept)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut round = ViaNodeRound::default();
    loop {
        let until = steps.front().map_or(
            VIA_NODE_ACCEPT_AT_MS + VIA_NODE_AFTER_ACCEPT_MS,
            |(at, _)| *at,
        );
        let left = until.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            let Some((_, step)) = steps.pop_front() else {
                break;
            };
            match step {
                Step::Away => run.net.disconnect(SENDER, RELAY),
                Step::Accept => {
                    (round.on_node_while_open, round.never_sent_while_open) = read_owner_rows(&run);
                    owner_cmd
                        .send(NodeCommand::AcceptContactRequest { peer_hash: holder })
                        .await
                        .expect("AcceptContactRequest accepted");
                }
            }
            continue;
        };
        match ev {
            NodeEvent::LxmfReceived {
                source_hash,
                timestamp,
                voice: true,
                ..
            } if node == OWNER && source_hash == holder && !round.voice_at_owner => {
                round.voice_at_owner = true;
                for cmd in [
                    NodeCommand::SendReadReceipt {
                        peer_hash: holder,
                        read_to_f64: timestamp,
                    },
                    NodeCommand::SendHeardReceipt {
                        peer_hash: holder,
                        voice_ts_f64: timestamp,
                    },
                    NodeCommand::SendReaction {
                        peer_hash: holder,
                        target_ts_f64: timestamp,
                        emoji: MARKS_EMOJI.to_owned(),
                    },
                    NodeCommand::SendScreenshotTaken { peer_hash: holder },
                    NodeCommand::SendDiagPair {
                        peer_hash: holder,
                        code: VIA_NODE_DIAG_CODE,
                    },
                    NodeCommand::SendScreenPolicy {
                        peer_hash: holder,
                        no_screenshot: true,
                        no_forward: false,
                    },
                ] {
                    owner_cmd.send(cmd).await.expect("owner alive");
                }
            }
            NodeEvent::ScreenshotTaken { .. } if node == SENDER => {
                round.screenshots.push(at_ms);
            }
            NodeEvent::DiagPairRequested { code, .. }
                if node == SENDER && code == VIA_NODE_DIAG_CODE =>
            {
                round.diags.push(at_ms);
            }
            NodeEvent::ScreenPolicyReceived { .. } if node == SENDER => {
                round.policies.push(at_ms);
            }
            NodeEvent::LxmfReceived { source_hash, .. }
                if node == SENDER && source_hash == owner =>
            {
                round.answered = true;
            }
            NodeEvent::PropagationSyncState {
                status: min_node::events::PropagationSyncStatus::Offered { .. },
            } if node == SENDER => round.holder_syncs.push(at_ms),
            NodeEvent::ReadReceiptApplied { count, .. } if node == SENDER && count > 0 => {
                round.reads.push(at_ms);
            }
            NodeEvent::HeardReceiptApplied { count, .. } if node == SENDER && count > 0 => {
                round.heard.push(at_ms);
            }
            NodeEvent::ReactionApplied {
                side: min_store::ReactionSide::Theirs,
                emoji,
                ..
            } if node == SENDER && emoji == MARKS_EMOJI => round.reactions.push(at_ms),
            _ => {}
        }
    }
    if !accept {
        (round.on_node_while_open, round.never_sent_while_open) = read_owner_rows(&run);
    }
    run.shutdown().await;
    round
}

/// TASK-841 AC#1, the storage node leg (`owed::hand_off_to_node`): a peer
/// the owner reaches only through its storage node gets no mark while its
/// request is open, though it syncs its mailbox; once accepted, each mark
/// reaches it through the node, once.
#[tokio::test(start_paused = true)]
async fn marks_to_an_open_request_wait_on_the_storage_node_leg() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let open = marks_via_node_round(false).await;
    tracing::info!(?open, "TASK-841: the open request, via the node");
    assert!(
        open.voice_at_owner && open.answered,
        "execution: the note reached the owner, its answer the holder: {open:?}"
    );
    assert!(
        open.holder_syncs
            .iter()
            .filter(|at| **at > VIA_NODE_AWAY_AT_MS)
            .count()
            >= 2,
        "execution: the holder synced its mailbox while away: {open:?}"
    );
    assert_eq!(
        (open.reads.len(), open.heard.len(), open.reactions.len()),
        (0, 0, 0),
        "an open request got the owner's marks through the node: {open:?}"
    );
    // TASK-846: a screenshot notice and a bug-report request are held as
    // well; the screen policy is not, and protects the owner's answer.
    assert_eq!(
        (open.screenshots.len(), open.diags.len()),
        (0, 0),
        "an open request got the owner's screenshot notice or bug-report request: {open:?}"
    );
    // The receiver tells every copy of a policy (a state, applied again),
    // so a repeat counts too: the control is that one arrives at all.
    assert!(
        !open.policies.is_empty(),
        "control: the screen policy reaches an open request: {open:?}"
    );
    assert_eq!(
        (open.on_node_while_open, open.never_sent_while_open),
        (0, 5),
        "the held rows went to the node, or are not held: {open:?}"
    );

    let accepted = marks_via_node_round(true).await;
    tracing::info!(?accepted, "TASK-841: the accepted request, via the node");
    assert_eq!(
        (accepted.on_node_while_open, accepted.never_sent_while_open),
        (0, 5),
        "held until the accept: {accepted:?}"
    );
    assert!(!accepted.policies.is_empty(), "control: {accepted:?}");
    for (kind, times) in [
        ("read", &accepted.reads),
        ("heard", &accepted.heard),
        ("reaction", &accepted.reactions),
        ("screenshot", &accepted.screenshots),
        ("bug-report request", &accepted.diags),
    ] {
        assert_eq!(
            times.len(),
            1,
            "{kind}: once after the accept: {accepted:?}"
        );
        assert!(
            times[0] >= VIA_NODE_ACCEPT_AT_MS,
            "{kind} went before the accept: {accepted:?}"
        );
    }
}

/// Whether the first holder of the card scene was sought on an address
/// derived from the card's secret: what the owner's answer names while the
/// pair lives on that secret.
fn holder_sought_on_the_cards_secret(wire: &Wire) -> bool {
    let holder = wire.ends[0].0;
    let start = min_sim::SIM_WALL_EPOCH_MS / 1000;
    // The scene is minutes long; the hour before and after covers every
    // period a node of it may name.
    [start - 3600, start, start + 3600].iter().any(|at| {
        let addr = min_node::rendezvous::pair_address(&SECRET, &holder, *at);
        wire.frames.iter().any(|(_, frame)| contains(frame, &addr))
    })
}

/// TASK-595. A card's secret is known to everyone who saw the card, and a
/// pair living on it can be followed by them. On its first Link the pair
/// moves to a secret derived from the Link's key: the owner's answer finds
/// the holder on an address the card does not give, and the second holder
/// of the card is still told the card was taken.
#[tokio::test(start_paused = true)]
async fn a_pair_born_of_a_card_moves_to_its_own_secret() {
    let (round, wire) = card_round(true, true, false, false).await;
    assert_eq!(round.from_first, 1, "the first holder's text: {round:?}");
    assert!(
        round.answered,
        "the owner's answer on the pair's own secret: {round:?}"
    );
    assert!(
        !holder_sought_on_the_cards_secret(&wire),
        "the owner sought the holder on the card's secret"
    );
    assert_eq!(round.from_second, 0, "the second holder got in: {round:?}");
    assert_eq!(
        round.told,
        (0, 1),
        "who heard the card was taken: {round:?}"
    );
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    // Control: a pair that does not move is sought on the card's secret,
    // and the instrument sees it.
    let (stays, wire) = card_round(true, false, false, false).await;
    assert!(stays.answered, "scene: {stays:?}");
    assert!(
        holder_sought_on_the_cards_secret(&wire),
        "the instrument does not see a pair's address on the air"
    );
}

/// TASK-595. Two who exchanged cards (an NFC tap, each scanning the other's
/// QR), one relay between them. Each holds the other's card as the pair's
/// secret and its own card unused, as the two imports leave them. Both write
/// at the same moment, twice. With `from_card` each knows the other's secret
/// came from a card, as the import tells it, and each offers the pair a
/// secret of its own on the Link it raised. Returns the texts each end
/// received.
async fn mutual_round(from_card: bool) -> ((u32, u32), Wire) {
    const PEER: NodeId = NodeId(2);
    const OWN: [[u8; 32]; 2] = [[0x1A; 32], [0x2B; 32]];
    /// Long enough for the Links of the first exchange to be gone: the
    /// second exchange has to find the contact again.
    const AGAIN_MS: u64 = 20 * 60_000;
    let send = |at_ms, who, to| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed: 7,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            send(SEND_AT_MS, SENDER, PEER),
            send(SEND_AT_MS, PEER, SENDER),
            send(SEND_AT_MS + AGAIN_MS, SENDER, PEER),
            send(SEND_AT_MS + AGAIN_MS, PEER, SENDER),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: PEER,
            },
            KnownPeer {
                who: PEER,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if ![SENDER, PEER].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    run.net.tap_wire();
    let ends = [SENDER, PEER].map(|id| {
        let node = &run.nodes[id.0 as usize];
        (node.dest_hash, node.identity_pub.clone())
    });
    for (me, other, own, taken) in [
        (SENDER, PEER, OWN[0], OWN[1]),
        (PEER, SENDER, OWN[1], OWN[0]),
    ] {
        let peer_hash = run.nodes[other.0 as usize].dest_hash;
        let cmd = &run.nodes[me.0 as usize].cmd_tx;
        cmd.send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(own),
        })
        .await
        .expect("AddCardSecret accepted");
        let secret = SecretBytes::from(taken);
        cmd.send(if from_card {
            NodeCommand::SetRendezvousSecretFromCard { peer_hash, secret }
        } else {
            NodeCommand::SetRendezvousSecret { peer_hash, secret }
        })
        .await
        .expect("the pair's secret accepted");
    }

    let mut got = (0, 0);
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if !matches!(ev, NodeEvent::LxmfReceived { .. }) {
                continue;
            }
            if node == SENDER {
                got.0 += 1;
            } else if node == PEER {
                got.1 += 1;
            }
        }
    };
    let _ = tokio::time::timeout(WINDOW + Duration::from_millis(AGAIN_MS), watch).await;
    let frames = run.net.tapped_wire();
    run.shutdown().await;
    (
        got,
        Wire {
            frames,
            ends,
            all: Vec::new(),
        },
    )
}

/// TASK-595. Two who exchanged cards reach each other in both directions,
/// now and after their first Links are gone, with neither permanent identity
/// on the air. The scene does not force both first Links to be proved before
/// either side dials again — that order is replayed step by step in
/// `min_node::rendezvous::tests::exchanged_cards_survive_a_dial_from_each_side_at_once`.
#[tokio::test(start_paused = true)]
async fn exchanged_cards_survive_both_writing_at_once() {
    let (got, wire) = mutual_round(false).await;
    assert_eq!(got, (2, 2), "texts received by each end");
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );
}

/// TASK-595. The same two, each knowing the other's secret came from a card:
/// each raises a Link at the same moment and offers the pair a secret of its
/// own on it. Whatever order the offers land in, the two must end on one
/// secret: the second exchange, after the first Links are gone, finds each
/// end from the other.
#[tokio::test(start_paused = true)]
async fn exchanged_cards_survive_offers_from_both_ends() {
    let (got, wire) = mutual_round(true).await;
    assert_eq!(got, (2, 2), "texts received by each end");
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );
}

/// Who writes once a restored end is back.
#[derive(Clone, Copy, Debug, PartialEq)]
enum AfterRestore {
    /// The restored end writes, then the other answers.
    RestoredFirst,
    /// The other end writes, then the restored one.
    OtherFirst,
    /// The other end writes and the restored one stays silent.
    OtherOnly,
}

/// TASK-595. A holder of a card, a relay, the card's owner. The two exchange
/// a text each way and the pair moves to a secret of its own. Then the holder
/// is put back on the card's secret, as a restore from a backup taken before
/// its first Link leaves it, and the Links of the first exchange are let
/// die. All that `times` times over, always from the same backup. Returns
/// the texts the holder and the owner received after each restore.
///
/// The simulator restores the pair's secret only: a real restore also drops
/// the 1:1 session (TASK-409), which this scene keeps.
async fn restored_round(after: AfterRestore, times: u64) -> Vec<(u32, u32)> {
    const OWNER: NodeId = NodeId(2);
    /// Long enough for the Links of the first exchange to be gone.
    const AGAIN_MS: u64 = 20 * 60_000;
    const RESTORE_AT_MS: u64 = SEND_AT_MS + 2 * TEXT_GAP_MS;
    let send = |at_ms, who, to| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let round = |n: u64| {
        let again = SEND_AT_MS + (n + 1) * AGAIN_MS;
        // The holder is away while it is restored: a restore is a new
        // process, and no Link of the exchange before outlives the absence.
        let mut events = vec![
            ScheduledEvent {
                at_ms: RESTORE_AT_MS + n * AGAIN_MS,
                action: ScheduledAction::NodeOffline { id: SENDER },
            },
            ScheduledEvent {
                at_ms: again - TEXT_GAP_MS,
                action: ScheduledAction::NodeOnline { id: SENDER },
            },
        ];
        events.extend(match after {
            AfterRestore::RestoredFirst => vec![
                send(again, SENDER, OWNER),
                send(again + TEXT_GAP_MS, OWNER, SENDER),
            ],
            AfterRestore::OtherFirst => vec![
                send(again, OWNER, SENDER),
                send(again + TEXT_GAP_MS, SENDER, OWNER),
            ],
            AfterRestore::OtherOnly => vec![send(again, OWNER, SENDER)],
        });
        events
    };
    let scenario = Scenario {
        seed: 7,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: [
            send(SEND_AT_MS, SENDER, OWNER),
            send(SEND_AT_MS + TEXT_GAP_MS, OWNER, SENDER),
        ]
        .into_iter()
        .chain((0..times).flat_map(round))
        .collect(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer {
            who: SENDER,
            peer: OWNER,
        }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if ![SENDER, OWNER].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    let owner_addr = run.nodes[OWNER.0 as usize].dest_hash;
    run.nodes[OWNER.0 as usize]
        .cmd_tx
        .send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("AddCardSecret accepted");
    let from_card = || NodeCommand::SetRendezvousSecretFromCard {
        peer_hash: owner_addr,
        secret: SecretBytes::from(SECRET),
    };
    let holder = run.nodes[SENDER.0 as usize].cmd_tx.clone();
    holder
        .send(from_card())
        .await
        .expect("the pair's secret accepted");

    let restore = async {
        tokio::time::sleep(Duration::from_millis(RESTORE_AT_MS)).await;
        for _ in 0..times {
            holder.send(from_card()).await.expect("restore accepted");
            tokio::time::sleep(Duration::from_millis(AGAIN_MS)).await;
        }
    };
    let mut got = vec![(0, 0); 1 + usize::try_from(times).expect("a few")];
    let started = tokio::time::Instant::now();
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if !matches!(ev, NodeEvent::LxmfReceived { .. }) {
                continue;
            }
            let past = started
                .elapsed()
                .checked_sub(Duration::from_millis(RESTORE_AT_MS));
            let restores = past.map_or(0, |t| 1 + t.as_secs() / (AGAIN_MS / 1_000));
            let count = &mut got[usize::try_from(restores.min(times)).expect("a few")];
            if node == SENDER {
                count.0 += 1;
            } else if node == OWNER {
                count.1 += 1;
            }
        }
    };
    // The other end tries the pair's own secret first, twice over (a
    // restore request, then a plain one), before it turns to the card's.
    let window = 4 * WINDOW + Duration::from_millis(times * AGAIN_MS + TEXT_GAP_MS);
    let _ = tokio::join!(restore, tokio::time::timeout(window, watch));
    run.shutdown().await;
    assert_eq!(
        got.remove(0),
        (1, 1),
        "scene: the first exchange, {after:?}"
    );
    got
}

/// TASK-595. An end restored from a backup taken before the pair moved off
/// its card's secret holds that secret alone. The other end hears it for
/// `REPLACED_SECRET_GRACE_MS`, so the restored end reaches it; and the other
/// end, getting no answer to a Link on the pair's own secret, asks on the
/// card's again, so it reaches a restored end that never writes.
#[tokio::test(start_paused = true)]
async fn a_restored_end_finds_its_contact_again() {
    for (after, texts) in [
        (AfterRestore::RestoredFirst, (1, 1)),
        (AfterRestore::OtherFirst, (1, 1)),
        (AfterRestore::OtherOnly, (1, 0)),
    ] {
        let got = restored_round(after, 1).await;
        assert_eq!(
            got,
            vec![texts],
            "texts the holder and the owner received after the restore, {after:?}"
        );
    }
}

/// TASK-918. The same backup restored three times: each time the pair moves
/// to a new secret, and the one in the backup must stay among those the
/// other end keeps hearing. Not with a restored end that stays silent: the
/// other asks on an earlier secret only after a Link nobody answered, not
/// after a path request nobody answered (TASK-919).
#[tokio::test(start_paused = true)]
async fn a_copy_restored_twice_finds_its_contact_both_times() {
    for (after, texts) in [
        (AfterRestore::RestoredFirst, (1, 1)),
        (AfterRestore::OtherFirst, (1, 1)),
    ] {
        let got = restored_round(after, 3).await;
        println!("TASK-918 {after:?}: {got:?}");
        assert_eq!(
            got,
            vec![texts; 3],
            "texts the holder and the owner received after each restore, {after:?}"
        );
    }
}

/// What [`late_short_upgrade_word`] does with the frames it picks.
static LOSE_THE_ANSWER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How many short upgrade words each Link carried from the watched node.
static BARE_WORDS: std::sync::Mutex<Vec<(String, u32)>> = std::sync::Mutex::new(Vec::new());

/// A frame carrying a short word of the Link upgrade — a header with little
/// or nothing after it — past the second such word of its Link. A responder
/// on a clean line sends four: the answer to the announce, M4, the answer to
/// a pair-secret offer and its clock (TASK-871); the third looks like M4 on
/// the air, so it is told by its place, and the clock is lost with it. Counts every word in [`BARE_WORDS`]; `true`, losing
/// the frame, only under [`LOSE_THE_ANSWER`].
fn late_short_upgrade_word(wire: &[u8]) -> bool {
    /// A sealed header with a few bytes is far below this; M1–M3 far above.
    const BARE_WORD_MAX: usize = 64;
    /// The announce's answer and M4.
    const BEFORE_THE_ANSWER: u32 = 2;
    let Ok(packet) = min_packet::DataPacket::from_bytes(wire) else {
        return false;
    };
    if packet.context != min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE
        || packet.encrypted_token.len() > BARE_WORD_MAX
    {
        return false;
    }
    let link = format!("{:?}", packet.target);
    let mut words = BARE_WORDS.lock().expect("counter");
    let nth = match words.iter_mut().find(|(seen, _)| *seen == link) {
        Some((_, count)) => {
            *count += 1;
            *count
        }
        None => {
            words.push((link, 1));
            1
        }
    };
    nth > BEFORE_THE_ANSWER && LOSE_THE_ANSWER.load(std::sync::atomic::Ordering::SeqCst)
}

/// TASK-595. A holder of a card, a relay, the card's owner; four texts, one
/// way then the other, twice, each after the Links before it are gone. With
/// `lose_answer` every answer of the owner to a pair-secret offer is lost.
/// Returns the texts the holder and the owner received and how many short
/// upgrade words the owner sent on each of its Links.
async fn lost_answer_round(lose_answer: bool) -> ((u32, u32), Vec<u32>) {
    const OWNER: NodeId = NodeId(2);
    /// Long enough for the Links of the text before to be gone.
    const AGAIN_MS: u64 = 20 * 60_000;
    let send = |nth: u64, who, to| ScheduledEvent {
        at_ms: SEND_AT_MS + nth * AGAIN_MS,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed: 7,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        // The holder is away between the texts: no Link outlives the
        // absence, and every text has to find its contact anew.
        schedule: [
            send(0, SENDER, OWNER),
            send(1, OWNER, SENDER),
            send(2, SENDER, OWNER),
            send(3, OWNER, SENDER),
        ]
        .into_iter()
        .chain((0..3).flat_map(|nth| {
            let after = SEND_AT_MS + nth * AGAIN_MS;
            [
                ScheduledEvent {
                    at_ms: after + 2 * TEXT_GAP_MS,
                    action: ScheduledAction::NodeOffline { id: SENDER },
                },
                ScheduledEvent {
                    at_ms: after + AGAIN_MS - TEXT_GAP_MS,
                    action: ScheduledAction::NodeOnline { id: SENDER },
                },
            ]
        }))
        .collect(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer {
            who: SENDER,
            peer: OWNER,
        }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if ![SENDER, OWNER].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    BARE_WORDS.lock().expect("counter").clear();
    LOSE_THE_ANSWER.store(lose_answer, std::sync::atomic::Ordering::SeqCst);
    run.net
        .drop_pkts_from_matching(OWNER, late_short_upgrade_word);
    let owner_addr = run.nodes[OWNER.0 as usize].dest_hash;
    run.nodes[OWNER.0 as usize]
        .cmd_tx
        .send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("AddCardSecret accepted");
    run.nodes[SENDER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetRendezvousSecretFromCard {
            peer_hash: owner_addr,
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("the pair's secret accepted");

    let mut got = (0, 0);
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if !matches!(ev, NodeEvent::LxmfReceived { .. }) {
                continue;
            }
            if node == SENDER {
                got.0 += 1;
            } else if node == OWNER {
                got.1 += 1;
            }
        }
    };
    let window = 4 * WINDOW + Duration::from_millis(3 * AGAIN_MS);
    let _ = tokio::time::timeout(window, watch).await;
    run.shutdown().await;
    LOSE_THE_ANSWER.store(false, std::sync::atomic::Ordering::SeqCst);
    let words = BARE_WORDS
        .lock()
        .expect("counter")
        .iter()
        .map(|(_, count)| *count)
        .collect();
    (got, words)
}

/// TASK-595. The owner's answer to the holder's offer of a pair secret is
/// lost, every time. The owner has moved, the holder has not: it still
/// listens on what it offered, so the owner finds it there, and the holder
/// moves when the owner is proved on that address.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_to_the_offer_does_not_part_the_pair() {
    // Control: on a clean line the owner's first Link carries four short
    // words, the answer to the offer third and the owner's clock after it —
    // from the third on the scene loses them.
    let (clean, words) = lost_answer_round(false).await;
    assert_eq!(clean, (2, 2), "scene: texts on a clean line");
    assert_eq!(
        words.first(),
        Some(&4),
        "scene: the short words of the owner's first Link: {words:?}"
    );

    let (got, words) = lost_answer_round(true).await;
    assert!(
        words.first().is_some_and(|count| *count >= 3),
        "the answer was never sent, nothing was lost: {words:?}"
    );
    assert_eq!(got, (2, 2), "texts received by the holder and the owner");
}

/// What one run of the public card scene saw.
#[derive(Debug, Default)]
struct PublicRound {
    /// Texts the owner received from the first holder and from the second.
    received: (u32, u32),
    /// The first holder received the owner's answer.
    answered: bool,
    /// Times a holder heard that the card was used by somebody else.
    told: u32,
    /// Pair Links the owner closed because they proved somebody else.
    refused: u64,
}

/// TASK-595 AC#2. The line of [`card_round`], the card public: every holder
/// may use it. The first holder writes and the owner answers; with `revoke`
/// the owner then revokes the card. The second holder writes after that, and
/// the first holder once more.
async fn public_round(revoke: bool) -> PublicRound {
    const OWNER: NodeId = NodeId(2);
    const SECOND: NodeId = NodeId(4);
    let send = |at_ms, who, to| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let revoke_at_ms = SEND_AT_MS + 2 * TEXT_GAP_MS;
    let scenario = Scenario {
        seed: 7,
        nodes: 5,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            send(SEND_AT_MS, SENDER, OWNER),
            send(SEND_AT_MS + TEXT_GAP_MS, OWNER, SENDER),
            send(revoke_at_ms + TEXT_GAP_MS, SECOND, OWNER),
            send(revoke_at_ms + 2 * TEXT_GAP_MS, SENDER, OWNER),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: OWNER,
            },
            KnownPeer {
                who: SECOND,
                peer: OWNER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if ![SENDER, OWNER, SECOND].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (first_addr, owner_addr, second_addr) = (address(SENDER), address(OWNER), address(SECOND));
    run.nodes[OWNER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetPublicCardSecret {
            secret: SecretBytes::from(SECRET),
        })
        .await
        .expect("SetPublicCardSecret accepted");
    for holder in [SENDER, SECOND] {
        run.nodes[holder.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecretFromCard {
                peer_hash: owner_addr,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("the pair's secret accepted");
    }

    let mut round = PublicRound::default();
    let phases = [
        Duration::from_millis(revoke_at_ms),
        WINDOW + Duration::from_millis(2 * TEXT_GAP_MS),
    ];
    for (phase, window) in phases.into_iter().enumerate() {
        if phase == 1 && revoke {
            run.nodes[OWNER.0 as usize]
                .cmd_tx
                .send(NodeCommand::RevokeCardSecret {
                    secret: SecretBytes::from(SECRET),
                })
                .await
                .expect("RevokeCardSecret accepted");
        }
        let watch = async {
            while let Some((node, _, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::ContactCardTaken { .. } => round.told += 1,
                    NodeEvent::LxmfReceived { source_hash, .. } => {
                        if node == OWNER && source_hash == first_addr {
                            round.received.0 += 1;
                        } else if node == OWNER && source_hash == second_addr {
                            round.received.1 += 1;
                        } else if node == SENDER && source_hash == owner_addr {
                            round.answered = true;
                        }
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(window, watch).await;
    }
    round.refused = run.nodes[OWNER.0 as usize]
        .metrics
        .snapshot()
        .link_pq_pair_peer_mismatch;
    run.shutdown().await;
    round
}

/// TASK-595 AC#2. A public card lets every holder in, and a pair born on it
/// outlives it. Once the owner revokes the card, a holder that comes later
/// finds nobody: no delivery, no refusal, no word that the card was taken —
/// the owner's node is silent on the card's addresses.
#[tokio::test(start_paused = true)]
async fn revoked_public_card_finds_nobody() {
    // Control: the card not revoked, both holders get in.
    let open = public_round(false).await;
    assert_eq!(open.received, (2, 1), "a public card admits all: {open:?}");
    assert!(open.answered, "the owner's answer: {open:?}");
    assert_eq!(
        (open.told, open.refused),
        (0, 0),
        "nobody is refused: {open:?}"
    );

    let revoked = public_round(true).await;
    assert_eq!(
        revoked.received,
        (2, 0),
        "the first holder's pair lives, the late holder finds nobody: {revoked:?}"
    );
    assert!(revoked.answered, "the owner's answer: {revoked:?}");
    assert_eq!(
        (revoked.told, revoked.refused),
        (0, 0),
        "a revoked card answers nothing: {revoked:?}"
    );
}

/// How long the target of [`delay_after_return`] stays away: long enough for
/// the sender's queue to climb its backoff ladder (30 s → … → 1 h) to a rung
/// of minutes.
const AWAY_UNTIL_MS: u64 = 600_000;

/// A text sent while the target is off the air; the target returns at
/// [`AWAY_UNTIL_MS`]. How long after that the text arrives — `None` if it
/// has not within two hours.
async fn delay_after_return(nodes: u32) -> Option<Duration> {
    delay_after_return_at(nodes, AWAY_UNTIL_MS).await
}

/// [`delay_after_return`] with the target back at `away_until_ms`; the text
/// is watched for two hours past that.
async fn delay_after_return_at(nodes: u32, away_until_ms: u64) -> Option<Duration> {
    let target = NodeId(nodes - 1);
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: 1_000,
                action: ScheduledAction::NodeOffline { id: target },
            },
            ScheduledEvent {
                at_ms: SEND_AT_MS,
                action: ScheduledAction::Send {
                    who: SENDER,
                    to: target,
                    payload_bytes: 64,
                },
            },
            ScheduledEvent {
                at_ms: away_until_ms,
                action: ScheduledAction::NodeOnline { id: target },
            },
        ],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: target,
            },
            KnownPeer {
                who: target,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if id != SENDER && id != target {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn line");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    for (who, peer_hash) in [(SENDER, address(target)), (target, address(SENDER))] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let end_ms = away_until_ms + 7_200_000;
    let mut arrived_ms = None;
    while run.net.now_ms() < end_ms && arrived_ms.is_none() {
        let next = tokio::time::timeout(Duration::from_secs(1), run.next_event()).await;
        if let Ok(Some((node, _, NodeEvent::LxmfReceived { .. }))) = next {
            if node == target {
                arrived_ms = Some(run.net.now_ms());
            }
        }
    }
    run.shutdown().await;
    arrived_ms.map(|at| Duration::from_millis(at.saturating_sub(away_until_ms)))
}

/// TASK-610. The contact comes back as a direct neighbour after ten minutes
/// away: the text that waited leaves on that event, not on the next rung of
/// the queue's backoff (measured before: 390 s after the return).
#[tokio::test(start_paused = true)]
async fn a_waiting_text_leaves_when_the_contact_becomes_a_neighbour() {
    let delay = delay_after_return(2).await;
    assert!(
        delay.is_some_and(|d| d <= Duration::from_secs(30)),
        "a new neighbour did not start the seek: {delay:?}"
    );
}

/// TASK-610. The contact comes back behind one relay and behind two: the
/// sender sees no new neighbour, so the relay next to the contact retells
/// the request it remembers (measured before: 380 s after the return).
#[tokio::test(start_paused = true)]
async fn a_waiting_text_leaves_when_the_contact_returns_behind_relays() {
    for nodes in [3, 4] {
        let delay = delay_after_return(nodes).await;
        assert!(
            delay.is_some_and(|d| d <= Duration::from_secs(30)),
            "{nodes} nodes: the relay did not retell the request: {delay:?}"
        );
    }
}

/// TASK-614. The contact comes back behind a relay after an absence longer
/// than the relay remembers a request (10 minutes): the sender keeps its
/// request alive there, so the text does not wait for the rest of a backoff
/// rung (measured before: 160 s after 30 minutes away, 2090 s after 90).
#[tokio::test(start_paused = true)]
async fn a_waiting_text_leaves_after_a_long_absence() {
    for away_s in [1_800u64, 5_400] {
        let delay = delay_after_return_at(3, away_s * 1_000).await;
        assert!(
            delay.is_some_and(|d| d <= Duration::from_secs(5)),
            "away {away_s} s: the request did not outlive the relay's memory: {delay:?}"
        );
    }
}

/// TASK-614, a measurement, not a check: how long a waiting text takes once
/// the contact is back behind one relay, by how long the contact was away.
/// Past the relay's memory of the request the delay is what is left of the
/// sender's current backoff rung, so it depends on where the return falls.
/// Run: `cargo nextest run -p min-sim --test rendezvous_sim --run-ignored
/// ignored-only --no-capture measure_delay_after_a_long_absence`.
#[tokio::test(start_paused = true)]
#[ignore = "measurement for TASK-614, prints instead of asserting"]
#[allow(clippy::print_stderr)]
async fn measure_delay_after_a_long_absence() {
    for away_s in [960u64, 1_800, 1_950, 2_400, 3_900, 5_400, 7_200] {
        let delay = delay_after_return_at(3, away_s * 1_000).await;
        eprintln!("MEASURE away_s={away_s} delay={delay:?}");
    }
}

/// When the listener of [`second_text_after_a_move`] changes sides.
const MOVE_AT_MS: u64 = 60_000;
/// When the second text of [`second_text_after_a_move`] is sent.
const SEND_AFTER_MOVE_MS: u64 = 120_000;

/// TASK-615. The sender has one relay, and behind it two more; the listener
/// sits behind the first of those, takes one text there, then moves behind
/// the second. The sender's relay keeps the way it learned. A second text is
/// sent a minute later. How long it takes — `None` if it has not come within
/// two hours, or if the first one never did.
async fn second_text_after_a_move() -> Option<Duration> {
    const ENTRY_RELAY: NodeId = NodeId(1);
    const FIRST_RELAY: NodeId = NodeId(2);
    const SECOND_RELAY: NodeId = NodeId(3);
    const LISTENER: NodeId = NodeId(4);
    let send = |at_ms| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who: SENDER,
            to: LISTENER,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed: 7,
        nodes: 5,
        topology: Topology::Graph {
            edges: vec![
                (SENDER, ENTRY_RELAY),
                (ENTRY_RELAY, FIRST_RELAY),
                (ENTRY_RELAY, SECOND_RELAY),
                (FIRST_RELAY, LISTENER),
            ],
        },
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            send(SEND_AT_MS),
            ScheduledEvent {
                at_ms: MOVE_AT_MS,
                action: ScheduledAction::LinkDown {
                    a: FIRST_RELAY,
                    b: LISTENER,
                },
            },
            ScheduledEvent {
                at_ms: MOVE_AT_MS + 1_000,
                action: ScheduledAction::LinkUp {
                    a: SECOND_RELAY,
                    b: LISTENER,
                    link: LinkModel::preset_tcp_lan(),
                },
            },
            send(SEND_AFTER_MOVE_MS),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: LISTENER,
            },
            KnownPeer {
                who: LISTENER,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if id != SENDER && id != LISTENER {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn graph");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    for (who, peer_hash) in [(SENDER, address(LISTENER)), (LISTENER, address(SENDER))] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let end_ms = SEND_AFTER_MOVE_MS + 7_200_000;
    let mut arrivals = Vec::new();
    while run.net.now_ms() < end_ms && arrivals.len() < 2 {
        let next = tokio::time::timeout(Duration::from_secs(1), run.next_event()).await;
        if let Ok(Some((node, _, NodeEvent::LxmfReceived { .. }))) = next {
            if node == LISTENER {
                arrivals.push(run.net.now_ms());
            }
        }
    }
    run.shutdown().await;
    (arrivals.first().is_some_and(|at| *at < MOVE_AT_MS))
        .then(|| arrivals.get(1).copied())
        .flatten()
        .map(|at| Duration::from_millis(at.saturating_sub(SEND_AFTER_MOVE_MS)))
}

/// TASK-615. A relay that once learned the way to a pair's address must not
/// keep the sender from finding the listener where it is now. The relay does
/// answer the path request from its table and does not pass it on; the text
/// arrives because a Link request is flooded, not sent along that path. It
/// waits one rung of the queue (30 s): the first attempt goes into the Link
/// that died with the move.
#[tokio::test(start_paused = true)]
async fn a_moved_listener_is_found_despite_a_stale_path() {
    let delay = second_text_after_a_move().await;
    assert!(
        delay.is_some_and(|d| d <= Duration::from_secs(60)),
        "the text sent after the move: {delay:?}"
    );
}

/// TASK-592. Resolving a contact the pair has a secret with puts nothing of
/// either end on the air: no announce of the sender's own address, no path
/// request for the target's permanent one. The control is the pair without
/// a secret, where the resolve does both.
#[tokio::test(start_paused = true)]
async fn resolving_a_contact_with_a_secret_names_nobody() {
    let (round, wire) = round_tapped(2, Arm::Both, 0, Extra::Resolve).await;
    assert_eq!(round.announces, 0, "{round:?}");
    let found = leaks(&wire);
    assert!(
        found.is_empty(),
        "permanent identity on the air: {found:#?}"
    );

    let (control, wire) = round_tapped(2, Arm::Neither, 0, Extra::Resolve).await;
    assert!(control.announces > 0, "control: {control:?}");
    let seen = leaks(&wire);
    assert!(
        seen.keys().any(|(_, leak)| *leak == Leak::Address),
        "the instrument is blind to the resolve: {seen:#?}"
    );
}

/// The fields of `frame` a watcher can tell one pair by: addresses,
/// announced keys and signatures, Link ids, restore markers. A relay's
/// `transport_id` is left out: it names the relay, not the pair (its own
/// task, TASK-625). Every value is 16 bytes or more, so a match between two
/// frames is no chance.
fn pair_fields(frame: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    if let Ok(a) = min_packet::AnnouncePacket::from_bytes(frame) {
        out.push(a.destination_hash.to_vec());
        out.push(a.public_key.to_vec());
        out.push(a.random_hash.to_vec());
        out.push(a.signature.to_vec());
    }
    if let Ok(p) = min_packet::PathRequest::from_bytes(frame) {
        out.push(p.target_hash.to_vec());
        out.push(p.tag.to_vec());
    }
    if let Ok(lr) = min_packet::LinkRequest::from_bytes(frame) {
        out.push(lr.destination_hash.to_vec());
        if let Some(m) = &lr.restore_marker {
            out.push(m.salt.to_vec());
            out.push(m.blinded.to_vec());
        }
    }
    if let Ok(lp) = min_packet::LinkProof::from_bytes(frame) {
        out.push(lp.link_id.to_vec());
        out.push(lp.signature.to_vec());
    }
    if let Ok(d) = min_packet::DataPacket::from_bytes(frame) {
        match d.target {
            min_packet::DataTarget::Single(dest) => out.push(dest.to_vec()),
            min_packet::DataTarget::Link(id) => out.push(id.to_vec()),
        }
    }
    out.retain(|field| field.len() >= 16);
    out
}

/// TASK-600 AC#1 (TASK-591 AC#4). One pair writes in one period and again
/// in the next, through a relay, no personal announce. Nothing the pair put
/// on the air in the first period is on the air in the second: not its
/// rendezvous address, not the key that answers on it, not a Link. Control:
/// the instrument finds the first period's address among the first frames.
#[tokio::test(start_paused = true)]
async fn rendezvous_periods_share_no_wire_field() {
    const PERIOD_MS: u64 = min_node::rendezvous::RENDEZVOUS_PERIOD_SECS * 1000;
    let nodes = 3;
    let target = NodeId(nodes - 1);
    let second_at = SEND_AT_MS + PERIOD_MS;
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: [SEND_AT_MS, second_at]
            .into_iter()
            .map(|at_ms| ScheduledEvent {
                at_ms,
                action: ScheduledAction::Send {
                    who: SENDER,
                    to: target,
                    payload_bytes: 64,
                },
            })
            .collect(),
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: target,
            },
            KnownPeer {
                who: target,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        // TASK-592: the arms without a secret are the controls, answered on the
        // permanent address as before the default went off.
        c.announce.answers_permanent = true;
        if id != SENDER && id != target {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn line");
    run.net.tap_wire();
    let start = tokio::time::Instant::now();
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (sender_addr, target_addr) = (address(SENDER), address(target));
    for (who, peer_hash) in [(SENDER, target_addr), (target, sender_addr)] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let mut arrived = 0u32;
    let first = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == target && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                arrived += 1;
                break;
            }
        }
    };
    let _ = tokio::time::timeout(WINDOW, first).await;
    assert_eq!(arrived, 1, "the first period's text arrives");
    // The first period's chatter settles; the hour until the second text
    // passes with whatever the nodes keep up between.
    let idle = async { while run.next_event().await.is_some() {} };
    let _ = tokio::time::timeout(CHATTER_WINDOW, idle).await;
    let first_frames = run.net.tapped_wire();
    let idle = async { while run.next_event().await.is_some() {} };
    let until = start + Duration::from_millis(second_at - 1_000);
    let _ = tokio::time::timeout_at(until, idle).await;
    let before_second = run.net.tapped_wire().len();
    let second = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == target && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                arrived += 1;
                break;
            }
        }
    };
    let _ = tokio::time::timeout(WINDOW, second).await;
    let all = run.net.tapped_wire();
    run.shutdown().await;
    assert_eq!(arrived, 2, "the next period's text arrives");
    let second_frames = &all[before_second..];

    let at = min_sim::SIM_WALL_EPOCH_MS / 1000 + SEND_AT_MS / 1000;
    let first_addr = min_node::rendezvous::pair_address(&SECRET, &target_addr, at);
    let next_addr =
        min_node::rendezvous::pair_address(&SECRET, &target_addr, at + PERIOD_MS / 1000);
    assert!(
        first_frames.iter().any(|(_, f)| contains(f, &first_addr)),
        "control: the instrument sees the first period's address"
    );
    assert!(
        second_frames.iter().any(|(_, f)| contains(f, &next_addr)),
        "control: the second text is sought on the next period's address"
    );
    let fields: std::collections::BTreeSet<Vec<u8>> = first_frames
        .iter()
        .flat_map(|(_, f)| pair_fields(f))
        .collect();
    assert!(
        !fields.is_empty(),
        "control: the first period's frames parse"
    );
    let shared: Vec<(String, String)> = second_frames
        .iter()
        .flat_map(|(ctx, frame)| {
            fields
                .iter()
                .filter(|field| contains(frame, field))
                .map(move |field| (format!("{ctx:?}"), hex::encode(field)))
        })
        .collect();
    assert!(
        shared.is_empty(),
        "fields of the first period on the air in the next: {shared:?} \
         ({} fields, {} frames after)",
        fields.len(),
        second_frames.len()
    );
}

/// TASK-625 AC#2 (plan §0.1 П9): a relayed frame names no relay. A
/// relay wrote its identity hash into every frame it passed on (HEADER_2
/// `transport_id`), one constant value per relaying phone that anyone in
/// range could follow. Line of four, two relays, the text over them: no
/// frame of the run carries the identity hash of any node. Live controls:
/// the text arrives, and frames were relayed (the scan saw HEADER_2 ones).
#[tokio::test(start_paused = true)]
async fn relayed_frames_carry_no_relay_identity() {
    let (round, wire) = round_tapped(4, Arm::Both, 1, Extra::None).await;
    assert!(round.received, "control: the text arrives: {round:?}");
    let hashes: Vec<[u8; ADDRESS_LEN]> = wire
        .all
        .iter()
        .map(|pub_bytes| {
            min_identity::PublicIdentity::from_hybrid_bytes(pub_bytes)
                .expect("stored identity")
                .hash()
        })
        .collect();
    let relayed = wire
        .frames
        .iter()
        .filter(|(_, f)| f.first().is_some_and(|flags| flags >> 6 != 0))
        .count();
    assert!(relayed > 0, "control: some frames were relayed");
    let named: Vec<(PktCtx, usize)> = wire
        .frames
        .iter()
        .filter_map(|(ctx, f)| {
            hashes
                .iter()
                .position(|h| contains(f, h))
                .map(|node| (*ctx, node))
        })
        .collect();
    assert!(
        named.is_empty(),
        "{} of {} frames name a node by its identity hash ({relayed} relayed): first {:?}",
        named.len(),
        wire.frames.len(),
        named.iter().take(5).collect::<Vec<_>>()
    );
}
