// SPDX-License-Identifier: Apache-2.0
//! `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation nobody pinned asks
//! before it joins, and asking may not be turned into a denial of service.
//!
//! Arms, by the ids of design `GROUP-ROLE-CERTS-V2`:
//! - **D1** — a group fabricated in Alice's name reaches an unpinned Dave: no
//!   join, one question, and the group appears only after he says yes.
//!   Counterfactual: the path as it was, `handle_welcome` straight away.
//! - **D2** — **the gate of this commit.** The question is staged on a copy of
//!   the pre-join identity, so the "yes" half an hour later still joins.
//!   Counterfactual: stage on the singleton instead — the join must then fail
//!   and the singleton's serialised state must shrink.
//! - **D3** — 64 senders × 10 Welcomes each: the queue holds 4 rows (all 64 are
//!   strangers), one per sender, and the pinned inviter walks past the queue.
//! - **W2** — an honest inviter without a pin reaches a full queue if the
//!   victim has ever written to him, and does not if he is a stranger.
//!
//! Proof of execution is a count in every arm, never "there was none": rows,
//! refused senders, groups and `serialize_state` lengths are read as numbers.
//!
//! Run: `cargo test -p min-node --test group_unpinned_invite_consent`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::{
    GroupRegistry, InviteAnswer, ReceivedWelcome, UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
    UNPINNED_INVITE_PROMPTS_MAX, UNPINNED_INVITE_PROMPTS_PER_SENDER,
};
use min_ratchet::{Identity, Session, MAX_PENDING_KEY_PACKAGES};

const T0: i64 = 1_000;
/// Well inside `PENDING_INVITE_TTL_MS` (1 h): D2 answers here.
const HALF_HOUR_LATER: i64 = T0 + 1_800_000;

struct Node {
    id: PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    reg: GroupRegistry,
    store: min_store::Store,
}

impl Node {
    fn new() -> Self {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .expect("lxmf delivery destination")
            .hash;
        Self {
            id,
            dest,
            reg: GroupRegistry::new(),
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }
}

/// `inviter` builds a group whose owner binding names `owner_dest` and adds
/// `victim` to it, returning the Welcome and the group id.
///
/// The binding's address is an unchecked claim, which is the whole point: with
/// `owner_dest` set to somebody else's address the group is "in his name",
/// exactly the scene of the defect.
fn welcome_from(
    inviter: &PrivateIdentity,
    owner_dest: [u8; ADDRESS_LEN],
    victim_kp: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let identity = Identity::from_min_identity(inviter).expect("identity");
    let mut group = Session::create_owned_group(identity, owner_dest).expect("owned group");
    let group_id = group.group_id_bytes();
    let arts = group.add_member(victim_kp).expect("add the victim");
    (arts.welcome, group_id)
}

/// The victim answers a `min:kp_req` from `sender` — the step that mints the
/// private init key every Welcome below is encrypted to.
fn keypackage_for(victim: &mut Node, sender: [u8; ADDRESS_LEN]) -> Vec<u8> {
    victim
        .reg
        .handle_kp_request(&victim.id, sender, T0)
        .expect("kp_req")
}

fn offered(received: ReceivedWelcome) -> min_node::group::session::InviteOffer {
    match received {
        ReceivedWelcome::Offered(offer) | ReceivedWelcome::Superseded(offer) => offer,
        other => panic!("expected a question, got {other:?}"),
    }
}

/// D1: Mallory fabricates a group in Alice's name and Welcomes a Dave who has
/// pinned nobody. Before this commit Dave joined it without a word.
///
/// Proof of execution: the fabricated group exists (its `group_id` comes off
/// the session), Dave's KeyPackage was spent by `add_member`, and every zero
/// below is read beside the count it belongs to.
#[test]
fn an_unpinned_welcome_asks_instead_of_joining() {
    let alice = Node::new();
    let mallory = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, mallory.dest);
    let (welcome, fabricated_gid) = welcome_from(&mallory.id, alice.dest, &kp);

    assert_eq!(
        dave.reg.expected_welcome_owner_count(),
        0,
        "scene check: Dave has pinned nobody — this is the unpinned path, not the QR one",
    );

    let received = dave
        .reg
        .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
        .expect("the Welcome parses");
    let offer = offered(received);

    assert_eq!(
        dave.reg.group_count(),
        0,
        "no group before the user answers"
    );
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        1,
        "exactly one question is waiting",
    );
    assert_eq!(
        offer.sender, mallory.dest,
        "the question names who actually sent it, not whom the binding claims",
    );
    assert_eq!(
        offer.owner_dest, alice.dest,
        "and it does show the claimed owner — that is what the user is deciding about",
    );
    assert!(
        offer.owner_unverified,
        "the owner of an unpinned group is a claim nobody checked",
    );
    assert_eq!(offer.group_id, fabricated_gid);

    match dave
        .reg
        .answer_group_invite(&dave.id, &mallory.dest, true, &mut dave.store, T0)
        .expect("yes")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, fabricated_gid),
        other => panic!("a yes must join, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 1, "the group appears on the yes");
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        0,
        "and the answered question is gone",
    );
    assert!(
        dave.reg.group_owner_unverified(&fabricated_gid),
        "the mark outlives the answer: the user vouched for the sender, not for the binding",
    );
}

/// D1's counterfactual: the consent gate switched off is the path as it was —
/// `handle_welcome` straight from the wire. Red means the instrument sees the
/// difference.
#[test]
fn d1_counterfactual_without_the_gate_the_same_bytes_join_silently() {
    let alice = Node::new();
    let mallory = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, mallory.dest);
    let (welcome, fabricated_gid) = welcome_from(&mallory.id, alice.dest, &kp);

    let joined = dave
        .reg
        .handle_welcome(&dave.id, &welcome, None, &mut dave.store)
        .expect("the old path joins without asking");

    assert_eq!(joined.group_id, fabricated_gid);
    assert_eq!(dave.reg.group_count(), 1, "joined — this is the defect");
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        0,
        "and nothing was ever asked",
    );
}

/// D2, **the gate of this commit**: reading the Welcome in order to ask about
/// it must not spend the key the answer needs.
///
/// Instruments, both numbers: the verdict of the join on "yes", and the length
/// of the singleton's `serialize_state()` before and after the question was
/// staged. `pending_keypackage_count()` is deliberately *not* used — it reads
/// the record of what was issued, not the provider's storage, and says nothing
/// about the fate of the private init key.
#[test]
fn staging_the_question_on_a_copy_leaves_the_yes_able_to_join() {
    let bob = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, bob.dest);
    let (welcome, gid) = welcome_from(&bob.id, bob.dest, &kp);

    let state_before = dave.reg.identity_state_len(&dave.id);
    assert!(
        state_before > 0,
        "scene check: the pre-join identity exists and has state to lose",
    );

    let received = dave
        .reg
        .receive_welcome(&dave.id, &welcome, bob.dest, &mut dave.store, T0)
        .expect("the Welcome parses");
    let _ = offered(received);

    let state_after = dave.reg.identity_state_len(&dave.id);
    assert_eq!(
        state_after, state_before,
        "the question was staged somewhere else: the singleton's state is byte-for-byte \
         the same size ({state_before} → {state_after})",
    );

    match dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, true, &mut dave.store, HALF_HOUR_LATER)
        .expect("the yes must join")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, gid),
        other => panic!("expected a join, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 1, "1 of 1 node joined on the yes");
}

/// D2's counterfactual, pre-registered before the run: staging the question on
/// the singleton spends the private init key, so the "yes" **must** fail and
/// the singleton's serialised state **must** shrink.
///
/// A green counterfactual would mean the instrument is looking elsewhere — the
/// copy is not a copy, or the join takes its key from somewhere else — and
/// that is to be investigated, not worked around.
#[test]
fn d2_counterfactual_staging_on_the_singleton_breaks_the_yes() {
    let bob = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, bob.dest);
    let (welcome, _gid) = welcome_from(&bob.id, bob.dest, &kp);

    let received = dave
        .reg
        .receive_welcome(&dave.id, &welcome, bob.dest, &mut dave.store, T0)
        .expect("the Welcome parses");
    let _ = offered(received);
    let state_before = dave.reg.identity_state_len(&dave.id);

    // The counterfactual itself: the same read, on the singleton.
    {
        let identity = dave
            .reg
            .prejoin_identity_for_test(&dave.id)
            .expect("the pre-join identity exists once a question was staged");
        Session::peek_owned_welcome_on_this_identity_for_test(identity, &welcome)
            .expect("staging on the singleton parses just as well — that is the trap");
    }

    let state_after = dave.reg.identity_state_len(&dave.id);
    assert!(
        state_after < state_before,
        "the singleton paid for the read: {state_before} → {state_after} bytes",
    );

    let answer =
        dave.reg
            .answer_group_invite(&dave.id, &bob.dest, true, &mut dave.store, HALF_HOUR_LATER);
    assert!(
        answer.is_err(),
        "the yes must fail once the init key is spent — got {answer:?}",
    );
    assert_eq!(
        dave.reg.group_count(),
        0,
        "0 groups of 1 attempted: the question became a button that cannot work",
    );
}

/// D3: a flood of 64 distinct senders — the most that can physically hold a
/// decryptable Welcome inside one window (`MAX_PENDING_KEY_PACKAGES`) — with
/// ten different Welcomes each, while the sender Dave actually scanned invites
/// him in the middle of it.
///
/// Counted (recomputed for revision 4's reserve): rows = 4, not 16, because
/// Dave has never written to any of the 64; one row per sender; the pinned
/// Welcome joins without a question.
///
/// **Two of the design's numbers are corrected here by the run, not by
/// argument.** §11 pre-registered 640 Welcomes and 60 refused senders, which
/// left out Alice's own KeyPackage: the minting budget is 64 *including* her,
/// so the 64th stranger gets no KeyPackage at all and his ten Welcomes never
/// decrypt — an outcome stronger than being refused a row, and a limit that
/// was already in the tree. That makes it 630 Welcomes with a verdict and 59
/// senders refused a row.
#[test]
fn a_flood_fills_the_strangers_share_and_nothing_more() {
    let alice = Node::new();
    let mut dave = Node::new();

    // Alice first: Dave scanned her QR, so her invitation is under way before
    // the flood starts. She spends the first of the 64 mints.
    let alice_kp = keypackage_for(&mut dave, alice.dest);

    let mut flooders = Vec::new();
    let mut without_a_keypackage = 0usize;
    for _ in 0..MAX_PENDING_KEY_PACKAGES {
        let mallory = Node::new();
        match dave.reg.handle_kp_request(&dave.id, mallory.dest, T0) {
            Ok(kp) => flooders.push((mallory, kp)),
            Err(_) => without_a_keypackage += 1,
        }
    }
    assert_eq!(
        flooders.len() + without_a_keypackage,
        64,
        "scene check: 64 distinct senders reached the minting tract",
    );
    assert_eq!(
        without_a_keypackage, 1,
        "the budget is 64 and Alice took one of them: the last stranger cannot even \
         build a Welcome this node could read",
    );

    let mut welcomes = 0usize;
    let mut offers = 0usize;
    let mut refusals = 0usize;
    for (mallory, kp) in &flooders {
        for _ in 0..10 {
            let (welcome, _gid) = welcome_from(&mallory.id, mallory.dest, kp);
            welcomes += 1;
            match dave
                .reg
                .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
                .expect("each Welcome parses")
            {
                ReceivedWelcome::Offered(_) | ReceivedWelcome::Superseded(_) => offers += 1,
                ReceivedWelcome::Refused { .. } => refusals += 1,
                ReceivedWelcome::Joined(_) => panic!("nothing here is pinned"),
            }
        }
    }

    assert_eq!(
        welcomes, 630,
        "630 Welcomes from 63 senders reached the tract"
    );
    assert_eq!(
        offers + refusals,
        welcomes,
        "every one of them got a verdict"
    );
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        "4 rows, not 16: all 64 senders share the strangers' part of the queue",
    );
    assert_eq!(
        dave.reg.pending_invite_offers_from_strangers(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
    );
    assert_eq!(
        dave.reg.refused_invite_senders(),
        59,
        "59 senders of the 63 that could build a Welcome were turned away; the other 4 \
         hold the rows",
    );
    for (mallory, _) in &flooders {
        if let Some(superseded) = dave.reg.pending_invite_offer_superseded(&mallory.dest) {
            assert_eq!(
                superseded, 9,
                "one row per sender ({UNPINNED_INVITE_PROMPTS_PER_SENDER}); the other nine \
                 Welcomes replaced it",
            );
        }
    }
    assert!(
        dave.reg.pending_keypackage_count() <= MAX_PENDING_KEY_PACKAGES,
        "the pool is capped independently of the queue",
    );

    // The pinned inviter walks past the queue: Alice's Welcome is not a
    // question at all.
    let (alice_welcome, alice_gid) = welcome_from(&alice.id, alice.dest, &alice_kp);
    let alice_signer = alice.id.public().sign_pub_bytes();
    dave.reg
        .expect_welcome_owner(alice.dest, alice_signer, alice_gid.clone(), T0);
    match dave
        .reg
        .receive_welcome(&dave.id, &alice_welcome, alice.dest, &mut dave.store, T0)
        .expect("Alice's Welcome parses")
    {
        ReceivedWelcome::Joined(out) => assert_eq!(out.group_id, alice_gid),
        other => panic!("a pinned Welcome must join under the flood, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 1, "1 group of 1 pinned invitation");
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        "and the flood's rows are untouched by it",
    );
}

/// W2 half A: the queue is full of strangers and an honest inviter Dave has
/// written to himself invites him. His row appears — that is the path the
/// reserve exists for.
///
/// W2 half B is the same scene with an honest **stranger**: his question is
/// refused, and that is recorded here as an accepted outcome, not as a failure
/// of the instrument (§5.5, "what the cure leaves open").
#[test]
fn a_full_queue_still_admits_someone_the_victim_has_written_to() {
    let mut dave = Node::new();
    let bob = Node::new();
    let honest_stranger = Node::new();

    // Dave wrote to Bob once. This row is the predicate, and nothing but
    // Dave's own action creates it.
    dave.store
        .outbox_insert(bob.dest, b"hi bob", T0)
        .expect("outbox row");

    let mut flooders = Vec::new();
    for _ in 0..UNPINNED_INVITE_PROMPTS_MAX {
        let mallory = Node::new();
        let kp = keypackage_for(&mut dave, mallory.dest);
        let (welcome, _gid) = welcome_from(&mallory.id, mallory.dest, &kp);
        let _ = dave
            .reg
            .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
            .expect("each Welcome parses");
        flooders.push(mallory);
    }
    assert_eq!(flooders.len(), 16, "scene check: 16 strangers flooded");
    assert_eq!(
        dave.reg.pending_invite_offers_from_strangers(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        "the strangers' part is full: 4 of 16 rows",
    );
    assert_eq!(
        dave.reg.refused_invite_senders(),
        12,
        "12 of 16 turned away"
    );

    // Half A: Bob, whom Dave has written to.
    let bob_kp = keypackage_for(&mut dave, bob.dest);
    let (bob_welcome, bob_gid) = welcome_from(&bob.id, bob.dest, &bob_kp);
    let offer = offered(
        dave.reg
            .receive_welcome(&dave.id, &bob_welcome, bob.dest, &mut dave.store, T0)
            .expect("Bob's Welcome parses"),
    );
    assert_eq!(offer.sender, bob.dest, "exactly one question from Bob");
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX + 1,
        "his row is beside the strangers', not instead of one",
    );
    assert_eq!(
        dave.reg.pending_invite_offers_from_strangers(),
        UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        "and it did not come out of their share",
    );

    // Half B: an honest stranger under the same flood. Pre-registered as 0.
    let stranger_kp = keypackage_for(&mut dave, honest_stranger.dest);
    let (stranger_welcome, _gid) =
        welcome_from(&honest_stranger.id, honest_stranger.dest, &stranger_kp);
    match dave
        .reg
        .receive_welcome(
            &dave.id,
            &stranger_welcome,
            honest_stranger.dest,
            &mut dave.store,
            T0,
        )
        .expect("his Welcome parses too")
    {
        ReceivedWelcome::Refused { refused_senders } => assert_eq!(
            refused_senders, 13,
            "13 senders refused, he among them — the named and bounded remainder",
        ),
        other => panic!("pre-registered as refused, got {other:?}"),
    }

    match dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, true, &mut dave.store, T0)
        .expect("yes to Bob")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, bob_gid),
        other => panic!("expected a join, got {other:?}"),
    }
    assert_eq!(
        dave.reg.group_count(),
        1,
        "1 group of 1 accepted invitation"
    );
}

/// W2's counterfactual (i): the reserve switched off — one cap for everyone.
/// The same 16 strangers then hold all 16 rows and Bob's invitation never
/// reaches Dave. Red here is the defect the reserve was added for.
#[test]
fn w2_counterfactual_without_the_reserve_the_flood_locks_the_honest_inviter_out() {
    let mut dave = Node::new();
    let bob = Node::new();

    dave.store
        .outbox_insert(bob.dest, b"hi bob", T0)
        .expect("outbox row");
    dave.reg.set_invite_prompt_limits_for_test(
        UNPINNED_INVITE_PROMPTS_MAX,
        UNPINNED_INVITE_PROMPTS_MAX,
    );

    for _ in 0..UNPINNED_INVITE_PROMPTS_MAX {
        let mallory = Node::new();
        let kp = keypackage_for(&mut dave, mallory.dest);
        let (welcome, _gid) = welcome_from(&mallory.id, mallory.dest, &kp);
        let _ = dave
            .reg
            .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
            .expect("each Welcome parses");
    }
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        UNPINNED_INVITE_PROMPTS_MAX,
        "without the reserve strangers take all 16 rows",
    );

    let bob_kp = keypackage_for(&mut dave, bob.dest);
    let (bob_welcome, _gid) = welcome_from(&bob.id, bob.dest, &bob_kp);
    match dave
        .reg
        .receive_welcome(&dave.id, &bob_welcome, bob.dest, &mut dave.store, T0)
        .expect("Bob's Welcome parses")
    {
        ReceivedWelcome::Refused { .. } => {}
        other => panic!("without the reserve Bob must be refused, got {other:?}"),
    }
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        UNPINNED_INVITE_PROMPTS_MAX,
        "0 rows of Bob's: the honest invitation is gone for as long as the flood lasts",
    );
}

/// A refusal has to give back what the invitation took: the KeyPackage the
/// held Welcome would have spent, released exactly as joining releases it.
#[test]
fn saying_no_releases_the_keypackage_the_invitation_held() {
    let mallory = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, mallory.dest);
    let (welcome, _gid) = welcome_from(&mallory.id, mallory.dest, &kp);

    let _ = offered(
        dave.reg
            .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
            .expect("the Welcome parses"),
    );
    let state_before = dave.reg.identity_state_len(&dave.id);

    match dave
        .reg
        .answer_group_invite(&dave.id, &mallory.dest, false, &mut dave.store, T0)
        .expect("no")
    {
        InviteAnswer::Refused => {}
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 0, "0 groups after a no");
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        0,
        "0 rows after a no"
    );
    assert!(
        dave.reg.identity_state_len(&dave.id) < state_before,
        "the slot is given back: {state_before} bytes before the refusal",
    );
}

/// TASK-225: after a no, the same inviter asking again within the hour of
/// the first mint must get a KeyPackage Dave can still open. The memo of
/// issued KeyPackages used to hand back the refused one, whose private half
/// the refusal had released, and the second invitation could not join.
#[test]
fn an_invitation_after_a_no_gets_a_keypackage_that_still_opens() {
    let bob = Node::new();
    let mut dave = Node::new();
    let first_kp = keypackage_for(&mut dave, bob.dest);
    let (first_welcome, _) = welcome_from(&bob.id, bob.dest, &first_kp);
    let _ = offered(
        dave.reg
            .receive_welcome(&dave.id, &first_welcome, bob.dest, &mut dave.store, T0)
            .expect("the first Welcome parses"),
    );
    match dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, false, &mut dave.store, T0)
        .expect("no")
    {
        InviteAnswer::Refused => {}
        other => panic!("expected a refusal, got {other:?}"),
    }

    let second_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, HALF_HOUR_LATER)
        .expect("the second kp_req");
    assert_ne!(
        second_kp, first_kp,
        "the refused KeyPackage has no private half left"
    );
    let (second_welcome, gid) = welcome_from(&bob.id, bob.dest, &second_kp);
    let _ = offered(
        dave.reg
            .receive_welcome(
                &dave.id,
                &second_welcome,
                bob.dest,
                &mut dave.store,
                HALF_HOUR_LATER,
            )
            .expect("the second Welcome parses"),
    );
    match dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, true, &mut dave.store, HALF_HOUR_LATER)
        .expect("yes")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, gid),
        other => panic!("expected a join, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 1, "1 group after the second yes");
}

/// A question outliving its invitation ends the same way a refusal does, and
/// the prompt queue survives a restart — a row lost to a restart would leave
/// the private init key alive with nothing left to ask about.
#[test]
fn a_question_survives_a_restart_and_expires_like_a_refusal() {
    let mallory = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, mallory.dest);
    let (welcome, gid) = welcome_from(&mallory.id, mallory.dest, &kp);

    let _ = offered(
        dave.reg
            .receive_welcome(&dave.id, &welcome, mallory.dest, &mut dave.store, T0)
            .expect("the Welcome parses"),
    );

    let mut restarted = GroupRegistry::new();
    restarted
        .restore_from_store(&dave.id, &dave.store)
        .expect("restore_from_store");
    assert_eq!(
        restarted.pending_invite_offer_count(),
        1,
        "the question is still there after a restart",
    );
    match restarted
        .answer_group_invite(&dave.id, &mallory.dest, true, &mut dave.store, T0)
        .expect("and it is still answerable")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, gid),
        other => panic!("expected a join, got {other:?}"),
    }

    // The same row, left unanswered past its TTL.
    let mut lapsing = Node::new();
    let kp = keypackage_for(&mut lapsing, mallory.dest);
    let (welcome, _gid) = welcome_from(&mallory.id, mallory.dest, &kp);
    let _ = offered(
        lapsing
            .reg
            .receive_welcome(&lapsing.id, &welcome, mallory.dest, &mut lapsing.store, T0)
            .expect("the Welcome parses"),
    );
    let state_before = lapsing.reg.identity_state_len(&lapsing.id);
    let _ = lapsing
        .reg
        .gc_expired_pending(T0 + min_node::group::session::PENDING_INVITE_TTL_MS);
    assert_eq!(
        lapsing.reg.pending_invite_offer_count(),
        0,
        "the lapsed question is gone",
    );
    assert!(
        lapsing.reg.identity_state_len(&lapsing.id) < state_before,
        "and its KeyPackage went with it: {state_before} bytes before the sweep",
    );
}

/// TASK-289: a "yes" the store refuses (a non-`Locked` error: the file went
/// read-only) keeps the question and its init key, and the next "yes" joins.
/// Before the fix the row was taken out and the key released, so the second
/// answer read `Unknown`.
#[test]
fn a_yes_the_store_refused_can_be_given_again() {
    use std::os::unix::fs::PermissionsExt;

    let bob = Node::new();
    let mut dave = Node::new();
    let kp = keypackage_for(&mut dave, bob.dest);
    let (welcome, gid) = welcome_from(&bob.id, bob.dest, &kp);
    offered(
        dave.reg
            .receive_welcome(&dave.id, &welcome, bob.dest, &mut dave.store, T0)
            .expect("the Welcome parses"),
    );

    let path = std::env::temp_dir().join(format!(
        "min-invite-ro-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    drop(min_store::Store::open(&path, None).expect("a store of its own file"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let mut read_only = min_store::Store::open(&path, None).expect("the same file, read-only");
    assert!(
        read_only.pair_seen_insert(&[0u8; 32], 0).is_err(),
        "the scene did not assemble: a write went through"
    );

    let refused = dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, true, &mut read_only, T0);
    assert!(
        matches!(
            refused,
            Err(min_node::group::session::GroupRegistryError::Store(_))
        ),
        "the scene: the join fails on the store, got {refused:?}"
    );
    assert_eq!(dave.reg.group_count(), 0);
    assert_eq!(
        dave.reg.pending_invite_offer_count(),
        1,
        "the question survives a refused save"
    );

    match dave
        .reg
        .answer_group_invite(&dave.id, &bob.dest, true, &mut dave.store, T0)
        .expect("the second yes")
    {
        InviteAnswer::Joined(out) => assert_eq!(out.group_id, gid),
        other => panic!("the second yes must join, got {other:?}"),
    }
    assert_eq!(dave.reg.group_count(), 1);
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
    let _ = std::fs::remove_file(&path);
}
