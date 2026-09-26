// SPDX-License-Identifier: Apache-2.0
//! TASK-122 `GROUP-EXTERNAL-COMMIT-BYPASSES-INVITE`: an external MLS commit
//! (`Sender::NewMemberCommit`) must not bring an outsider into a group.
//!
//! The Invite check reads Add proposals, and an external commit carries none:
//! its signer joins through an ExternalInit proposal and his own UpdatePath.
//! openmls accepts such commits whatever the wire-format policy says
//! (`processing.rs`: `!message.is_external()` skips the policy check), so the
//! refusal has to be Min's own.
//!
//! Scene: Alice owns a closed group, Bob and Carol are plain members. Bob's
//! modified client exports a GroupInfo with `external_pub`
//! (`Session::export_group_info_for_test`); Mallory, never invited, joins by
//! an external commit (`Session::join_by_external_commit_for_test`). Honest
//! receivers go through the real gate, `GroupRegistry::apply_commit_for_group`.
//! Min itself exports no GroupInfo and builds no external commit, so both
//! helpers exist only behind the `test-utils` feature.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::{GroupRegistry, HandleCommitOut, HandleKpRespOut};

const T0: i64 = 1_000;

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

    fn epoch(&mut self, gid: &[u8]) -> u64 {
        self.reg.session_mut(gid).expect("group").current_epoch()
    }
}

fn kp_round(inviter: &mut Node, newcomer: &mut Node) -> HandleKpRespOut {
    let kp = newcomer
        .reg
        .handle_kp_request(&newcomer.id, inviter.dest, T0)
        .expect("kp_req");
    inviter
        .reg
        .handle_kp_response(newcomer.dest, &kp, &mut inviter.store)
        .expect("kp_resp")
        .expect("pending invite matched")
}

fn join(newcomer: &mut Node, out: &HandleKpRespOut) {
    newcomer
        .reg
        .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
        .expect("newcomer joins");
}

/// `sender` is the LXMF sender, as `node.rs` passes it to the gate.
fn apply(member: &mut Node, commit: &[u8], sender: &Node) -> Option<HandleCommitOut> {
    member
        .reg
        .apply_commit_for_group(
            &member.id,
            commit,
            &sender.dest,
            &sender.id.public().hash(),
            &sender.id.public().sign_pub_bytes(),
            &mut member.store,
            T0,
        )
        .expect("apply_commit_for_group does not fail")
}

/// Who hands the external commit to the honest members.
#[derive(Clone, Copy, Debug)]
enum Carrier {
    /// Bob, a member, relays it: the LXMF sender is inside the group.
    Member,
    /// Mallory sends it herself: the LXMF sender is the outsider.
    Outsider,
}

/// What the honest receivers made of Mallory's external commit.
struct Outcome {
    applied: usize,
    receivers: usize,
    epochs_before: [u64; 2],
    epochs_after: [u64; 2],
    deferred: [usize; 2],
    mallory_in_alice_tree: bool,
}

#[allow(clippy::print_stderr)] // the receivers' verdicts are the reading, printed on green too
fn run(carrier: Carrier) -> Outcome {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let mallory = Node::new();
    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest, carol.dest], &mut alice.store, T0)
        .expect("create_group");
    let add_bob = kp_round(&mut alice, &mut bob);
    join(&mut bob, &add_bob);
    let add_carol = kp_round(&mut alice, &mut carol);
    // Live control: the gate still lands an honest commit in this scene.
    assert!(
        apply(&mut bob, &add_carol.commit_bytes, &alice).is_some(),
        "control: bob applies the owner's add-carol"
    );
    join(&mut carol, &add_carol);

    let group_info = bob
        .reg
        .session_mut(&gid)
        .expect("bob's group")
        .export_group_info_for_test()
        .expect("bob's modified client exports a GroupInfo");
    let identity =
        min_ratchet::Identity::from_min_identity(&mallory.id).expect("mallory's identity");
    let mallory_cred = identity.credential_pubkey();
    let (_mallory_session, commit) =
        min_ratchet::Session::join_by_external_commit_for_test(identity, &group_info)
            .expect("openmls builds the external commit");

    let sender = match carrier {
        Carrier::Member => &bob,
        Carrier::Outsider => &mallory,
    };
    let epochs_before = [alice.epoch(&gid), carol.epoch(&gid)];
    let applied = [
        apply(&mut alice, &commit, sender).is_some(),
        apply(&mut carol, &commit, sender).is_some(),
    ];
    let epochs_after = [alice.epoch(&gid), carol.epoch(&gid)];
    let deferred = [
        alice.reg.deferred_count_for_group(&gid),
        carol.reg.deferred_count_for_group(&gid),
    ];
    let mallory_in_alice_tree = alice
        .reg
        .other_members_credentials(&gid)
        .contains(&mallory_cred);
    let out = Outcome {
        applied: applied.iter().filter(|a| **a).count(),
        receivers: applied.len(),
        epochs_before,
        epochs_after,
        deferred,
        mallory_in_alice_tree,
    };
    eprintln!(
        "PROBE-122 [{carrier:?}] commit {} B: applied {}/{}, epochs {:?} -> {:?}, \
         deferred {:?}, mallory in alice's tree = {}",
        commit.len(),
        out.applied,
        out.receivers,
        out.epochs_before,
        out.epochs_after,
        out.deferred,
        out.mallory_in_alice_tree,
    );
    out
}

fn assert_refused(out: &Outcome, carrier: Carrier) {
    assert_eq!(
        out.applied, 0,
        "[{carrier:?}] an external commit was applied at {} of {} honest receivers \
         (epochs {:?} -> {:?}, mallory in alice's tree = {})",
        out.applied, out.receivers, out.epochs_before, out.epochs_after, out.mallory_in_alice_tree,
    );
    assert_eq!(
        out.epochs_before, out.epochs_after,
        "[{carrier:?}] a refused commit moved an epoch"
    );
    assert!(
        !out.mallory_in_alice_tree,
        "[{carrier:?}] the outsider is in the owner's tree"
    );
}

#[test]
fn an_external_commit_relayed_by_a_member_is_refused() {
    let out = run(Carrier::Member);
    assert_refused(&out, Carrier::Member);
}

#[test]
fn an_external_commit_sent_by_the_outsider_is_refused() {
    let out = run(Carrier::Outsider);
    assert_refused(&out, Carrier::Outsider);
}
