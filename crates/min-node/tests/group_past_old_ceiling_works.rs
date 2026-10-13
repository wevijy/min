#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-SIZE-CEILING-IS-SILENT` step 2: a group assembled BEYOND the former
//! ceiling works.
//!
//! The former ceiling was 34 members (`probe_welcome_cap_group_size`: the Welcome
//! for member 35 = 8238 B against `MAX_WELCOME_BYTES` = 8192). The acceptance of this step is
//! not "the Welcome went out" but a working group: the newcomer decrypts the messages of
//! the others, the others decrypt its, and all apply the next Commit.
//!
//! The scene runs a REAL add burst through the codec in both directions:
//! `build_mls_add_burst` → bytes → `parse_carried` → `handle_welcome` /
//! `apply_commit_for_group`. This way the arm asserts that the wire carried the artifact,
//! not that the registry can add numbers.
//!
//! **A counterfactual is built in**: the same burst, parsed by the strict `parse`
//! (single-packet ceilings), must yield empty fields — that is, exactly
//! yesterday's behaviour. A green counterfactual would mean the acceptance looks at not
//! the right mechanism.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;

/// Group size to assemble, owner included. Past the 34-member ceiling the
/// single-packet cap used to impose, and past it by enough that the last few
/// Welcomes are all over that cap rather than one borderline case.
const GROUP_SIZE: usize = 41;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// One member of the assembled group: its own registry and store.
struct Member {
    id: PrivateIdentity,
    reg: GroupRegistry,
    store: min_store::Store,
}

impl Member {
    fn new() -> Self {
        Self {
            id: PrivateIdentity::generate(),
            reg: GroupRegistry::new(),
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }
}

/// What one Add produced, as it goes on the wire.
struct Added {
    burst: Vec<u8>,
    welcome_len: usize,
    commit_len: usize,
}

#[test]
fn a_group_past_the_old_ceiling_still_talks() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let owner_sign = owner.public().sign_pub_bytes();
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();

    let mut members: Vec<Member> = (0..GROUP_SIZE - 1).map(|_| Member::new()).collect();
    let gid = owner_reg
        .create_group(
            &owner,
            &[lxmf_dest(&members[0].id)],
            &mut owner_store,
            1_000,
        )
        .expect("create_group");

    // Execution reference: how many additions went through the wire, and
    // how many of them were BEYOND the former ceiling.
    let mut over_old_cap = 0usize;
    let mut last: Option<Added> = None;

    for i in 0..members.len() {
        let src = lxmf_dest(&members[i].id);
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let kp = {
            let m = &mut members[i];
            m.reg
                .handle_kp_request(&m.id, owner.public().hash(), 1_000)
                .expect("kp_req")
        };
        let out = owner_reg
            .handle_kp_response(src, &kp, &mut owner_store)
            .expect("kp_resp")
            .expect("Some");
        if (out.welcome_bytes.len() as u64) > min_lxmf::MAX_WELCOME_BYTES {
            over_old_cap += 1;
        }

        // To the wire — with the same builder as production.
        let burst = min_lxmf::build_mls_add_burst(
            &owner,
            src,
            1_700_000_000.0,
            &src,
            &out.welcome_bytes,
            &gid,
            &out.commit_bytes,
            &[src; min_lxmf::WELCOME_FORWARDERS],
        )
        .expect("the burst must be assembled under the old ceiling");
        let added = Added {
            welcome_len: out.welcome_bytes.len(),
            commit_len: out.commit_bytes.len(),
            burst,
        };

        // The newcomer reads ITS OWN Welcome from the burst, as the receiving path of
        // the carrier does (`handle_incoming_group_meta_pushing` → `parse_carried`).
        let parsed = min_lxmf::parse_carried(&added.burst).expect("parse burst");
        let relay = parsed
            .welcome_relay
            .as_ref()
            .expect("the burst must carry welcome_relay");
        assert_eq!(
            relay.welcome_bytes, out.welcome_bytes,
            "the Welcome must survive the wire byte-for-byte"
        );
        {
            let m = &mut members[i];
            m.reg
                .handle_welcome(&m.id, &relay.welcome_bytes, None, &mut m.store)
                .expect("join from the carried Welcome");
        }

        // The old members apply the Commit from the same burst.
        let commit = parsed
            .mls_commit
            .as_ref()
            .expect("the burst must carry mls_commit");
        assert_eq!(
            commit, &out.commit_bytes,
            "the Commit survived the wire byte-for-byte"
        );
        for m in members.iter_mut().take(i) {
            m.reg
                .apply_commit_for_group(
                    &m.id,
                    commit,
                    &owner_dest,
                    &owner_dest,
                    &owner_sign,
                    &mut m.store,
                    0,
                )
                .expect("apply commit")
                .expect("the commit must apply on the old member");
        }
        last = Some(added);
    }

    let last = last.expect("at least one addition");
    println!(
        "group size {GROUP_SIZE}: last welcome={} B, last commit={} B, \
         adds over the old {} B cap: {over_old_cap}",
        last.welcome_len,
        last.commit_len,
        min_lxmf::MAX_WELCOME_BYTES,
    );
    assert!(
        over_old_cap >= 5,
        "the scene must go past the old ceiling with margin, not graze it: \
         {over_old_cap} additions beyond the cap"
    );

    // --- Counterfactual: the strict parse of the same burst loses the Welcome.
    //
    // Exactly the half that outgrew its ceiling is cut: the Welcome 9504 B
    // against 8192, the Commit 4130 B — under its own cap, and it survived. A burst without a
    // Welcome is exactly yesterday's behaviour: a package arrives at the newcomer from which
    // there is nothing to join with.
    let strict = min_lxmf::parse(&last.burst).expect("parse does not fail");
    assert!(
        (last.welcome_len as u64) > min_lxmf::MAX_WELCOME_BYTES
            && (last.commit_len as u64) <= min_lxmf::MAX_COMMIT_BYTES,
        "the scene must be the one the control is about: Welcome beyond the cap, \
         commit under its own"
    );
    assert!(
        strict.welcome_relay.is_none(),
        "the single-packet ceiling must cut the Welcome — otherwise the arm \
         measures a different mechanism"
    );
    assert!(
        strict.mls_commit.is_some(),
        "a Commit under its own cap must survive the strict parse too: \
         the control is about the Welcome, not about 'strict parsing loses everything'"
    );

    // --- 1. The newcomer reads the messages of the group.
    let newcomer = members.len() - 1;
    let text = b"the group outgrew its field and kept talking";
    let ct = owner_reg
        .session_mut(&gid)
        .expect("owner session")
        .encrypt(text)
        .expect("encrypt");
    let got = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .decrypt(&ct)
        .expect("the newcomer must decrypt the owner's message");
    assert_eq!(got, text);

    // --- 2. The others read the messages of the newcomer.
    let reply = b"and the newcomer is heard by the rest";
    let ct = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .encrypt(reply)
        .expect("encrypt");
    for probe in [0usize, newcomer / 2] {
        let got = members[probe]
            .reg
            .session_mut(&gid)
            .expect("member session")
            .decrypt(&ct)
            .expect("the old member must decrypt the newcomer's message");
        assert_eq!(got, reply, "member {probe}");
    }

    // --- 3. All apply the next Commit, and the conversation continues.
    let mut extra = Member::new();
    let extra_src = lxmf_dest(&extra.id);
    owner_reg
        .register_pending_invite(&owner, &gid, extra_src, 3_000)
        .expect("pending invite");
    let kp = extra
        .reg
        .handle_kp_request(&extra.id, owner.public().hash(), 1_000)
        .expect("kp_req");
    let out = owner_reg
        .handle_kp_response(extra_src, &kp, &mut owner_store)
        .expect("kp_resp")
        .expect("Some");
    let burst = min_lxmf::build_mls_add_burst(
        &owner,
        extra_src,
        1_700_000_100.0,
        &extra_src,
        &out.welcome_bytes,
        &gid,
        &out.commit_bytes,
        &[extra_src; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("burst");
    let parsed = min_lxmf::parse_carried(&burst).expect("parse burst");
    let commit = parsed.mls_commit.as_ref().expect("mls_commit");
    extra
        .reg
        .handle_welcome(
            &extra.id,
            &parsed.welcome_relay.as_ref().expect("relay").welcome_bytes,
            None,
            &mut extra.store,
        )
        .expect("join");
    for m in members.iter_mut() {
        m.reg
            .apply_commit_for_group(
                &m.id,
                commit,
                &owner_dest,
                &owner_dest,
                &owner_sign,
                &mut m.store,
                0,
            )
            .expect("apply commit")
            .expect("the new Commit must apply on EVERY member");
    }
    let after = b"still one group after the next commit";
    let ct = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .encrypt(after)
        .expect("encrypt");
    for reader in [0usize, newcomer / 2] {
        assert_eq!(
            members[reader]
                .reg
                .session_mut(&gid)
                .expect("member session")
                .decrypt(&ct)
                .expect("the group must remain one after the next Commit"),
            after,
        );
    }
    assert_eq!(
        extra
            .reg
            .session_mut(&gid)
            .expect("extra session")
            .decrypt(&ct)
            .expect("a fresh member must be able to read the group"),
        after,
    );
}
