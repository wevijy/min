// SPDX-License-Identifier: Apache-2.0
//! TASK-252: group state changed while the store is locked reaches the disk
//! at unlock.
//!
//! A locked store refuses every `mls_groups` read and write. The registry
//! keeps the new state in RAM and marks the entry unsaved; the node calls
//! [`GroupRegistry::persist_unsaved`] on `DekUnlock`. Each arm restarts the
//! registry from the store after the unlock and compares the epoch with the
//! one RAM held before the restart.

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_node::group_session::GroupRegistry;

const DEK: [u8; 32] = [0x5Au8; 32];

fn owner_dest_hash(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

/// A store with a DEK in its own file, so lock and unlock are real.
fn sealed_store(tag: &str) -> (min_store::Store, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "min_t252_{tag}_{}_{}.db",
        std::process::id(),
        rand_suffix()
    ));
    (
        min_store::Store::open(&path, Some(DEK)).expect("open"),
        path,
    )
}

fn rand_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos() as u64
}

struct Invite {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    bob_reg: GroupRegistry,
    gid: Vec<u8>,
    welcome: Vec<u8>,
}

/// Alice creates a group and adds Bob; the Welcome is not delivered yet.
fn invite_bob() -> Invite {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("welcome");
    Invite {
        alice,
        bob,
        alice_reg,
        alice_store,
        bob_reg,
        gid,
        welcome: out.welcome_bytes,
    }
}

fn restarted_epoch(me: &PrivateIdentity, store: &min_store::Store, gid: &[u8]) -> Option<u64> {
    let mut reg = GroupRegistry::new();
    reg.restore_from_store(me, store).expect("restore");
    reg.session_mut(gid).map(|s| s.current_epoch())
}

#[test]
fn a_welcome_taken_on_a_locked_store_is_on_disk_after_unlock() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("welcome");
    bob_store.lock();

    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("a locked store must not refuse the join");
    let ram_epoch = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("joined in RAM")
        .current_epoch();

    bob_store.unlock(DEK);
    assert_eq!(fx.bob_reg.persist_unsaved(&mut bob_store), 1);
    assert_eq!(fx.bob_reg.persist_unsaved(&mut bob_store), 0, "saved once");

    assert_eq!(
        restarted_epoch(&fx.bob, &bob_store, &fx.gid),
        Some(ram_epoch)
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_commit_applied_on_a_locked_store_is_on_disk_after_unlock() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("commit");
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");

    // Alice adds Carol; Bob applies the Commit while locked.
    let carol = PrivateIdentity::generate();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    let mut carol_reg = GroupRegistry::new();
    fx.alice_reg
        .register_pending_invite(&fx.alice, &fx.gid, carol_src, 2_000)
        .expect("invite carol");
    let carol_kp = carol_reg
        .handle_kp_request(&carol, fx.alice.public().hash(), 2_000)
        .expect("kp_req");
    let out = fx
        .alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut fx.alice_store)
        .expect("kp_resp")
        .expect("commit");
    let disk_epoch = restarted_epoch(&fx.bob, &bob_store, &fx.gid).expect("joined");

    bob_store.lock();
    let alice_dest = owner_dest_hash(&fx.alice);
    fx.bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &out.commit_bytes,
            &alice_dest,
            &alice_dest,
            &fx.alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .expect("a locked store must not refuse the commit")
        .expect("applied");
    let ram_epoch = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("member")
        .current_epoch();
    assert_eq!(ram_epoch, disk_epoch + 1);

    bob_store.unlock(DEK);
    assert_eq!(fx.bob_reg.persist_unsaved(&mut bob_store), 1);
    assert_eq!(
        restarted_epoch(&fx.bob, &bob_store, &fx.gid),
        Some(ram_epoch)
    );
    let _ = std::fs::remove_file(path);
}

/// The deferred rollback check: a rejoin taken while locked reads the
/// tombstone at unlock, saves over it, and keeps `previous_membership`.
#[test]
fn a_rejoin_on_a_locked_store_saves_over_the_tombstone_at_unlock() {
    let mut fx = invite_bob();
    let bob_src: [u8; ADDRESS_LEN] = fx.bob.public().hash();
    let (mut bob_store, path) = sealed_store("rejoin");
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");
    fx.bob_reg
        .leave_group(&fx.gid, &mut bob_store)
        .expect("leave");
    let tombstone = bob_store
        .mls_group_load(&fx.gid)
        .expect("load")
        .expect("tombstone");
    assert!(tombstone.previous_membership);

    fx.alice_reg
        .remove_member(&fx.alice, &fx.gid, bob_src, &mut fx.alice_store)
        .expect("remove");
    fx.alice_reg
        .register_pending_invite(&fx.alice, &fx.gid, bob_src, 2_000)
        .expect("re-invite");
    let bob_kp = fx
        .bob_reg
        .handle_kp_request(&fx.bob, fx.alice.public().hash(), 2_000)
        .expect("kp_req");
    let out = fx
        .alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut fx.alice_store)
        .expect("kp_resp")
        .expect("welcome");

    bob_store.lock();
    fx.bob_reg
        .handle_welcome(&fx.bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("a locked store must not refuse the rejoin");
    let ram_epoch = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("rejoined in RAM")
        .current_epoch();

    bob_store.unlock(DEK);
    assert_eq!(fx.bob_reg.persist_unsaved(&mut bob_store), 1);
    let row = bob_store
        .mls_group_load(&fx.gid)
        .expect("load")
        .expect("row");
    assert!(row.version > tombstone.version, "saved over the tombstone");
    assert!(row.previous_membership, "sticky across the locked rejoin");
    assert_eq!(
        restarted_epoch(&fx.bob, &bob_store, &fx.gid),
        Some(ram_epoch)
    );
    let _ = std::fs::remove_file(path);
}
