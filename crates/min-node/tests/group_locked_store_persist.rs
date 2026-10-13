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
use min_node::group::session::GroupRegistry;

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

// ── The journal: the process dies before the unlock ─────────────────────

const NOW_MS: i64 = 1_800_000_000_000;

/// The next start: a fresh store handle on the same file, unlocked, the
/// journal applied before the restore.
fn start_again(
    me: &PrivateIdentity,
    path: &std::path::Path,
    gid: &[u8],
) -> (usize, Option<u64>, i64) {
    let mut store = min_store::Store::open(path, Some(DEK)).expect("reopen");
    let applied = GroupRegistry::apply_journal(me, &mut store);
    let epoch = restarted_epoch(me, &store, gid);
    (applied, epoch, store.spool_count().expect("spool_count"))
}

#[test]
fn a_welcome_taken_locked_survives_a_death_before_unlock() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("journal_welcome");
    bob_store.lock();
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");
    let ram_epoch = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("joined")
        .current_epoch();
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, true, NOW_MS),
        1
    );
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, true, NOW_MS),
        0,
        "once per change"
    );
    drop(fx.bob_reg);
    drop(bob_store);

    assert_eq!(
        start_again(&fx.bob, &path, &fx.gid),
        (1, Some(ram_epoch), 0),
        "(applied, epoch after restart, spool rows left)"
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn with_background_delivery_off_nothing_is_journaled() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("journal_off");
    bob_store.lock();
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, false, NOW_MS),
        0
    );
    drop(fx.bob_reg);
    drop(bob_store);

    assert_eq!(start_again(&fx.bob, &path, &fx.gid), (0, None, 0));
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_second_locked_change_replaces_the_journal_row() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("journal_commit");
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");
    bob_store.lock();
    // A first locked change: Bob learns a credential map entry.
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
        .expect("commit")
        .expect("applied");
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, true, NOW_MS),
        1
    );
    assert_eq!(bob_store.spool_count().expect("count"), 1);

    // A second locked Commit: Alice removes Carol.
    let removed = fx
        .alice_reg
        .remove_member(&fx.alice, &fx.gid, carol_src, &mut fx.alice_store)
        .expect("remove carol");
    fx.bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &removed.commit_bytes,
            &alice_dest,
            &alice_dest,
            &fx.alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .expect("commit 2")
        .expect("applied 2");
    let ram_epoch = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("member")
        .current_epoch();
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, true, NOW_MS),
        1
    );
    assert_eq!(
        bob_store.spool_count().expect("count"),
        1,
        "the newer row replaced the older"
    );
    drop(fx.bob_reg);
    drop(bob_store);

    assert_eq!(
        start_again(&fx.bob, &path, &fx.gid),
        (1, Some(ram_epoch), 0)
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_save_at_unlock_uses_up_the_journal_row() {
    let mut fx = invite_bob();
    let (mut bob_store, path) = sealed_store("journal_unlock");
    bob_store.lock();
    fx.bob_reg
        .handle_welcome(&fx.bob, &fx.welcome, None, &mut bob_store)
        .expect("join");
    assert_eq!(
        fx.bob_reg
            .journal_unsaved(&bob_store, &fx.bob, true, NOW_MS),
        1
    );
    bob_store.unlock(DEK);
    assert_eq!(fx.bob_reg.persist_unsaved(&mut bob_store), 1);
    assert_eq!(bob_store.spool_count().expect("count"), 0);
    let _ = std::fs::remove_file(path);
}

/// TASK-253: the KeyPackage a locked node hands out lives in the pre-join
/// snapshot, which a locked store refuses. Journaled, it survives a death
/// before unlock, and the Welcome built on it still opens.
#[test]
fn a_keypackage_issued_locked_survives_a_death_before_unlock() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create");

    let (mut bob_store, path) = sealed_store("journal_kp");
    let mut bob_reg = GroupRegistry::new();
    bob_reg
        .restore_from_store(&bob, &bob_store)
        .expect("restore");
    bob_store.lock();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    assert!(
        !bob_reg.persist_prejoin(&bob, &mut bob_store),
        "a locked store refuses the snapshot"
    );
    assert_eq!(
        bob_reg.journal_unsaved(&bob_store, &bob, true, NOW_MS),
        1,
        "the snapshot is journaled"
    );
    drop(bob_reg);
    drop(bob_store);

    let welcome = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("welcome")
        .welcome_bytes;

    let mut store = min_store::Store::open(&path, Some(DEK)).expect("reopen");
    assert_eq!(GroupRegistry::apply_journal(&bob, &mut store), 1);
    let mut reg = GroupRegistry::new();
    reg.restore_from_store(&bob, &store).expect("restore");
    reg.handle_welcome(&bob, &welcome, None, &mut store)
        .expect("the KeyPackage issued locked still opens the Welcome");
    assert!(reg.session_mut(&gid).is_some(), "Bob is in the group");
    assert_eq!(
        store.spool_count().expect("spool_count"),
        0,
        "journal used up"
    );
    let _ = std::fs::remove_file(path);
}
