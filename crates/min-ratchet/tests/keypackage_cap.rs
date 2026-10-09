// SPDX-License-Identifier: Apache-2.0
//! `KP-MINT-UNBOUNDED` gate: minting of KeyPackages is bounded from above, and
//! the bound is real: an evicted KeyPackage stops working.
//!
//! Mechanism (before the fix): each incoming `min:kp_req` calls
//! [`Identity::keypackage`], and the private init-key of the issued KeyPackage
//! sits in the storage of the pre-join identity. No cap, no GC. Measured on the
//! parent: **1996 B per issue** of serialized state, strictly linear
//! (`base 603 B → 10 KP: 20 831 B → 200 KP: 404 517 B`). The input has two filters,
//! "a path exists" and "not blocked", so any peer that announced itself
//! grows the node's memory with requests.
//!
//! Why the hole showed up exactly now: before `4e8e8bb` the singleton `Identity`
//! was carried off by `take()` on every successful join and recreated empty,
//! so it worked as an accidental garbage collector. The copy instead of `take()` removed
//! that side-effect GC, and the growth became truly unbounded.
//!
//! The tests here measure the SIZE, not only the counters: the counters appeared
//! together with the fix, while `serialize_state()` existed before it: [`minting_is_bounded`]
//! fails on the unfixed code without a single edit.

use min_ratchet::{Identity, Session, MAX_PENDING_KEY_PACKAGES};

/// Upper estimate of one storage record of a KeyPackage. Measurement gives 1996-2030 B;
/// we take it with a margin so the test catches the ABSENCE of the cap, not drift of openmls
/// serialization by a dozen bytes.
const KEYPACKAGE_BYTES_CEILING: usize = 2500;

#[test]
fn minting_is_bounded() {
    let me = min_identity::PrivateIdentity::generate();
    let identity = Identity::from_min_identity(&me).expect("identity");
    let base = identity.serialize_state().expect("base state").len();

    // Spam: three times the cap.
    let mint_count = MAX_PENDING_KEY_PACKAGES * 3 + 8;
    for _ in 0..mint_count {
        identity.keypackage().expect("kp");
    }

    let grown = identity.serialize_state().expect("state").len();
    let ceiling = base + (MAX_PENDING_KEY_PACKAGES + 1) * KEYPACKAGE_BYTES_CEILING;
    assert!(
        grown <= ceiling,
        "storage вырос до {grown} Б после {mint_count} выдач при потолке {ceiling} Б — \
         cap не работает (на родителе здесь было ≈{} Б)",
        base + mint_count * 2019,
    );

    // The same with counters: they say WHAT exactly held the growth back.
    assert_eq!(
        identity.pending_keypackage_count(),
        MAX_PENDING_KEY_PACKAGES,
        "очередь обязана стоять ровно на капе"
    );
    assert_eq!(
        identity.evicted_keypackage_count(),
        (mint_count - MAX_PENDING_KEY_PACKAGES) as u64,
        "всё, что не поместилось, обязано быть вытеснено — без остатка"
    );
}

#[test]
fn eviction_actually_drops_the_oldest_keypackage() {
    // Zero growth and a green counter prove nothing: the eviction must be
    // observable FROM OUTSIDE. The one observable consequence is this: the evicted
    // KeyPackage can no longer be joined.
    //
    // Two arms on one scene, differing ONLY in the number of subsequent issues.

    // Arm A: after the first issue we mint exactly enough to push it out.
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let evicted_kp = bob.keypackage().expect("первый kp");
    for _ in 0..MAX_PENDING_KEY_PACKAGES {
        bob.keypackage().expect("спам");
    }
    assert_eq!(bob.evicted_keypackage_count(), 1, "вытеснена ровно первая");

    let alice = Identity::new(b"alice").expect("alice");
    let mut alice_group = Session::create_group(alice).expect("группа");
    let welcome = alice_group
        .add_member(&evicted_kp)
        .expect("KeyPackage публично валиден — приглашающий ничего не заметит")
        .welcome;
    let join = Session::join_from_welcome(bob.try_clone().expect("copy"), &welcome);
    assert!(
        join.is_err(),
        "вступление по вытесненному KeyPackage'у обязано отказать — иначе \
         вытеснения не произошло"
    );

    // Arm B (control): the same scene, but one issue fewer: the cap is not
    // reached, and the join must SUCCEED. Without this arm the refusal above
    // is indistinguishable from "the scene is broken for some other reason".
    let bob2_id = min_identity::PrivateIdentity::generate();
    let bob2 = Identity::from_min_identity(&bob2_id).expect("bob2");
    let surviving_kp = bob2.keypackage().expect("первый kp");
    for _ in 0..(MAX_PENDING_KEY_PACKAGES - 1) {
        bob2.keypackage().expect("спам");
    }
    assert_eq!(bob2.evicted_keypackage_count(), 0, "кап не достигнут");

    let alice2 = Identity::new(b"alice").expect("alice2");
    let mut alice2_group = Session::create_group(alice2).expect("группа");
    let welcome2 = alice2_group.add_member(&surviving_kp).expect("add").welcome;
    let mut bob2_session = Session::join_from_welcome(bob2.try_clone().expect("copy"), &welcome2)
        .expect("под капом вступление обязано пройти");
    let ct = alice2_group.encrypt(b"hi").expect("encrypt");
    assert_eq!(
        bob2_session.decrypt(&ct).expect("decrypt"),
        b"hi",
        "и вступивший обязан читать, а не просто числиться"
    );
}

#[test]
fn join_frees_the_keypackage_it_consumed() {
    // The GC half. openmls deletes the claimed KeyPackage itself
    // (`keys_for_welcome` → `delete_key_package`), but in the provider that
    // received the join, and the join gets a COPY. In the singleton the consumed
    // init-key therefore stays, occupying a cap slot and surviving its
    // purpose.
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let kp = bob.keypackage().expect("kp");
    assert_eq!(bob.pending_keypackage_count(), 1);

    let alice = Identity::new(b"alice").expect("alice");
    let mut alice_group = Session::create_group(alice).expect("группа");
    let welcome = alice_group.add_member(&kp).expect("add").welcome;

    let copy = bob.try_clone().expect("copy");
    Session::join_from_welcome(copy, &welcome).expect("join");
    assert_eq!(
        bob.pending_keypackage_count(),
        1,
        "join забрал запись у КОПИИ — singleton её всё ещё держит"
    );

    let freed = bob
        .forget_welcome_keypackages(&welcome)
        .expect("forget_welcome_keypackages");
    assert_eq!(freed, 1, "Welcome тратит ровно один наш KeyPackage");
    assert_eq!(
        bob.pending_keypackage_count(),
        0,
        "потраченный init-key не имеет права занимать слот"
    );

    // Idempotence: a repeated call must neither fail nor "free" anything
    // once more (a Welcome replay arrives regularly; dedup catches it later).
    assert_eq!(bob.forget_welcome_keypackages(&welcome).expect("повтор"), 0);
}

#[test]
fn cloned_identity_carries_the_cap_state() {
    // `try_clone` goes through the snapshot, and the snapshot does not store the queue. If the
    // copy started the queue empty while the map is non-empty, the cap on it would count
    // zero, i.e. it would switch off exactly where the storage is already full.
    let me = min_identity::PrivateIdentity::generate();
    let identity = Identity::from_min_identity(&me).expect("identity");
    for _ in 0..7 {
        identity.keypackage().expect("kp");
    }
    let copy = identity.try_clone().expect("try_clone");
    assert_eq!(
        copy.pending_keypackage_count(),
        7,
        "копия обязана видеть уже лежащие в storage'е KeyPackage'и"
    );
}

/// TASK-225: `holds_keypackage` answers what a Welcome to the KeyPackage
/// would meet — held after the mint, gone after an eviction and after the
/// Welcome to it was declined.
#[test]
fn holds_keypackage_tracks_the_private_half() {
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let declined_kp = bob.keypackage().expect("kp to decline");
    let evicted_kp = bob.keypackage().expect("kp to evict");
    assert!(bob.holds_keypackage(&declined_kp).expect("held"));
    assert!(bob.holds_keypackage(&evicted_kp).expect("held"));

    let alice = Identity::new(b"alice").expect("alice");
    let mut group = Session::create_group(alice).expect("group");
    let welcome = group.add_member(&declined_kp).expect("add").welcome;
    assert_eq!(bob.forget_welcome_keypackages(&welcome).expect("forget"), 1);
    assert!(!bob.holds_keypackage(&declined_kp).expect("declined"));
    assert!(bob.holds_keypackage(&evicted_kp).expect("still held"));

    for _ in 0..MAX_PENDING_KEY_PACKAGES {
        bob.keypackage().expect("spam");
    }
    assert!(bob.evicted_keypackage_count() >= 1);
    assert!(!bob.holds_keypackage(&evicted_kp).expect("evicted"));
}
