// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S1: acceptance of offline pre-key rotation.
//!
//! The criterion follows the 2026-08-06 decisions listed in the module doc of
//! `min_ratchet::prekey_rotation`. The earlier criterion ("arm `without_meeting_over_air`
//! 0.000 → 1.000") related to the variant "hand the SPK to the node", which was cancelled by
//! decision 3 and cannot be the gate. The operative criterion measures exactly
//! what is done:
//!
//! - issuing a new key **on schedule**;
//! - accepting the old one **within the grace window**;
//! - **non-openability** of an envelope sealed to an epoch that has left the grace window.
//!
//! Each arm presents a **proof of execution**: that the transition happened
//! (`rotated_to == Some(N)`, `pruned == [N]`), not that the test "did not fail".
//! Next to every negative outcome stands a live control: a fresh key
//! that must open on the same scene.

use min_identity::PrivateIdentity;
use min_ratchet::offline_envelope::{open_offline_envelope, seal_offline_envelope};
use min_ratchet::pqxdh::{derive_static_mlkem_from_seed, OfflineDecapKey, MLKEM1024_EK_LEN};
use min_ratchet::prekey_rotation::{
    LegacyEpochZero, OfflinePrekeyStore, PrekeyPublic, PrekeyStoreError, PREKEY_EPOCH_FIRST,
    PREKEY_EPOCH_LEGACY, PREKEY_GRACE_SECS, PREKEY_OPK_COUNT, PREKEY_ROTATION_PERIOD_SECS,
    PREKEY_SLOT_SEED_LEN, PREKEY_STORE_FORMAT_VER,
};

/// Reference moment of the scene. The absolute value plays no role: all checks are
/// relative; it is fixed so the scene does not depend on the machine's clock.
const T0: u64 = 1_700_000_000;

const DEST: [u8; min_identity::ADDRESS_LEN] = [0xAB; min_identity::ADDRESS_LEN];

/// The identity and its epoch-0 key (the one derived from the identity seed).
fn legacy() -> (
    PrivateIdentity,
    OfflineDecapKey,
    [u8; MLKEM1024_EK_LEN],
    [u8; 32],
) {
    let id = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
    let (dk, ek) = derive_static_mlkem_from_seed(&id.mlkem_derivation_seed());
    let x_pub = id.public().encryption_pub_bytes();
    (id, dk, ek, x_pub)
}

fn seal_to(slot: &PrekeyPublic, body: &[u8]) -> Vec<u8> {
    seal_offline_envelope(&DEST, &slot.x25519_pub, &slot.mlkem_ek, body).expect("seal to a slot")
}

/// MAIN ARM. One envelope goes through all three states of the epoch, and every
/// transition between them is **executed**, not assumed.
#[test]
fn rotation_transition_by_deadline_grace_then_refusal() {
    let (id, legacy_dk, _legacy_ek, _legacy_x) = legacy();
    let leg = || LegacyEpochZero {
        me: &id,
        mlkem_dk: &legacy_dk,
    };

    let mut store = OfflinePrekeyStore::new(T0);
    let epoch1 = store.current();
    assert_eq!(epoch1.epoch, PREKEY_EPOCH_FIRST);
    assert_eq!(
        epoch1.valid_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS,
        "the current epoch's lifetime must be exactly T from issue"
    );

    let env1 = seal_to(&epoch1, b"epoch-1 letter");

    // ── State 1: the key is fresh ⇒ accepted (control, and the baseline) ──
    let opened = store
        .open_offline_envelope(leg(), &env1)
        .expect("fresh key must open");
    assert_eq!(opened.epoch, PREKEY_EPOCH_FIRST);
    assert_eq!(opened.dest_hash, DEST);
    assert_eq!(opened.body, b"epoch-1 letter");
    assert_eq!(
        opened.accept_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS,
        "a pair transferred under this slot expires with it (§3.2 step 5)"
    );
    assert_eq!(
        opened.x25519_pub, epoch1.x25519_pub,
        "TASK-236: the SPK the sender records the transfer on"
    );

    // ── The deadline has not passed ⇒ NO rotation. The negative half of the schedule:
    // without it "rotates on schedule" is indistinguishable from "rotates always". ──
    let early = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS - 1);
    assert!(
        !early.rotated(),
        "rotation before the deadline: rotated_to={:?}",
        early.rotated_to
    );
    assert_eq!(store.live_epochs(), vec![1]);

    // ── Transition A: the deadline passed ⇒ epoch 2 issued. Proof of execution. ──
    let rotated = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_eq!(
        rotated.rotated_to,
        Some(2),
        "rotation transition NOT executed at the deadline boundary"
    );
    assert!(
        rotated.pruned.is_empty(),
        "too early to prune: grace has not expired"
    );
    assert_eq!(store.live_epochs(), vec![1, 2]);

    let epoch2 = store.current();
    assert_eq!(epoch2.epoch, 2);
    // BOTH halves of the hybrid are rotated. If even one matched, forward secrecy
    // would hang on a single primitive.
    assert_ne!(
        epoch2.mlkem_ek, epoch1.mlkem_ek,
        "ML-KEM half did not change"
    );
    assert_ne!(
        epoch2.x25519_pub, epoch1.x25519_pub,
        "X25519 half did not change"
    );

    let env2 = seal_to(&epoch2, b"epoch-2 letter");

    // ── State 2: the old key is in the grace window ⇒ still accepted ──
    let in_grace = store
        .open_offline_envelope(leg(), &env1)
        .expect("epoch 1 must open within grace");
    assert_eq!(
        in_grace.epoch, PREKEY_EPOCH_FIRST,
        "opened with the wrong epoch ⇒ the scene is wrong"
    );
    // Control on the same scene: the fresh one is always accepted.
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("fresh key")
            .epoch,
        2
    );
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("fresh key")
            .x25519_pub,
        epoch2.x25519_pub,
        "each slot names its own SPK"
    );

    // ── Within the grace, one step before the end: there is still nothing to prune ──
    let still = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS - 1);
    assert!(
        still.pruned.is_empty(),
        "epoch 1 pruned BEFORE the end of grace: {:?}",
        still.pruned
    );
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env1)
            .expect("grace has not expired yet")
            .epoch,
        PREKEY_EPOCH_FIRST
    );

    // ── Transition B: grace expired ⇒ the seed of epoch 1 is erased. Proof of execution. ──
    let pruned = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS);
    assert_eq!(
        pruned.pruned,
        vec![PREKEY_EPOCH_FIRST],
        "prune NOT executed at the grace boundary"
    );
    assert!(
        !store.live_epochs().contains(&PREKEY_EPOCH_FIRST),
        "epoch 1 remained alive: {:?}",
        store.live_epochs()
    );

    // ── State 3: the same envelope no longer opens. This is exactly
    // forward secrecy: not "the key changed" but "the earlier one is not readable". ──
    let err = store
        .open_offline_envelope(leg(), &env1)
        .expect_err("an envelope of an epoch that left grace must NOT open");
    let msg = err.to_string();
    // Zero openings is backed by the examined-count: how many epochs were tried.
    // Without it "did not open" is indistinguishable from "there was nothing to try".
    assert!(
        msg.contains("tried 2"),
        "the refusal has no count of inspected items: {msg}"
    );

    // ── LIVE CONTROL of the negative outcome: on the same scene, with the same call,
    // the envelopes of the live epochs open. So the instrument is not broken. ──
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("epoch 2 alive")
            .epoch,
        2
    );
    let fresh = store.current();
    let env_fresh = seal_to(&fresh, b"fresh");
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env_fresh)
            .expect("a fresh key is always accepted")
            .epoch,
        fresh.epoch
    );
}

/// The point of the whole task: the slots are **not derived** from the identity seed, so
/// a leak of the mnemonic does not reveal them.
#[test]
fn own_prekey_slots_are_not_derivable_from_identity_seed() {
    let (_id, _dk, legacy_ek, legacy_x) = legacy();

    let store = OfflinePrekeyStore::new(T0);
    let slot = store.current();
    assert_ne!(
        slot.mlkem_ek, legacy_ek,
        "the slot matched the identity-derived one"
    );
    assert_ne!(
        slot.x25519_pub, legacy_x,
        "the slot's X25519 is the identity key"
    );

    // An identity RESTORED from the same two seeds (exactly what the
    // recovery mnemonic gives), and its epoch-0 key.
    let restored = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
    let (restored_dk, restored_ek) =
        derive_static_mlkem_from_seed(&restored.mlkem_derivation_seed());
    assert_eq!(
        restored_ek, legacy_ek,
        "recovery did not reproduce the epoch 0 key ⇒ the scene is wrong"
    );

    let env_slot = seal_to(&slot, b"after-rotation");
    assert!(
        open_offline_envelope(&restored, &restored_dk, &env_slot).is_err(),
        "mnemonic opened an envelope sealed to the slot ⇒ FS absent"
    );

    // CONTROL: the same restored key on the same scene opens the envelope of
    // epoch 0. The negation above is about the slot, not about a broken instrument.
    let env_legacy = seal_offline_envelope(&DEST, &legacy_x, &legacy_ek, b"before-rotation")
        .expect("seal of epoch 0");
    let (dh, body) = open_offline_envelope(&restored, &restored_dk, &env_legacy)
        .expect("control: epoch 0 must open with the recovered identity");
    assert_eq!(dh, DEST);
    assert_eq!(body, b"before-rotation");
}

/// Epoch 0 remains **decrypt-only**: it is not announced, but it opens mail
/// left hanging on the node before the transition. This is the condition of a free cutover.
#[test]
fn epoch_zero_stays_decrypt_only_through_the_store() {
    let (id, legacy_dk, legacy_ek, legacy_x) = legacy();
    let mut store = OfflinePrekeyStore::new(T0);

    let env_legacy = seal_offline_envelope(&DEST, &legacy_x, &legacy_ek, b"parked-on-node")
        .expect("seal of epoch 0");

    let opened = store
        .open_offline_envelope(
            LegacyEpochZero {
                me: &id,
                mlkem_dk: &legacy_dk,
            },
            &env_legacy,
        )
        .expect("epoch 0 must open");
    assert_eq!(
        opened.epoch, PREKEY_EPOCH_LEGACY,
        "opened not via fallback ⇒ we are reading the wrong path"
    );
    assert_eq!(opened.body, b"parked-on-node");
    assert_eq!(opened.accept_until, 0, "epoch 0 bounds no pair");
    assert_eq!(opened.x25519_pub, legacy_x, "opened by the identity key");

    // It is NOT this one that gets announced: the current epoch is its own, and after rotation too.
    assert_ne!(store.current().mlkem_ek, legacy_ek);
    store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_ne!(store.current().mlkem_ek, legacy_ek);

    // And the fallback survives rotation: the same mail opens after it too.
    assert_eq!(
        store
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                &env_legacy,
            )
            .expect("epoch 0 alive after rotation")
            .epoch,
        PREKEY_EPOCH_LEGACY
    );
}

/// The store survives a restart: the slots are Tier-1 bytes, and after loading the same
/// envelopes open with the same epochs. Without this, rotation would lose mail on
/// every restart.
#[test]
fn store_bytes_round_trip_preserves_live_epochs() {
    let (id, legacy_dk, _ek, _x) = legacy();
    let mut store = OfflinePrekeyStore::new(T0);
    let env1 = seal_to(&store.current(), b"before-restart");
    let rotated = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_eq!(rotated.rotated_to, Some(2), "scene: rotation not executed");

    // TASK-302: the type is the claim: the seeds zero on drop.
    let bytes: zeroize::Zeroizing<Vec<u8>> = store.to_bytes();
    // Format: ver(1) ‖ opk_count(1) ‖ count(2) ‖ 2 × [epoch(4) ‖ issued_at(8) ‖ seed(32)]
    assert_eq!(bytes.len(), 4 + 2 * (4 + 8 + PREKEY_SLOT_SEED_LEN));
    assert_eq!(bytes[0], PREKEY_STORE_FORMAT_VER);
    // Decision 2: the counter N lives in the format, although today it is zero.
    assert_eq!(bytes[1], PREKEY_OPK_COUNT);
    assert_eq!(store.opk_count(), 0);

    let back = OfflinePrekeyStore::from_bytes(&bytes).expect("round-trip");
    assert_eq!(back.live_epochs(), vec![1, 2]);
    assert_eq!(back.current().mlkem_ek, store.current().mlkem_ek);
    assert_eq!(back.current().x25519_pub, store.current().x25519_pub);
    assert_eq!(back.current().valid_until, store.current().valid_until);
    assert_eq!(
        back.open_offline_envelope(
            LegacyEpochZero {
                me: &id,
                mlkem_dk: &legacy_dk,
            },
            &env1,
        )
        .expect("epoch 1 envelope opens after reload")
        .epoch,
        PREKEY_EPOCH_FIRST
    );
}

/// Fail-closed on parse: broken bytes give a refusal, not "as much as could be parsed".
#[test]
fn store_bytes_are_fail_closed() {
    let store = OfflinePrekeyStore::new(T0);
    let good = store.to_bytes();
    // Control: uncorrupted bytes parse: the instrument is alive.
    assert_eq!(
        OfflinePrekeyStore::from_bytes(&good)
            .expect("control")
            .live_epoch_count(),
        1
    );

    let mut bad_ver = good.clone();
    bad_ver[0] = PREKEY_STORE_FORMAT_VER.wrapping_add(1);
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(&bad_ver),
        Err(PrekeyStoreError::UnsupportedVersion { .. })
    ));

    let truncated = &good[..good.len() - 1];
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(truncated),
        Err(PrekeyStoreError::BadLength { .. })
    ));

    let mut zero_slots = good.clone();
    zero_slots[2] = 0;
    zero_slots[3] = 0;
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(&zero_slots),
        Err(PrekeyStoreError::Empty)
    ));
}

/// The deadlines are those decided on 2026-08-06. A literal tripwire: the test checks
/// the values against NUMBERS, not against the constants themselves, otherwise it would follow any
/// edit of them and would not turn red on a change of decision.
#[test]
fn rotation_period_and_grace_match_the_decision() {
    assert_eq!(PREKEY_ROTATION_PERIOD_SECS, 604_800, "T must be 7 days");
    assert_eq!(PREKEY_GRACE_SECS, 1_209_600, "G must be 14 days");
    assert_eq!(PREKEY_OPK_COUNT, 0, "N must be 0 (decision 2)");
}

/// `plans/pq-pair-envelope.md` §3.0 "B's clock went backwards": a slot issued
/// further than `PAIR_CLOCK_SKEW_SECS` ahead of the clock is re-issued at once, not
/// after `T`. The previous slot opens until its `accept_until`: forward secrecy is
/// deferred by the amount of the shift, and this is named.
#[test]
fn a_slot_issued_ahead_of_the_clock_past_the_skew_is_reissued_at_once() {
    use min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS;
    let (id, legacy_dk, _ek, _x) = legacy();
    let ahead = T0 + 3 * 24 * 60 * 60;
    let mut store = OfflinePrekeyStore::new(ahead);
    let env1 = seal_to(&store.current(), b"sealed-to-the-future-slot");

    let rotated = store.rotate_if_due(T0);
    assert_eq!(rotated.rotated_to, Some(2), "reissued at once");
    assert!(rotated.pruned.is_empty());
    assert_eq!(
        store.current().valid_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS,
        "the new slot is dated by the clock as it is"
    );
    assert_eq!(store.live_epochs(), vec![1, 2]);
    assert_eq!(
        store
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                &env1,
            )
            .expect("the slot from the future still opens")
            .epoch,
        PREKEY_EPOCH_FIRST
    );
    assert!(
        !store.rotate_if_due(T0).rotated(),
        "idempotent: the new slot is not ahead"
    );

    let mut within = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS);
    assert!(
        !within.rotate_if_due(T0).rotated(),
        "a slot within the skew is not reissued"
    );
    assert!(
        within.rotate_if_due(T0 - 1).rotated(),
        "one second past it is"
    );
}

/// §7.3 "dead SPK", step 4g: an epoch issued in memory while the store
/// was locked is laid over the disk on top of the slots that were already there, not
/// instead of them. Envelopes to the earlier slots open; the epoch issued in memory
/// becomes the current one under the next number.
#[test]
fn slots_issued_in_memory_are_laid_over_the_slots_on_disk() {
    let (id, legacy_dk, _ek, _x) = legacy();
    let mut disk = OfflinePrekeyStore::new(T0);
    disk.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    let env_disk = seal_to(&disk.current(), b"to-a-slot-on-disk");
    let memory = OfflinePrekeyStore::new(T0 + PREKEY_ROTATION_PERIOD_SECS + 60);
    let env_memory = seal_to(&memory.current(), b"to-the-slot-in-memory");
    let memory_key = memory.current().mlkem_ek;

    let merged = memory.laid_over(disk);
    assert_eq!(merged.live_epochs(), vec![1, 2, 3]);
    assert_eq!(
        merged.current().mlkem_ek,
        memory_key,
        "the memory slot is current"
    );
    assert_eq!(merged.current().epoch, 3, "under the next number");
    for (env, want) in [(&env_disk, 2), (&env_memory, 3)] {
        let opened = merged
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                env,
            )
            .expect("opens after the merge");
        assert_eq!(opened.epoch, want);
    }
}
