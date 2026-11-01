// SPDX-License-Identifier: Apache-2.0
//! TASK-498: a meta message that needs the DEK to apply (an edit, a
//! reaction, a channel post, a roster message) and arrives while SEC-9 has
//! the store locked. It is proved to its sender, so nothing resends it: it
//! must be applied after the unlock, not dropped by the live apply.
//!
//! The printing is evidence of execution (each path and class reached its
//! verdict), not a debug trace; `print_stdout` is lifted for this module.
#![allow(clippy::print_stdout)]

use super::*;
use crate::handlers::{no_stamp_gate, under_test_pair};
use min_store::roster::RosterPolicy;

const DEK: [u8; 32] = [0x49; 32];
const NOW_S: u64 = 1_800_000_000;
const MSG_TS: f64 = NOW_S as f64;

#[derive(Clone, Copy, Debug)]
enum Path {
    Single,
    Carried,
}

struct Scene {
    alice: PrivateIdentity,
    alice_lxmf: Destination,
    bob: Arc<PrivateIdentity>,
    bob_lxmf: Destination,
    table: PathTable,
    store: min_store::Store,
    background_delivery: bool,
}

/// What one delivery left: the sender's proof, and a "new message"
/// notification (`BackgroundMessageSpooled`).
struct Delivered {
    accepted: bool,
    notified: bool,
}

impl Scene {
    fn new() -> Self {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &min_packet::AnnouncePacket::build(
                &alice,
                &alice_lxmf,
                crate::handlers::past_stamp(0x49),
                b"",
            ),
            alice.public(),
        );
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock(DEK);
        Self {
            alice,
            alice_lxmf,
            bob: Arc::new(bob),
            bob_lxmf,
            table,
            store,
            background_delivery: true,
        }
    }

    fn clock() -> Clock {
        Clock::virtual_paused(NOW_S * 1000)
    }

    /// Deliver `wire` by `path` and do what the node loop does with the
    /// outcome: apply it live. Returns whether the sender got its proof
    /// (single packet) or its acceptance (over a Link).
    fn deliver(&self, path: Path, wire: &[u8]) -> bool {
        self.deliver_seen(path, wire).accepted
    }

    fn deliver_seen(&self, path: Path, wire: &[u8]) -> Delivered {
        let outcome = match path {
            Path::Single => {
                let (data, mut pairs) =
                    under_test_pair(&self.bob, self.bob_lxmf.hash, self.alice_lxmf.hash, wire);
                let out = crate::handlers::handle_incoming_data_paired(
                    Self::clock(),
                    &data,
                    &self.bob,
                    &self.bob_lxmf.hash,
                    None,
                    &self.table,
                    Some(&self.store),
                    self.background_delivery,
                    &no_stamp_gate(),
                    &mut crate::nonce_cache::NonceTracker::new(),
                    Some(&mut pairs),
                );
                let seen = Delivered {
                    accepted: !out.proofs.is_empty(),
                    notified: out.spooled_sender.is_some(),
                };
                (seen, out.lxmf)
            }
            Path::Carried => {
                let lxmf = crate::handlers::ingest_link_lxmf(
                    Self::clock(),
                    wire,
                    &self.table,
                    Some(&self.store),
                    &self.bob,
                    self.background_delivery,
                    None,
                )
                .expect("verified");
                let seen = Delivered {
                    accepted: !lxmf.not_stored,
                    notified: lxmf.spooled_sender.is_some(),
                };
                (seen, Some(lxmf))
            }
        };
        let (seen, lxmf) = outcome;
        if let Some(lxmf) = lxmf {
            if lxmf.spooled_sender.is_none() && !lxmf.not_stored {
                emit_lxmf_or_apply_receipt(Self::clock(), &None, &self.store, &self.bob, lxmf);
            }
        }
        seen
    }

    async fn unlock(mut self) -> Self {
        let store = std::mem::take(&mut self.store);
        self.store = handle_dek_unlock(
            Self::clock(),
            DEK.into(),
            Arc::clone(&self.bob),
            store,
            &None,
        )
        .await;
        self
    }
}

/// Both receive paths: a stored DM of alice, the store locked, her edit of
/// it arrives and is accepted. After the unlock the edit is in the row.
#[tokio::test(start_paused = true)]
async fn an_edit_received_while_locked_is_applied_after_unlock() {
    let mut lost = Vec::new();
    for path in [Path::Single, Path::Carried] {
        let mut scene = Scene::new();
        let dm = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, MSG_TS, b"before");
        assert!(
            scene.deliver(path, &dm),
            "{path:?}: control, the DM is accepted"
        );
        assert_eq!(
            scene.store.inbox_list(10).unwrap().len(),
            1,
            "{path:?}: control, the DM is stored"
        );

        scene.store.lock();
        let edit = min_lxmf::build_edit_message(
            &scene.alice,
            scene.bob_lxmf.hash,
            MSG_TS + 5.0,
            MSG_TS,
            "after",
        );
        let accepted = scene.deliver(path, &edit);
        scene = scene.unlock().await;
        let edited = scene
            .store
            .inbox_edit_of(scene.alice_lxmf.hash, MSG_TS)
            .unwrap()
            .map(|(text, _)| text);
        println!("{path:?}: accepted={accepted} edit after unlock={edited:?}");
        if accepted && edited.as_deref() != Some(&b"after"[..]) {
            lost.push(path);
        }
    }
    assert!(
        lost.is_empty(),
        "an edit accepted under a locked store is gone after the unlock on: {lost:?}"
    );
}

/// The same rule for a channel post: accepted under a locked store, it is
/// in the channel's history after the unlock.
#[tokio::test(start_paused = true)]
async fn a_channel_post_received_while_locked_is_kept_after_unlock() {
    let mut lost = Vec::new();
    for path in [Path::Single, Path::Carried] {
        let mut scene = Scene::new();
        let rid = scene
            .store
            .roster_create(
                &scene.alice.public_hybrid_bytes(),
                "ch",
                RosterPolicy::Group,
                1,
            )
            .unwrap();
        scene.store.lock();
        let post = min_lxmf::build_channel_post(
            &scene.alice,
            scene.bob_lxmf.hash,
            MSG_TS,
            b"post",
            &hex::encode(rid),
        );
        let accepted = scene.deliver(path, &post);
        scene = scene.unlock().await;
        let kept = scene.store.roster_posts_count(&rid).unwrap();
        println!("{path:?}: accepted={accepted} posts after unlock={kept}");
        if accepted && kept != 1 {
            lost.push(path);
        }
    }
    assert!(
        lost.is_empty(),
        "a channel post accepted under a locked store is gone after the unlock on: {lost:?}"
    );
}

/// The rule, by class, on both paths: under a locked store a meta message
/// whose apply needs the DEK is spooled, proved and announced to nobody;
/// one that applies under a lock is not spooled.
#[tokio::test(start_paused = true)]
async fn the_meta_messages_deferred_under_a_lock_are_those_needing_the_dek() {
    type Build = fn(&PrivateIdentity, [u8; ADDRESS_LEN]) -> Vec<u8>;
    const TS: f64 = MSG_TS + 1.0;
    const RID: &str = "52525252525252525252525252525252";
    let cases: [(&str, Build, bool); 11] = [
        (
            "edit",
            |a, to| min_lxmf::build_edit_message(a, to, TS, MSG_TS, "x"),
            true,
        ),
        (
            "reaction",
            |a, to| min_lxmf::build_reaction(a, to, TS, MSG_TS, "+"),
            true,
        ),
        (
            "channel post",
            |a, to| min_lxmf::build_channel_post(a, to, TS, b"p", RID),
            true,
        ),
        (
            "roster leave",
            |a, to| min_lxmf::build_roster_leave(a, to, TS, RID),
            true,
        ),
        (
            "roster remove",
            |a, to| min_lxmf::build_roster_remove(a, to, TS, RID, &"ab".repeat(64)),
            true,
        ),
        (
            "roster join",
            |a, to| {
                min_lxmf::build_roster_join(a, to, TS, RID, &[7; min_lxmf::ROSTER_JOIN_SIG_LEN])
            },
            true,
        ),
        (
            "roster invite",
            |a, to| min_lxmf::build_roster_invite(a, to, TS, b"inv"),
            true,
        ),
        (
            "read receipt",
            |a, to| min_lxmf::build_read_receipt(a, to, TS, MSG_TS),
            false,
        ),
        (
            "delivery ack",
            |a, to| min_lxmf::build_delivery_ack(a, to, TS, &[3; 16]),
            false,
        ),
        (
            "delete",
            |a, to| min_lxmf::build_delete_message(a, to, TS, MSG_TS),
            false,
        ),
        ("typing", |a, to| min_lxmf::build_typing(a, to, TS), false),
    ];
    let mut wrong = Vec::new();
    for path in [Path::Single, Path::Carried] {
        for (name, build, deferred) in cases {
            let mut scene = Scene::new();
            let wire = build(&scene.alice, scene.bob_lxmf.hash);
            scene.store.lock();
            let seen = scene.deliver_seen(path, &wire);
            let spooled = scene.store.spool_count().unwrap() == 1;
            println!(
                "{path:?} {name}: accepted={} notified={} spooled={spooled}",
                seen.accepted, seen.notified
            );
            if spooled != deferred || !seen.accepted || seen.notified {
                wrong.push(format!("{path:?} {name}"));
            }
        }
    }
    assert!(wrong.is_empty(), "the deferral rule broke on: {wrong:?}");
}

/// With background delivery off a locked store keeps nothing, so a meta
/// message it cannot apply is not proved: the sender's retry lands after
/// the unlock, as for a DM.
#[tokio::test(start_paused = true)]
async fn a_deferred_meta_message_without_background_delivery_is_not_proved() {
    let mut proved = Vec::new();
    for path in [Path::Single, Path::Carried] {
        let mut scene = Scene::new();
        scene.background_delivery = false;
        scene.store.lock();
        let edit = min_lxmf::build_edit_message(
            &scene.alice,
            scene.bob_lxmf.hash,
            MSG_TS + 5.0,
            MSG_TS,
            "after",
        );
        if scene.deliver(path, &edit) {
            proved.push(path);
        }
        assert_eq!(
            scene.store.spool_count().unwrap(),
            0,
            "{path:?}: nothing spooled"
        );
    }
    assert!(proved.is_empty(), "proved with nothing kept on: {proved:?}");
}
