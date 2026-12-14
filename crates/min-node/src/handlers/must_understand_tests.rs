// SPDX-License-Identifier: Apache-2.0
//! TASK-686: a message whose `min:need` names a feature this build does not
//! know, and that has a body, is kept as a row with nothing to show (the
//! interface draws it as "needs a newer version of Min"); one with no body
//! is meta and writes no row (TASK-700). The edit it carried is gone by
//! then (`min_lxmf::parse`), so the node has nothing to apply:
//! `an_edit_needing_an_unknown_feature_is_not_applied`.
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::pair_registry::{InboundPair, SenderTrust};

const NOW_S: u64 = 1_800_000_000;
const SEED: [u8; 32] = [0x6C; 32];
pub(crate) const MSG_TS: f64 = NOW_S as f64;

/// Bob's receive side, both paths; the node's dispatcher tests drive it too
/// (`node::app_recv::tests`).
pub(crate) struct Scene {
    pub(crate) alice: PrivateIdentity,
    pub(crate) bob: PrivateIdentity,
    pub(crate) bob_lxmf: Destination,
    table: PathTable,
    pub(crate) store: min_store::Store,
    registry: PairRegistry,
    nonces: NonceTracker,
}

impl Scene {
    pub(crate) fn new() -> Self {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x13), b""),
            alice.public(),
        );
        let mut registry = PairRegistry::default();
        registry.accept_inbound(
            InboundPair {
                sender: alice_lxmf.hash,
                seed: Zeroizing::new(SEED),
                established_at: NOW_S - 60,
                expires_at: NOW_S + 3600,
                trust: SenderTrust::Contact,
                last_used: NOW_S - 60,
            },
            NOW_S - 60,
        );
        Self {
            alice,
            bob,
            bob_lxmf,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
            registry,
            nonces: NonceTracker::new(),
        }
    }

    /// One delivery of `wire` as a single packet under the pair.
    pub(crate) fn take_single(&mut self, wire: &[u8]) -> LxmfOutcome {
        let out = self.offer_single(wire);
        assert!(!out.proofs.is_empty(), "delivered and proved");
        out.lxmf.expect("verified and delivered")
    }

    /// [`Self::take_single`] with the outcome as the handler gave it: a
    /// locked store spools the message and tells no `lxmf` now (TASK-751).
    pub(crate) fn offer_single(&mut self, wire: &[u8]) -> crate::events::DataOutcome {
        let token = min_crypto::pair_envelope::seal(
            &self.bob.public(),
            &SEED,
            min_lxmf::opportunistic_body(wire),
        );
        let data = DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE);
        handle_incoming_data_paired(
            Clock::virtual_paused(NOW_S * 1000),
            &data,
            &self.bob,
            &self.bob_lxmf.hash,
            None,
            &self.table,
            Some(&self.store),
            true,
            &no_stamp_gate(),
            &mut self.nonces,
            Some(&mut self.registry),
        )
    }

    /// One delivery of `wire` over a Link (a Resource or the secure app path).
    pub(crate) fn take_carried(&mut self, wire: &[u8]) -> LxmfOutcome {
        ingest_link_lxmf(
            Clock::virtual_paused(NOW_S * 1000),
            wire,
            &self.table,
            Some(&self.store),
            &self.bob,
            true,
            None,
        )
        .expect("verified and delivered")
    }

    pub(crate) fn edit(&self, need: &[&str]) -> Vec<u8> {
        min_lxmf::build_edit_message_needing(
            &self.alice,
            self.bob_lxmf.hash,
            MSG_TS + 10.0,
            MSG_TS,
            "new",
            need,
        )
    }

    /// The inbox as `(content, edit)` per row.
    pub(crate) fn rows(&self) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        self.store
            .inbox_list(10)
            .unwrap()
            .into_iter()
            .map(|r| (r.content, r.edit_content))
            .collect()
    }
}

/// Both receive paths, each on its own store: Alice's message, then her edit
/// of it. Needing an unknown feature, the edit carries no edit up and
/// leaves the message as it was; without the mark (control) it is applied.
/// Neither writes a row of its own: TASK-686 kept the marked one as an
/// empty row, which TASK-700 (3) took out
/// (`a_not_understood_meta_message_writes_no_chat_row`).
#[tokio::test(start_paused = true)]
async fn an_edit_needing_an_unknown_feature_leaves_the_message_as_it_was() {
    type Take = fn(&mut Scene, &[u8]) -> LxmfOutcome;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let mut probed = 0;
    for (path, take) in paths {
        for (need, rows_after) in [(&["x"][..], 1usize), (&[][..], 1usize)] {
            let mut scene = Scene::new();
            let message = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, MSG_TS, b"original");
            take(&mut scene, &message);
            let edit = scene.edit(need);
            let outcome = take(&mut scene, &edit);
            let rows = scene.rows();
            assert_eq!(rows.len(), rows_after, "{path} need={need:?}: rows");
            assert!(
                rows.iter()
                    .any(|(c, e)| c.as_slice() == b"original" && e.is_none()),
                "{path} need={need:?}: the message is not edited here"
            );
            if need.is_empty() {
                assert!(outcome.edit_ref.is_some(), "{path}: control, an edit");
            } else {
                assert!(
                    outcome.edit_ref.is_none() && outcome.content.is_empty(),
                    "{path}: nothing of it goes up"
                );
            }
            probed += 1;
        }
    }
    assert_eq!(probed, 4, "execution note: both paths, both arms");
}

/// TASK-700 (3): a marked message with no body — no title, text or
/// attachment, as every meta message of this build is — writes no row in
/// the chat with its sender, and the dispatcher takes it as meta (it tells
/// nothing up: `an_edit_needing_an_unknown_feature_is_not_applied`). The mark empties a group
/// message, an edit or a receipt to nothing that has a place to be shown,
/// and its stub in the 1-1 chat named a sender the user may not even know.
/// The control is a marked message with text: its row stays, the stub's
/// place. Both receive paths, each arm on a fresh store after one message
/// from Alice.
#[tokio::test(start_paused = true)]
async fn a_not_understood_meta_message_writes_no_chat_row() {
    type Take = fn(&mut Scene, &[u8]) -> LxmfOutcome;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let mut probed = 0;
    for (path, take) in paths {
        for (arm, rows_after) in [("group message", 1usize), ("edit", 1), ("text", 2)] {
            let mut scene = Scene::new();
            let message = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, MSG_TS, b"original");
            take(&mut scene, &message);
            let marked = match arm {
                "group message" => min_lxmf::build_mls_app_msg_needing(
                    &scene.alice,
                    scene.bob_lxmf.hash,
                    MSG_TS + 10.0,
                    &[0x47; 16],
                    b"ciphertext",
                    &["x"],
                ),
                "edit" => scene.edit(&["x"]),
                _ => min_lxmf::build_message_needing(
                    &scene.alice,
                    scene.bob_lxmf.hash,
                    MSG_TS + 10.0,
                    "text",
                    &["x"],
                ),
            };
            let outcome = take(&mut scene, &marked);
            assert_eq!(
                (scene.rows().len(), outcome.not_understood_meta),
                (rows_after, rows_after == 1),
                "{path} {arm}: (rows in the chat, taken as a meta message)"
            );
            probed += 1;
        }
    }
    assert_eq!(probed, 6, "execution note: both paths, three arms");
}
