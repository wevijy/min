// SPDX-License-Identifier: Apache-2.0
//! TASK-686: a message whose `min:need` names a feature this build does not
//! know is kept as a row with nothing to show (the interface draws it as
//! "needs a newer version of Min"), not taken as the meta message it would
//! otherwise be. The edit it carried is gone by then (`min_lxmf::parse`), so
//! the node has nothing to apply: `an_edit_needing_an_unknown_feature_is_not_applied`.
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::pair_registry::{InboundPair, SenderTrust};

const NOW_S: u64 = 1_800_000_000;
const SEED: [u8; 32] = [0x6C; 32];
const MSG_TS: f64 = NOW_S as f64;

struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    bob_lxmf: Destination,
    table: PathTable,
    store: min_store::Store,
    registry: PairRegistry,
    nonces: NonceTracker,
}

impl Scene {
    fn new() -> Self {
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
    fn take_single(&mut self, wire: &[u8]) -> LxmfOutcome {
        let token = min_crypto::pair_envelope::seal(
            &self.bob.public(),
            &SEED,
            min_lxmf::opportunistic_body(wire),
        );
        let data = DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE);
        let out = handle_incoming_data_paired(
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
        );
        assert!(!out.proofs.is_empty(), "delivered and proved");
        out.lxmf.expect("verified and delivered")
    }

    /// One delivery of `wire` over a Link (a Resource or the secure app path).
    fn take_carried(&mut self, wire: &[u8]) -> LxmfOutcome {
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

    fn edit(&self, need: &[&str]) -> Vec<u8> {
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
    fn rows(&self) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        self.store
            .inbox_list(10)
            .unwrap()
            .into_iter()
            .map(|r| (r.content, r.edit_content))
            .collect()
    }
}

/// Both receive paths, each on its own store: Alice's message, then her edit
/// of it. Needing an unknown feature, the edit is a row of its own with
/// nothing in it, and it carries no edit up; without the mark (control) it
/// is a meta message and writes no row.
#[tokio::test(start_paused = true)]
async fn an_edit_needing_an_unknown_feature_is_kept_as_an_empty_row() {
    type Take = fn(&mut Scene, &[u8]) -> LxmfOutcome;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let mut probed = 0;
    for (path, take) in paths {
        for (need, rows_after) in [(&["x"][..], 2usize), (&[][..], 1usize)] {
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
                assert!(
                    rows.iter().any(|(c, e)| c.is_empty() && e.is_none()),
                    "{path}: its row has nothing to show"
                );
            }
            probed += 1;
        }
    }
    assert_eq!(probed, 4, "execution note: both paths, both arms");
}
