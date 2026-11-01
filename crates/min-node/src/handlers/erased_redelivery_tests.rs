// SPDX-License-Identifier: Apache-2.0
//! TASK-490: a copy of a message erased here brings back nothing it named.
//! The inbox refuses the copy (TASK-417); the file its reference names,
//! and the pull of it, must not be written on the way to that refusal.
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::pair_registry::{InboundPair, SenderTrust};
use min_store::erase::ChatMessage;

const NOW_S: u64 = 1_800_000_000;
const SEED: [u8; 32] = [0x5B; 32];
const FILE_ID: [u8; 32] = [1; 32];

struct Scene {
    alice: PrivateIdentity,
    alice_lxmf: Destination,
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
            &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x12), b""),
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
            alice_lxmf,
            bob,
            bob_lxmf,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
            registry,
            nonces: NonceTracker::new(),
        }
    }

    /// The signed wire of one message that refers to a file.
    fn wire(&self) -> Vec<u8> {
        let file =
            min_lxmf::FileRef::new(FILE_ID, [2; 32], [3; 32], 9_000, "a.bin", "application/x-a")
                .unwrap();
        min_lxmf::build_with_attach(
            &self.alice,
            self.bob_lxmf.hash,
            NOW_S as f64,
            b"see file",
            None,
            None,
            None,
            min_lxmf::Attach::Reference(&file),
        )
    }

    /// One delivery of `wire` as a single packet under the pair: each call
    /// seals afresh, as a resend does.
    fn take_single(&mut self, wire: &[u8]) -> bool {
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
        assert!(
            !out.proofs.is_empty(),
            "the copy reached the store and is proved"
        );
        out.lxmf.expect("verified and delivered").duplicate
    }

    /// One delivery of `wire` over a Link (a Resource or the secure app path).
    fn take_carried(&mut self, wire: &[u8]) -> bool {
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
        .duplicate
    }

    fn file_known(&self) -> (bool, bool) {
        (
            self.store.file_info(&FILE_ID).unwrap().is_some(),
            self.store.file_transfer(&FILE_ID).unwrap().is_some(),
        )
    }

    fn erase(&self) {
        let erased = self
            .store
            .erase_direct(
                self.alice_lxmf.hash,
                &ChatMessage::ReceivedAt(NOW_S as f64),
                false,
                (NOW_S * 1000) as i64,
            )
            .unwrap();
        assert_eq!(erased.rows, 1, "the scene erased the stored message");
    }
}

/// Both receive paths, each on its own store: receive, erase, receive the
/// same wire again. The copy is acknowledged, and the file stays gone.
#[tokio::test(start_paused = true)]
async fn a_redelivered_erased_message_does_not_bring_its_file_back() {
    type Take = fn(&mut Scene, &[u8]) -> bool;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let mut came_back = Vec::new();
    for (path, take) in paths {
        let mut scene = Scene::new();
        let wire = scene.wire();
        assert!(!take(&mut scene, &wire), "{path}: the first copy is new");
        assert_eq!(
            scene.file_known(),
            (true, true),
            "{path}: control, a delivered reference records the file and its pull"
        );
        assert!(
            scene.store.take_file_offered(),
            "{path}: control, the pull was offered"
        );

        scene.erase();
        assert_eq!(
            scene.file_known(),
            (false, false),
            "{path}: erase took the file"
        );

        assert!(
            take(&mut scene, &wire),
            "{path}: the copy is refused as already handled"
        );
        let (file, pull) = scene.file_known();
        if file || pull || scene.store.take_file_offered() {
            came_back.push(path);
        }
    }
    assert!(
        came_back.is_empty(),
        "the erased message's file or its pull came back with a copy on: {came_back:?}"
    );
}
