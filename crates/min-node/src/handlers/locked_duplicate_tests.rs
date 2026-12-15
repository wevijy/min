// SPDX-License-Identifier: Apache-2.0
//! TASK-506: a second copy of a stored DM that arrives while the store is
//! locked (a resend after a lost ACK, a storage node's copy on top of the
//! direct delivery) is a duplicate: proved, not spooled, and no "new
//! message" notification.
use super::*;
use min_identity::{Destination, PrivateIdentity};

const NOW_S: u64 = 1_800_000_000;
const DEK: [u8; 32] = [0x50; 32];

struct Scene {
    alice: PrivateIdentity,
    alice_lxmf: Destination,
    bob: PrivateIdentity,
    bob_lxmf: Destination,
    table: PathTable,
    store: min_store::Store,
}

/// What one copy left: proved, a notification, and the duplicate mark.
#[derive(Debug, PartialEq)]
struct Seen {
    proved: bool,
    notified: bool,
    duplicate: bool,
}

impl Scene {
    fn new() -> Self {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x50), b""),
            alice.public(),
        );
        let mut store = min_store::Store::open_in_memory().unwrap();
        store.unlock(DEK);
        Self {
            alice,
            alice_lxmf,
            bob,
            bob_lxmf,
            table,
            store,
        }
    }

    fn single(&self, wire: &[u8]) -> Seen {
        let (data, mut pairs) =
            under_test_pair(&self.bob, self.bob_lxmf.hash, self.alice_lxmf.hash, wire);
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
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        Seen {
            proved: !out.proofs.is_empty(),
            notified: out.spooled_sender.is_some(),
            duplicate: out.lxmf.is_some_and(|l| l.duplicate),
        }
    }

    fn carried(&self, wire: &[u8]) -> Seen {
        let lxmf = ingest_link_lxmf(
            Clock::virtual_paused(NOW_S * 1000),
            wire,
            &self.table,
            Some(&self.store),
            &self.bob,
            true,
            None,
        )
        .expect("verified");
        Seen {
            proved: !lxmf.not_stored,
            notified: lxmf.spooled_sender.is_some(),
            duplicate: lxmf.duplicate,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_duplicate_on_a_locked_store_is_proved_not_spooled_nor_notified() {
    type Take = fn(&Scene, &[u8]) -> Seen;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::single),
        ("over a Link", Scene::carried),
    ];
    let mut wrong = Vec::new();
    for (path, take) in paths {
        let mut scene = Scene::new();
        let wire = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, NOW_S as f64, b"once");
        let first = take(&scene, &wire);
        assert_eq!(
            first,
            Seen {
                proved: true,
                notified: false,
                duplicate: false
            },
            "{path}: control, the first copy is stored and proved"
        );
        scene.store.lock();
        let second = take(&scene, &wire);
        let spooled = scene.store.spool_count().unwrap();
        if second
            != (Seen {
                proved: true,
                notified: false,
                duplicate: true,
            })
            || spooled != 0
        {
            wrong.push(format!("{path}: {second:?}, spool rows {spooled}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a duplicate on a locked store was spooled or announced: {wrong:?}"
    );
}

/// TASK-756: both copies arrive while the store is locked (the app in the
/// background, the sender resending until it sees a proof). The first is
/// spooled and announced; the second is a duplicate: proved, not spooled,
/// and no second "new message" (emulator: one CLI message counted five
/// times, `target/gate-logs/an756/`).
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_spooled_message_is_proved_not_spooled_nor_notified() {
    type Take = fn(&Scene, &[u8]) -> Seen;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::single),
        ("over a Link", Scene::carried),
    ];
    let mut wrong = Vec::new();
    for (path, take) in paths {
        let mut scene = Scene::new();
        scene.store.lock();
        let wire = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, NOW_S as f64, b"once");
        let first = take(&scene, &wire);
        assert_eq!(
            first,
            Seen {
                proved: true,
                notified: true,
                duplicate: false
            },
            "{path}: control, the first copy on a locked store is spooled, proved and announced"
        );
        let second = take(&scene, &wire);
        let spooled = scene.store.spool_count().unwrap();
        if second
            != (Seen {
                proved: true,
                notified: false,
                duplicate: true,
            })
            || spooled != 1
        {
            wrong.push(format!("{path}: {second:?}, spool rows {spooled}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a copy of a spooled message was spooled or announced again: {wrong:?}"
    );
}
