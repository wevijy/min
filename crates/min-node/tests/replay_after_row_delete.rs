// SPDX-License-Identifier: Apache-2.0
//! `DELIV-REPLAY-AFTER-ROW-DELETE`: a delivered message does NOT come back again
//! after the `inbox` row has been deleted.
//!
//! Why the test is built exactly this way. The only dedup of the opportunistic path was
//! the UNIQUE index on `inbox.msg_hash` (migration 0022), and the key of this index
//! lives INSIDE the row. While the row is in place, a repeat is caught by it — so
//! the scene 'the packet was submitted twice' proves nothing, and would have passed
//! even before the fix.
//! Only the scene 'delivered → the ROW was DELETED → the same packet submitted' proves it:
//! the dedup key disappeared together with the row, and the packet passed again.
//!
//! Three paths delete the row, and each is checked separately:
//!   * TTL of ephemerals  — `Store::purge_expired`   (`ephemeral.rs`)
//!   * deleting a conversation — `Store::forget_contact` (`contact.rs`)
//!   * retention cap      — `Store::inbox_gc`       (`inbox.rs`)
//!
//! The discriminating power of the test is shown by the counterfactual `counterfactual_*`: the same
//! scene with a fresh (empty) `NonceTracker` reproduces the OLD behaviour —
//! the message comes back to life. Without this arm, 'green' cannot be told apart from 'the scene
//! did not execute'.

mod common;

use std::cell::RefCell;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::{build_self_announce, handle_incoming_data_paired};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::DataPacket;
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_store::Store;

fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// A node + a sender with a VERIFIABLE key: the message must reach the inbox,
/// otherwise the scene measures retention of an unverifiable source, not replay.
struct Scene {
    store: Store,
    node: PrivateIdentity,
    node_lxmf: Destination,
    alice: PrivateIdentity,
    alice_lxmf: Destination,
    table: PathTable,
    /// The node's inbound pair from Alice: a single packet opens only under
    /// one (TASK-170 §8).
    pairs: RefCell<PairRegistry>,
}

fn scene() -> Scene {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let pairs = RefCell::new(common::scene_inbound_pairs(&node, &[alice_lxmf.hash]));
    Scene {
        store,
        node,
        node_lxmf,
        alice,
        alice_lxmf,
        table,
        pairs,
    }
}

impl Scene {
    /// The packet is built ONCE and submitted again with the same bytes — this is
    /// the captured replay. Re-encryption would give a new nonce and would measure
    /// a different mechanism.
    fn packet(&self, body: &[u8], ts: f64) -> DataPacket {
        let raw = min_lxmf::build_with_ttl(&self.alice, self.node_lxmf.hash, ts, body, None);
        common::seal_under_scene_pair(&self.node.public(), &self.alice_lxmf.hash, &raw)
    }

    fn deliver(&self, pkt: &DataPacket, tracker: &mut NonceTracker) {
        self.deliver_at(pkt, tracker, min_node::Clock::real());
    }

    fn deliver_at(&self, pkt: &DataPacket, tracker: &mut NonceTracker, clock: min_node::Clock) {
        let _ = handle_incoming_data_paired(
            clock,
            pkt,
            &self.node,
            &self.node_lxmf.hash,
            None,
            &self.table,
            Some(&self.store),
            true,
            &no_stamp_gate(),
            tracker,
            Some(&mut self.pairs.borrow_mut()),
        );
    }

    fn inbox_len(&self) -> usize {
        self.store.inbox_list(100).unwrap().len()
    }
}

/// Common body: deliver → check that the row is there → delete it by the passed
/// method → submit THE SAME packet → the row does not come back to life.
fn assert_no_resurrection(delete: impl FnOnce(&mut Scene)) {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    sc.deliver(&pkt, &mut tracker);
    assert_eq!(sc.inbox_len(), 1, "setup: the message must arrive");

    delete(&mut sc);
    assert_eq!(sc.inbox_len(), 0, "setup: the row must be deleted");

    sc.deliver(&pkt, &mut tracker);
    assert_eq!(
        sc.inbox_len(),
        0,
        "a replay after the row delete must not resurrect the message"
    );
}

fn expire_row(sc: &mut Scene) {
    let id = sc.store.inbox_list(100).unwrap()[0].id;
    sc.store.inbox_set_expires(id, Some(1)).unwrap();
    let purged = sc.store.purge_expired(2).unwrap();
    assert_eq!(purged, 1, "setup: purge_expired must remove the row");
}

#[test]
fn replay_after_ttl_purge_does_not_resurrect() {
    assert_no_resurrection(expire_row);
}

#[test]
fn replay_after_forget_contact_does_not_resurrect() {
    assert_no_resurrection(|sc| {
        let peer = sc.alice_lxmf.hash;
        sc.store.forget_contact(&peer).unwrap();
    });
}

#[test]
fn replay_after_inbox_gc_does_not_resurrect() {
    assert_no_resurrection(|sc| {
        assert_eq!(
            sc.store.inbox_gc(0).unwrap(),
            1,
            "setup: the cap removed the row"
        );
    });
}

/// COUNTERFACTUAL. The same scenario, but the replay is submitted to an EMPTY tracker — exactly the
/// state in which the path lived before the fix (there was no tracker on it at all).
/// The message comes back to life. This arm proves that the three tests above are green
/// thanks to the mechanism, and not because the scene did not execute.
#[test]
fn counterfactual_tracker_without_memory_does_resurrect() {
    let mut sc = scene();
    let pkt = sc.packet(b"once delivered", 1700.0);

    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(sc.inbox_len(), 1);

    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0);

    // TASK-224: a fresh tracker alone no longer resurrects it — the pair's
    // record holds; with that record gone too, the old behaviour returns.
    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(sc.inbox_len(), 0, "pair_seen holds without the tracker");
    sc.store.pair_seen_purge_expired(u64::MAX).unwrap();

    // TASK-504: the expiry leaves a tombstone, so a TTL-purged message stays
    // gone even with no memory of the nonce at all.
    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(
        sc.inbox_len(),
        0,
        "the expiry tombstone holds without the tracker and pair_seen"
    );

    // The retention cap leaves no tombstone: there a fresh tracker = no
    // memory of the nonce = the old behaviour.
    let other = sc.packet(b"delivered, then capped", 1701.0);
    sc.deliver(&other, &mut NonceTracker::new());
    assert_eq!(sc.inbox_len(), 1);
    assert_eq!(
        sc.store.inbox_gc(0).unwrap(),
        1,
        "setup: the cap removed the row"
    );
    sc.store.pair_seen_purge_expired(u64::MAX).unwrap();
    sc.deliver(&other, &mut NonceTracker::new());
    assert_eq!(
        sc.inbox_len(),
        1,
        "control: without memory of the nonce the message must resurrect — \
         otherwise the tests above distinguish nothing"
    );
}

/// Protection against over-blocking: the replay cache must cut ONLY a repeat of the same
/// bytes. A second, different message from the same sender passes.
#[test]
fn distinct_message_after_replay_still_delivered() {
    let sc = scene();
    let mut tracker = NonceTracker::new();
    let first = sc.packet(b"first", 1700.0);
    let second = sc.packet(b"second", 1701.0);

    sc.deliver(&first, &mut tracker);
    sc.deliver(&first, &mut tracker); // replay — cut
    sc.deliver(&second, &mut tracker);

    assert_eq!(sc.inbox_len(), 2, "different messages must both arrive");
}

/// TASK-224: the nonce cache lives `NonceCache::DEFAULT_TTL_MS` (1 hour); a
/// replay past it used to pass again. The pair's own record of what it
/// opened (`pair_seen`) lives as long as the pair and holds it.
#[tokio::test(start_paused = true)]
async fn replay_beyond_cache_ttl_does_not_resurrect() {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    let t0: u64 = 1_700_000_000_000;
    let ttl = min_node::nonce_cache::DEFAULT_TTL_MS as u64;

    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0));
    assert_eq!(sc.inbox_len(), 1);
    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0);

    // Inside the window — cut.
    sc.deliver_at(
        &pkt,
        &mut tracker,
        min_node::Clock::virtual_paused(t0 + ttl / 2),
    );
    assert_eq!(sc.inbox_len(), 0, "inside the TTL the replay must be cut");

    // Past the window the cache forgot it; the pair did not.
    sc.deliver_at(
        &pkt,
        &mut tracker,
        min_node::Clock::virtual_paused(t0 + ttl + 1_000),
    );
    assert_eq!(
        sc.inbox_len(),
        0,
        "past the cache TTL ({ttl} ms) the pair still refuses the copy"
    );
}

/// TASK-224: the SECOND BOUND OF THE SAME WINDOW, held by `pair_seen` as well. The row promises
/// `min(1 hour, 10k evicting nonces)` — there are TWO bounds. The time one was measured
/// above; here the capacity one, and
/// it is the one that fires first on a loaded node.
///
/// Why via `NonceTracker::new()` and not `NonceCache::new(3, …)`: the unit
/// `nonce_cache::tests::capacity_overflow_evicts_oldest` takes capacity 3
/// by hand — it proves the MECHANISM of eviction, but says nothing about the prod capacity.
/// Here the cache is built by the same constructor that `node_loop` calls.
///
/// The evicting nonces are fed straight into the tracker, not as packets: the cache key is the
/// 32-byte HMAC tag of the Token, and where it came from does not matter to the cache.
/// 10k real deliveries would cost 10k hybrid encryptions for exactly the same
/// state.
#[tokio::test(start_paused = true)]
async fn replay_beyond_cache_capacity_does_not_resurrect() {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    let t0: u64 = 1_700_000_000_000;
    let cap = min_node::nonce_cache::DEFAULT_CAPACITY;

    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0));
    assert_eq!(sc.inbox_len(), 1, "setup: the message must arrive");
    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0, "setup: the row must be deleted");

    // While the nonce is in the cache — it is cut. We barely move the clock: we measure
    // CAPACITY, and
    // not the TTL, and the two arms must not measure the same thing.
    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0 + 1));
    assert_eq!(
        sc.inbox_len(),
        0,
        "inside the replay capacity the replay must be cut"
    );

    // `cap` foreign nonces evict the oldest — and the oldest is ours.
    for i in 0..cap {
        let mut other = [0u8; 32];
        other[..8].copy_from_slice(&(i as u64).to_be_bytes());
        assert!(
            !tracker.is_replay(&other, t0 as i64 + 2),
            "setup: the evicting nonce #{i} must be new"
        );
        tracker.record(other, t0 as i64 + 2);
    }
    assert_eq!(
        tracker.len(),
        cap,
        "setup: the cache must sit EXACTLY at capacity — otherwise there was no eviction"
    );

    // Past the capacity the cache forgot it; the pair did not.
    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0 + 3));
    assert_eq!(
        sc.inbox_len(),
        0,
        "after {cap} evicting nonces the pair still refuses the copy"
    );
}

/// TRIPWIRE ON THE COST — and the only arm in the file that turns red on a change of
/// the NUMBER ITSELF.
///
/// Both arms above take the constants BY NAME, and therefore survive a change of their
/// value: change the TTL or the capacity — they recompute the scene for the new number
/// and remain green. That is right, they guard the MECHANISM. But then the
/// promise 'changing a constant will force naming the new cost' is executed by none
/// of them.
///
/// This one executes it: a constant on the left, a literal on the right. The cost grows for EVERY
/// accepted packet, so 'just raise it' is not allowed here — one may only
/// raise it and name it aloud.
#[test]
fn replay_window_bounds_are_pinned_by_number() {
    assert_eq!(
        min_node::nonce_cache::DEFAULT_CAPACITY,
        10_000,
        "the replay cache capacity changed: name the new price (records in memory \
         per accepted packet) in the task `REPLAY-WINDOW-IS-CACHE-BOUNDED`"
    );
    assert_eq!(
        min_node::nonce_cache::DEFAULT_TTL_MS,
        60 * 60 * 1_000,
        "the replay cache TTL changed: name the new window in the task \
         `REPLAY-WINDOW-IS-CACHE-BOUNDED`"
    );
}
