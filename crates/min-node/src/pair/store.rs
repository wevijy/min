// SPDX-License-Identifier: Apache-2.0
//! This node's pair registry and its sidecar (`plans/pq-pair-envelope.md` §6,
//! TASK-170 step 5).
//!
//! A change marks the registry dirty; the sidecar is rewritten whole, at most
//! once per [`PAIR_FLUSH_DEBOUNCE`]. A pair about to be acked is written at
//! once when that spacing allows it ([`NodePairs::seal_before_ack`]), every
//! other change after the debounce. The store belongs to the node loop and is
//! not `Sync`, so sealing happens on the loop and only the atomic write of
//! the sealed blob goes to `spawn_blocking`.
//!
//! A locked store keeps the pairs in memory. A node booted locked has not
//! read the sidecar yet, so it writes nothing until unlock: a write before
//! the read would erase the pairs on disk. At unlock the pairs on disk are
//! read and the ones taken in memory join them.

use std::time::Duration;

use min_ratchet::pair_registry::PairRegistry;
use min_store::pair_secrets::SealedPairSecrets;
use min_store::{Store, StoreError};
use tokio::time::Instant;
use tracing::warn;
use zeroize::Zeroizing;

use crate::pair::intake::PairIntake;

/// Minimum spacing of two sidecar writes (§6): a burst of transfers costs
/// two writes, the first pair's own and one for the rest, not one per
/// transfer.
pub(crate) const PAIR_FLUSH_DEBOUNCE: Duration = Duration::from_secs(2);

/// Wait after a failed read or write of an open store (I/O error, full disk):
/// long enough not to rewrite the file every debounce while the cause holds.
pub(crate) const PAIR_FLUSH_RETRY: Duration = Duration::from_secs(60);

/// The registry, whether the sidecar was read, and the armed write.
#[derive(Default)]
pub(crate) struct NodePairs {
    pub(crate) registry: PairRegistry,
    /// Taking transfers at B; memory only, a restart re-acks freely.
    pub(crate) intake: PairIntake,
    /// Classic Links raised to carry envelopes (§3.1); memory only.
    pub(crate) carry: crate::pair::carry::CarryLegs,
    /// Sends waiting for the peer's bundle (§7.1); memory only.
    pub(crate) wait: crate::pair::wait::BundleWait,
    /// Sends under a pair waiting for their proof (§7.3); memory only.
    pub(crate) proofs: crate::pair::proof::ProofWait,
    /// The sidecar was read (or found absent or unreadable); until then a
    /// write would replace the pairs on disk with the ones in memory.
    loaded: bool,
    flush_at: Option<Instant>,
    /// No write before an ack until then: the spacing after a write, the
    /// retry wait after a failure.
    not_before: Option<Instant>,
}

impl NodePairs {
    /// Registry at boot: read from the sidecar when the store is open.
    pub(crate) fn boot(store: &Store, now_secs: u64) -> Self {
        let mut pairs = Self::default();
        pairs.load(store, now_secs);
        pairs
    }

    /// Read the sidecar once the store opens; pairs taken in memory join the
    /// ones on disk. `false` when it could not be read yet.
    pub(crate) fn load(&mut self, store: &Store, now_secs: u64) -> bool {
        if self.loaded {
            return true;
        }
        let disk = match store.pair_secrets_load() {
            Ok(None) => PairRegistry::default(),
            Ok(Some(bytes)) => {
                let bytes = Zeroizing::new(bytes);
                match PairRegistry::from_bytes(&bytes) {
                    Ok(disk) => disk,
                    Err(e) => {
                        warn!(error = %e, "pair secrets unreadable, starting without them");
                        PairRegistry::default()
                    }
                }
            }
            Err(StoreError::Locked) => return false,
            Err(StoreError::Decrypt) => {
                warn!("pair secrets do not open under the DEK, starting without them");
                PairRegistry::default()
            }
            Err(e) => {
                warn!(error = %e, "pair secrets read failed, retrying later");
                return false;
            }
        };
        let memory = std::mem::replace(&mut self.registry, disk);
        self.registry.absorb(memory, now_secs);
        self.loaded = true;
        true
    }

    /// Arm the debounced write when a change waits, nothing is armed and the
    /// store is open. Called once per turn of the node loop.
    pub(crate) fn schedule(&mut self, now: Instant, store_locked: bool) {
        if self.flush_at.is_none() && !store_locked && self.registry.is_dirty() {
            self.flush_at = Some(now + PAIR_FLUSH_DEBOUNCE);
        }
    }

    /// When the armed write is due.
    pub(crate) fn flush_deadline(&self) -> Option<Instant> {
        self.flush_at
    }

    /// Write the registry if it changed: [`Self::seal`] on the loop, then
    /// [`Self::write`] off it. Test convenience; the node loop calls the two
    /// halves itself so that no `&Store` lives across the await (`Store` is
    /// not `Sync`, and the loop future must stay `Send`).
    #[cfg(test)]
    pub(crate) async fn flush(&mut self, store: &Store, now_secs: u64, now: Instant) {
        if let Some(sealed) = self.seal(store, now_secs, now) {
            self.write(sealed, now).await;
        }
    }

    /// TASK-866: the write that goes before the ack of a pair just taken.
    /// From the ack on the sender seals under the pair, so a pair acked and
    /// then lost with the process is one it keeps using in vain. `None` when
    /// the last write is less than [`PAIR_FLUSH_DEBOUNCE`] old, the store is
    /// locked or the disk just failed: the ack then goes from memory and the
    /// debounced write follows. What is lost in that window the sender finds
    /// out by its unproven sends (§7.3).
    pub(crate) fn seal_before_ack(
        &mut self,
        store: &Store,
        now_secs: u64,
        now: Instant,
    ) -> Option<SealedPairSecrets> {
        if store.is_locked() || self.not_before.is_some_and(|at| now < at) {
            return None;
        }
        self.seal(store, now_secs, now)
    }

    /// The due write's sealed blob, or `None` when there is nothing to
    /// write (or the store cannot take it yet; a retry is then armed).
    pub(crate) fn seal(
        &mut self,
        store: &Store,
        now_secs: u64,
        now: Instant,
    ) -> Option<SealedPairSecrets> {
        self.flush_at = None;
        if !self.load(store, now_secs) {
            if !store.is_locked() {
                self.retry_later(now);
            }
            return None;
        }
        if !self.registry.take_dirty() {
            return None;
        }
        let bytes = self.registry.to_bytes();
        match store.pair_secrets_seal(&bytes) {
            Ok(sealed) => {
                self.not_before = Some(now + PAIR_FLUSH_DEBOUNCE);
                sealed
            }
            Err(e) => {
                self.write_failed(&e, now);
                None
            }
        }
    }

    /// Write a sealed blob off the loop. A failed write hands the dirty mark
    /// back (`PairRegistry::mark_dirty`): the shadow of written `last_used`
    /// values already moved, and the next write must carry them.
    pub(crate) async fn write(&mut self, sealed: SealedPairSecrets, now: Instant) {
        let written = crate::blocking::join(crate::blocking::spawn(move || sealed.write())).await;
        if let Err(e) = written {
            self.write_failed(&e, now);
        }
    }

    fn write_failed(&mut self, e: &StoreError, now: Instant) {
        self.registry.mark_dirty();
        if !matches!(e, StoreError::Locked) {
            self.retry_later(now);
        }
        warn!(error = %e, "pair secrets write failed, kept dirty");
    }

    fn retry_later(&mut self, now: Instant) {
        self.flush_at = Some(now + PAIR_FLUSH_RETRY);
        self.not_before = self.flush_at;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_crypto::pair_envelope::{pair_ack, pair_id, PAIR_SEED_LEN};
    use min_identity::ADDRESS_LEN;
    use min_ratchet::pair_registry::{
        InboundPair, OutboundPair, SenderTrust, PAIR_LAST_USED_WRITE_SECS,
    };
    use min_store::pair_secrets::pair_secrets_path_for;
    use std::path::{Path, PathBuf};

    const DEK: [u8; 32] = [0x3Cu8; 32];
    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn db_path(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "min-node-pair-store-{tag}-{}-{n}.db",
            std::process::id()
        ))
    }

    fn cleanup(db: &Path) {
        let sidecar = pair_secrets_path_for(db);
        let _ = std::fs::remove_dir(&sidecar);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(db);
    }

    fn inbound(n: u8) -> (InboundPair, [u8; 8]) {
        let seed = [n; PAIR_SEED_LEN];
        let pair = InboundPair {
            sender: [n; ADDRESS_LEN],
            seed: Zeroizing::new(seed),
            established_at: NOW,
            expires_at: NOW + 21 * DAY,
            trust: SenderTrust::CoMember,
            last_used: NOW,
        };
        (pair, pair_id(&seed))
    }

    /// §10 step 3d: a write fails, the next succeeds, the node restarts, and
    /// the pair's `last_used` on disk is the one the failed write carried.
    #[tokio::test]
    async fn a_failed_write_hands_the_mark_back() {
        let db = db_path("retry");
        cleanup(&db);
        let store = Store::open(&db, Some(DEK)).unwrap();
        let mut pairs = NodePairs::boot(&store, NOW);
        let (pair, id) = inbound(1);
        pairs.registry.accept_inbound(pair, NOW);
        pairs.flush(&store, NOW, Instant::now()).await;

        let used = NOW + PAIR_LAST_USED_WRITE_SECS + 1;
        pairs.registry.inbound_seed(&id, used);
        let sidecar = pair_secrets_path_for(&db);
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        pairs.flush(&store, used, Instant::now()).await;
        assert!(
            pairs.flush_deadline().is_some(),
            "a failed write arms a retry"
        );
        std::fs::remove_dir(&sidecar).unwrap();
        pairs.flush(&store, used, Instant::now()).await;

        let restarted = NodePairs::boot(&store, used);
        assert_eq!(
            restarted.registry.inbound(&id).map(|p| p.last_used),
            Some(used)
        );
        cleanup(&db);
    }

    /// TASK-288: a sidecar copied before `confirm_outbound` and put back by
    /// a rollback does not return the seed the confirm erased, once the
    /// platform has dropped the rolled-back states.
    #[tokio::test]
    async fn a_rolled_back_sidecar_does_not_return_an_erased_seed() {
        let db = db_path("rollback");
        cleanup(&db);
        let peer = [9u8; ADDRESS_LEN];
        let outbound = |n: u8, at: u64| OutboundPair {
            seed: Zeroizing::new([n; PAIR_SEED_LEN]),
            established_at: at,
            expires_at: at + 21 * DAY,
            confirmed: false,
        };
        let mut store = Store::open(&db, Some(DEK)).unwrap();
        let mut pairs = NodePairs::boot(&store, NOW);
        pairs.registry.start_outbound(peer, outbound(1, NOW));
        assert!(pairs
            .registry
            .confirm_outbound(&peer, &pair_ack(&[1; PAIR_SEED_LEN])));
        pairs.registry.start_outbound(peer, outbound(2, NOW + 1));
        pairs.flush(&store, NOW, Instant::now()).await;
        let sidecar = pair_secrets_path_for(&db);
        let copy = std::fs::read(&sidecar).unwrap();

        assert!(pairs
            .registry
            .confirm_outbound(&peer, &pair_ack(&[2; PAIR_SEED_LEN])));
        pairs.flush(&store, NOW, Instant::now()).await;
        let confirmed = |pairs: &NodePairs| {
            pairs
                .registry
                .outbound_confirmed(&peer, NOW + 2)
                .map(|held| held.seed[0])
        };
        assert_eq!(confirmed(&NodePairs::boot(&store, NOW)), Some(2));

        std::fs::write(&sidecar, &copy).unwrap();
        assert_eq!(
            confirmed(&NodePairs::boot(&store, NOW)),
            Some(1),
            "the scene: the copy carries the erased seed"
        );
        store.forget_rolled_back_states().unwrap();
        let restarted = NodePairs::boot(&store, NOW);
        assert_eq!(confirmed(&restarted), None);
        cleanup(&db);
    }

    /// A node booted locked writes nothing before unlock, then keeps both
    /// the pair on disk and the pair it took in memory.
    #[tokio::test]
    async fn a_node_booted_locked_keeps_the_disk_pairs_at_unlock() {
        let db = db_path("locked");
        cleanup(&db);
        let mut store = Store::open(&db, Some(DEK)).unwrap();
        {
            let mut before = NodePairs::boot(&store, NOW);
            before.registry.accept_inbound(inbound(1).0, NOW);
            before.flush(&store, NOW, Instant::now()).await;
        }
        store.lock();
        let mut pairs = NodePairs::boot(&store, NOW);
        let (pair, taken_locked) = inbound(2);
        pairs.registry.accept_inbound(pair, NOW);
        pairs.schedule(Instant::now(), store.is_locked());
        assert!(pairs.flush_deadline().is_none(), "locked: nothing armed");

        store.unlock(DEK);
        assert!(pairs.load(&store, NOW));
        pairs.flush(&store, NOW, Instant::now()).await;

        let restarted = NodePairs::boot(&store, NOW);
        assert_eq!(restarted.registry.inbound_len(), 2);
        assert!(restarted.registry.inbound(&taken_locked).is_some());
        cleanup(&db);
    }
}
