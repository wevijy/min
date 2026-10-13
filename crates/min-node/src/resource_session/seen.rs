// SPDX-License-Identifier: Apache-2.0
//! `FILES-PULL-DUAL-PATH-STALL`: the Resource packets one Link already
//! handled, keyed by their AEAD nonce.
//!
//! Min sends a Link packet on every interface, where RNS pins a Link to the
//! one it was set up on (`Link.attached_interface`). With two paths between
//! the same pair, Wi-Fi AutoInterface plus a TCP relay, every packet arrives
//! twice. A duplicated part is harmless, but a duplicated REQ makes the
//! sender send its whole window again, and the copies of that window
//! multiply in turn (measured in `min-sim`, `file_pull_sim.rs`).
//!
//! The key is the 24-byte nonce of `seal_link`. It is random per seal, so an
//! honest retransmission always carries a fresh one, and a repeated nonce is
//! a copy of the same transmission. Only packets that opened are recorded,
//! so a forged packet cannot shadow a genuine one.

use min_crypto::aead::AEAD_NONCE_LEN;
use std::collections::{HashSet, VecDeque};

/// How many nonces one Link remembers. A copy trails its original by the
/// delay difference between the two paths; this covers more than 27 full
/// windows of `WINDOW_MAX`. It grows with use: an idle Link holds none.
pub(super) const SEEN_NONCES_CAP: usize = 2048;

/// A bounded set of nonces, evicted oldest first.
#[derive(Debug, Default)]
pub(super) struct SeenNonces {
    order: VecDeque<[u8; AEAD_NONCE_LEN]>,
    set: HashSet<[u8; AEAD_NONCE_LEN]>,
}

impl SeenNonces {
    /// Records `nonce`; `false` when it is already there, i.e. a copy.
    pub(super) fn insert(&mut self, nonce: [u8; AEAD_NONCE_LEN]) -> bool {
        if !self.set.insert(nonce) {
            return false;
        }
        self.order.push_back(nonce);
        if self.order.len() > SEEN_NONCES_CAP {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(i: usize) -> [u8; AEAD_NONCE_LEN] {
        let mut n = [0u8; AEAD_NONCE_LEN];
        n[..8].copy_from_slice(&(i as u64).to_le_bytes());
        n
    }

    #[test]
    fn a_repeat_is_refused_until_it_ages_out() {
        let mut seen = SeenNonces::default();
        assert!(seen.insert(nonce(0)));
        assert!(!seen.insert(nonce(0)), "a copy is refused");
        for i in 1..=SEEN_NONCES_CAP {
            assert!(seen.insert(nonce(i)));
        }
        assert_eq!(seen.set.len(), SEEN_NONCES_CAP, "the set is bounded");
        assert!(seen.insert(nonce(0)), "the oldest one aged out");
    }
}
