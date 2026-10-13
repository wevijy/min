// SPDX-License-Identifier: Apache-2.0
//! Fragment reassembly of group messages: sighting, buffering, and the
//! per-source and pool budgets with their eviction.

use super::*;

impl GroupRegistry {
    /// TASK-170 §5: remember a delivered group message, or name a repeat.
    pub fn sight_message(
        &mut self,
        group_id: &[u8],
        sender_key: &[u8],
        msg_ts_ms: i64,
        body: &[u8],
        now_ms: i64,
    ) -> crate::group::dedup::Sighting {
        self.dedup
            .sight(group_id, sender_key, msg_ts_ms, body, now_ms)
    }

    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: accept one fragment of a split.
    /// Returns `Some(reassembled_wire)` when this fragment completes all `total` pieces
    /// (the buffer is removed at once — one-shot); otherwise
    /// `None` (the fragment is counted and we wait for the rest, or it was rejected).
    ///
    /// A different `total` for an existing `(source_hash, blob_id)` — a desync/substitution
    /// of indices ⇒ the fragment is rejected and the existing buffer is NOT touched (we do not let
    /// one broken/malicious packet spoil an honest split already accumulated). A new `(source_hash,
    /// blob_id)` beyond [`MAX_FRAG_BUFS`] — first [`Self::gc_expired_frag_bufs`]
    /// (`GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: live buffers younger than
    /// [`FRAG_BUF_TTL_MS`] are not freed by this), and only if there is still no room
    /// after that — it is rejected whole.
    pub fn record_fragment(
        &mut self,
        source_hash: [u8; ADDRESS_LEN],
        frag: &min_lxmf::GroupMetaFragRef,
        now_ms: i64,
    ) -> Option<Vec<u8>> {
        self.record_fragment_on((source_hash, frag.blob_id, false), frag, now_ms)
    }

    /// TASK-304 VULN-1: [`Self::record_fragment`] for a sender whose
    /// signature cannot be checked yet, in buffers of its own. The price: a
    /// split begun before the sender's bundle and ended after it is not
    /// stitched, and the sender's retry carries it.
    pub fn record_unverified_fragment(
        &mut self,
        source_hash: [u8; ADDRESS_LEN],
        frag: &min_lxmf::GroupMetaFragRef,
        now_ms: i64,
    ) -> Option<Vec<u8>> {
        self.record_fragment_on((source_hash, frag.blob_id, true), frag, now_ms)
    }

    fn record_fragment_on(
        &mut self,
        key: FragKey,
        frag: &min_lxmf::GroupMetaFragRef,
        now_ms: i64,
    ) -> Option<Vec<u8>> {
        let source_hash = key.0;
        // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: the parser already cuts such
        // fragments, but the method is public, and a buffer with `total == 0` would
        // never assemble.
        if frag.total == 0 || frag.index >= frag.total {
            return None;
        }
        if !self.frag_bufs.contains_key(&key) {
            let stranger = !self.frag_source_is_known(&source_hash);
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.gc_expired_frag_bufs(now_ms);
            }
            while !self.frag_pool_has_room(frag.total)
                && self.evict_heaviest_frag_buf(&source_hash, false)
            {}
            // TASK-258: the strangers' share frees a place the same way,
            // among strangers only.
            while stranger
                && !self.frag_buf_has_room(frag.total, Some(&source_hash))
                && self.evict_heaviest_frag_buf(&source_hash, true)
            {}
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.frag_refused_full += 1;
                return None;
            }
            self.frag_bufs.insert(
                key,
                FragBuf {
                    total: frag.total,
                    chunks: vec![None; frag.total as usize],
                    first_seen_ms: now_ms,
                    stranger,
                },
            );
        }
        let buf = self.frag_bufs.get_mut(&key)?;
        if buf.total != frag.total || (frag.index as usize) >= buf.chunks.len() {
            return None;
        }
        buf.chunks[frag.index as usize] = Some(frag.chunk.clone());

        // `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: the last part is parity, not
        // data, and it does not go into the output. It can be assembled in two cases: all
        // data is in place, or exactly one part is erased and the parity is present.
        let n_data = data_parts(buf.total);
        let parity_index = buf.total as usize - 1;
        let mut missing = (0..n_data).filter(|i| buf.chunks[*i].is_none());
        let first_missing = missing.next();
        let more_than_one_missing = missing.next().is_some();
        let repairable = first_missing.is_some()
            && !more_than_one_missing
            && has_parity(buf.total)
            && buf.chunks[parity_index].is_some();
        if first_missing.is_some() && !repairable {
            return None;
        }

        let mut buf = self.frag_bufs.remove(&key).expect("just inserted/updated");

        if let Some(gap) = first_missing {
            let mut recovered = buf.chunks[parity_index]
                .as_ref()
                .expect("repairable checked presence")
                .clone();
            // The XOR width is the parity length: the sender computes it over the
            // chunks padded with zeros to the full part width.
            for (i, chunk) in buf.chunks.iter().enumerate().take(n_data) {
                if i == gap {
                    continue;
                }
                let chunk = chunk.as_ref().expect("exactly one part erased");
                if chunk.len() > recovered.len() {
                    // A part longer than the parity — the split is not the one it claims
                    // to be. Silently returning garbage is not allowed.
                    return None;
                }
                for (o, b) in recovered.iter_mut().zip(chunk.iter()) {
                    *o ^= *b;
                }
            }
            if gap + 1 == n_data {
                // The last part is shorter than the others, and its true length the
                // receiver does not learn from the parity — only from the trailing zeros of the
                // padding. The guess is safe: the assembled split is further verified by the
                // signature (`node.rs`, `min_lxmf::verify`), so a miss degrades into
                // "message lost", not into corruption.
                while recovered.last() == Some(&0) {
                    recovered.pop();
                }
            }
            buf.chunks[gap] = Some(recovered);
        }

        let mut out = Vec::new();
        for chunk in buf.chunks.into_iter().take(n_data) {
            out.extend_from_slice(&chunk.expect("all data in place or restored"));
        }
        Some(out)
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: drop unfinished slicings
    /// older than [`FRAG_BUF_TTL_MS`] (mirror of `gc_expired_buffered`/
    /// `gc_expired_welcome_dedup`). Returns the number of dropped entries.
    pub fn gc_expired_frag_bufs(&mut self, now_ms: i64) -> usize {
        let before = self.frag_bufs.len();
        self.frag_bufs
            .retain(|_, buf| now_ms.saturating_sub(buf.first_seen_ms) < FRAG_BUF_TTL_MS);
        before - self.frag_bufs.len()
    }

    /// Whether there is room for a new slicing of `total` parts: both by the number of
    /// buffers ([`MAX_FRAG_BUFS`]) and by the sum of declared parts
    /// ([`MAX_FRAG_PARTS_DECLARED`]). `stranger = Some(source)` additionally
    /// measures the share of strangers and this sender's quota
    /// (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
    fn frag_buf_has_room(&self, total: u16, stranger: Option<&[u8; ADDRESS_LEN]>) -> bool {
        let fits_pool = self.frag_pool_has_room(total);
        let Some(source) = stranger else {
            return fits_pool;
        };
        let strangers = || self.frag_bufs.values().filter(|b| b.stranger);
        let stranger_parts: usize = strangers().map(|b| usize::from(b.total)).sum();
        let from_source = self
            .frag_bufs
            .keys()
            .filter(|(s, _, _)| s == source)
            .count();
        fits_pool
            && strangers().count() < MAX_STRANGER_FRAG_BUFS
            && stranger_parts + usize::from(total) <= MAX_STRANGER_FRAG_PARTS
            && from_source < MAX_FRAG_BUFS_PER_STRANGER
    }

    /// [`Self::frag_buf_has_room`] for the whole pool, shares aside.
    fn frag_pool_has_room(&self, total: u16) -> bool {
        let declared: usize = self.frag_bufs.values().map(|b| usize::from(b.total)).sum();
        self.frag_bufs.len() < MAX_FRAG_BUFS
            && declared + usize::from(total) <= MAX_FRAG_PARTS_DECLARED
    }

    /// TASK-256: free a place for a new cut from `newcomer` in a full pool:
    /// the oldest unfinished cut of the sender holding the most goes. The
    /// newcomer's own oldest goes when it is that sender — its retries come
    /// under a new `blob_id`, so its old unfinished cut is orphaned anyway.
    /// Another sender gives one up only while it holds at least two more
    /// than the newcomer, so two senders never take turns evicting each
    /// other, and a sender holding few keeps its cuts. `strangers_only`
    /// counts and evicts only the strangers' cuts (TASK-258: the share they
    /// fill frees a place for a late stranger too). A tie with the newcomer
    /// takes the newcomer's own, so the outcome does not hang on the map's
    /// order. `false`: nothing to give up.
    fn evict_heaviest_frag_buf(
        &mut self,
        newcomer: &[u8; ADDRESS_LEN],
        strangers_only: bool,
    ) -> bool {
        let mut held: HashMap<[u8; ADDRESS_LEN], usize> = HashMap::new();
        for ((source, _, _), buf) in &self.frag_bufs {
            if buf.stranger || !strangers_only {
                *held.entry(*source).or_default() += 1;
            }
        }
        let own = held.get(newcomer).copied().unwrap_or(0);
        let Some((heaviest, count)) = held
            .into_iter()
            .max_by_key(|(source, n)| (*n, source == newcomer))
        else {
            return false;
        };
        if heaviest != *newcomer && count < own + 2 {
            return false;
        }
        let oldest = self
            .frag_bufs
            .iter()
            .filter(|((source, _, _), buf)| {
                *source == heaviest && (buf.stranger || !strangers_only)
            })
            .min_by_key(|(_, buf)| buf.first_seen_ms)
            .map(|(key, _)| *key);
        oldest.is_some_and(|key| self.frag_bufs.remove(&key).is_some())
    }

    /// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: a sender from whom we expect group meta is
    /// a member of one of our groups — invited by us, or
    /// the owner whose QR we scanned.
    fn frag_source_is_known(&self, source: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|g| g.dest_hash_map.contains_key(source))
            || self.pending_invites.keys().any(|(peer, _)| peer == source)
            || self.expected_welcome_owners.contains_key(source)
    }

    /// TASK-256: how many new cuts [`Self::record_fragment`] refused for want
    /// of room, since this registry was made.
    pub fn frag_refused_full(&self) -> u64 {
        self.frag_refused_full
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: the number of unfinished
    /// slicings (tests + diagnostics).
    pub fn frag_bufs_count(&self) -> usize {
        self.frag_bufs.len()
    }
}
