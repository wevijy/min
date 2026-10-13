// SPDX-License-Identifier: Apache-2.0
//! Per-group queues: outstanding fan-outs, buffered application messages, held
//! catch-ups, kept sends, NACKs, and Welcome dedup.

use super::*;

impl GroupRegistry {
    /// The Session of `group_id`, if this node holds the group.
    pub fn session(&self, group_id: &[u8]) -> Option<&Session> {
        self.groups.get(group_id).map(|e| &e.session)
    }

    /// Test/diagnostic: get a mutable Session for group_id (for the encrypt/
    /// decrypt capability check). Returns None if there is no such group.
    pub fn session_mut(&mut self, group_id: &[u8]) -> Option<&mut Session> {
        self.groups.get_mut(group_id).map(|e| &mut e.session)
    }

    /// GROUP-FS F6 S3: record pending Welcome/Commit fan-out for
    /// target_cred. The owner calls it after a successful `handle_kp_response`:
    /// 1× Welcome for the new member + N× Commit for the existing members.
    pub fn record_outstanding(
        &mut self,
        group_id: Vec<u8>,
        target_cred: Vec<u8>,
        kind: FanoutKind,
        target_epoch: u64,
        now_ms: i64,
    ) {
        let entry = OutstandingFanout {
            target_cred,
            kind,
            target_epoch,
            last_sent_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(OUTSTANDING_EXPIRE_MS),
        };
        self.outstanding_fanouts
            .entry(group_id)
            .or_default()
            .push(entry);
    }

    /// GROUP-FS F6 S3: an ack signal from the group based on a successful
    /// app-msg decrypt. It removes **all** outstandings of the group with
    /// `target_epoch <= observed_epoch` (semantics: 'at least one member
    /// reached this epoch' — so our fan-out of this epoch hit at least one valid
    /// receiver). Returns the number of removed entries.
    pub fn ack_outstanding_for_group(&mut self, group_id: &[u8], observed_epoch: u64) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| o.target_epoch > observed_epoch);
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK`: precise ack — clears only the
    /// outstanding entry whose `target_cred` matches AND `target_epoch <=
    /// observed_epoch`, instead of [`Self::ack_outstanding_for_group`]'s "any
    /// member reached this epoch" rule, which clears retries even for
    /// members who never received anything (maintainer diagnosis 2026-09-14: one
    /// member's app-msg was clearing the retry for members who never got
    /// the Commit). Two callers: the `min:group_ack` receive handler
    /// (decision 2026-09-14 — the primary signal, keyed by the acker's own
    /// credential via `credential_of`), and the app-msg decrypt path
    /// narrowed to the sender's credential from
    /// `Session::decrypt_with_sender` (same bug, second occurrence).
    /// Returns the number of entries removed (0 or 1 — `target_cred` is
    /// unique per `(group_id, kind)` by construction of `record_outstanding`).
    pub fn ack_outstanding_for_target(
        &mut self,
        group_id: &[u8],
        target_cred: &[u8],
        observed_epoch: u64,
    ) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| !(o.target_cred == target_cred && o.target_epoch <= observed_epoch));
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// TASK-234: `target_cred` has not acked the Welcome that added it to
    /// `group_id` yet — queued, but maybe not joined, and so unable to
    /// forward a Welcome (arm (4b) forwards only for its own groups).
    pub fn awaits_welcome_ack(&self, group_id: &[u8], target_cred: &[u8]) -> bool {
        self.outstanding_fanouts.get(group_id).is_some_and(|queue| {
            queue
                .iter()
                .any(|o| o.target_cred == target_cred && matches!(o.kind, FanoutKind::Welcome(_)))
        })
    }

    /// GROUP-FS F6 S3: tick — return `(retries, expired)`.
    /// • retries: outstandings that must be re-sent right now
    ///   (`last_sent_ms + RETRY_MIN <= now_ms`). On the caller side
    ///   `last_sent_ms` is updated automatically (the call = the fact of a retry).
    /// • expired: outstandings whose TTL has passed (`expires_at_ms <= now_ms`);
    ///   they are removed from the registry, the caller emits `GroupMemberInviteFailed`.
    pub fn tick_outstanding(
        &mut self,
        now_ms: i64,
    ) -> (Vec<OutstandingRetry>, Vec<OutstandingExpired>) {
        let mut retries = Vec::new();
        let mut expired = Vec::new();
        let mut empty_groups: Vec<Vec<u8>> = Vec::new();
        for (group_id, queue) in self.outstanding_fanouts.iter_mut() {
            queue.retain_mut(|o| {
                if now_ms >= o.expires_at_ms {
                    expired.push(OutstandingExpired {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                    });
                    return false;
                }
                if now_ms.saturating_sub(o.last_sent_ms) >= OUTSTANDING_RETRY_MIN_MS {
                    retries.push(OutstandingRetry {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                        target_epoch: o.target_epoch,
                    });
                    o.last_sent_ms = now_ms;
                }
                true
            });
            if queue.is_empty() {
                empty_groups.push(group_id.clone());
            }
        }
        for g in empty_groups {
            self.outstanding_fanouts.remove(&g);
        }
        (retries, expired)
    }

    /// GROUP-FS F6 S3: the number of outstanding fan-outs (tests+diagnostics).
    pub fn outstanding_count(&self) -> usize {
        self.outstanding_fanouts.values().map(|v| v.len()).sum()
    }

    /// GROUP-FS F6 S3 (receiver side): buffer a ciphertext that did not decrypt —
    /// we may be lagging by epoch. After
    /// `apply_commit` `flush_buffered_for_group` re-runs
    /// the ct through decrypt. The `BUFFER_PER_GROUP_MAX` cap drops the oldest
    /// (FIFO) — DoS-resistance.
    pub fn buffer_app_msg(
        &mut self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
        sender_hint: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) {
        let q = self.buffered_app_msgs.entry(group_id.clone()).or_default();
        if q.len() >= BUFFER_PER_GROUP_MAX {
            // TASK-220: the evicted message is lost; its carrier hears it.
            if let Some(evicted) = q.pop_front() {
                self.nack_queue.push(
                    evicted.sender_hint,
                    &group_id,
                    min_lxmf::group_msg_hash(&evicted.ciphertext),
                );
            }
        }
        q.push_back(BufferedAppMsg {
            ciphertext,
            sender_hint,
            buffered_at_ms: now_ms,
        });
    }

    /// GROUP-FS F6 S3 (receiver side): reset the group buffer — return
    /// all the accumulated cts and clear the queue. The caller re-runs
    /// each through `session.decrypt`; success ⇒ emit `GroupMessageReceived`,
    /// failure ⇒ silent drop (either garbage, or an even older epoch,
    /// or a forgery).
    pub fn flush_buffered_for_group(&mut self, group_id: &[u8]) -> Vec<BufferedAppMsgOut> {
        let Some(q) = self.buffered_app_msgs.remove(group_id) else {
            return Vec::new();
        };
        q.into_iter()
            .map(|b| BufferedAppMsgOut {
                ciphertext: b.ciphertext,
                sender_hint: b.sender_hint,
            })
            .collect()
    }

    /// TASK-170 §5: hold a catch-up message until its sender becomes a leaf.
    pub(crate) fn hold_catchup(
        &mut self,
        entry: crate::catchup_hold::HeldCatchup,
        now_ms: i64,
    ) -> crate::catchup_hold::HoldEvictions {
        self.catchup_hold.hold(entry, now_ms)
    }

    /// TASK-170 §5: the held catch-ups of `group_id` whose sender is now a
    /// leaf whose signature key and credential are that key; the rest keep
    /// waiting. Nothing when the group is not held.
    pub(crate) fn release_held_catchups(
        &mut self,
        group_id: &[u8],
    ) -> Vec<crate::catchup_hold::HeldCatchup> {
        let Some(entry) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let session = &entry.session;
        self.catchup_hold.release(group_id, |sender_key| {
            session.has_member_signature_key(sender_key, Some(sender_key))
        })
    }

    /// TASK-170 §5: drop the catch-ups held longer than
    /// [`crate::catchup_hold::GROUP_CATCHUP_HOLD_TTL_MS`]; returns how many.
    pub fn expire_held_catchups(&mut self, now_ms: i64) -> usize {
        self.catchup_hold.expire(now_ms)
    }

    /// Bytes of catch-ups held for `group_id`.
    pub fn held_catchup_bytes(&self, group_id: &[u8]) -> usize {
        self.catchup_hold.group_bytes(group_id)
    }

    /// GROUP-FS F6 S3 (receiver side): drop buffered app messages
    /// older than `BUFFER_TTL_MS` (called from tick — a Commit may have been
    /// lost entirely; they must not hang in the buffer forever). Returns the
    /// number of dropped entries.
    pub fn gc_expired_buffered(&mut self, now_ms: i64) -> usize {
        let mut dropped = 0;
        let mut empty: Vec<Vec<u8>> = Vec::new();
        for (gid, q) in self.buffered_app_msgs.iter_mut() {
            let before = q.len();
            let nack_queue = &mut self.nack_queue;
            q.retain(|b| {
                let live = now_ms.saturating_sub(b.buffered_at_ms) < BUFFER_TTL_MS;
                if !live {
                    // TASK-220: no Commit came for it; its carrier hears it.
                    nack_queue.push(b.sender_hint, gid, min_lxmf::group_msg_hash(&b.ciphertext));
                }
                live
            });
            dropped += before - q.len();
            if q.is_empty() {
                empty.push(gid.clone());
            }
        }
        for g in empty {
            self.buffered_app_msgs.remove(&g);
        }
        dropped
    }

    /// TASK-220: keep a group message this node sent, named by the hash of
    /// its ciphertext, for a NACK from one of `recipients`.
    pub(crate) fn keep_sent(
        &mut self,
        group_id: std::sync::Arc<[u8]>,
        ciphertext: &[u8],
        msg_ts_ms: i64,
        body: std::sync::Arc<[u8]>,
        recipients: Vec<Vec<u8>>,
        now_ms: i64,
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        self.sent_keep
            .keep(group_id, hash, msg_ts_ms, body, recipients, now_ms);
    }

    /// TASK-220: the kept message `hash` for the member `cred` that named it.
    pub(crate) fn take_kept(
        &mut self,
        group_id: &[u8],
        hash: &[u8; min_lxmf::GROUP_MSG_HASH_LEN],
        cred: &[u8],
        now_ms: i64,
    ) -> Result<crate::group::nack::Resend, crate::group::nack::NotResent> {
        self.sent_keep.take_for(group_id, hash, cred, now_ms)
    }

    /// TASK-220: name a message of `group_id` this node can never open to
    /// `carrier` — unless it is a copy of one opened lately, which is no
    /// loss. A full queue refuses it; [`Self::take_nacks`] counts that.
    pub(crate) fn queue_nack(
        &mut self,
        carrier: [u8; ADDRESS_LEN],
        group_id: &[u8],
        ciphertext: &[u8],
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        if self.opened.contains(&hash) {
            return;
        }
        self.nack_queue.push(carrier, group_id, hash);
    }

    /// TASK-220: remember a ciphertext this node opened.
    pub(crate) fn note_opened(&mut self, ciphertext: &[u8]) {
        self.opened.note(min_lxmf::group_msg_hash(ciphertext));
    }

    /// TASK-220: the NACKs waiting, and the losses the queue refused.
    pub(crate) fn take_nacks(&mut self) -> (Vec<([u8; ADDRESS_LEN], min_lxmf::GroupNack)>, usize) {
        self.nack_queue.take()
    }

    /// TASK-220: messages waiting to be named in a NACK (tests).
    pub fn nacks_waiting(&self) -> usize {
        self.nack_queue.len()
    }

    /// GROUP-FS F6 S3: the number of buffered app messages (tests + diagnostics).
    pub fn buffered_count(&self) -> usize {
        self.buffered_app_msgs.values().map(|q| q.len()).sum()
    }

    /// GROUP-FS F6 S4: check and mark welcome_bytes as 'seen'.
    /// `true` ⇒ already seen within the `WELCOME_DEDUP_TTL_MS` window (the caller drops it).
    /// `false` ⇒ the first time; the entry then ages out of this window.
    /// The hash = SHA-256 of the full welcome_bytes (deterministic, the MLS payload
    /// is unique per joiner_secret).
    pub fn is_welcome_duplicate(&mut self, welcome_bytes: &[u8], now_ms: i64) -> bool {
        let mut h = Sha256::new();
        h.update(welcome_bytes);
        let key: [u8; 32] = h.finalize().into();
        match self.recent_welcomes.get(&key) {
            Some(&first_seen_ms) if now_ms.saturating_sub(first_seen_ms) < WELCOME_DEDUP_TTL_MS => {
                true
            }
            _ => {
                self.trim_welcome_dedup(now_ms);
                self.recent_welcomes.insert(key, now_ms);
                false
            }
        }
    }

    /// `WELCOME-DEDUP-GC-NEVER-CALLED`: keeps the dedup window under
    /// [`MAX_WELCOME_DEDUP_ENTRIES`] before inserting a new entry.
    ///
    /// First by expiry — this does not change the window's semantics at all.
    /// If the cap is still reached after that (the window is full of FRESH entries,
    /// i.e. a burst is under way), we give up the older half: dedup is an optimisation
    /// against relay copies, not a join gate (the owner binding and the signer check own that),
    /// and a lost entry costs one extra Welcome parse.
    /// A half, not a single entry: the O(n) scan then happens on n/2 inserts.
    fn trim_welcome_dedup(&mut self, now_ms: i64) {
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        self.gc_expired_welcome_dedup(now_ms);
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        let mut stamps: Vec<i64> = self.recent_welcomes.values().copied().collect();
        let mid = stamps.len() / 2;
        let (_, &mut cutoff, _) = stamps.select_nth_unstable(mid);
        self.recent_welcomes.retain(|_, &mut t| t > cutoff);
    }

    /// GROUP-FS F6 S4: GC of the dedup window — drop entries older than the TTL.
    /// Returns the number of dropped entries.
    pub fn gc_expired_welcome_dedup(&mut self, now_ms: i64) -> usize {
        let before = self.recent_welcomes.len();
        self.recent_welcomes
            .retain(|_, &mut t| now_ms.saturating_sub(t) < WELCOME_DEDUP_TTL_MS);
        before - self.recent_welcomes.len()
    }
}
