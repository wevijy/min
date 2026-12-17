// SPDX-License-Identifier: Apache-2.0
//! The methods of `ResourceLinkState`: the Resource sessions of one Link,
//! outgoing and incoming, demultiplexed by resource hash. Moved out of
//! `resource_session.rs` verbatim (TASK-322); the type and the context
//! router stay there.

use super::*;

impl ResourceLinkState {
    /// New state on top of the established Link session key.
    pub fn new(derived_key: impl Into<Zeroizing<[u8; 64]>>) -> Self {
        Self {
            derived_key: derived_key.into(),
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            next_made: 0,
            echoes: HashMap::new(),
            proof_knocks: MAX_PROOF_KNOCKS,
            rtt: None,
            last_incoming_window: None,
            sdu: SDU,
            queue_floor: usize::MAX,
            hop_queue: None,
        }
    }

    /// TASK-791: the narrowest transmit queue of a path whose Link settled
    /// at `link_mtu` ([`min_transport::InterfaceKind::tx_queue_floor_at_link_mtu`]).
    /// The MTU travels on the wire and every hop clamps it, so the floor
    /// needs no field of its own there.
    #[must_use]
    pub fn with_queue_floor_at(mut self, link_mtu: u32) -> Self {
        self.queue_floor = min_transport::InterfaceKind::tx_queue_floor_at_link_mtu(link_mtu);
        self
    }

    /// TASK-791: the transmit queue of the hop this Link's packets come by,
    /// frames ([`min_transport::Transport::tx_queue_to`]). The driver sets it
    /// as a Resource packet arrives; a receiver created after takes it.
    pub fn set_hop_tx_queue(&mut self, depth: usize) {
        self.hop_queue = Some(depth);
    }

    /// TASK-791: the window cap of an incoming Resource: the narrower of the
    /// path's floor and the hop's queue.
    pub fn window_cap(&self) -> usize {
        self.queue_floor.min(self.hop_queue.unwrap_or(usize::MAX))
    }

    /// TASK-354: the part size of a Link negotiated above the floor MTU
    /// (`min_packet::mtu::link_mdu_for`).
    #[must_use]
    pub fn with_sdu(mut self, sdu: usize) -> Self {
        self.sdu = sdu;
        self
    }

    /// TASK-822: end the outgoing transfer `hash`, every part of which went
    /// out, as its proof would: the caller holds other proof that the
    /// receiver has it. `false`, and nothing changes, when `hash` is not out
    /// or still has parts to send.
    pub(super) fn end_proved_otherwise(&mut self, hash: &[u8]) -> bool {
        let awaiting = self
            .outgoing
            .get(hash)
            .is_some_and(|tx| tx.is_awaiting_proof());
        if awaiting {
            self.outgoing.remove(hash);
        }
        awaiting
    }

    /// TASK-282: drop the TIME_WAIT trace of an assembled Resource whose
    /// proof was withheld, so a knock does not fetch it.
    pub fn forget_proof_echo(&mut self, rhash: &[u8]) {
        self.echoes.remove(rhash);
    }

    /// PKT-F1: the knock cap for the proof (see [`Self::proof_knocks`]).
    /// `0` switches the mechanism off entirely — this is the counterfactual arm of the measurement.
    pub fn set_proof_knocks(&mut self, knocks: u32) {
        self.proof_knocks = knocks;
    }

    /// RNS-C2-S3b: update the measured link RTT (the driver calls from
    /// `link_registry.rtt(link_id)`). It affects the timeouts of NEWLY created
    /// sender/receiver (transfers already in flight keep their own timeout).
    pub fn set_rtt(&mut self, rtt: Option<f64>) {
        self.rtt = rtt;
    }

    /// Start sending `data` as a Resource. Returns
    /// `(resource_hash, RESOURCE_ADV payload)` — the caller Token-encrypts
    /// and sends `context=RESOURCE_ADV`. The `random` provider = the caller
    /// (min_identity RNG in production; determinism in tests). Collision →
    /// the caller retries with a new `resource_random` (retry≤2, advisor).
    pub fn start_send(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        // P2 (roadmap §4.3): conditional zstd by RNS semantics (we compress only
        // if it pays off). Byte-compatible — the receiver already decompresses by
        // the `c` flag; the hash is computed over the raw `data` on both sides.
        let (stream, compressed) = min_resource::compress::auto_compress(data);
        self.start_send_stream(data, &stream, compressed, prefix_random, resource_random)
    }

    /// `LINK-PQ-UPGRADE` (§3.2 item 3, revision 4): send `data` as it is, with
    /// the compression bit clear. The upgrade messages M1–M3 go this way: the
    /// receiving gate admits only an advertisement whose `t` is the formula of
    /// an uncompressed stream, and `auto_compress` wins on some of them (a lone
    /// ML-DSA signature compressed in 42 of 300 of the refuter's runs).
    pub fn start_send_uncompressed(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        self.start_send_stream(data, data, false, prefix_random, resource_random)
    }

    fn start_send_stream(
        &mut self,
        data: &[u8],
        stream: &[u8],
        compressed: bool,
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        // The stream key's nonce is the resource hash, which the sender
        // computes from the same `data` and `resource_random` inside `new`.
        let stream_nonce = min_resource::hash::resource_hash(data, resource_random);
        let (mut sender, adv) = ResourceSender::new(
            data,   // original (for resource_hash — over the raw)
            stream, // payload_stream: zstd or raw
            compressed,
            prefix_random,
            resource_random,
            self.sdu,
            None,
            |p| {
                let mut stream = p.to_vec();
                min_crypto::xor_resource_stream(&self.derived_key, &stream_nonce, &mut stream);
                stream
            },
        )
        .map_err(|e: SenderError| e.to_string())?;
        debug_assert_eq!(
            adv.h, stream_nonce,
            "the stream nonce is the advertised hash"
        );
        // RNS-C2-S3b: part-rtx timeout from the measured link RTT (fallback default).
        sender.set_part_rtx_timeout(min_resource::consts::part_rtx_timeout_for_rtt(self.rtt));
        // PKT-F1: the knock policy for the proof — from the node config.
        sender.set_proof_knock_cap(self.proof_knocks);
        let rhash = adv.h.clone();
        let adv_payload = adv.pack(0);
        let sender = self.made(sender);
        self.outgoing.insert(rhash.clone(), sender);
        Ok((rhash, (RESOURCE_ADV_CONTEXT, adv_payload)))
    }

    /// Routing of an incoming RESOURCE packet (the plaintext is already
    /// decrypted by the caller's Link-Token, as `handlers.rs`).
    /// `now` — absolute time, in s. An explicit argument, not a state field:
    /// a window round on a fast link is shorter than a driver tick, and implicit clocks
    /// would round its rate to garbage (see `ResourceReceiver::on_part_at`).
    pub fn route(&mut self, context: u8, plain: &[u8], now: f64) -> RouterOut {
        let mut out = RouterOut::default();
        match context {
            RESOURCE_ADV_CONTEXT => self.on_advertisement(plain, &mut out, now),
            RESOURCE_REQ_CONTEXT => self.on_request(plain, &mut out),
            RESOURCE_CONTEXT => self.on_part(plain, &mut out, now),
            RESOURCE_HMU_CONTEXT => self.on_hmu(plain, &mut out, now),
            RESOURCE_PRF_CONTEXT => self.on_proof(plain, &mut out),
            // PKT-F8: ICL and RCL are DIFFERENT paths, not synonyms of "cancel"
            // (`Link.py:1131-1147`): ICL cancels an INCOMING Resource,
            // RCL rejects an OUTGOING one and must be heard by the application.
            RESOURCE_ICL_CONTEXT => self.on_incoming_cancel(plain),
            RESOURCE_RCL_CONTEXT => self.on_outgoing_rejected(plain, &mut out),
            _ => {}
        }
        out
    }

    fn on_advertisement(&mut self, plain: &[u8], out: &mut RouterOut, now: f64) {
        let Ok(adv) = ResourceAdvertisement::unpack(plain) else {
            return;
        };
        let rhash = adv.h.clone();
        if self.incoming.contains_key(&rhash) {
            return; // already accepting (RNS: ignore dup adv)
        }
        // `RES-INCOMING-UNCAPPED`: the Link's caps — BEFORE `accept`, because
        // `accept` is exactly where buffers are allocated for bytes that have not yet
        // arrived.
        //
        // The refusal is said aloud with a `RESOURCE_RCL`, not silence. The path is not
        // new — the receiver uses the same path to reject a transfer that gave up on
        // retry-timeout (`tick`), and the sender learns of the refusal at once,
        // instead of finding out by retransmits. There is no amplification here:
        // RCL is shorter than the announce it answers.
        if self.incoming.len() >= MAX_INCOMING_RESOURCES {
            out.refused_sessions += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        }
        // TASK-270 NEW-5: `adv.t` is the sender's number; a plain sum overflows
        // on it (a panic in debug, a wrap in release).
        let over_budget = usize::try_from(adv.t)
            .ok()
            .and_then(|t| self.incoming_declared_bytes().checked_add(t))
            .is_none_or(|total| total > MAX_INCOMING_BYTES);
        if over_budget {
            out.refused_bytes += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        }
        let Ok(mut rx) = ResourceReceiver::accept(&adv, self.sdu) else {
            out.refused_oversize += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        };
        // RNS-C2-S3b: part-rtx timeout from the measured link RTT (fallback default).
        rx.set_part_rtx_timeout(min_resource::consts::part_rtx_timeout_for_rtt(self.rtt));
        // TASK-440: the RNS part deadline from the measured rate (the lever
        // is the bench's counterfactual arm, on outside `test-utils`).
        rx.set_part_deadline_from_eifr(part_deadline_from_eifr_measurement());
        // TASK-791: no window above the path's transmit queue; before the
        // warm start, which the cap then bounds.
        rx.set_window_cap(self.window_cap());
        // `RES-WARM-WINDOW` (`Resource.py:216-219`): a warm start of the window.
        if let Some(w) = self.last_incoming_window {
            rx.set_start_window(w);
        }
        out.accepted += 1;
        let rx = self.made(rx);
        self.incoming.insert(rhash.clone(), rx);
        // first REQ
        if let Some(req) = self.incoming.get_mut(&rhash).unwrap().take_request_at(now) {
            out.sends.push((RESOURCE_REQ_CONTEXT, req));
        }
    }

    fn on_request(&mut self, plain: &[u8], out: &mut RouterOut) {
        let Ok(req) = unpack_resource_req(plain) else {
            return;
        };
        let Some(sender) = self.outgoing.get_mut(&req.hash) else {
            return;
        };
        // TASK-669: the parts handed out before this request are the ones
        // the receiver confirmed by asking for the next window.
        let confirmed = sender.progress();
        let act = sender.on_request(&req);
        out.bulk_parts = sender.advertisement().t > BULK_RESOURCE_MIN;
        for p in act.parts {
            out.sends.push((RESOURCE_CONTEXT, p));
        }
        if let Some(hmu) = act.hmu {
            out.sends.push((RESOURCE_HMU_CONTEXT, hmu));
        }
        // MSGR-ATTACH-progress: each REQ batch advances sent_parts.
        out.outgoing_progress = Some((req.hash.clone(), sender.progress() as f32));
        out.outgoing_confirmed = Some((req.hash.clone(), confirmed, act.awaiting_proof));
    }

    fn on_part(&mut self, part: &[u8], out: &mut RouterOut, now: f64) {
        // `INBOUND-MTU-UNENFORCED`. The receiver puts `part_data` into the slot, without
        // checking the length against anything: `sdu` takes part only in `accept()` when
        // computing `total_parts`, and the receiver keeps it only to price the
        // part deadline (TASK-440, `ResourceReceiver::part_wait`), never to check a length.
        // Nothing is checked against it there, but here it is: the demultiplexer itself
        // created EACH of its receivers via `accept(&adv, SDU)` with the same
        // constant, so one cap is exact for all.
        //
        // Measurement before the fix (`tests/inbound_part_exceeds_sdu.rs`): 73 parts of
        // 61 440 B each occupy 73 slots at a declared 30 636 B — **×146.4**.
        // By construction the global budget does not clamp this gap: it
        // is denominated in DECLARED bytes (`incoming_declared_bytes() +
        // adv.t`), while memory is spent on DELIVERED ones.
        //
        // The cap here is NOT the protocol MTU of 500 B: a frame is legitimately
        // much larger (`MAX_PENDING_FRAME` = 64 KiB), and clamping it would kill
        // preauth fragments and the Resource along with it.
        if part.len() > self.sdu {
            out.refused_part_len += 1;
            tracing::warn!(
                len = part.len(),
                sdu = self.sdu,
                "resource part longer than SDU — dropped (INBOUND-MTU-UNENFORCED)"
            );
            return;
        }
        // Demultiplexer: a part carries no resource-hash. We feed
        // the receivers; the owner is the one whose `on_part` returned anything but `NoMatch`
        // (map_hash matched ITS random_hash). Previously the owner was derived from
        // a side effect of `progress()` growth — latently fragile (a matched part without
        // progress growth would be falsely counted as foreign). Now ownership is read
        // from the explicit match signal `PartOutcome`; `progress()` is taken only
        // for the UI tick after a match has been established.
        // The reaction is BY `outcome` (as the R3 driver does), NOT per part:
        // ReadyToAssemble → assemble+proof; NeedRequest (window
        // selected, outstanding==0) → next REQ; InFlight → we wait for
        // the rest of the window (otherwise a REQ flood + repeated parallel
        // requests for the same parts).
        let mut owner: Option<(Vec<u8>, PartOutcome)> = None;
        for (rh, rx) in self.incoming.iter_mut() {
            let before = rx.premature_rerequests();
            let outcome = rx.on_part_at(part, now);
            let after = rx.premature_rerequests();
            out.premature_rerequests.0 += after.0 - before.0;
            out.premature_rerequests.1 += after.1 - before.1;
            if outcome != PartOutcome::NoMatch {
                // MSGR-ATTACH-progress-rx: a progress tick (rhash, [0.0..1.0]).
                // The UI draws a placeholder per-rhash and removes it on LxmfReceived
                // (completed_lxmf via the completion arm).
                out.incoming_progress = Some((rh.clone(), rx.progress() as f32));
                out.incoming_data_len = Some(rx.declared_data_size() as u64);
                owner = Some((rh.clone(), outcome));
                break;
            }
        }
        let Some((rh, outcome)) = owner else {
            // PKT-F1: there is no live receiver — but this may be a "knock" on an already
            // assembled resource (the sender did not see our proof).
            // We answer with a repeat of the proof from the TIME_WAIT trace. A miss on a foreign
            // part remains the same no-op as before.
            if let Some(echo) = self.echoes.values().find(|e| e.matches(part)) {
                out.sends
                    .push((RESOURCE_PRF_CONTEXT, echo.proof_payload().to_vec()));
                out.proof_echo = true;
            }
            return;
        };
        match outcome {
            PartOutcome::ReadyToAssemble => {
                let dk = &self.derived_key;
                let rx = self.incoming.get_mut(&rh).unwrap();
                let res = rx.assemble(|s| {
                    // A hash of another width cannot be a nonce: corrupt.
                    let nonce_src: &[u8; 32] = rh.as_slice().try_into().ok()?;
                    let mut stream = s.to_vec();
                    min_crypto::xor_resource_stream(dk, nonce_src, &mut stream);
                    Some(stream)
                });
                match res {
                    Ok(AssembleOutcome::Complete(a)) => {
                        out.sends
                            .push((RESOURCE_PRF_CONTEXT, a.proof_payload.clone()));
                        out.completed = Some((rh.clone(), a.data));
                        // `RES-WARM-WINDOW` (`Link.py:1284`): remember the window of
                        // the COMPLETED reception — the next one starts from it.
                        self.last_incoming_window = Some(
                            self.incoming
                                .get(&rh)
                                .expect("owner just matched")
                                .window()
                                .0,
                        );
                        // PKT-F1: the receiver moves into a TIME_WAIT trace. Its buffer
                        // of parts is released — the trace costs tens of bytes.
                        let rx = self.incoming.remove(&rh).expect("owner just matched").inner;
                        // TASK-464: as on the sender side, only a reception
                        // that asked twice reaches the journal.
                        let (_, parts) = rx.parts();
                        let (after_timeout, after_progress) = rx.premature_rerequests();
                        if after_timeout + after_progress > 0 {
                            tracing::info!(
                                parts = parts as u64,
                                premature_after_timeout = after_timeout,
                                premature_after_progress = after_progress,
                                "Resource received with re-asks"
                            );
                        } else {
                            tracing::debug!(parts = parts as u64, "Resource received");
                        }
                        if self.proof_knocks > 0 {
                            if let Some(echo) = rx.into_proof_echo(a.proof_payload) {
                                self.echoes.insert(rh.clone(), echo);
                            }
                        }
                    }
                    Ok(AssembleOutcome::Corrupt) | Err(_) => {
                        // `RES-CORRUPT-NO-RCL`: the receiver simply vanished, and
                        // the sender waited out the full retransmit budget —
                        // a transfer that would never converge kept
                        // the link busy to the very end. The refusal must travel
                        // back: `RESOURCE_RCL` — the same path by which
                        // a receiver gives up in RNS (`Resource._rejected()`),
                        // and on that side it is already handled by `on_outgoing_rejected`.
                        out.sends.push((RESOURCE_RCL_CONTEXT, rh.clone()));
                        self.incoming.remove(&rh);
                    }
                }
            }
            PartOutcome::NeedRequest => {
                if let Some(req) = self.incoming.get_mut(&rh).unwrap().take_request_at(now) {
                    out.sends.push((RESOURCE_REQ_CONTEXT, req));
                    out.window_requests += 1;
                }
            }
            PartOutcome::InFlight => {}
            // owner is set only when outcome != NoMatch (see the filter
            // above) ⇒ it never reaches here; the arm is for exhaustiveness.
            PartOutcome::NoMatch => {}
        }
    }

    fn on_hmu(&mut self, plain: &[u8], out: &mut RouterOut, now: f64) {
        let Ok((hash, seg, hm)) = unpack_resource_hmu(plain) else {
            return;
        };
        let Some(rx) = self.incoming.get_mut(&hash) else {
            return;
        };
        rx.on_hashmap_update(seg, &hm);
        if let Some(req) = rx.take_request_at(now) {
            out.sends.push((RESOURCE_REQ_CONTEXT, req));
            // `PKT-F20`: a continuation after HMU is also a reception step, not
            // an idle period: the hash map advanced, so the transfer is alive.
            out.window_requests += 1;
        }
    }

    fn on_proof(&mut self, plain: &[u8], out: &mut RouterOut) {
        if plain.len() < RESOURCE_HASH_LEN {
            return;
        }
        let hash = plain[..RESOURCE_HASH_LEN].to_vec();
        if let Some(sender) = self.outgoing.get_mut(&hash) {
            if sender.on_proof(plain) {
                let cost = sender.stats();
                // TASK-464: a clean transfer is the file lines' business; one
                // that paid in repeats reaches the journal.
                let costly = cost.resends > 0 || cost.adv_retries > 0 || cost.proof_knocks > 0;
                if costly {
                    tracing::info!(
                        parts = cost.parts as u64,
                        resends = cost.resends,
                        adv_retries = cost.adv_retries,
                        proof_knocks = cost.proof_knocks,
                        "Resource sent with repeats"
                    );
                } else {
                    tracing::debug!(parts = cost.parts as u64, "Resource sent");
                }
                out.delivered = Some(hash.clone());
                self.outgoing.remove(&hash);
            }
        }
    }

    /// `RESOURCE_ICL`: the sender cancelled ITS transfer ⇒ we drop the receiver.
    /// A mirror of `Link.py:1131-1138` — there the loop runs over `incoming_resources`
    /// and only over them. It does not touch outgoing ones: for those we have RCL.
    fn on_incoming_cancel(&mut self, plain: &[u8]) {
        if plain.len() >= RESOURCE_HASH_LEN {
            let h = plain[..RESOURCE_HASH_LEN].to_vec();
            self.incoming.remove(&h);
        }
    }

    /// `RESOURCE_RCL`: the receiver gave up on OUR transfer ⇒ we drop
    /// the sender AND report upward. A mirror of `Link.py:1140-1147` →
    /// `Resource._rejected()`.
    ///
    /// The signal upward is the point of the fix (PKT-F8). A dropped sender no longer
    /// reaches `TxTick::Failed`, so without it the only path
    /// of a transfer into "not delivered" was the death of the Link by `STALE_TIME`
    /// (720 s), and with a live keepalive — none at all.
    ///
    /// We set the flag only if such a sender was ours: an RCL for a foreign
    /// hash is not our failure, and inventing it in the UI would be dishonest.
    fn on_outgoing_rejected(&mut self, plain: &[u8], out: &mut RouterOut) {
        if plain.len() >= RESOURCE_HASH_LEN {
            let h = plain[..RESOURCE_HASH_LEN].to_vec();
            if self.outgoing.remove(&h).is_some() {
                out.rejected = Some(h);
            }
        }
    }

    /// `(accepted, total)` parts across all INCOMING Resources of this Link.
    ///
    /// Needed by the measurement of abandoned transfers: from outside (`node_loop`) only
    /// `link_id` is visible, while the reception state lives here. We sum, because on top of
    /// one Link there may be several Resources (the demultiplexer by
    /// `RES-INCOMING-UNCAPPED`: how many incoming Resources are alive now.
    ///
    /// Needed as a POSITIVE discriminator. Counting the accepted ones "by absence of
    /// refusal" is not allowed: a packet that did not pass the outer Link layer also gives no
    /// refusal, and silence would read as reception (this is exactly where the first version of the
    /// arm counted 149 accepted out of 149).
    pub fn incoming_count(&self) -> usize {
        self.incoming.len()
    }

    /// Whether the receiver of `hash` is alive.
    pub(super) fn has_incoming(&self, hash: &[u8]) -> bool {
        self.incoming.contains_key(hash)
    }

    /// TASK-375: the progress marker of the live receiver of `hash`.
    pub(super) fn incoming_marker(&self, hash: &[u8]) -> Option<u64> {
        self.incoming.get(hash).map(|rx| rx.progress_marker())
    }

    /// TASK-375: the progress marker of the live sender of `hash`. It also
    /// moves on a re-request that shows the receiver stored a re-served part,
    /// which is how a transfer resumes after a break.
    pub(super) fn outgoing_marker(&self, hash: &[u8]) -> Option<u64> {
        self.outgoing.get(hash).map(|tx| tx.progress_marker())
    }

    /// `RES-INCOMING-UNCAPPED`: how many bytes in total are DECLARED by live
    /// incoming Resources.
    ///
    /// By iteration, not a counter field: receivers are removed from the map in four
    /// different places (assembly, cancellation, expiry, ICL), and a field would drift
    /// from the map at the first of them that someone adds a fifth to.
    pub fn incoming_declared_bytes(&self) -> usize {
        self.incoming.values().map(|rx| rx.declared_size()).sum()
    }

    /// resource-hash); the bundle fetch has exactly one.
    pub fn incoming_parts(&self) -> (usize, usize) {
        self.incoming
            .values()
            .map(|rx| rx.parts())
            .fold((0, 0), |(a, b), (c, d)| (a + c, b + d))
    }

    /// The driver loop for retry/timeout over all Resource sessions of the Link.
    /// node_loop calls it periodically (`watchdog_tick`, 1 s) with `now`
    /// (absolute, s). Each receiver/sender ticks:
    ///   * receiver `Request` → re-REQ (recovery of lost parts);
    ///   * receiver `Failed` → `RESOURCE_RCL`(hash) + drop of the receiver;
    ///   * sender `Failed` → `RESOURCE_ICL`(hash) + drop + a signal to the caller
    ///     (to emit `SendStatus::Failed`).
    ///
    /// Packets — plaintext (the caller Token-encrypts, as in `route`).
    pub fn tick(&mut self, now: f64) -> ResourceTick {
        let mut out = self.tick_incoming(now);

        // PKT-F1: TIME_WAIT traces of assembled Resources. Once expired, there is no longer
        // anyone to knock for and no reason to: by this time the sender has either got the proof,
        // or exhausted its knocks.
        self.echoes.retain(|_, echo| !echo.tick(now));

        let mut drop_tx: Vec<Vec<u8>> = Vec::new();
        // PKT-F1: the policy is re-read on EVERY tick, not only at
        // `start_send`. The sender is born before the driver manages to
        // pass the config (the context is created and immediately sends the ADV), and a cap
        // captured at birth would be the default — the counterfactual arm then
        // leaks: the "off" measurement was catching knocks.
        let knock_cap = self.proof_knocks;
        // TASK-767: the senders in the order they were made, not the map's.
        let mut senders: Vec<_> = self.outgoing.iter_mut().collect();
        senders.sort_unstable_by_key(|(_, tx)| tx.made);
        for (rh, tx) in senders {
            tx.set_proof_knock_cap(knock_cap);
            match tx.tick(now) {
                TxTick::Idle => {}
                // PKT-F1: a knock on a silent proof — a repeat of the last part.
                TxTick::KnockProof(part) => {
                    out.sends.push((RESOURCE_CONTEXT, part));
                    out.proof_knocks += 1;
                }
                // SIM-FIND-13-S3: the ADV apparently did not arrive — we repeat it.
                // The segment index is the same `0` as at the first send
                // (scope R3 — one segment), otherwise the receiver would take the repeat
                // for another segment.
                TxTick::Readvertise => {
                    out.sends
                        .push((RESOURCE_ADV_CONTEXT, tx.advertisement().pack(0)));
                    out.readvertised += 1;
                }
                TxTick::Failed => {
                    out.sends.push((RESOURCE_ICL_CONTEXT, rh.clone()));
                    out.failed_outgoing.push(rh.clone());
                    drop_tx.push(rh.clone());
                }
            }
        }
        for rh in drop_tx {
            self.outgoing.remove(&rh);
        }

        out
    }

    /// The receivers' half of [`Self::tick`]: re-REQs on part timeout and
    /// `RESOURCE_RCL` for the ones that gave up. TASK-437: the node also
    /// calls it between the 1 s ticks, so a receiver's deadline, which runs
    /// from its last activity, is met to within that finer period; the
    /// senders keep the 1 s cadence.
    pub fn tick_incoming(&mut self, now: f64) -> ResourceTick {
        let mut out = ResourceTick::default();
        let mut drop_rx: Vec<Vec<u8>> = Vec::new();
        // TASK-767: the receivers in the order they were made, not the map's.
        let mut receivers: Vec<_> = self.incoming.iter_mut().collect();
        receivers.sort_unstable_by_key(|(_, rx)| rx.made);
        for (rh, rx) in receivers {
            match rx.tick(now) {
                RxTick::Idle => {}
                RxTick::Request(req) => {
                    out.sends.push((RESOURCE_REQ_CONTEXT, req));
                    out.timeout_requests += 1;
                }
                RxTick::Failed => {
                    out.sends.push((RESOURCE_RCL_CONTEXT, rh.clone()));
                    out.gave_up += 1;
                    drop_rx.push(rh.clone());
                }
            }
        }
        for rh in drop_rx {
            self.incoming.remove(&rh);
        }
        out
    }

    /// TASK-767: `inner` with the next position of this Link's walk order.
    fn made<T>(&mut self, inner: T) -> Made<T> {
        let made = self.next_made;
        self.next_made += 1;
        Made { made, inner }
    }

    /// TASK-767: entries that hold a place in the order the Resource tick
    /// walks in, both halves. The place lives in the map entry, so this is
    /// the maps' size; it was not while the order was kept beside them.
    #[cfg(test)]
    pub(crate) fn order_entries(&self) -> usize {
        self.outgoing.len() + self.incoming.len()
    }

    /// Whether any incoming Resource is in flight on this Link.
    pub fn is_receiving(&self) -> bool {
        !self.incoming.is_empty()
    }
}
