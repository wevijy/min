// SPDX-License-Identifier: Apache-2.0
//! Resource↔Link coupling (R4a). Per-Link Resource sessions +
//! context-router. A mirror of the sans-io core: it works on an ALREADY decrypted
//! plaintext (the caller did `token.decrypt`, as `handlers.rs` does),
//! and returns packets to send (the caller Token-encrypts them into a DataPacket).
//!
//! **Deliberate deviation from RNS:** an RNS Resource encrypts its own
//! stream and does not let the Link encrypt the parts again. Min seals
//! every part under the Link AEAD (`ResourceLinkContext::outer_seal`);
//! under it the stream is XORed with an XChaCha20 keystream keyed from
//! the Link key and the resource hash (`min_crypto::xor_resource_stream`).
//! That inner layer adds no bytes and carries no MAC. It whitens the
//! stream, so repeated chunks do not collide on `map_hash`, and keeps a
//! part that ever misses `outer_seal` from reaching the air in clear.
//!
//! The Resource sans-io core (R0–R3) and the Link-initiator (R4a-pre) are already
//! verified; here is the glue and demultiplexing of several
//! simultaneous Resources by resource-hash (an advisor invariant).

use min_packet::resource::{
    unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement, RESOURCE_ADV_CONTEXT,
    RESOURCE_CONTEXT, RESOURCE_HASH_LEN, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
    RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};
use min_resource::consts::{MAX_PROOF_KNOCKS, SDU};
use min_resource::receiver::{AssembleOutcome, PartOutcome, ProofEcho, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError, TxTick};
use std::collections::HashMap;
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// A packet to send: `(context_byte, plaintext_payload)`. The caller
/// Token-encrypts the payload and sends `DataPacket::new_for_link`.
pub type OutPacket = (u8, Vec<u8>);

/// `RES-INCOMING-UNCAPPED`: how many incoming Resources a Link accepts
/// AT THE SAME TIME.
///
/// The number is not chosen, it is taken from the end of the wire where concurrency
/// is generated. The only scene where there is much of it is mail sync: the client
/// requests the next page in reply to `want`, WITHOUT waiting for the bodies
/// (there is nothing to match an incoming Resource to its page with — `transient_id` is not
/// written in it), so in the worst case the Link carries
/// `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` transfers. This number is already derived and
/// explained at [`crate::propagation_sync::MAX_SYNC_ROUNDS`]; we take it
/// from there, rather than rewriting it here as a literal.
///
/// Fewer would break mail sync; more is not needed by any honest scene.
pub const MAX_INCOMING_RESOURCES: usize =
    (1 + crate::propagation_sync::MAX_SYNC_ROUNDS as usize) * crate::propagation_sync::MAX_SYNC_IDS;

/// `RES-INCOMING-UNCAPPED`: a cap on the total DECLARED bytes of concurrent
/// incoming Resources of a Link.
///
/// Without it, the count cap does not close exhaustion: 144 receivers at
/// `MAX_TRANSFER_SIZE` is 144 MiB per Link, that is, "the cap exists, yet
/// exhaustion remains". Two caps close DIFFERENT attacks and do not replace each other
/// alone: against the count, a stream of tiny announces (the byte budget does not
/// notice them); against bytes, a dozen huge ones (the count does not notice them).
///
/// The value is twice `config::DEFAULT_MAX_QUEUE_BYTES_PER_DEST` = 4 MiB:
/// that is how much mail the giving side stores per recipient at all, that is,
/// how much sync can bring in one session. The doubling is so that
/// an ordinary transfer over the same Link (an attachment, a PQ bundle) does not compete with
/// the sync for the budget.
pub const MAX_INCOMING_BYTES: usize = 2 * 4 * 1024 * 1024;

/// `LINK-BUDGET-PRODUCT`: what the MARKUP of declared bytes costs.
///
/// `ResourceReceiver::accept` allocates `vec![None; total_parts]` twice —
/// for the parts (`Option<Vec<u8>>`) and for the hashmap (`Option<[u8;4]>`) — that is,
/// it pays for the declaration BEFORE a single byte of the body. Measurement
/// `min-node/tests/link_markup_budget.rs` on the real `SDU`: **31.2 B per
/// part**, 619.5 KiB for the full Link budget.
///
/// `sdu` is taken as a parameter, not a constant, deliberately: the link "markup —
/// a linear function of declared bytes" holds only for a fixed SDU,
/// and it breaks with interop on a foreign MTU. The parameter makes this visible.
///
/// ⚠️ **This is a LOWER bound, and a miss on the dangerous side.** The formula counts
/// only two vectors and sees neither the `ResourceReceiver` structure itself, nor
/// its `hash`/`random_hash`. The check against the allocator
/// (`tests/link_markup_budget.rs`, arm "formula versus allocator"): **99.6%**
/// of the fact on large announces and **92.6%** on small ones, that is, an underestimate
/// of up to 7.4%. A budget on top of it counts the attack as cheaper than it is;
/// the check keeps the divergence within a ±15% band and turns red if it drifts out.
pub fn markup_bytes_for(declared_bytes: usize, sdu: usize) -> usize {
    if sdu == 0 {
        return 0;
    }
    let parts = declared_bytes.div_ceil(sdu);
    parts * (PART_SLOT_BYTES + MAPHASH_SLOT_BYTES)
}

/// `Option<Vec<u8>>` — a pointer niche, so its size equals `Vec`.
const PART_SLOT_BYTES: usize = std::mem::size_of::<Option<Vec<u8>>>();
/// `Option<[u8; MAPHASH_LEN]>` — no niche, alignment 1, hence +1 byte.
const MAPHASH_SLOT_BYTES: usize = std::mem::size_of::<Option<[u8; 4]>>();

/// A completed incoming Resource: `(original_hash, data)`.
pub type CompletedResource = (Vec<u8>, Vec<u8>);

/// The result of routing one incoming RESOURCE packet.
#[derive(Debug, Default)]
pub struct RouterOut {
    /// Packets to send (parts/HMU/REQ/PRF), in order.
    pub sends: Vec<OutPacket>,
    /// If an incoming Resource is assembled — `(resource_hash, payload)`.
    pub completed: Option<CompletedResource>,
    /// An outgoing Resource confirmed by a proof (resource_hash).
    pub delivered: Option<Vec<u8>>,
    /// PKT-F8: the receiver rejected our outgoing Resource (`RESOURCE_RCL`) —
    /// its reception gave up on the retry-timeout. A mirror of `Resource._rejected()`
    /// (`Resource.py:1106-1117`), which in RNS immediately calls the application
    /// callback. Separate from `delivered`: this is a failure, not a delivery.
    pub rejected: Option<Vec<u8>>,
    /// MSGR-ATTACH-progress: the sender's current progress (rhash, [0.0..1.0])
    /// if this routing advanced the send. None — progress
    /// did not change (nothing posted).
    pub outgoing_progress: Option<(Vec<u8>, f32)>,
    /// PKT-F1: an incoming part was answered with a REPEATED `RESOURCE_PRF` from
    /// a TIME_WAIT trace — that is, the mechanism repairing a one-shot proof really
    /// fired (not merely enabled). A metric, not an action.
    pub proof_echo: bool,
    /// MSGR-ATTACH-progress-rx: the receiver's current progress (rhash, [0.0..1.0])
    /// if this packet advanced reception. None — nothing advanced
    /// (a foreign part / already Complete / corrupt). The key is rhash, because
    /// the receiver has no send_id (the sender assigned it); the UI draws
    /// a placeholder per-rhash and removes it on LxmfReceived completion.
    pub incoming_progress: Option<(Vec<u8>, f32)>,
    /// `PKT-F20`: REQs generated by the RECEPTION PROCESS — the window closed
    /// (`PartOutcome::NeedRequest`) or an HMU continuation arrived. A pair to
    /// [`ResourceTick::timeout_requests`], which counts REQs on silence.
    ///
    /// Why separate them. On the wire both are the same `RESOURCE_REQ` (0x03),
    /// and `PktCtx::ResourceReq` in min-sim adds them together. But they mean
    /// the opposite: a window REQ = the transfer is going, a timeout one = it
    /// stood idle for a whole `part_rtx_timeout` window. Without a discriminator, "expensive,
    /// because there are many retransmits" is indistinguishable from "expensive, because
    /// we are idle", and their cures differ.
    pub window_requests: u64,
    /// `RES-INCOMING-UNCAPPED`: refusals to accept an incoming Resource, BROKEN DOWN
    /// by cause. A single counter cannot tell them apart, yet they are cured differently:
    /// "announce above the cap" — a foreign or broken sender; "no room" —
    /// a stream of announces; "budget exhausted" — a stream of large announces.
    ///
    /// The breakdown here is not a luxury: before this change a refusal by `accept` was swallowed
    /// silently (`let Ok(rx) = … else { return }`), that is, the already-existing
    /// cap on `total_parts` was visible to no run.
    pub refused_oversize: u64,
    /// Refused because `MAX_INCOMING_RESOURCES` incoming Resources were already held.
    pub refused_sessions: u64,
    /// Refused because the declared size would take the incoming total past
    /// `MAX_INCOMING_BYTES`.
    pub refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT`: incoming Resources that REACHED `accept`.
    ///
    /// A pair to the three `refused_*`, and they are incomplete without it: zero refusals means
    /// "the cap did not fire" and "nobody reached the cap" at once, while
    /// these are different states. `link_markup_budget.rs` measures what the
    /// state costs; this counter — how many times it was reached.
    pub accepted: u64,
    /// `INBOUND-MTU-UNENFORCED`: parts rejected by length.
    ///
    /// A counter, not a silent drop, exactly by the lesson of
    /// `RELAY-DOES-NOT-CHECK-MTU`: there the verbatim "drop on the
    /// ceiling" killed group delivery, and only the log showed the cost of it.
    /// Here the ceiling is not about MTU (a frame is legitimately 64 KiB — preauth-
    /// fragments, the Resource itself), but about the invariant of the Resource protocol:
    /// slicing is computed from `sdu`, so a part longer than `sdu` is invalid
    /// regardless of which frame it arrived in.
    pub refused_part_len: u64,
}

/// Per-Link Resource state. `outgoing`/`incoming` keyed by
/// resource-hash (32 B) — a demultiplexer of several simultaneous
/// Resources over one Link (an advisor invariant).
pub struct ResourceLinkState {
    /// SEC-4: long-lived copy of session key — zeroize-on-drop.
    derived_key: Zeroizing<[u8; 64]>,
    outgoing: HashMap<Vec<u8>, ResourceSender>,
    incoming: HashMap<Vec<u8>, ResourceReceiver>,
    /// PKT-F1: traces of already-assembled incoming Resources (TIME_WAIT). The key is the
    /// same resource-hash as `incoming`; the receiver MOVES here on
    /// assembly, so it never lives in both maps at once.
    echoes: HashMap<Vec<u8>, ProofEcho>,
    /// PKT-F1: the sender's knock cap (`0` — the mechanism is fully off:
    /// no knocks and no TIME_WAIT traces). The driver updates it from the node config,
    /// as with `rtt`.
    proof_knocks: u32,
    /// RNS-C2-S3b: measured link RTT (s), if known (LRRTT). It applies
    /// to the part-rtx timeout of EVERY new sender/receiver. `None` → the conservative
    /// ASSUMED_RTT default (zero regression for links without RTT).
    rtt: Option<f64>,
    /// `RES-WARM-WINDOW`: the window on which the LAST incoming Resource of
    /// this Link ended (`Link.last_resource_window`, `Link.py:1284`). The new
    /// receiver starts from it instead of the cold `WINDOW = 4`.
    ///
    /// Incoming only — as in RNS: the receiver's window is observable only on
    /// reception; the sender does not have it. And only `window`, not `window_max`:
    /// the ceiling is earned again by tiering, otherwise one fast resource
    /// would forever remove the safety catch from the subsequent ones.
    last_incoming_window: Option<usize>,
}

impl ResourceLinkState {
    /// New state on top of the established Link session key.
    pub fn new(derived_key: impl Into<Zeroizing<[u8; 64]>>) -> Self {
        Self {
            derived_key: derived_key.into(),
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            echoes: HashMap::new(),
            proof_knocks: MAX_PROOF_KNOCKS,
            rtt: None,
            last_incoming_window: None,
        }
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
        // P2 (roadmap §4.3): conditional bz2 by RNS semantics (we compress only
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
            stream, // payload_stream: bz2 or raw
            compressed,
            prefix_random,
            resource_random,
            SDU,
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
        let Ok(mut rx) = ResourceReceiver::accept(&adv, SDU) else {
            out.refused_oversize += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        };
        // RNS-C2-S3b: part-rtx timeout from the measured link RTT (fallback default).
        rx.set_part_rtx_timeout(min_resource::consts::part_rtx_timeout_for_rtt(self.rtt));
        // `RES-WARM-WINDOW` (`Resource.py:216-219`): a warm start of the window.
        if let Some(w) = self.last_incoming_window {
            rx.set_start_window(w);
        }
        out.accepted += 1;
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
        let act = sender.on_request(&req);
        for p in act.parts {
            out.sends.push((RESOURCE_CONTEXT, p));
        }
        if let Some(hmu) = act.hmu {
            out.sends.push((RESOURCE_HMU_CONTEXT, hmu));
        }
        // MSGR-ATTACH-progress: each REQ batch advances sent_parts.
        out.outgoing_progress = Some((req.hash.clone(), sender.progress() as f32));
    }

    fn on_part(&mut self, part: &[u8], out: &mut RouterOut, now: f64) {
        // `INBOUND-MTU-UNENFORCED`. The receiver puts `part_data` into the slot, without
        // checking the length against anything: `sdu` takes part only in `accept()` when
        // computing `total_parts`, and is not stored at all on the receiver
        // (`self.sdu` — 0 occurrences in `min-resource/src/receiver.rs`).
        // There is nothing to check against there, but there is here: the demultiplexer itself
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
        if part.len() > SDU {
            out.refused_part_len += 1;
            tracing::warn!(
                len = part.len(),
                sdu = SDU,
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
            let outcome = rx.on_part_at(part, now);
            if outcome != PartOutcome::NoMatch {
                // MSGR-ATTACH-progress-rx: a progress tick (rhash, [0.0..1.0]).
                // The UI draws a placeholder per-rhash and removes it on LxmfReceived
                // (completed_lxmf via the completion arm).
                out.incoming_progress = Some((rh.clone(), rx.progress() as f32));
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
                        let rx = self.incoming.remove(&rh).expect("owner just matched");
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
    fn has_incoming(&self, hash: &[u8]) -> bool {
        self.incoming.contains_key(hash)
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
        let mut out = ResourceTick::default();

        let mut drop_rx: Vec<Vec<u8>> = Vec::new();
        for (rh, rx) in self.incoming.iter_mut() {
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
        for (rh, tx) in self.outgoing.iter_mut() {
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
}

/// Outcome of `ResourceLinkState::tick` (plaintext packets + failures).
#[derive(Debug, Default)]
pub struct ResourceTick {
    /// Packets to send (REQ/RCL/ICL, plaintext), in order.
    pub sends: Vec<OutPacket>,
    /// resource-hashes of outgoing Resources that failed on retry-timeout.
    pub failed_outgoing: Vec<Vec<u8>>,
    /// PKT-F1: how many knocks on a silent proof went out this tick (a metric:
    /// exactly that many times a `RESOURCE_PRF` was lost).
    pub proof_knocks: u64,
    /// `PKT-F20`: REQs sent ON TIMEOUT — reception stood idle for a whole window
    /// `part_rtx_timeout` without a single new part. A pair to
    /// [`RouterOut::window_requests`]; see the analysis there of why they are separated.
    pub timeout_requests: u64,
    /// `PKT-F20`: how many INCOMING Resources gave up on this tick
    /// (`MAX_RETRIES` windows of silence ⇒ `RESOURCE_RCL` + reset of all received
    /// parts). Each such refusal on the other side kills the sender, and the body
    /// will be re-sent as a NEW Resource — there is no resume, neither ours nor in RNS.
    pub gave_up: u64,
    /// `PKT-F20`: ADV repeats (`TxTick::Readvertise`). Together with the counter of
    /// started transfers, it accounts for `resource_adv` on the wire without remainder.
    pub readvertised: u64,
}

/// R4b-integ: is `context` one of the RESOURCE contexts
/// (0x01–0x07)? Used by node_loop to peek BEFORE decrypt:
/// a RESOURCE packet on a live Link → `ResourceLinkContext`, otherwise
/// the untouched `handle_incoming_link_data` (keepalive/linkclose/none).
/// The contexts are contiguous and do not overlap with `CONTEXT_KEEPALIVE`
/// (0xFA)/`CONTEXT_LINKCLOSE` (0xFC)/`CONTEXT_NONE` (0x00).
pub fn is_resource_context(context: u8) -> bool {
    (RESOURCE_CONTEXT..=RESOURCE_RCL_CONTEXT).contains(&context)
}

/// What node_loop must do after routing a RESOURCE packet
/// over a live Link. `sends` are ALREADY Link-Token-encrypted (the caller only
/// wraps them in `DataPacket::new_for_link(link_id, payload, ctx)`).
#[derive(Debug, Default)]
pub struct ResourceRouteOutcome {
    /// Packets to send (ctx, Link-encrypted payload), in order.
    pub sends: Vec<OutPacket>,
    /// An incoming Resource is assembled: raw signed-LXMF bytes. The caller:
    /// `min_lxmf::parse` + verify (as `handle_incoming_data` does).
    pub completed_lxmf: Option<Vec<u8>>,
    /// MSGR-ATTACH-progress receiver-bar: the `rhash` of the assembled Resource
    /// (hex). The caller passes it into `NodeEvent::LxmfReceived.resource_
    /// rhash_hex`, so that Android matches it with the `ResourceReceiveProgress` event
    /// (it names the progress by the same `rhash_hex`). `Some` ⇒ the Resource path
    /// (a large attachment); paired with `completed_lxmf=Some`.
    pub completed_rhash_hex: Option<String>,
    /// An outgoing Resource confirmed by a proof: `(send_id, outbox_id)`
    /// for the `SendStatus::Delivered` emit + `outbox_mark_delivered`.
    pub delivered: Option<(String, i64)>,
    /// PQ-BODY-1 **P2-A.2**: an outgoing propagation-delivery Resource confirmed by
    /// the recipient's proof — the `transient_id` of the store record for **delete-on-proof**.
    /// A channel separate from `delivered` (delivery has no outbox row; we delete
    /// the stored envelope, not mark the outbox as delivered).
    pub delivered_delivery: Option<Vec<u8>>,
    /// `GROUP-META-RESOURCE-UNTRACKED`: a watched send was proved by its
    /// receiver — the token it was started with.
    pub delivered_watched: Option<[u8; WATCH_TOKEN_LEN]>,
    /// PKT-F8: the receiver rejected the outgoing Resource (`RESOURCE_RCL`) —
    /// `(send_id, outbox_id)` for the same `fail_upload_attempt` by which
    /// a timeout failure is already handled (`ResourceContextTick::failed`).
    /// `None` for delivery transfers: they have no outbox row, the envelope waits
    /// for the next announce (as at Link teardown too).
    pub rejected: Option<(String, i64)>,
    /// MSGR-ATTACH-progress: `(send_id, progress [0.0..1.0])` if
    /// this packet advanced the send. None — progress did not change.
    /// The rhash→send_id mapping goes through `outgoing_ids` (single source).
    pub progress: Option<(String, f32)>,
    /// MSGR-ATTACH-progress-rx: `(rhash_hex, progress [0.0..1.0])` if
    /// this packet advanced reception. The receiver has no send_id (the sender assigned it);
    /// the UI uses rhash_hex as the placeholder key.
    pub incoming_progress: Option<(String, f32)>,
    /// PKT-F1: answered with a repeat proof from a TIME_WAIT trace (a metric).
    pub proof_echo: bool,
    /// `PKT-F20`: a REQ in the course of reception (see [`RouterOut::window_requests`]).
    pub window_requests: u64,
    /// `PKT-F20`: an arriving `RESOURCE_RCL` killed OUR outgoing Resource.
    ///
    /// Separate from [`Self::rejected`], which carries `(send_id, outbox_id)` and
    /// is therefore empty for delivery and untracked transfers (they have no outbox row).
    /// For the restart metric the fact that the transfer died matters, not whether
    /// a queue row was found for it — otherwise the counter would show zero where
    /// the transfer will nevertheless be re-sent.
    pub rejected_any: bool,
    /// `RES-INCOMING-UNCAPPED`: refusals to accept an incoming Resource, by cause
    /// (see the same-named fields of [`RouterOut`]).
    pub refused_oversize: u64,
    /// Refused for lack of a free incoming slot.
    pub refused_sessions: u64,
    /// Refused for lack of incoming byte budget.
    pub refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT`: see [`RouterOut::accepted`].
    pub accepted: u64,
    /// `LINK-BUDGET-PRODUCT`: refusals against the GLOBAL node budget. Kept apart from
    /// `refused_bytes` (per-Link) on purpose: "this Link's budget is exhausted"
    /// waits, while "the node budget is exhausted" means load or attack — they are cured
    /// differently. Set in the node wrapper, not in the sans-io `route`.
    pub refused_global: u64,
    /// `LINK-PQ-UPGRADE`: the packet opened under this context's key. Its
    /// absence on an upgraded Link is `link_pq_unopened_after_switch`.
    pub opened: bool,
    /// `LINK-PQ-UPGRADE` (§3.6 I2): Resource packets the upgrade quarantine
    /// dropped — not the expected advertisement, a second one, a packet of
    /// another transfer, or an assembled payload of the wrong length.
    pub quarantine_drops: u64,
    /// `LINK-PQ-UPGRADE`: the admitted upgrade transfer assembled to its exact
    /// length. Never reported as `completed_lxmf`.
    pub upgrade_message: Option<Vec<u8>>,
    /// `LINK-PQ-UPGRADE` (§6.2): the admitted upgrade transfer's receiver is
    /// gone without a payload (corrupt assembly or the sender's cancel):
    /// `Failed{resource_rx}`.
    pub upgrade_rx_failed: bool,
}

/// R4b-integ production wrapper over the proven [`ResourceLinkState`]:
/// (1) owns the Link-layer Token-crypt (node_loop stays
/// transport-only); (2) binds the outgoing resource-hash to
/// `(send_id, outbox_id)` — without it there is nothing to emit `Delivered` on
/// the Resource proof. `ResourceLinkState` is NOT touched (resource_e2e.rs
/// proven, surgical).
pub struct ResourceLinkContext {
    state: ResourceLinkState,
    /// resource_hash → (send_id, outbox_id) for outgoing Resources.
    outgoing_ids: HashMap<Vec<u8>, (String, i64)>,
    /// P2-A.2: resource_hash → propagation `transient_id` for outgoing
    /// **delivery** Resources (node → recipient). Separate from `outgoing_ids`
    /// (delivery has no outbox); delete-on-proof, teardown does NOT emit Failed.
    outgoing_delivery: HashMap<Vec<u8>, Vec<u8>>,
    /// `GROUP-META-RESOURCE-UNTRACKED`: resource_hash → the token of a send
    /// whose proof the caller waits for ([`Self::start_send_watched`]).
    outgoing_watched: HashMap<Vec<u8>, [u8; WATCH_TOKEN_LEN]>,
    /// S4: link_id for the AAD of the outer Link layer.
    link_id: [u8; 16],
    /// S4: our role in the Link — the `tx_dir`/`rx_dir` AAD (anti-reflection).
    role: crate::events::LinkRole,
    /// Deferred starts under [`serialize_outgoing_measurement`] wait
    /// until `state.outgoing` empties. Draining happens in [`Self::tick`].
    /// `STAGE-OVERTAKEN-BY-BODY`: here also wait the sends that came while a
    /// handshake stage was in flight; they start once none is left.
    outgoing_pending: VecDeque<PendingOutgoing>,
    /// `STAGE-OVERTAKEN-BY-BODY`: resource hashes of the handshake stages
    /// sent on this Link ([`Self::start_send_stage`]). Pruned against
    /// `state.outgoing`, so a finished or failed stage needs no removal.
    outgoing_stages: std::collections::HashSet<Vec<u8>>,
    /// `LINK-PQ-UPGRADE`: set while the Link upgrades (§3.6 I2); `None` on
    /// every other Link, where the context behaves as before.
    upgrade_gate: Option<UpgradeGate>,
}

/// `LINK-PQ-UPGRADE` §3.2 item 3 and §3.6 I2: the Resource half of the
/// quarantine. While a Link upgrades it carries exactly one upgrade transfer
/// in each direction, and every Resource packet has to belong to one of them.
#[derive(Debug, Default)]
struct UpgradeGate {
    /// Lengths an advertisement may have in the current state; empty means
    /// no advertisement is expected (I in `AwaitAck`).
    expected: Vec<usize>,
    /// The advertisement admitted in the current state. Its presence is "the
    /// first ADV in this state was seen".
    incoming: Option<GatedIncoming>,
    /// The upgrade messages this side sent on this Link, by resource hash.
    /// All of them, not only the current one: a late proof or request for
    /// M1 after M3 has left is still an upgrade transfer's packet.
    outgoing: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct GatedIncoming {
    hash: Vec<u8>,
    /// The length the gate matched; the assembled payload must have it.
    len: usize,
    /// The router accepted the advertisement: a receiver exists (or existed).
    receiving: bool,
    /// Assembled, or its reception already reported as failed.
    done: bool,
}

/// Resource hash a non-part Resource packet refers to, if it has one.
fn referenced_hash(context: u8, plain: &[u8]) -> Option<Vec<u8>> {
    match context {
        RESOURCE_REQ_CONTEXT => unpack_resource_req(plain).ok().map(|req| req.hash),
        RESOURCE_HMU_CONTEXT => unpack_resource_hmu(plain).ok().map(|(hash, _, _)| hash),
        RESOURCE_PRF_CONTEXT | RESOURCE_ICL_CONTEXT | RESOURCE_RCL_CONTEXT => {
            plain.get(..RESOURCE_HASH_LEN).map(<[u8]>::to_vec)
        }
        _ => None,
    }
}

/// `RES-OUTGOING-NOT-SERIALIZED` measurement (temporary, process-wide
/// lever, NOT a permanent API — remove it together with closing the backlog line).
///
/// Global (`AtomicBool`), not a field of `ResourceLinkContext`: the context
/// is created in 12 places in `node.rs`, and threading the flag through each
/// constructor is excessive for a temporary measurement lever of a single
/// simulator run — the calling side (a min-sim scenario/test)
/// calls [`set_serialize_outgoing_measurement`] once before the start of
/// node_loop, not on every Link.
///
/// `false` (the default) — today's behaviour: several outgoing
/// Resources on one Link in parallel, unchanged.
///
/// `true` — strict serialization with N=1: while `state.outgoing` is not empty,
/// the next `start_send_tracked`/`start_send_delivery`/
/// `start_send_untracked` does not start at once, but is queued in
/// `outgoing_pending` and returns `Ok(None)`; [`ResourceLinkContext::tick`]
/// starts the next deferred one when `outgoing` is freed (proof/
/// ICL/timeout) — with a delay of up to one tick period; draining happens only there.
///
/// Behind `test-utils`: without it the lever does not exist and the
/// behaviour is the default.
#[cfg(any(test, feature = "test-utils"))]
static SERIALIZE_OUTGOING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// See [`SERIALIZE_OUTGOING`].
#[cfg(any(test, feature = "test-utils"))]
pub fn set_serialize_outgoing_measurement(on: bool) {
    SERIALIZE_OUTGOING.store(on, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(any(test, feature = "test-utils"))]
fn serialize_outgoing_measurement() -> bool {
    SERIALIZE_OUTGOING.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(any(test, feature = "test-utils")))]
fn serialize_outgoing_measurement() -> bool {
    false
}

/// One deferred `start_send_*` under `serialize_outgoing`
/// (`RES-OUTGOING-NOT-SERIALIZED`, measurement). It stores exactly the arguments
/// that [`ResourceLinkState::start_send`] lacks, so that later
/// it can restore the binding (`outgoing_ids`/`outgoing_delivery`/nothing).
enum PendingOutgoing {
    Tracked {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        send_id: String,
        outbox_id: i64,
    },
    Delivery {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        transient_id: Vec<u8>,
    },
    Untracked {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        /// Sent by [`ResourceLinkContext::start_send_stage`].
        stage: bool,
        /// Sent by [`ResourceLinkContext::start_send_watched`].
        watch: Option<[u8; WATCH_TOKEN_LEN]>,
    },
}

/// Length of the token a watched send is proved by: the proof registry keys
/// it as it keys a packet hash.
pub const WATCH_TOKEN_LEN: usize = min_identity::TRUNCATED_HASH_LEN;

impl ResourceLinkContext {
    /// A new context on top of the established Link session key. `link_id`+`role`
    /// — for the XChaCha20-Poly1305 AAD of the outer Link layer (WIRE-CRYPTO-2 S4).
    pub fn new(
        derived_key: impl Into<Zeroizing<[u8; 64]>>,
        link_id: [u8; 16],
        role: crate::events::LinkRole,
    ) -> Self {
        Self {
            state: ResourceLinkState::new(derived_key),
            outgoing_ids: HashMap::new(),
            outgoing_delivery: HashMap::new(),
            outgoing_watched: HashMap::new(),
            link_id,
            role,
            outgoing_pending: VecDeque::new(),
            outgoing_stages: std::collections::HashSet::new(),
            upgrade_gate: None,
        }
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: whether a handshake stage is still in flight
    /// on this Link.
    fn stage_in_flight(&mut self) -> bool {
        let live = &self.state.outgoing;
        self.outgoing_stages.retain(|h| live.contains_key(h));
        !self.outgoing_stages.is_empty()
    }

    /// Start one deferred transfer and register it the way its direct start
    /// would have. Returns the plaintext `RESOURCE_ADV`.
    fn start_pending(&mut self, pending: PendingOutgoing) -> Result<OutPacket, String> {
        match pending {
            PendingOutgoing::Tracked {
                data,
                prefix_random,
                resource_random,
                send_id,
                outbox_id,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    self.outgoing_ids.insert(rhash, (send_id, outbox_id));
                    adv
                }),
            PendingOutgoing::Delivery {
                data,
                prefix_random,
                resource_random,
                transient_id,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    self.outgoing_delivery.insert(rhash, transient_id);
                    adv
                }),
            PendingOutgoing::Untracked {
                data,
                prefix_random,
                resource_random,
                stage,
                watch,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    if let Some(token) = watch {
                        self.outgoing_watched.insert(rhash.clone(), token);
                    }
                    if stage {
                        self.outgoing_stages.insert(rhash);
                    }
                    adv
                }),
        }
    }

    /// `LINK-PQ-UPGRADE`: enter an upgrade state that expects an advertisement
    /// of one of `expected_lens` (empty: none). The admitted advertisement of
    /// the previous state is forgotten, so "first ADV" restarts; the
    /// outgoing upgrade transfers are kept.
    pub fn set_upgrade_gate(&mut self, expected_lens: Vec<usize>) {
        let gate = self.upgrade_gate.get_or_insert_with(UpgradeGate::default);
        gate.expected = expected_lens;
        gate.incoming = None;
    }

    /// `LINK-PQ-UPGRADE` (§3.2 item 3): send an upgrade message uncompressed
    /// ([`ResourceLinkState::start_send_uncompressed`]) and record it as an
    /// outgoing upgrade transfer. Never deferred by
    /// [`serialize_outgoing_measurement`]: nothing else is in flight on an
    /// upgrading Link, and a deferred upgrade message would only burn its
    /// deadline.
    pub fn start_send_upgrade(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<OutPacket, String> {
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send_uncompressed(data, prefix_random, resource_random)?;
        if let Some(gate) = self.upgrade_gate.as_mut() {
            gate.outgoing.push(rhash);
        }
        Ok((ctx, self.outer_seal(&adv_plain)))
    }

    /// The quarantine verdict on an opened Resource packet (§3.6 I2): `true`
    /// lets it reach the router. Parts pass: a part names no transfer, and one
    /// that belongs to none is a no-op in the router.
    fn upgrade_gate_admits(&mut self, context: u8, plain: &[u8]) -> bool {
        let Some(gate) = self.upgrade_gate.as_mut() else {
            return true;
        };
        match context {
            RESOURCE_CONTEXT => true,
            RESOURCE_ADV_CONTEXT => {
                let Ok(adv) = ResourceAdvertisement::unpack(plain) else {
                    return false;
                };
                if let Some(admitted) = &gate.incoming {
                    // A readvertisement of the admitted transfer is the same
                    // transfer; any other advertisement is a second one.
                    return admitted.hash == adv.h && !admitted.done;
                }
                let shape = min_ratchet::link_upgrade::AdvShape {
                    t: adv.t,
                    d: adv.d,
                    n: adv.n,
                    i: adv.i,
                    l: adv.l,
                    f: adv.f,
                    has_request_id: adv.q.is_some(),
                };
                match min_ratchet::link_upgrade::adv_gate(&shape, &gate.expected) {
                    Ok(len) => {
                        gate.incoming = Some(GatedIncoming {
                            hash: adv.h,
                            len,
                            receiving: false,
                            done: false,
                        });
                        true
                    }
                    Err(reject) => {
                        tracing::debug!(
                            link_id = %hex::encode(self.link_id),
                            %reject,
                            "LINK-PQ-UPGRADE: advertisement is not the expected upgrade message"
                        );
                        false
                    }
                }
            }
            RESOURCE_REQ_CONTEXT | RESOURCE_PRF_CONTEXT | RESOURCE_RCL_CONTEXT => {
                referenced_hash(context, plain).is_some_and(|h| gate.outgoing.contains(&h))
            }
            RESOURCE_HMU_CONTEXT | RESOURCE_ICL_CONTEXT => {
                let hash = referenced_hash(context, plain);
                hash.is_some() && hash.as_deref() == gate.incoming.as_ref().map(|i| &i.hash[..])
            }
            _ => false,
        }
    }

    /// Follow the admitted upgrade transfer's receiver after the router or the
    /// tick ran. `true` once, when a receiver that existed is gone without an
    /// assembled payload: `Failed{resource_rx}` (§6.2).
    fn upgrade_rx_lost(&mut self) -> bool {
        let Some(admitted) = self
            .upgrade_gate
            .as_mut()
            .and_then(|g| g.incoming.as_mut())
            .filter(|i| !i.done)
        else {
            return false;
        };
        if self.state.has_incoming(&admitted.hash) {
            admitted.receiving = true;
            return false;
        }
        if admitted.receiving {
            admitted.done = true;
            return true;
        }
        false
    }

    /// The node's global budget refused an advertisement the gate had just
    /// admitted: nothing was allocated, so a readvertisement may try again.
    fn upgrade_gate_unadmit(&mut self, hash: &[u8]) {
        if let Some(gate) = self.upgrade_gate.as_mut() {
            if gate
                .incoming
                .as_ref()
                .is_some_and(|i| i.hash == hash && !i.receiving)
            {
                gate.incoming = None;
            }
        }
    }

    /// RNS-C2-S3b: pass the measured link RTT into the state (the driver calls from
    /// `link_registry.rtt(link_id)`). It affects the timeouts of new sender/receiver.
    pub fn set_rtt(&mut self, rtt: Option<f64>) {
        self.state.set_rtt(rtt);
    }

    /// PKT-F1: the knock policy for the proof, from the node config
    /// ([`ResourceLinkState::set_proof_knocks`]). It is passed in the same place as
    /// `set_rtt` — the driver calls both before the tick and before routing.
    pub fn set_proof_knocks(&mut self, knocks: u32) {
        self.state.set_proof_knocks(knocks);
    }

    /// TASK-282: see [`ResourceLinkState::forget_proof_echo`].
    pub fn forget_proof_echo(&mut self, rhash: &[u8]) {
        self.state.forget_proof_echo(rhash);
    }

    /// S4 outer Link layer: XChaCha20-Poly1305 seal of the outgoing resource payload
    /// (`flags=0`, not ratchet). `dir` = our `tx_dir`. Under this layer the
    /// stream stays XORed with the Resource keystream (see the module doc).
    fn outer_seal(&self, plain: &[u8]) -> Vec<u8> {
        min_crypto::seal_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.tx_dir(),
            0,
            plain,
        )
    }

    /// S4 mirror of [`Self::outer_seal`]: open of an incoming resource payload.
    /// `dir` = our `rx_dir` (= the peer's tx_dir; anti-reflection). `Err` ⇒ the caller
    /// drops the packet (keep-link), as before on a Token-decrypt failure.
    fn outer_open(&self, wire: &[u8]) -> Result<Vec<u8>, ()> {
        min_crypto::open_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.rx_dir(),
            wire,
        )
        .map(|(_flags, plain)| plain)
        .map_err(|_| ())
    }

    /// Start sending `data` as a Resource, bound to
    /// `(send_id, outbox_id)`. Returns `(RESOURCE_ADV, Link-
    /// encrypted ADV)` — the caller sends `DataPacket::new_for_link`.
    /// `Err` is passed up to the caller (collision-retry with a new
    /// `resource_random` ≤ 2, an advisor R4a invariant).
    pub fn start_send_tracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        send_id: String,
        outbox_id: i64,
    ) -> Result<Option<OutPacket>, String> {
        let behind_stage = self.stage_in_flight();
        if behind_stage || (serialize_outgoing_measurement() && !self.state.outgoing.is_empty()) {
            tracing::info!(
                bytes = data.len(),
                kind = "tracked",
                behind_stage,
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Tracked {
                data: data.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                send_id,
                outbox_id,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(data, prefix_random, resource_random)?;
        self.outgoing_ids.insert(rhash, (send_id, outbox_id));
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// P2-A.2: start sending an offline envelope as a **delivery** Resource
    /// (propagation node → recipient), bound to the propagation `transient_id`.
    /// On the recipient's proof, [`Self::on_link_packet`] returns `delivered_delivery =
    /// Some(transient_id)` → the caller deletes the stored record (**delete-on-proof**).
    /// Separate from [`Self::start_send_tracked`]: delivery has no outbox row,
    /// so teardown/timeout does NOT emit `Failed` (the envelope stays until
    /// the recipient's next announce).
    pub fn start_send_delivery(
        &mut self,
        envelope: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        transient_id: Vec<u8>,
    ) -> Result<Option<OutPacket>, String> {
        if serialize_outgoing_measurement() && !self.state.outgoing.is_empty() {
            tracing::info!(
                bytes = envelope.len(),
                kind = "delivery",
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Delivery {
                data: envelope.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                transient_id,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(envelope, prefix_random, resource_random)?;
        self.outgoing_delivery.insert(rhash, transient_id);
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// `PKT-F10d` G1: whether unfinished outgoing transfers remain on this Link
    /// transfers.
    ///
    /// This is needed because push and sync have **different arity**. Push raises
    /// its own Link for EACH envelope, so a proof closed both the transfer and the whole
    /// context. Sync serves as many as asked over one Link, and removing
    /// the context on the first proof would kill all the other transfers together
    /// with the receiving half. Asking "is it empty" is cheaper than creating
    /// a second context map.
    ///
    /// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND`: the inbound half is included in
    /// the answer on a par with the outbound one. The method name promises "transfers", not
    /// "sends", and the consumer (`node.rs:6541`) removes the WHOLE context by it
    /// — together with the receiver and the global byte budget it occupies
    /// (`incoming_declared_bytes`). While only the outgoing map was empty,
    /// the removal caught reception midway: both maps live in one context,
    /// so both must be asked.
    pub fn has_pending_transfers(&self) -> bool {
        !self.outgoing_ids.is_empty()
            || !self.outgoing_delivery.is_empty()
            || !self.outgoing_watched.is_empty()
            || self.incoming_count() > 0
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): whether there is an outgoing transfer (of any
    /// kind — tracked/delivery/untracked, all of it lives in `state.outgoing`) right
    /// now on this Link. Unlike [`Self::has_pending_transfers`]
    /// (which does not see untracked transfers — `outgoing_ids`/
    /// `outgoing_delivery` do not register them), this one is needed: the gate
    /// of the handshake-stage backoff retransmit in `ticks.rs` — as soon as
    /// the Resource-ADV has gone, holes are healed by its own ARQ, and a blind repeat
    /// would multiply concurrent transfers of the same cargo.
    pub fn has_outgoing(&self) -> bool {
        !self.state.outgoing.is_empty()
    }

    /// `PKT-F10d-G1-SYNC-CAP`: `transient_id`s of envelopes that are right now
    /// flying over this Link.
    ///
    /// The node needs it so that the next page of the `/get` list is the NEXT one.
    /// A stored record is removed only by the proof (`delete-on-proof`), so right
    /// after `want` it is still queued — and a list sorted by size would
    /// return the same ids, and the page would never advance.
    /// A separate "already handed out on this Link" is not needed: this map
    /// self-cleans — the record goes on the proof (in the same place the row is deleted)
    /// or on the death of the Link together with the whole context.
    pub fn delivery_in_flight_ids(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.outgoing_delivery.values().map(|v| v.as_slice())
    }

    /// ANNOUNCE-A3b: send a Resource that is backed by NEITHER an outbox row,
    /// nor a stored envelope — currently this is a reply with a PQ bundle. The recipient's proof
    /// then completes nothing: both maps (`outgoing_ids`/`outgoing_delivery`)
    /// do not know it, so [`Self::on_link_packet`] honestly returns an empty
    /// outcome, not a delivery event for someone else's message. The death of the Link also does
    /// not turn such a transfer into `Failed` — it will be requested again.
    pub fn start_send_untracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, false, None)
    }

    /// `GROUP-META-RESOURCE-UNTRACKED`: an untracked send whose proof the
    /// caller waits for under `token`: the receiver's proof comes back as
    /// [`ResourceRouteOutcome::delivered_watched`]. A failure says nothing;
    /// the caller judges the silence.
    pub fn start_send_watched(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        token: [u8; WATCH_TOKEN_LEN],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, false, Some(token))
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: an untracked handshake stage (BUNDLE_REQUEST
    /// / RESPONSE_AND_KP / WELCOME). Every later send on this Link waits
    /// until it is proven or failed: a body that overtook a WELCOME whose
    /// part was lost reached a peer still waiting for it, could not be opened
    /// there, and was proven all the same — lost without a trace.
    pub fn start_send_stage(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, true, None)
    }

    fn start_untracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        stage: bool,
        watch: Option<[u8; WATCH_TOKEN_LEN]>,
    ) -> Result<Option<OutPacket>, String> {
        let behind_stage = !stage && self.stage_in_flight();
        if behind_stage || (serialize_outgoing_measurement() && !self.state.outgoing.is_empty()) {
            tracing::info!(
                bytes = data.len(),
                kind = "untracked",
                behind_stage,
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Untracked {
                data: data.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                stage,
                watch,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(data, prefix_random, resource_random)?;
        if let Some(token) = watch {
            self.outgoing_watched.insert(rhash.clone(), token);
        }
        if stage {
            self.outgoing_stages.insert(rhash);
        }
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// Routing of an incoming RESOURCE DataPacket-over-Link. Link-
    /// Token-decrypt → proven `ResourceLinkState::route` → Link-Token-
    /// encrypt of response packets. A broken decrypt / unknown packet —
    /// an empty outcome (keep-link, as `handle_incoming_link_data`).
    /// `now` — absolute time, in s; the driver supplies the same clock as in
    /// [`Self::tick`]. Without them the window-round accounting does not work, and together with
    /// it `WINDOW_MAX_FAST`/`WINDOW_MAX_VERY_SLOW` stay silent — the ceiling stays
    /// at its starting value forever (`PKT-F3`).
    pub fn on_link_packet(
        &mut self,
        context: u8,
        encrypted_token: &[u8],
        now: f64,
    ) -> ResourceRouteOutcome {
        // A delegate with the global budget REMOVED: the sans-io tests of the per-Link layer and
        // all non-node-loop sites see the previous behaviour without an edit.
        self.on_link_packet_budgeted(
            context,
            encrypted_token,
            now,
            &mut crate::resource_budget::GlobalRxBudget::unlimited(),
        )
    }

    /// `LINK-BUDGET-PRODUCT`: [`Self::on_link_packet`] with the global ceiling.
    ///
    /// The global admission lives HERE, in the node wrapper, not in the sans-io
    /// [`ResourceLinkState::route`]: `budget` is node state, and dragging it
    /// into the pure layer (23 sites, 21 of them in its own tests) would mean
    /// coupling the pure layer to the global. The check is BEFORE `route`, because
    /// `accept` inside `route` allocates buffers; the accounting is a delta of
    /// `incoming_declared_bytes()` before/after, which covers at once both the charge
    /// (accept grows it) and the refund (assembly/cancel/timeout shrink it), without touching
    /// the four sans-io places where the receiver is removed.
    pub fn on_link_packet_budgeted(
        &mut self,
        context: u8,
        encrypted_token: &[u8],
        now: f64,
        budget: &mut crate::resource_budget::GlobalRxBudget,
    ) -> ResourceRouteOutcome {
        let mut out = ResourceRouteOutcome::default();
        // S4: outer Link layer → XChaCha20-Poly1305 (open of incoming, seal of replies).
        let Ok(plain) = self.outer_open(encrypted_token) else {
            return out;
        };
        out.opened = true;
        // `LINK-PQ-UPGRADE` §3.6 I2: before the budget and before the router —
        // a refused advertisement must not allocate, a foreign packet must
        // not reach a transfer.
        if !self.upgrade_gate_admits(context, &plain) {
            out.quarantine_drops += 1;
            return out;
        }
        // The global admission — only on responder links (unsolicited; the same
        // argument as for `MAX_RESPONDER_LINKS`) and only for ADV, BEFORE
        // `route`. The refusal is said aloud with `RESOURCE_RCL` — by the same path as
        // both per-Link refusals; no amplification (RCL is shorter than the ADV).
        if context == min_packet::RESOURCE_ADV_CONTEXT
            && self.role == crate::events::LinkRole::Responder
        {
            if let Ok(adv) = ResourceAdvertisement::unpack(&plain) {
                budget.refill(now);
                if !budget.can_admit(adv.t as usize) {
                    self.upgrade_gate_unadmit(&adv.h);
                    out.refused_global += 1;
                    out.sends
                        .push((min_packet::RESOURCE_RCL_CONTEXT, self.outer_seal(&adv.h)));
                    return out;
                }
            }
        }
        let declared_before = self.state.incoming_declared_bytes();
        let r = self.state.route(context, &plain, now);
        let declared_after = self.state.incoming_declared_bytes();
        budget.apply_delta(declared_after as i64 - declared_before as i64);
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(&pl)));
        }
        if let Some((rh, data)) = r.completed {
            match self.upgrade_gate.as_mut() {
                None => {
                    out.completed_rhash_hex = Some(hex::encode(&rh));
                    out.completed_lxmf = Some(data);
                }
                // An upgrading Link delivers only the admitted upgrade
                // message, and only at its exact length (§3.2 item 3).
                Some(gate) => match gate.incoming.as_mut().filter(|i| i.hash == rh) {
                    Some(admitted) => {
                        admitted.done = true;
                        match min_ratchet::link_upgrade::check_assembled_len(
                            data.len(),
                            admitted.len,
                        ) {
                            Ok(()) => out.upgrade_message = Some(data),
                            Err(reject) => {
                                tracing::debug!(%reject, "LINK-PQ-UPGRADE: assembled upgrade message dropped");
                                out.quarantine_drops += 1;
                            }
                        }
                    }
                    None => out.quarantine_drops += 1,
                },
            }
        }
        out.upgrade_rx_failed = self.upgrade_rx_lost();
        if let Some(rh) = r.delivered {
            // One proof → one rhash: it is either a tracked-outbox send, or
            // a delivery send (the maps do not intersect). We check both.
            out.delivered = self.outgoing_ids.remove(&rh);
            out.delivered_delivery = self.outgoing_delivery.remove(&rh);
            out.delivered_watched = self.outgoing_watched.remove(&rh);
        }
        // PKT-F8: the same rhash → (send_id, outbox_id) mapping as for
        // `delivered`/`failed`, only the outcome is reversed. The delivery binding
        // is removed too: the sender is already gone, no proof will come for it,
        // and there is no reason to touch the stored envelope — it stays.
        if let Some(rh) = r.rejected {
            out.rejected_any = true;
            out.rejected = self.outgoing_ids.remove(&rh);
            self.outgoing_delivery.remove(&rh);
            self.outgoing_watched.remove(&rh);
        }
        // MSGR-ATTACH-progress: map rhash → send_id (single source —
        // outgoing_ids, the same dictionary as for delivered). If delivered
        // has already removed the record, progress=Some(1.0) is also honestly dropped
        // (the delivery event is already emitted separately).
        if let Some((rh, p)) = r.outgoing_progress {
            if let Some((send_id, _)) = self.outgoing_ids.get(&rh) {
                out.progress = Some((send_id.clone(), p));
            }
        }
        // MSGR-ATTACH-progress-rx: the receiver has no mapping to send_ids
        // (this is the sender's insertion property); the key is hex(rhash) by
        // itself. The UI creates a placeholder at the first ResourceReceiveProgress,
        // and removes it on LxmfReceived (when the payload has been assembled and parsed).
        // An upgrade message is not user content: no receive progress for it.
        if let Some((rh, p)) = r.incoming_progress.filter(|_| self.upgrade_gate.is_none()) {
            out.incoming_progress = Some((hex::encode(&rh), p));
        }
        out.proof_echo = r.proof_echo;
        out.window_requests = r.window_requests;
        out.refused_oversize = r.refused_oversize;
        out.refused_sessions = r.refused_sessions;
        out.refused_bytes = r.refused_bytes;
        out.accepted = r.accepted;
        out
    }

    /// `RES-INCOMING-UNCAPPED`: how many incoming Resources are alive now
    /// (see [`ResourceLinkState::incoming_count`]).
    pub fn incoming_count(&self) -> usize {
        self.state.incoming_count()
    }

    /// `LINK-BUDGET-PRODUCT`: how many bytes are DECLARED by live incoming
    /// (see [`ResourceLinkState::incoming_declared_bytes`]).
    pub fn incoming_declared_bytes(&self) -> usize {
        self.state.incoming_declared_bytes()
    }

    /// `(accepted, total)` parts of incoming Resources (see
    /// [`ResourceLinkState::incoming_parts`]).
    pub fn incoming_parts(&self) -> (usize, usize) {
        self.state.incoming_parts()
    }

    /// `PKT-F20`: whether there is right now an outgoing Resource transfer under this
    /// queue row.
    ///
    /// The delivery tick needs it: a repeat of the row re-encrypts the body and starts
    /// a **new** Resource, and nobody removes the old one. On a 128 KB body
    /// (transfer ~87 s with a 10 s queue tick) this gave **nine** parallel
    /// transfers of one body and ×4.3 excess airtime.
    ///
    /// **`PKT-F21`: the condition went back to "exists", a consequence of a measurement,
    /// not a simplification.** The first version of the gate required "moving" (at least one part
    /// handed out), because `attachment_e2e` with "exists" hung for
    /// 240 s at `progress` = 0.0, and the conclusion was "the first transfer sticks".
    /// The conclusion was wrong: a repeat from a neighbouring branch of the same
    /// same tick — a stored 200 KB frame went out as ONE Link packet and broke
    /// the connection (analysis — `sender::build_ratchet_datapacket_checked`). After
    /// the fix the same scene arrives in 4 s with ONE start; "moving" however
    /// cost exactly one extra full copy of the body per message —
    /// `resource_tx_started` = 2 against 1, deterministically across three runs.
    ///
    /// Why "exists" cannot jam the row forever: an outgoing
    /// Resource removes itself after `MAX_RETRIES` windows of `part_rtx_timeout`
    /// (`TxTick::Failed` → `outgoing.remove`), after which the gate opens.
    /// The upper bound of the wait is this watchdog, not infinity.
    pub fn has_outgoing_for_outbox(&self, outbox_id: i64) -> bool {
        self.outgoing_ids
            .iter()
            .filter(|(_, (_, id))| *id == outbox_id)
            .any(|(rh, _)| self.state.outgoing.contains_key(rh))
    }

    /// Drain all bindings of outgoing Resources — for lifetime sync on
    /// teardown of the Link (watchdog STALE): node_loop emits `Failed`
    /// for each `(send_id, outbox_id)`, so that the UI does not hang forever.
    pub fn drain_outgoing(&mut self) -> Vec<(String, i64)> {
        self.outgoing_ids.drain().map(|(_, v)| v).collect()
    }

    /// The driver retry/timeout loop (production wrapper over
    /// [`ResourceLinkState::tick`]): Link-Token-encrypts re-REQ/cancel
    /// packets and maps failed outgoing resource-hashes into
    /// `(send_id, outbox_id)` for the `SendStatus::Failed` emit. node_loop
    /// calls it on `watchdog_tick`.
    pub fn tick(&mut self, now: f64) -> ResourceContextTick {
        let mut out = ResourceContextTick::default();
        // S4: outer Link layer → XChaCha20-Poly1305 seal (REQ/cancel packets).
        let r = self.state.tick(now);
        out.upgrade_rx_failed = self.upgrade_rx_lost();
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(&pl)));
        }
        for rh in r.failed_outgoing {
            self.outgoing_watched.remove(&rh);
            if let Some(ids) = self.outgoing_ids.remove(&rh) {
                out.failed.push(ids);
            }
        }
        out.proof_knocks = r.proof_knocks;
        out.timeout_requests = r.timeout_requests;
        out.gave_up = r.gave_up;
        out.readvertised = r.readvertised;

        // `RES-OUTGOING-NOT-SERIALIZED` measurement: under serialize_outgoing
        // the next deferred start is possible only when `outgoing`
        // has emptied HERE — proof/ICL/timeout between ticks do not wake this drain,
        // the delay of up to one tick period is deliberate
        // (see the doc of `SERIALIZE_OUTGOING`).
        if serialize_outgoing_measurement() && self.state.outgoing.is_empty() {
            if let Some(pending) = self.outgoing_pending.pop_front() {
                let kind = match &pending {
                    PendingOutgoing::Tracked { .. } => "tracked",
                    PendingOutgoing::Delivery { .. } => "delivery",
                    PendingOutgoing::Untracked { .. } => "untracked",
                };
                if let Ok((ctx, adv_plain)) = self.start_pending(pending) {
                    tracing::info!(kind, now, "RES-SERIALIZE: outgoing dequeued (link freed)");
                    out.sends.push((ctx, self.outer_seal(&adv_plain)));
                }
            }
        } else if !serialize_outgoing_measurement()
            && !self.outgoing_pending.is_empty()
            && !self.stage_in_flight()
        {
            // `STAGE-OVERTAKEN-BY-BODY`: the stage these waited behind is
            // proven or failed. They start as they would have: together.
            while let Some(pending) = self.outgoing_pending.pop_front() {
                let ids = match &pending {
                    PendingOutgoing::Tracked {
                        send_id, outbox_id, ..
                    } => Some((send_id.clone(), *outbox_id)),
                    _ => None,
                };
                match self.start_pending(pending) {
                    Ok((ctx, adv_plain)) => {
                        if ids.is_some() {
                            out.started_tracked += 1;
                        }
                        out.started.push((ctx, self.outer_seal(&adv_plain)));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "STAGE-OVERTAKEN-BY-BODY: deferred start failed");
                        out.failed.extend(ids);
                    }
                }
            }
        }
        out
    }
}

/// Outcome of `ResourceLinkContext::tick`: Link-encrypted packets + failures.
#[derive(Debug, Default)]
pub struct ResourceContextTick {
    /// Packets to send (ctx, Link-encrypted payload) — the caller only
    /// wraps them in `DataPacket::new_for_link`.
    pub sends: Vec<OutPacket>,
    /// Outgoing `(send_id, outbox_id)` that failed on timeout:
    /// caller `outbox_mark_dead` + emit `SendStatus::Failed`.
    pub failed: Vec<(String, i64)>,
    /// PKT-F1: knocks on a silent proof that went out this tick (a metric).
    pub proof_knocks: u64,
    /// `PKT-F20`: REQ on timeout (see [`ResourceTick::timeout_requests`]).
    pub timeout_requests: u64,
    /// `PKT-F20`: incoming Resources that gave up this tick (see
    /// [`ResourceTick::gave_up`]).
    pub gave_up: u64,
    /// `PKT-F20`: ADV repeats (see [`ResourceTick::readvertised`]).
    pub readvertised: u64,
    /// `LINK-PQ-UPGRADE` (§6.2): the admitted upgrade transfer's receiver gave
    /// up this tick: `Failed{resource_rx}`.
    pub upgrade_rx_failed: bool,
    /// `STAGE-OVERTAKEN-BY-BODY`: advertisements of the sends that waited
    /// behind a handshake stage. First starts, not repeats — apart from
    /// `sends`, which the caller counts as retransmits.
    pub started: Vec<OutPacket>,
    /// How many of `started` are tracked sends (`resource_tx_started`).
    pub started_tracked: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pump sender↔receiver through two `ResourceLinkState`s over
    /// a shared session key (as a Link Min↔Min), a driver loop without
    /// a transport. **FIFO** (`VecDeque::pop_front`) — models
    /// in-order TCP delivery (the R2 receiver assumes order;
    /// LIFO would break window-scan — this is a property of the transport, not
    /// of the protocol; the 2-node TCP integ test = the same flow over FIFO).
    fn pump(a: &mut ResourceLinkState, b: &mut ResourceLinkState, first: OutPacket) -> Vec<u8> {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                panic!("both queues empty — transfer did not converge");
            }
        }
        panic!("loop exhausted");
    }

    /// Like [`pump`], but with RUNNING clocks: each loop step advances time by
    /// `step`. Without this the window round is not charged (`elapsed <= 0`), and
    /// the cap tiering stays silent — exactly the state the driver lived in before
    /// the `PKT-F3` activation.
    fn pump_with_clock(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
        step: f64,
    ) -> Vec<u8> {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut now = 1.0f64;
        for _ in 0..2_000_000 {
            now += step;
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, now);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, now);
                to_b.extend(r.sends);
            } else {
                panic!("both queues empty — transfer did not converge");
            }
        }
        panic!("loop exhausted");
    }

    fn send_one(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        payload: &[u8],
        tag: u8,
        step: f64,
    ) {
        let (_h, first) = a
            .start_send(payload, &[tag; 4], &[tag ^ 0xFF; 4])
            .expect("start_send");
        let got = pump_with_clock(a, b, first, step);
        assert_eq!(got, payload, "the body must arrive byte-for-byte");
    }

    /// An incompressible body: bz2 would collapse a one-byte pattern into one part,
    /// and no window rounds would remain at all — the test would measure emptiness.
    fn incompressible(len: usize, seed: u32) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut s = seed;
        for x in out.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        out
    }

    /// `RES-CORRUPT-NO-RCL`: a reception that did not converge tells the sender so.
    ///
    /// Scene: the two sides hold different Link keys, so the Resource
    /// keystreams differ. The parts arrive and assemble, but the unwhitened
    /// data fails the resource hash. That is `Corrupt`.
    /// Before the fix the receiver vanished silently, and the sender found out only
    /// by exhausting the retransmit budget.
    #[test]
    fn a_corrupt_assembly_tells_the_sender_instead_of_vanishing() {
        let mut a = ResourceLinkState::new([0x11u8; 64]);
        let mut b = ResourceLinkState::new([0x22u8; 64]); // another key
        let payload = incompressible(8_000, 0xC0FFEE);

        let (rhash, first) = a
            .start_send(&payload, &[0x7; 4], &[0x9; 4])
            .expect("start_send");

        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut rcl_seen = false;
        for _ in 0..200_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                assert!(
                    r.completed.is_none(),
                    "the body could not open with a foreign key — wrong scene"
                );
                if r.sends.iter().any(|(c, pl)| {
                    *c == min_packet::RESOURCE_RCL_CONTEXT && pl.as_slice() == rhash.as_slice()
                }) {
                    rcl_seen = true;
                    break;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.route(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(rcl_seen, "the receiver must refuse explicitly, not vanish");

        // And the refusal must be heard by the sender: its transfer has failed.
        let back = a.route(min_packet::RESOURCE_RCL_CONTEXT, &rhash, 0.0);
        assert_eq!(
            back.rejected.as_deref(),
            Some(rhash.as_slice()),
            "RCL must drop our transfer and be surfaced upward"
        );
    }

    /// `RES-WARM-WINDOW`: a second Resource on the same Link does not pay the ramp
    /// again.
    ///
    /// The unit of observation is the window from which reception starts, not time:
    /// "faster" on a synthetic scene without an airtime model would mean nothing
    /// (BLE RTT and airtime were not measured here). The starting window, however, is a direct
    /// consequence of the carry-over and directly governs the number of REQ rounds.
    #[test]
    fn a_second_resource_on_the_same_link_starts_warm() {
        let dk = [0x21u8; 64];
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        let payload = incompressible(40_000, 0x1234_5678);

        assert_eq!(
            b.last_incoming_window, None,
            "before the first accept there is nothing to carry over"
        );
        send_one(&mut a, &mut b, &payload, 0x11, 0.0);
        let warm = b
            .last_incoming_window
            .expect("first-accept window remembered");
        assert!(
            warm > min_resource::consts::WINDOW,
            "the first accept must have ramped the window above the cold start {}, got {warm}",
            min_resource::consts::WINDOW
        );

        // Second resource: we catch the window the receiver was CREATED with, before the first
        // growth — otherwise the measurement would not tell a warm start from a fast ramp.
        let (_h, first) = a
            .start_send(&payload, &[0x22; 4], &[0x33; 4])
            .expect("start_send");
        let (ctx, plain) = first;
        b.route(ctx, &plain, 1.0);
        let started_at = b
            .incoming
            .values()
            .next()
            .expect("receiver created")
            .window()
            .0;
        assert_eq!(
            started_at,
            warm,
            "the second Resource must start from the first one's window, not from the cold {}",
            min_resource::consts::WINDOW
        );
    }

    /// `PKT-F3` activation: with running clocks the window cap is raised by tiering.
    /// Before the fix the driver called the clockless `take_request`/`on_part`, and
    /// `WINDOW_MAX_FAST` lay dead in `consts.rs`.
    #[test]
    fn the_ceiling_only_moves_when_the_driver_supplies_a_clock() {
        let dk = [0x31u8; 64];
        let payload = incompressible(60_000, 0x9ABC_DEF0);

        // Clocks stopped — previous behaviour: the cap stays at its starting value.
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        send_one(&mut a, &mut b, &payload, 0x44, 0.0);
        assert_eq!(
            b.last_incoming_window.expect("window remembered"),
            min_resource::consts::WINDOW_MAX_SLOW,
            "without clocks the window hits the start ceiling"
        );

        // Clocks run fast (round ≪ seconds) ⇒ the rate is above RATE_FAST,
        // the cap must rise and the window must go above WINDOW_MAX_SLOW.
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        send_one(&mut a, &mut b, &payload, 0x55, 1e-6);
        let fast = b.last_incoming_window.expect("window remembered");
        assert!(
            fast > min_resource::consts::WINDOW_MAX_SLOW,
            "tiering did not fire: window {fast} did not exceed the start ceiling {}",
            min_resource::consts::WINDOW_MAX_SLOW
        );
    }

    #[test]
    fn coupling_roundtrip_100kb() {
        let dk = [0x5Au8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 100_000];
        let mut s: u32 = 0xABCDEF01;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");
        let got = pump(&mut a, &mut b, adv);
        assert_eq!(got, payload, "100KB Resource over coupling byte-equal");
    }

    #[test]
    fn concurrent_two_resources_demux() {
        // advisor invariant: 2 simultaneous Resources over one
        // Link are demultiplexed by resource-hash (parts — by
        // map_hash with the correct random_hash).
        let dk = [0x33u8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);

        let p1: Vec<u8> = (0..50_000u32).map(|x| (x % 251) as u8).collect();
        let p2: Vec<u8> = (0..50_000u32).map(|x| ((x * 7 + 3) % 253) as u8).collect();

        let (_h1, adv1) = a.start_send(&p1, &[1, 1, 1, 1], &[2, 2, 2, 2]).unwrap();
        let (_h2, adv2) = a.start_send(&p2, &[3, 3, 3, 3], &[4, 4, 4, 4]).unwrap();

        // Interleave: both advs into the queue (FIFO = in-order TCP), a shared
        // loop until both are collected — the parts of the two Resources are mixed in
        // one stream, and the demultiplexer must separate them by resource-
        // hash / map_hash (ITS random_hash).
        use std::collections::VecDeque;
        let mut q_b: VecDeque<OutPacket> = VecDeque::from([adv1, adv2]);
        let mut q_a: VecDeque<OutPacket> = VecDeque::new();
        let mut got1: Option<Vec<u8>> = None;
        let mut got2: Option<Vec<u8>> = None;
        for _ in 0..8_000_000 {
            if got1.is_some() && got2.is_some() {
                break;
            }
            if let Some((ctx, p)) = q_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((h, data)) = r.completed {
                    if h == _h1 {
                        got1 = Some(data);
                    } else if h == _h2 {
                        got2 = Some(data);
                    }
                }
                q_a.extend(r.sends);
            } else if let Some((ctx, p)) = q_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                q_b.extend(r.sends);
            } else {
                break;
            }
        }
        assert_eq!(got1.as_deref(), Some(p1.as_slice()), "resource1 demux");
        assert_eq!(got2.as_deref(), Some(p2.as_slice()), "resource2 demux");
    }

    /// R4b-integ C1: production wrapper end-to-end through the ENCRYPTED
    /// Link boundary (as node_loop). A REAL signed-LXMF with an attachment-
    /// image (a multi-part Resource) travels A→B byte-for-byte +
    /// parse+verify; A receives `delivered = (send_id, outbox_id)`
    /// (the resource-hash binding, without which there is nothing to emit Delivered on).
    #[test]
    fn context_roundtrip_signed_lxmf_with_image_tracks_delivery() {
        use min_identity::{Destination, PrivateIdentity};
        use std::collections::VecDeque;

        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        // ~6 KB image → a certainly multi-part Resource (SDU=431).
        let mut img = vec![0u8; 6144];
        let mut s: u32 = 0xC0FFEE11;
        for x in img.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let raw_lxmf = min_lxmf::build_with_attachments(
            &alice,
            bob_dest.hash,
            1.0,
            b"photo",
            None,
            None,
            Some(("png", &img)),
            &[],
        );

        let dk = [0x7Au8; 64];
        let link_id = [0x5Cu8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let adv = a
            .start_send_tracked(&raw_lxmf, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-x".into(), 77)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        // pump over on_link_packet (Link-encrypted boundary, FIFO =
        // in-order TCP, as the other tests do).
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut completed: Option<Vec<u8>> = None;
        let mut delivered: Option<(String, i64)> = None;
        for _ in 0..2_000_000 {
            if completed.is_some() && delivered.is_some() {
                break;
            }
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                if let Some(d) = r.completed_lxmf {
                    completed = Some(d);
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.on_link_packet(ctx, &p, 0.0);
                if let Some(d) = r.delivered {
                    delivered = Some(d);
                }
                to_b.extend(r.sends);
            } else {
                break;
            }
        }

        let got = completed.expect("B assembled the Resource");
        assert_eq!(got, raw_lxmf, "signed-LXMF byte-for-byte via Resource");
        let parsed = min_lxmf::parse(&got).expect("parse signed-LXMF");
        assert_eq!(parsed.content, b"photo");
        assert_eq!(parsed.image.as_ref().map(|(t, _)| t.as_str()), Some("png"));
        assert_eq!(
            parsed.image.as_ref().map(|(_, b)| b.as_slice()),
            Some(img.as_slice())
        );
        min_lxmf::verify(&parsed, &alice.public(), &got).expect("signature verifies");
        assert_eq!(
            delivered,
            Some(("snd-x".to_string(), 77)),
            "A emits Delivered with (send_id, outbox_id)"
        );
    }

    /// RESOURCE-RETRY: a driver loop with a lost part. The transport drops
    /// one RESOURCE part — without the watchdog the reception would hang forever
    /// (`outstanding>0`). `tick` of both sides, on part-timeout expiry,
    /// re-requests the hole and the transfer converges byte-for-byte.
    fn pump_lossy(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
        drop_kth_part: usize,
    ) -> Vec<u8> {
        use std::collections::VecDeque;
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut now = 0.0f64;
        let mut part_seen = 0usize;
        let mut dropped = false;
        let mut empty_rounds = 0usize;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                // Exactly one part packet is "lost" on the network.
                if ctx == RESOURCE_CONTEXT && !dropped {
                    part_seen += 1;
                    if part_seen == drop_kth_part {
                        dropped = true;
                        continue;
                    }
                }
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                // Both queues are empty — the transfer is stuck on a lost part.
                // Advance the clock past the part-timeout and tick both sides.
                // The first tick only arms the deadline (Idle); the re-request arrives
                // on the next window ⇒ we allow several tick rounds.
                now += timeout + 0.5;
                let rb = b.tick(now);
                assert!(rb.failed_outgoing.is_empty(), "b has no outgoing");
                for s in rb.sends {
                    to_a.push_back(s);
                }
                let ra = a.tick(now);
                for s in ra.sends {
                    to_b.push_back(s);
                }
                if to_a.is_empty() && to_b.is_empty() {
                    empty_rounds += 1;
                    assert!(
                        empty_rounds <= min_resource::consts::MAX_RETRIES as usize + 5,
                        "tick did not recover (now={now})"
                    );
                } else {
                    empty_rounds = 0;
                }
            }
        }
        panic!("loop exhausted — recovery did not converge");
    }

    #[test]
    fn lossy_part_recovered_via_tick() {
        let dk = [0x5Au8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 4000];
        let mut s: u32 = 0x0BADF00D;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");
        let got = pump_lossy(&mut a, &mut b, adv, 3);
        assert_eq!(got, payload, "lost part recovered via tick re-request");
    }

    /// `SIM-FIND-13-S3`: the transport drops the advertisement ITSELF — and the transfer still
    /// converges, because the sender tick repeats the ADV.
    ///
    /// This is not a variant of `lossy_part_recovered_via_tick`: a lost part
    /// is recovered by the receiver with its own `REQ`, while a lost ADV has NOBODY
    /// to recover it — the receiver does not exist yet, it is born from this packet. Before
    /// the fix such a loss killed the whole transfer (measurement `SIM-FIND-13`:
    /// 29% of bundle replies died exactly so), and only a fresh request from above could redo it
    /// — that is, all 17 parts again.
    #[test]
    fn lost_advertisement_recovered_via_readvertise() {
        use std::collections::VecDeque;
        let dk = [0x2Bu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 6915]; // PQ-bundle size
        let mut s: u32 = 0x13571357;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[4, 4, 4, 4], &[5, 5, 5, 5])
            .expect("start_send");

        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut to_b: VecDeque<OutPacket> = VecDeque::new();
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        // The first ADV does NOT arrive — we simply do not put it in the queue.
        drop(adv);
        let mut now = 0.0f64;
        let mut readvertised = 0usize;
        let mut got: Option<Vec<u8>> = None;
        for _ in 0..2_000_000 {
            if got.is_some() {
                break;
            }
            if let Some((ctx, p)) = to_b.pop_front() {
                if ctx == RESOURCE_ADV_CONTEXT {
                    readvertised += 1;
                }
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    got = Some(data);
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                now += timeout + 0.5;
                for s in b.tick(now).sends {
                    to_a.push_back(s);
                }
                let ra = a.tick(now);
                assert!(
                    ra.failed_outgoing.is_empty(),
                    "the send must not fail: ADV retries not yet exhausted (now={now})"
                );
                for s in ra.sends {
                    to_b.push_back(s);
                }
                assert!(
                    now < 600.0,
                    "ADV repeat did not recover the transfer (readvertised={readvertised})"
                );
            }
        }
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "transfer assembled after the advertisement was lost"
        );
        assert_eq!(
            readvertised, 1,
            "the receiver must see EXACTLY one ADV repeat: the first lost, the second opened the \
                transfer"
        );
    }

    /// `SIM-FIND-13-S3`, the other side: ADV repeats are not infinite. If
    /// the receiver does not exist at all, the send must honestly fail after
    /// `MAX_ADV_RETRIES`, rather than hang, repeating a 6.9 KB announce into the void.
    #[test]
    fn readvertise_gives_up_after_max_adv_retries() {
        let dk = [0x3Cu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let (_h, _adv) = a
            .start_send(&[0xAB; 4000], &[6, 6, 6, 6], &[7, 7, 7, 7])
            .expect("start_send");

        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut readvertise_count = 0usize;
        let mut failed = false;
        for _ in 0..64 {
            now += timeout + 0.5;
            let r = a.tick(now);
            readvertise_count += r
                .sends
                .iter()
                .filter(|(ctx, _)| *ctx == RESOURCE_ADV_CONTEXT)
                .count();
            if !r.failed_outgoing.is_empty() {
                failed = true;
                break;
            }
        }
        assert!(failed, "the send must fail, not hang");
        assert_eq!(
            readvertise_count,
            min_resource::consts::MAX_ADV_RETRIES as usize,
            "ADV retries must be exactly MAX_ADV_RETRIES before failure"
        );
    }

    /// Pump the transfer A→B up to assembly at B, **losing along the way every
    /// `RESOURCE_PRF`**. Returns the number of dropped proofs.
    ///
    /// This is the `PKT-F1` scene in its pure form: the data sits at the receiver,
    /// and the sender does not know it.
    fn pump_dropping_proof(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
    ) -> (usize, Option<Vec<u8>>) {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut dropped = 0usize;
        let mut got: Option<Vec<u8>> = None;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    got = Some(data);
                }
                for (c, pl) in r.sends {
                    if c == RESOURCE_PRF_CONTEXT {
                        dropped += 1;
                        continue;
                    }
                    to_a.push_back((c, pl));
                }
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.route(ctx, &p, 0.0).sends);
            } else {
                return (dropped, got);
            }
        }
        panic!("loop exhausted");
    }

    /// `PKT-F1`: a single lost `RESOURCE_PRF` no longer buries
    /// a delivered transfer.
    ///
    /// Before the fix the cell was a dead end: the receiver built the proof exactly once
    /// at assembly and was removed at once, and the sender in `AWAITING_PROOF` only
    /// counted silent windows. Here the whole repair path is checked: a knock
    /// with the last part → a TIME_WAIT trace → a repeat proof → the sender
    /// COMPLETE. Plus the boundary: the trace is not eternal.
    #[test]
    fn lost_proof_is_repaired_by_a_knock() {
        let dk = [0x4Bu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let (rhash, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");

        let (dropped, got) = pump_dropping_proof(&mut a, &mut b, adv);
        assert_eq!(dropped, 1, "exactly one proof — and it is lost");
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "data AT THE RECEIVER"
        );

        // The sender does not understand silence: we tick until the first knock.
        let mut now = 0.0f64;
        let knock = loop {
            now += min_resource::consts::WATCHDOG_MAX_SLEEP;
            assert!(now < 1000.0, "the knock never happened");
            let t = a.tick(now);
            assert!(
                t.failed_outgoing.is_empty(),
                "refusal must not precede the knock"
            );
            if t.proof_knocks > 0 {
                assert_eq!(t.proof_knocks, 1, "one knock per window");
                break t
                    .sends
                    .into_iter()
                    .find(|(c, _)| *c == RESOURCE_CONTEXT)
                    .expect("the knock travels as an ordinary part");
            }
        };

        let echoed = b.route(knock.0, &knock.1, 0.0);
        assert!(echoed.proof_echo, "the receiver in TIME_WAIT must answer");
        let (pctx, proof) = echoed
            .sends
            .into_iter()
            .find(|(c, _)| *c == RESOURCE_PRF_CONTEXT)
            .expect("repeated proof");
        assert_eq!(
            a.route(pctx, &proof, 0.0).delivered,
            Some(rhash),
            "a repeated proof must complete the same transfer"
        );

        // Boundary: the trace lives for TIME_WAIT, no longer. Otherwise the node state would grow
        // with every accepted Resource.
        b.tick(now);
        b.tick(now + min_resource::consts::PROOF_ECHO_TIME_WAIT + 1.0);
        assert!(
            !b.route(knock.0, &knock.1, 0.0).proof_echo,
            "an expired trace must not answer"
        );
    }

    /// `PKT-F1` counterfactual: **the same binary** with `proof_knocks = 0` on the same
    /// scene. Neither a knock nor a trace — the transfer, lying at the receiver in full,
    /// is declared a failure, and `Failed` goes up (that is, the message
    /// will be re-sent).
    ///
    /// This test is not a duplicate of the previous one: it records that the measurement arm
    /// really SWITCHES the mechanism off, rather than weakening it.
    #[test]
    fn without_knocks_the_delivered_transfer_is_declared_failed() {
        let dk = [0x4Bu8; 64];
        let link_id = [0x33u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);
        a.set_proof_knocks(0);
        b.set_proof_knocks(0);

        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let first = a
            .start_send_tracked(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-f1".into(), 11)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut completed = false;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                completed |= r.completed_lxmf.is_some();
                for (c, pl) in r.sends {
                    if c == RESOURCE_PRF_CONTEXT {
                        continue; // loss of that very one packet
                    }
                    to_a.push_back((c, pl));
                }
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(completed, "receiver assembled the resource");

        let mut now = 0.0f64;
        let mut failed: Vec<(String, i64)> = Vec::new();
        let mut knocks = 0u64;
        while now < 1000.0 && failed.is_empty() {
            now += min_resource::consts::WATCHDOG_MAX_SLEEP;
            let t = a.tick(now);
            knocks += t.proof_knocks;
            failed = t.failed;
        }
        assert_eq!(knocks, 0, "the OFF arm has no right to knock");
        assert_eq!(
            failed,
            vec![("snd-f1".to_string(), 11)],
            "a delivered transfer is declared a failure — this is the price of PKT-F1"
        );
    }

    /// `PKT-F8`: the receiver gave up and sent `RESOURCE_RCL` — the sender
    /// must LEARN of it at once, not find out from the Link's death.
    ///
    /// The scene as in production: A starts a tracked transfer, the ADV arrives, and
    /// after that the sides go silent. Receiver B exhausts its retries and sends
    /// RCL. Before the fix this packet fell into the `on_cancel` branch shared with ICL,
    /// which silently dropped the sender: `outgoing_ids` kept the row,
    /// `Failed` was not emitted, and `TxTick::Failed` for the already-removed sender
    /// never came. The only way out was the teardown of the Link
    /// by `STALE_TIME` (720 s) — which, with a live keepalive, never came at all.
    #[test]
    fn receiver_rcl_fails_the_tracked_send() {
        let dk = [0x6Eu8; 64];
        let link_id = [0xA1u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let (ctx, adv) = a
            .start_send_tracked(
                &[0x5Au8; 4000],
                &[1, 2, 3, 4],
                &[9, 8, 7, 6],
                "snd-r".into(),
                42,
            )
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");
        // The ADV arrived — B set up the receiver and asked for the first window.
        let _ = b.on_link_packet(ctx, &adv, 0.0);

        // Then silence: the parts do not reach B, his REQ does not reach A.
        // B ticks until it exhausts the retries and rejects the transfer.
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut rcl: Option<Vec<u8>> = None;
        for attempt in 0..(min_resource::consts::MAX_RETRIES as usize + 8) {
            // The scene step must FOLLOW the mechanism, not be a constant.
            // `RES-RETRY-NO-BACKOFF` made the window grow
            // (`retry_extra_wait = PER_RETRY_DELAY * retries`), and the former
            // constant step `timeout + 0.5` covered only the first back-off: already
            // on the second 1.0 s is required, and the receiver stopped exhausting
            // its retries — the arm turned red not on a defect, but on its own arithmetic.
            now += timeout + min_resource::consts::retry_extra_wait(attempt as u32) + 0.5;
            for (c, payload) in b.tick(now).sends {
                if c == RESOURCE_RCL_CONTEXT {
                    rcl = Some(payload);
                }
            }
            if rcl.is_some() {
                break;
            }
        }
        let rcl = rcl.expect("the receiver must reject the transfer via RESOURCE_RCL");

        // An RCL on a foreign hash is not our failure: inventing it in the UI would be dishonest.
        let bogus = b.outer_seal(&[0xEEu8; RESOURCE_HASH_LEN]);
        assert!(
            a.on_link_packet(RESOURCE_RCL_CONTEXT, &bogus, 0.0)
                .rejected
                .is_none(),
            "RCL for an unknown resource-hash must not drop someone else's send"
        );

        let out = a.on_link_packet(RESOURCE_RCL_CONTEXT, &rcl, 0.0);
        assert_eq!(
            out.rejected,
            Some(("snd-r".to_string(), 42)),
            "RCL must return (send_id, outbox_id) for the Failed emit"
        );
        // The binding is removed ⇒ the teardown of the same Link will not report the failure
        // a SECOND time (a double Failed for one message).
        assert!(
            a.drain_outgoing().is_empty(),
            "a rejected transfer must not remain in outgoing_ids"
        );
    }

    /// `PKT-F8`, the second half of the split: `RESOURCE_ICL` is about an INCOMING
    /// Resource and must not touch our outgoing one (`Link.py:1131-1138` runs
    /// only over `incoming_resources`). Before the fix the shared branch removed
    /// the sender on ICL too — so an honest timeout failure after that also
    /// never happened: the transfer simply ceased to exist.
    #[test]
    fn icl_does_not_touch_our_outgoing_send() {
        let mut a = ResourceLinkState::new([0x1Du8; 64]);
        let (rhash, _adv) = a
            .start_send(&[0x11u8; 4000], &[1, 1, 1, 1], &[2, 2, 2, 2])
            .expect("start_send");

        let out = a.route(RESOURCE_ICL_CONTEXT, &rhash, 0.0);
        assert!(out.rejected.is_none(), "ICL is not a refusal of our send");

        // The sender is alive ⇒ it finishes the ADV repeats and fails HONESTLY,
        // reporting its rhash upward. The shared branch removed it silently, and
        // `failed_outgoing` never came.
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut failed: Vec<Vec<u8>> = Vec::new();
        for _ in 0..(min_resource::consts::MAX_ADV_RETRIES as usize + 8) {
            now += timeout + 0.5;
            failed = a.tick(now).failed_outgoing;
            if !failed.is_empty() {
                break;
            }
        }
        assert_eq!(
            failed,
            vec![rhash],
            "ICL must not have killed the sender — failure arrives by timeout"
        );
    }

    /// P2 (roadmap §4.3): a highly compressible Resource goes through bz2
    /// (`start_send` sets `c=true`) and is assembled byte-for-byte.
    /// A flag mismatch would give a hash-mismatch → `Corrupt` → pump
    /// would not converge; a successful round-trip validates the compress↔
    /// decompress seam across encryption/slicing.
    #[test]
    fn compressible_resource_roundtrips_via_bz2() {
        let dk = [0x77u8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        // 20 KB of repetition → bz2 will compress it many times over (see the compress unit test).
        let payload = vec![0xCDu8; 20_000];
        let (_h, adv) = a
            .start_send(&payload, &[2, 2, 2, 2], &[7, 7, 7, 7])
            .expect("start_send");
        let got = pump(&mut a, &mut b, adv);
        assert_eq!(
            got, payload,
            "the compressed Resource assembled byte-for-byte"
        );
    }

    /// `PKT-F20`/`PKT-F21`: the delivery-tick gate holds the transfer **from the moment
    /// of the announce**, not from the first part handed out.
    ///
    /// Previously the contract here was the reverse ("the ADV went, but the parts did not go ⇒
    /// a repeat is allowed") — it compensated for the `PKT-F21` defect in the neighbouring branch
    /// of the same tick and cost an extra full copy of the body per message: the window
    /// between the ADV and the first REQ is always non-zero, and a tick that landed in it started
    /// a second transfer. Measurement `attachment_e2e` after the fix: `resource_tx_started`
    /// 2 → 1, deterministically.
    ///
    /// The test holds both boundaries: the gate is closed right after `start_send_tracked`, and
    /// stays closed when the parts have gone, — but answers only about ITS OWN
    /// queue row.
    #[test]
    fn the_gate_holds_a_transfer_from_the_advertisement_on() {
        let dk = [0x5Au8; 64];
        let link_id = [0xC7u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let adv = a
            .start_send_tracked(&payload, &[3, 1, 4, 1], &[5, 9, 2, 6], "snd-g1".into(), 77)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        assert!(
            a.has_outgoing_for_outbox(77),
            "ADV sent ⇒ the transfer already occupies the air, and a second copy only shares it"
        );
        assert!(
            !a.has_outgoing_for_outbox(78),
            "the gate must answer about ITS OWN queue row, not any"
        );

        // The receiver accepts the announce and asks for the first window ⇒ the parts go.
        let r = b.on_link_packet(adv.0, &adv.1, 0.0);
        for (ctx, pl) in r.sends {
            a.on_link_packet(ctx, &pl, 0.0);
        }

        assert!(
            a.has_outgoing_for_outbox(77),
            "the transfer went out — the gate is all the more closed"
        );
    }

    // ──────────── RES-INCOMING-UNCAPPED: incoming caps ────────────

    /// An announce with a GIVEN declared size and a unique
    /// resource-hash.
    ///
    /// The size is forged, not built up by a real payload, and this is not
    /// cutting a corner: the cap checks `adv.t`, that is exactly the value
    /// that an adversary writes by hand. Building eight megabytes for it
    /// would mean measuring the allocator instead of the cap.
    fn advertisement_declaring(size: usize, tag: u8) -> ResourceAdvertisement {
        let (_tx, mut adv) = min_resource::sender::ResourceSender::new(
            &[0xC3u8; 8],
            &[0xC3u8; 8],
            false,
            &[1, 2, 3, 4],
            &[tag, tag, tag, tag],
            SDU,
            None,
            |p| p.to_vec(),
        )
        .expect("a tiny sender must assemble");
        adv.t = size as u64;
        adv.n = (size.div_ceil(SDU)) as u64;
        adv.h = vec![tag; min_packet::resource::RESOURCE_HASH_LEN];
        adv.o = adv.h.clone();
        adv
    }

    /// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND`: the gate sees the incoming Resource.
    ///
    /// The discriminator is precisely the SECOND arm: on the former code both gave `false`,
    /// that is, "there are no incoming" and "there are incoming but they are not visible" were
    /// indistinguishable, and removing the context on a proof for the outgoing half killed
    /// reception midway. The first arm here is a positive control: it
    /// proves that the gate is not stuck at `true`.
    ///
    /// Execution evidence: `incoming_count` between the arms must pass
    /// 0 → 1. Without it a green arm would not differ from an arm where the announce
    /// did not arrive at all.
    #[test]
    fn a_link_receiving_a_resource_is_not_reported_as_idle() {
        let dk = [0x93u8; 64];
        let link_id = [0xC7u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        assert_eq!(
            b.incoming_count(),
            0,
            "the scene did not start from an empty receiver"
        );
        assert!(
            !b.has_pending_transfers(),
            "an empty context must read as free, otherwise the gate is stuck on `true` and the \
                second arm would turn green by itself"
        );

        let adv = advertisement_declaring(4096, 0x11);
        let sealed = a.outer_seal(&adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
        assert_eq!(
            r.accepted, 1,
            "announcement not accepted — the scene did not run"
        );
        assert_eq!(
            b.incoming_count(),
            1,
            "the receiver did not open a session: nothing further to measure"
        );
        assert!(
            b.incoming_declared_bytes() > 0,
            "declared bytes not counted — the context teardown would leak from the global budget"
        );

        assert!(
            b.has_pending_transfers(),
            "Link with an incoming Resource declared free: a proof on the outgoing half would \
                tear the context down together with the receiver"
        );
    }

    /// TASK-270 NEW-5: a declared size near `u64::MAX` on top of an accepted
    /// Resource is refused by the byte budget, not a panic of the sum.
    #[test]
    fn a_huge_declared_size_is_refused_without_overflow() {
        let dk = [0x5Au8; 64];
        let link_id = [0xA5u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);
        let first = advertisement_declaring(4096, 0x21);
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &a.outer_seal(&first.pack(0)), 0.0);
        assert_eq!(r.accepted, 1, "the sum needs a nonzero first term");

        let mut huge = advertisement_declaring(4096, 0x22);
        huge.t = u64::MAX;
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &a.outer_seal(&huge.pack(0)), 0.0);
        assert_eq!(r.refused_bytes, 1);
        assert_eq!(b.incoming_count(), 1);
    }

    /// A stream of announces hits the count cap, not the byte budget.
    ///
    /// The announces here are tiny on purpose: the `MAX_INCOMING_BYTES` budget
    /// does not notice them, so only the session counter can stop the stream. Without
    /// this separation the two arms would measure the same cap, and the second
    /// would be decoration — yet they close different attacks.
    #[test]
    fn a_flood_of_tiny_advertisements_stops_at_the_session_cap() {
        let dk = [0x71u8; 64];
        let link_id = [0xB2u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        const EXTRA: usize = 5;
        let mut refused_sessions = 0u64;
        let mut refused_other = 0u64;
        let mut accepted_counter = 0u64;
        let mut rcls = 0usize;
        for i in 0..(MAX_INCOMING_RESOURCES + EXTRA) {
            let adv = advertisement_declaring(64, i as u8);
            let sealed = a.outer_seal(&adv.pack(0));
            let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            refused_sessions += r.refused_sessions;
            refused_other += r.refused_bytes + r.refused_oversize;
            accepted_counter += r.accepted;
            rcls += r
                .sends
                .iter()
                .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
                .count();
        }
        let accepted = b.incoming_count();

        assert_eq!(
            accepted, MAX_INCOMING_RESOURCES,
            "accepted not as many as the ceiling allows"
        );
        assert_eq!(
            refused_sessions, EXTRA as u64,
            "a refusal must be named by a NUMBER: without a counter the ceiling is visible only \
                by the absence of a transfer, which is indistinguishable from packet loss"
        );
        assert_eq!(
            refused_other, 0,
            "the wrong ceiling stopped the flow: tiny announcements must not hit either the byte \
                budget or the size"
        );
        assert_eq!(
            rcls, EXTRA,
            "every refusal must send RESOURCE_RCL: a silent refusal is discovered by the sender \
                through retransmits"
        );
        // `LINK-BUDGET-PRODUCT`: execution evidence for the receive counter.
        // Without it its zero in the snapshot would read as "there was no attack", not
        // as "the counter was not wired".
        assert_eq!(
            accepted_counter, accepted as u64,
            "the `accepted` counter diverged from the receiver map ({accepted_counter} vs \
                {accepted}) — the wiring counts something other than what happens"
        );
    }

    /// A dozen LARGE announces hit the byte budget, not the count.
    ///
    /// A pair to the arm above and its discriminator: the accepted here are certainly FEWER
    /// than the session cap, that is, it was the budget that stopped the stream. Without this arm
    /// the cap on the count would look sufficient — yet 144 receivers at a megabyte
    /// is 144 MiB per Link, that is, "the cap exists, exhaustion remains".
    #[test]
    fn a_few_huge_advertisements_stop_at_the_byte_budget() {
        let dk = [0x72u8; 64];
        let link_id = [0xB3u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let huge = min_resource::consts::MAX_TRANSFER_SIZE;
        let fits = MAX_INCOMING_BYTES / huge;
        let attempts = fits + 3;
        assert!(
            attempts < MAX_INCOMING_RESOURCES,
            "the scene must stay below the session ceiling, otherwise the arms measure the same \
                ceiling"
        );

        let mut refused_bytes = 0u64;
        let mut refused_other = 0u64;
        let mut accepted_counter = 0u64;
        for i in 0..attempts {
            let adv = advertisement_declaring(huge, i as u8);
            let sealed = a.outer_seal(&adv.pack(0));
            let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            refused_bytes += r.refused_bytes;
            refused_other += r.refused_sessions + r.refused_oversize;
            accepted_counter += r.accepted;
        }
        let accepted = b.incoming_count();
        assert_eq!(
            accepted_counter, accepted as u64,
            "the `accepted` counter diverged from the receiver map"
        );
        // `LINK-BUDGET-PRODUCT`: the same scene also covers the declared bytes —
        // the quantity on top of which the global budget will sit.
        assert_eq!(
            b.incoming_declared_bytes(),
            accepted * huge,
            "declared bytes diverged from what was accepted"
        );

        assert_eq!(
            accepted, fits,
            "the budget let through not as much as fits into it"
        );
        assert!(
            accepted * huge <= MAX_INCOMING_BYTES && (accepted + 1) * huge > MAX_INCOMING_BYTES,
            "accepted {accepted} × {huge} B — this is not the budget edge {MAX_INCOMING_BYTES}"
        );
        assert_eq!(
            refused_bytes,
            (attempts - fits) as u64,
            "a budget refusal must be named by a number"
        );
        assert_eq!(
            refused_other, 0,
            "the wrong thing stopped the flow — NOT the budget: large announcements must not hit \
                either the session count or the size of one"
        );
    }

    /// An announce larger than an honest sender can ever produce is refused,
    /// and the refusal is VISIBLE.
    ///
    /// Before this fix `accept` refused silently (`let Ok(rx) = … else
    /// { return }`), that is, the cap on `total_parts`, already in place, was
    /// visible to no run: zero in the report meant "not visible", not "not
    /// there".
    #[test]
    fn an_oversized_advertisement_is_refused_out_loud() {
        let dk = [0x73u8; 64];
        let link_id = [0xB4u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let adv = advertisement_declaring(min_resource::consts::MAX_TRANSFER_SIZE + 1, 0x5C);
        let sealed = a.outer_seal(&adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);

        assert_eq!(
            b.incoming_count(),
            0,
            "a rejected Resource must not take a slot"
        );
        assert_eq!(
            r.refused_oversize, 1,
            "a size refusal is not named by a number"
        );
        assert_eq!(
            r.refused_sessions + r.refused_bytes,
            0,
            "the refusal is attributed to the wrong reason — the counters are swapped"
        );
        assert_eq!(
            r.sends
                .iter()
                .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
                .count(),
            1,
            "a size refusal must also send RESOURCE_RCL"
        );
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: a body sent while a handshake stage is in
    /// flight on the Link starts only after that stage is proven — the peer
    /// has then assembled the stage, and it opens the body under the session
    /// the stage completed. Started concurrently, a body that overtook a
    /// WELCOME with a lost part was proven undecryptable (`long_body` seed 9).
    #[test]
    fn a_body_waits_for_the_handshake_stage_in_flight() {
        let dk = [0x5Du8; 64];
        let link_id = [0x3Eu8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);
        let stage_adv = a
            .start_send_stage(&[0x57u8; 992], &[1, 2, 3, 4], &[5, 6, 7, 8])
            .expect("start_send_stage")
            .expect("not queued (serialize_outgoing off)");
        let deferred = a
            .start_send_tracked(
                &[0xB0u8; 4370],
                &[4, 3, 2, 1],
                &[8, 7, 6, 5],
                "wl-0".into(),
                1,
            )
            .expect("start_send_tracked");
        assert!(
            deferred.is_none(),
            "the body started while the stage was in flight"
        );
        assert!(
            a.tick(0.0).started.is_empty(),
            "the body started before the stage was proven"
        );

        let mut to_b: VecDeque<OutPacket> = VecDeque::from([stage_adv]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut stage_assembled = false;
        for _ in 0..10_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                stage_assembled |= r.completed_lxmf.is_some();
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(stage_assembled, "the stage transfer did not converge");

        let t = a.tick(0.0);
        assert_eq!(
            t.started.len(),
            1,
            "the stage is proven, the body starts now"
        );
        assert_eq!(
            t.started_tracked, 1,
            "and it counts as a started tracked send"
        );
    }
}
