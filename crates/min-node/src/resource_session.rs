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
use sha2::Digest as _;
use std::collections::HashMap;
use std::collections::VecDeque;
use zeroize::Zeroizing;
mod seen;
mod sessions;
use seen::SeenNonces;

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
/// explained at [`crate::propagation::sync::MAX_SYNC_ROUNDS`]; we take it
/// from there, rather than rewriting it here as a literal.
///
/// Fewer would break mail sync; more is not needed by any honest scene.
pub const MAX_INCOMING_RESOURCES: usize = (1 + crate::propagation::sync::MAX_SYNC_ROUNDS as usize)
    * crate::propagation::sync::MAX_SYNC_IDS;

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

/// TASK-378: how many times an upgrade message repeats its advertisement
/// before its sender gives up. The four of `Resource.py` last a few seconds,
/// so a cut swallowing the receiver's first request outlived the sender and
/// left the upgrade to its silence window. As many as the transfer's own
/// silent windows ([`min_resource::consts::MAX_RETRIES`]), backing off past
/// the four: on the fastest Link that outlasts
/// [`min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE`] (asserted by
/// `an_upgrade_sender_outlives_the_upgrade_silence_window`).
pub const UPGRADE_ADV_RETRY_CAP: u32 = min_resource::consts::MAX_RETRIES;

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
    /// TASK-669: on a request, the share of the outgoing Resource
    /// (rhash, [0.0..1.0]) handed out BEFORE it — what the receiver asking
    /// for the next window has confirmed, where `outgoing_progress` counts
    /// the window just sent as well — and whether every part is now handed
    /// out (the request was for the last window).
    pub outgoing_confirmed: Option<(Vec<u8>, f64, bool)>,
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
    /// TASK-420: the declared data length (`adv.d`) of the Resource
    /// `incoming_progress` names: a pull tells its answer by it.
    pub incoming_data_len: Option<u64>,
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
    /// TASK-440: premature re-requests seen by this packet, `(after a part
    /// timeout, after progress)` — see
    /// `ResourceReceiver::premature_rerequests`.
    pub premature_rerequests: (u64, u64),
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
    /// TASK-737: the parts in `sends`, and the hashmap update that follows
    /// them, are of a Resource larger than [`BULK_RESOURCE_MIN`]; they wait
    /// in the peer's bulk lane, behind the interactive frames.
    pub bulk_parts: bool,
}

/// TASK-737: a Resource larger than this on the wire (`adv.t`) is a file
/// or a picture, and its parts ride the bulk lane of the peer's queue
/// ([`min_transport::lanes`]); a long text, a receipt or a handshake stage
/// under it goes with the chat. A long text is at most a few KB; a picture
/// starts at tens of KB, a file segment is ≈960 KiB.
pub const BULK_RESOURCE_MIN: u64 = 16 * 1024;

/// TASK-767: a transfer of a Link and when it was made on it. [`ResourceLinkState::tick`]
/// walks the senders, and [`ResourceLinkState::tick_incoming`] the receivers,
/// in this order: the map's own follows a random hasher over resource hashes
/// drawn from a random source, and two transfers' repeats of one tick took a
/// scene's loss in a random order. The position lives in the map entry, so it
/// leaves with it at every removal: an order kept beside the map grew with a
/// peer's advertise-and-cancel cycles between ticks (security review). The
/// maps keep their random hasher: the incoming keys come from the network.
pub(crate) struct Made<T> {
    made: u64,
    inner: T,
}

impl<T> std::ops::Deref for Made<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> std::ops::DerefMut for Made<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

/// Per-Link Resource state. `outgoing`/`incoming` keyed by
/// resource-hash (32 B) — a demultiplexer of several simultaneous
/// Resources over one Link (an advisor invariant).
pub struct ResourceLinkState {
    /// SEC-4: long-lived copy of session key — zeroize-on-drop.
    derived_key: Zeroizing<[u8; 64]>,
    outgoing: HashMap<Vec<u8>, Made<ResourceSender>>,
    incoming: HashMap<Vec<u8>, Made<ResourceReceiver>>,
    /// TASK-767: the next [`Made::made`] of this Link.
    next_made: u64,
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
    /// TASK-354: the part size of this Link, both ways: what an outgoing
    /// Resource is sliced by, what an incoming one is counted by, and the
    /// longest part accepted. `min_packet::mtu::link_mdu_for` of the Link's
    /// negotiated MTU; [`SDU`] at the floor.
    sdu: usize,
    /// TASK-791: the narrowest transmit queue a path at this Link's MTU may
    /// hold ([`min_transport::InterfaceKind::tx_queue_floor_at_link_mtu`]),
    /// frames; `usize::MAX`, capping nothing, where the MTU is not given.
    queue_floor: usize,
    /// TASK-791: the transmit queue of the hop this Link's packets last came
    /// by ([`min_transport::Transport::tx_queue_to`]); `None` until the
    /// driver says.
    hop_queue: Option<usize>,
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
    /// TASK-370: a handshake stage ([`ResourceLinkContext::start_send_stage`])
    /// was proved by its receiver — SHA-256 of the bytes it carried.
    pub delivered_stage: Option<[u8; 32]>,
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
    /// TASK-669: a request moved a served file segment
    /// ([`ResourceLinkContext::start_send_segment`]) on: the segment, and the
    /// plaintext bytes its recipient holds by what it confirmed.
    pub served_progress: Option<(crate::file_pull::Served, u64)>,
    /// TASK-420: see [`RouterOut::incoming_data_len`].
    pub incoming_data_len: Option<u64>,
    /// TASK-737: see [`RouterOut::bulk_parts`].
    pub bulk_parts: bool,
    /// PKT-F1: answered with a repeat proof from a TIME_WAIT trace (a metric).
    pub proof_echo: bool,
    /// `PKT-F20`: a REQ in the course of reception (see [`RouterOut::window_requests`]).
    pub window_requests: u64,
    /// TASK-440: see [`RouterOut::premature_rerequests`].
    pub premature_rerequests: (u64, u64),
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
    /// TASK-695: advertisements refused because their flag byte sets a
    /// reserved bit (`ResourceCodecError::ReservedFlags`) — a newer build's
    /// transfer. Refused quietly, with no `RESOURCE_RCL`, before the upgrade
    /// quarantine and the budget. Set in the node wrapper, not in `route`.
    pub refused_reserved: u64,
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
    /// `FILES-PULL-DUAL-PATH-STALL`: authentic copies of a packet this Link
    /// already handled, dropped (see [`SeenNonces`]).
    pub duplicate_drops: u64,
    /// TASK-375: the packet moved an upgrade transfer forward — a new part
    /// taken or handed out, the expected advertisement admitted, a transfer
    /// assembled or proved. A copy or a resent part never sets it.
    pub upgrade_progressed: bool,
}

/// R4b-integ production wrapper over the proven [`ResourceLinkState`]:
/// (1) owns the Link-layer Token-crypt (node_loop stays
/// transport-only); (2) binds the outgoing resource-hash to
/// `(send_id, outbox_id)` — without it there is nothing to emit `Delivered` on
/// the Resource proof. `ResourceLinkState` is NOT touched (resource_e2e.rs
/// proven, surgical).
pub struct ResourceLinkContext {
    /// TASK-766: when this context was made, among all the process made; the
    /// node walks its Links in this order ([`Self::created`]). The map's own
    /// order follows a random hasher over random link ids, and two Links'
    /// re-requests sent in it took a scene's loss in a random order.
    created: u64,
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
    /// sent on this Link ([`Self::start_send_stage`]), each with SHA-256 of
    /// its bytes for [`ResourceRouteOutcome::delivered_stage`]. Pruned against
    /// `state.outgoing`, so a finished or failed stage needs no removal.
    outgoing_stages: HashMap<Vec<u8>, [u8; 32]>,
    /// TASK-669: file segments served on this Link
    /// ([`Self::start_send_segment`]), each with the most its recipient was
    /// told to hold and when (`now`, s). Pruned against `state.outgoing`, as
    /// the stages are.
    outgoing_served: HashMap<Vec<u8>, ServedTold>,
    /// TASK-822: file segments answering a request on this Link
    /// ([`Self::start_send_segment`]), served or held: which segment each
    /// one is. Pruned against `state.outgoing`, as the stages are.
    outgoing_segments: HashMap<Vec<u8>, crate::file_pull::SegmentOf>,
    /// `LINK-PQ-UPGRADE`: set while the Link upgrades (§3.6 I2); `None` on
    /// every other Link, where the context behaves as before.
    upgrade_gate: Option<UpgradeGate>,
    /// `FILES-PULL-DUAL-PATH-STALL`: nonces of the Resource packets this Link
    /// already handled; a copy arriving by a second path is dropped.
    seen: SeenNonces,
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

/// TASK-375: a snapshot of [`ResourceLinkContext::upgrade_reach`].
struct UpgradeReach {
    admitted: Option<Vec<u8>>,
    /// The admitted transfer's receiver; `None` before it exists or once gone.
    received: Option<u64>,
    /// By the gate's outgoing hashes, in order; `None` once a sender is gone.
    sent: Vec<Option<u64>>,
}

impl UpgradeReach {
    /// Whether `self`, taken after a packet, is further than `before`. A
    /// transfer that ended is not a step: its end shows elsewhere (an
    /// assembled message, a proof).
    fn beyond(&self, before: &UpgradeReach) -> bool {
        let newly_admitted = self.admitted.is_some() && before.admitted.is_none();
        let moved = |now: &Option<u64>, was: &Option<u64>| matches!((now, was), (Some(n), Some(w)) if n > w);
        let same_incoming = self.admitted.is_some() && self.admitted == before.admitted;
        let received = same_incoming && moved(&self.received, &before.received);
        let sent = self.sent.iter().zip(&before.sent).any(|(n, w)| moved(n, w));
        newly_admitted || received || sent
    }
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

/// TASK-440 measurement lever: `false` keeps every new receiver on the
/// RTT-derived part timeout instead of the RNS deadline from the measured
/// rate (`ResourceReceiver::set_part_deadline_from_eifr`) — the bench's
/// counterfactual arm. Process-wide, set once before the run, like
/// [`set_serialize_outgoing_measurement`]. Behind `test-utils`: without it
/// the lever does not exist and the deadline follows the rate.
#[cfg(any(test, feature = "test-utils"))]
static PART_DEADLINE_FROM_EIFR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// See [`PART_DEADLINE_FROM_EIFR`].
#[cfg(any(test, feature = "test-utils"))]
pub fn set_part_deadline_from_eifr_measurement(on: bool) {
    PART_DEADLINE_FROM_EIFR.store(on, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(any(test, feature = "test-utils"))]
fn part_deadline_from_eifr_measurement() -> bool {
    PART_DEADLINE_FROM_EIFR.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(any(test, feature = "test-utils")))]
fn part_deadline_from_eifr_measurement() -> bool {
    true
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
        /// Sent by [`ResourceLinkContext::start_send_raw`].
        raw: bool,
        /// Sent by [`ResourceLinkContext::start_send_segment`].
        segment: Option<SegmentAnswer>,
    },
}

/// TASK-822: a file segment answering a request
/// ([`ResourceLinkContext::start_send_segment`]).
#[derive(Debug, Clone, Copy)]
struct SegmentAnswer {
    /// The segment.
    of: crate::file_pull::SegmentOf,
    /// TASK-669: served to its file's recipient, whose requests are
    /// followed; `None` for a node serving what it holds.
    served: Option<crate::file_pull::Served>,
}

/// TASK-669: a served file segment and what its sender was last told of it.
struct ServedTold {
    served: crate::file_pull::Served,
    /// Plaintext bytes the recipient was last told to hold.
    received: u64,
    /// When that was told (the driver's `now`, s); `None` before the first
    /// figure inside the segment.
    at: Option<f64>,
}

/// TASK-822: what a request for a file segment meets on a Link
/// ([`ResourceLinkContext::segment_ask`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentAsk {
    /// Nothing goes out: the request is served.
    Free,
    /// Its answer is already going out: the request was asked again.
    Answering,
    /// Another answer goes out: "busy".
    Busy,
}

/// Length of the token a watched send is proved by: the proof registry keys
/// it as it keys a packet hash.
pub const WATCH_TOKEN_LEN: usize = min_identity::TRUNCATED_HASH_LEN;

impl ResourceLinkContext {
    /// TASK-766: the order of creation, for walking a map of contexts in an
    /// order that holds from run to run (link ids are random).
    pub fn created(&self) -> u64 {
        self.created
    }

    /// A new context on top of the established Link session key. `link_id`+`role`
    /// — for the XChaCha20-Poly1305 AAD of the outer Link layer (WIRE-CRYPTO-2 S4).
    /// TASK-354: `link_mtu` is the Link's negotiated MTU
    /// (`LinkSession::mtu`, [`crate::link::state::LinkRegistry::mtu`]); the
    /// Resource part follows it.
    pub fn new(
        derived_key: impl Into<Zeroizing<[u8; 64]>>,
        link_id: [u8; 16],
        role: crate::events::LinkRole,
        link_mtu: u32,
    ) -> Self {
        static CREATED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            created: CREATED.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            state: ResourceLinkState::new(derived_key)
                .with_sdu(min_packet::mtu::link_mdu_for(link_mtu as usize))
                .with_queue_floor_at(link_mtu),
            outgoing_ids: HashMap::new(),
            outgoing_delivery: HashMap::new(),
            outgoing_watched: HashMap::new(),
            link_id,
            role,
            outgoing_pending: VecDeque::new(),
            outgoing_stages: HashMap::new(),
            outgoing_served: HashMap::new(),
            outgoing_segments: HashMap::new(),
            upgrade_gate: None,
            seen: SeenNonces::default(),
        }
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: whether a handshake stage is still in flight
    /// on this Link.
    fn stage_in_flight(&mut self) -> bool {
        let live = &self.state.outgoing;
        self.outgoing_stages.retain(|h, _| live.contains_key(h));
        !self.outgoing_stages.is_empty()
    }

    /// TASK-788: whether the handshake stage `data` (the bytes given to
    /// [`Self::start_send_stage`]) is in flight on this Link. A copy started
    /// beside it would be a second transfer of the same stage; the first
    /// one's own ARQ heals its holes. A failed or proved stage is no longer
    /// in flight. A stage never waits in `outgoing_pending` outside the
    /// `test-utils` serialize lever (`start_untracked` defers only what is
    /// not a stage), so the started ones are all there is to look at.
    pub fn stage_in_flight_of(&mut self, data: &[u8]) -> bool {
        let digest: [u8; 32] = sha2::Sha256::digest(data).into();
        self.stage_in_flight() && self.outgoing_stages.values().any(|d| *d == digest)
    }

    /// TASK-822: what a request for the file segment `ask` meets on this
    /// Link. Answers go out one at a time (TASK-638 item 1); an answer to
    /// `ask` already going out, or waiting behind a stage, means the request
    /// was asked again, and that answer is its answer. An answer to an
    /// earlier segment of the same file that only awaits its proof is ended
    /// as proved: the asker holds it.
    pub fn segment_ask(&mut self, ask: crate::file_pull::SegmentOf) -> SegmentAsk {
        let live = &self.state.outgoing;
        self.outgoing_segments.retain(|h, _| live.contains_key(h));
        let waiting = self.outgoing_pending.iter().any(|p| {
            matches!(
                p,
                PendingOutgoing::Untracked { segment: Some(a), .. } if a.of == ask
            )
        });
        if waiting || self.outgoing_segments.values().any(|of| *of == ask) {
            return SegmentAsk::Answering;
        }
        // A later segment of the file is asked only once the asker wrote the
        // earlier one: the request proves that answer, whose own proof was
        // lost or is behind it.
        let proved: Vec<Vec<u8>> = self
            .outgoing_segments
            .iter()
            .filter(|(_, of)| of.file_id == ask.file_id && of.segment < ask.segment)
            .map(|(h, _)| h.clone())
            .collect();
        for h in proved {
            if self.state.end_proved_otherwise(&h) {
                self.outgoing_segments.remove(&h);
            }
        }
        if self.has_outgoing() {
            SegmentAsk::Busy
        } else {
            SegmentAsk::Free
        }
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
                raw,
                segment,
            } => if raw {
                self.state
                    .start_send_uncompressed(&data, &prefix_random, &resource_random)
            } else {
                self.state
                    .start_send(&data, &prefix_random, &resource_random)
            }
            .map(|(rhash, adv)| {
                if let Some(token) = watch {
                    self.outgoing_watched.insert(rhash.clone(), token);
                }
                if let Some(answer) = segment {
                    self.note_segment(&rhash, answer);
                }
                if stage {
                    self.outgoing_stages
                        .insert(rhash, sha2::Sha256::digest(&data).into());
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
        if let Some(sender) = self.state.outgoing.get_mut(&rhash) {
            sender.set_adv_retry_cap(UPGRADE_ADV_RETRY_CAP);
        }
        if let Some(gate) = self.upgrade_gate.as_mut() {
            gate.outgoing.push(rhash);
        }
        Ok((ctx, self.outer_seal(ctx, &adv_plain)))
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
                    sdu: self.state.sdu,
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

    /// TASK-375: how far the upgrade transfers of this Link got — the
    /// admitted advertisement and the progress markers of its receiver and of
    /// each sender, the transfers' own measure of moving on. `None` on a Link
    /// that does not upgrade.
    fn upgrade_reach(&self) -> Option<UpgradeReach> {
        let gate = self.upgrade_gate.as_ref()?;
        let admitted = gate.incoming.as_ref().map(|i| i.hash.clone());
        let received = admitted
            .as_deref()
            .and_then(|h| self.state.incoming_marker(h));
        let sent = gate
            .outgoing
            .iter()
            .map(|h| self.state.outgoing_marker(h))
            .collect();
        Some(UpgradeReach {
            admitted,
            received,
            sent,
        })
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

    /// TASK-378: whether one of the `failed` senders carried the upgrade
    /// message the peer has not answered — the newest one, with no
    /// advertisement of the answer admitted in this state. An older message
    /// was answered, or the newer one would not exist.
    fn upgrade_tx_lost(&self, failed: &[Vec<u8>]) -> bool {
        self.upgrade_gate.as_ref().is_some_and(|gate| {
            gate.incoming.is_none() && gate.outgoing.last().is_some_and(|h| failed.contains(h))
        })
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

    /// TASK-791: see [`ResourceLinkState::set_hop_tx_queue`].
    pub fn set_hop_tx_queue(&mut self, depth: usize) {
        self.state.set_hop_tx_queue(depth);
    }

    /// TASK-791: see [`ResourceLinkState::window_cap`].
    pub fn window_cap(&self) -> usize {
        self.state.window_cap()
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
    /// `context` = the Resource context the packet goes out with (TASK-679: in the AAD).
    fn outer_seal(&self, context: u8, plain: &[u8]) -> Vec<u8> {
        min_crypto::seal_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.tx_dir(),
            context,
            0,
            plain,
        )
    }

    /// S4 mirror of [`Self::outer_seal`]: open of an incoming resource payload.
    /// `dir` = our `rx_dir` (= the peer's tx_dir; anti-reflection). `Err` ⇒ the caller
    /// drops the packet (keep-link), as before on a Token-decrypt failure.
    fn outer_open(&self, context: u8, wire: &[u8]) -> Result<Vec<u8>, ()> {
        min_crypto::open_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.rx_dir(),
            context,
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
        Ok(Some((ctx, self.outer_seal(ctx, &adv_plain))))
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
        Ok(Some((ctx, self.outer_seal(ctx, &adv_plain))))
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
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            false,
            None,
            false,
            None,
        )
    }

    /// TASK-333: an untracked send with the compression bit clear — a file
    /// segment, sealed bytes that do not compress (plan §3.3). The receiver
    /// asks for the next segment itself, so nothing waits for the proof.
    pub fn start_send_raw(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            false,
            None,
            true,
            None,
        )
    }

    /// TASK-333: [`Self::start_send_raw`] of a file segment, the answer to a
    /// request for `of`. TASK-669: one `served` to its file's recipient
    /// sends each of its requests back as
    /// [`ResourceRouteOutcome::served_progress`], so the sender sees the
    /// recipient's progress while the segment crosses; a node serving what
    /// it holds gives `None`. TASK-822: [`Self::segment_ask`] knows it.
    pub fn start_send_segment(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        of: crate::file_pull::SegmentOf,
        served: Option<crate::file_pull::Served>,
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            false,
            None,
            true,
            Some(SegmentAnswer { of, served }),
        )
    }

    /// TASK-336: [`Self::start_send_raw`] whose proof the caller waits for
    /// under `token`, as [`Self::start_send_watched`]: an upload asks the
    /// node for the next segment as soon as this one is proved.
    pub fn start_send_raw_watched(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        token: [u8; WATCH_TOKEN_LEN],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            false,
            Some(token),
            true,
            None,
        )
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
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            false,
            Some(token),
            false,
            None,
        )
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
        self.start_untracked(
            data,
            prefix_random,
            resource_random,
            true,
            None,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_untracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        stage: bool,
        watch: Option<[u8; WATCH_TOKEN_LEN]>,
        raw: bool,
        segment: Option<SegmentAnswer>,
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
                raw,
                segment,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) = if raw {
            self.state
                .start_send_uncompressed(data, prefix_random, resource_random)?
        } else {
            self.state
                .start_send(data, prefix_random, resource_random)?
        };
        if let Some(token) = watch {
            self.outgoing_watched.insert(rhash.clone(), token);
        }
        if let Some(answer) = segment {
            self.note_segment(&rhash, answer);
        }
        if stage {
            self.outgoing_stages
                .insert(rhash, sha2::Sha256::digest(data).into());
        }
        Ok(Some((ctx, self.outer_seal(ctx, &adv_plain))))
    }

    /// TASK-822: `rhash` answers a request for `answer.of`; TASK-669: one
    /// served to its file's recipient is followed.
    fn note_segment(&mut self, rhash: &[u8], answer: SegmentAnswer) {
        let live = &self.state.outgoing;
        self.outgoing_segments.retain(|h, _| live.contains_key(h));
        self.outgoing_segments.insert(rhash.to_vec(), answer.of);
        if let Some(served) = answer.served {
            self.follow_served(rhash.to_vec(), served);
        }
    }

    /// TASK-669: follow the served segment `rhash`. Its recipient holds the
    /// segments before it, which its sender has already been told.
    fn follow_served(&mut self, rhash: Vec<u8>, served: crate::file_pull::Served) {
        let live = &self.state.outgoing;
        self.outgoing_served.retain(|h, _| live.contains_key(h));
        self.outgoing_served.insert(
            rhash,
            ServedTold {
                served,
                received: served.received(0.0),
                at: None,
            },
        );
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
        let Ok(plain) = self.outer_open(context, encrypted_token) else {
            return out;
        };
        out.opened = true;
        // `FILES-PULL-DUAL-PATH-STALL`: after the open, so only an authentic
        // packet is recorded; before the router, so a copy of a REQ does not
        // send the window again.
        if let Some(nonce) = min_crypto::link_nonce_of(encrypted_token) {
            if !self.seen.insert(nonce) {
                out.duplicate_drops += 1;
                return out;
            }
        }
        // TASK-695: an advertisement with a reserved flag bit is a newer
        // build's transfer. Before the quarantine, the budget and `route`:
        // each of them would drop it silently (or file it as a quarantine
        // drop); here it is counted, and no `RESOURCE_RCL` answers it.
        if context == RESOURCE_ADV_CONTEXT
            && matches!(
                ResourceAdvertisement::unpack(&plain),
                Err(min_packet::resource::ResourceCodecError::ReservedFlags(_))
            )
        {
            out.refused_reserved += 1;
            return out;
        }
        // TASK-375: before the gate, which admits the expected advertisement.
        let reach_before = self.upgrade_reach();
        // `LINK-PQ-UPGRADE` §3.6 I2: before the budget and before the router —
        // a refused advertisement must not allocate, a foreign packet must
        // not reach a transfer.
        if !self.upgrade_gate_admits(context, &plain) {
            out.quarantine_drops += 1;
            return out;
        }
        // The global admission — only for ADV, BEFORE `route`: responder links
        // against `cap` and the rate, initiator links against the headroom
        // (TASK-328, `resource_budget.rs`). The refusal is said aloud with
        // `RESOURCE_RCL` — by the same path as both per-Link refusals; no
        // amplification (RCL is shorter than the ADV).
        if context == min_packet::RESOURCE_ADV_CONTEXT {
            if let Ok(adv) = ResourceAdvertisement::unpack(&plain) {
                budget.refill(now);
                let admitted = match self.role {
                    crate::events::LinkRole::Responder => budget.can_admit(adv.t as usize),
                    crate::events::LinkRole::Initiator => {
                        budget.can_admit_initiated(adv.t as usize)
                    }
                };
                if !admitted {
                    self.upgrade_gate_unadmit(&adv.h);
                    out.refused_global += 1;
                    out.sends.push((
                        min_packet::RESOURCE_RCL_CONTEXT,
                        self.outer_seal(min_packet::RESOURCE_RCL_CONTEXT, &adv.h),
                    ));
                    return out;
                }
            }
        }
        let declared_before = self.state.incoming_declared_bytes();
        let r = self.state.route(context, &plain, now);
        let declared_after = self.state.incoming_declared_bytes();
        budget.apply_delta(declared_after as i64 - declared_before as i64);
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(ctx, &pl)));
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
        let upgrade_proved = r.delivered.as_ref().is_some_and(|rh| {
            self.upgrade_gate
                .as_ref()
                .is_some_and(|g| g.outgoing.contains(rh))
        });
        out.upgrade_progressed = out.upgrade_message.is_some()
            || upgrade_proved
            || reach_before
                .zip(self.upgrade_reach())
                .is_some_and(|(before, after)| after.beyond(&before));
        if let Some(rh) = r.delivered {
            // One proof → one rhash: it is either a tracked-outbox send, or
            // a delivery send (the maps do not intersect). We check both.
            out.delivered = self.outgoing_ids.remove(&rh);
            out.delivered_delivery = self.outgoing_delivery.remove(&rh);
            out.delivered_watched = self.outgoing_watched.remove(&rh);
            out.delivered_stage = self.outgoing_stages.remove(&rh);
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
        // TASK-669: a served segment's request is its recipient's progress,
        // told only when it moved (a repeated request confirms nothing new),
        // at the recipient's own cadence (`PROGRESS_EVERY`); the request for
        // the last window is told whatever the cadence, so the segment's last
        // figure is never dropped (the next segment's start is told by
        // `serve`).
        if let Some((rh, confirmed, last)) = r.outgoing_confirmed {
            if let Some(told) = self.outgoing_served.get_mut(&rh) {
                let received = told.served.received(confirmed);
                let due = last
                    || told.at.is_none_or(|at| {
                        now - at >= crate::file_pull::PROGRESS_EVERY.as_secs_f64()
                    });
                if received > told.received && due {
                    told.received = received;
                    told.at = Some(now);
                    out.served_progress = Some((told.served, received));
                }
            }
        }
        // MSGR-ATTACH-progress-rx: the receiver has no mapping to send_ids
        // (this is the sender's insertion property); the key is hex(rhash) by
        // itself. The UI creates a placeholder at the first ResourceReceiveProgress,
        // and removes it on LxmfReceived (when the payload has been assembled and parsed).
        // An upgrade message is not user content: no receive progress for it.
        if let Some((rh, p)) = r.incoming_progress.filter(|_| self.upgrade_gate.is_none()) {
            out.incoming_progress = Some((hex::encode(&rh), p));
            out.incoming_data_len = r.incoming_data_len;
        }
        out.bulk_parts = r.bulk_parts;
        out.proof_echo = r.proof_echo;
        out.window_requests = r.window_requests;
        out.premature_rerequests = r.premature_rerequests;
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

    /// TASK-900: drop the queue rows' transfers nobody has asked a part of,
    /// the deferred ones too. For a Link that lost its neighbour: silence
    /// there means the advertisement went nowhere, and the row is free for
    /// the session's next Link at once instead of when the repeats run out.
    /// A transfer already asked for stays: a peer that kept the Link goes on
    /// from where it stopped. Returns how many were dropped.
    pub fn drop_unanswered_outgoing(&mut self) -> usize {
        let outgoing = &mut self.state.outgoing;
        let before = self.outgoing_ids.len() + self.outgoing_pending.len();
        self.outgoing_ids.retain(|rh, _| {
            let unanswered = outgoing.get(rh).is_some_and(|s| !s.was_requested());
            if unanswered {
                outgoing.remove(rh);
            }
            !unanswered
        });
        self.outgoing_pending
            .retain(|p| !matches!(p, PendingOutgoing::Tracked { .. }));
        before - self.outgoing_ids.len() - self.outgoing_pending.len()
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
        out.upgrade_tx_failed = self.upgrade_tx_lost(&r.failed_outgoing);
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(ctx, &pl)));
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
                    out.sends.push((ctx, self.outer_seal(ctx, &adv_plain)));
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
                        out.started.push((ctx, self.outer_seal(ctx, &adv_plain)));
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

    /// TASK-437: the receivers' half of [`Self::tick`]
    /// ([`ResourceLinkState::tick_incoming`]), sealed the same way; node_loop
    /// calls it between the 1 s ticks while [`Self::is_receiving`]. The
    /// upgrade gate is read on the 1 s tick only: a receiver this half drops
    /// is seen gone there.
    pub fn tick_incoming(&mut self, now: f64) -> ResourceContextTick {
        let r = self.state.tick_incoming(now);
        let mut out = ResourceContextTick {
            timeout_requests: r.timeout_requests,
            gave_up: r.gave_up,
            ..ResourceContextTick::default()
        };
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(ctx, &pl)));
        }
        out
    }

    /// Whether any incoming Resource is in flight on this Link.
    pub fn is_receiving(&self) -> bool {
        self.state.is_receiving()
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
    /// TASK-378: the sender of the upgrade message the peer has not answered
    /// gave up this tick: `Failed{resource_tx}`.
    pub upgrade_tx_failed: bool,
    /// `STAGE-OVERTAKEN-BY-BODY`: advertisements of the sends that waited
    /// behind a handshake stage. First starts, not repeats — apart from
    /// `sends`, which the caller counts as retransmits.
    pub started: Vec<OutPacket>,
    /// How many of `started` are tracked sends (`resource_tx_started`).
    pub started_tracked: u64,
}

impl ResourceContextTick {
    /// The upgrade failure this tick names, if any (§6.2, TASK-378).
    pub fn upgrade_failure(&self) -> Option<crate::link::pq::LinkPqFailure> {
        use crate::link::pq::LinkPqFailure;
        if self.upgrade_rx_failed {
            Some(LinkPqFailure::ResourceRx)
        } else if self.upgrade_tx_failed {
            Some(LinkPqFailure::ResourceTx)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests;
