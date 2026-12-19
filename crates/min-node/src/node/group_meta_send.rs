// SPDX-License-Identifier: Apache-2.0
//! Sending group meta: fragmentation, the Resource push, and the segmented send with its proofs.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the LXMF overhead of one fragment of a split on top
/// of the chunk itself: everything that [`min_lxmf::build_group_meta_frag`] appends around
/// `chunk`, in the WORST case: `index`/`total` in msgpack take 1 byte up to 127, 2 up to 255 and
/// 3 from 256 (`GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`), and a long split would otherwise
/// overrun the budget exactly on its last fragments.
///
/// The number is measured by an instrument, not derived: `build_group_meta_frag` with a chunk of
/// 1/100/200 B gives 141 B of overhead at small `index`/`total`, 143 at `u8`-large ones, and 145
/// at `index`/`total` from 256 (measurement 2026-10-14; 24 B more each before TASK-348, when the
/// fragment carried its destination). The test pins it
/// `tests/wire_group_meta_budget.rs::group_meta_frag_chunk_is_the_exact_boundary`
/// — not by repeating the arithmetic, but by assembling a real packet at the boundary.
pub(super) const GROUP_META_FRAG_LXMF_OVERHEAD: usize = 145;

/// How many bytes of the original signed wire one fragment carries. It is computed from the
/// originator's budget, not written as a literal: a change of address width or of the AEAD suite
/// recomputes it by itself.
pub const GROUP_META_FRAG_CHUNK_BYTES: usize = min_packet::mtu::ORIGINATOR_WIRE_MAX
    - min_packet::mtu::HEADER_MINSIZE_SINGLE
    - min_packet::mtu::SINGLE_ENVELOPE_OVERHEAD
    - GROUP_META_FRAG_LXMF_OVERHEAD;

// The overheads above are measured in the bin8 mode of msgpack (chunk < 256 B); at a chunk of
// 256 B or more they are one byte larger, and the constant would silently become a lie.
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES < 256);
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES > 0);
// The receiving decoder cuts the chunk with its own cap: the sender must stay under it.
const _: () =
    assert!(GROUP_META_FRAG_CHUNK_BYTES as u64 <= min_lxmf::MAX_GROUP_META_FRAG_CHUNK_BYTES);

/// The ceiling of the parts of one split: the same one that the receiving decoder cuts to
/// ([`min_lxmf::MAX_GROUP_META_FRAG_PARTS`]).
pub const MAX_GROUP_META_FRAG_PARTS: usize = min_lxmf::MAX_GROUP_META_FRAG_PARTS as usize;

/// `GROUP-SIZE-CEILING-IS-SILENT`: the ceilings of the CARRIED Welcome and Commit must fit into
/// what the segmented carrier is able to take.
///
/// The carrier is the floor: a Resource requires a raised Link, and meta also travels to places
/// where there is no Link. If these two numbers diverged, the builder would assemble a message that
/// the split refuses to cut (`total > MAX_GROUP_META_FRAG_PARTS`), and the oversize would go out as
/// one frame, that is, it would be lost on any RNS interface with a hard MTU of 500.
///
/// One part goes to parity (`SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`), so `MAX_GROUP_META_FRAG_PARTS - 1`
/// remains for data. The overheads of LXMF itself are not included here: this `assert` does not see
/// them, and therefore the margin is checked by a measurement on a real burst
/// (`tests/wire_group_meta_budget.rs::carried_caps_fit_the_segmented_carrier`).
const _: () = assert!(
    min_lxmf::MAX_WELCOME_CARRIED_BYTES + min_lxmf::MAX_COMMIT_CARRIED_BYTES
        <= (GROUP_META_FRAG_CHUNK_BYTES * (MAX_GROUP_META_FRAG_PARTS - 1)) as u64
);

/// How many times to repeat a fragment dropped by the peer's full queue.
///
/// `broadcast` drops a frame on a full queue on purpose (`try_send`,
/// `F12-TX-STALL-UNBOUNDED-AWAIT`),
/// and for a single packet the price of the loss is one packet. For a split the price is different:
/// the receiver stitches by completeness, so the loss of ONE part buries the whole message, and
/// this
/// stream has no repeat. Measurement on `group_5node_scale` before the repeats:
/// `lost=12 parts=23 dropped=12` — half of the split went to nobody.
///
/// A bounded repeat, not a wait: `send().await` is forbidden here by the same
/// `F12-TX-STALL-UNBOUNDED-AWAIT`. The latency ceiling per fragment is
/// `RETRIES × BACKOFF`.
pub(super) const GROUP_META_FRAG_SEND_RETRIES: usize = 8;

/// Pause between repeats of a fragment: during this time the peer's writer task manages to take
/// frames off the queue. Zero (`yield_now`) is not enough: the queue is drained not by the
/// scheduler
/// but by a completed write to the socket.
pub(super) const GROUP_META_FRAG_SEND_BACKOFF: Duration = Duration::from_millis(2);

/// `GROUP-BURST-OVERFLOWS-RADIO-QUEUE`: a pause BETWEEN ADDRESSEES of one burst of additions and of
/// one tick of the S3 repeat. Both places previously sent their packet (Welcome+Commit, for large
/// groups 19–23 fragments) to all addressees in a synchronous loop
/// `for ... { send_opportunistic(...).await }` without a single real pause between iterations:
/// `yield_now` inside the split of one message does not move time, while the transmitter queue
/// (32 frames on BLE) is drained as airtime passes. The result: one node's queue received the
/// fragments of several addressees at the same virtual instant and cut off the tail.
///
/// The value is not a fudge to a number: the same order as [`GROUP_META_FRAG_SEND_BACKOFF`] (the
/// separately measured drain time of one frame), but a multiple larger, because here one must free
/// room not for one repeated frame but for the tail of the next addressee.
pub(super) const GROUP_BURST_FANOUT_PACING: Duration = Duration::from_millis(20);

/// `GROUP-SIZE-CEILING-IS-SILENT`: report a group control message that the builder refused to
/// produce.
///
/// Previously nothing stood here: `encode_payload` cut the field off at the cap and returned a
/// valid
/// empty meta-LXMF, so "the invitation went out" and "the group outgrew the field" looked the same
/// to
/// the sender. Now the outcome has a name (`min_lxmf::GroupMetaTooLarge` with the length and the
/// cap), a log entry, and a counter [`Metrics::group_meta_refused_over_cap`].
pub(crate) fn note_group_meta_refused<E: std::fmt::Display>(
    tx: &Option<EventSink>,
    group_id: &[u8],
    peer: &[u8; ADDRESS_LEN],
    err: E,
) {
    if let Some(sink) = tx.as_ref() {
        sink.note_group_meta_refused_over_cap();
    }
    warn!(
        group = %hex::encode(group_id),
        peer = %hex::encode(peer),
        error = %err,
        "GROUP-SIZE-CEILING-IS-SILENT: group control message outgrew the carrier field — send cancelled, not silently cut"
    );
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: is an already signed `min:` wire fit for opaque
/// splitting?
///
/// The gate is not "this is a meta message" but "the receiver will assemble AND parse it": the
/// assembled wire goes into `dispatch_group_meta_fields` (`node/group_meta_recv/dispatch.rs`), and that takes a message only with
/// empty
/// `content`/`title` and at least one of the fields listed below.
/// Splitting anything else would mean replacing the oversize with a loss:
/// the receiver would assemble the fragments, find no one to hand the join to,
/// and drop it silently, whereas today such a message at least gets through over TCP/BLE.
///
/// The list mirrors the fields that `dispatch_group_meta_fields` reads (`lxmf.*` in its body). A
/// mismatch of the lists fails safe in one direction: a field forgotten here simply will not be
/// split, so the behaviour stays as it is today. The message's own fragment (`group_meta_frag`)
/// does not get in here under any list: none of these fields are present in it.
pub(super) fn is_segmentable_group_meta(m: &min_lxmf::LxmfMessage) -> bool {
    if !m.content.is_empty() || !m.title.is_empty() {
        return false;
    }
    m.kp_request
        || m.kp_response.is_some()
        || m.mls_welcome.is_some()
        || m.mls_commit.is_some()
        || m.group_msg.is_some()
        || m.group_catchup.is_some()
        || m.welcome_relay.is_some()
        || m.mls_left.is_some()
        || m.mls_kicked.is_some()
        || m.qr_invite_token.is_some()
        || m.member_block.is_some()
        || m.group_ack.is_some()
        || m.group_nack.is_some()
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: split an already signed `signed_lxmf` into fragments
/// and send them instead of one oversize frame. Returns the number of parts sent, or `None` if the
/// split is not applicable (not the right class of message, or more parts than
/// [`MAX_GROUP_META_FRAG_PARTS`] would result), in which case the caller sends as before.
///
/// The **byte stream** is cut, not the structure: a chunk is opaque, and each fragment is a
/// self-standing signed `min:` message, so the receiving path (`parse`/`verify`/the dispatcher)
/// does
/// not change at all. The signature of the original message travels inside the chunks and is
/// checked after stitching: [`handle_incoming_group_meta`] runs the assembled wire through the same
/// `parse`+`verify` as the unfragmented one.
///
/// `blob_id` is random bytes, not a counter: the receiver keys the buffer by the pair
/// `(source_hash, blob_id)`, and a coincidence of two splits from one sender would glue different
/// messages into one.
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: reduce a split to ONE held-back message.
///
/// The depth `held_inbound::MAX_HELD_PER_SENDER` = 8 is taken symmetrically to
/// [`MAX_BLOCKED_SENDS_PER_PEER`] and counts **messages**. A split is one message, but it arrives
/// as
/// N packets, and when queued one by one it spends N of the eight slots. Measurement on
/// `group_5node_capstone` (splits of 17–24 parts): **62 `RefusedDepth` refusals against 0 on the
/// base of the same tree**, while a lost part buries the whole message, and this stream has no
/// repeat.
///
/// Therefore the fragment is absorbed by the assembly buffer BEFORE the queue, and what is held
/// back is the stitched result:
/// * `Some(wire)`: hold this (the stitched message, or something that is not a fragment at all);
/// * `None`: the fragment was counted by the buffer, there is nothing to hold back.
///
/// The buffers are apart from those of the verified path (`handle_incoming_group_meta`;
/// TASK-304 VULN-1): this sender is unverified and claims any `source_hash`, and a part it
/// overwrote in a verified split lost that split. A split started before the bundle pull and
/// completed after it is therefore not stitched; the sender's retry carries it.
///
/// ⚠️ The price, named explicitly: `GroupRegistry::frag_bufs` is now also filled by an UNVERIFIED
/// sender. Strangers all together can take half of `MAX_FRAG_PARTS_DECLARED` = 64 × 255 declared
/// parts ≤ `MAX_GROUP_META_FRAG_CHUNK_BYTES`, that is, up to ~4 MB against `MAX_HELD_BYTES`
/// = 1 MB of the hold queue, and 4 splits per sender
/// (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`, constants in `group/session.rs`).
pub(super) fn absorb_frag_before_hold(
    group_registry: &mut crate::group::session::GroupRegistry,
    tx: &Option<EventSink>,
    src: [u8; ADDRESS_LEN],
    wire: Vec<u8>,
    now_ms: i64,
) -> Option<Vec<u8>> {
    let frag = min_lxmf::parse(&wire).ok().and_then(|m| m.group_meta_frag);
    match frag {
        Some(frag) => {
            let refused = group_registry.frag_refused_full();
            let recorded = group_registry.record_unverified_fragment(src, &frag, now_ms);
            note_frag_refused(tx, group_registry, refused);
            recorded
        }
        None => Some(wire),
    }
}

/// TASK-256: count the cuts `record_fragment` refused since `before`.
pub(super) fn note_frag_refused(
    tx: &Option<EventSink>,
    group_registry: &crate::group::session::GroupRegistry,
    before: u64,
) {
    let refused = group_registry.frag_refused_full() - before;
    if refused == 0 {
        return;
    }
    if let Some(sink) = tx {
        sink.note_group_frag_refused_full(refused);
    }
    tracing::warn!("TASK-256: a cut of group meta refused, every reassembly buffer taken");
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: everything needed to push an oversize group
/// meta as a Resource over an ALREADY RAISED Link.
///
/// Three references, not one: `ratchet` answers the question "is there a Link to this addressee"
/// (`established_link_id`, the same link over which the 1-1 delivery `MSGR-DELIVERY` runs), `links`
/// gives the session key, role and RTT, and `resource_links` is the transmitter itself. The
/// structure is assembled at the call site and lives for exactly one expression, so
/// `&RatchetRegistry` never appears next to a `&mut` of the same registry in the neighbouring
/// arguments.
///
/// No Link is raised HERE. This is a deliberate boundary of part 2: raising a Link for the sake of
/// meta is separate work (one would have to keep the LR/LP wait and a queue of deferred pushes, as
/// with the PQ bundle), while the segmentation of part 1 remains the floor, which works without any
/// Link at all.
pub(crate) struct MetaResourcePush<'a> {
    pub ratchet: &'a RatchetRegistry,
    pub links: &'a LinkRegistry,
    pub resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    /// TASK-170 §6: the pairs a send is sealed under, where a new outbound
    /// pair is recorded, and the direct legs that carry it (§3.1).
    pub pairs: &'a mut crate::pair::store::NodePairs,
    /// TASK-602: the address a packet to a contact goes on the air with, and
    /// the record of the paths asked for it.
    pub rendezvous: &'a mut crate::rendezvous::Rendezvous,
    /// TASK-836: `Some` for an owed service message. Its packets are kept
    /// here instead of the pair's `ProofWait`, it is not held for a bundle,
    /// and how many peers took it is counted.
    pub(crate) service: Option<&'a mut super::owed::ServiceSent>,
}

impl<'a> MetaResourcePush<'a> {
    /// TASK-836: this push carries an owed service message; see
    /// [`Self::service`].
    pub(crate) fn for_service(mut self, sent: &'a mut super::owed::ServiceSent) -> Self {
        self.service = Some(sent);
        self
    }

    /// TASK-170 §5 step 5: the Link a push to `dest` takes is upgraded.
    pub(super) fn link_upgraded(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.ratchet
            .established_link_id(dest)
            .and_then(|link_id| self.links.security(&link_id))
            .is_some_and(|security| {
                matches!(security, crate::link::state::LinkSecurity::Upgraded(_))
            })
    }

    pub fn new(
        ratchet: &'a RatchetRegistry,
        links: &'a LinkRegistry,
        resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
        pairs: &'a mut crate::pair::store::NodePairs,
        rendezvous: &'a mut crate::rendezvous::Rendezvous,
    ) -> Self {
        Self {
            ratchet,
            links,
            resource_links,
            pairs,
            rendezvous,
            service: None,
        }
    }
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: send an oversize group meta as a Resource over
/// an already raised Link to the addressee.
/// The model is the PQ bundle's answer (`A3b: PQ-bundle answered via Resource`): the same
/// `start_send_untracked` with collision-retry ≤2 and a new `resource_random`, the same
/// `DataPacket::new_for_link`, the same `set_rtt` BEFORE the sender is created (`PKT-F6b`:
/// otherwise the transfer is set up with the conservative `ASSUMED_RTT`, and retransmissions are
/// counted for the wrong scene).
///
/// The payload is **the same signed wire** that would have gone in one packet: the receiving side
/// of the assembled Resource already exists and does not change by a single byte
/// (`ingest_link_lxmf` → `handle_incoming_group_meta`), because today an ordinary LXMF Resource
/// arrives by this same path. The envelope `min_crypto::pair_envelope::seal` is not needed here and
/// would be harmful: the Link already encrypts each part (`seal_link`), and a second layer would
/// make the stitched result unparseable for the receiver.
///
/// Why this does not replace the split: a Resource is point-to-point over a raised Link, while meta
/// must also travel to places where there is no Link (including forwarding through a group member).
/// So `false` here is not an error but the normal answer "there is no Link", after which the caller
/// splits by part 1.
///
/// The frame budget holds by construction, not by a check: the parts of the Resource are cut by
/// `min_resource::consts::SDU` = [`min_packet::mtu::LINK_MDU`], and a LINK packet with such a
/// payload
/// is exactly [`min_packet::mtu::ORIGINATOR_WIRE_MAX`]. The test
/// `tests/group_meta_resource_push.rs`
/// pins this claim: it measures every generated frame, and does not repeat the arithmetic.
///
/// TASK-170 §7.1: the same push carries an offline envelope with a pair seed
/// (`what` names the payload in the log); the receiver opens it on the same
/// delivery-lane branch as any Resource on a Link.
pub(super) async fn push_group_meta_via_resource<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
    watch: Option<[u8; crate::resource_session::WATCH_TOKEN_LEN]>,
) -> bool {
    let Some(link_id) = push.ratchet.established_link_id(&dest_hash) else {
        return false;
    };
    push_resource_watched(
        transport,
        push,
        link_id,
        dest_hash,
        signed_lxmf,
        what,
        watch,
    )
    .await
}

/// The Resource push of [`push_group_meta_via_resource`] on `link_id`, any
/// Link to `dest_hash` this node holds. `false`: the Link is gone, or the
/// transfer did not start.
pub(super) async fn push_resource_on_link<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
) -> bool {
    push_resource_watched(transport, push, link_id, dest_hash, signed_lxmf, what, None).await
}

/// [`push_resource_on_link`], and with `watch` the receiver's proof comes
/// back under that token (`GROUP-META-RESOURCE-UNTRACKED`).
pub(super) async fn push_resource_watched<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
    watch: Option<[u8; crate::resource_session::WATCH_TOKEN_LEN]>,
) -> bool {
    // The key and the role come from one lookup, as on the `PKT-F12-mtu-policy` path: the AAD of
    // the outer layer is directional (anti-reflection), and a guessed role would mean the peer
    // opens none of the parts.
    let Some((link_key, link_role)) = push
        .links
        .derived_key(&link_id)
        .zip(push.links.get(&link_id).map(|s| s.role))
    else {
        return false;
    };
    let rctx = push.resource_links.entry(link_id).or_insert_with(|| {
        ResourceLinkContext::new(link_key, link_id, link_role, push.links.mtu(&link_id))
    });
    rctx.set_rtt(push.links.rtt(&link_id));
    // Collision-retry ≤2 with a new `resource_random`: the same invariant as for the other
    // `start_send` sites (advisor R4a).
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..3 {
        let started = match watch {
            Some(token) => rctx.start_send_watched(signed_lxmf, &random4(), &random4(), token),
            None => rctx.start_send_untracked(signed_lxmf, &random4(), &random4()),
        };
        match started {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            // RES-OUTGOING-NOT-SERIALIZED measurement: the Link is busy, the meta has been queued
            // at rctx
            // and starts on its own at the next tick. Returning `false` here would launch ANOTHER,
            // segmented, send of the same meta (a duplicate), so the Resource path counts as
            // successful.
            Ok(None) => return true,
            Err(e) if attempt < 2 => warn!(
                error = %e, attempt,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send collision, retry"
            ),
            Err(e) => warn!(
                error = %e,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send failed"
            ),
        }
    }
    // The transfer could not be set up: we silently return `false`, and the meta goes out by
    // splitting. That is exactly the outcome for which the split remains the floor.
    let Some((ctx, payload)) = adv else {
        return false;
    };
    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        dest_hash = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        bytes = signed_lxmf.len(),
        what,
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta went out as a Resource over the \
            raised Link"
    );
    true
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_group_meta_segmented<T: Transport>(
    transport: &T,
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    // TASK-602: the address the fragments go on the air with: the pair's
    // rendezvous address, or `dest_hash` for a pair without one.
    wire_dest: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    now_ms: i64,
    // TASK-170 §4: the confirmed pair the whole message was sealed under;
    // each fragment is sealed under it too.
    pair_seed: &[u8; min_crypto::pair_envelope::PAIR_SEED_LEN],
) -> Option<CutSent> {
    // The same `parse_carried` as on the receiving side: our own wire with a Welcome beyond the
    // single-packet cap would otherwise be read here as "not a group meta", and the oversize would
    // go out in one frame instead of being split.
    let parsed = min_lxmf::parse_carried(signed_lxmf).ok()?;
    if !is_segmentable_group_meta(&parsed) {
        return None;
    }
    let data_chunks: Vec<&[u8]> = signed_lxmf.chunks(GROUP_META_FRAG_CHUNK_BYTES).collect();
    let n_data = data_chunks.len();
    // `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: one redundant part is the XOR of all the data parts,
    // padded with zeros to the full width. It costs 1/n of the airtime and saves the split from ANY
    // single lost part, whereas the loss of one part today buries the whole message (see the warn
    // below). With one part, parity degenerates into its duplicate, so we do not send it: a cost of
    // ×2 with zero benefit against the loss of the only part.
    let parity = (n_data >= 2).then(|| {
        let mut acc = vec![0u8; GROUP_META_FRAG_CHUNK_BYTES];
        for chunk in &data_chunks {
            for (o, b) in acc.iter_mut().zip(chunk.iter()) {
                *o ^= *b;
            }
        }
        acc
    });
    let total = n_data + usize::from(parity.is_some());
    if total == 0 || total > MAX_GROUP_META_FRAG_PARTS {
        // An explicit refusal, not a silent truncation: the ceiling of parts holds a burst at both
        // carried caps (the const assert above), and a message larger than that means that
        // somewhere
        // above the cap was removed, not that the split was unlucky.
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = signed_lxmf.len(),
            parts = total,
            cap = MAX_GROUP_META_FRAG_PARTS,
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta does not split — more parts \
                than the slicing ceiling"
        );
        return None;
    }
    let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut blob_id);
    }
    let timestamp = now_ms as f64 / 1000.0;
    let mut lost = 0usize;
    let mut retries = 0usize;
    let mut packets = Vec::with_capacity(total);
    let dropped_before = transport.dropped_frames();
    let to_send = data_chunks
        .iter()
        .copied()
        .chain(parity.as_deref())
        .enumerate();
    for (index, chunk) in to_send {
        let frag = min_lxmf::build_group_meta_frag(
            me,
            dest_hash,
            timestamp,
            &blob_id,
            index as u16,
            total as u16,
            chunk,
        );
        let envelope = min_crypto::pair_envelope::seal(
            recipient_pub,
            pair_seed,
            min_lxmf::opportunistic_body(&frag),
        );
        let wire = DataPacket::new(wire_dest, envelope, min_packet::CONTEXT_NONE).to_bytes();
        packets.extend(min_packet::compute_packet_hash(&wire));
        // The distinguisher of the split itself: if even one fragment went beyond the budget, the
        // cure did not take place, and one must not stay silent about it: from the outside it would
        // look exactly like a cured defect.
        if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
            tracing::error!(
                dest_hash = %hex::encode(dest_hash),
                len = e.len,
                budget = e.max,
                index,
                total,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: the FRAGMENT itself is over budget — \
                    recompute GROUP_META_FRAG_CHUNK_BYTES"
            );
        }
        // The distinguisher "queue full" versus "no peers": for the first a repeat makes sense, for
        // the second it only burns the latency ceiling. The two are told apart by the drop counter,
        // which grows only when a frame has been discarded by the queue.
        let before = transport.dropped_frames();
        let mut sent = transport.broadcast(wire.clone()).await;
        let mut attempt = 0usize;
        while sent == 0
            && transport.dropped_frames() > before
            && attempt < GROUP_META_FRAG_SEND_RETRIES
        {
            attempt += 1;
            tokio::time::sleep(GROUP_META_FRAG_SEND_BACKOFF).await;
            sent = transport.broadcast(wire.clone()).await;
        }
        if sent == 0 {
            lost += 1;
        }
        retries += attempt;
        // The point of handing control over between parts: without it the `try_send` loop gives the
        // peer's writer not a single chance to get onto the processor, and the queue fills to the
        // ceiling within one tick.
        tokio::task::yield_now().await;
    }
    // `QUEUE-2`, but with a different price: for a non-integer send ONE hint was lost, whereas for
    // a
    // split the loss of ANY fragment buries the WHOLE message: the receiver holds the other parts,
    // and the stitching never happens. Hence here it is not a debug but a warn, and the number that
    // is counted is precisely the number of fragments that reached nobody.
    if lost > 0 {
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            lost,
            parts = total,
            dropped = transport.dropped_frames().saturating_sub(dropped_before),
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: some fragments went to no one — the \
                slicing will NOT assemble, message lost"
        );
    }
    tracing::debug!(
        dest_hash = %hex::encode(dest_hash),
        len = signed_lxmf.len(),
        parts = total,
        lost,
        retries,
        chunk = GROUP_META_FRAG_CHUNK_BYTES,
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta sliced"
    );
    Some(CutSent {
        packets,
        need: n_data,
    })
}

/// What [`send_group_meta_segmented`] sent: its parts, and how many proofs
/// prove the message — `n_data` with parity, since a part rebuilt from it
/// sends none; every part without.
pub(super) struct CutSent {
    pub(super) packets: Vec<[u8; min_identity::TRUNCATED_HASH_LEN]>,
    pub(super) need: usize,
}
