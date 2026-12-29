// SPDX-License-Identifier: Apache-2.0
//! Propagation: offline targets, deposits to a propagation node and the sync exchange.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// The prerequisites of the offline leg at the level of the ADDRESSEE (unlike
/// [`OfflineBody`], which is about a concrete message): where to upload and what to seal with.
/// It is assembled in one place, because there are two callers: the expiry of
/// `SECURE_SEND_ESTABLISH_TTL` for a peer with whom there was no session, and the delivery
/// tick for a peer with whom there is a session (`PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`).
/// Had the two diverged, two copies would give "the offline leg works only from one side",
/// and the difference would hide in the order of the lookup's fallbacks.
#[derive(Debug)]
pub(super) struct OfflineTarget {
    pub(super) node_hash: [u8; ADDRESS_LEN],
    /// PREKEY-ROTATION S2: the recipient's signed prekey as bound from part B
    /// ver=3 — both halves the envelope is sealed to.
    pub(super) recipient_prekey: min_ratchet::pq_bundle::SignedPrekey,
    /// `PKT-F10d` **G6**: the stamp cost, DECLARED by the node in its card.
    /// `None`: the node said nothing about itself (a card without PN fields), in which case
    /// we pay by the config, as before G6.
    /// Previously there was no number at all: the client always took `config.stamp_cost`,
    /// and a node that raised its price silently rejected everyone who had not edited
    /// their config by hand.
    pub(super) node_stamp_cost: Option<u32>,
}

/// Why the offline leg did not assemble.
///
/// Before `BUNDLE-B-LAZY-PULL` all causes collapsed into one `None`, and from outside they
/// looked the same: the message stayed in the queue, and the log had a `debug!` without a
/// cause. The breakdown was needed because the lazy pull of part B added a NEW cause
/// ([`Self::NoPrekey`]), and it must not be confused with "the node is not configured":
/// the first is a deliberate price of the slice, the second is the config. An unsplit
/// counter answers neither question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfflineDecline {
    /// The propagation node is not configured, or it coincided with the addressee.
    NoNode,
    /// The node is configured, but there is no path to it at the moment.
    NodeUnreachable,
    /// `PKT-F10d` G6: the node declared in its card that it does not store mail.
    NodeDeclines,
    /// Not even the X25519 key of the addressee is known.
    RecipientUnknown,
    /// **The cost of `BUNDLE-B-LAZY-PULL`, named explicitly.** The identity of the
    /// addressee is verified, but there is no offline prekey: we did not request part B
    /// from him (we did not intend to write) or did not manage to before he left.
    /// There is nothing to seal with. A cached prekey too old to be opened
    /// counts here too (TASK-280).
    ///
    /// The message is NOT lost: the row stays in the long-term queue and will go out by
    /// the direct path when the addressee returns (`MSGR-DELIVERY`). What is deferred is
    /// the delivery, not a letter thrown away.
    NoPrekey,
    /// TASK-617: the pair shares no meeting secret, so it has no mailbox on
    /// the storage node. An envelope under the permanent address would name
    /// the addressee to the node, and an addressee that hides never asks for
    /// it; the row waits for the direct path instead.
    NoMailbox,
}

impl OfflineDecline {
    /// A short reason for the log: a stable string by which the refusal can be grepped
    /// without parsing the structure.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::NoNode => "propagation node not configured",
            Self::NodeUnreachable => "no path to the propagation node",
            Self::NodeDeclines => "node announced propagation as disabled",
            Self::RecipientUnknown => "no keys known for the addressee",
            Self::NoPrekey => {
                "no fresh offline prekey for the addressee (part B not fetched or stale)"
            }
            Self::NoMailbox => "no meeting secret with the addressee, so no mailbox to file under",
        }
    }
}

/// Assemble the prerequisites (a mirror of the `drive_pending_path` lookup): `node_pub` from
/// `path_table`, the addressee is known from `path_table` OR `known_destinations`, the prekey
/// from `known_dest_prekey` (PREKEY-ROTATION S2: both halves of the signed prekey from part B
/// ver=3). `Err` = there is nothing to seal with or nowhere to upload: the caller must leave
/// the message on the direct path rather than lose it.
pub(super) fn offline_target(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    propagation_cfg: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
    now_secs: u64,
    // TASK-617: `Rendezvous::mailbox_to(dest)` is `Some`.
    has_mailbox: bool,
) -> Result<OfflineTarget, OfflineDecline> {
    let out = offline_target_inner(
        dest,
        path_table,
        store,
        propagation_cfg,
        now_secs,
        has_mailbox,
    );
    // `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: we count HERE, not at the callers. The
    // reason is exactly the same as why the selection of prerequisites itself lives in one
    // function (see the doc above): there are two callers, and a count distributed between
    // them is forgotten at the third. So "every refusal is counted" is a property of the
    // construction, not of a convention.
    if let Err(why) = &out {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_offline_decline(*why);
        }
    }
    out
}

pub(super) fn offline_target_inner(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    propagation_cfg: &crate::config::PropagationConfig,
    now_secs: u64,
    has_mailbox: bool,
) -> Result<OfflineTarget, OfflineDecline> {
    let (node_hash, node_stamp_cost) = propagation_node(dest, path_table, propagation_cfg)?;
    // PREKEY-ROTATION S2: the envelope no longer takes the identity X25519 key,
    // but a recipient we know nothing about stays its own decline, ahead of
    // "no prekey".
    path_table
        .get(&dest)
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            // `OFFLINE-TARGET-SCANS-ALL-KNOWN-DESTS`: a point query instead of loading the WHOLE
            // table into memory for the sake of one card, the same `known_dest_get` with which
            // the neighbouring `authorize_sync_dest` of this same frame looks it up. The row
            // holds `identity_pub` (up to 2016 B) and the prekey (1568 B), and there is no
            // reason to pay for them in full each time for every offline message.
            store
                .known_dest_get(dest)
                .inspect_err(|e| warn!(error = %e, "offline seal: known_dest unreadable"))
                .ok()
                .flatten()
                .and_then(|kd| {
                    min_identity::PublicIdentity::from_stored_bytes(&kd.identity_pub).ok()
                })
        })
        .ok_or(OfflineDecline::RecipientUnknown)?;
    let recipient_prekey = store
        .known_dest_prekey(dest)
        .inspect_err(|e| warn!(error = %e, "offline seal: prekey unreadable"))
        .ok()
        .flatten()
        // TASK-280: the recipient opens envelopes only until `valid_until +
        // GRACE`. A prekey past the pair path's own measure would seal a letter
        // the node stores and the recipient never opens; it counts as missing,
        // and the send catches part B up (`plan_prekey_top_up`).
        .filter(|p| min_ratchet::pair_secret::prekey_fits_pair(p.valid_until, now_secs))
        .and_then(|p| {
            Some(min_ratchet::pq_bundle::SignedPrekey {
                valid_until: p.valid_until,
                x25519_pub: p.x25519_pub,
                mlkem_ek: p.mlkem_ek.as_slice().try_into().ok()?,
            })
        })
        .ok_or(OfflineDecline::NoPrekey)?;
    if !has_mailbox {
        return Err(OfflineDecline::NoMailbox);
    }
    Ok(OfflineTarget {
        node_hash,
        recipient_prekey,
        node_stamp_cost,
    })
}

/// The storage node mail to `dest` is uploaded to, and the stamp cost it
/// announced (`None` when its announce says nothing of it).
pub(super) fn propagation_node(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    propagation_cfg: &crate::config::PropagationConfig,
) -> Result<([u8; ADDRESS_LEN], Option<u32>), OfflineDecline> {
    // A node that coincides with the addressee is not a node: the message would go to itself.
    let node_hash = propagation_cfg
        .node_dest()
        .filter(|h| *h != dest)
        .ok_or(OfflineDecline::NoNode)?;
    let node_entry = path_table
        .get(&node_hash)
        .ok_or(OfflineDecline::NodeUnreachable)?;
    // `PKT-F10d` G6: the node could have declared that it does not store mail. Uploading to
    // such a node wastes both air and seconds of PoW on a certain refusal.
    let node_pn = crate::pn_announce::decode(&node_entry.app_data);
    if let Some(pn) = &node_pn {
        if !pn.enabled {
            return Err(OfflineDecline::NodeDeclines);
        }
    }
    Ok((node_hash, node_pn.map(|pn| pn.stamp_cost)))
}

/// What the offline leg needs from the message, **regardless of where it came from**: from
/// the RAM queue `pending_secure_send` (a peer with whom there was no session) or from a row
/// of the long-term queue (a peer with whom there is a session, but who has left:
/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`). A borrowing view, not a copy: the body can be
/// close to a megabyte, and `try_pq_offline_propagation` only reads it.
pub(super) struct OfflineBody<'a> {
    pub(super) send_id: &'a str,
    pub(super) outbox_id: i64,
    /// The wire timestamp fixed for the message: see `build_with_attachments` below; it is
    /// precisely this that makes the offline copy byte-identical to the direct one.
    pub(super) wire_ts: f64,
    pub(super) content: &'a [u8],
    pub(super) ttl_secs: Option<u32>,
    pub(super) reply_quote: Option<&'a str>,
    pub(super) reply_to: Option<min_lxmf::ReplyTarget>,
    pub(super) attach: &'a OutAttach,
}

impl PendingSecureSend {
    pub(super) fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            reply_to: self.reply_to,
            attach: &self.attach,
        }
    }
}

impl QueuedMessage {
    pub(super) fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            reply_to: self.reply_to,
            attach: &self.attach,
        }
    }
}

/// The offline upload of the outbox row `outbox_id` is under way, in any of its states.
/// Both paths that hand a row to the node ask this before they seal: the outbox tick
/// (`delivery_tick`) and the establish timeout of the secure queue (`ticks.rs`).
///
/// `TASK-341`: only the tick asked it, and the timeout, which still held the message
/// in memory, uploaded the row a second time right after the tick had
/// (`offline_upload_once_sim`: 2 envelopes stored per row, text and file alike; the
/// TASK-342 survey put the second one at ~19 KB of air and a slot in the node's quota).
pub(super) fn offline_upload_in_flight(state: &NodeLoopState, outbox_id: i64) -> bool {
    // `PKT-F20`: "a transfer is already going" is TWO states, not one.
    // `pending_uploads` covers only the wait for a `LinkProof` (the Link has not come
    // up yet). As soon as the Link is up and the Resource has set off, the row stays
    // `in_flight`, but the old gate no longer sees it, and the repeat starts a
    // SECOND transfer of the same body on top of the first, without cancelling it.
    //
    // Measurement (`long_body`, 128 KB, single send, 5 seeds): with a transfer of
    // ~87 s and a queue tick of 10 s, the counter of started Resources showed
    // **9 starts per message** for one repeat of the announcement, i.e. the body
    // went out again nine times.
    // `PKT-F21`: the predicate is "a transfer exists", not "it is moving". The second
    // wording was a compensation for a defect in the direct-repeat branch (a
    // 200 KB frame went out as one Link packet and tore the connection), and it cost
    // an extra full copy of the body for EVERY message: the window between ADV and
    // the first REQ is always non-zero, and a tick that fell into it started a
    // second transfer.
    let resource_in_flight = state
        .resources
        .resource_links
        .values()
        .any(|rctx| rctx.has_outgoing_for_outbox(outbox_id));
    // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: the upload has THREE states, and the gate
    // knew two. The third begins where the Resource ends: on the proof the binding
    // goes out of `resource_links` (`resource_session.rs:365,764`), while the node's
    // application verdict arrives in a separate packet, arbitrarily later. In this
    // window the row is still `in_flight` (only the verdict moves it to
    // `stored_on_node`), is already overdue, and is covered by nothing: the next
    // tick re-sent the same envelope again.
    //
    // `tracked_uploads` has no lifetime of its own, but there is no leak either:
    // `forget_link_satellites` removes the record when the Link dies, so "the verdict
    // will never come" automatically opens the gate again.
    let awaiting_upload_verdict = state
        .resources
        .tracked_uploads
        .values()
        .any(|u| u.outbox_id == outbox_id);
    // `LINK-PQ-ALL-LEGS`: the first of the three states has moved from `pending_links`
    // into `client_legs` together with the wait itself: the upload now waits for an
    // upgrade, not a `LinkProof`. The question of the gate is the same.
    //
    // TASK-279 added a state before all three: the envelope is sealed and its stamp is
    // being worked off the loop.
    resource_in_flight
        || state.client_legs.is_uploading(outbox_id)
        || awaiting_upload_verdict
        || state.propagation.stamps.uploading(outbox_id)
}

/// PQ-BODY-1 **P3-C.2**: the secure-MLS establish timed out (the recipient is offline), but
/// its static ML-KEM prekey is known (announce v2 → persisted P3-C.1) and a propagation node
/// is configured. Instead of a classic-opportunistic leak (the red line) or a bare `Failed`,
/// we seal the 1-1 body into a **post-quantum** offline envelope (ver=3, hybrid
/// X25519∧ML-KEM to the static prekey; the node CANNOT read it) and upload it to the node
/// through Link+Resource (the same upload transport as P2-A.1). Fail-closed is kept: PQ-seal,
/// there is no classic leg any more (`PKT-F18`). Returns `true` if the envelope was uploaded
/// (outbox alive + `Sending`); `false`: assembly failed (the caller → an honest `Failed` +
/// `mark_dead`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_pq_offline_propagation<T: Transport>(
    item: OfflineBody<'_>,
    recipient: [u8; ADDRESS_LEN],
    node_dest: [u8; ADDRESS_LEN],
    recipient_prekey: &min_ratchet::pq_bundle::SignedPrekey,
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    // `&mut`, not `&`: `Store` is not `Sync`, and a shared reference to it is not `Send`.
    // This is NOT `state.store`: in `delivery_tick` the real store is taken out of the loop
    // state (`std::mem::take`), and the node must be judged by it.
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    propagation_cfg: &crate::config::PropagationConfig,
    // `PKT-F10d` G6: the price declared by the node ITSELF (`OfflineTarget::node_stamp_cost`).
    // `None`: the node said nothing about itself ⇒ we pay by the config.
    node_stamp_cost: Option<u32>,
) -> bool {
    if offline_upload_in_flight(state, item.outbox_id) {
        debug!(
            outbox_id = item.outbox_id,
            "TASK-341: the upload of this row is already under way"
        );
        return true;
    }
    // The full 1-1 wire (ttl/reply/attachments) is byte-symmetric with the secure single
    // packet (`handle_send_secure` builds it with the same builder). The sender's signature
    // is inside the body (sender-auth is not the job of the offline seal layer).
    //
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the timestamp is taken FIXED per message, not a
    // fresh one. Here stood `clock.unix_secs_f64()`, and because of it the offline copy differed
    // from the direct one in every byte of the signature: a different `msg_hash` ⇒ the
    // recipient's dedup does not recognise it, and in the chat it lands at the time of sealing
    // rather than the time of sending. While the offline leg served only unknown peers, there
    // was nothing to diverge with; now both copies of one message may arrive, and the
    // byte-identity IS what "show it once" rests on.
    let lxmf_wire = min_lxmf::build_with_attach(
        me,
        recipient,
        item.wire_ts,
        item.content,
        item.ttl_secs,
        item.reply_quote,
        item.reply_to,
        item.attach.wire(),
    );
    upload_offline_wire(
        OfflineWire {
            send_id: item.send_id,
            outbox_id: item.outbox_id,
            lxmf_wire: &lxmf_wire,
            keep_payload: false,
        },
        recipient,
        node_dest,
        recipient_prekey,
        clock,
        my_lxmf_dest,
        store,
        transport,
        events_tx,
        state,
        propagation_cfg,
        node_stamp_cost,
    )
    .await
}

/// A signed LXMF wire of an outbox row, ready for the offline leg.
pub(super) struct OfflineWire<'a> {
    pub(super) send_id: &'a str,
    pub(super) outbox_id: i64,
    pub(super) lxmf_wire: &'a [u8],
    /// TASK-417: the row's payload stays the signed wire instead of becoming
    /// the envelope: a `SignedLxmf` row is replayed from it under the pair.
    pub(super) keep_payload: bool,
}

/// Seal `item` in the PQ offline envelope to the recipient's prekey and
/// upload it to `node_dest`: the half of [`try_pq_offline_propagation`]
/// after the wire is built, shared with the signed rows that carry their
/// own wire (TASK-417, a delete request).
#[allow(clippy::too_many_arguments)]
pub(super) async fn upload_offline_wire<T: Transport>(
    item: OfflineWire<'_>,
    recipient: [u8; ADDRESS_LEN],
    node_dest: [u8; ADDRESS_LEN],
    recipient_prekey: &min_ratchet::pq_bundle::SignedPrekey,
    clock: Clock,
    my_lxmf_dest: &Destination,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    propagation_cfg: &crate::config::PropagationConfig,
    node_stamp_cost: Option<u32>,
) -> bool {
    let lxmf_wire = item.lxmf_wire;

    // PQ offline envelope: hybrid X25519∧ML-KEM to the recipient's static prekey.
    // The node sees only dest_hash (routing), the token is opaque.
    //
    // `PKT-F10b`: what we pay for the right to upload, work or a name.
    // `stamp` (default): an envelope `ver=4` + PoW, we are anonymous to the node;
    // `identify`: `ver=3` for free, but the node learns our key (`LINKIDENTIFY` goes over the
    // established Link, the LP branch).
    //
    // PREKEY-ROTATION S2: both halves come from the signed prekey bound from
    // part B ver=3; the identity X25519 key is not part of the envelope.
    let recipient_x25519_pub = &recipient_prekey.x25519_pub;
    let recipient_mlkem_ek = &recipient_prekey.mlkem_ek;
    let stamped_upload = propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp;
    // TASK-594: a contact that shares a meeting secret gets its mail filed
    // under the pair's mailbox address of today, so the node does not learn
    // whose mail it holds. TASK-617/802: without a secret nothing is filed
    // (`OfflineDecline::NoMailbox`, checked by the caller's target); the
    // guard here keeps the permanent address off the node if a caller did
    // not check.
    let sealed = match state.rendezvous.mailbox_to(&recipient) {
        Some(mailbox) => min_ratchet::offline_envelope::seal_mailbox_envelope(
            &mailbox,
            recipient_x25519_pub,
            recipient_mlkem_ek,
            lxmf_wire,
            stamped_upload,
        ),
        None => {
            debug!(
                send_id = %item.send_id,
                peer = %hex::encode(recipient),
                "TASK-617: no mailbox with the addressee — nothing filed on the storage node"
            );
            return false;
        }
    };
    let envelope = match sealed {
        Ok(e) => e,
        Err(e) => {
            warn!(send_id = %item.send_id, error = %e,
                "P3-C.2: seal_offline_envelope failed — honest Failed");
            return false;
        }
    };
    let upload = StampedUpload {
        envelope,
        send_id: item.send_id.to_string(),
        outbox_id: item.outbox_id,
        recipient,
        node_dest,
        keep_payload: item.keep_payload,
        stamped: stamped_upload,
    };
    if !stamped_upload {
        return upload_envelope(
            upload,
            clock,
            my_lxmf_dest,
            store,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    // G6: the PRICE is set by the NODE, not by our config. The config remains the fallback
    // for nodes whose card carries no PN fields (an old node or another implementation).
    let cost = node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost);
    // `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: the price is declared by a FOREIGN node
    // (`pn_announce::decode` takes the `u32` as it is), and until this check nothing bounded
    // it. Above 256 a stamp does not exist at all (`stamp::stamp_valid` is unconditionally
    // false), and `generate_envelope_stamp` is a `loop` without an iteration limit: a pool
    // thread would burn the core forever. The `spawn_blocking` cannot be cancelled, so the
    // ENTRY is cured, not the call: above the ceiling we simply do not upload, and the row
    // stays queued.
    if cost > crate::config::MAX_ACCEPTED_STAMP_COST {
        warn!(
            send_id = %item.send_id,
            announced = cost,
            max = crate::config::MAX_ACCEPTED_STAMP_COST,
            "PKT-F10d G6: node asks a price above the ceiling — upload not made"
        );
        return false;
    }
    if node_stamp_cost.is_some_and(|c| c != propagation_cfg.stamp_cost) {
        info!(
            announced = cost,
            configured = propagation_cfg.stamp_cost,
            "PKT-F10d G6: paying the price the node announced, not our own"
        );
    }
    // TASK-279: the PoW takes seconds, and it is worked off the loop; the stamp arm of
    // `node_loop` finishes the upload ([`upload_envelope`]). The envelope is already
    // assembled, so the work is computed over its final bytes and the tail is appended
    // to them. `true` here means "the upload is under way", the same as a raised leg;
    // a row whose stamp is being worked returned above.
    let material = crate::stamp::envelope_stamp_material(&upload.envelope);
    state
        .propagation
        .stamps
        .spawn(vec![material], cost, FollowUp::Upload(upload));
    true
}

/// TASK-279: an offline upload sealed and waiting for its stamp, or, unstamped,
/// going at once.
pub(super) struct StampedUpload {
    pub(super) envelope: Vec<u8>,
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    recipient: [u8; ADDRESS_LEN],
    node_dest: [u8; ADDRESS_LEN],
    /// See [`OfflineWire::keep_payload`].
    keep_payload: bool,
    /// TASK-617: the envelope pays with a stamp, so it needs no name.
    stamped: bool,
}

/// The upload leg of P3-C.2 once the envelope is final (stamped when the node
/// charges). `true`: the leg to the node is raised.
pub(super) async fn upload_envelope<T: Transport>(
    upload: StampedUpload,
    clock: Clock,
    my_lxmf_dest: &Destination,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let StampedUpload {
        envelope,
        send_id,
        outbox_id,
        recipient,
        node_dest,
        keep_payload,
        stamped,
    } = upload;
    if envelope.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(send_id = %send_id, len = envelope.len(),
            "P3-C.2: PQ envelope exceeds Resource MAX_EFFICIENT_SIZE — honest Failed");
        return false;
    }

    // Upload leg (a mirror of P2-A.1): the outbox payload = the live PQ envelope, promote
    // in_flight, a direct Link to node_dest; the `client_legs` leg sends the Resource ADV after
    // the upgrade. TTL RESOURCE_LINK_TTL: no LP → an honest Failed (GC tick), NOT a
    // classic-opportunistic leak.
    // TASK-836, CB-9: an owed service message has no outbox row and no
    // bubble: nothing to promote, no receipt.
    let owed = super::owed::row_of_upload(outbox_id).is_some();
    if keep_payload {
        // The leg holds the envelope itself; the row keeps its wire.
    } else if let Err(e) = store.outbox_update_payload(
        outbox_id,
        &envelope,
        min_store::outbox::PayloadKind::PropagationEnvelope,
    ) {
        warn!(error = %e, outbox_id,
            "P3-C.2: outbox_update_payload failed");
    }
    if owed {
        // No outbox row to move.
    } else if let Err(e) = store.outbox_promote_to_in_flight(outbox_id) {
        warn!(error = %e, outbox_id,
            "P3-C.2: outbox_promote_to_in_flight failed");
    }

    // `LINK-PQ-ALL-LEGS` (2026-09-19):
    // the upload is a leg with the content AND the metadata (the recipient's address,
    // the stamp, the uploader's name), and it no longer relies on a classic Link.
    // Fail-closed: the envelope waits for the upgrade and does not go out at all if
    // the upgrade did not happen.
    //
    // `identify_on_up` went with the LR: the node now takes the uploader's name from M3, not
    // from `LINKIDENTIFY`. The stamp does not touch this: it pays for storage, not for the
    // name (`PKT-F10b`), and `stamped_upload` above decides the very same question it decided
    // before.
    //
    // `PROP-NODE-KEY-TOFU`: the node's key is read BEFORE anything is sent, and a node whose
    // address does not match its ML-DSA key is refused here (`ResponderAddrMismatch`), while
    // an unknown one gets `PeerUnknown`. `hops_to` here is by the same storage: the RAM table
    // of `delivery_tick` is live, and the row on disk is in the `store` we were handed.
    let facts = pq_upgrade::responder_facts(
        &node_dest,
        crate::link::pq::PqLeg::Client,
        &state.paths.path_table,
        store,
    );
    // TASK-617: a paid envelope goes under a throwaway identity, so the node
    // does not learn who wrote. Nothing the node answers turns it into a
    // named one: only this node's own `upload_auth = identify` names it.
    let leg = crate::client_channel::ClientLeg::Upload {
        envelope,
        send_id: send_id.clone(),
        outbox_id,
        unnamed: stamped,
    };
    match client_channel::open(
        node_dest,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            info!(
                %send_id,
                dest = %hex::encode(recipient),
                node = %hex::encode(node_dest),
                link_id = %hex::encode(link_id),
                "P3-C.2: secure timeout → PQ offline envelope → propagation upload (PQ Link)"
            );
            if !owed {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Sending,
                    },
                );
            }
            true
        }
        // The queue row stays `in_flight` and comes back on the next tick: a refusal of the leg
        // buries the attempt, not the message (`PKT-F9`).
        Err(reason) => {
            info!(
                %send_id,
                node = %hex::encode(node_dest),
                ?reason,
                "P3-C.2: PQ channel to the node not raised — envelope not sent"
            );
            false
        }
    }
}

/// Pathfinder resume: the path has been resolved (an Announce for the needed destination was
/// received), so the channel post goes through the funnel (TASK-170 §7.1).
#[allow(clippy::too_many_arguments)]
pub(super) async fn resume_pending_send<T: Transport>(
    clock: Clock,
    waiter: PathWaiter,
    attempt: u32,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    info!(
        send_id = %waiter.send_id,
        dest = %hex::encode(dest_hash),
        attempts = attempt + 1,
        "pathfinder resolved — resuming a channel post"
    );
    send_signed_row(
        waiter.send_id,
        waiter.outbox_id,
        dest_hash,
        recipient_pub,
        waiter.post,
        me,
        transport,
        events_tx,
        clock.unix_ms_i64(),
        state,
    )
    .await;
}

/// `PROP-DELIVERY-FANOUT-UNCAPPED`: the `transient_id`s of the envelopes that the node is
/// holding right now, in BOTH phases: a Link waiting for the upgrade (`ClientLeg::Deliver`,
/// §16.4) and the Resource started on it.
///
/// Both, not the first: the stored row is removed only by the recipient's proof, so an envelope
/// already moving as a Resource is still in the queue, and by the first phase alone it would
/// look not yet started.
pub(super) fn delivery_in_flight_transient_ids(
    client_legs: &crate::client_channel::ClientLegs,
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> std::collections::HashSet<Vec<u8>> {
    client_legs
        .delivering()
        .map(<[u8]>::to_vec)
        .chain(
            resource_links
                .values()
                .flat_map(|r| r.delivery_in_flight_ids().map(|t| t.to_vec())),
        )
        .collect()
}

/// Deliver the queued propagation messages to the recipient `dest_hash` (called on its
/// Announce, if this node is a propagation node).
///
/// **PQ-BODY-1 P2-A.2 (Link+Resource):** previously the envelope went out as one `DataPacket`
/// broadcast, with an optimistic `propagation_delete` straight away. This (1) did not work for
/// the PQ ver=3 envelope (the ML-KEM CT of 1568 B exceeds the single-packet MDU), and (2) lost
/// the message on the loss of one packet (delete before confirmation). Now for each envelope
/// we initiate a **direct Link** to the recipient (it is online: it sent an Announce); with
/// `LINK-PQ-DELIVERY-LEGS` (§16.4) the Link is upgraded before anything is carried, and the
/// envelope goes as a **Resource** on `Upgraded` (`client_channel`), while the stored record
/// is deleted **only on the recipient's Resource proof** (delete-on-proof). The node CANNOT
/// read the envelope (opaque `0xC0`). Dedup: we skip `transient_id`s already in flight
/// (awaiting the upgrade or `resource_links`-delivery), so that a repeat Announce does not
/// spawn duplicate Links.
///
/// `PROP-DELIVERY-FANOUT-UNCAPPED`: not the whole queue is started at once, but as many as
/// `propagation.max_concurrent_deliveries` allows. It returns **whether a held-back remainder
/// exists**: the caller keeps `delivery_backlog` by this flag and tops up the remainder on a
/// tick, without waiting for the recipient's next announce. Hence the second caller besides
/// the announce arm.
#[allow(clippy::too_many_arguments)]
pub(super) async fn deliver_propagation_queue<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    // A snapshot of both phases, taken by the CALLER. A reference to `resource_links` cannot
    // be passed here: `ResourceLinkContext` is not `Sync` (a `Cell` inside `ProofEcho`), and
    // holding it across an `.await` would make the whole `node_loop` !`Send`. The snapshot
    // loses nothing: only this loop adds to the set, and it is the one that maintains it.
    mut in_flight: std::collections::HashSet<Vec<u8>>,
    propagation_cfg: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let cap = propagation_cfg.max_concurrent_deliveries;
    // `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: we read not the whole queue but as many rows as
    // this iteration can use at all: the ones already in flight (the dedup below removes them)
    // + the free slots of the ceiling + ONE more, which is how the held-back remainder, for
    // whose sake the function returns a `bool`, becomes visible. Without a limit, the top-up
    // tick (500 ms) raised into memory and decrypted the bodies of the WHOLE queue of the
    // addressee, and took no more than the slots allow.
    // `max_concurrent_deliveries` = 4.
    //
    // `cap == 0`: there is no ceiling, so everything has to be taken: nothing to limit by.
    let fetch_limit = if cap == 0 {
        0
    } else {
        in_flight.len().saturating_add(cap).saturating_add(1)
    };
    let unreadable_before = state.store.unreadable_rows_skipped();
    let listed = state
        .store
        .propagation_list_for_dest_limited(&dest_hash, fetch_limit);
    let unreadable = state.store.unreadable_rows_skipped() - unreadable_before;
    if unreadable > 0 {
        warn!(
            dest = %hex::encode(dest_hash),
            unreadable,
            "TASK-303: stored envelopes that do not decrypt were skipped"
        );
    }
    let queued = match listed {
        Ok(q) if !q.is_empty() => q,
        Ok(_) => return false,
        Err(e) => {
            warn!(error = %e, "propagation_list_for_dest_limited failed");
            return false;
        }
    };
    info!(
        dest = %hex::encode(dest_hash),
        n = queued.len(),
        limit = fetch_limit,
        "propagation delivery: recipient online, initiating Link+Resource per envelope"
    );
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: one set for both the dedup and the ceiling.
    //
    // Both phases of the envelope, not only the Link awaiting `LinkProof`. The former dedup
    // looked only at `pending_delivery_links`, and that was not caution but a hole: the stored
    // row is removed only by the proof, so an envelope already moving as a Resource is still in
    // `propagation_list_for_dest`, and the next announce would raise it a SECOND Link. With the
    // ceiling this would become doubly costly: the duplicate would take a slot that an unsent
    // envelope is waiting for.
    if let Some(sink) = events_tx.as_ref() {
        sink.note_prop_delivery_eligible(
            queued
                .iter()
                .filter(|entry| !in_flight.contains(&entry.transient_id))
                .count(),
        );
    }
    let mut deferred = 0u64;
    for entry in queued {
        if in_flight.contains(&entry.transient_id) {
            continue;
        }
        // `0` = no ceiling (the behaviour before the row). Otherwise the envelope waits for a
        // freed slot; the queue row meanwhile stays intact (it is removed only by
        // proof), and the top-up goes on its own tick, see `delivery_backlog`.
        if cap > 0 && in_flight.len() >= cap {
            deferred += 1;
            continue;
        }
        // `LINK-PQ-DELIVERY-LEGS` §16.4: the envelope rides a Link to the
        // recipient's `lxmf.delivery` that is upgraded before it carries
        // anything; the Resource starts on `Upgraded` (`client_channel`).
        // The recipient's key is read before the Link, so a recipient whose
        // address is not its key gets nothing, and nothing is sent.
        let facts = pq_upgrade::responder_facts(
            &dest_hash,
            crate::link::pq::PqLeg::Delivery,
            &state.paths.path_table,
            &state.store,
        );
        let leg = crate::client_channel::ClientLeg::Deliver {
            envelope: entry.payload.clone(),
            transient_id: entry.transient_id.clone(),
            dest_hash,
        };
        let link_id = match client_channel::open(
            dest_hash,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await
        {
            Ok(link_id) => link_id,
            // Refused before any Link, and the next envelope to the same
            // recipient would be refused for the same reason: stop, and let
            // the recipient's next announce try again (§16.4 D4).
            Err(_) => return false,
        };
        in_flight.insert(entry.transient_id.clone());
        // `PROP-DELIVERY-FANOUT-UNCAPPED`: the peak is taken INSIDE the loop, not after it.
        // Outside it would coincide with the peak only while the map has no foreign entries.
        // The map is shared by all destinations, so such a coincidence would be a property
        // of the scene, not of the code.
        //
        // Two quantities, not one: `links` answers the question of the row ("how many
        // LinkRequests went out at once"), `inflight` answers the question of the ceiling
        // ("how many envelopes the node is carrying"). Merged into one number they answer
        // neither: a LinkProof comes back faster than a Resource travels, so phase 1 empties
        // while phase 2 grows.
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_inflight(
                state.client_legs.delivering().count(),
                in_flight.len(),
            );
        }
        info!(
            dest = %hex::encode(dest_hash),
            tid = %hex::encode(&entry.transient_id),
            link_id = %hex::encode(link_id),
            "P2-A.2: propagation delivery → PQ Link initiated (Resource on Upgraded, delete-on-proof)"
        );
    }
    if deferred > 0 {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_deferred(deferred);
        }
        info!(
            dest = %hex::encode(dest_hash),
            deferred,
            cap,
            "PROP-DELIVERY-FANOUT-UNCAPPED: queue deeper than the ceiling — remainder waits for \
                a slot"
        );
    }
    deferred > 0
}

/// `PKT-F10d` **G6**: `app_data` for the propagation destination's announce.
///
/// Previously this carried `profile::encode`, the USER's card (name, status, ML-KEM prekey).
/// For an address to which other people's mail is uploaded these were not the right fields:
/// the client knew neither the stamp price (it took its own number from the config, and a node
/// that had raised the price silently rejected its uploads), nor whether the node stores mail
/// at all. A prekey on the propagation address is moreover pointless: envelopes are sealed
/// not to the node but to the recipient.
///
/// TASK-824 (decided 2026-12-18): the card ends with the mark of the node's
/// access policy, so a client it refused for good comes back by itself once
/// the operator edits the list (see [`admission_policy`]). Both senders of
/// the card — the periodic announce and the answer to a path request — call
/// this, so they carry the same mark.
pub(super) fn propagation_app_data(
    cfg: &crate::config::PropagationConfig,
    node_name: &str,
    clock: Clock,
    me: &PrivateIdentity,
) -> Vec<u8> {
    let card = crate::pn_announce::encode(
        cfg.enabled,
        clock.unix_secs_f64().max(0.0) as u64,
        cfg.stamp_cost,
        cfg.announced_max_file_bytes(),
        node_name,
    );
    let mark =
        min_crypto::propagation::admission_mark(&me.private_bytes()[..], &admission_policy(cfg));
    crate::pn_announce::with_admission_mark(card, mark)
}

/// TASK-824: [`admission_policy`]'s byte for an open node.
const ADMISSION_OPEN: u8 = 0x00;
/// TASK-824: [`admission_policy`]'s byte for a node with an access list.
const ADMISSION_ALLOW_LIST: u8 = 0x01;

/// TASK-824: what the access mark of the card covers: the mode, and for a
/// private node the admitted key-core hashes, sorted and without repeats,
/// so the order the operator wrote them in does not move the mark. The mark
/// is an HMAC under the node's own key: the card shows that the list
/// changed, never who is on it — a plain hash would let anyone who knows
/// the candidates' public keys try lists against it.
fn admission_policy(cfg: &crate::config::PropagationConfig) -> Vec<u8> {
    match cfg.admission {
        crate::config::PropagationAdmission::Open => vec![ADMISSION_OPEN],
        crate::config::PropagationAdmission::AllowList => {
            let mut admitted = cfg.allowed_uploader_hashes();
            admitted.sort_unstable();
            admitted.dedup();
            let mut out = vec![ADMISSION_ALLOW_LIST];
            for hash in admitted {
                out.extend_from_slice(&hash);
            }
            out
        }
    }
}

// ─────────────────────── `PKT-F10d` G1: client sync ───────────────────────

/// Client leg: bring up a Link to a propagation node in order to "collect my mail".
///
/// The direction here is the reverse of the push: the **client** initiates the Link, so the
/// node does not need a path to the recipient. Exactly this was the price of G1: a recipient
/// that the node could not reach (its LR is lost, it sits behind a one-way channel) received
/// nothing stored at all, although it could have been uploaded to.
pub(super) async fn begin_propagation_sync<T: Transport>(
    clock: Clock,
    my_lxmf_dest: &Destination,
    propagation_cfg: &crate::config::PropagationConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`: the gate lives HERE, not only at the caller.
    // The function has several callers (the manual `NodeCommand::SyncPropagation`, the
    // auto-trigger on `AnnounceReceived`, and with `BOOT-SYNC-FAILURE-NEVER-RETRIED` also the
    // retry from `on_sync_debt`), and the function itself had no gate. A regression caught by
    // a run of `propagation_pull_e2e.rs` when the gate was moved only to the new call site: the
    // auto-trigger brought up the first Link on Announce, and the manual command of the same
    // test brought up a SECOND one. The test
    // `a_queue_deeper_than_one_response_is_drained_by_a_single_sync`
    // saw `[(16,16),(16,16),(2,2),(2,2)]` instead of `[(16,16),(2,2)]` (two independent sync
    // rounds instead of one).
    //
    // `LINK-PQ-ALL-LEGS`: the first half of the gate moved from `pending_sync_links` to
    // `client_legs` together with the wait itself: the leg now waits not for `LinkProof` but
    // for the upgrade. The question is the same, "is a round already under way?", and the
    // price of the second one grew from 212 B to 16.5 KB.
    if state.client_legs.is_syncing() || !state.propagation.sync_links.is_empty() {
        debug!("PKT-F10d G1: sync to the propagation node already running, not starting a second");
        return;
    }
    let no_node = |reason: &str| {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::NoNode {
                    reason: reason.to_string(),
                },
            },
        );
    };
    let Some(node_dest) = propagation_cfg.node_dest() else {
        no_node("propagation.node_dest_hex not set");
        return;
    };
    // There is no path to the node: its announce has not been heard yet. We do NOT send a
    // path request from here: we have neither the node's identity nor a reason to think it
    // exists at all. G6: the node could have declared that it no longer stores mail; going
    // to it means spending air on a certain refusal.
    let node_known = match state.paths.path_table.get(&node_dest) {
        None => {
            no_node("path to the propagation node unknown (no card for it)");
            return;
        }
        Some(entry) => crate::pn_announce::decode(&entry.app_data).map(|pn| pn.enabled),
    };
    if node_known == Some(false) {
        no_node("node announced it does not store mail (PN app_data enabled=false)");
        return;
    }
    // TASK-824: a node that refused this client said when to come back;
    // every start (the retry, the node's announce, the command) waits.
    if sync_held(&node_dest, state) {
        info!(
            node = %hex::encode(node_dest),
            "TASK-824: sync not started — the node's refusal still holds"
        );
        return;
    }
    // `LINK-PQ-ALL-LEGS` (decision 2026-09-19): fail-closed. Collecting mail is the
    // `LINKIDENTIFY` key to the mailbox, plus the list and the bodies, that is, the content
    // and the metadata at once, and this leg no longer relies on a classic Link. The node's
    // key and the wait deadline are read BEFORE `&mut state`: both values are owned, and the
    // shared borrow ends here.
    let facts = pq_upgrade::responder_facts(
        &node_dest,
        crate::link::pq::PqLeg::Client,
        &state.paths.path_table,
        &state.store,
    );
    let response_wait = crate::link::budget::link_proof_wait(
        RESOURCE_LINK_TTL_BASE,
        crate::link::budget::hops_to(
            &node_dest,
            Some(&state.paths.path_table),
            Some(&state.store),
        ),
    );
    // From here on the sync is owed until the node says there is no more.
    state
        .propagation
        .sync_debt
        .started(tokio::time::Instant::now());
    let leg = crate::client_channel::ClientLeg::Sync {
        my_dest: my_lxmf_dest.hash,
        node: node_dest,
        response_wait,
        unnamed: state.link_pq.settings.collects_unnamed,
    };
    match client_channel::open(
        node_dest,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            info!(
                node = %hex::encode(node_dest),
                link_id = %hex::encode(link_id),
                "PKT-F10d G1: sync Link to the propagation node initiated (PQ, fail-closed)"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Linking,
                },
            );
        }
        // A node whose address is not bound to its ML-DSA key does not hand over its mail at
        // all: `PROP-NODE-KEY-TOFU` is a refusal here, not a bundle fetch.
        Err(reason) => no_node(&format!("PQ upgrade to the node impossible: {reason:?}")),
    }
}

/// TASK-824: name `node`'s announce as this client knows it now, for a
/// refusal that holds until it changes: the node's core keys and what its
/// card says, its access mark included (an edit of the node's list moves
/// it) — not the card's clock, which every announce moves, and not the
/// ML-DSA key, which the first upgrade adds to what the client knows.
/// `None` without a path to the node.
pub(super) fn node_mark(
    path_table: &min_path::PathTable,
    node: &[u8; ADDRESS_LEN],
) -> Option<crate::sync_debt::NodeMark> {
    use sha2::{Digest, Sha256};
    let entry = path_table.get(node)?;
    let mut hasher = Sha256::new();
    hasher.update(node);
    hasher.update(entry.public_identity.to_bytes());
    match crate::pn_announce::decode(&entry.app_data) {
        Some(pn) => {
            hasher.update([u8::from(pn.enabled)]);
            hasher.update(pn.stamp_cost.to_be_bytes());
            hasher.update(pn.max_file_bytes.to_be_bytes());
            hasher.update(pn.name.as_bytes());
            // The access mark: an edit of the node's list moves it.
            if let Some(mark) = pn.admission_mark {
                hasher.update(mark);
            }
        }
        None => hasher.update(&entry.app_data),
    }
    Some(hasher.finalize().into())
}

/// TASK-824: whether the node's last refusal still bars a sync with it.
pub(super) fn sync_held(node: &[u8; ADDRESS_LEN], state: &mut NodeLoopState) -> bool {
    let mark = node_mark(&state.paths.path_table, node);
    state
        .propagation
        .sync_debt
        .held(tokio::time::Instant::now(), mark.as_ref())
}

/// TASK-824: a refusal said when to come back; the debt keeps it.
fn note_comeback(
    node: &[u8; ADDRESS_LEN],
    comeback: Option<crate::propagation::sync::Comeback>,
    state: &mut NodeLoopState,
) {
    use crate::propagation::sync::Comeback;
    // TASK-929: another node was chosen while this one answered; its refusal
    // says nothing of the new one.
    if state.link_pq.settings.own_node.as_ref() != Some(node) {
        return;
    }
    match comeback {
        None => {}
        Some(Comeback::Never) => {
            // Without a path there is no announce to wait for a change of;
            // the pauses go on as before.
            if let Some(mark) = node_mark(&state.paths.path_table, node) {
                info!(
                    node = %hex::encode(node),
                    "TASK-824: the node refused this client for good — no sync until it changes"
                );
                state.propagation.sync_debt.refused_for_good(mark);
            }
        }
        Some(Comeback::AfterSecs(secs)) => {
            info!(
                node = %hex::encode(node),
                secs,
                "TASK-824: the node is busy — no sync before its time"
            );
            state.propagation.sync_debt.refused_until(
                tokio::time::Instant::now(),
                std::time::Duration::from_secs(secs.into()),
            );
        }
    }
}

/// Send a `/get` request over the live sync Link and remember its `request_id`.
/// Returns `false` if the Link is already gone (the key cannot be obtained).
pub(super) async fn send_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    req: &crate::propagation::sync::SyncRequest,
    transport: &T,
    clock: Clock,
    state: &mut NodeLoopState,
) -> bool {
    let (Some(dk), Some(session)) = (
        state.link_registry.derived_key(&link_id),
        state.link_registry.get(&link_id),
    ) else {
        return false;
    };
    let (pkt, request_id) = crate::link::state::build_request_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        clock.unix_secs_f64(),
        crate::propagation::sync::sync_path_hash(),
        Some(req.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    if let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) {
        sync_state.awaiting = request_id;
        // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: the wait window is counted from the moment the request
        // leaves, not from the Link coming up. Otherwise the second phase (the bodies) would get
        // the budget already spent by the first.
        sync_state.awaiting_since = tokio::time::Instant::now();
        // `SYNC-IDENTIFY-RETRY`: we remember the request that went out. If the answer is
        // `NoIdentity`, it is THAT request that must be repeated, not the list and the bodies
        // from scratch.
        sync_state.last_request = Some(req.clone());
    }
    // TASK-828: a node that restarted forgot this Link; the watchdog finds
    // out in seconds.
    state
        .link_registry
        .note_awaiting_reply(&link_id, clock.now());
    true
}

/// Node: check that the declared address belongs to the one who named itself via
/// `LINKIDENTIFY`.
///
/// The `dest_hash` in the request is itself a **claim**. The address cannot be derived from the
/// proven 64 bytes (`X25519 ‖ Ed25519`): the address of a PQ-bound identity is computed TOGETHER
/// with the ML-DSA key, which is not in `LINKIDENTIFY` (the same boundary as
/// `PropagationGate::for_uploader`). Hence the link "address ↔ key set" is taken from where its
/// author signed it, from the author's card: a live `path_table` record or its `known_dest`
/// snapshot. This is the same `RNS.Identity.recall` that `message_get_request` uses in LXMF,
/// except that for us it is also mandatory because of the address width.
///
/// The price is stated honestly: a client whose card the node has never heard will get
/// [`crate::propagation::sync::SyncStatus::NotFound`] and must announce itself first. Reachability
/// in the other direction is not required for this: the card goes from the client outward, in
/// the same direction as its Link.
///
/// `LINK-PQ-UPGRADE` §5.4: on an upgraded Link `verified_peer_address` is the
/// address the upgrade proved, and the mailbox is checked against it rather
/// than against a visiting card.
pub(super) fn authorize_sync_dest(
    claimed: [u8; ADDRESS_LEN],
    verified_identity: Option<[u8; 64]>,
    verified_peer_address: Option<[u8; ADDRESS_LEN]>,
    path_table: &PathTable,
    store: &min_store::Store,
    gate: &crate::propagation::PropagationGate,
) -> crate::propagation::sync::SyncStatus {
    use crate::propagation::sync::SyncStatus;
    let Some(proven) = verified_identity else {
        return SyncStatus::NoIdentity;
    };
    // `PROP-NO-ADMISSION-NO-THROTTLE`: a private node hands its mail only to admitted senders.
    // This is checked before address ownership: "you are not admitted here" is a separate
    // reason from "this address is not yours", and it is fixed by the list, not by an announce.
    if !gate.admits_sync(verified_identity) {
        return SyncStatus::NoAccess;
    }
    if let Some(proved) = verified_peer_address {
        return if claimed == proved {
            SyncStatus::Ok
        } else {
            SyncStatus::NoAccess
        };
    }
    let known: Option<[u8; 64]> = path_table
        .get(&claimed)
        .map(|e| e.public_identity.to_bytes())
        .or_else(|| {
            store
                .known_dest_get(claimed)
                .ok()
                .flatten()
                .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                .map(|id| id.to_bytes())
        });
    match known {
        None => SyncStatus::NotFound,
        Some(core) if core == proven => SyncStatus::Ok,
        Some(_) => SyncStatus::NoAccess,
    }
}

/// Node: serve a client's `/get` request.
///
/// The bodies are **not** sent in the RESPONSE: an envelope weighs kilobytes (ML-KEM ct), and
/// the response is one packet. Each requested envelope goes out as a separate **Resource over
/// the same Link** via [`ResourceLinkContext::start_send_delivery`], and the stored record is
/// deleted by its proof: the same delete-on-proof as for the push (`P2-A.2`). Hence there is
/// no separate `haves` phase (LXMF `:1450-1463`): the acknowledgement already exists at the
/// transport level.
pub(super) async fn serve_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    gate: &crate::propagation::PropagationGate,
    now: f64,
    state: &mut NodeLoopState,
) {
    let link_registry = &state.link_registry;
    let resource_links = &mut state.resources.resource_links;
    // `&mut` for the same reason as `begin_propagation_sync`: `&Store` is not `Send`.
    let store = &mut state.store;
    let path_table = &state.paths.path_table;
    // `SYNC-REJECTS-DO-NOT-FEED-THROTTLE`: `&mut`, because this leg not only reads the counter
    // but feeds it. Otherwise the operator's only lever on the frequency of `/get` would not
    // act at all.
    let throttle = &mut state.propagation.propagation_throttle;
    use crate::propagation::sync::{
        comeback_on_the_wire, Comeback, MailboxNews, SyncEntry, SyncOp, SyncRequest, SyncResponse,
        SyncStatus, MAX_MAILBOX_PREFIXES, MAX_SYNC_IDS, PREFIX_LEN, TRANSIENT_ID_LEN,
    };

    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        return;
    };
    let dir = session.role.tx_dir();
    let our_role = session.role;
    let payload = req.data.clone().unwrap_or_default();
    // Identity is needed before parsing: an unparseable payload is also a refusal, and the
    // counter must see it on a par with the rest.
    let vi = link_registry.verified_identity(&link_id);
    let peer_address = link_registry.verified_peer(&link_id).map(|p| p.address);

    let respond = |resp: SyncResponse| {
        crate::link::state::build_response_packet(
            link_id,
            &dk,
            dir,
            request_id,
            Some(resp.encode()),
        )
    };

    let parsed = match SyncRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(link_id = %hex::encode(link_id), error = %e,
                "PKT-F10d G1: /get payload not parsed");
            throttle.record_reject(vi, now);
            let op = SyncRequest::peek_op(&payload).unwrap_or(SyncOp::List);
            transport
                .broadcast(respond(SyncResponse::error(op, SyncStatus::InvalidData)).to_bytes())
                .await;
            return;
        }
    };

    // `PROP-NO-ADMISSION-NO-THROTTLE`: a throttled identity is also answered by sync with
    // `0xF6` (by the same counter that the push refusals feed). The `Throttled` refusal itself
    // does NOT feed the counter: it is not about a new attempt to get through, but about a
    // verdict already issued.
    if throttle.is_throttled(vi, now) {
        warn!(
            link_id = %hex::encode(link_id),
            "PROP throttle: /get rejected — identity temporarily limited"
        );
        // TASK-824: and told when the throttle lifts.
        let comeback = throttle.throttled_for(vi, now).map(|secs| {
            Comeback::AfterSecs(u16::try_from(secs.ceil() as u64).unwrap_or(u16::MAX).max(1))
        });
        let refusal = SyncResponse::refusal(
            parsed.op,
            SyncStatus::Throttled,
            comeback_on_the_wire(comeback),
        );
        transport.broadcast(respond(refusal).to_bytes()).await;
        return;
    }

    // TASK-594: a mailbox is opened by naming its whole address, and what
    // arrived is listed by prefixes to anyone: neither asks who is asking,
    // and a node that admits only listed uploaders still hands mailboxes out
    // — it cannot tell a listed collector from another.
    let by_address = parsed.op == SyncOp::New || parsed.op.is_mailbox();
    let auth = if by_address {
        SyncStatus::Ok
    } else {
        authorize_sync_dest(parsed.dest_hash, vi, peer_address, path_table, store, gate)
    };
    if auth != SyncStatus::Ok {
        warn!(
            link_id = %hex::encode(link_id),
            dest = %hex::encode(parsed.dest_hash),
            status = ?auth,
            "PKT-F10d G1: /get rejected — address ownership not proven"
        );
        throttle.record_reject(vi, now);
        // TASK-824: "not served here" does not change by asking again; the
        // other refusals of this gate are mended by the client itself.
        let comeback = (auth == SyncStatus::NoAccess).then_some(Comeback::Never);
        let refusal = SyncResponse::refusal(parsed.op, auth, comeback_on_the_wire(comeback));
        transport.broadcast(respond(refusal).to_bytes()).await;
        return;
    }

    match parsed.op {
        SyncOp::MailboxDone => {
            // TASK-618: a key erases only the envelope that committed to it,
            // and only in the mailbox named: the recipient's proof, which no
            // other visitor of the mailbox can give.
            let seen_at = (now * 1000.0) as i64;
            let mut erased = 0u16;
            for key in &parsed.delete_keys {
                let commit = min_crypto::propagation::mailbox_delete_commit(key);
                match store.propagation_delete_mailbox(&parsed.dest_hash, &commit, seen_at) {
                    Ok(Some(tid)) => {
                        erased += 1;
                        if let Ok(tid) = <[u8; TRANSIENT_ID_LEN]>::try_from(&tid[..]) {
                            state.propagation.peer_origins.forget(&tid);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => warn!(error = %e, "TASK-618: mailbox erase failed"),
                }
            }
            info!(
                link_id = %hex::encode(link_id),
                keys = parsed.delete_keys.len(),
                erased,
                "TASK-618: mailbox envelopes erased for their recipient"
            );
            transport
                .broadcast(respond(SyncResponse::accepted_for(parsed.op, erased)).to_bytes())
                .await;
        }
        SyncOp::New => {
            let after = i64::try_from(parsed.after).unwrap_or(i64::MAX);
            let page = store.propagation_epoch().and_then(|epoch| {
                // A cursor of another numbering starts from the beginning.
                let after = if epoch == parsed.epoch { after } else { 0 };
                let page =
                    store.propagation_mailbox_page(after, PREFIX_LEN, MAX_MAILBOX_PREFIXES)?;
                Ok((epoch, page))
            });
            let resp = match page {
                Ok((epoch, page)) => SyncResponse::news(MailboxNews {
                    epoch,
                    through: u64::try_from(page.through_seq).unwrap_or(0),
                    more: page.more,
                    prefixes: page
                        .prefixes
                        .iter()
                        .filter_map(|p| <[u8; PREFIX_LEN]>::try_from(p.as_slice()).ok())
                        .collect(),
                }),
                Err(e) => {
                    warn!(error = %e, "TASK-594: mailbox page unreadable");
                    SyncResponse::error(SyncOp::New, SyncStatus::InvalidData)
                }
            };
            transport.broadcast(respond(resp).to_bytes()).await;
        }
        SyncOp::List | SyncOp::MailboxList => {
            // `PKT-F10d-G1-SYNC-CAP`: what is already flying over this Link does not get into the
            // next page. Only the proof removes the row, and the list is sorted by size. Without
            // this filter a repeated `List` would return the SAME 16 records, and the continuation
            // of the sync would be stuck on the first page.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            // Ask for more `in_flight`: only they can be filtered out, and then a full page will
            // still be filled if the queue is deeper.
            let fetch_limit = MAX_SYNC_IDS.saturating_add(in_flight.len());
            let index = if parsed.op.is_mailbox() {
                store
                    .propagation_index_for_mailbox(&parsed.dest_hash, TRANSIENT_ID_LEN, fetch_limit)
                    .map(|entries| min_store::propagation::PropagationIndex {
                        entries,
                        skipped_foreign_width: 0,
                    })
            } else {
                store.propagation_index_for_dest(&parsed.dest_hash, TRANSIENT_ID_LEN, fetch_limit)
            };
            let index = match index {
                Ok(i) => i,
                Err(e) => {
                    warn!(error = %e, "PKT-F10d G1: propagation_index_for_dest failed");
                    transport
                        .broadcast(
                            respond(SyncResponse::error(parsed.op, SyncStatus::InvalidData))
                                .to_bytes(),
                        )
                        .await;
                    return;
                }
            };
            if index.skipped_foreign_width > 0 {
                // After the cutover `0026_propagation_transient_id_cutover` there must be no such
                // rows at all: a non-zero value means a new producer of a foreign width appeared
                // (`PROP-SYNC-LEGACY-TID`).
                warn!(
                    skipped = index.skipped_foreign_width,
                    "PKT-F10d G1: queue rows with a foreign transient_id width — sync does not \
                        address them"
                );
            }
            let entries: Vec<SyncEntry> = index
                .entries
                .iter()
                .filter(|(tid, _)| !in_flight.contains(tid))
                .filter_map(|(tid, size)| {
                    Some(SyncEntry {
                        transient_id: <[u8; TRANSIENT_ID_LEN]>::try_from(tid.as_slice()).ok()?,
                        size: (*size).clamp(0, u32::MAX as i64) as u32,
                    })
                })
                .take(MAX_SYNC_IDS)
                .collect();
            info!(
                link_id = %hex::encode(link_id),
                dest = %hex::encode(parsed.dest_hash),
                n = entries.len(),
                in_flight = in_flight.len(),
                "PKT-F10d G1: /get list handed to the client"
            );
            transport
                .broadcast(respond(SyncResponse::list_for(parsed.op, entries)).to_bytes())
                .await;
        }
        SyncOp::Want | SyncOp::MailboxWant => {
            // `PROP-SYNC-WANT-RESTARTS-BODIES`: a mirror of the filter from the `List` arm, which
            // was
            // missing here. The stored row is removed only by the proof, so the envelope stays
            // available indefinitely, and every repeated `want` for the same `transient_id` opened
            // ONE MORE transfer under a new `rhash`: a copy of the envelope and its zstd stream in
            // `self.outgoing` (there is no cap there) live until `TxTick::Failed`, that is, a whole
            // retry cycle. A request for 16 ids weighs ~92 B and raised up to 16 transfers of
            // ~1 MiB each.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            let mut to_send: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            // TASK-304 NODE2-1: an id repeated inside one request is served
            // once; the filter above sees only transfers already flying.
            let mut asked = std::collections::HashSet::new();
            for tid in &parsed.want {
                if !asked.insert(*tid) {
                    continue;
                }
                if in_flight.contains(tid.as_slice()) {
                    tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: envelope already flying over this Link — not queuing a \
                            repeat"
                    );
                    continue;
                }
                let envelope = if parsed.op.is_mailbox() {
                    store.propagation_get_for_mailbox(tid, &parsed.dest_hash)
                } else {
                    store.propagation_get_for_dest(tid, &parsed.dest_hash)
                };
                match envelope {
                    Ok(Some(envelope)) => to_send.push((tid.to_vec(), envelope)),
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: requested envelope absent (or foreign)"
                    ),
                    Err(e) => warn!(error = %e, "PKT-F10d G1: propagation_get_for_dest failed"),
                }
            }
            // The response goes out BEFORE the bodies: the client needs to know how long to wait,
            // and the Resource ADVs after it are already the transfer itself.
            transport
                .broadcast(
                    respond(SyncResponse::accepted_for(parsed.op, to_send.len() as u16)).to_bytes(),
                )
                .await;

            let rctx = resource_links.entry(link_id).or_insert_with(|| {
                ResourceLinkContext::new(dk, link_id, our_role, link_registry.mtu(&link_id))
            });
            rctx.set_rtt(link_registry.rtt(&link_id));
            for (tid, envelope) in to_send {
                match rctx.start_send_delivery(&envelope, &random4(), &random4(), tid.clone()) {
                    Ok(Some((ctx, adv))) => {
                        let pkt = DataPacket::new_for_link(link_id, adv, ctx);
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            link_id = %hex::encode(link_id),
                            tid = %hex::encode(&tid),
                            "PKT-F10d G1: envelope handed over on client request (Resource, \
                                delete-on-proof)"
                        );
                    }
                    // RES-OUTGOING-NOT-SERIALIZED measurement: the Link is busy, the envelope
                    // was queued at rctx and starts on its own at the next tick, not a failure.
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery deferred (serialize_outgoing, Link busy)"
                    ),
                    Err(e) => warn!(error = %e, tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery on the sync Link did not assemble"),
                }
            }
        }
    }
}

/// TASK-618: tell the storage node on `link_id` that the envelope of
/// `mailbox` with delete key `key` reached its recipient, so the node erases
/// it. Not awaited: the sync goes on as it stands, the answer is dropped as a
/// foreign one, and a lost request leaves the envelope to expire.
pub(super) async fn send_mailbox_done<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    mailbox: [u8; ADDRESS_LEN],
    key: [u8; crate::propagation::sync::DELETE_KEY_LEN],
    transport: &T,
    clock: Clock,
    // `&mut`: a shared `&NodeLoopState` held across the send is not `Send`.
    state: &mut NodeLoopState,
) {
    let (Some(dk), Some(session)) = (
        state.link_registry.derived_key(&link_id),
        state.link_registry.get(&link_id),
    ) else {
        return;
    };
    let req = crate::propagation::sync::SyncRequest::mailbox_done(mailbox, vec![key]);
    let (pkt, _) = crate::link::state::build_request_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        clock.unix_secs_f64(),
        crate::propagation::sync::sync_path_hash(),
        Some(req.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        link_id = %hex::encode(link_id),
        "TASK-618: mailbox envelope kept, its delete key told to the node"
    );
}

/// TASK-594: the queue a sync stood in is done; go to the next one. After
/// the addressed queue come the news of the mailboxes, then each mailbox
/// that has news, and then the sync is finished.
pub(super) async fn next_sync_stage<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    transport: &T,
    events_tx: &Option<EventSink>,
    clock: Clock,
    state: &mut NodeLoopState,
) {
    use crate::propagation::sync::SyncRequest;

    let (req, node) = {
        let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) else {
            return;
        };
        let node = sync_state.walk.node;
        let req = if sync_state.walk.stage == WalkStage::Addressed {
            sync_state.walk.stage = WalkStage::News;
            None
        } else {
            sync_state.walk.queue.pop_front().map(|mailbox| {
                sync_state.walk.stage = WalkStage::Mailbox;
                sync_state.my_dest = mailbox;
                sync_state.list_rounds = 0;
                sync_state.more_expected = false;
                SyncRequest::mailbox_list(mailbox)
            })
        };
        (req, node)
    };
    // Nobody to hear from: a node without contacts or cards asks no news,
    // and the node is not told that somebody came to look.
    let asks_news = state.propagation.sync_links.get(&link_id).is_some_and(|s| {
        s.walk.stage == WalkStage::News && s.walk.rounds == 0 && !s.walk.own.is_empty()
    });
    let req = match req {
        Some(req) => Some(req),
        None if asks_news => {
            let (epoch, after) = state
                .store
                .mailbox_cursor(&node)
                .ok()
                .flatten()
                .unwrap_or_default();
            Some(SyncRequest::new_since(
                epoch,
                news_mark(u64::try_from(after).unwrap_or(0)),
            ))
        }
        None => None,
    };
    if let Some(req) = req {
        if !send_sync_request(link_id, &req, transport, clock, state).await {
            state.propagation.sync_links.remove(&link_id);
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Failed {
                        reason: "Link vanished before the mailbox request".into(),
                    },
                },
            );
        }
        return;
    }
    // Every queue is done.
    let Some(sync_state) = state.propagation.sync_links.remove(&link_id) else {
        return;
    };
    let walk = sync_state.walk;
    if walk.rounds > 0 && !walk.had_mail {
        let through = i64::try_from(walk.through).unwrap_or(i64::MAX);
        if let Err(e) = state
            .store
            .mailbox_cursor_set(&walk.node, &walk.epoch, through)
        {
            warn!(error = %e, "TASK-594: mailbox cursor not saved");
        }
    }
    if walk.more {
        // The news were cut by the page ceiling: the rest is read by the
        // continuation.
        state
            .propagation
            .sync_debt
            .cut_by_cap(tokio::time::Instant::now());
    } else {
        state.propagation.sync_debt.finished();
    }
}

/// Client: advance the sync from the RESPONSE that arrived.
pub(super) async fn advance_sync_response<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    resp: &min_packet::request::Response,
    transport: &T,
    events_tx: &Option<EventSink>,
    clock: Clock,
    me: &PrivateIdentity,
    state: &mut NodeLoopState,
) {
    use crate::events::PropagationSyncStatus;
    use crate::propagation::sync::{
        SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_NEW_ROUNDS, MAX_SYNC_IDS,
        MAX_SYNC_ROUNDS,
    };

    let Some(sync_state) = state.propagation.sync_links.get(&link_id) else {
        return;
    };
    if resp.request_id != sync_state.awaiting {
        // A late answer to the previous phase: without this check it would restart the sync from
        // the beginning (and so on in a loop).
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10d G1: RESPONSE with a foreign request_id — drop"
        );
        return;
    }
    let my_dest = sync_state.my_dest;
    let node = sync_state.walk.node;
    // `SYNC-IDENTIFY-RETRY`: taken BEFORE any `&mut state` below, the same idiom as `my_dest`
    // above.
    let identify_retried = sync_state.identify_retried;
    let last_request = sync_state.last_request.clone();
    let in_mailbox = sync_state.walk.stage == WalkStage::Mailbox;
    // The queue the walk stands in: the next request about it is built from
    // the one that went out, so a mailbox is asked as a mailbox.
    let this_queue = last_request
        .clone()
        .unwrap_or_else(|| SyncRequest::list(my_dest));
    let fail = |reason: String| NodeEvent::PropagationSyncState {
        status: PropagationSyncStatus::Failed { reason },
    };

    let decoded = resp
        .response
        .as_deref()
        .ok_or_else(|| "node replied with an empty body".to_string())
        .and_then(|b| SyncResponse::decode(b).map_err(|e| e.to_string()));
    let parsed = match decoded {
        Ok(p) => p,
        Err(reason) => {
            state.propagation.sync_links.remove(&link_id);
            emit(events_tx, fail(reason));
            return;
        }
    };
    if parsed.status != SyncStatus::Ok {
        // `SYNC-IDENTIFY-RETRY`: `NoIdentity` is not a refusal by the node but the loss of OUR
        // OWN LINKIDENTIFY on the wire (the node cannot verify ownership of the address, because
        // it has learned nothing about us). The narrow cure is an idempotent resend: identify on
        // the same Link plus a repeat of THE SAME `SyncRequest`, not a replay of the sync from the
        // beginning. Exactly once: a second `NoIdentity` in a row is no longer packet loss
        // (identify went out, the node honestly did not acknowledge it), and the ordinary
        // `Failed` remains there.
        if parsed.status == SyncStatus::NoIdentity && !identify_retried {
            if let (Some(dk), Some(req)) = (state.link_registry.derived_key(&link_id), last_request)
            {
                let pkt = crate::link::state::build_identify_packet(link_id, &dk, me);
                transport.broadcast(pkt.to_bytes()).await;
                if let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) {
                    sync_state.identify_retried = true;
                }
                if send_sync_request(link_id, &req, transport, clock, state).await {
                    info!(
                        link_id = %hex::encode(link_id),
                        "SYNC-IDENTIFY-RETRY: LINKIDENTIFY lost, re-sent, sync retried"
                    );
                    return;
                }
                state.propagation.sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link vanished before the repeated request".into()),
                );
                return;
            }
        }
        // `PKT-F10d-G1-NOTFOUND`: what goes OUT is an ACTION, not the name of the variant.
        // `NotFound` read in the UI as "a refusal without a reason", although the reason is known
        // exactly and is cured by an announce. The machine name stays in the log.
        warn!(
            link_id = %hex::encode(link_id),
            status = ?parsed.status,
            "PKT-F10d G1: node refused the sync"
        );
        state.propagation.sync_links.remove(&link_id);
        note_comeback(&node, parsed.comeback, state);
        emit(events_tx, fail(parsed.status.reason().to_string()));
        return;
    }
    // TASK-827: the node said yes; the own bundle owed on this Link goes now.
    super::client_channel::push_owed_bundle(link_id, transport, events_tx, state).await;

    match parsed.op {
        // TASK-618: never awaited (`send_mailbox_done`), so never here.
        SyncOp::MailboxDone => {}
        SyncOp::New => {
            let Some(news) = parsed.news else {
                state.propagation.sync_links.remove(&link_id);
                emit(events_tx, fail("node sent no page of news".into()));
                return;
            };
            let next_page = {
                let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) else {
                    return;
                };
                let walk = &mut sync_state.walk;
                // A page that does not move the cursor would be read for
                // ever; the node's numbering only grows.
                let moved = walk.rounds == 0 || news.through > walk.through;
                for prefix in &news.prefixes {
                    for mailbox in walk.own.get(prefix).into_iter().flatten() {
                        if walk.queued.insert(*mailbox) {
                            walk.queue.push_back(*mailbox);
                        }
                    }
                }
                walk.epoch = news.epoch;
                walk.through = walk.through.max(news.through);
                walk.rounds = walk.rounds.saturating_add(1);
                walk.more = news.more;
                (news.more && moved && walk.rounds < MAX_NEW_ROUNDS)
                    .then(|| SyncRequest::new_since(walk.epoch, walk.through))
            };
            // TASK-827: a new numbering voids the own bundle's pushed mark.
            super::client_channel::on_node_epoch(link_id, news.epoch, transport, events_tx, state)
                .await;
            if let Some(req) = next_page {
                if !send_sync_request(link_id, &req, transport, clock, state).await {
                    state.propagation.sync_links.remove(&link_id);
                    emit(
                        events_tx,
                        fail("Link vanished before the next page of news".into()),
                    );
                }
                return;
            }
            next_sync_stage(link_id, transport, events_tx, clock, state).await;
        }
        SyncOp::List | SyncOp::MailboxList => {
            let available = parsed.entries.len() as u32;
            // A FULL page is the only signal of "possibly there is more": the wire has no field
            // for "how many are left" (see `MAX_SYNC_ROUNDS`).
            let page_was_full = parsed.entries.len() >= MAX_SYNC_IDS;
            let (want, is_continuation): (Vec<_>, bool) = {
                let Some(sync_state) = state.propagation.sync_links.get(&link_id) else {
                    return;
                };
                (
                    parsed
                        .entries
                        .iter()
                        .map(|e| e.transient_id)
                        .filter(|tid| !sync_state.requested.contains(tid))
                        .take(MAX_SYNC_IDS)
                        .collect(),
                    sync_state.list_rounds > 0,
                )
            };
            if in_mailbox && !is_continuation && available > 0 {
                if let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) {
                    sync_state.walk.had_mail = true;
                }
            }
            if want.is_empty() {
                // Either the queue is empty, or the node repeated a page already requested (an old
                // node does not exclude what is in flight). In both cases there is nothing to ask
                // for, and this queue is finished at this point.
                //
                // An empty CONTINUATION page is an artifact of the protocol, not news: it arrives
                // exactly when the queue depth is a multiple of the page ceiling, and "0 available"
                // would appear in the UI right after the mail was collected successfully. The FIRST
                // page with the same zero is genuine news ("nothing for you"). An empty mailbox is
                // not news either: its mail was collected by the sync before.
                if !(in_mailbox || is_continuation && available == 0) {
                    emit(
                        events_tx,
                        NodeEvent::PropagationSyncState {
                            status: PropagationSyncStatus::Offered {
                                available,
                                wanted: 0,
                            },
                        },
                    );
                }
                next_sync_stage(link_id, transport, events_tx, clock, state).await;
                return;
            }
            let wanted = want.len() as u32;
            let req = this_queue.want_from(want);
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.propagation.sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link vanished before the bodies request".into()),
                );
                return;
            }
            if let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) {
                // Remember exactly what went out on the wire (`SyncRequest::want` cuts to its own
                // ceiling itself); otherwise the client would count as requested what it did not
                // ask
                // for.
                //
                // An honest boundary: if the node could not hand over part of the page
                // (`start_send_delivery` did not assemble, the row was already deleted), those ids
                // are
                // no longer requested in THIS sync. Which ones exactly cannot be said: the reply to
                // `want` carries only a counter (`accepted`), without a list. A blind reset of the
                // whole
                // page against a node that does not exclude what is in flight would mean a repeat
                // request for bodies already on their way. What was not handed over will go in the
                // next sync.
                sync_state.requested.extend(req.want.iter().copied());
                sync_state.more_expected = page_was_full;
            }
            info!(
                available,
                wanted, page_was_full, "PKT-F10d G1: list received → bodies requested"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                },
            );
        }
        SyncOp::Want | SyncOp::MailboxWant => {
            info!(
                accepted = parsed.accepted,
                "PKT-F10d G1: node accepted the body request — waiting for Resource"
            );
            // `PKT-F10d-G1-SYNC-CAP`: the bodies are already travelling as Resources and will
            // become
            // ordinary `LxmfReceived`. If the previous page was full, the queue on the node has not
            // ended here: we ask for the next page over the same Link, rather than leaving the rest
            // for the next call of the sync.
            //
            // An honest boundary: the next page is requested by the reply to `want`, NOT by the
            // arrival
            // of the bodies, because there is nothing to wait for them with: an incoming Resource
            // has
            // no `transient_id` written on it. So the page request shares the Link with the
            // transfers of
            // the previous page, and on a slow interface a delayed RESPONSE will hit the common
            // window
            // `response_wait` (the same one that waited for LinkProof): the sync will say `Failed`,
            // although
            // the bodies that have already arrived will remain. How many transfers may fly at the
            // same
            // time is limited by [`MAX_SYNC_ROUNDS`].
            let (more, rounds) = match state.propagation.sync_links.get(&link_id) {
                Some(sync_state) => (sync_state.more_expected, sync_state.list_rounds),
                None => return,
            };
            if !more {
                next_sync_stage(link_id, transport, events_tx, clock, state).await;
                return;
            }
            if rounds >= MAX_SYNC_ROUNDS {
                warn!(
                    rounds,
                    cap = MAX_SYNC_ROUNDS,
                    "PKT-F10d G1: page ceiling of one sync — the remainder will be taken by the \
                        continuation"
                );
                state.propagation.sync_links.remove(&link_id);
                state
                    .propagation
                    .sync_debt
                    .cut_by_cap(tokio::time::Instant::now());
                return;
            }
            // The page count is kept HERE, where a page is actually requested, and not in the List
            // arm.
            // The leg is selected by `op` from the node's REPLY, that is, by a field the node fills
            // in
            // itself: a node that answers `op=Want` also to a list would keep the client in this
            // leg with a
            // counter stuck at zero forever, and the continuation would become endless.
            if let Some(sync_state) = state.propagation.sync_links.get_mut(&link_id) {
                sync_state.list_rounds = sync_state.list_rounds.saturating_add(1);
            }
            let req = this_queue.list_again();
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.propagation.sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link vanished before the next page request".into()),
                );
                return;
            }
            info!(rounds, "PKT-F10d G1: page was full → next one requested");
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                },
            );
        }
    }
}

/// TASK-617 point 7: the step a visit's mark «news after N» is rounded down
/// to when it is asked. The exact mark a visitor carries over from its last
/// visit is a number only it holds, and it would tie its visits together on
/// the storage node; rounded down, every visitor whose last visit ended
/// within the same step asks the same mark. The price is a page that lists
/// up to one step of envelopes already seen (8 B of address prefix each, at
/// most 512 B) and a mailbox query for each of this node's own among them.
/// A starting value; whether the step is wide enough is `UNCONFIRMED`.
pub(super) const NEWS_MARK_STEP: u64 = 64;

/// TASK-617 point 7: the mark a visit asks the news from, for the cursor
/// `after` this node keeps (see [`NEWS_MARK_STEP`]).
pub(super) fn news_mark(after: u64) -> u64 {
    after - after % NEWS_MARK_STEP
}

#[cfg(test)]
mod news_mark_tests {
    use super::*;

    /// TASK-617 point 7: two visitors whose cursors differ inside one step
    /// ask the same mark, and no mark is past the cursor, so no news is
    /// skipped.
    #[test]
    fn a_visit_asks_news_from_a_rounded_mark() {
        assert_eq!(news_mark(0), 0);
        assert_eq!(news_mark(NEWS_MARK_STEP - 1), 0);
        assert_eq!(news_mark(NEWS_MARK_STEP), NEWS_MARK_STEP);
        let (one, other) = (15 * NEWS_MARK_STEP + 3, 15 * NEWS_MARK_STEP + 41);
        assert_eq!(news_mark(one), news_mark(other), "visits tell apart");
        for after in [0, 1, 63, 64, 977, u64::MAX] {
            assert!(news_mark(after) <= after, "{after}: news skipped");
            assert!(after - news_mark(after) < NEWS_MARK_STEP, "{after}");
        }
    }
}

#[cfg(test)]
mod admission_mark_tests {
    use super::*;
    use crate::config::{PropagationAdmission, PropagationConfig};

    /// The access mark of the card `me` sends with `cfg` at `at_ms`.
    fn mark_of(cfg: &PropagationConfig, me: &PrivateIdentity, at_ms: u64) -> [u8; 8] {
        let card = propagation_app_data(cfg, "node", Clock::virtual_paused(at_ms), me);
        crate::pn_announce::decode(&card)
            .expect("a PN card")
            .admission_mark
            .expect("the card carries the access mark")
    }

    fn private(list: &[&str]) -> PropagationConfig {
        PropagationConfig {
            admission: PropagationAdmission::AllowList,
            allowed_uploaders: list.iter().map(|s| (*s).to_string()).collect(),
            ..PropagationConfig::default()
        }
    }

    /// TASK-824 (decided 2026-12-18): the mark moves exactly when the access
    /// policy does. A restart — the same identity and config, later — and
    /// the order of the list keep it; a client added, the mode changed, or
    /// another node move it.
    #[tokio::test(start_paused = true)]
    async fn the_access_mark_changes_only_with_the_list_or_the_mode() {
        let me = PrivateIdentity::from_private_bytes(&[7; 64]);
        let (a, b) = ("aa".repeat(24), "bb".repeat(24));
        let one = private(&[&a]);
        let mark = mark_of(&one, &me, 1_000);
        assert_eq!(mark, mark_of(&one, &me, 9_000_000), "a restart, later");
        let again = PrivateIdentity::from_private_bytes(&[7; 64]);
        assert_eq!(mark, mark_of(&one, &again, 1_000), "the identity reloaded");
        assert_eq!(
            mark_of(&private(&[&a, &b]), &me, 1_000),
            mark_of(&private(&[&b, &a, &b]), &me, 1_000),
            "order and repeats of the list"
        );
        assert_ne!(
            mark,
            mark_of(&private(&[&a, &b]), &me, 1_000),
            "a client added"
        );
        assert_ne!(mark, mark_of(&private(&[]), &me, 1_000), "a client removed");
        assert_ne!(
            mark_of(&private(&[]), &me, 1_000),
            mark_of(&PropagationConfig::default(), &me, 1_000),
            "the mode"
        );
        let other = PrivateIdentity::from_private_bytes(&[8; 64]);
        assert_ne!(mark, mark_of(&one, &other, 1_000), "another node");
    }
}

/// TASK-929: a node let go while its answer was on the way cannot hold off the
/// one chosen after it; the chosen one's own refusal still counts.
#[cfg(test)]
mod comeback_of_the_last_node_tests {
    use super::*;
    use crate::propagation::sync::Comeback;

    #[tokio::test]
    async fn a_late_refusal_of_the_last_node_does_not_hold_the_chosen_one() {
        let (last, chosen) = ([1; ADDRESS_LEN], [2; ADDRESS_LEN]);
        let mut state =
            super::super::tests::queue_rebuild_refuses_multi_file::minimal_state([3; ADDRESS_LEN]);
        state.link_pq.settings.own_node = Some(chosen);
        note_comeback(&last, Some(Comeback::AfterSecs(65_535)), &mut state);
        assert!(!sync_held(&chosen, &mut state));
        note_comeback(&chosen, Some(Comeback::AfterSecs(60)), &mut state);
        assert!(sync_held(&chosen, &mut state));
    }
}
