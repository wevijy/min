// SPDX-License-Identifier: Apache-2.0
//! Link data receive: LXMF over an established Link, its store outcome, and propagation traffic on the same Link.
//!
//! Moved out of `handlers.rs` verbatim (TASK-167 row N); only visibility changed.

use super::*;

/// R4b-integ: finalize a signed LXMF assembled over Resource-over-
/// Link. The body is already Link- and Resource-decrypted by `ResourceLinkContext`
/// — this is directly the wire signed LXMF (WITHOUT identity-encrypt, unlike the
/// opportunistic path). Parse → source lookup in PathTable → verify →
/// inbox_insert (+ttl). Mirror of the verified branch of [`handle_incoming_data`]
/// WITHOUT PROOF (the Resource carries its own proof). `None` — does not parse.
/// `resource_rhash_hex` — MSGR-ATTACH-progress receiver-bar. `Some(hex)` ⇒
/// caller is the Resource-completion path (node.rs ~1979); the rhash is kept in
/// outcome for UI mapping into `ResourceReceiveProgress`. `None` ⇒ secure-
/// session app path (RatchetAction::DecryptedApp), there is no Resource.
pub fn ingest_link_lxmf(
    clock: Clock,
    raw_signed_lxmf: &[u8],
    table: &PathTable,
    store: Option<&min_store::Store>,
    me: &PrivateIdentity,
    background_delivery: bool,
    resource_rhash_hex: Option<String>,
) -> Option<LxmfOutcome> {
    ingest_link_lxmf_proved(
        clock,
        raw_signed_lxmf,
        table,
        None,
        store,
        me,
        background_delivery,
        resource_rhash_hex,
    )
}

/// [`ingest_link_lxmf`] that also accepts a sender proved by a live Link's
/// upgrade (TASK-365): a first contact whose upgrade beat its announce has
/// no PQ-bound row yet, and the M3 proof on the Link stands in for one.
#[allow(clippy::too_many_arguments)]
pub fn ingest_link_lxmf_proved(
    clock: Clock,
    raw_signed_lxmf: &[u8],
    table: &PathTable,
    links: Option<&LinkRegistry>,
    store: Option<&min_store::Store>,
    me: &PrivateIdentity,
    background_delivery: bool,
    resource_rhash_hex: Option<String>,
) -> Option<LxmfOutcome> {
    // `GROUP-SIZE-CEILING-IS-SILENT`: what arrives here is a payload assembled by
    // the carrier — a Resource over an established Link, or a held inbound
    // already glued together from fragments. Both paid for entry, so MLS
    // control fields are offered the carrier's ceilings, not a single
    // packet's (`handle_incoming_data` stays on the strict ones).
    let lxmf = match min_lxmf::parse_carried(raw_signed_lxmf) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "resource-lxmf parse failed");
            return None;
        }
    };
    // source_hash = the sender's delivery-dest → direct lookup in path_table.
    let from_table: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());
    // TASK-365: a PQ-bound row wins; without one, the identity a live Link's
    // upgrade proved for this very address. TASK-834: then the bound one on
    // disk: a contact known by its card has no path to its own address, so
    // no row in RAM, and a Link it raised to carry is not upgraded.
    let source_pub = match from_table {
        Some(id) if id.is_pq_bound() => Some(id),
        other => links
            .and_then(|l| l.proved_identity(&lxmf.source_hash))
            .cloned()
            .or_else(|| {
                store.and_then(|s| {
                    crate::pq_bundle_session::bound_identity_on_disk(&lxmf.source_hash, s)
                })
            })
            .or(other),
    };
    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: mirror of
    // `handle_incoming_data` — a self-consistent core-only alias passes
    // `verify` without a single PQ byte, so the binding is required separately.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(&lxmf, pub_id, raw_signed_lxmf).is_ok()
    });

    // `A5-OPPORTUNISTIC-HOLD-LIMITS`, adjacent half: the same rule as
    // of a single packet (`handle_incoming_data`), the third entry point.
    //
    // The Link is classic, and a Resource over it can come from someone whose signature
    // cannot be checked: a stranger, or a peer known only from a slim profile card.
    // Such a letter used to come up with its body STRIPPED by SEC-5, so the user
    // saw an empty bubble while the message was lost
    // forever. One rule for both receive paths: an unverifiable identity is a reason
    // to fetch the bundle, not to accept the message halfway.
    //
    // A verified forgery (bound sender, signature mismatch) does NOT land here, its outcome
    // stays as before (SEC-5 strip); otherwise the held queue would fill with others' junk.
    // would otherwise fill up with others' junk.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        warn!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: Resource-over-Link from an unverifiable sender — held until binding"
        );
        let mut out = LxmfOutcome::from_parsed(lxmf, false);
        out.needs_bundle = true;
        out.resource_rhash_hex = resource_rhash_hex;
        return Some(out);
    }

    let StoreFate {
        spooled,
        duplicate,
        not_stored,
        file_id,
        deferred,
        received_at_ms,
        inbox_id,
    } = store_verified_carried(
        clock,
        me,
        store,
        background_delivery,
        &lxmf,
        raw_signed_lxmf,
        verified,
    );

    // SEC-5: with verified=false the plaintext content does NOT go up.
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // `resource_rhash_hex` is a wire path label, not plaintext content, so
    // it is NOT zeroed for verified=false (the unverified UI needs it too, to
    // remove the progress-bar placeholder).
    outcome.resource_rhash_hex = resource_rhash_hex;
    outcome.duplicate = duplicate;
    outcome.not_stored = not_stored;
    outcome.deferred = deferred;
    outcome.file_id = file_id;
    outcome.received_at_ms = received_at_ms;
    outcome.inbox_id = inbox_id;
    // `UX-D-3-resource-via-relay`: for a single packet the flag comes from
    // `data.hops`, the number of hops THIS packet went through. A payload
    // assembled by a Resource has no such number at all: the hops sit on the
    // Link's packets, and the assembled body does not inherit them. So a large attachment
    // that arrived by exactly the same route as the text did not get the 'via relay'
    // icon, not because the route was different, but because there was nothing
    // to measure it with.
    //
    // The same question (did it pass through others' nodes) is answered here by the
    // distance to the sender from the path table, recorded from the `hops` of its announce.
    // This is an ESTIMATE of the route length, not the route itself: the entry lives
    // its own life and may be updated after the Link is already up. An update to a shorter
    // path on a relayed Link gives a false negative, which is safe (no icon where it would
    // have been appropriate); an update to a longer one on a direct Link gives a false
    // positive and contradicts the rule below. Only remembering `hops` at establish time
    // fixes this; it is not filed as a separate item, because the case is rare and the
    // cost is state on the Link.
    //
    // If the path is unknown (`None`), leave `false`: the icon must mean
    // 'certainly via relay', not 'possibly'.
    outcome.via_relay = crate::link::budget::hops_to(&outcome.source_hash, Some(table), store)
        .is_some_and(|h| h > 0);
    // FT-net4 bug-2/7: went into the spool (locked, background) ⇒ signal node.rs NOT to emit
    // LxmfReceived now (drain emits on unlock), but to send a content-less
    // `BackgroundMessageSpooled`. The spool is only possible in the verified branch ⇒
    // `source_hash` is reliable.
    if spooled {
        outcome.spooled_sender = Some(outcome.source_hash);
    }
    Some(outcome)
}

/// Write a verified carried DM: the inbox row, or the sealed spool while
/// the store is locked. Meta messages and channel posts write nothing.
fn store_verified_carried(
    clock: Clock,
    me: &PrivateIdentity,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    raw_signed_lxmf: &[u8],
    verified: bool,
) -> StoreFate {
    // FT-net4 bug-2/7 (Resource-over-Link follow-up): true ⇒ a verified DM went
    // into the sealed spool due to a locked DEK (background). Suppresses live emit (drain
    // emits on unlock), node.rs sends `BackgroundMessageSpooled`. Mirror of
    // `handle_incoming_data` for Resource-over-Link large attachments.
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: see `handle_incoming_data` — the dedup key
    // is the same on both receive paths.
    let msg_hash = min_identity::truncated_hash(raw_signed_lxmf);
    let mut duplicate = false;
    // TASK-282: see `LxmfOutcome::not_stored`.
    let mut not_stored = false;
    let mut file_id = None;
    // TASK-498: see `defer_locked_meta`.
    let mut deferred = false;
    // TASK-511: the time the row went in under, for `LxmfReceived`.
    let mut stored_at = None;
    // TASK-812: the row it went in as.
    let mut inbox_id = None;
    if verified {
        // MSGR-READ/REACT: meta messages do NOT go into the inbox (see
        // handle_incoming_data, the same skip criterion).
        // MSGR-CHANNEL C-S2: channel-post is NOT in the inbox either (roster history,
        // not a DM thread). Persist channel-post = carry.
        let is_meta_msg = lxmf.content.is_empty()
            && lxmf.title.is_empty()
            // TASK-700: a marked message with no body is meta too.
            && (carries_meta_payload(lxmf) || lxmf.not_understood_meta);
        let is_channel_post = lxmf.channel_id.is_some();
        if is_meta_msg || is_channel_post {
            if let Some(spooled) =
                defer_locked_meta(clock, me, store, background_delivery, lxmf, raw_signed_lxmf)
            {
                deferred = spooled;
                not_stored = !spooled;
            }
        }
        if !is_meta_msg && !is_channel_post {
            if let Some(s) = store {
                let title: Option<&[u8]> = if lxmf.title.is_empty() {
                    None
                } else {
                    Some(lxmf.title.as_slice())
                };
                let received_at = clock.unix_ms_i64();
                // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the path moved from
                // `inbox_insert` + four setters to the same atomic `inbox_insert_full`
                // as the opportunistic branch. The reason is not aesthetics: dedup is
                // decided by the UNIQUE index ON INSERT, and with an ignored INSERT the
                // setters would have nowhere to write; they would silently land in
                // someone else's row via `last_insert_rowid()`. It also removes the class
                // 'crash between insert and setter left a partial row' (PROD-STORE-TX),
                // which was the only such case left in the project
                // in this branch.
                let img = lxmf.image.as_ref();
                let f0 = lxmf.files.first();
                let (recorded, inserted) = insert_with_file_reference(
                    s,
                    lxmf.file_ref.as_ref(),
                    min_store::inbox::InboxInsertFull {
                        from_hash: lxmf.source_hash,
                        title,
                        content: &lxmf.content,
                        received_at_ms: received_at,
                        expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                        reply_to: lxmf.reply_to.map(crate::reply_ref::of_incoming),
                        reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                        lxmf_timestamp_f64: Some(lxmf.timestamp),
                        image_bytes: img.map(|(_, b)| b.as_slice()),
                        image_type: img.map(|(t, _)| t.as_str()),
                        file_name: f0.map(|(n, _)| n.as_bytes()),
                        file_bytes: f0.map(|(_, b)| b.as_slice()),
                        msg_hash: Some(&msg_hash),
                        file_id: None,
                        voice: lxmf.voice,
                        attachments_dropped: lxmf.attachments_dropped,
                    },
                );
                file_id = recorded;
                match inserted {
                    Ok(Some(id)) => {
                        stored_at = Some(received_at);
                        inbox_id = Some(id);
                    }
                    // A copy is already in the inbox (direct delivery + an offline envelope from
                    // the node on top of it). The delivery receipt still goes out
                    // further up the stack, see `ingest_secure_app_body`.
                    Ok(None) => {
                        duplicate = true;
                        tracing::debug!(
                            msg_hash = %hex::encode(msg_hash),
                            "duplicate incoming 1-1 (link/resource) — rows not added",
                        );
                    }
                    // FT-net4 bug-2/7 (Resource-over-Link follow-up): Err(Locked)
                    // (background, DEK collapsed) + toggle ON ⇒ into the sealed spool instead of
                    // drop. `SpoolRecord` v2 carries the large attachment (image/file)
                    // ⇒ drain restores it on unlock. Mirror of `handle_incoming_
                    // data`: group-meta (kp/welcome/commit/...) is NOT spooled;
                    // `handle_incoming_group_meta` (node.rs) handles the MLS-
                    // handshake on the returned `lxmf` independently of the inbox, and an
                    // empty-content spool would produce a phantom notification and an empty row.
                    Err(e) => {
                        if carries_group_meta(lxmf) {
                            warn!(error = %e,
                                "resource-lxmf inbox_insert Locked for group-meta — drop \
                                    (group-meta handler processes it separately)");
                        } else {
                            spooled = spool_locked_inbound(
                                s,
                                &e,
                                me,
                                background_delivery,
                                lxmf,
                                received_at,
                                msg_hash,
                            );
                            not_stored = !spooled;
                        }
                    }
                }
            }
        }
    }
    StoreFate {
        spooled,
        duplicate,
        not_stored,
        file_id,
        deferred,
        received_at_ms: stored_at,
        inbox_id,
    }
}

/// G7: outcome of processing an incoming DataPacket-over-Link. Right now the only
/// reason surfaced upward is a successful LINK_IDENTIFY (the caller emits
/// `NodeEvent::LinkIdentified`). The other context arms are silent (they only change
/// registry state via `note_inbound`/`close`).
// `Eq` was dropped together with the appearance of `request`: a REQUEST has a `time` (f64
// of the sender, `Link.py:490`), and `f64` is not `Eq`. Outcomes can still be compared,
// but only via `PartialEq`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkDataOutcome {
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the packet was dropped because there is no live
    /// session with such a `link_id` (a foreign or expired Link). The log line
    /// on this branch existed; the number did not.
    ///
    /// A flag, not a count, in place: see [`crate::events::DataOutcome::
    /// not_our_destination`], the same reason (handler signature).
    pub no_live_link: bool,
    /// `PKT-F13-channel-unwired`: a packet on a live Link whose context no arm
    /// decodes; the byte is given.
    ///
    /// The log record says 'the packet would fall into the catch-all', and that was a
    /// PREDICTION: the branch had only a `tracing::debug!` and nothing else, so no run
    /// could confirm or refute it. The flag makes the prediction measurable
    /// without changing routing: connecting `min-channel` is separate work,
    /// and faking it here is pointless.
    /// neither possible nor needed.
    ///
    /// The same technique as [`Self::no_live_link`] and `RELAY-DOES-NOT-CHECK-MTU`:
    /// first make it observable, then decide what to do about it.
    /// decide what to do about it.
    ///
    /// TASK-22: `CHANNEL_CONTEXT` has its arm now; the flag still catches
    /// every context no arm decodes.
    pub unknown_context: Option<u8>,
    /// TASK-22: messages the Link's Channel delivered, in order, from this
    /// frame.
    pub channel_messages: Vec<min_packet::StreamDataMessage>,
    /// TASK-22: the Channel frame `sequence` to prove to the sender; the
    /// caller seals it (`LinkRegistry::channel_proof_packet`) and sends it.
    pub channel_proof: Option<u16>,
    /// TASK-22: a Channel frame on a live Link whose side opened no Channel;
    /// dropped, and not proved.
    pub channel_not_open: bool,
    /// TASK-22: the peer proved a message of our Link's Channel: its id from
    /// `LinkRegistry::channel_send`.
    pub channel_proved: Option<min_channel::PacketId>,
    /// G7: the initiator identified successfully by its LINK_IDENTIFY proof
    /// (signature over `link_id ‖ pubkey64` is valid). pubkey64 = X25519_pub(32)
    /// ‖ Ed25519_pub(32) — mirror RNS `Identity.get_public_key()`.
    pub identified: Option<([u8; 16], [u8; 64])>,
    /// Rule E of `LINK-PQ-UPGRADE` (§5.4): an upload on this Link was denied
    /// the `allow_unstamped` exception because its classically bound core is a
    /// configured peer's. Counted as `link_identify_peer_core_classic`.
    pub peer_core_classic_withheld: bool,
    /// RNS-2: the responder received a keepalive probe (`0xFF`); the caller must
    /// send an echo reply (`build_keepalive_reply_packet`) back to the
    /// initiator. Mirror of `Link.py:1149-1153`.
    pub keepalive_reply: Option<[u8; 16]>,
    /// A-S4c2-link-reuse: the peer closed the Link (LINKCLOSE, proof matched);
    /// the session is already evicted from LinkRegistry. The caller synchronizes
    /// dependent states (`RatchetRegistry::on_link_closed`).
    pub closed_link_id: Option<[u8; 16]>,
    /// ANNOUNCE-A3b + `SIM-FIND-13-S4`: the peer asks for a part of the PQ bundle:
    /// `(link_id, request: address, which part, call)`. The address is deliberately NOT
    /// checked for being 'ours': the node holds several destinations, and deciding whose
    /// bundle it may hand out must be done by the layer that knows those destinations (node_loop),
    /// not by the packet decoder.
    pub pq_bundle_request: Option<([u8; 16], min_ratchet::pq_bundle::PqBundleRequest)>,
    /// TASK-170 §3.0: the asked node is past this node's share —
    /// `(link_id, seconds to the end of its window)`. Whether the Link is one
    /// of this node's pulls or questions is the node loop's to decide.
    pub pq_bundle_busy: Option<([u8; 16], u16)>,
    /// `PKT-F10d` **G1**: a REQUEST arrived over an established Link:
    /// `(link_id, request_id, request)`. There is no `path_hash → handler` registry:
    /// the caller is exactly one, the propagation sync.
    ///
    /// `request_id` is computed HERE, from the decrypted bytes
    /// (`truncated_hash(plain)`), exactly as the sender computed it over the same bytes
    /// (`Link.py:492-497`). Computing it in the caller would expose plaintext for a hash.
    /// would mean exposing the plaintext just for a hash.
    ///
    /// The path (`path_hash`) is deliberately NOT checked: which paths the node serves is known
    /// to `node_loop` (it has the destinations and the config), not to the packet decoder,
    /// the same boundary as [`Self::pq_bundle_request`].
    pub request: Option<(
        [u8; 16],
        [u8; min_packet::request::TRUNCATED_HASH_LEN],
        min_packet::request::Request,
    )>,
    /// `PKT-F10d` **G1**: a RESPONSE arrived: `(link_id, response)`. Checking the
    /// `request_id` against the expected one is the job of `node_loop`: the registry of
    /// unfinished requests (together with their timeout) lives there.
    pub response: Option<([u8; 16], min_packet::request::Response)>,
    /// `PKT-F10b` + `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` (**node**):
    /// the outcome of an upload over this Link, which must be named to the uploader. The packet
    /// is built and sent by `node_loop`.
    /// (`crate::propagation::build_upload_verdict_packet`).
    pub upload_verdict_out: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// The same, but (**client**): the node issued a verdict on OUR upload over this
    /// Link. A separate field from [`Self::upload_verdict_out`]: one means 'we replied',
    /// the other 'they replied to us', and on one Link both sides are in principle possible.
    /// possible in principle.
    ///
    /// Both fields used to carry only a refusal, because success was silent.
    pub upload_verdict_in: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// `PROP-PEER-SYNC-INSTRUMENT` (**node**): the link packet carried an envelope, and
    /// the node parsed it: the receive outcome for the counters. Separate from
    /// [`Self::upload_verdict_out`]: the verdict merges `Stored` and `Duplicate` into
    /// one `Accepted`, while the instrument needs both.
    pub propagation_ingest: Option<crate::propagation::IngestOutcome>,
    /// TASK-170 §3.3: a pair ack arrived on this Link; see
    /// [`crate::events::DataOutcome::pair_ack`].
    pub pair_ack: Option<Vec<u8>>,
    /// TASK-170 §7.3: the Link a frame opened on — its peer was heard live.
    pub opened: Option<[u8; 16]>,
}

/// Decrypt an incoming DataPacket-over-Link and dispatch it by context.
pub fn handle_incoming_link_data(
    clock: Clock,
    data: &DataPacket,
    registry: &mut LinkRegistry,
    store: Option<&min_store::Store>,
    nonce_tracker: &mut NonceTracker,
    now_ms: i64,
    gate: &crate::propagation::PropagationGate,
) -> LinkDataOutcome {
    let Some(link_id) = data.target.as_link().copied() else {
        tracing::debug!(
            "DataPacket-over-Link: packet addressed to the destination, not the link — ignored"
        );
        return LinkDataOutcome::default();
    };
    let Some(key) = registry.derived_key(&link_id) else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "DataPacket-over-Link: no live link (foreign or expired) — ignored"
        );
        return LinkDataOutcome {
            no_live_link: true,
            ..Default::default()
        };
    };
    let Some(plain) = open_link_data(data, registry, link_id, &key, nonce_tracker, now_ms) else {
        return LinkDataOutcome::default();
    };

    let now = clock.now();
    let mut outcome = LinkDataOutcome {
        opened: Some(link_id),
        ..LinkDataOutcome::default()
    };

    // `LINK-PQ-UPGRADE` §3.2 item 2: anything but Link control and the
    // upgrade's own context is payload, and an `ANNOUNCE` is not admitted
    // after it.
    if !matches!(
        data.context,
        min_packet::CONTEXT_KEEPALIVE
            | min_packet::CONTEXT_LINKCLOSE
            | min_packet::LRRTT_CONTEXT
            | min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE
    ) {
        registry.note_payload(&link_id);
    }

    match data.context {
        min_packet::CONTEXT_KEEPALIVE => {
            on_keepalive(registry, link_id, &plain, now, &mut outcome);
        }
        min_packet::CONTEXT_LINKCLOSE => {
            if plain.as_slice() != link_id.as_slice() {
                tracing::warn!(
                    link_id = %hex::encode(link_id),
                    "LINKCLOSE with invalid payload (proof did not match link_id) — ignored"
                );
                return outcome;
            }
            registry.close(&link_id);
            outcome.closed_link_id = Some(link_id);
            info!(link_id = %hex::encode(link_id), "Link torn down by peer (LINKCLOSE)");
        }
        min_packet::request::REQUEST_CONTEXT => {
            // `PKT-F10d` G1: the caller is the propagation sync. No path registry is created:
            // the served path is exactly one, and `node_loop` decides about it,
            // which knows the node's destinations and config.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Request::unpack(&plain) {
                Ok(req) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        path_hash = %hex::encode(req.path_hash),
                        data_len = req.data.as_ref().map_or(0, |d| d.len()),
                        time_s = req.time_s,
                        "REQUEST received → node_loop"
                    );
                    outcome.request =
                        Some((link_id, min_packet::request::truncated_hash(&plain), req));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "REQUEST payload malformed, drop"
                    );
                }
            }
        }
        min_packet::request::RESPONSE_CONTEXT => {
            // `PKT-F10d` G1: the registry of unfinished requests is held by `node_loop`
            // (one per sync Link); here there is only parsing.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Response::unpack(&plain) {
                Ok(resp) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        request_id = %hex::encode(resp.request_id),
                        response_len = resp.response.as_ref().map_or(0, |r| r.len()),
                        "RESPONSE received → node_loop"
                    );
                    outcome.response = Some((link_id, resp));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "RESPONSE payload malformed, drop"
                    );
                }
            }
        }
        min_packet::CONTEXT_PAIR_ACK => {
            // TASK-170 §3.3: matched against the outbound pairs by the node
            // loop, whoever sent it.
            registry.note_inbound(&link_id, now);
            outcome.pair_ack = Some(plain.to_vec());
        }
        min_packet::CONTEXT_PQ_BUNDLE_REQ => {
            on_pq_bundle_context(registry, link_id, &plain, now, &mut outcome);
        }
        min_packet::identify::LINKIDENTIFY_CONTEXT => {
            on_link_identify(registry, link_id, &plain, now, &mut outcome);
        }
        min_packet::CONTEXT_NONE => {
            on_link_payload(
                registry,
                link_id,
                &plain,
                now,
                store,
                now_ms,
                gate,
                &mut outcome,
            );
        }
        crate::propagation::PROPAGATION_VERDICT_CONTEXT => {
            on_upload_verdict(registry, link_id, &plain, now, &mut outcome);
        }
        min_packet::LRRTT_CONTEXT => {
            on_lrrtt(registry, link_id, &plain, now);
        }
        min_packet::CHANNEL_CONTEXT => {
            on_channel_frame(registry, link_id, &plain, now, &mut outcome);
        }
        min_packet::CHANNEL_PROOF_CONTEXT => {
            on_channel_proof(registry, link_id, &plain, now, &mut outcome);
        }
        other => {
            registry.note_inbound(&link_id, now);
            outcome.unknown_context = Some(other);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                context = format!("0x{:02x}", other),
                "DataPacket-over-Link with unknown context, refresh keepalive and ignore"
            );
        }
    }
    outcome
}

/// Open a packet on the live Link `link_id` under `key`, dropping a replay;
/// `None` drops the packet.
fn open_link_data(
    data: &DataPacket,
    registry: &LinkRegistry,
    link_id: [u8; 16],
    key: &[u8; 64],
    nonce_tracker: &mut NonceTracker,
    now_ms: i64,
) -> Option<Vec<u8>> {
    // S4 (WIRE-CRYPTO-2): non-Resource Link data is decrypted via
    // `open_link` (XChaCha20-Poly1305). `expected_dir` = our rx_dir
    // (anti-reflection): our own packet reflected back carries our tx_dir,
    // so the AEAD tag will not match. key = 64B base from the registry (HKDF inside open_link).
    let expected_dir = registry.get(&link_id).map(|s| s.role.rx_dir())?;
    // S4 replay BEFORE decrypt: nonce_id comes from the 24B AEAD nonce
    // (replacing the trailing HMAC; the tag is now 16B). A captured replay gives the same nonce.
    let Some(nonce24) = min_crypto::link_nonce_of(&data.encrypted_token) else {
        warn!("link data too short for AEAD nonce, drop");
        return None;
    };
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    if nonce_tracker.is_replay(&nonce_id, now_ms) {
        // TASK-367: with two interfaces to one peer every Link packet arrives
        // twice, keepalives included; the copy is routine, not a warning for
        // the week-long journal (TASK-368 stand: 4-6 lines per idle 13 min).
        tracing::debug!(link_id = %hex::encode(link_id), "replay detected on link-data, drop");
        return None;
    }
    // TASK-679: the packet's context byte is in the AAD; a relabel fails the tag.
    let (_flags, plain) = match min_crypto::open_link(
        key,
        &link_id,
        expected_dir,
        data.context,
        &data.encrypted_token,
    ) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = ?e, "open link data failed");
            return None;
        }
    };
    // TASK-197: the nonce is spent only by a packet that opened.
    nonce_tracker.record(nonce_id, now_ms);
    Some(plain)
}

/// `KEEPALIVE`: refresh the Link, and echo a responder's probe.
fn on_keepalive(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    // RNS-2, mirror Link.py:974 + 1149-1153:
    // - responder + probe 0xFF → refresh + echo-reply 0xFE;
    // - reply 0xFE (any role) → refresh, no echo;
    // - initiator + probe 0xFF → ignore WITHOUT refresh (exception
    //   in Link.py::receive: a foreign probe is not a sign of the peer being alive).
    let role = registry.get(&link_id).map(|s| s.role);
    match (role, plain) {
        (Some(crate::link::state::LinkRole::Responder), [crate::link::state::KEEPALIVE_PROBE]) => {
            registry.note_inbound(&link_id, now);
            outcome.keepalive_reply = Some(link_id);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "KEEPALIVE probe received — echo reply"
            );
        }
        (Some(_), [crate::link::state::KEEPALIVE_REPLY]) => {
            registry.note_inbound(&link_id, now);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "KEEPALIVE reply received"
            );
        }
        (Some(crate::link::state::LinkRole::Initiator), [crate::link::state::KEEPALIVE_PROBE]) => {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "KEEPALIVE probe on the initiator side — ignored"
            );
        }
        _ => {
            tracing::warn!(
                link_id = %hex::encode(link_id),
                "KEEPALIVE with invalid payload (expected 0xFF/0xFE) — ignored"
            );
        }
    }
}

/// `CONTEXT_PQ_BUNDLE_REQ`: a request for a PQ bundle, or the "busy" answer to ours.
fn on_pq_bundle_context(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    // ANNOUNCE-A3b: 'give the PQ bundle of this address'. The response is built
    // by node_loop (it needs the node's identity + destinations + a Resource over
    // this same Link), here there is only parsing.
    registry.note_inbound(&link_id, now);
    // TASK-170 §3.0: the context also carries the "busy" answer,
    // told from a request by its first byte.
    if plain.first() == Some(&min_ratchet::pq_bundle::PQ_BUNDLE_BUSY_PREFIX) {
        match min_ratchet::pq_bundle::decode_bundle_busy(plain) {
            Ok(retry_after) => outcome.pq_bundle_busy = Some((link_id, retry_after)),
            Err(e) => warn!(
                link_id = %hex::encode(link_id),
                error = %e,
                "TASK-170: bundle busy answer malformed, drop"
            ),
        }
    } else {
        match min_ratchet::pq_bundle::decode_split_bundle_request(plain) {
            Ok(request) => {
                tracing::debug!(
                    link_id = %hex::encode(link_id),
                    wanted = %hex::encode(request.wanted),
                    part = ?request.want,
                    "A3b: PQ-bundle request received"
                );
                outcome.pq_bundle_request = Some((link_id, request));
            }
            Err(e) => {
                warn!(
                    link_id = %hex::encode(link_id),
                    error = %e,
                    "A3b: PQ-bundle request malformed, drop"
                );
            }
        }
    }
}

/// `LINKIDENTIFY`: the initiator names its key; bind it to the session.
fn on_link_identify(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    // G7: the initiator signed `link_id ‖ pubkey64` with its Ed25519,
    // we validate and (on success) record pubkey64 in the session.
    // Mirror of the `validate_request_proof`-like step in `Link.py:1015-1024`.
    registry.note_inbound(&link_id, now);
    match min_packet::identify::IdentifyProof::unpack(plain) {
        Ok(proof) => match proof.verify(&link_id) {
            // `LINK-PQ-UPGRADE` §5.4: the event follows the binding,
            // and an upgrading or upgraded Link refuses it.
            Ok(()) if registry.note_identified(&link_id, proof.pubkey64) => {
                info!(
                    link_id = %hex::encode(link_id),
                    "Link IDENTIFY accepted (peer pubkey64 bound to session)"
                );
                outcome.identified = Some((link_id, proof.pubkey64));
            }
            Ok(()) => {
                tracing::debug!(
                    link_id = %hex::encode(link_id),
                    "Link IDENTIFY not bound: the Link is upgrading or upgraded"
                );
            }
            Err(e) => {
                warn!(
                    link_id = %hex::encode(link_id),
                    error = %e,
                    "LINK_IDENTIFY verify failed, drop"
                );
            }
        },
        Err(e) => {
            warn!(
                link_id = %hex::encode(link_id),
                error = %e,
                "LINK_IDENTIFY payload malformed, drop"
            );
        }
    }
}

/// `CONTEXT_NONE`: a propagation upload on a propagation Link, otherwise plain data.
#[allow(clippy::too_many_arguments)]
fn on_link_payload(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    store: Option<&min_store::Store>,
    now_ms: i64,
    gate: &crate::propagation::PropagationGate,
    outcome: &mut LinkDataOutcome,
) {
    registry.note_inbound(&link_id, now);
    let kind = registry.get(&link_id).map(|s| s.target_kind);
    match kind {
        Some(crate::link::state::LinkTargetKind::Propagation) => {
            // Who is uploading is known only to the session registry: `LINKIDENTIFY`
            // on this same Link could name the uploader's key.
            let (policy, withheld) = gate.for_link_uploader(
                registry.verified_identity(&link_id),
                registry.classic_peer_core(&link_id),
            );
            outcome.peer_core_classic_withheld = withheld;
            let (ingest, verdict) =
                handle_propagation_data(plain, store, now_ms, policy, &mut gate.stamp_work());
            outcome.propagation_ingest = ingest;
            outcome.upload_verdict_out = verdict.map(|verdict| (link_id, verdict));
        }
        _ => {
            // SEC-7: plaintext payload is not written to release logs (≥INFO).
            tracing::debug!(
                link_id = %hex::encode(link_id),
                text_len = plain.len(),
                "data over link"
            );
        }
    }
}

/// The propagation node's verdict on our upload.
fn on_upload_verdict(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    // `PKT-F10b-UPLOAD-REJECT-SILENT` + `PROP-UPLOAD-DELIVERED-ON-
    // TRANSPORT-PROOF` (client half): the node named the outcome of our
    // upload. Mirror of `LXMRouter.propagation_transfer_signalling_packet`
    // (`LXMRouter.py:2498-2511`). The decision on the queue entry is made by
    // `node_loop`; here there is only parsing.
    registry.note_inbound(&link_id, now);
    match crate::propagation::decode_upload_verdict(plain) {
        Some(verdict) => {
            match verdict {
                crate::propagation::UploadVerdict::Accepted => info!(
                    link_id = %hex::encode(link_id),
                    "propagation node accepted our upload for storage"
                ),
                crate::propagation::UploadVerdict::Rejected(reject) => warn!(
                    link_id = %hex::encode(link_id),
                    code = format!("0x{:02X}", reject.to_byte()),
                    "propagation node rejected our upload"
                ),
            }
            outcome.upload_verdict_in = Some((link_id, verdict));
        }
        None => warn!(
            link_id = %hex::encode(link_id),
            len = plain.len(),
            "upload-verdict with an unparsed body — ignored"
        ),
    }
}

/// TASK-22, `CHANNEL`: a frame for the Link's Channel (`Link.py:1165-1173`).
fn on_channel_frame(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    registry.note_inbound(&link_id, now);
    match registry.channel_receive(&link_id, plain) {
        Some(received) => {
            outcome.channel_messages = received.messages;
            outcome.channel_proof = received.proof;
        }
        None => {
            outcome.channel_not_open = true;
            tracing::debug!(
                link_id = %hex::encode(link_id),
                "channel frame on a Link with no open channel, dropped unproved"
            );
        }
    }
}

/// TASK-22, `CHANNEL_PROOF`: the peer proved a frame of our Channel.
fn on_channel_proof(
    registry: &mut LinkRegistry,
    link_id: [u8; 16],
    plain: &[u8],
    now: std::time::Instant,
    outcome: &mut LinkDataOutcome,
) {
    registry.note_inbound(&link_id, now);
    match registry.channel_proved(&link_id, plain) {
        Ok(proved) => outcome.channel_proved = proved,
        Err(e) => tracing::debug!(
            link_id = %hex::encode(link_id),
            error = %e,
            "channel proof malformed, dropped"
        ),
    }
}

/// `LRRTT`: the initiator's measured handshake RTT.
fn on_lrrtt(registry: &mut LinkRegistry, link_id: [u8; 16], plain: &[u8], now: std::time::Instant) {
    // RNS-C2-S3b: the peer (initiator) sent a measured handshake RTT
    // (`Link.py:440`). Decode, then store in the session (feeds the Resource
    // retransmission). bad decode = ignore and keep the link: the packet was decrypted
    // (AEAD-authentic), but the payload is malformed, so only the value is dropped;
    // the link stays alive (note_inbound has already refreshed the keepalive).
    registry.note_inbound(&link_id, now);
    match min_packet::decode_rtt(plain) {
        Ok(rtt) if rtt.is_finite() && rtt >= 0.0 => {
            registry.note_rtt(&link_id, rtt);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                rtt_s = rtt,
                "LRRTT received — link RTT recorded"
            );
        }
        Ok(bad) => {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                rtt_s = bad,
                "LRRTT with invalid RTT (neg/nan/inf), ignore + keep-link"
            );
        }
        Err(e) => {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                error = %e,
                "LRRTT decode failed, ignore + keep-link"
            );
        }
    }
}

/// Link propagation push after the link-layer decrypt. **C-S2 SEC-3:**
/// the plaintext is parsed as the outer envelope header:
/// - parsed (`0xC0 || ver=3|4`) → ingest opaque WITHOUT parsing the LXMF
///   (the node must not see content even via the Link path);
/// - `0xC0` but not an envelope → legacy plain batch or a burned version, drop;
/// - otherwise → unknown dispatch, drop.
///
/// **Payment (`PKT-F10b`) is checked inside `ingest_propagation_envelope`**
/// on the envelope bytes, without decryption. `policy` brings in the decision
/// 'this uploader is already admitted by the operator', because only the caller
/// knows it: the name is proven by `LINKIDENTIFY` on the same Link.
///
/// Returns `(receive outcome, what to name to the uploader)`. The packet is built by
/// `node_loop`: it has the transport and the session role, and this function has neither.
/// The verdict `None` = nothing to reply (not our upload, or a storage failure which
/// the client must read as 'retry', not as an outcome).
/// Outcome `None` = the case never reached `ingest_propagation_envelope`
/// (`PROP-PEER-SYNC-INSTRUMENT`: only parsed envelopes are counted).
pub(super) fn handle_propagation_data(
    plain: &[u8],
    store: Option<&min_store::Store>,
    now_ms: i64,
    policy: crate::propagation::IngestPolicy,
    work: &mut crate::propagation::StampWorkBudget,
) -> (
    Option<crate::propagation::IngestOutcome>,
    Option<crate::propagation::UploadVerdict>,
) {
    let Some(store) = store else {
        warn!("propagation link-data without store — drop");
        return (None, None);
    };
    let prefix_match = matches!(
        plain.first(),
        Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
    );
    if min_crypto::propagation::parse_envelope_outer(plain).is_ok() {
        let outcome =
            crate::propagation::ingest_propagation_envelope(store, plain, now_ms, policy, work);
        tracing::debug!(?outcome, "Link-propagation envelope ingested (opaque)");
        (Some(outcome), outcome.verdict())
    } else if prefix_match {
        warn!(
            "Link-propagation: 0xC0 did not parse as an envelope (legacy batch / burnt ver) — drop"
        );
        // The bytes came over the Link, so there IS somewhere to reply: this is an upload,
        // just an unusable one. Silence here would be the same defect as on an
        // unpaid envelope.
        (
            None,
            Some(crate::propagation::UploadVerdict::Rejected(
                crate::propagation::UploadReject::InvalidData,
            )),
        )
    } else {
        warn!("Link-propagation: unknown dispatch prefix, drop");
        // This is not an upload at all — replying 'your envelope is unusable' to
        // someone else protocol would mean asserting what we do not know about those bytes.
        (None, None)
    }
}
