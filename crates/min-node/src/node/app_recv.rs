// SPDX-License-Identifier: Apache-2.0
//! Application receive: turning a decrypted body into an LXMF event or a receipt, roster invites and secure app bodies.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

pub(super) fn emit_lxmf_or_apply_receipt(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    lxmf: crate::events::LxmfOutcome,
) {
    // TASK-498: spooled for the unlock, which applies it through here.
    if lxmf.deferred {
        return;
    }
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if is_meta {
        // TASK-700: a marked message with no body was emptied to nothing that
        // has a place to be shown (a group message, an edit, a receipt): no
        // row was written, and the user is told nothing. Before the channel
        // branch, as the channel tag survives the emptying.
        if lxmf.not_understood_meta {
            debug!("a meta message this build does not understand — dropped");
            return;
        }
        // MSGR-DELIVERY (SIM-FIND-8): confirmation of delivery of our message.
        // It comes FIRST among the meta branches and always `return`s — the ACK must neither
        // land in the history nor (above all) generate a reply ACK: a loop of two
        // nodes endlessly confirming confirmations would easily arise.
        if let Some(msg_hash) = lxmf.delivery_ack {
            apply_incoming_delivery_ack(tx, store, lxmf.source_hash, msg_hash);
            return;
        }
        if let Some(file_id) = lxmf.file_got {
            apply_incoming_file_got(clock, tx, store, lxmf.source_hash, file_id);
            return;
        }
        if !lxmf.heard.is_empty() {
            apply_incoming_heard(clock, tx, store, lxmf.source_hash, lxmf.heard);
            return;
        }
        if let Some(read_to_f64) = lxmf.read_to {
            let now = clock.unix_ms_i64();
            match store.outbox_mark_read_to(lxmf.source_hash, read_to_f64, now) {
                // TASK-541: a receipt that marked no row changes nothing the
                // UI shows; the reliable lane is unbounded, so a foreign
                // node must not choose how many of these there are.
                // TASK-834: info, as each step of the read tick.
                Ok(0) => info!(
                    peer = %hex::encode(lxmf.source_hash),
                    "read receipt marked nothing"
                ),
                Ok(count) => {
                    info!(
                        peer = %hex::encode(lxmf.source_hash),
                        count,
                        "read receipt applied"
                    );
                    emit(
                        tx,
                        NodeEvent::ReadReceiptApplied {
                            peer_hash: lxmf.source_hash,
                            read_to_f64,
                            count,
                        },
                    )
                }
                Err(e) => warn!(error = %e, "outbox_mark_read_to failed (read-receipt drop)"),
            }
            return;
        }
        if let Some(r) = lxmf.reaction {
            apply_incoming_reaction(
                tx,
                store,
                lxmf.source_hash,
                r,
                lxmf.timestamp,
                clock.unix_ms_i64(),
            );
            return;
        }
        // MSGR-EDITDEL B3: the peer author edits its previously sent message.
        // Applied to the inbox (our copy of their message). SEC-5 fired: edit_ref
        // zeroed on !verified in from_parsed → only the verified one reaches here.
        if let Some(e) = lxmf.edit_ref {
            let now = clock.unix_ms_i64();
            let bytes = e.new_content.as_bytes().to_vec();
            // TASK-436: the later edit by its own stamp wins; one that
            // came before its message is held for it.
            match store.inbox_set_edit(lxmf.source_hash, e.target_ts, &bytes, lxmf.timestamp, now) {
                // TASK-541: 0 = older than the applied edit, the message is
                // deleted, or it is not here and the edit is held for it —
                // a held edit is announced with its message
                // (`applied_edit_event`). Nothing to tell now, as for a read
                // receipt that marked nothing.
                Ok(0) => debug!("edit changed no row"),
                Ok(count) => emit(
                    tx,
                    NodeEvent::EditApplied {
                        peer_hash: lxmf.source_hash,
                        target_ts_f64: e.target_ts,
                        new_content: bytes,
                        edit_at_ms: now,
                        count,
                    },
                ),
                Err(err) => warn!(error = %err, "inbox_set_edit failed (edit drop)"),
            }
            return;
        }
        // TASK-417: the peer deletes a message of this chat: its own
        // (`del_t`) or ours (`del_r`). Erased only in the chat with the
        // source, so nobody else's request reaches another chat.
        if let Some(target_ts) = lxmf.delete_target_ts {
            let target = min_store::erase::ChatMessage::ReceivedAt(target_ts);
            super::delete::apply_incoming(clock, tx, store, lxmf.source_hash, target);
            return;
        }
        if let Some(target_ts) = lxmf.delete_received_ts {
            let target = min_store::erase::ChatMessage::SentAt(target_ts);
            super::delete::apply_incoming(clock, tx, store, lxmf.source_hash, target);
            return;
        }
        // MSGR-TYPING: a meta marker — fire the event, do not write to the store. SEC-5
        // ensures that unverified typing is zeroed before this point.
        if lxmf.typing {
            emit(
                tx,
                NodeEvent::TypingReceived {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // SCRSEC-2 A: the peer sent a screen policy (min:noss). Persist + FLAG_
        // SECURE — on the UI side. SEC-5 ensures verified-only up to here.
        if let Some(no_screenshot) = lxmf.noss {
            emit(
                tx,
                NodeEvent::ScreenPolicyReceived {
                    peer_hash: lxmf.source_hash,
                    no_screenshot,
                    // FWD-POLICY: no key (old client) ⇒ "did not ask".
                    no_forward: lxmf.nofwd.unwrap_or(false),
                },
            );
            return;
        }
        // FWD-POLICY (unit 15): a packet with ONLY `min:nofwd` (without
        // `min:noss`) does not become an intentional event. Emitting it would mean
        // with `no_screenshot: false`, that is, silently CLEARING from the peer a screenshot
        // policy it had not touched. Our sender always sends both flags
        // in one packet; a single flag is a foreign implementation, and it
        // gets an honest silent drop, not a side effect. In the inbox it
        // will not get there: `carries_meta_payload` knows about `nofwd`.
        // MSGR-PROFILE (unit 16): the peer sent a micro-avatar (min:avatar).
        // Like the policy, it is an event, not an inbox row: the contact's photo lives
        // in their card, not in the correspondence.
        // TASK-402: the version of a contact's photo was taken by the secure
        // receive (`ingest_secure_app_body`); nothing to show here.
        if lxmf.photo.is_some() {
            return;
        }
        if let Some(avatar) = lxmf.avatar.clone() {
            emit(
                tx,
                NodeEvent::AvatarReceived {
                    peer_hash: lxmf.source_hash,
                    avatar,
                },
            );
            return;
        }
        // TASK-619: the peer's profile over the pair. An event, as the
        // avatar: the UI keeps the contact's name and status.
        if let Some(bytes) = lxmf.profile.as_deref() {
            let profile = crate::profile::decode(bytes);
            emit(
                tx,
                NodeEvent::ProfileReceived {
                    peer_hash: lxmf.source_hash,
                    name: profile.name,
                    status: profile.status,
                    sent_at: lxmf.timestamp,
                },
            );
            return;
        }
        // TASK-361: the peer asks for a pair bug report (min:diag_pair). The
        // UI asks its user; nothing is stored.
        if let Some(code) = lxmf.diag_pair {
            // TASK-836: an owed request goes again until proved; the
            // person is asked once.
            if !super::owed::first_seen(
                store,
                me,
                lxmf.source_hash,
                super::owed::Kind::DiagPair,
                lxmf.timestamp,
            ) {
                debug!("TASK-836: a bug-report request seen before — dropped");
                return;
            }
            emit(
                tx,
                NodeEvent::DiagPairRequested {
                    peer_hash: lxmf.source_hash,
                    code,
                },
            );
            return;
        }
        // SCRSEC-2 notification: the peer took a screenshot (min:ss_taken).
        if lxmf.ss_taken {
            // TASK-836: an owed notice goes again until proved; each
            // screenshot is told once, whatever order the copies come in.
            if !super::owed::first_seen(
                store,
                me,
                lxmf.source_hash,
                super::owed::Kind::Screenshot,
                lxmf.timestamp,
            ) {
                debug!("TASK-836: a screenshot notice seen before — dropped");
                return;
            }
            emit(
                tx,
                NodeEvent::ScreenshotTaken {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // GROUP-leave-wire S2: a member leaves the roster. Am I the owner R?
        // Is the sender the real member R? If so → roster_remove_member +
        // RosterMemberLeft. Mirror C-S2 forge-protection: mismatch/unknown
        // → silent drop (the attacker gets no UI event and moves no state).
        if let Some(roster_id_hex) = lxmf.roster_leave.as_deref() {
            apply_incoming_roster_leave(tx, store, me, lxmf.source_hash, roster_id_hex);
            return;
        }
        // GROUP-remove-wire S2: owner R removed a member. Is sender == owner?
        // If member == me → roster_delete + RosterRemovedSelf; otherwise →
        // roster_remove_member + RosterMemberRemoved. Forge → silent drop.
        if let Some(rr) = lxmf.roster_remove.as_ref() {
            apply_incoming_roster_remove(tx, store, me, lxmf.source_hash, rr);
            return;
        }
        // `ONBOARD-3` join-wire: someone who joined by link asks the owner to
        // make them a member. The roster_id travels as a paired channel tag, and
        // a lone signature is not written at all (`encode_payload`), so without
        // `channel_id` this is a foreign implementation — drop. A forgery / a foreign
        // roster / a non-owner / a core-only sender → silent drop inside
        // `apply_incoming_roster_join` (mirror of rost_leave); SEC-5 zeroed the
        // signature for !verified earlier. The branch stands BEFORE channel-post:
        // the request carries the same tag; without this branch it would go there and be
        // silently dropped as a "non-owner post".
        if let Some(sig) = lxmf.roster_join_sig.as_ref() {
            if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
                if crate::roster_join::apply_incoming_roster_join(
                    store,
                    me,
                    lxmf.source_hash,
                    roster_id_hex,
                    sig,
                    clock.unix_ms_i64(),
                )
                .is_some()
                {
                    emit(
                        tx,
                        NodeEvent::RosterMemberJoined {
                            roster_id_hex: roster_id_hex.to_string(),
                            member_source_hash: lxmf.source_hash,
                        },
                    );
                }
            }
            return;
        }
        // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushed a signed
        // invite (min:rost_inv) straight to us. SEC-5 has already nulled the
        // field for an unverified sender (`LxmfOutcome::from_parsed`); the
        // rest of the gate is in `apply_incoming_roster_invite`. The store is
        // not mutated: consent comes from the UI via `NodeApi::roster_accept`.
        if let Some(blob) = lxmf.roster_invite_blob.as_ref() {
            apply_incoming_roster_invite(tx, store, lxmf.source_hash, blob, clock.unix_ms_i64());
            return;
        }
    }
    // MSGR-CHANNEL C-S2: channel post (min:channel set). Resolve the roster
    // in the local store; the sender check (source_hash == hash of
    // roster.owner_identity) protects against forgery — an attacker cannot pass off
    // its own DM as an owner post under the roster_id tag. An unknown roster /
    // a non-owner sender ⇒ silent drop (NOT emitted — the UI does not see
    // garbage). The verified flag is ALREADY ensured by SEC-5 from_parsed (unverified
    // ⇒ channel_id zeroed).
    if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
        if let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) {
            match store.roster_get(&roster_id) {
                Ok(Some(row)) => {
                    if let Ok(owner_pub) =
                        min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity)
                    {
                        // S8c: owner_identity = hybrid (2016B) ⇒ BOUND ⇒
                        // lxmf_dest_hash_of = binding delivery-dest.
                        // source_hash = the sender's delivery-dest → we compare with
                        // the owner's delivery-dest, not with its identity hash.
                        if lxmf_dest_hash_of(&owner_pub) == lxmf.source_hash {
                            // R-S4 persistence: write INTO roster_posts BEFORE emit.
                            // INSERT OR IGNORE removes duplicates in the fan-out
                            // by several paths. ts_unix → SystemTime::now
                            // (an approximation of `received_at_ms`); ts_f64 = the wire
                            // timestamp (for UI sort and dedup).
                            let now_ms = clock.unix_ms_i64();
                            // TASK-383: a relayed post is keyed by its author too — the owner
                            // signs every member's post, and the copy carries the author's stamp.
                            let rel_from = lxmf
                                .relayed_from
                                .as_deref()
                                .and_then(|author| hex::decode(author).ok())
                                .unwrap_or_default();
                            match store.roster_post_insert(
                                &roster_id,
                                &lxmf.source_hash,
                                &rel_from,
                                &lxmf.content,
                                lxmf.timestamp,
                                now_ms,
                            ) {
                                // TASK-383: a copy of a post already kept (a resend, a second
                                // relay): the feed was told about it once.
                                Ok(0) => {
                                    if let Some(sink) = tx {
                                        sink.note_lxmf_duplicate_received();
                                    }
                                    return;
                                }
                                Ok(_) => {}
                                Err(e) => warn!(
                                    error = %e,
                                    roster = %roster_id_hex,
                                    "roster_post_insert failed (post will still be emitted)"
                                ),
                            }
                            // MSGR-GROUP G-S1: rel_from is valid ONLY if it
                            // matches a real member of the roster. Otherwise
                            // drop the attribution (forward-compat must not break on
                            // garbage). The member lookup without a separate store call is
                            // moved below — here we just propagate the hex for the UI.
                            let relayed_from_hex = lxmf.relayed_from.clone();
                            emit(
                                tx,
                                NodeEvent::ChannelPostReceived {
                                    roster_id_hex: roster_id_hex.to_string(),
                                    source_hash: lxmf.source_hash,
                                    timestamp: lxmf.timestamp,
                                    content: lxmf.content,
                                    relayed_from_hex,
                                    received_at_ms: now_ms,
                                },
                            );
                            return;
                        }
                        warn!(
                            roster = %roster_id_hex,
                            "channel-post sender ≠ owner — forge drop"
                        );
                    } else {
                        warn!(roster = %roster_id_hex, "roster.owner_identity corrupt — drop");
                    }
                }
                Ok(None) => {
                    // The roster is not signed locally: silent drop (a fan-out copy
                    // to a non-our identity / a stale roster).
                }
                Err(e) => warn!(error = %e, "roster_get failed (channel-post drop)"),
            }
            return; // channel tag set → do NOT fall through as an ordinary LxmfReceived
        }
        // An invalid roster_id_hex (the encode-side filter normally catches it, but
        // forward-compat: drop instead of emit-as-DM).
        warn!(roster = %roster_id_hex, "channel_id invalid hex — drop");
        return;
    }
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: a second copy of an already delivered
    // message. The gate stands HERE, at the single point where `LxmfReceived` is emitted,
    // and not at each of the four receive paths: diverging, they would give "a duplicate
    // visible only via Resource" — the very class the receive tail was
    // brought together in `ingest_secure_app_body` (`PKT-F12-mtu-policy`). Meta messages
    // do not reach here (the branches above all `return`), so the flag refers
    // only to bodies — and those are deduplicated by `inbox_insert_full`.
    if lxmf.duplicate {
        if let Some(sink) = tx {
            sink.note_lxmf_duplicate_received();
        }
        return;
    }
    // TASK-812: the row keeps how this copy came, for "Message info".
    if let (Some(id), Some(arrival)) = (lxmf.inbox_id, lxmf.arrival) {
        match store.inbox_set_arrival(id, arrival) {
            Ok(()) => note_arrival(arrival),
            Err(e) => debug!(error = %e, "TASK-812: arrival not recorded"),
        }
    }
    let (reply_to, reply_quote) =
        crate::reply_ref::incoming_quote(store, lxmf.source_hash, lxmf.reply_to, lxmf.reply_quote);
    let held_edit = applied_edit_event(store, lxmf.source_hash, lxmf.timestamp);
    let held_reaction = applied_reaction_event(store, lxmf.source_hash, lxmf.timestamp);
    emit(
        tx,
        NodeEvent::LxmfReceived {
            source_hash: lxmf.source_hash,
            timestamp: lxmf.timestamp,
            title: lxmf.title,
            content: lxmf.content,
            verified: lxmf.verified,
            reply_quote,
            reply_to,
            image: lxmf.image,
            files: lxmf.files,
            file_id: lxmf.file_id,
            file_name: referenced_file_name(store, lxmf.file_id),
            voice: lxmf.voice,
            resource_rhash_hex: lxmf.resource_rhash_hex,
            // TASK-880: the packet that delivered it is the fact; the path
            // table is an estimate for when none was recorded.
            via_relay: lxmf.arrival.map_or(lxmf.via_relay, |a| a.hops > 0),
            // TASK-511: the row's time; a path that wrote none takes now.
            received_at_ms: lxmf.received_at_ms.unwrap_or_else(|| clock.unix_ms_i64()),
            attachments_dropped: lxmf.attachments_dropped,
            arrival: lxmf.arrival,
            disappears: lxmf.disappears,
        },
    );
    if let Some(ev) = held_edit {
        emit(tx, ev);
    }
    if let Some(ev) = held_reaction {
        emit(tx, ev);
    }
}

/// TASK-821 K4: the journal line of a message whose arrival was recorded, so
/// the hardware stand reads how it came without the sealed row. The link
/// is in the literal message: the journal drops a string field it does not
/// know as text, and keeps numbers and booleans.
fn note_arrival(arrival: min_store::inbox::Arrival) {
    use min_store::inbox::ArrivalLink;
    let (hops, mail_node) = (arrival.hops, arrival.mail_node);
    match arrival.link {
        ArrivalLink::Ble => info!(hops, mail_node, "received link=BLE"),
        ArrivalLink::Wifi => info!(hops, mail_node, "received link=WIFI"),
        ArrivalLink::Tcp => info!(hops, mail_node, "received link=TCP"),
    }
}

/// TASK-468: the name of the file a received message refers to, as the
/// files store recorded it on receipt; the event names it so the chat list
/// and a reply's quote have it without a store read of their own.
pub(super) fn referenced_file_name(
    store: &min_store::Store,
    file_id: Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
) -> Option<String> {
    let info = store.file_info(&file_id?).unwrap_or_else(|e| {
        warn!(error = %e, "TASK-468: referenced file unreadable");
        None
    });
    info.map(|f| f.name)
}

/// TASK-436: the edit a just-stored message of `peer` carries, as the event
/// the chat applies an edit by. Only an edit held for the message (it came
/// first) is there at this point: a message is announced once.
pub(super) fn applied_edit_event(
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    lxmf_ts: f64,
) -> Option<NodeEvent> {
    match store.inbox_edit_of(peer, lxmf_ts) {
        Ok(Some((new_content, edit_at_ms))) => Some(NodeEvent::EditApplied {
            peer_hash: peer,
            target_ts_f64: lxmf_ts,
            new_content,
            edit_at_ms,
            count: 1,
        }),
        Ok(None) => None,
        Err(e) => {
            warn!(error = %e, "inbox_edit_of failed (held edit not announced)");
            None
        }
    }
}

/// TASK-836: the reaction a just-stored message of `peer` carries, as the
/// event the chat applies a reaction by. Only a reaction held for the
/// message (it came first) is there at this point, as with
/// [`applied_edit_event`].
pub(super) fn applied_reaction_event(
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    lxmf_ts: f64,
) -> Option<NodeEvent> {
    match store.inbox_their_reaction_of(peer, lxmf_ts) {
        Ok(Some(emoji)) => Some(NodeEvent::ReactionApplied {
            peer_hash: peer,
            target_ts_f64: lxmf_ts,
            emoji,
            side: min_store::ReactionSide::Theirs,
            count: 1,
        }),
        Ok(None) => None,
        Err(e) => {
            warn!(error = %e, "inbox_their_reaction_of failed (held reaction not announced)");
            None
        }
    }
}

/// MSGR-CHANNEL C-S2 helper: hex → 16B roster_id. Return `None` =
/// invalid (drop). `parse_roster_id_hex` itself lives in min-ffi; here it is
/// duplicated as a sync version without alloc for the node-loop hot path.
pub(super) fn parse_roster_id_hex_node(s: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// MSGR-REACT: apply an incoming reaction (side=Theirs) to the store. The target
/// may be in our outbox (the peer reacts to our message) OR in the inbox
/// (the peer self-reacts to its own message, which we received).
/// We try the outbox first — the more frequent scenario. Emits ReactionApplied
/// only when a row took it (TASK-532).
/// MSGR-DELIVERY (SIM-FIND-8): apply an incoming delivery confirmation.
///
/// The `msg_hash` is sent by the recipient AFTER it has decrypted and recorded our
/// message, so the transition goes straight to the terminal `DeliveredLxmf` — "it lies
/// with the addressee", not "the bytes arrived".
///
/// Idempotence (SIM-FIND-4 class): `outbox_mark_delivered` does not downgrade
/// the status (`WHERE status IN (...)`), so a duplicate ACK is a silent no-op. The event
/// is emitted again all the same: it is unambiguous (`Delivered`), and the UI applies it
/// idempotently; keeping silent would be worse — the first event could be lost at the
/// seam with a UI restart.
///
/// An unknown `msg_hash` (the row was cleaned by retention, or an ACK for someone else's) —
/// debug and exit, without an error: this is not an anomaly but a normal race with the GC.
///
/// Returns the row the ACK closed.
/// `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`: the snapshot of pubkey halves for
/// `on_link_message`, which the `spawn_blocking` closure must carry
/// `'static`.
///
/// Previously the snapshot was built over the **whole** path table for each incoming
/// `CONTEXT_RATCHET` packet — before any authentication, the ceiling
/// `MAX_KNOWN_DESTINATIONS` = 4096 (`min-path/src/lib.rs`). The comment in
/// place justified it with "the table is small". That is true only because of the scene:
/// the cap of 4096 is exactly what lets it grow that large.
///
/// The premise on which the narrowing to ONE record rests: `peer_pub_lookup` is
/// queried in exactly one place — `check_identity_binding`, and all three of its
/// callers (`RESPONSE_AND_KP`, `WELCOME`, `complete_rekey`
/// in `ratchet_session.rs`) take `peer_dest` from `link_to_dest[link_id]`, that is,
/// from the same `dest_for_link` as here. The `BUNDLE_REQUEST` arm, which only
/// sets up this link, does not touch `peer_pub_lookup` at all.
///
/// If the premise went stale, the lookup would return `None`, which `check_identity_binding`
/// reads as "the peer has not announced an identity" and kills the session. So at the site
/// stands a miss counter with `warn!`: this cannot degenerate silently.
///
/// TASK-365: a first contact may finish the Link upgrade before its announce
/// lands, so the table has no record yet; the identity the upgrade proved
/// stands in for it ([`LinkRegistry::proved_identity`]).
pub(super) fn ratchet_peer_pub_snapshot(
    path_table: &PathTable,
    links: &LinkRegistry,
    peer_dest: Option<[u8; ADDRESS_LEN]>,
) -> HashMap<[u8; ADDRESS_LEN], [u8; 32]> {
    peer_dest
        .and_then(|dest| {
            path_table
                .get(&dest)
                .map(|e| e.public_identity.sign_pub_bytes())
                .or_else(|| links.proved_identity(&dest).map(|id| id.sign_pub_bytes()))
                .map(|sign_pub| (dest, sign_pub))
        })
        .into_iter()
        .collect()
}

/// TASK-338: the recipient of a file says it has it whole. The store
/// records it only when the file went to that address; a claim about any
/// other file changes nothing.
pub(super) fn apply_incoming_file_got(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    file_id: [u8; min_lxmf::FILE_REF_ID_LEN],
) {
    match store.file_ack_record(&file_id, &peer, clock.unix_ms_i64()) {
        Ok(true) => emit(tx, NodeEvent::FileDownloadedByPeer { file_id, peer }),
        Ok(false) => debug!(
            peer = %hex::encode(peer),
            file_id = %hex::encode(file_id),
            "TASK-338: \"downloaded\" for a file not sent to this peer, or again — ignored",
        ),
        Err(e) => warn!(error = %e, "TASK-338: file_ack_record failed"),
    }
}

/// TASK-426: the peer started our voice notes with these stamps. Only the
/// chat with the source is touched: the store matches rows to that peer.
pub(super) fn apply_incoming_heard(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    heard: Vec<f64>,
) {
    match store.outbox_mark_heard(peer_hash, &heard, clock.unix_ms_i64()) {
        // TASK-551: a receipt that marked no voice note changes nothing the
        // UI shows; the reliable lane is unbounded, so a foreign node must
        // not choose how many of these there are (TASK-541).
        Ok(0) => debug!("TASK-426: heard receipt marked nothing"),
        Ok(count) => emit(
            tx,
            NodeEvent::HeardReceiptApplied {
                peer_hash,
                heard,
                count,
            },
        ),
        Err(e) => warn!(error = %e, "TASK-426: outbox_mark_heard failed (heard-receipt drop)"),
    }
}

pub(super) fn apply_incoming_delivery_ack(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    msg_hash: [u8; 16],
) -> Option<i64> {
    let found = match store.outbox_by_msg_hash(&msg_hash, &peer_hash) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: lookup by msg_hash failed — ACK lost");
            return None;
        }
    };
    let Some((outbox_id, send_id)) = found else {
        debug!(
            peer = %hex::encode(peer_hash),
            msg_hash = %hex::encode(msg_hash),
            "MSGR-DELIVERY: ACK for an unknown row (retention/foreign) — ignored",
        );
        return None;
    };
    if let Err(e) = store.outbox_mark_delivered(outbox_id, min_store::outbox::ProofKind::Lxmf) {
        warn!(error = %e, outbox_id, "MSGR-DELIVERY: mark_delivered failed");
        return None;
    }
    debug!(
        peer = %hex::encode(peer_hash),
        outbox_id,
        "MSGR-DELIVERY: delivered (recipient's ACK)",
    );
    if let Some(send_id) = send_id {
        emit(
            tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Delivered {
                    kind: ProofKind::Lxmf,
                },
            },
        );
    }
    Some(outbox_id)
}

/// TASK-508 (3): the peer's reaction, sent at `stamp` (its LXMF stamp,
/// seconds), applied in the order of the stamps rather than of arrival. An
/// older one that arrives late changes nothing and tells the UI nothing, nor
/// does one whose target no message of the chat carries (TASK-532). TASK-836:
/// one whose message is not here yet is held for it, and told when the
/// message comes ([`applied_reaction_event`]); `now_ms` bounds the hold.
pub(super) fn apply_incoming_reaction(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    reaction: min_lxmf::ReactionRef,
    stamp: f64,
    now_ms: i64,
) {
    use min_store::inbox::TheirReaction;
    let ts = reaction.target_ts;
    let stamp_ms = (stamp * 1_000.0) as i64;
    let count = match store.apply_their_reaction(peer_hash, ts, &reaction.emoji, stamp_ms, now_ms) {
        Ok(TheirReaction::Applied(rows)) => rows,
        // TASK-532: no row took it, so the UI has nothing to change; and the
        // reliable lane is unbounded, so a foreign node must not choose how
        // many of these events there are.
        Ok(TheirReaction::NotFound) => {
            tracing::debug!(target_ts = ts, "reaction target not found (legacy/no ts)");
            return;
        }
        Ok(TheirReaction::Held) => {
            tracing::debug!(target_ts = ts, "TASK-836: reaction held for its message");
            return;
        }
        Ok(TheirReaction::Stale) => {
            tracing::debug!(
                target_ts = ts,
                "a later reaction by its stamp is applied — ignored"
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, "apply_their_reaction failed (incoming react drop)");
            return;
        }
    };
    emit(
        tx,
        NodeEvent::ReactionApplied {
            peer_hash,
            target_ts_f64: ts,
            emoji: reaction.emoji,
            side: min_store::ReactionSide::Theirs,
            count,
        },
    );
}

/// GROUP-leave-wire S2: apply an incoming roster-leave. Mirror of C-S2
/// forge protection — silent drop on any mismatch (the attacker will not get a
/// UI event and moves no state). Am I the owner R, and is the sender the real member R?
/// R → roster_remove_member + RosterMemberLeft.
pub(super) fn apply_incoming_roster_leave(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    roster_id_hex: &str,
) {
    let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_leave drop)");
            return;
        }
    };
    // Am I the owner R? If the roster is local but I am not the owner — silent drop
    // (I am simply a member; leave must go to the owner, not to a member). S8c:
    // owner_identity = 2016B hybrid; matching by the core prefix [..64].
    if row.owner_identity.get(..64) != Some(&me.public().to_bytes()[..]) {
        return;
    }
    // Is the sender the real member R? Compare the 16B hash via PublicIdentity.
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_leave drop)");
            return;
        }
    };
    let matched = members.into_iter().find_map(|m| {
        // S8c: member_identity = hybrid (2016B) ⇒ from_hybrid_bytes gives a BOUND
        // identity, lxmf_dest_hash_of = the binding address = the sender's source_hash.
        let pk = min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity).ok()?;
        // source_hash = the sender's delivery-dest → we compare the member's dest-hash.
        (lxmf_dest_hash_of(&pk) == source_hash).then_some(m.member_identity)
    });
    let Some(member_identity) = matched else {
        return;
    };
    if let Err(e) = store.roster_remove_member(&roster_id, &member_identity) {
        warn!(error = %e, "roster_remove_member failed (rost_leave drop)");
        return;
    }
    emit(
        tx,
        NodeEvent::RosterMemberLeft {
            roster_id_hex: roster_id_hex.to_string(),
            member_source_hash: source_hash,
        },
    );
}

/// GROUP-remove-wire S2: apply an incoming roster-remove. Mirror of C-S2
/// forge protection. sender == hash(owner) — mandatory. If member ==
/// me (by the 64B pubkey, NOT the 16B hash — collision risk) → roster_delete +
/// RosterRemovedSelf; otherwise → roster_remove_member + RosterMemberRemoved.
pub(super) fn apply_incoming_roster_remove(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    rr: &min_lxmf::RosterRemoveRef,
) {
    let Some(roster_id) = parse_roster_id_hex_node(&rr.roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_remove drop)");
            return;
        }
    };
    let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity) {
        Ok(p) => p,
        Err(_) => {
            warn!("roster.owner_identity corrupt (rost_remove drop)");
            return;
        }
    };
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_remove drop)");
            return;
        }
    };
    // `ROSTER-REMOVE-RECV-IDHASH`: we compare the owner's **delivery-dest**, not
    // its identity hash. The `source_hash` of an incoming LXMF is the address of the
    // sender's `lxmf/delivery` (`min_lxmf::lxmf_source_hash`), while
    // `PublicIdentity::hash()` is the hash of the keys themselves. They cannot match by
    // construction (`dest = SHA-256(name_hash ‖ identity_hash)`), so here EVERY incoming
    // roster-remove was silently dropped, regardless of the sender.
    // The neighbouring receivers — `apply_incoming_roster_leave` and channel-post —
    // compare dest-hash; exactly this site diverged.
    //
    // `ROSTER-ADMIN-REMOVE-DEAD`: ONLY the owner was accepted, so
    // `RosterRole::Admin` lived in the model and the UI, but on the wire it meant nothing —
    // not one recipient applied an admin-remove. Now the sender's role is
    // resolved honestly: the owner pin, otherwise the role of its row in the roster,
    // otherwise (not recognised by anyone) — drop.
    let Some(actor_role) = roster_actor_role(&owner_pub, &members, source_hash) else {
        return;
    };
    let Some(member_identity) = parse_member_identity_hex(&rr.member_identity_hex) else {
        return;
    };
    // The target's role — from the same table; we resolve ourselves by our own row
    // (`row.my_role`), it may be absent from `roster_list_members`.
    let target_role = if member_identity == me.public().to_bytes() {
        roster_role_as_role(row.my_role)
    } else {
        match members
            .iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
        {
            Some(m) => roster_role_as_role(m.role),
            None => return, // the target is not in the roster — nothing to apply
        }
    };
    // The hierarchy — the same matrix as for groups: "who may exclude whom" cannot
    // answer differently in two subsystems of one application. `Kick`
    // does not look at openness/kind; ctx here is formal.
    if !crate::roles::can(
        actor_role,
        crate::roles::Action::Kick,
        Some(target_role),
        crate::roles::GroupCtx {
            openness: crate::roles::Openness::Closed,
            kind: crate::roles::GroupKind::Group,
        },
    ) {
        warn!(
            source = %hex::encode(source_hash),
            roster = %rr.roster_id_hex,
            ?actor_role,
            ?target_role,
            "roster remove: sender may not exclude this target — drop",
        );
        return;
    }
    // S8c: the wire member_identity = 64B core (matching), the roster stores 2016B
    // hybrid. Self-check by core; for another's — resolve the full stored identity
    // by the core prefix and delete it (the SQL match runs on the full bytes).
    if member_identity == me.public().to_bytes() {
        if let Err(e) = store.roster_delete(&roster_id) {
            warn!(error = %e, "roster_delete self failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterRemovedSelf {
                roster_id_hex: rr.roster_id_hex.clone(),
            },
        );
    } else {
        // The target row was already found when its role was resolved; take it from there, not
        // via a second query to the store.
        let Some(target) = members
            .into_iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
            .map(|m| m.member_identity)
        else {
            return;
        };
        if let Err(e) = store.roster_remove_member(&roster_id, &target) {
            warn!(error = %e, "roster_remove_member failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterMemberRemoved {
                roster_id_hex: rr.roster_id_hex.clone(),
                member_identity_hex: rr.member_identity_hex.clone(),
            },
        );
    }
}

/// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: match the MLS credentials of the group's
/// members to their LXMF addresses by the **announce-verified** `path_table`.
///
/// In our convention the credential is the raw Ed25519 pubkey (`Identity::
/// from_min_identity`), and the announce is signed with this same key, so the pair
/// "key ↔ address" is proven here, not assumed. Whoever is not in `path_table`
/// is simply absent from the answer: the map is supplemented when he announces.
pub(super) fn resolve_members_via_path_table(
    path_table: &PathTable,
    credentials: &[Vec<u8>],
) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
    credentials
        .iter()
        .filter_map(|cred| member_delivery(path_table, cred).map(|(dest, _)| (dest, cred.clone())))
        .collect()
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: the single point where a divergence
/// becomes an event for the UI. Both receive arms — single-packet and Resource —
/// call it, so that the diagnosis does not diverge between them.
///
/// Before this, `SessionDesyncDetected` was emitted by nobody: the restore LR signal was
/// deliberately withdrawn (no way to bind it to the peer's identity; see `link::restore`), and
/// no replacement appeared. Real drift is visible precisely here — on a session
/// established through identity binding.
/// TASK-177: the peer's state was rolled back ([`RatchetAction::StaleSender`]).
/// Its session is dropped already; a new one starts at once, so the peer's
/// next messages go under fresh keys instead of reusing spent ones.
pub(super) async fn start_over_with_stale_sender<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if let Some(sink) = events_tx {
        sink.note_ratchet_stale_sender();
    }
    warn!(
        peer = %hex::encode(dest_hash),
        "TASK-177: peer sealed a new message under a spent generation \
         (rolled-back state) — new session",
    );
    command::request_secure_session(dest_hash, me, transport, events_tx, state).await;
}

pub(super) fn emit_session_desync(
    tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    peer_credential_pk: Vec<u8>,
    own_epoch: u64,
    peer_epoch: u64,
) {
    warn!(
        peer = %hex::encode(dest_hash),
        own_epoch,
        peer_epoch,
        "A-S1: session diverged — several messages in a row did not open",
    );
    emit(
        tx,
        NodeEvent::SessionDesyncDetected {
            peer_hash: dest_hash,
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        },
    );
}

/// `ROSTER-ADMIN-REMOVE-DEAD`: roster role → rights-matrix role. The names
/// coincide, and the matrix must be one: the question "who may exclude whom"
/// cannot answer differently in a group and in a roster.
pub(super) fn roster_role_as_role(r: min_store::roster::RosterRole) -> crate::roles::Role {
    match r {
        min_store::roster::RosterRole::Owner => crate::roles::Role::Owner,
        min_store::roster::RosterRole::Admin => crate::roles::Role::Admin,
        min_store::roster::RosterRole::Member => crate::roles::Role::Member,
    }
}

/// The role of the sender of an incoming roster action by its `source_hash`
/// (delivery-dest). The owner — by a pin against `roster.owner_identity`; otherwise
/// the sender's row in the member list. `None` = the sender is not recognised either as
/// the owner or as a member ⇒ fail-closed drop.
///
/// It is the delivery-dest that is checked, not `PublicIdentity::hash()`: the source_hash
/// of an incoming LXMF is the address on which the sender listens (see the neighbouring
/// comment about `ROSTER-REMOVE-RECV-IDHASH`).
pub(super) fn roster_actor_role(
    owner_pub: &min_identity::PublicIdentity,
    members: &[min_store::roster::MemberRow],
    source_hash: [u8; ADDRESS_LEN],
) -> Option<crate::roles::Role> {
    if lxmf_dest_hash_of(owner_pub) == source_hash {
        return Some(crate::roles::Role::Owner);
    }
    members
        .iter()
        .find(|m| {
            min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity)
                .map(|p| lxmf_dest_hash_of(&p) == source_hash)
                .unwrap_or(false)
        })
        .map(|m| roster_role_as_role(m.role))
}

/// GROUP-remove-wire helper: hex(64B pubkey) → 64B. Return `None` =
/// invalid (drop). Length = 128 hex chars (mirror of MEMBER_IDENTITY_HEX_LEN).
pub(super) fn parse_member_identity_hex(s: &str) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: turns a pushed invite into a
/// `RosterInviteReceived` prompt, or drops it without a trace for the UI.
///
/// Three drops, each closing its own hole:
/// - the blob does not parse or its owner signature fails (`parse_invite`
///   verifies it) — a forgery;
/// - the LXMF sender is not the owner named inside the blob — a valid invite
///   a member or a relayer forwards is not the owner's push, and the owner-only
///   rule of v1 would be void if anyone holding a blob could prompt anyone;
/// - the roster is already held locally — a repeated push must not prompt
///   again for something already joined.
///
/// Past these, the open questions decide (TASK-209,
/// [`crate::roster_prompts`]): a repeat of an open one and a question past
/// the bounds raise nothing.
pub(super) fn apply_incoming_roster_invite(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    source_hash: [u8; ADDRESS_LEN],
    blob: &[u8],
    now_ms: i64,
) {
    let invite = match min_store::roster_invite::parse_invite(blob) {
        Ok(invite) => invite,
        Err(err) => {
            warn!(error = %err, "roster invite: parse_invite failed (drop)");
            return;
        }
    };
    // `parse_invite` has verified the signature against this identity, so a
    // blob whose identity bytes do not decode never reaches this point.
    let Ok(owner_pub) = min_identity::PublicIdentity::from_hybrid_bytes(&invite.owner_identity)
    else {
        warn!("roster invite: owner identity does not decode (drop)");
        return;
    };
    if lxmf_dest_hash_of(&owner_pub) != source_hash {
        warn!(
            sender = %hex::encode(source_hash),
            "roster invite: sender is not the roster owner (drop)"
        );
        return;
    }
    match store.roster_get(&invite.roster_id) {
        Ok(None) => {}
        Ok(Some(_)) => {
            debug!(
                roster = %hex::encode(invite.roster_id),
                "roster invite: roster already held, no prompt"
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, "roster invite: roster_get failed (drop)");
            return;
        }
    }
    let Some(sink) = tx.as_ref() else { return };
    let held = |id: &[u8; 16]| matches!(store.roster_get(id), Ok(Some(_)));
    let verdict = sink.admit_roster_prompt(source_hash, invite.roster_id, now_ms, held);
    if verdict != crate::roster_prompts::RosterPrompt::Ask {
        debug!(
            roster = %hex::encode(invite.roster_id),
            ?verdict,
            "roster invite: no prompt"
        );
        return;
    }
    emit(
        tx,
        NodeEvent::RosterInviteReceived {
            roster_id_hex: hex::encode(invite.roster_id),
            name: invite.name,
            policy: invite.policy,
            invite_bytes: blob.to_vec(),
        },
    );
}

/// `PKT-F12-mtu-policy`: the common tail of receiving a decrypted 1-1 body, the same for BOTH
/// secure paths: the single packet (`DecryptedApp` on `CONTEXT_RATCHET`) and a Resource over the
/// same secure Link.
///
/// Factored out not for beauty's sake. The paths differ exactly in transport; everything that
/// follows decryption (delivery acknowledgement, channel relay, group metadata, spooling while
/// the DEK is locked) must match. A second inline copy would diverge from the first at the next
/// edit, and would diverge silently.
///
/// `rhash_hex` is `Some` only on the Resource leg (the UI matches the receive progress bar
/// against `ResourceReceiveProgress`); the single packet has none.
///
/// The ACK is not sent here but accumulated in `pending_acks`: `encrypt_app` requires an owned
/// `store`/`registry`, and at both call sites they are occupied by the walk over actions.
///
/// TASK-314: `false` when the store refused the body: nothing kept it, so the Resource leg must
/// not prove it either. A duplicate of a kept body is `true`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn ingest_secure_app_body<T: Transport>(
    clock: Clock,
    plaintext: &[u8],
    peer_dest: [u8; ADDRESS_LEN],
    rhash_hex: Option<String>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_acks: &mut Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    state: &mut NodeLoopState,
) -> bool {
    let path_table = &state.paths.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.holds.blocked_sends;
    let background_delivery = state.device.background_delivery;
    // MSGR-DELIVERY: the hash of exactly that signed wire which the sender hashed.
    let msg_hash = min_identity::truncated_hash(plaintext);
    let Some(lxmf) = crate::handlers::ingest_link_lxmf_proved(
        clock,
        plaintext,
        path_table,
        Some(&state.link_registry),
        Some(store),
        me,
        background_delivery,
        rhash_hex,
    ) else {
        return true;
    };
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: this must not happen on the secure path: a session is raised
    // only after the peer is bound (A4). But "must not" and "does not" are different claims. We do
    // not hand an unverifiable outcome upward (an empty bubble), and we do not drop it silently: if
    // it got here, an invariant is broken, not the message.
    if lxmf.needs_bundle {
        warn!(
            peer = %hex::encode(peer_dest),
            "A5-HOLD: secure path handed over an unverifiable sender — A4 invariant broken, \
                message NOT accepted"
        );
        return true;
    }
    // TASK-299: nothing kept it — no ACK, and nothing shown (`LxmfOutcome::not_stored`).
    // The sender's retry encrypts the row again (`delivery_tick`), so it lands once the
    // store writes; TASK-314 keeps the Resource proof back for the same reason.
    if lxmf.not_stored {
        warn!(
            peer = %hex::encode(peer_dest),
            "TASK-299: secure body not stored, not acknowledged"
        );
        return false;
    }
    // MSGR-DELIVERY (SIM-FIND-8): the message landed on disk (the inbox or the sealed spool while
    // the DEK is locked) ⇒ we acknowledge it. Conditions: the sender's queue waits for it
    // (`awaits_delivery_ack`; meta — read, react, typing — does not sit in the sender's queue),
    // the signature is verified, and this is not the
    // ACK itself (otherwise an acknowledgement loop).
    if awaits_delivery_ack(&lxmf) && lxmf.verified && lxmf.delivery_ack.is_none() {
        pending_acks.push((peer_dest, msg_hash));
    }
    // TASK-402: a contact's photo version, from the pair's session only.
    if let (Some(version), true) = (lxmf.photo, lxmf.verified && lxmf.source_hash == peer_dest) {
        state.photos.offered(peer_dest, version, events_tx);
    }
    let relay_copies = prepare_relay_copies(&lxmf, store, me);
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    let consumed = handle_incoming_group_meta_pushing(
        clock,
        events_tx,
        me,
        transport,
        &lxmf,
        &mut GroupMetaCtx {
            store: &mut *store,
            path_table,
            group_registry: &mut *group_registry,
            blocked_sends: &mut *blocked_sends,
            background_delivery,
            from_storage_node: false,
        },
        &mut push,
    )
    .await;
    if !consumed {
        // FT-net4 bug-2/7: spooled (locked DEK, background) ⇒ a notification instead of
        // `LxmfReceived` (the drain emits it on unlock).
        if let Some(src) = lxmf.spooled_sender {
            emit(
                events_tx,
                NodeEvent::BackgroundMessageSpooled { source_hash: src },
            );
        } else {
            // TASK-812: delivered by the packet being handled.
            let lxmf = crate::events::LxmfOutcome {
                arrival: state.arrival,
                ..lxmf
            };
            emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
        }
    }
    send_relay_copies(
        relay_copies,
        me,
        transport,
        events_tx,
        clock.unix_ms_i64(),
        store,
        blocked_sends,
        &mut push,
    )
    .await;
    true
}

/// MSGR-DELIVERY: whether the sender's queue waits for this message's ACK.
/// A body with text does, and so does any message the store kept as a chat
/// row: a new row, a copy of one, or the sealed spool while the store is
/// locked. Meta (receipts, reactions, typing) is kept as no row and is not
/// acknowledged.
///
/// TASK-771: text alone left out a file or a picture with no caption: the
/// receiver kept it, the sender never heard so and sent it again for as long
/// as the row lived (`min run`'s `/file` against the emulator).
fn awaits_delivery_ack(lxmf: &crate::events::LxmfOutcome) -> bool {
    let has_text = !(lxmf.content.is_empty() && lxmf.title.is_empty());
    let kept_as_row =
        lxmf.received_at_ms.is_some() || lxmf.duplicate || lxmf.spooled_sender.is_some();
    has_text || kept_as_row
}

#[cfg(test)]
mod tests;
