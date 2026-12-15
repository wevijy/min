// SPDX-License-Identifier: Apache-2.0
//! The handshake side of `RatchetRegistry`: dispatching a PQXDH/MLS
//! handshake message to its session (`dispatch_handshake`) and completing a
//! rekey (`complete_rekey`). Moved out of `ratchet_session.rs` verbatim
//! (TASK-322).

use super::*;

impl RatchetRegistry {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_handshake(
        &mut self,
        link_id: [u8; 16],
        link_key: &[u8; 64],
        plain: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let subtype = plain[0];
        match subtype {
            HS_TYPE_BUNDLE_REQUEST => {
                if plain.len() < 1 + INITIATOR_DEST_HASH_LEN {
                    return Err(RatchetSessionError::Wrap(
                        "BUNDLE_REQUEST: truncated".into(),
                    ));
                }
                let mut peer_dest = [0u8; ADDRESS_LEN];
                peer_dest.copy_from_slice(&plain[1..1 + INITIATOR_DEST_HASH_LEN]);
                // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: every slot below is
                // keyed by `peer_dest`, so a Link peer naming someone else
                // would replace that peer's pending handshake or rekey. The
                // claim must be the address the Link's upgrade proved.
                if link_peer != Some(peer_dest) {
                    return Err(RatchetSessionError::Wrap(format!(
                        "BUNDLE_REQUEST: peer_dest {} is not the Link's proven peer",
                        hex::encode(peer_dest)
                    )));
                }
                // SIM-FIND-4 (ratchet layer): a duplicate of the same BUNDLE_REQUEST
                // (flood in the loop topology: direct copy + relay) must NOT
                // rebuild the HandshakeResponder — a second RESPONSE with new
                // keys permanently diverges from the initiator's WELCOME
                // (it matches the first RESPONSE). Idempotently re-send the
                // stored RESPONSE.
                let bundle_hash = min_identity::full_hash(plain);
                match self.entries.get_mut(&peer_dest) {
                    Some(Entry::PendingResponder {
                        bundle_hash: bh,
                        response_plain,
                        link_id: pending_lid,
                        last_hs_sent,
                        hs_attempts,
                        ..
                    }) if *bh == bundle_hash => {
                        // TASK-772: a copy inside the RESPONSE's retransmit
                        // window crossed the RESPONSE that just left (seed 9
                        // on BLE addresses: the timer's RESPONSE, then this
                        // answer 34 ms later); the timer re-sends on
                        // schedule if that one is lost too. Once its
                        // retransmits ran out, the copy is answered as before.
                        let now = self.clock.now();
                        if *hs_attempts < HS_RETRANSMIT_MAX_ATTEMPTS
                            && !hs_retransmit_due(now, *last_hs_sent, *hs_attempts)
                        {
                            return Ok(vec![]);
                        }
                        // The answer puts the RESPONSE on the wire, so its
                        // timer counts from here, not right behind it.
                        *last_hs_sent = now;
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: *pending_lid,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: response_plain.clone(),
                        }]);
                    }
                    Some(Entry::Established {
                        rekey: Some(rk), ..
                    }) if rk.bundle_hash == bundle_hash => {
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: rk.link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: rk.response_plain.clone(),
                        }]);
                    }
                    _ => {}
                }
                // Concurrent-init tiebreak: lower-dest_hash-wins.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::PendingInitiator { .. })
                ) {
                    if self.my_dest_hash < peer_dest {
                        // My Initiator wins — ignore the foreign bundle.
                        return Ok(vec![]);
                    }
                    // Otherwise — drop our own PendingInitiator, transition to Responder.
                    if let Some(Entry::PendingInitiator {
                        link_id: Some(lid), ..
                    }) = self.entries.remove(&peer_dest)
                    {
                        self.link_to_dest.remove(&lid);
                    }
                }
                // Rotate: Established +
                // a new BUNDLE_REQUEST ⇒ the peer lost its MLS state (with a live
                // snapshot it would take the restore-LR fast path). We open a
                // rekey slot; the old session keeps working until a valid WELCOME
                // (anti-DoS: a spoofed bundle does not tear down the working session).
                if let Some(Entry::Established {
                    rekey,
                    link_id: est_lid,
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    let identity = Identity::from_min_identity(me)?;
                    let mut responder = HandshakeResponder::new(identity);
                    let (got_peer_dest, response_plain) =
                        responder.on_bundle_request(plain, link_key)?;
                    if got_peer_dest != peer_dest {
                        return Err(RatchetSessionError::Wrap(
                            "BUNDLE_REQUEST peer_dest mismatch (internal invariant)".into(),
                        ));
                    }
                    // Last-writer-wins (mirror of the re-bundle rebind in the Pending-
                    // Responder path): an unfinished previous rekey is replaced, and
                    // its link mapping is cleaned up (if it does not share the link
                    // with the session).
                    let est_lid = *est_lid;
                    if let Some(old) = rekey.take() {
                        if old.link_id != link_id && old.link_id != est_lid {
                            self.link_to_dest.remove(&old.link_id);
                        }
                    }
                    *rekey = Some(Box::new(PendingRekey {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                        early_app: Vec::new(),
                    }));
                    self.link_to_dest.insert(link_id, peer_dest);
                    return Ok(vec![RatchetAction::SendOnLink {
                        link_id,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: response_plain,
                    }]);
                }
                let identity = Identity::from_min_identity(me)?;
                let mut responder = HandshakeResponder::new(identity);
                let (got_peer_dest, response_plain) =
                    responder.on_bundle_request(plain, link_key)?;
                if got_peer_dest != peer_dest {
                    return Err(RatchetSessionError::Wrap(
                        "BUNDLE_REQUEST peer_dest mismatch (internal invariant)".into(),
                    ));
                }
                self.entries.insert(
                    peer_dest,
                    Entry::PendingResponder {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                        last_hs_sent: self.clock.now(),
                        hs_attempts: 0,
                        early_app: Vec::new(),
                    },
                );
                self.link_to_dest.insert(link_id, peer_dest);
                Ok(vec![RatchetAction::SendOnLink {
                    link_id,
                    wrapper_flags: F_MLS_HANDSHAKE,
                    plain: response_plain,
                }])
            }
            HS_TYPE_RESPONSE_AND_KP => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "RESPONSE_AND_KP for unknown link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // SIM-FIND-6: a duplicate RESPONSE at an Established initiator with an
                // unconfirmed WELCOME = direct evidence that "the peer did not
                // receive the WELCOME" (the responder retransmits RESPONSE while it
                // waits) — an immediate re-send of WELCOME instead of a stray Err.
                // TASK-772: only once the WELCOME's own retransmit is due. A
                // RESPONSE inside that window left the responder before the
                // WELCOME could reach it and says nothing about it; the
                // window is the schedule the timer re-sends an unproved
                // WELCOME on, so this never waits longer than the timer.
                if let Some(Entry::Established {
                    welcome_retx: Some(w),
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    if w.link_id == link_id && w.attempts < HS_RETRANSMIT_MAX_ATTEMPTS {
                        if !hs_retransmit_due(self.clock.now(), w.last_sent, w.attempts) {
                            return Ok(vec![]);
                        }
                        w.attempts += 1;
                        w.last_sent = self.clock.now();
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: w.plain.clone(),
                        }]);
                    }
                }
                let entry = self.entries.remove(&peer_dest).ok_or_else(|| {
                    RatchetSessionError::Registry("RESPONSE_AND_KP: no entry".into())
                })?;
                let Entry::PendingInitiator { mut handshake, .. } = entry else {
                    // Stray message: put the entry back in place, do NOT drop it
                    // (for Established a silent drop = session loss).
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "RESPONSE_AND_KP: expected PendingInitiator".into(),
                    ));
                };
                let welcome_plain = handshake.on_response(plain, link_key)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_response".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id,
                                peer_credential: peer_cred,
                                // Existing row (e.g. a broken snapshot →
                                // vanilla handshake) is legitimately replaced —
                                // the CAS chain continues from its version.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                // SIM-FIND-6: WELCOME without ack — keep it for
                                // backoff retransmit until the first app message from
                                // the peer (implicit ack).
                                welcome_retx: Some(Box::new(WelcomeRetx {
                                    plain: welcome_plain.clone(),
                                    link_id,
                                    sent_at: self.clock.now(),
                                    last_sent: self.clock.now(),
                                    attempts: 0,
                                    proved: false,
                                })),
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        // A-S1-persist S3: save-before-emit. First snapshot
                        // into the store, then return the actions to the caller (only
                        // then does WELCOME go onto the wire).
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        Ok(vec![
                            RatchetAction::SendOnLink {
                                link_id,
                                wrapper_flags: F_MLS_HANDSHAKE,
                                plain: welcome_plain,
                            },
                            RatchetAction::Established {
                                dest_hash: peer_dest,
                                role: LinkRole::Initiator,
                            },
                        ])
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            HS_TYPE_WELCOME => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "WELCOME for unknown link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // WELCOME completes the rotate,
                // if the rekey slot of the Established entry waits on this link.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::Established { rekey: Some(rk), .. }) if rk.link_id == link_id
                ) {
                    return self.complete_rekey(peer_dest, plain, peer_pub_lookup, store);
                }
                let entry = self
                    .entries
                    .remove(&peer_dest)
                    .ok_or_else(|| RatchetSessionError::Registry("WELCOME: no entry".into()))?;
                let Entry::PendingResponder {
                    mut handshake,
                    link_id: lid,
                    early_app,
                    ..
                } = entry
                else {
                    // Stray WELCOME (e.g. the rekey slot is already gc-removed): put the
                    // entry back in place, do NOT drop the live Established session.
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "WELCOME: expected PendingResponder".into(),
                    ));
                };
                handshake.on_welcome(plain)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_welcome".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id: lid,
                                peer_credential: peer_cred,
                                // Existing row (our restart + peer re-
                                // bundle before restore) is legitimately replaced —
                                // the CAS chain continues from its version.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                welcome_retx: None,
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        let mut actions = vec![RatchetAction::Established {
                            dest_hash: peer_dest,
                            role: LinkRole::Responder,
                        }];
                        for frame in early_app {
                            match self.dispatch_app(lid, &frame, store) {
                                Ok(opened) => actions.extend(opened),
                                Err(e) => tracing::warn!(
                                    error = %e,
                                    "app frame that overtook the WELCOME did not open"
                                ),
                            }
                        }
                        Ok(actions)
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            other => Err(RatchetSessionError::Wrap(format!(
                "unknown handshake subtype 0x{:02X}",
                other
            ))),
        }
    }

    /// Completing the rotate — a WELCOME arrived
    /// on the rekey slot's link. Identity binding passed ⇒ the Established is replaced by a
    /// new session (the version chain continues from the store row); did not pass ⇒
    /// the rekey slot is dropped, the OLD session is untouched, `Err` (the MITM signal goes into
    /// the caller's tracing; a `Failed` event would be false for the UI — the session is alive).
    fn complete_rekey(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        plain: &[u8],
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let Some(Entry::Established {
            rekey,
            link_id: est_lid,
            ..
        }) = self.entries.get_mut(&peer_dest)
        else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: expected Established with rekey slot".into(),
            ));
        };
        let est_lid = *est_lid;
        let Some(rk) = rekey.take() else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: rekey slot is empty".into(),
            ));
        };
        let PendingRekey {
            mut handshake,
            link_id: rk_lid,
            early_app,
            ..
        } = *rk;
        // Errors below (on_welcome/into_session) ⇒ the slot is already dropped, the old
        // session untouched; the peer re-initiates with a fresh BUNDLE_REQUEST.
        handshake.on_welcome(plain)?;
        let session = handshake.into_session().ok_or_else(|| {
            RatchetSessionError::Ratchet("session not Established after on_welcome".into())
        })?;
        match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
            Ok(peer_cred) => {
                self.entries.insert(
                    peer_dest,
                    Entry::Established {
                        session,
                        link_id: rk_lid,
                        peer_credential: peer_cred,
                        persisted_version: None,
                        unsaved: false,
                        rekey: None,
                        welcome_retx: None,
                        decrypt_failures: 0,
                        opened: VecDeque::new(),
                    },
                );
                self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                // MSGR-DELIVERY: the caller clears stale retry frames on
                // `RatchetAction::Established` — one point for both rotate and the
                // ordinary (re)establishment of a session.
                let mut actions = vec![RatchetAction::Established {
                    dest_hash: peer_dest,
                    role: LinkRole::Responder,
                }];
                for frame in early_app {
                    match self.dispatch_app(rk_lid, &frame, store) {
                        Ok(opened) => actions.extend(opened),
                        Err(e) => tracing::warn!(
                            error = %e,
                            "app frame that overtook the rekey WELCOME did not open"
                        ),
                    }
                }
                Ok(actions)
            }
            Err(reason) => {
                if rk_lid != est_lid {
                    self.link_to_dest.remove(&rk_lid);
                }
                Err(RatchetSessionError::Registry(format!(
                    "rekey identity-binding: {reason} (existing session kept)"
                )))
            }
        }
    }
}
