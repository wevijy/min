// SPDX-License-Identifier: Apache-2.0
//! Handling of `NodeCommand` — commands that arrive at the node from outside.
//!
//! Moved out of `node.rs`. Visibility is widened only for `on_command`, called
//! by `node_loop`'s command arm, and `handle_command`, called from `node.rs`.
//! `handle_command` only dispatches: each command's handler lives in the
//! submodule of its domain and reads the loop's environment from a
//! [`CommandCtx`].

use super::*;

mod contact;
mod group;
mod group_member;
mod message;
mod roster;

pub(super) use group_member::rotate_after_restore;

/// What a handler of [`handle_command`] reads besides `NodeLoopState`.
pub(super) struct CommandCtx<'a, T> {
    clock: Clock,
    me: &'a PrivateIdentity,
    my_lxmf_dest: &'a Destination,
    transport: &'a T,
    events_tx: &'a Option<EventSink>,
    pathfinder_cfg: &'a PathfinderConfig,
}

// Not derived: the derive would demand `T: Copy`, and every field is a
// reference or `Copy` whatever `T` is.
impl<T> Clone for CommandCtx<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for CommandCtx<'_, T> {}

/// Starts a secure session with `dest_hash` on behalf of an explicit request
/// (`NodeCommand::EstablishSecureSession`, or a send that must not go out
/// without one). The caller has already checked that no session is Established.
///
/// Path HIT: the ratchet Link is initiated at once. Path MISS: a PathRequest
/// goes out and `pending_secure_establish` remembers the request, resumed on
/// `AnnounceReceived` (A-S4c2-miss-resume). A HIT without a verified identity
/// pulls the PQ bundle first (ANNOUNCE-A4).
pub(super) async fn request_secure_session<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let started = begin_secure_establish(
        dest_hash,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundles.bundle_relay,
        &mut state.bundles.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.paths.path_table,
        &state.client_legs,
        true,
        Seeker {
            rendezvous: &mut state.rendezvous,
            asked: &mut state.announce.neighbour_announces,
        },
    )
    .await;
    match started {
        // TASK-598: the path request for the rendezvous address is out; the
        // request waits for its answer like any path resolve.
        SecureEstablishStart::RendezvousPath => {
            state
                .delivery
                .pending_secure_establish
                .insert(dest_hash, tokio::time::Instant::now());
        }
        SecureEstablishStart::Unknown => {
            broadcast_path_request(
                dest_hash,
                transport,
                &mut state.announce.neighbour_announces,
            )
            .await;
            state
                .delivery
                .pending_secure_establish
                .insert(dest_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(dest_hash),
                "A-S4c2-miss-resume: no path — PathRequest broadcast, waiting for resolve"
            );
        }
        // ANNOUNCE-A5: a bundle pull started, so the handshake request stays
        // pending (the rule and its cost live in `keeps_request_pending`).
        other => {
            if other.keeps_request_pending() {
                state
                    .delivery
                    .pending_secure_establish
                    .insert(dest_hash, tokio::time::Instant::now());
            }
        }
    }
}

/// A `NodeCommand` from `node_loop`'s command arm: handles the commands that need loop-local state
/// or an owned `Store`/`RatchetRegistry`, and passes the rest to [`handle_command`].
pub(super) async fn on_command<T: Transport>(
    command: NodeCommand,
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        delivery_policy,
        identity_name,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        pathfinder_cfg,
        events_tx,
        ..
    } = *env;
    match command {
        // `LINK-PQ-UPGRADE`: the initiator's entry (§9 boundary). It needs the
        // node's propagation destination and the upgrade engine, which
        // `handle_command` does not see.
        NodeCommand::OpenPqLink { dest_hash, leg } => {
            // The outcome is the events; the boundary below is what reads it.
            let facts = super::pq_upgrade::responder_facts(
                &dest_hash,
                leg,
                &state.paths.path_table,
                &state.store,
            );
            let _ = super::pq_upgrade::open_pq_link(
                dest_hash,
                leg,
                None,
                facts,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                None,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        // `PROP-PEER-PQ-CHANNEL`: the boundary to a peer, from outside the loop.
        // Intercepted here for the same reason as `OpenPqLink` — it needs this
        // node's `lxmf.propagation` and the upgrade engine.
        NodeCommand::SendToPeer { dest_hash, body } => {
            super::peer_channel::send(
                dest_hash,
                body,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        // FT-net4 bug-2/7 (M3): the toggle lives as loop-local
        // (mutated only here, read on the receive path) —
        // intercepted before dispatch, without threading &mut through
        // the god signature handle_command.
        NodeCommand::SetBackgroundDelivery { enabled } => {
            state.device.background_delivery = enabled;
            info!(enabled, "FT-net4: state.background_delivery toggle applied");
            // TASK-484: off means no download under the lock, so the file
            // key copies the lock minted go now, locked or not.
            if !enabled {
                super::file_pull::erase_key_copies(state, "background delivery off");
                // TASK-770: so do the references read out of the spool.
                state.file_pulls.locked.clear();
            }
        }
        // MSGR-DELIVERY: the toggle for background resend of outgoing
        // (mirror of SetBackgroundDelivery — loop-local, read
        // only by the delivery tick).
        NodeCommand::SetBackgroundResend { enabled } => {
            state.device.background_resend = enabled;
            info!(
                enabled,
                "MSGR-DELIVERY: state.background_resend toggle applied"
            );
        }
        // TASK-332: loop-local, like the toggles above.
        NodeCommand::SetFileLimits { limits } => {
            state.device.file_limits = limits;
            info!(?limits, "TASK-332: file limits applied");
        }
        // TASK-333: the row moves now; the Link is raised right away rather
        // than at the next outbox tick, the user is looking at the bubble.
        NodeCommand::FileDownload {
            file_id,
            accept_slow,
        } => {
            if super::file_pull::accept(file_id, accept_slow, clock, events_tx, state) {
                super::file_pull::start_pulls(clock, me, my_lxmf_dest, transport, events_tx, state)
                    .await;
            }
        }
        NodeCommand::FilePause { file_id } => {
            super::file_pull::pause(file_id, clock, events_tx, state);
        }
        // TASK-336: the upload starts at the next outbox tick, under the
        // same gate as an automatic one.
        NodeCommand::FileUpload { file_id } => {
            super::file_put::start(file_id, clock, events_tx, state);
        }
        NodeCommand::FileUploadCancel { file_id } => {
            super::file_put::cancel(file_id, clock, events_tx, state);
        }
        // `TRANSPORT-BATTERY-AWARE`: mirror `SetBackgroundDelivery` — loop-local
        // (mutated only here, read only by the relay gate at the receive path
        // and in `recv_announce::on_held_announce_release`).
        NodeCommand::SetPowerState { reading, prefs } => {
            let previous = state.device.power_state.update(reading, prefs, clock.now());
            // TASK-367: Android re-pushes every 2 min; only a change of what the
            // relay gate reads first (charger, metered network, the user's
            // conditions) is worth a line in the week-long journal.
            let today = state.device.power_state.metered_today();
            let egress = crate::power::egress_set(&reading, &prefs, today.bytes);
            // TASK-666: the device keeps today's count across restarts and
            // shows it beside the budget.
            emit(
                events_tx,
                NodeEvent::RelayMeteredToday {
                    local_day: today.local_day,
                    bytes: today.bytes,
                },
            );
            if previous.is_none_or(|(r, p)| {
                r.charging != reading.charging || r.metered != reading.metered || p != prefs
            }) {
                info!(
                    ?reading,
                    ?prefs,
                    ?egress,
                    ?today,
                    "TRANSPORT-BATTERY-AWARE: power state pushed"
                );
            } else {
                debug!(
                    ?reading,
                    ?prefs,
                    ?egress,
                    "TRANSPORT-BATTERY-AWARE: power state pushed"
                );
            }
        }
        // `PKT-F10d` G1: "fetch my mail". Intercepted here,
        // and not in `handle_command` — it needs two more
        // loop-local things (`config.propagation` and the map of
        // sync Links), and its signature is already a god one without them.
        NodeCommand::SyncPropagation => {
            begin_propagation_sync(
                clock,
                my_lxmf_dest,
                &config.propagation,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        // MSGR-DELIVERY: manual retry — revive the queue row;
        // the nearest delivery tick will send it by the same
        // path as the original (without a transport downgrade).
        NodeCommand::ResendOutbox { send_id } => {
            let now_ms = clock.unix_ms_i64();
            match state.store.outbox_revive_for_resend(&send_id, now_ms) {
                Ok(Some(id)) => {
                    info!(outbox_id = id, %send_id,
                                "MSGR-DELIVERY: manual retry — row revived");
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Queued,
                        },
                    );
                }
                Ok(None) => {
                    // No row, or it is already delivered —
                    // nothing to retry (not an error: the user
                    // may have pressed on a stale screen).
                    debug!(%send_id,
                                "MSGR-DELIVERY: retry without a matching row");
                }
                Err(e) => {
                    warn!(error = %e, %send_id, "MSGR-DELIVERY: retry failed");
                    // TASK-274: the app set the bubble to "sending" and
                    // waits for a receipt; the row was not revived.
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: SendFailReason::DeviceError,
                            },
                        },
                    );
                }
            }
        }
        // `CHANNEL-S1`: both need loop-local state and the transport.
        NodeCommand::HostChannel { key, card } => {
            super::channel::host(key, card, clock, transport, events_tx, state).await;
        }
        NodeCommand::FetchChannelCard {
            destination_hash,
            card_hash,
        } => {
            super::channel::fetch(destination_hash, card_hash, transport, events_tx, state).await;
        }
        // `CHANNEL-S2`: the same loop-local state.
        NodeCommand::PublishChannelPost {
            destination_hash,
            publisher,
            body,
        } => {
            super::channel::publish(destination_hash, &publisher, &body, clock, events_tx, state);
        }
        NodeCommand::PullChannelPosts {
            destination_hash,
            card,
            cursor,
            from,
        } => {
            super::channel::pull(
                destination_hash,
                &card,
                &cursor,
                from,
                me,
                clock,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::ArchiveChannelPost {
            destination_hash,
            node,
            post,
        } => {
            super::channel::archive(
                destination_hash,
                node,
                post,
                &config.propagation,
                events_tx,
                state,
            );
        }
        // `CHANNEL-S4`: the same loop-local state.
        NodeCommand::FetchChannelCatalog { node } => {
            super::channel::fetch_catalog(node, transport, events_tx, state).await;
        }
        // `CHANNEL-S5`: the same loop-local state; a join is signed as `me`.
        NodeCommand::JoinChannel {
            destination_hash,
            card,
            invite,
        } => {
            super::channel::join(
                destination_hash,
                &card,
                invite.as_deref(),
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::RemoveChannelMember {
            destination_hash,
            member,
        } => {
            super::channel::remove_member(destination_hash, &member, clock, events_tx, state);
        }
        // `CHANNEL-S8`: the same loop-local state.
        NodeCommand::CountChannelReaders {
            destination_hash,
            from,
        } => {
            super::channel::count_readers(
                destination_hash,
                from,
                clock,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        // MSGR-PROFILE: update self-status → rebuild
        // state.announce_app_data (mirror SetBackgroundDelivery: loop-local,
        // interception before the god signature of handle_command). The next
        // announce tick carries the new status.
        NodeCommand::SetProfileStatus { status } => {
            // TASK-619: contacts told the old status are told the new one.
            if state.device.profile_status != status {
                state.profile_push.changed();
            }
            state.device.profile_status = status;
            state.announce.announce_app_data = crate::profile::encode_with_endpoint(
                identity_name,
                &state.device.profile_status,
                None,
                config.announce.endpoint.as_ref(),
            );
            info!(
                status_len = state.device.profile_status.len(),
                "MSGR-PROFILE: self status updated"
            );
        }
        // OPT-2-followup: MLS encrypt + CAS-save go into
        // spawn_blocking, which needs owned Store/RatchetRegistry
        // — unreachable through &mut in the god signature of handle_command.
        // Interception before dispatch (mirror of SetBackgroundDelivery),
        // ownership returns from the helper.
        NodeCommand::SendLxmfSecure {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_to,
            reply_quote,
            image,
            files,
        } => {
            let (st, reg) = handle_send_secure(
                clock,
                SendRequest {
                    send_id,
                    recipient_hash,
                    title,
                    content,
                    ttl_secs,
                    reply_quote,
                    reply_to,
                    attach: OutAttach::Inline { image, files },
                },
                me,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                // The explicit P1a path of an outbox row does not create
                // ⇒ neither history nor retry (the UI no longer goes there —
                // it sends through SendLxmf).
                None,
                None,
                delivery_policy,
                state,
            )
            .await;
            state.store = st;
            state.ratchet_registry = reg;
        }
        // TASK-332: a file by reference and a voice note take the 1-1 secure
        // route of `SendLxmf` below, with the attachment stated by the command.
        NodeCommand::SendFile {
            send_id,
            recipient_hash,
            content,
            ttl_secs,
            reply_to,
            reply_quote,
            file_id,
        } => {
            let file = match file_ref_of(&state.store, &file_id) {
                // TASK-336: the node that is to hold the file, if any.
                Ok(file) => {
                    let holder = super::file_put::holder_for(
                        &file_id,
                        &recipient_hash,
                        file.size(),
                        &config.propagation,
                        clock,
                        state,
                    );
                    file.with_holder(holder)
                }
                Err(reason) => {
                    warn!(send_id = %send_id, %reason, "TASK-332: file send refused");
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed { reason },
                        },
                    );
                    return;
                }
            };
            let (st, reg) = handle_send_lxmf_secure_routed(
                clock,
                SendRequest {
                    send_id,
                    recipient_hash,
                    title: Vec::new(),
                    content,
                    ttl_secs,
                    reply_quote,
                    reply_to,
                    attach: OutAttach::Reference(file),
                },
                me,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                delivery_policy,
                state,
            )
            .await;
            state.store = st;
            state.ratchet_registry = reg;
        }
        NodeCommand::SendVoice {
            send_id,
            recipient_hash,
            ttl_secs,
            reply_to,
            reply_quote,
            name,
            bytes,
        } => {
            let (st, reg) = handle_send_lxmf_secure_routed(
                clock,
                SendRequest {
                    send_id,
                    recipient_hash,
                    title: Vec::new(),
                    content: Vec::new(),
                    ttl_secs,
                    reply_quote,
                    reply_to,
                    attach: OutAttach::Voice((name, bytes)),
                },
                me,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                delivery_policy,
                state,
            )
            .await;
            state.store = st;
            state.ratchet_registry = reg;
        }
        // C1: DekUnlock — draining the spool after unlock is heavy
        // (blocking IO per row) ⇒ moved into spawn_blocking
        // with an owned Store move (unreachable through &mut in the god signature
        // handle_command). Interception before dispatch (mirror of
        // SendLxmfSecure), ownership of Store returns from the helper.
        NodeCommand::DekUnlock { dek } => {
            state.store = handle_dek_unlock(
                clock,
                dek,
                Arc::clone(me),
                std::mem::take(&mut state.store),
                events_tx,
            )
            .await;
            // TASK-170 §6: a node booted locked reads its pair sidecar now.
            state.pairs.load(&state.store, clock.unix_secs());
            // TASK-598: so are the rendezvous secrets.
            state.rendezvous.load(&state.store);
            // TASK-252: group state a locked store refused reaches the disk.
            state.group_registry.persist_unsaved(&mut state.store);
            state.group_registry.persist_prejoin(me, &mut state.store);
            // TASK-261: so does a 1:1 session reached while locked.
            state.ratchet_registry.persist_unsaved(&mut state.store);
            // TASK-484: the DEK opens the file keys again; the copies the
            // lock left for the pulls go.
            super::file_pull::erase_key_copies(state, "unlock");
            // TASK-924: what waited only for the store to open goes now.
            super::owed::on_unlock(clock, me, transport, events_tx, state).await;
            // TASK-770: the drain above recorded the references the lock
            // spooled, and took up what was pulled of them; the store's rows
            // carry these pulls from now on.
            state.file_pulls.locked.clear();
            // TASK-542: the held-sends mirror goes back under the DEK.
            super::seal_held_mirror_under_dek(me, &state.store, "unlock");
            // TASK-552: and the queues a locked start left on the disk come up.
            super::take_up_held_mirror(clock, me, &state.store, &mut state.holds);
            // TASK-417: the unlock erased the pending tombstones; the
            // requests a locked store could not queue go now.
            super::delete::send_delete_requests(clock, me, transport, events_tx, state).await;
        }
        // PQ-BODY-1 P1b: flip of the default — a 1-1 body is routed through secure MLS
        // (fail-closed, WITHOUT opportunistic fallback); what counts as a 1-1 body is
        // `sends_secure`. Plain channel posts fall through to handle_command →
        // the pairs funnel. Interception here — mirror of SendLxmfSecure:
        // the secure send needs owned Store/RatchetRegistry for spawn_blocking
        // encrypt (unreachable through &mut of the god signature handle_command).
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_to,
            reply_quote,
            image,
            files,
            channel_id_hex,
            ..
        } if routes_secure(&channel_id_hex, &image, &files) => {
            let (st, reg) = handle_send_lxmf_secure_routed(
                clock,
                SendRequest {
                    send_id,
                    recipient_hash,
                    title,
                    content,
                    ttl_secs,
                    reply_quote,
                    reply_to,
                    attach: OutAttach::Inline { image, files },
                },
                me,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                delivery_policy,
                state,
            )
            .await;
            state.store = st;
            state.ratchet_registry = reg;
        }
        command => {
            handle_command(
                clock,
                command,
                me,
                my_lxmf_dest,
                transport,
                events_tx,
                pathfinder_cfg,
                state,
            )
            .await;
        }
    }
}

/// PQ-BODY-1 P1b, TASK-170 §8: whether a command goes through secure-MLS.
/// Every `SendLxmf` but a pure channel post does: a 1-1 body, and a post
/// with an attachment, which leaves without its channel field. Only a pure
/// post goes through the pair funnel ([`handle_command`]).
pub(super) fn sends_secure(command: &NodeCommand) -> bool {
    matches!(
        command,
        NodeCommand::SendLxmf { channel_id_hex, image, files, .. }
            if routes_secure(channel_id_hex, image, files)
    )
}

/// The rule of [`sends_secure`] on the fields of a `SendLxmf`.
fn routes_secure(
    channel_id_hex: &Option<String>,
    image: &Option<(String, Vec<u8>)>,
    files: &[(String, Vec<u8>)],
) -> bool {
    channel_id_hex.is_none() || image.is_some() || !files.is_empty()
}

/// Dispatch of a command that [`on_command`] does not intercept to the
/// handler of its domain.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_command<T: Transport>(
    clock: Clock,
    cmd: NodeCommand,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    state: &mut NodeLoopState,
) {
    let cx = CommandCtx {
        clock,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        pathfinder_cfg,
    };
    match cmd {
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_to: _,
            reply_quote,
            image,
            files,
            channel_id_hex,
            rel_from_hex,
        } => {
            message::send_channel_post(
                cx,
                state,
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
                channel_id_hex,
                rel_from_hex,
            )
            .await
        }
        NodeCommand::SendEdit {
            send_id,
            recipient_hash,
            target_ts_f64,
            new_content,
        } => {
            handle_send_edit(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                new_content,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::DeleteMessage {
            peer_hash,
            target,
            for_everyone,
        } => {
            super::delete::handle_delete_message(
                clock,
                peer_hash,
                target,
                for_everyone,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::DekLock => {
            // SEC-9: APPLOCK lock — zero the DEK in the live Store, so that the
            // reactive path does not write plaintext to disk (Err(Locked) → drop).
            // TASK-484: the pulls keep their file keys sealed to the identity
            // first, while the DEK still opens them.
            super::file_pull::seal_key_copies(me, state);
            // TASK-542: so does the held-sends mirror, so a restart under
            // the lock opens it.
            super::seal_held_mirror_to_self(me, &state.store);
            state.store.lock();
            info!("SEC-9: Store locked — DEK zeroed, new seal/open will be rejected");
        }
        NodeCommand::ForgetContact { peer_hash } => contact::forget(state, events_tx, peer_hash),
        NodeCommand::BlockContact { peer_hash } => contact::block(state, peer_hash),
        NodeCommand::AcceptContactRequest { peer_hash } => {
            if contact::accept_request(state, peer_hash) {
                // TASK-841: the marks held from the request go now.
                super::owed::on_accepted(clock, me, transport, events_tx, state, peer_hash).await;
            }
        }
        NodeCommand::SetRendezvousSecret { peer_hash, secret } => {
            contact::set_rendezvous_secret(state, clock, peer_hash, secret, false)
        }
        NodeCommand::SetRendezvousSecretFromCard { peer_hash, secret } => {
            contact::set_rendezvous_secret(state, clock, peer_hash, secret, true)
        }
        NodeCommand::AddCardSecret { secret } => contact::add_card_secret(state, clock, secret),
        NodeCommand::OwnClockSet { by_secs } => {
            super::peer_clock::own_set(by_secs, transport, events_tx, state).await
        }
        NodeCommand::BeVisible { minutes } => {
            super::visible::start(minutes, clock, transport, events_tx, state).await
        }
        NodeCommand::StopVisible => super::visible::stop(transport, events_tx, state).await,
        NodeCommand::SetProfilePhoto { photo, large } => {
            // TASK-402: contacts told the old version are told the new one.
            if state.photos.set_mine(photo, large) {
                state.profile_push.changed();
            }
        }
        NodeCommand::WantContactPhotoLarge { peer_hash } => {
            // TASK-830: asked now, not at the next outbox tick: a person waits.
            state.photos.want_large(peer_hash);
            super::photo::pull_due(clock, transport, state).await;
        }
        NodeCommand::ContactPhotoHeld { peer_hash, hash } => state.photos.held(peer_hash, hash),
        NodeCommand::SetPublicCardSecret { secret } => {
            contact::set_public_card_secret(state, clock, secret)
        }
        NodeCommand::RevokeCardSecret { secret } => contact::revoke_card_secret(state, secret),
        NodeCommand::ResetRatchet { peer_credential_pk } => {
            contact::reset_ratchet(state, peer_credential_pk)
        }
        NodeCommand::EstablishSecureSession { dest_hash } => {
            // A-S4c2: idempotent if already Established.
            if state.ratchet_registry.is_established(&dest_hash) {
                info!(
                    dest = %hex::encode(dest_hash),
                    "EstablishSecureSession: already Established, idempotent ignore"
                );
                return;
            }
            request_secure_session(dest_hash, me, transport, events_tx, state).await;
        }
        NodeCommand::RequestPqBundle { dest_hash } => {
            contact::request_pq_bundle(cx, state, dest_hash).await
        }
        NodeCommand::InitiatePqLink {
            dest_hash,
            responder_pub64,
            responder_mldsa_pub,
        } => {
            contact::initiate_pq_link(cx, state, dest_hash, responder_pub64, responder_mldsa_pub)
                .await
        }
        NodeCommand::ResolveContact { dest_hash } => contact::resolve(cx, state, dest_hash).await,
        NodeCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        } => message::send_read_receipt(cx, state, peer_hash, read_to_f64).await,
        NodeCommand::SendHeardReceipt {
            peer_hash,
            voice_ts_f64,
        } => message::send_heard_receipt(cx, state, peer_hash, voice_ts_f64).await,
        NodeCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        } => message::send_reaction(cx, state, peer_hash, target_ts_f64, emoji).await,
        NodeCommand::SendTyping { peer_hash } => message::send_typing(cx, state, peer_hash).await,
        NodeCommand::SendAvatar { peer_hash, avatar } => {
            message::send_avatar(cx, state, peer_hash, avatar).await
        }
        NodeCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
            no_forward,
        } => message::send_screen_policy(cx, state, peer_hash, no_screenshot, no_forward).await,
        NodeCommand::SendDiagPair { peer_hash, code } => {
            message::send_diag_pair(cx, state, peer_hash, code).await
        }
        NodeCommand::SendScreenshotTaken { peer_hash } => {
            message::send_screenshot_taken(cx, state, peer_hash).await
        }
        NodeCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        } => roster::send_leave(cx, state, owner_hash, roster_id_hex).await,
        NodeCommand::SendRosterJoin {
            roster_id_hex,
            invite_sig,
        } => roster::send_join(cx, state, roster_id_hex, invite_sig).await,
        NodeCommand::SendRosterInvite {
            send_id,
            target_dest_hash,
            roster_id_hex,
        } => roster::send_invite(cx, state, send_id, target_dest_hash, roster_id_hex).await,
        NodeCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        } => roster::send_remove(cx, state, member_hash, roster_id_hex, member_identity_hex).await,
        NodeCommand::CreateGroup {
            name,
            initial_members,
        } => group::create(cx, state, name, initial_members).await,
        NodeCommand::SendGroupMessage {
            send_id,
            group_id,
            plaintext,
        } => group::send_message(cx, state, send_id, group_id, plaintext).await,
        NodeCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        } => group_member::add(cx, state, group_id, member_dest_hash).await,
        NodeCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        } => group_member::remove(cx, state, group_id, member_dest_hash).await,
        NodeCommand::LeaveGroup { group_id } => group::leave(cx, state, group_id).await,
        NodeCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        } => group_member::block(cx, state, group_id, member_dest_hash).await,
        NodeCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        } => group_member::unblock(cx, state, group_id, member_dest_hash).await,
        NodeCommand::GenerateInviteToken { group_id } => {
            group::generate_invite_token(cx, state, group_id)
        }
        NodeCommand::AcceptInviteByQr {
            inviter_dest_hash,
            inviter_key,
            group_id,
            token,
        } => {
            group::accept_invite_by_qr(cx, state, inviter_dest_hash, inviter_key, group_id, token)
                .await
        }
        NodeCommand::AnswerGroupInvite { sender, accept } => {
            group::answer_invite(cx, state, sender, accept).await
        }
        NodeCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        } => group_member::change_role(cx, state, group_id, target_dest_hash, new_role).await,
        NodeCommand::RequestGroupRoles { group_id, dests } => {
            group_member::request_roles(cx, state, group_id, dests)
        }
        NodeCommand::RequestGroupBlocklist { group_id } => {
            group_member::request_blocklist(cx, state, group_id)
        }
        // Intercepted by `on_command`: these need loop-local state, the
        // node's propagation destination, or an owned `Store`/`RatchetRegistry`
        // (moved into `spawn_blocking`). Reaching here means an intercept was
        // lost — loud in a test, a logged no-op in release.
        NodeCommand::DekUnlock { .. }
        | NodeCommand::SetBackgroundDelivery { .. }
        | NodeCommand::SetBackgroundResend { .. }
        | NodeCommand::SetFileLimits { .. }
        | NodeCommand::SetPropagationNode { .. }
        | NodeCommand::FileDownload { .. }
        | NodeCommand::FilePause { .. }
        | NodeCommand::FileUpload { .. }
        | NodeCommand::FileUploadCancel { .. }
        | NodeCommand::SetPowerState { .. }
        | NodeCommand::ResendOutbox { .. }
        | NodeCommand::SetProfileStatus { .. }
        | NodeCommand::SendLxmfSecure { .. }
        | NodeCommand::SendFile { .. }
        | NodeCommand::SendVoice { .. }
        | NodeCommand::SyncPropagation
        | NodeCommand::OpenPqLink { .. }
        | NodeCommand::SendToPeer { .. }
        | NodeCommand::HostChannel { .. }
        | NodeCommand::FetchChannelCard { .. }
        | NodeCommand::PublishChannelPost { .. }
        | NodeCommand::PullChannelPosts { .. }
        | NodeCommand::ArchiveChannelPost { .. }
        | NodeCommand::FetchChannelCatalog { .. }
        | NodeCommand::JoinChannel { .. }
        | NodeCommand::RemoveChannelMember { .. }
        | NodeCommand::CountChannelReaders { .. } => {
            warn!("a command intercepted by on_command reached handle_command");
            debug_assert!(
                false,
                "a command intercepted by on_command reached handle_command"
            );
        }
    }
}
