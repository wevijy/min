// SPDX-License-Identifier: Apache-2.0
//! Pending drains: group messages and roster posts written while transports were off, put into the starting node's command queue.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: take off hold the messages
/// written while transports were off and put them into the command queue of the
/// starting node.
///
/// **Why as a command, not a send from here.** The decision of which path the
/// message takes is made by the `node_loop` dispatcher: 1-1 (`channel_id_hex == None`)
/// goes via secure MLS and **has no** opportunistic fallback (PQ-BODY-1 P1b);
/// a channel post takes the old path. A copy of this decision here would diverge from the
/// original at the next edit; the first version of this fix did exactly that and
/// sent 1-1 past secure routing — the message went out over the air and the addressee
/// did not see it.
///
/// **Why DELETE before `try_send`.** The `send_id` index is unique; the send path
/// will create its own row under the same identifier, and a leftover record would
/// hit a constraint — the message would silently not be saved. The reverse order would cost a
/// duplicate in every message's feed.
///
/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: moved into `min_node::node_loop`
/// (`min-node/src/node.rs::drain_awaiting_transport_at_startup`) — the node itself
/// owns `store` and the dispatcher, the processing goes directly through `handle_command`
/// inside `min-node`, bypassing the command channel, and the `COMMANDS_BUFFER` limit
/// (64 rows) no longer applies. This paragraph is a tombstone for the function removed from here:
/// `drain_awaiting_transport`: a search by its name leads here, to the new location.
///
/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: hand the node the messages of
/// MLS groups written while transports were off.
///
/// The row is not deleted, only loses its marker — as with roster posts.
/// Deletion was tempting (the node writes its own history row on send,
/// `group_inbox_insert` with `mine = 1`, and two identical ones would be a bug), but
/// **the measurement of 2026-09-03 rejected it**: before this write the node has four early
/// exits, one of which is `no known members yet (pending invites)`, that is, a
/// "one-member group", the v1 slice named. On that scene deletion gave
/// `group_history` = 0 rows instead of 1: exactly the loss the row was created to prevent.
///
/// `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: the marker is NOT taken off
/// here. The node's `SendGroupMessage` arm does it, and the fact that a marker
/// was there is how it knows to skip its own history row. Cleared here on
/// enqueue, it was gone before the node looked: measured 2026-09-13 on a 2-node
/// scene with an accepted member (`drained_group_post_with_an_accepted_member_
/// is_one_history_row`), `group_history` held 2 rows for the drained post.
///
/// On a full command channel nothing reaches the node, so the marker stays and
/// the post waits for the next start — as before.
pub(super) fn drain_pending_group_messages(
    store: &min_store::Store,
    commands_tx: &mpsc::Sender<CoreCommand>,
) {
    let entries = match store.group_inbox_list_pending(COMMANDS_BUFFER as i64) {
        Ok(e) if !e.is_empty() => e,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "failed to read pending group messages");
            return;
        }
    };
    let total = entries.len();
    let mut sent = 0usize;
    for entry in entries {
        let Some(send_id) = entry.pending_send_id.clone() else {
            // The query selects by `pending_send_id IS NOT NULL`, so this cannot be reached;
            // staying silent is still wrong — the row would be stuck forever.
            tracing::warn!(
                group_inbox_id = entry.id,
                "pending group row without identifier — skipped"
            );
            continue;
        };
        let cmd = CoreCommand::SendGroupMessage {
            send_id,
            group_id: entry.group_id,
            plaintext: entry.plaintext,
        };
        if commands_tx.try_send(cmd).is_err() {
            // The row is not cleared — it goes out on the node's next start.
            tracing::warn!(
                sent,
                total,
                "command queue full: remainder of pending group messages waits further"
            );
            break;
        }
        sent += 1;
    }
    tracing::info!(sent, total, "pending group messages parsed");
}

/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: broadcast the posts of channels and
/// roster groups written while transports were off.
///
/// The commands are built by [`build_roster_post_commands`] — the same instance of the
/// "whose branch" decision used by [`NodeApi::roster_post`]. The `send_id`s of the copies
/// are new: only the member list at the moment the network returns knows how many there
/// will be, and that cannot be known in advance.
///
/// The mark is cleared with an `UPDATE`, not by deleting the row: the node does not write
/// its own copy of the roster post (`roster_post_insert` is called only for an incoming post),
/// and deletion would erase the only instance of what was written.
///
/// The mark is also cleared when there is no one to send to (a roster of a single owner):
/// that is exactly the outcome the online `roster_post` returns as `Ok` with an empty
/// fan-out. Leaving the post waiting would mean showing "waiting for the network" until the
/// first member.
pub(super) fn drain_pending_roster_posts(
    store: &min_store::Store,
    me: &PrivateIdentity,
    commands_tx: &mpsc::Sender<CoreCommand>,
) {
    let rows = match store.roster_posts_list_pending(COMMANDS_BUFFER) {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "failed to read pending roster posts");
            return;
        }
    };
    let total = rows.len();
    let mut sent = 0usize;
    for row in rows {
        let Some(marker) = row.pending_send_id.clone() else {
            tracing::warn!(
                roster_post_id = row.id,
                "pending post without identifier — skipped"
            );
            continue;
        };
        let roster_row = match store.roster_get(&row.roster_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                tracing::warn!(marker, "roster of pending post disappeared — skipped");
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, marker, "roster of pending post unreadable");
                continue;
            }
        };
        let roster_id_hex = hex::encode(row.roster_id);
        let content = String::from_utf8_lossy(&row.content).into_owned();
        let copies = match build_roster_post_commands(
            store,
            me,
            &roster_row,
            &row.roster_id,
            &roster_id_hex,
            &content,
        ) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, marker, "failed to build copies of the pending post");
                continue;
            }
        };
        let wanted = copies.len();
        let mut enqueued = 0usize;
        for copy in copies {
            if commands_tx.try_send(copy.cmd).is_err() {
                break;
            }
            enqueued += 1;
        }
        if enqueued == 0 && wanted > 0 {
            // No copy was enqueued — the post stays waiting as a whole.
            tracing::warn!(
                sent,
                total,
                "command queue full: remainder of pending posts waits further"
            );
            break;
        }
        if enqueued < wanted {
            // Partial success is kept as success, the way
            // `roster_post` does it (HUNT-C5): re-sending to ALL would give duplicates
            // to those who already received their copy.
            tracing::warn!(
                enqueued,
                wanted,
                "some copies of the pending post were not queued in the command queue"
            );
        }
        match store.roster_post_clear_pending(&marker) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                marker,
                "pending post disappeared before the mark was cleared"
            ),
            Err(e) => tracing::warn!(error = %e, marker, "failed to clear the mark on the post"),
        }
        sent += 1;
    }
    tracing::info!(sent, total, "pending roster posts parsed");
}

/// One ready copy of a roster post: the command plus what the sender needs to know about it
/// (the identifier for the receipt and the addressee for "not delivered to whom").
pub(super) struct RosterPostCopy {
    pub(super) send_id: String,
    /// LXMF dest-hash of this copy's recipient — the UI resolves the name by it when
    /// the copy was not enqueued to the command channel.
    pub(super) dest_hash: [u8; ADDRESS_LEN],
    pub(super) cmd: CoreCommand,
}

/// Whether I am the owner of this roster. The role is stored locally but is checked against the
/// row's `owner_identity`: `my_role` alone is not enough if the roster was rewritten.
pub(super) fn roster_am_owner(
    row: &min_store::roster::RosterRow,
    priv_id: &PrivateIdentity,
) -> bool {
    row.my_role == RosterRole::Owner && row.owner_identity == priv_id.public_hybrid_bytes()
}

/// Commands for one publication to the roster: for the owner — one copy to each
/// member except itself (`rel_from = None`, the owner is the author); for a
/// member — one copy to the owner with `rel_from = its own Ed25519`, which the
/// owner then relays to the others (`prepare_relay_packets`, G-S1).
/// An empty result ⇒ there is no one to deliver to: the roster consists of one owner.
///
/// Extracted from [`NodeApi::roster_post`] for the sake of ONE instance of the decision "whose
/// branch". `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the same commands are built by the
/// startup drain for posts written without transport, and a second copy of this decision would
/// diverge from the first at the next edit — exactly how the first version of
/// `drain_awaiting_transport` sent 1-1 past secure routing.
///
/// G-S1: `rel_from` — the 32B Ed25519 verifying key of the member (exactly 64 hex).
/// The owner's hybrid bytes do NOT fit here: `parse_rel_from_slice` would reject them
/// by length, and the attribution would be lost silently.
pub(super) fn build_roster_post_commands(
    store: &min_store::Store,
    priv_id: &PrivateIdentity,
    row: &min_store::roster::RosterRow,
    rid: &[u8; 16],
    roster_id_hex: &str,
    content: &str,
) -> Result<Vec<RosterPostCopy>, FfiError> {
    let aspect_refs: Vec<&str> = LXMF_ASPECTS.to_vec();
    let make =
        |recipient: &[u8], rel_from_hex: Option<String>| -> Result<RosterPostCopy, FfiError> {
            let pub_id = PublicIdentity::from_hybrid_bytes(recipient)
                .map_err(|e| FfiError::Identity(format!("roster recipient identity: {e}")))?;
            let dest = Destination::single_input(&pub_id, LXMF_APP, &aspect_refs)
                .map_err(|e| FfiError::Identity(format!("dest: {e}")))?;
            let send_id = generate_send_id();
            Ok(RosterPostCopy {
                send_id: send_id.clone(),
                dest_hash: dest.hash,
                cmd: CoreCommand::SendLxmf {
                    send_id,
                    recipient_hash: dest.hash,
                    title: Vec::new(),
                    content: content.as_bytes().to_vec(),
                    ttl_secs: None,
                    reply_to: None,
                    reply_quote: None,
                    image: None,
                    files: Vec::new(),
                    channel_id_hex: Some(roster_id_hex.to_string()),
                    rel_from_hex,
                },
            })
        };
    if roster_am_owner(row, priv_id) {
        let owner_id = priv_id.public_hybrid_bytes();
        let members = store
            .roster_list_members(rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        members
            .into_iter()
            .filter(|m| m.member_identity != owner_id)
            .map(|m| make(&m.member_identity, None))
            .collect()
    } else {
        let my_id_hex = hex::encode(priv_id.public().sign_pub_bytes());
        Ok(vec![make(&row.owner_identity, Some(my_id_hex))?])
    }
}
