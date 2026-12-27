// SPDX-License-Identifier: Apache-2.0
//! Conversion of the core event (`min_node::NodeEvent`) into the FFI
//! `NodeEvent`: one routing match and one function per group of variants.
//! Moved out of `events.rs` verbatim (TASK-322).

use super::*;

/// Conversion core event → FFI event. `None` is reserved for core
/// variants without an FFI mirror (at present there are none — all events
/// pass through); `recv_event` filters out `None`s transparently anyway, as
/// forward-compat insurance for future internal-only variants.
///
/// The match routes each group of variants to its own function, and it
/// stays exhaustive: a new core variant fails the build here, where a
/// catch-all would drop it in silence. A group function sees only the
/// variants routed to it.
pub(super) fn convert_core_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // ANNOUNCE-A3b: fetching the peer's PQ keys is an internal protocol matter.
        // The user does not choose whether to download the keys, so these have no
        // FFI mirror — exactly the case `None` is reserved for here. The consumer is
        // A4 (lazy fetch) inside `node_loop`. `PqBundleBound` is the exception
        // (TASK-386): the chat header shows the binding and must hear it change.
        CoreEvent::PqPrekeyBound { .. } | CoreEvent::PqBundleFailed { .. } => return None,
        // `LINK-PQ-UPGRADE`: the upgrade of a Link is the protocol's business
        // in the first slice; its caller is inside `node_loop`, and the numbers
        // are counters of the metrics snapshot.
        CoreEvent::LinkPqUpgraded { .. }
        | CoreEvent::LinkPqUpgradeFailed { .. }
        | CoreEvent::LinkPqInboundUpgradeFailed { .. } => return None,
        e @ (CoreEvent::ChannelAnnounced { .. }
        | CoreEvent::ChannelCardFetched { .. }
        | CoreEvent::ChannelCatalogFetched { .. }
        | CoreEvent::ChannelCardFailed { .. }
        | CoreEvent::ChannelCatalogFailed { .. }
        | CoreEvent::ChannelHosted { .. }
        | CoreEvent::ChannelHostRefused { .. }
        | CoreEvent::ChannelPostPublished { .. }
        | CoreEvent::ChannelPostRefused { .. }
        | CoreEvent::ChannelPostsPulled { .. }
        | CoreEvent::ChannelPullFailed { .. }
        | CoreEvent::ChannelPostArchived { .. }
        | CoreEvent::ChannelArchiveFailed { .. }
        | CoreEvent::ChannelJoined { .. }
        | CoreEvent::ChannelJoinFailed { .. }
        | CoreEvent::ChannelKeyRotated { .. }
        | CoreEvent::ChannelMemberRemoveFailed { .. }
        | CoreEvent::ChannelReadersCounted { .. }
        | CoreEvent::ChannelReadersFailed { .. }) => return convert_channel_event(e),
        e @ (CoreEvent::AnnounceReceived { .. }
        | CoreEvent::LxmfReceived { .. }
        | CoreEvent::PeerConnected { .. }
        | CoreEvent::ContactNearby { .. }
        | CoreEvent::ContactNotNearby { .. }
        | CoreEvent::ContactClock { .. }
        | CoreEvent::VisibleWindow { .. }
        | CoreEvent::VisibleWindowEnded
        | CoreEvent::VisibleNearby { .. }
        | CoreEvent::PeerDisconnected { .. }
        | CoreEvent::LinkEstablished { .. }
        | CoreEvent::LinkIdentified { .. }
        | CoreEvent::SendReceipt { .. }
        | CoreEvent::SecureSessionEstablished { .. }
        | CoreEvent::SecureSessionDetached { .. }
        | CoreEvent::SecureSessionFailed { .. }
        | CoreEvent::PqBundleBound { .. }
        | CoreEvent::ContactCardTaken { .. }
        | CoreEvent::ContactRequest { .. }
        | CoreEvent::ResourceSendProgress { .. }
        | CoreEvent::ResourceReceiveProgress { .. }
        | CoreEvent::FileTransfer { .. }
        | CoreEvent::FilePeerProgress { .. }
        | CoreEvent::FileDownloadedByPeer { .. }
        | CoreEvent::RelayMeteredToday { .. }
        | CoreEvent::FilesDropped { .. }
        | CoreEvent::FileUpload { .. }
        | CoreEvent::ReadReceiptApplied { .. }
        | CoreEvent::HeardReceiptApplied { .. }
        | CoreEvent::ReactionApplied { .. }
        | CoreEvent::OutboxLxmfTimestampSet { .. }
        | CoreEvent::ChannelPostReceived { .. }
        | CoreEvent::EditApplied { .. }
        | CoreEvent::DeleteApplied { .. }
        | CoreEvent::MessageExpired { .. }
        | CoreEvent::TypingReceived { .. }
        | CoreEvent::ScreenPolicyReceived { .. }
        | CoreEvent::AvatarReceived { .. }
        | CoreEvent::ContactPhoto { .. }
        | CoreEvent::ContactPhotoLarge { .. }
        | CoreEvent::ProfileReceived { .. }
        | CoreEvent::DiagPairRequested { .. }
        | CoreEvent::DiagPairWaiting { .. }
        | CoreEvent::DiagPairSent { .. }
        | CoreEvent::ScreenshotTaken { .. }
        | CoreEvent::BackgroundMessageSpooled { .. }) => return convert_message_event(e),
        e @ (CoreEvent::RosterMemberLeft { .. }
        | CoreEvent::RosterMemberJoined { .. }
        | CoreEvent::RosterMemberRemoved { .. }
        | CoreEvent::RosterRemovedSelf { .. }
        | CoreEvent::RosterInviteReceived { .. }
        | CoreEvent::GroupCreated { .. }
        | CoreEvent::GroupInviteOffered { .. }
        | CoreEvent::GroupInvitesRefused { .. }
        | CoreEvent::GroupMemberInviteFailed { .. }
        | CoreEvent::GroupMessageReceived { .. }
        | CoreEvent::GroupMemberAdded { .. }
        | CoreEvent::GroupMemberJoinConfirmed { .. }
        | CoreEvent::GroupCommitApplied { .. }
        | CoreEvent::GroupMemberRemoved { .. }
        | CoreEvent::GroupMemberRemoveFailed { .. }
        | CoreEvent::GroupLeft { .. }
        | CoreEvent::GroupMemberLeft { .. }
        | CoreEvent::GroupKicked { .. }
        | CoreEvent::GroupLivenessConfirmed { .. }
        | CoreEvent::GroupCopyStatus { .. }) => return convert_membership_event(e),
        e @ (CoreEvent::GroupRoleChanged { .. }
        | CoreEvent::GroupRolesSnapshot { .. }
        | CoreEvent::GroupMemberBlocked { .. }
        | CoreEvent::GroupMemberUnblocked { .. }
        | CoreEvent::GroupMemberBlockedReject { .. }
        | CoreEvent::InviteTokenGenerated { .. }
        | CoreEvent::QrInviteAccepted { .. }) => return convert_group_admin_event(e),
        // `PKT-F10d` G1: flat view of `PropagationSyncStatus`. The status lines
        // are defined HERE and are a contract with Kotlin — do not change them
        // without fixing the UI.
        CoreEvent::PropagationSyncState { status } => {
            use min_node::PropagationSyncStatus as S;
            let (state, available, wanted, reason) = match status {
                S::NoNode { reason } => ("no_node", 0, 0, reason),
                S::Linking => ("linking", 0, 0, String::new()),
                S::Requested => ("requested", 0, 0, String::new()),
                S::Offered { available, wanted } => ("offered", available, wanted, String::new()),
                S::Failed { reason } => ("failed", 0, 0, reason),
            };
            NodeEvent::PropagationSyncState {
                state: state.to_string(),
                available,
                wanted,
                reason,
            }
        }
        CoreEvent::CommandRefused { command, reason } => NodeEvent::CommandRefused {
            command: command.into(),
            reason,
        },
        CoreEvent::SessionDesyncDetected {
            peer_hash,
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        } => NodeEvent::SessionDesyncDetected {
            peer_hash_hex: hex::encode(peer_hash),
            peer_credential_pk_hex: hex::encode(peer_credential_pk),
            own_epoch,
            peer_epoch,
        },
        CoreEvent::PropagationNodeAnnounced {
            destination_hash,
            enabled,
            stamp_cost,
            name,
        } => NodeEvent::PropagationNodeAnnounced {
            destination_hash_hex: hex::encode(destination_hash),
            enabled,
            stamp_cost,
            name,
        },
    };
    Some(ev)
}

/// [`convert_core_event`] for channel discovery, hosting, posts, the archive, membership and readers.
fn convert_channel_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // `CHANNEL-S4`: the node has recorded what it found; the app re-reads
        // the list.
        CoreEvent::ChannelAnnounced { .. }
        | CoreEvent::ChannelCardFetched { .. }
        | CoreEvent::ChannelCatalogFetched { .. } => NodeEvent::ChannelDiscoveryChanged,
        CoreEvent::ChannelCardFailed { reason, .. }
        | CoreEvent::ChannelCatalogFailed { reason, .. } => {
            NodeEvent::ChannelDiscoveryFailed { reason }
        }
        // Hosting, posts, the archive, membership and readers.
        CoreEvent::ChannelHosted { destination_hash } => NodeEvent::ChannelHosted {
            channel_hex: hex::encode(destination_hash),
        },
        CoreEvent::ChannelHostRefused { reason } => NodeEvent::ChannelHostRefused { reason },
        CoreEvent::ChannelPostPublished {
            destination_hash,
            publisher,
            seq,
            ..
        } => NodeEvent::ChannelPostPublished {
            channel_hex: hex::encode(destination_hash),
            publisher_hex: hex::encode(publisher),
            seq,
        },
        CoreEvent::ChannelPostRefused {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPostRefused {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostsPulled {
            destination_hash,
            posts,
            rejected,
            more,
        } => NodeEvent::ChannelPostsPulled {
            channel_hex: hex::encode(destination_hash),
            posts: posts.into_iter().map(Into::into).collect(),
            rejected: u32::try_from(rejected.len()).unwrap_or(u32::MAX),
            more,
        },
        CoreEvent::ChannelPullFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPullFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostArchived {
            destination_hash,
            node,
        } => NodeEvent::ChannelPostArchived {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
        },
        CoreEvent::ChannelArchiveFailed {
            destination_hash,
            node,
            reason,
        } => NodeEvent::ChannelArchiveFailed {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
            reason,
        },
        CoreEvent::ChannelJoined {
            destination_hash,
            keys,
        } => NodeEvent::ChannelJoined {
            channel_hex: hex::encode(destination_hash),
            keys: u32::try_from(keys).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelJoinFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelJoinFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelKeyRotated {
            destination_hash,
            members,
        } => NodeEvent::ChannelKeyRotated {
            channel_hex: hex::encode(destination_hash),
            members: u32::try_from(members).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelMemberRemoveFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelMemberRemoveFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelReadersCounted {
            destination_hash,
            week,
            estimate,
        } => NodeEvent::ChannelReadersCounted {
            channel_hex: hex::encode(destination_hash),
            week,
            estimate,
        },
        CoreEvent::ChannelReadersFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelReadersFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for announces, messages, peers, Links, receipts, secure sessions, resources
/// and the per-chat signals: reactions, edits, deletes, typing, screen, avatar.
fn convert_message_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::AnnounceReceived {
            destination_hash,
            identity_hash,
            app_data,
            hops,
            from,
        } => {
            // MSGR-PROFILE: app_data — profile-v1 (name+status) or legacy
            // plain-name; decode tells them apart by tag and falls back.
            let profile = min_node::profile::decode(&app_data);
            NodeEvent::AnnounceReceived {
                destination_hash_hex: hex::encode(destination_hash),
                identity_hash_hex: identity_hash.map(hex::encode),
                app_data: profile.name,
                status_text: profile.status,
                endpoint: profile.endpoint.map(|hint| EndpointHint {
                    node_key_hex: hex::encode(hint.node_key),
                    addr: hint.addr.to_string(),
                }),
                hops,
                heard_from: fmt_transport_addr(&from),
                link: PeerLink::from(&from),
            }
        }
        CoreEvent::LxmfReceived {
            source_hash,
            timestamp,
            title,
            content,
            verified,
            reply_quote,
            reply_to,
            image,
            files,
            file_id,
            file_name,
            voice,
            resource_rhash_hex,
            via_relay,
            received_at_ms,
            attachments_dropped,
            arrival,
            disappears,
        } => NodeEvent::LxmfReceived {
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            title: String::from_utf8_lossy(&title).into_owned(),
            content: String::from_utf8_lossy(&content).into_owned(),
            verified,
            reply_quote,
            reply_to: reply_to.map(ReplyRef::from),
            image: image.map(|(name, bytes)| Attachment { name, bytes }),
            files: files
                .into_iter()
                .map(|(name, bytes)| Attachment { name, bytes })
                .collect(),
            file_id_hex: file_id.map(hex::encode),
            file_name,
            voice,
            resource_rhash_hex,
            via_relay,
            received_at_ms,
            attachments_dropped,
            arrival: arrival.map(Into::into),
            disappears,
        },
        CoreEvent::PeerConnected { addr } => NodeEvent::PeerConnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::ContactNearby { peer, addr } => NodeEvent::ContactNearby {
            peer_hash_hex: hex::encode(peer),
            addr: fmt_transport_addr(&addr),
            link: PeerLink::from(&addr),
        },
        // TASK-854: in `NodeEventMore`, the `NodeEvent` metadata buffer is full.
        CoreEvent::ContactNotNearby { peer, addr } => NodeEvent::More {
            event: NodeEventMore::ContactNotNearby {
                peer_hash_hex: hex::encode(peer),
                addr: fmt_transport_addr(&addr),
            },
        },
        CoreEvent::ContactClock { peer, off_secs } => NodeEvent::More {
            event: NodeEventMore::ContactClock {
                peer_hash_hex: hex::encode(peer),
                off_secs,
            },
        },
        CoreEvent::VisibleWindow {
            code,
            until_unix_ms,
            ..
        } => NodeEvent::VisibleWindow {
            code,
            until_unix_ms,
        },
        CoreEvent::VisibleWindowEnded => NodeEvent::VisibleWindowEnded,
        CoreEvent::VisibleNearby {
            addr,
            code,
            minutes_left,
            ..
        } => NodeEvent::VisibleNearby {
            addr: fmt_transport_addr(&addr),
            code,
            minutes_left,
        },
        CoreEvent::PeerDisconnected { addr } => NodeEvent::PeerDisconnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::LinkEstablished { link_id, role } => NodeEvent::LinkEstablished {
            link_id_hex: hex::encode(link_id),
            role: role.into(),
        },
        CoreEvent::LinkIdentified { link_id, pubkey64 } => NodeEvent::LinkIdentified {
            link_id_hex: hex::encode(link_id),
            pubkey64_hex: hex::encode(pubkey64),
        },
        CoreEvent::SendReceipt { send_id, status } => NodeEvent::SendReceipt {
            send_id,
            status: status.into(),
        },
        CoreEvent::SecureSessionEstablished { dest_hash, role } => {
            NodeEvent::SecureSessionEstablished {
                dest_hex: hex::encode(dest_hash),
                role: role.into(),
            }
        }
        CoreEvent::SecureSessionDetached { dest_hash } => NodeEvent::SecureSessionDetached {
            dest_hex: hex::encode(dest_hash),
        },
        CoreEvent::SecureSessionFailed { dest_hash, reason } => NodeEvent::SecureSessionFailed {
            dest_hex: hex::encode(dest_hash),
            reason,
        },
        CoreEvent::PqBundleBound { dest_hash } => NodeEvent::PqBundleBound {
            dest_hex: hex::encode(dest_hash),
        },
        CoreEvent::ContactCardTaken { peer } => NodeEvent::ContactCardTaken {
            dest_hex: hex::encode(peer),
        },
        CoreEvent::ContactRequest { peer } => NodeEvent::ContactRequest {
            dest_hex: hex::encode(peer),
        },
        CoreEvent::ResourceSendProgress { send_id, progress } => {
            NodeEvent::ResourceSendProgress { send_id, progress }
        }
        CoreEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        } => NodeEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        },
        CoreEvent::FileTransfer { file_id, status } => NodeEvent::FileTransfer {
            file_id_hex: hex::encode(file_id),
            status: status.into(),
        },
        CoreEvent::FilePeerProgress {
            file_id,
            peer,
            received,
            size,
        } => NodeEvent::FilePeerProgress {
            file_id_hex: hex::encode(file_id),
            peer_hash_hex: hex::encode(peer),
            received,
            size,
        },
        CoreEvent::FileDownloadedByPeer { file_id, peer } => NodeEvent::FileDownloadedByPeer {
            file_id_hex: hex::encode(file_id),
            peer_hash_hex: hex::encode(peer),
        },
        CoreEvent::RelayMeteredToday { local_day, bytes } => {
            NodeEvent::RelayMeteredToday { local_day, bytes }
        }
        CoreEvent::FilesDropped { files, bytes } => NodeEvent::FilesDropped { files, bytes },
        CoreEvent::FileUpload { file_id, status } => NodeEvent::FileUpload {
            file_id_hex: hex::encode(file_id),
            status: status.into(),
        },
        CoreEvent::ReadReceiptApplied {
            peer_hash,
            read_to_f64,
            count,
        } => NodeEvent::ReadReceiptApplied {
            peer_hash_hex: hex::encode(peer_hash),
            read_to_f64,
            count,
        },
        CoreEvent::HeardReceiptApplied {
            peer_hash,
            heard,
            count,
        } => NodeEvent::HeardReceiptApplied {
            peer_hash_hex: hex::encode(peer_hash),
            heard,
            count,
        },
        CoreEvent::ReactionApplied {
            peer_hash,
            target_ts_f64,
            emoji,
            side,
            count,
        } => NodeEvent::ReactionApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            emoji,
            side: side.into(),
            count,
        },
        CoreEvent::OutboxLxmfTimestampSet { send_id, ts_f64 } => {
            NodeEvent::OutboxLxmfTimestampSet { send_id, ts_f64 }
        }
        CoreEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash,
            timestamp,
            content,
            relayed_from_hex,
            received_at_ms,
        } => NodeEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            content: String::from_utf8_lossy(&content).into_owned(),
            relayed_from_hex,
            received_at_ms,
        },
        CoreEvent::EditApplied {
            peer_hash,
            target_ts_f64,
            new_content,
            edit_at_ms,
            count,
        } => NodeEvent::EditApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            new_content: String::from_utf8_lossy(&new_content).into_owned(),
            edit_at_ms,
            count,
        },
        CoreEvent::DeleteApplied {
            peer_hash,
            target_ts_f64,
            deleted_at_ms,
            count,
            mine,
        } => NodeEvent::DeleteApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            deleted_at_ms,
            count,
            mine,
        },
        CoreEvent::MessageExpired {
            peer_hash,
            target_ts_f64,
        } => NodeEvent::MessageExpired {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
        },
        CoreEvent::TypingReceived { peer_hash } => NodeEvent::TypingReceived {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::ScreenPolicyReceived {
            peer_hash,
            no_screenshot,
            no_forward,
        } => NodeEvent::ScreenPolicyReceived {
            peer_hash_hex: hex::encode(peer_hash),
            no_screenshot,
            no_forward,
        },
        CoreEvent::AvatarReceived { peer_hash, avatar } => NodeEvent::AvatarReceived {
            peer_hash_hex: hex::encode(peer_hash),
            avatar,
        },
        CoreEvent::ContactPhoto { peer_hash, photo } => NodeEvent::More {
            event: NodeEventMore::ContactPhoto {
                peer_hash_hex: hex::encode(peer_hash),
                photo,
            },
        },
        CoreEvent::ContactPhotoLarge {
            peer_hash,
            version,
            photo,
        } => NodeEvent::More {
            event: NodeEventMore::ContactPhotoLarge {
                peer_hash_hex: hex::encode(peer_hash),
                version: version.to_vec(),
                photo,
            },
        },
        CoreEvent::ProfileReceived {
            peer_hash,
            name,
            status,
            sent_at,
        } => NodeEvent::ProfileReceived {
            peer_hash_hex: hex::encode(peer_hash),
            name,
            status,
            sent_at_ms: (sent_at * 1000.0) as i64,
        },
        CoreEvent::DiagPairRequested { peer_hash, code } => NodeEvent::DiagPairRequested {
            peer_hash_hex: hex::encode(peer_hash),
            code: code.to_vec(),
        },
        CoreEvent::DiagPairWaiting { peer_hash } => NodeEvent::DiagPairWaiting {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::DiagPairSent { peer_hash } => NodeEvent::DiagPairSent {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::ScreenshotTaken { peer_hash } => NodeEvent::ScreenshotTaken {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::BackgroundMessageSpooled { source_hash } => {
            NodeEvent::BackgroundMessageSpooled {
                source_hash_hex: hex::encode(source_hash),
            }
        }
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for roster members and invites, group creation, invites, members and copies.
fn convert_membership_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        } => NodeEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        },
        CoreEvent::RosterRemovedSelf { roster_id_hex } => {
            NodeEvent::RosterRemovedSelf { roster_id_hex }
        }
        CoreEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy,
            invite_bytes,
        } => NodeEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy: policy_to_ffi(policy),
            invite_bytes,
        },
        CoreEvent::GroupCreated {
            group_id,
            members,
            previous_membership,
        } => NodeEvent::GroupCreated {
            group_id_hex: hex::encode(&group_id),
            members_hex: members.iter().map(hex::encode).collect(),
            previous_membership,
        },
        CoreEvent::GroupInviteOffered {
            sender,
            group_id,
            owner_dest,
            owner_unverified,
            superseded,
        } => NodeEvent::GroupInviteOffered {
            sender_hex: hex::encode(sender),
            group_id_hex: hex::encode(&group_id),
            owner_dest_hex: hex::encode(owner_dest),
            owner_unverified,
            superseded,
        },
        CoreEvent::GroupInvitesRefused { count } => NodeEvent::GroupInvitesRefused { count },
        CoreEvent::GroupMemberInviteFailed {
            group_id,
            member_source_hash,
            reason,
        } => NodeEvent::GroupMemberInviteFailed {
            group_id_hex: hex::encode(&group_id),
            member_source_hash_hex: hex::encode(member_source_hash),
            reason,
        },
        CoreEvent::GroupMessageReceived {
            group_id,
            sender,
            sender_key,
            plaintext,
            ts_ms,
        } => NodeEvent::GroupMessageReceived {
            group_id_hex: hex::encode(&group_id),
            sender_hex: sender.map(hex::encode),
            sender_key_hex: hex::encode(sender_key),
            plaintext,
            ts_ms,
        },
        CoreEvent::GroupMemberAdded {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberAdded {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberJoinConfirmed {
            group_id,
            member_dest_hash,
            epoch,
        } => NodeEvent::GroupMemberJoinConfirmed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            epoch,
        },
        CoreEvent::GroupCommitApplied {
            group_id,
            new_epoch,
        } => NodeEvent::GroupCommitApplied {
            group_id_hex: hex::encode(&group_id),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoved {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberRemoved {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoveFailed {
            group_id,
            member_dest_hash,
            reason,
        } => NodeEvent::GroupMemberRemoveFailed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            reason,
        },
        CoreEvent::GroupLeft { group_id } => NodeEvent::GroupLeft {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupMemberLeft {
            group_id,
            member_identity_hash,
        } => NodeEvent::GroupMemberLeft {
            group_id_hex: hex::encode(&group_id),
            member_identity_hash_hex: hex::encode(member_identity_hash),
        },
        CoreEvent::GroupKicked { group_id } => NodeEvent::GroupKicked {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupLivenessConfirmed { group_id } => NodeEvent::GroupLivenessConfirmed {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupCopyStatus {
            group_id,
            msg_ts_ms,
            member_dest_hash,
            status,
        } => NodeEvent::GroupCopyStatus {
            group_id_hex: hex::encode(&group_id),
            msg_ts_ms,
            member_dest_hash_hex: hex::encode(member_dest_hash),
            status: status.into(),
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for group roles and blocks, invite tokens and accepted QR invites.
fn convert_group_admin_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::GroupRoleChanged {
            group_id,
            target_dest_hash,
            new_role,
        } => NodeEvent::GroupRoleChanged {
            group_id_hex: hex::encode(&group_id),
            target_dest_hash_hex: hex::encode(target_dest_hash),
            new_role,
        },
        CoreEvent::GroupRolesSnapshot {
            group_id,
            members,
            open,
            my_invite_role,
            only_inviter_vouches,
        } => NodeEvent::GroupRolesSnapshot {
            group_id_hex: hex::encode(&group_id),
            members: members
                .into_iter()
                .map(|(dest, role)| GroupMemberRole {
                    dest_hash_hex: hex::encode(dest),
                    role,
                })
                .collect(),
            open,
            my_invite_role,
            only_inviter_vouches,
        },
        CoreEvent::GroupMemberBlocked {
            group_id,
            member_dest_hash,
            inserted,
        } => NodeEvent::GroupMemberBlocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            inserted,
        },
        CoreEvent::GroupMemberUnblocked {
            group_id,
            member_dest_hash,
            removed,
        } => NodeEvent::GroupMemberUnblocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            removed,
        },
        CoreEvent::GroupMemberBlockedReject {
            group_id,
            member_dest_hash,
        } => NodeEvent::GroupMemberBlockedReject {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
        },
        CoreEvent::InviteTokenGenerated {
            group_id,
            inviter_key,
            token,
        } => NodeEvent::InviteTokenGenerated {
            group_id_hex: hex::encode(&group_id),
            inviter_key_hex: hex::encode(inviter_key),
            token_hex: hex::encode(token),
        },
        CoreEvent::QrInviteAccepted {
            group_id,
            scanner_dest_hash,
        } => NodeEvent::QrInviteAccepted {
            group_id_hex: hex::encode(&group_id),
            scanner_dest_hash_hex: hex::encode(scanner_dest_hash),
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}
