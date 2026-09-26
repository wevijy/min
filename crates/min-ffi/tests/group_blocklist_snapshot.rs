// SPDX-License-Identifier: Apache-2.0
//! `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: a group's admin blocklist across a node
//! restart, seen from the FFI surface the Android app uses.
//!
//! The UI mirror of the blocklist (`groupBlocked` in Kotlin) is fed only by
//! `GroupMemberBlocked` / `GroupMemberUnblocked` events of the current session.
//! After a restart that map starts empty, so the "Unblock" menu item is hidden
//! while the core keeps blocking.
//!
//! The scene is the production one: a real node loop started over TCP listen,
//! stopped and started again, so the second loop restores its group registry
//! from the store it reopens.

use min_ffi::{NodeApi, NodeEvent};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Events a single wait may skip before giving up.
const EVENT_BUDGET: usize = 60;
/// Time a single `recv_event` may take.
const EVENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The member blocked before the restart and never unblocked.
fn blocked_hex() -> String {
    "71".repeat(ADDRESS_LEN)
}

/// The member blocked and then unblocked before the restart.
fn forgiven_hex() -> String {
    "72".repeat(ADDRESS_LEN)
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-blocklist-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api_with_identity(tag: &str, name: &str) -> (Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create(name.to_string(), false, false).unwrap();
    (api, dir)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Wait for the first event `pick` maps to `Some`, skipping the rest.
async fn wait_for<T>(api: &NodeApi, mut pick: impl FnMut(&NodeEvent) -> Option<T>) -> Option<T> {
    for _ in 0..EVENT_BUDGET {
        match tokio::time::timeout(EVENT_TIMEOUT, api.recv_event()).await {
            Ok(Ok(Some(ev))) => {
                if let Some(hit) = pick(&ev) {
                    return Some(hit);
                }
            }
            _ => return None,
        }
    }
    None
}

async fn listen(api: &NodeApi) {
    api.start_listen(
        "alice".to_string(),
        "127.0.0.1:0".to_string(),
        "delivery".to_string(),
    )
    .await
    .expect("alice listen");
}

/// First session: create a group, block [`blocked_hex`], block and unblock
/// [`forgiven_hex`], stop. Returns the group id.
///
/// Each action is confirmed by its own ack event, so the stop cannot race an
/// action the loop has not applied yet.
async fn first_session(api: &NodeApi) -> String {
    listen(api).await;
    api.create_group("blocklist".to_string(), Vec::new())
        .await
        .expect("create_group accepted by a running node");
    let gid = wait_for(api, |ev| match ev {
        NodeEvent::GroupCreated { group_id_hex, .. } => Some(group_id_hex.clone()),
        _ => None,
    })
    .await
    .expect("no GroupCreated: the scene did not assemble");

    for (member, blocked) in [
        (blocked_hex(), true),
        (forgiven_hex(), true),
        (forgiven_hex(), false),
    ] {
        if blocked {
            api.block_group_member(gid.clone(), member.clone())
                .await
                .expect("block accepted");
        } else {
            api.unblock_group_member(gid.clone(), member.clone())
                .await
                .expect("unblock accepted");
        }
        let acked = wait_for(api, |ev| match ev {
            NodeEvent::GroupMemberBlocked {
                member_dest_hash_hex,
                inserted: true,
                ..
            } if blocked && *member_dest_hash_hex == member => Some(()),
            NodeEvent::GroupMemberUnblocked {
                member_dest_hash_hex,
                removed: true,
                ..
            } if !blocked && *member_dest_hash_hex == member => Some(()),
            _ => None,
        })
        .await;
        assert!(
            acked.is_some(),
            "no ack for blocked={blocked} of {member}: the action was not applied",
        );
    }

    api.stop().await.expect("alice stop");
    gid
}

/// MEASUREMENT (step 1): the block itself survives a node restart.
///
/// The reader is `AddGroupMember`, which asks `is_blocked` before inviting and
/// answers `GroupMemberBlockedReject`. Both invites are sent after the restart,
/// the forgiven member FIRST: commands and reliable events are FIFO, so by the
/// time the blocked member's reject arrives the forgiven member's invite has
/// been handled, and a reject for it would already have been seen. That is the
/// execution proof for the control arm — its zero is not a timeout.
#[test]
fn a_member_block_survives_a_node_restart() {
    let (api, dir) = api_with_identity("survives", "alice");
    rt().block_on(async {
        let gid = first_session(&api).await;
        listen(&api).await;

        api.add_group_member(gid.clone(), forgiven_hex())
            .await
            .expect("invite of the forgiven member accepted");
        api.add_group_member(gid.clone(), blocked_hex())
            .await
            .expect("invite of the blocked member accepted");

        let mut rejected = Vec::new();
        let reached_blocked = wait_for(&api, |ev| match ev {
            NodeEvent::GroupMemberBlockedReject {
                group_id_hex,
                member_dest_hash_hex,
            } if *group_id_hex == gid => {
                rejected.push(member_dest_hash_hex.clone());
                (*member_dest_hash_hex == blocked_hex()).then_some(())
            }
            _ => None,
        })
        .await;
        api.stop().await.ok();

        assert!(
            reached_blocked.is_some(),
            "no GroupMemberBlockedReject after the restart: the block did not survive it",
        );
        assert_eq!(
            rejected,
            vec![blocked_hex()],
            "only the member still blocked may be rejected",
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// The fix: after a restart the UI can ask for the blocklist and gets back
/// exactly the members blocked now.
///
/// The answer travels as `GroupMemberBlocked { inserted: false }`, one per
/// blocked member, on the same reliable band as the live acks. The end of the
/// answer is fixed by a marker command sent right after the request: the
/// blocked member's invite, whose `GroupMemberBlockedReject` can only arrive
/// after every event of the snapshot. So the forgiven member's absence is read
/// off a completed answer, not off a timeout.
#[test]
fn the_blocklist_snapshot_after_a_restart_lists_the_blocked_member() {
    let (api, dir) = api_with_identity("snapshot", "alice");
    rt().block_on(async {
        let gid = first_session(&api).await;
        listen(&api).await;

        api.request_group_blocklist(gid.clone())
            .await
            .expect("blocklist request accepted by a running node");
        api.add_group_member(gid.clone(), blocked_hex())
            .await
            .expect("marker invite accepted");

        let mut listed = Vec::new();
        let reached_marker = wait_for(&api, |ev| match ev {
            NodeEvent::GroupMemberBlocked {
                group_id_hex,
                member_dest_hash_hex,
                inserted,
            } if *group_id_hex == gid => {
                listed.push((member_dest_hash_hex.clone(), *inserted));
                None
            }
            NodeEvent::GroupMemberBlockedReject { group_id_hex, .. } if *group_id_hex == gid => {
                Some(())
            }
            _ => None,
        })
        .await;
        api.stop().await.ok();

        assert!(
            reached_marker.is_some(),
            "the marker reject never came: the answer cannot be read as complete",
        );
        assert_eq!(
            listed,
            vec![(blocked_hex(), false)],
            "the snapshot must list exactly the members blocked now, as hydration \
             (`inserted = false`), and not the member unblocked before the restart",
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}
