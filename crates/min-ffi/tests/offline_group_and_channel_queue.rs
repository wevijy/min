// SPDX-License-Identifier: Apache-2.0
//! `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`, the fix: a post composed while
//! the transports were off survives the refusal and goes out once the network is back.
//!
//! The loss measurement lives in the neighbouring file `offline_group_and_channel.rs`; it stays
//! green: we do not change the semantics of `roster_post` and `send_group_message`, they
//! still honestly refuse. What changes is that the caller now gets somewhere to put
//! what was written: `queue_roster_post_offline` /
//! `queue_group_message_offline`, store-direct, like `queue_lxmf_offline` for 1-1.
//!
//! **The home of a waiting row is the chat, not `outbox`** (decision 2026-09-03):
//! `group_inbox` for an MLS group, `roster_posts` for a channel and a roster group. A
//! group post has no single addressee, while `outbox.dest_hash` is declared
//! `NOT NULL` — the post would land in the 1-1 feed with a random person.
//!
//! **Each arm proves it reached the refusal on ITS OWN branch.** There are three branches:
//! `send_group_message`, `roster_post` by the owner (fan-out over the participants), and
//! `roster_post` by a participant (one copy to the owner with `rel_from`). For the owner of an
//! empty roster `roster_post` returns `Ok` BEFORE the node is contacted, so an
//! arm that forgot to add a recipient would turn green without touching the mechanism — the
//! participants here are counted, not assumed.

use min_ffi::{FfiError, FfiRosterPolicy, FfiRosterRole, NodeApi, NodeEvent};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-offline-grpq-{}-{}-{}",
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
    api.identity_create(name.to_string(), false).unwrap();
    (api, dir)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Wait for the first send receipt and return its `send_id`.
///
/// Execution proof: a receipt arrives only for a command really
/// accepted by `node_loop`. Its absence means the drain did not reach the node,
/// and that is exactly the case the arm must tell apart from "all good".
async fn first_send_receipt(api: &NodeApi, budget: usize) -> Option<(String, min_ffi::SendStatus)> {
    for _ in 0..budget {
        match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
            Ok(Ok(Some(NodeEvent::SendReceipt { send_id, status }))) => {
                return Some((send_id, status))
            }
            Ok(Ok(Some(_))) => continue,
            _ => return None,
        }
    }
    None
}

/// BRANCH 1: `send_group_message` (the MLS group).
///
/// The scene in the user's order: network present → group created → network
/// off → the user writes. The refusal on its own branch is proven by calling
/// `send_group_message` itself: it must return `NotRunning` before any
/// write, and only after that does the queue come into play.
#[test]
fn queued_mls_group_message_goes_out_when_the_transport_comes_back() {
    let (api, dir) = api_with_identity("mls", "alice");
    let test_rt = rt();
    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen");
        api.create_group("своя группа".to_string(), Vec::new())
            .await
            .expect("create_group is accepted by a running node");

        // Counter of what was examined: `group_id` is taken from the event, not
        // invented. Without it the arm would measure a refusal in parsing the hex.
        let mut group_id_hex = None;
        for _ in 0..40 {
            match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
                Ok(Ok(Some(NodeEvent::GroupCreated {
                    group_id_hex: ref id,
                    ..
                }))) => {
                    group_id_hex = Some(id.clone());
                    break;
                }
                Ok(Ok(Some(_))) => continue,
                _ => break,
            }
        }
        let group_id_hex =
            group_id_hex.expect("node did not report the created group — scene not assembled");

        // The user turns the transports off.
        api.stop().await.expect("alice stop");
        let before = api
            .group_history("alice".to_string(), group_id_hex.clone(), 50)
            .expect("group history is readable")
            .len();

        // Execution proof: the refusal came ON ITS OWN branch.
        let err = api
            .send_group_message(
                None,
                group_id_hex.clone(),
                "напишу в группу без сети".to_string(),
            )
            .await
            .expect_err("node stopped — sending to the group must refuse");
        assert!(
            matches!(err, FfiError::NotRunning),
            "expected NotRunning (send_group_message branch), got {err:?}"
        );

        // The fix: the same message through the queue.
        let send_id = api
            .queue_group_message_offline(
                "alice".to_string(),
                None,
                group_id_hex.clone(),
                "напишу в группу без сети".to_string(),
            )
            .expect("queue must accept the message with transports switched off");
        assert!(!send_id.is_empty());

        let hist = api
            .group_history("alice".to_string(), group_id_hex.clone(), 50)
            .unwrap();
        assert_eq!(
            hist.len(),
            before + 1,
            "the bubble must stand in the history of ITS group — where it was written"
        );
        let queued = hist.last().unwrap();
        assert!(queued.mine, "only one's own message may wait for transport");
        assert_eq!(queued.text, "напишу в группу без сети");
        assert!(
            queued.pending,
            "the row must call itself pending — otherwise the UI lies about delivery"
        );

        // The network returns — the node must drain the queue itself.
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen again");

        // Execution proof: the receipt arrived under the SAME `send_id` ⇒
        // the drain took exactly our row and handed it to the node.
        let (receipt_id, receipt_status) = first_send_receipt(&api, 40)
            .await
            .expect("node sent no receipts — the drain did not reach it");
        assert_eq!(
            receipt_id, send_id,
            "node received not our deferred group message"
        );
        // The scene discriminator: the group must survive a node restart. If it did not,
        // the node would reject the message before writing it to history, and the arm would measure
        // not the drain but the loss of MLS state.
        assert!(
            !matches!(
                receipt_status,
                min_ffi::SendStatus::Failed {
                    reason: min_ffi::SendFailReason::GroupUnknown
                }
            ),
            "node did not recognise the group after restart: {receipt_status:?}"
        );
        // MEASUREMENT 2026-09-03: for a "group of one" the node replies
        // `Failed { NoGroupMembers }` and does NOT
        // write its own history row. This is the argument against deleting the waiting row:
        // deleting it would lose the message entirely in the very slice for which
        // the backlog row was created.
        assert!(
            matches!(
                receipt_status,
                min_ffi::SendStatus::Failed {
                    reason: min_ffi::SendFailReason::NoGroupMembers
                }
            ),
            "scene 'group of one' changed: {receipt_status:?} — reread whether the node now writes its own history row"
        );

        api.stop().await.ok();
        let after = api
            .group_history("alice".to_string(), group_id_hex, 50)
            .expect("group history readable after parsing");
        assert_eq!(
            after.len(),
            before + 1,
            "written in place and not duplicated: the mark was cleared, the row was not"
        );
        let sent = after.last().unwrap();
        assert_eq!(sent.text, "напишу в группу без сети");
        assert!(
            !sent.pending,
            "queue parsed — the pending mark must disappear"
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// BRANCH 2: `roster_post` by the channel owner (fan-out over the participants).
///
/// The owner's branch reaches the node only when there is someone to fan out to, so a
/// participant is added to the roster and counted: without them `roster_post` would return
/// `Ok` with an empty fan-out, and the arm would turn green without touching the mechanism.
#[test]
fn queued_channel_post_goes_out_when_the_transport_comes_back() {
    let (api, dir) = api_with_identity("channel", "alice");
    let bob_hybrid = api
        .identity_create("bob".to_string(), false)
        .unwrap()
        .hybrid_identity_hex;

    let created = api
        .roster_create(
            "alice".to_string(),
            "канал".to_string(),
            FfiRosterPolicy::Group,
        )
        .expect("roster is created store-direct, the node is not needed for that");
    let rid = created.roster_id_hex.clone();
    api.roster_add_member(
        "alice".to_string(),
        rid.clone(),
        bob_hybrid,
        FfiRosterRole::Member,
    )
    .expect("member is added store-direct");

    // Counter of what was examined, counting exactly the quantity the code
    // branches on: `roster_create` makes the owner a member, and the fan-out
    // filters them out. An empty remainder would return `Ok` before the node is contacted.
    let alice_hybrid = api
        .identity_load("alice".to_string())
        .unwrap()
        .hybrid_identity_hex;
    let recipients = api
        .roster_members("alice".to_string(), rid.clone())
        .unwrap()
        .into_iter()
        .filter(|m| m.member_identity_hex != alice_hybrid)
        .count();
    assert_eq!(
        recipients, 1,
        "channel must have a recipient ≠ owner — otherwise the branch does not reach the node"
    );

    let test_rt = rt();
    test_rt.block_on(async {
        // Execution proof: the refusal came ON ITS OWN branch (the owner's).
        let err = api
            .roster_post(
                "alice".to_string(),
                rid.clone(),
                "пост, написанный без сети".to_string(),
            )
            .await
            .expect_err("node not running — fan-out must refuse");
        assert!(
            matches!(err, FfiError::NotRunning),
            "expected NotRunning (owner branch), got {err:?}"
        );

        let marker = api
            .queue_roster_post_offline(
                "alice".to_string(),
                rid.clone(),
                "пост, написанный без сети".to_string(),
            )
            .expect("queue must accept the post with transports switched off");
        assert!(!marker.is_empty());

        let feed = api
            .roster_posts("alice".to_string(), rid.clone(), 50)
            .unwrap();
        assert_eq!(
            feed.len(),
            1,
            "the bubble must stand in the feed of its channel"
        );
        assert_eq!(feed[0].content, "пост, написанный без сети");
        assert!(
            feed[0].pending,
            "the post is not yet sent — and must say so"
        );
        assert_eq!(
            api.history("alice".to_string(), 50).unwrap().len(),
            0,
            "the post has not yet reached the send queue — there was no node"
        );

        // The network returns.
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen");

        // Execution proof: the node accepted the send command — so the drain
        // built the fan-out along THIS branch and reached the node.
        let (receipt, _) = first_send_receipt(&api, 40)
            .await
            .expect("node received no copy of the deferred post");
        api.stop().await.ok();

        let sent = api.history("alice".to_string(), 50).unwrap();
        assert_eq!(
            sent.len(),
            1,
            "exactly one copy — by the number of members ≠ owner"
        );
        assert_eq!(sent[0].text, "пост, написанный без сети");
        assert!(sent[0].mine);
        assert_eq!(
            sent[0].send_id.as_deref(),
            Some(receipt.as_str()),
            "send row and receipt must be about the same copy"
        );

        let feed = api.roster_posts("alice".to_string(), rid, 50).unwrap();
        assert_eq!(feed.len(), 1, "feed did not split");
        assert!(
            !feed[0].pending,
            "post sent — the pending mark must disappear"
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// BRANCH 3: `roster_post` by a participant of a roster group (one copy to the owner).
///
/// This branch is different — not a fan-out but one LXMF to the owner with `rel_from` — so
/// it is measured separately. The role is checked before sending: with `my_role == Owner` the arm
/// would go into the branch above and would measure the wrong thing.
#[tokio::test(flavor = "multi_thread")]
async fn queued_group_member_post_goes_out_when_the_transport_comes_back() {
    let (owner, dir_o) = api_with_identity("grp-owner", "bob");
    let (member, dir_m) = api_with_identity("grp-member", "alice");

    let created = owner
        .roster_create(
            "bob".to_string(),
            "группа".to_string(),
            FfiRosterPolicy::Group,
        )
        .expect("owner creates the roster store-direct");
    let joined = member
        .roster_accept("alice".to_string(), created.invite_bytes)
        .await
        .expect("invite is accepted store-direct");
    let rid = joined.roster_id_hex.clone();

    // Counter of what was examined: the branch is specifically the member side.
    assert_eq!(
        joined.my_role,
        FfiRosterRole::Member,
        "the bench must measure the member branch, not the owner's"
    );
    assert_eq!(joined.policy, FfiRosterPolicy::Group);

    {
        // Execution proof: the refusal came ON ITS OWN branch (the participant's).
        let err = member
            .roster_post(
                "alice".to_string(),
                rid.clone(),
                "участник пишет в офлайне".to_string(),
            )
            .await
            .expect_err("node not running — sending to the owner must refuse");
        assert!(
            matches!(err, FfiError::NotRunning),
            "expected NotRunning (member branch), got {err:?}"
        );

        let marker = member
            .queue_roster_post_offline(
                "alice".to_string(),
                rid.clone(),
                "участник пишет в офлайне".to_string(),
            )
            .expect("queue must accept the member's post");
        assert!(!marker.is_empty());

        let feed = member
            .roster_posts("alice".to_string(), rid.clone(), 50)
            .unwrap();
        assert_eq!(feed.len(), 1, "own copy of the post is in the group feed");
        assert_eq!(feed[0].content, "участник пишет в офлайне");
        assert!(feed[0].pending);

        member
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice listen");

        let (receipt, _) = first_send_receipt(&member, 40)
            .await
            .expect("node did not receive the member's deferred post");
        member.stop().await.ok();

        let sent = member.history("alice".to_string(), 50).unwrap();
        assert_eq!(sent.len(), 1, "exactly one copy — it goes to the owner");
        assert_eq!(sent[0].text, "участник пишет в офлайне");
        assert_eq!(sent[0].send_id.as_deref(), Some(receipt.as_str()));

        let feed = member.roster_posts("alice".to_string(), rid, 50).unwrap();
        assert_eq!(feed.len(), 1, "feed did not split");
        assert!(
            !feed[0].pending,
            "post left — the pending mark must disappear"
        );
    }
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_m).ok();
}

/// Wait on `api`'s event feed until `pick` returns `Some`, or give up.
///
/// The budget counts events, and every event gets its own timeout: a silent
/// feed ends the wait instead of hanging the test.
async fn wait_event<T>(
    api: &NodeApi,
    budget: usize,
    mut pick: impl FnMut(NodeEvent) -> Option<T>,
) -> Option<T> {
    for _ in 0..budget {
        match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
            Ok(Ok(Some(ev))) => {
                if let Some(found) = pick(ev) {
                    return Some(found);
                }
            }
            _ => return None,
        }
    }
    None
}

/// `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: a group post written offline
/// must stay ONE history row after the startup drain, also in a group that
/// has an accepted member.
///
/// The "group of one" arm above cannot see a duplicate: there the node exits
/// with `no known members yet` before its own history write. This scene gets
/// past that exit on purpose — two nodes, the member has joined through the
/// Welcome, and the receipt of the drained message is checked not to be that
/// exit, so the arm measures the insert and not the early return.
///
/// Live control in the same group: an online post is exactly one row. Rows are
/// counted per message text, so the control and the drained post cannot mask
/// each other.
// The `SCENE` line carries the measured counts for `--nocapture` runs.
#[allow(clippy::print_stderr)]
#[test]
fn drained_group_post_with_an_accepted_member_is_one_history_row() {
    const ONLINE: &str = "online control post";
    const OFFLINE: &str = "written with the transport off";

    let dir_a = temp_dir("dup-alice");
    let dir_b = temp_dir("dup-bob");
    for d in [&dir_a, &dir_b] {
        std::fs::write(
            d.join("config.toml"),
            "[announce]\nself_interval_secs = 1\n",
        )
        .unwrap();
    }
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    // A group still finds its members by their announce (TASK-596), which
    // the app's node no longer sends (TASK-592).
    alice.set_personal_announce(true);
    bob.set_personal_announce(true);
    let alice_dest = alice
        .identity_create("alice".to_string(), false)
        .unwrap()
        .destination_hash_hex;
    let bob_dest = bob
        .identity_create("bob".to_string(), false)
        .unwrap()
        .destination_hash_hex;

    let rows_with = |text: &str, gid: &str| {
        alice
            .group_history("alice".to_string(), gid.to_string(), 500)
            .expect("group history is readable")
            .into_iter()
            .filter(|h| h.text == text)
            .collect::<Vec<_>>()
    };

    let test_rt = rt();
    test_rt.block_on(async {
        let addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob listen");
        alice
            .start_client("alice".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("alice client");

        let heard_bob = wait_event(&alice, 60, |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash_hex,
                ..
            } if destination_hash_hex == bob_dest => Some(()),
            _ => None,
        })
        .await;
        assert!(heard_bob.is_some(), "alice never heard bob's announce");
        let heard_alice = wait_event(&bob, 60, |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash_hex,
                ..
            } if destination_hash_hex == alice_dest => Some(()),
            _ => None,
        })
        .await;
        assert!(heard_alice.is_some(), "bob never heard alice's announce");

        alice
            .create_group("duo".to_string(), vec![bob_dest.clone()])
            .await
            .expect("create_group accepted by a running node");
        let gid = wait_event(&alice, 200, |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } => Some(group_id_hex),
            _ => None,
        })
        .await
        .expect("alice never reported the created group");
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Bob did not scan a QR, so
        // the Welcome reaches him as a question and he joins nothing until he
        // answers. The answer is the product path, the same call the UI makes.
        let asked_by = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupInviteOffered { sender_hex, .. } => Some(sender_hex),
            _ => None,
        })
        .await
        .expect("bob was never asked about the invitation");
        bob.answer_group_invite(asked_by, true)
            .await
            .expect("answering an invitation is accepted by a running node");
        // Proof the member is ACCEPTED, not merely invited: bob joins only by
        // processing the Welcome.
        let joined = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } if group_id_hex == gid => Some(()),
            _ => None,
        })
        .await;
        assert!(joined.is_some(), "bob never joined the group via Welcome");

        // Live control: an online post.
        let online_id = alice
            .send_group_message(None, gid.clone(), ONLINE.to_string())
            .await
            .expect("online group send accepted");
        let online_status = wait_event(&alice, 400, |ev| match ev {
            NodeEvent::SendReceipt { send_id, status } if send_id == online_id => Some(status),
            _ => None,
        })
        .await
        .expect("no receipt for the online control post");
        let bob_got_online = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupMessageReceived { plaintext, .. } if plaintext == ONLINE.as_bytes() => {
                Some(())
            }
            _ => None,
        })
        .await;
        assert!(
            bob_got_online.is_some(),
            "bob never decrypted the online post — the member is not in the group"
        );

        // The user turns every transport off and writes.
        alice.stop().await.expect("alice stop");
        let online_rows = rows_with(ONLINE, &gid).len();
        let queued_id = alice
            .queue_group_message_offline(
                "alice".to_string(),
                None,
                gid.clone(),
                OFFLINE.to_string(),
            )
            .expect("offline queue accepts the post");
        let queued_rows = rows_with(OFFLINE, &gid);

        // The transport comes back: the startup drain hands the post to the node.
        alice
            .start_client("alice".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("alice client restart");
        // Proof of execution: a receipt under the QUEUED send_id exists only if
        // the drain built the command and `node_loop` handled it.
        let drained_status = wait_event(&alice, 400, |ev| match ev {
            NodeEvent::SendReceipt { send_id, status } if send_id == queued_id => Some(status),
            _ => None,
        })
        .await
        .expect("no receipt for the drained post — the drain never reached the node");
        alice.stop().await.ok();
        bob.stop().await.ok();

        let drained_rows = rows_with(OFFLINE, &gid);
        eprintln!(
            "SCENE online_status={online_status:?} online_rows={online_rows} \
             queued_rows={} queued_pending={} drained_status={drained_status:?} \
             drained_rows={} drained_pending={}",
            queued_rows.len(),
            queued_rows.iter().filter(|r| r.pending).count(),
            drained_rows.len(),
            drained_rows.iter().filter(|r| r.pending).count(),
        );

        assert_eq!(online_rows, 1, "live control: an online post is one row");
        assert_eq!(queued_rows.len(), 1, "the queued post is one row");
        assert!(
            queued_rows[0].pending,
            "the queued row names itself pending"
        );
        // Discriminator against the "group of one" scene: the drained message
        // must have got past the early exits, up to the node's history write.
        assert!(
            !matches!(
                drained_status,
                min_ffi::SendStatus::Failed {
                    reason: min_ffi::SendFailReason::NoGroupMembers
                        | min_ffi::SendFailReason::GroupUnknown
                }
            ),
            "the drained post hit an early exit, the scene measured nothing: \
             {drained_status:?}"
        );
        assert_eq!(
            drained_rows.len(),
            1,
            "the drained post must stay one history row, not the queued row plus the node's"
        );
        assert_eq!(
            drained_rows[0].ts_ms, queued_rows[0].ts_ms,
            "the surviving row is the one the user wrote, not a node-written copy"
        );
        assert!(
            !drained_rows[0].pending,
            "the drain is done — the pending marker must be gone"
        );
    });
    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}
