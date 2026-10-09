// SPDX-License-Identifier: Apache-2.0
//! `GROUP-ADMIN-REMOVE-NO-CRED-MAP`, second half: a removal refusal must reach
//! the UI, rather than settling in a `warn!` on the device.
//!
//! The register level (who may be removed and why not) is already covered by
//! `group_admin_remove.rs`. Here exactly the seam between the register and the
//! outside is checked: `handle_command` on `Err` from `remove_member` emits
//! `NodeEvent::GroupMemberRemoveFailed`.
//!
//! The test is deliberately **single-node and without peers**: the refusal is born locally, before
//! any fan-out, and pulling a second `node_loop` into the scene would mean measuring
//! the wrong seam. The scene is kept sparse for the same reason — dense neighbouring
//! traffic would fix the defect for us.
//!
//! The control arm EXISTS and it is mandatory: without it "a refusal event arrived"
//! is indistinguishable from "the node rejects everything". So next to it we check
//! that a successful group creation still yields `GroupCreated`.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

async fn wait_for<F, T>(rx: &mut mpsc::Receiver<NodeEvent>, timeout: Duration, mut pick: F) -> T
where
    F: FnMut(&NodeEvent) -> Option<T>,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Some(ev) => {
                    if let Some(t) = pick(&ev) {
                        return t;
                    }
                }
                None => panic!("events channel closed"),
            }
        }
    })
    .await
    .expect("event timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusing_to_remove_a_stranger_reaches_the_ui_instead_of_the_log() {
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let db = tmp_db("a");

    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(db.clone(), None).unwrap(),
        seconds: 0,
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    // A listening socket that nobody connects to: the air is empty on purpose —
    // the refusal is born locally, before any fan-out. We cannot go without interfaces
    // entirely: `MultiTransport` requires at least one (otherwise recv lockup).
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let join = tokio::spawn(async move {
        node_loop(MultiTransport::new(vec![Iface::Server(server)]), ctx).await
    });

    // Control arm: the node works at all and can answer with success.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "team".to_string(),
            initial_members: vec![],
        })
        .await
        .unwrap();
    let group_id = wait_for(&mut ev_rx, Duration::from_secs(30), |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;

    // The check itself: remove someone who was never invited. The register
    // must refuse, and the refusal must travel outside.
    let stranger = [0x5au8; min_identity::ADDRESS_LEN];
    cmd_tx
        .send(NodeCommand::RemoveGroupMember {
            group_id: group_id.clone(),
            member_dest_hash: stranger,
        })
        .await
        .unwrap();

    let (failed_gid, failed_member, reason) =
        wait_for(&mut ev_rx, Duration::from_secs(30), |ev| match ev {
            NodeEvent::GroupMemberRemoveFailed {
                group_id,
                member_dest_hash,
                reason,
            } => Some((group_id.clone(), *member_dest_hash, reason.clone())),
            _ => None,
        })
        .await;

    assert_eq!(failed_gid, group_id, "the refusal concerned another group");
    assert_eq!(
        failed_member, stranger,
        "the refusal concerned another member"
    );
    assert!(
        !reason.is_empty(),
        "the reason is empty — the UI has nothing to show, and silence is exactly what we are fixing"
    );

    cancel.cancel();
    let _ = join.await;
    std::fs::remove_dir_all(db.parent().unwrap()).ok();
}
