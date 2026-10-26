// SPDX-License-Identifier: Apache-2.0
use super::*;

/// An owner (`alice`) with a channel whose members are `bob`, then `carol`.
struct ChannelStand {
    api: Arc<NodeApi>,
    dir: PathBuf,
    roster_id_hex: String,
    bob_dest_hex: String,
    carol_dest_hex: String,
}

impl Drop for ChannelStand {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

async fn channel_with_two_members(tag: &str) -> ChannelStand {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-roster-overflow-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("stand config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    for name in ["alice", "bob", "carol"] {
        api.identity_create(name.into(), false)
            .expect("identity_create");
    }
    let roster_id_hex = api
        .roster_create("alice".into(), "news".into(), FfiRosterPolicy::Group)
        .expect("roster_create")
        .roster_id_hex;
    let bob = api.identity_load("bob".into()).expect("load bob");
    let carol = api.identity_load("carol".into()).expect("load carol");
    api.roster_add_member(
        "alice".into(),
        roster_id_hex.clone(),
        bob.hybrid_identity_hex,
        FfiRosterRole::Member,
    )
    .expect("add bob");
    // Fan-out order is `added_at_ms ASC`; a tie would leave it to SQLite.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    api.roster_add_member(
        "alice".into(),
        roster_id_hex.clone(),
        carol.hybrid_identity_hex,
        FfiRosterRole::Member,
    )
    .expect("add carol");
    ChannelStand {
        api,
        dir,
        roster_id_hex,
        bob_dest_hex: bob.destination_hash_hex,
        carol_dest_hex: carol.destination_hash_hex,
    }
}

/// Installs a running-node stand-in whose command queue already holds
/// `prefill` commands. The receiver is handed back and must be kept: a
/// dropped receiver turns `Full` into `Closed`.
async fn stall_node_with_queue_holding(
    api: &NodeApi,
    prefill: usize,
) -> mpsc::Receiver<CoreCommand> {
    let (commands_tx, commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
    for i in 0..prefill {
        commands_tx
            .try_send(CoreCommand::SyncPropagation)
            .unwrap_or_else(|e| panic!("prefill command {i} of {prefill} rejected: {e}"));
    }
    *api.state.lock().await = Some(RunState {
        cancel: CancellationToken::new(),
        join: tokio::spawn(std::future::pending::<Result<(), std::convert::Infallible>>()),
        commands_tx,
        local: None,
    });
    commands_rx
}

#[tokio::test]
async fn a_post_that_overflows_the_command_queue_names_the_member_left_out() {
    let stand = channel_with_two_members("partial").await;
    let prefill = COMMANDS_BUFFER - 1;
    let _undrained = stall_node_with_queue_holding(&stand.api, prefill).await;

    let outcome = stand
        .api
        .roster_post("alice".into(), stand.roster_id_hex.clone(), "hello".into())
        .await
        .expect("one copy fits, so the post is a partial success, not an error");

    println!(
        "ARM partial prefill={prefill} send_ids={} skipped={:?} bob={} carol={}",
        outcome.send_ids.len(),
        outcome.skipped_members,
        stand.bob_dest_hex,
        stand.carol_dest_hex
    );
    assert_eq!(
        outcome.send_ids.len(),
        1,
        "the first copy (bob) takes the last free slot"
    );
    assert_eq!(
        outcome.skipped_members,
        vec![stand.carol_dest_hex.clone()],
        "the copy that met a full queue must be reported by its member's LXMF address"
    );
}

#[tokio::test]
async fn a_post_that_enqueues_no_copy_at_all_is_a_transport_error() {
    let stand = channel_with_two_members("all-full").await;
    let prefill = COMMANDS_BUFFER;
    let _undrained = stall_node_with_queue_holding(&stand.api, prefill).await;

    let result = stand
        .api
        .roster_post("alice".into(), stand.roster_id_hex.clone(), "hello".into())
        .await;

    println!("ARM all-full prefill={prefill} result={result:?}");
    match result {
        Err(FfiError::Transport(msg)) => assert!(
            msg.contains("command buffer full"),
            "the error must name the full queue: {msg}"
        ),
        other => {
            panic!("no copy was enqueued, so the caller must get Err(Transport), got {other:?}")
        }
    }
}
