// SPDX-License-Identifier: Apache-2.0
//! TASK-477: Wi-Fi and BLE switch on a running node, without a stop and a
//! start. The start reads the sealed identity and so needs the device key;
//! the switch must not, so it works with the key locked (Min in the
//! background, the notification buttons).
//!
//! The scene is the Android shape: a TCP node and BLE in one
//! `start_combined`, the radio played by the test through the FFI calls the
//! Kotlin radio makes. Wi-Fi cannot come up here (no link-local interface
//! in the gate), so its arm is the refusal: a Wi-Fi that does not start
//! changes nothing.

use std::path::PathBuf;
use std::time::Duration;

use min_ffi::{FfiError, NodeApi, NodeEvent, TcpPeer};
use min_identity::ADDRESS_LEN;
use min_transport::{serve, ServerEvent};
use tokio::time::timeout;

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const MTU: u16 = 185;
const WAIT: Duration = Duration::from_secs(10);
/// How long "nothing more came" is watched for.
const QUIET: Duration = Duration::from_millis(800);

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-hot-switch-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap()
}

fn ble_addr() -> String {
    format!("ble://{}", hex::encode(PEER))
}

/// The peer events of the node, until one matches `want` or the window ends.
async fn wait_for(api: &NodeApi, want: impl Fn(&NodeEvent) -> bool) -> Vec<NodeEvent> {
    let mut seen = Vec::new();
    let found = timeout(WAIT, async {
        loop {
            match api.recv_event().await {
                Ok(Some(ev)) => {
                    let hit = want(&ev);
                    seen.push(ev);
                    if hit {
                        return;
                    }
                }
                other => panic!("event stream ended: {other:?}"),
            }
        }
    })
    .await;
    assert!(found.is_ok(), "the event did not come; seen: {seen:?}");
    seen
}

/// Every event of the node within [`QUIET`].
async fn drain(api: &NodeApi) -> Vec<NodeEvent> {
    let mut seen = Vec::new();
    while let Ok(Ok(Some(ev))) = timeout(QUIET, api.recv_event()).await {
        seen.push(ev);
    }
    seen
}

fn downs(events: &[NodeEvent], prefix: &str) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, NodeEvent::PeerDisconnected { addr } if addr.starts_with(prefix)))
        .count()
}

fn is_up(ev: &NodeEvent, prefix: &str) -> bool {
    matches!(ev, NodeEvent::PeerConnected { addr } if addr.starts_with(prefix))
}

/// The radio's outbound long-poll: `true` if it would wait (BLE is up),
/// `false` if it answers "no BLE" at once.
async fn ble_outbound_open(api: &NodeApi) -> bool {
    match timeout(QUIET, api.recv_ble_outbound()).await {
        Err(_) => true,
        Ok(None) => false,
        // A queued chunk means the channel is open too.
        Ok(Some(_)) => true,
    }
}

/// AC#1 and AC#2: with the store sealed and the key locked, BLE goes off and
/// on again; its peer goes down once and comes back, and the TCP link of the
/// same node is not touched.
#[test]
fn ble_switches_with_the_key_locked_and_tcp_stays_up() {
    let dir = temp_dir("ble");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        let mut node = serve("127.0.0.1:0", None).await.expect("serve");
        let tcp = vec![TcpPeer {
            addr: node.local_addr.to_string(),
            expect_id_hex: None,
            wrapper: None,
            pin: None,
            sni: None,
            alternates: Vec::new(),
            try_order: Vec::new(),
        }];
        api.start_combined("alice".into(), tcp, false, true, None, "delivery".into())
            .await
            .expect("start_combined");
        wait_for(&api, |e| is_up(e, "tcp://")).await;
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("ble peer up");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;

        // The key goes, as on every backgrounding (SEC-9). Control: what a
        // restart would read is refused now.
        api.lock_dek().await.expect("lock");
        assert!(
            matches!(
                api.rollback_anchor("alice".into()),
                Err(FfiError::DekLocked)
            ),
            "scene: the key is locked"
        );

        // BLE off.
        api.set_local_transports(false, false, None)
            .await
            .expect("BLE off with the key locked");
        let after_off = drain(&api).await;
        assert_eq!(
            downs(&after_off, &ble_addr()),
            1,
            "the BLE peer goes down exactly once: {after_off:?}"
        );
        assert_eq!(downs(&after_off, "tcp://"), 0, "the TCP link stays up");
        assert!(
            !ble_outbound_open(&api).await,
            "BLE off: the radio's outbound answers at once"
        );
        assert!(
            matches!(
                api.ble_peer_connected(PEER.to_vec(), MTU).await,
                Err(FfiError::NotRunning)
            ),
            "BLE off: the radio's reports are refused"
        );

        // BLE on again, still locked.
        api.set_local_transports(false, true, None)
            .await
            .expect("BLE on with the key locked");
        assert!(
            ble_outbound_open(&api).await,
            "BLE on: the radio's outbound waits for traffic"
        );
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("the radio reports the peer to the new BLE");
        let back = wait_for(&api, |e| is_up(e, &ble_addr())).await;
        assert_eq!(downs(&back, "tcp://"), 0, "the TCP link stays up: {back:?}");

        // The TCP node saw no drop through all of it.
        let mut node_saw = Vec::new();
        while let Ok(Some(ev)) = timeout(QUIET, node.events.recv()).await {
            node_saw.push(ev);
        }
        assert!(
            !node_saw
                .iter()
                .any(|e| matches!(e, ServerEvent::PeerDisconnected { .. })),
            "the TCP node lost its link: {node_saw:?}"
        );

        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// Wi-Fi that cannot start (no such interface, or none named) changes
/// nothing: BLE stays up and its peer stays reported.
#[test]
fn a_wifi_that_does_not_start_changes_nothing() {
    let dir = temp_dir("wifi");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        assert!(
            matches!(
                api.set_local_transports(false, true, None).await,
                Err(FfiError::NotRunning)
            ),
            "no node: nothing to switch"
        );
        assert!(!api.wifi_carrier().await, "TASK-857: no node, no carrier");
        api.start_combined("alice".into(), vec![], false, true, None, "delivery".into())
            .await
            .expect("start_combined");
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("ble peer up");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;

        assert!(
            matches!(
                api.set_local_transports(true, false, None).await,
                Err(FfiError::InvalidArgument(_))
            ),
            "Wi-Fi without an interface name is refused"
        );
        assert!(
            matches!(
                api.set_local_transports(true, false, Some("min-no-such-if0".into()))
                    .await,
                Err(FfiError::Transport(_))
            ),
            "Wi-Fi on a missing interface is refused"
        );
        let after = drain(&api).await;
        assert_eq!(
            downs(&after, "ble://"),
            0,
            "BLE was not taken down: {after:?}"
        );
        assert!(ble_outbound_open(&api).await, "BLE is still up");
        // TASK-857: a Wi-Fi that never came up is no Wi-Fi carrier.
        assert!(!api.wifi_carrier().await, "no Wi-Fi interface, no carrier");

        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// How long a node with no interface is watched for staying up: longer
/// than [`QUIET`], so the loop's own timers get their turn with nothing to
/// send on.
const DEAF_WINDOW: Duration = Duration::from_secs(3);

/// TASK-479 AC#2: the last interface going off leaves the node running
/// with none, with the key locked (the notification buttons in the
/// background); BLE on again brings its peer back, with no start.
#[test]
fn the_last_interface_off_keeps_the_node_running() {
    let dir = temp_dir("deaf");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        // BLE is the only interface: no TCP node, no Wi-Fi.
        api.start_combined("alice".into(), vec![], false, true, None, "delivery".into())
            .await
            .expect("start_combined");
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("ble peer up");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;
        api.lock_dek().await.expect("lock");
        assert!(
            matches!(
                api.rollback_anchor("alice".into()),
                Err(FfiError::DekLocked)
            ),
            "scene: the key is locked"
        );

        api.set_local_transports(false, false, None)
            .await
            .expect("the last interface off");
        // The node stays: its event stream neither ends (`Ok(None)`, a
        // stop) nor fails (`Err`, the loop gone on its own).
        let mut after_off = Vec::new();
        let ended = timeout(DEAF_WINDOW, async {
            loop {
                match api.recv_event().await {
                    Ok(Some(ev)) => after_off.push(ev),
                    other => return other,
                }
            }
        })
        .await;
        assert!(
            ended.is_err(),
            "the node ended with no interface: {ended:?}; events {after_off:?}"
        );
        assert_eq!(
            downs(&after_off, &ble_addr()),
            1,
            "the BLE peer goes down exactly once: {after_off:?}"
        );
        assert!(
            !ble_outbound_open(&api).await,
            "no interface: the radio's outbound answers at once"
        );

        // BLE on again, still locked: a switch, not a start.
        api.set_local_transports(false, true, None)
            .await
            .expect("BLE on from no interface, with the key locked");
        assert!(
            ble_outbound_open(&api).await,
            "BLE on: the radio's outbound waits for traffic"
        );
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("the radio reports the peer to the new BLE");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;

        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

fn tcp_peer(addr: std::net::SocketAddr) -> TcpPeer {
    TcpPeer {
        addr: addr.to_string(),
        expect_id_hex: None,
        wrapper: None,
        pin: None,
        sni: None,
        alternates: Vec::new(),
        try_order: Vec::new(),
    }
}

/// TASK-613 AC#1: a second TCP node joins the running node, with the key
/// locked: the first node's link and the BLE peer see no drop, and no start
/// is made. Before the export the only way was a stop and a start.
#[test]
fn adding_a_tcp_node_keeps_the_node_running() {
    let dir = temp_dir("tcp-add");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        assert!(
            matches!(api.add_tcp_peers(vec![]).await, Err(FfiError::NotRunning)),
            "no node: nothing to add to"
        );
        let mut first = serve("127.0.0.1:0", None).await.expect("serve");
        let mut second = serve("127.0.0.1:0", None).await.expect("serve");
        api.start_combined(
            "alice".into(),
            vec![tcp_peer(first.local_addr)],
            false,
            true,
            None,
            "delivery".into(),
        )
        .await
        .expect("start_combined");
        wait_for(&api, |e| is_up(e, "tcp://")).await;
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("ble peer up");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;
        api.lock_dek().await.expect("lock");

        let refused = api
            .add_tcp_peers(vec![tcp_peer(second.local_addr)])
            .await
            .expect("a TCP node added with the key locked");
        assert!(refused.is_empty(), "{refused:?}");
        let joined = timeout(WAIT, async {
            loop {
                match second.events.recv().await {
                    Some(ServerEvent::PeerConnected { .. }) => return,
                    Some(_) => {}
                    None => panic!("the second node ended"),
                }
            }
        })
        .await;
        assert!(joined.is_ok(), "the added node saw no connection");

        let after = drain(&api).await;
        assert_eq!(downs(&after, "tcp://"), 0, "a TCP link dropped: {after:?}");
        assert_eq!(
            downs(&after, "ble://"),
            0,
            "the BLE peer dropped: {after:?}"
        );
        let mut first_saw = Vec::new();
        while let Ok(Some(ev)) = timeout(QUIET, first.events.recv()).await {
            first_saw.push(ev);
        }
        assert!(
            !first_saw
                .iter()
                .any(|e| matches!(e, ServerEvent::PeerDisconnected { .. })),
            "the first node lost its link: {first_saw:?}"
        );

        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-616 AC#1: one TCP node of two is taken away from the running node,
/// with the key locked: its connection closes and its peer goes down once;
/// the other node's link and the BLE peer see no drop. The same node comes
/// back by an add, and a node the running node has is not dialled again.
#[test]
fn removing_a_tcp_node_keeps_the_node_running() {
    let dir = temp_dir("tcp-remove");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        assert!(
            matches!(
                api.remove_tcp_peers(vec![]).await,
                Err(FfiError::NotRunning)
            ),
            "no node: nothing to remove from"
        );
        let mut kept = serve("127.0.0.1:0", None).await.expect("serve");
        let mut gone = serve("127.0.0.1:0", None).await.expect("serve");
        let (kept_addr, gone_addr) = (kept.local_addr, gone.local_addr);
        api.start_combined(
            "alice".into(),
            vec![tcp_peer(kept_addr), tcp_peer(gone_addr)],
            false,
            true,
            None,
            "delivery".into(),
        )
        .await
        .expect("start_combined");
        let mut ups = 0;
        while ups < 2 {
            ups += wait_for(&api, |e| is_up(e, "tcp://"))
                .await
                .iter()
                .filter(|e| is_up(e, "tcp://"))
                .count();
        }
        api.ble_peer_connected(PEER.to_vec(), MTU)
            .await
            .expect("ble peer up");
        wait_for(&api, |e| is_up(e, &ble_addr())).await;
        api.lock_dek().await.expect("lock");

        api.remove_tcp_peers(vec![tcp_peer(gone_addr)])
            .await
            .expect("a TCP node removed with the key locked");
        let after = drain(&api).await;
        assert_eq!(
            downs(&after, &format!("tcp://{gone_addr}")),
            1,
            "the removed node goes down exactly once: {after:?}"
        );
        assert_eq!(downs(&after, "tcp://"), 1, "the other TCP link: {after:?}");
        assert_eq!(
            downs(&after, "ble://"),
            0,
            "the BLE peer dropped: {after:?}"
        );
        let mut kept_saw = Vec::new();
        while let Ok(Some(ev)) = timeout(QUIET, kept.events.recv()).await {
            kept_saw.push(ev);
        }
        assert!(
            !kept_saw
                .iter()
                .any(|e| matches!(e, ServerEvent::PeerDisconnected { .. })),
            "the kept node lost its link: {kept_saw:?}"
        );
        // Removed twice: nothing left to remove, nothing changes.
        api.remove_tcp_peers(vec![tcp_peer(gone_addr)])
            .await
            .expect("a second removal");
        assert_eq!(downs(&drain(&api).await, "tcp://"), 0);

        // Back by an add; the node the running node has is not dialled again.
        while timeout(QUIET, gone.events.recv()).await.is_ok() {}
        api.add_tcp_peers(vec![tcp_peer(kept_addr), tcp_peer(gone_addr)])
            .await
            .expect("add");
        wait_for(&api, |e| is_up(e, &format!("tcp://{gone_addr}"))).await;
        let mut kept_again = Vec::new();
        while let Ok(Some(ev)) = timeout(QUIET, kept.events.recv()).await {
            kept_again.push(ev);
        }
        assert!(
            !kept_again
                .iter()
                .any(|e| matches!(e, ServerEvent::PeerConnected { .. })),
            "the kept node was dialled a second time: {kept_again:?}"
        );

        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// Asks for the mail and returns why there was no node to ask.
async fn no_node_reason(api: &NodeApi) -> String {
    api.sync_propagation().await.expect("the node runs");
    let seen = wait_for(
        api,
        |e| matches!(e, NodeEvent::PropagationSyncState { state, .. } if state == "no_node"),
    )
    .await;
    match seen.last() {
        Some(NodeEvent::PropagationSyncState { reason, .. }) => reason.clone(),
        other => panic!("not a sync state: {other:?}"),
    }
}

/// TASK-929: the storage node chosen on a running node reaches it without a
/// restart, and so does the choice of none. The node chosen here is never
/// heard, so the reason of the refusal tells the two apart.
#[test]
fn the_storage_node_is_chosen_and_dropped_on_a_running_node() {
    let dir = temp_dir("mail-node");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    runtime().block_on(async {
        // Not running: nothing to tell, and not an error.
        api.apply_propagation_node().await.expect("no node runs");
        api.start_combined("alice".into(), vec![], false, true, None, "delivery".into())
            .await
            .expect("start_combined");
        let unset = no_node_reason(&api).await;

        api.set_propagation_node_hex(Some("5e".repeat(ADDRESS_LEN)));
        assert_eq!(
            no_node_reason(&api).await,
            unset,
            "control: set, not applied"
        );
        api.apply_propagation_node().await.expect("applied");
        assert_ne!(no_node_reason(&api).await, unset, "the choice reached it");

        api.set_propagation_node_hex(None);
        api.apply_propagation_node().await.expect("applied");
        assert_eq!(no_node_reason(&api).await, unset, "no node is chosen");
        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}
