// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `NodeApi` without runtime/identity — suitable only when `recv_event`
/// is called on the test's own runtime (`rt.block_on`), not via
/// `self.runtime`/`finalize_start`.
pub(super) fn bare_api() -> NodeApi {
    NodeApi {
        config_dir: PathBuf::new(),
        dek: std::sync::Mutex::new(DekState::Absent),
        runtime: std::sync::Mutex::new(None),
        state: Mutex::new(None),
        events_rx: Mutex::new(None),
        receipts_rx: Mutex::new(None),
        ble_inbound: Mutex::new(None),
        ble_outbound: Mutex::new(None),
        revoked_public_cards: std::sync::Mutex::new(Vec::new()),
        metrics: Arc::new(Metrics::default()),
        config_fallback: std::sync::Mutex::new(None),
        propagation_node_hex: std::sync::Mutex::new(None),
        personal_announce: std::sync::atomic::AtomicBool::new(false),
        refused_tcp_peers: std::sync::Mutex::new(Vec::new()),
    }
}

/// META-1: the delivery node hash from the app overrides `config.toml`,
/// blank turns it off, and no override leaves the file's value (CLI).
#[test]
fn propagation_node_hex_overrides_config_file() {
    let from_file = || min_node::config::Config {
        propagation: min_node::config::PropagationConfig {
            node_dest_hex: Some("aa".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let api = bare_api();
    let hex_of = |api: &NodeApi| {
        api.with_app_overrides(from_file())
            .propagation
            .node_dest_hex
    };

    assert_eq!(
        hex_of(&api).as_deref(),
        Some("aa"),
        "no override: file decides"
    );
    api.set_propagation_node_hex(Some("  bb ".into()));
    assert_eq!(hex_of(&api).as_deref(), Some("bb"));
    api.set_propagation_node_hex(Some("  ".into()));
    assert_eq!(hex_of(&api), None, "blank turns the offline leg off");
    api.set_propagation_node_hex(None);
    assert_eq!(hex_of(&api).as_deref(), Some("aa"));
}

/// The red arm. Asserts the EXECUTION of the transition: `recv_event` must
/// return (not hang until the timeout) and return `Err` when the task in
/// the place of `node_loop` panics BEFORE anyone has called `stop()`.
/// On the previous code (`RunState` with keep-alive `events_tx`/`receipts_tx`)
/// the outer `timeout` expires — the task's panic does not close the channel in any way,
/// because the second clone of each sender outlives it in `RunState`.
#[test]
fn recv_event_reports_node_loop_death_before_stop() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .expect("test-bench runtime");

    rt.block_on(async {
        let api = bare_api();

        let (events_tx, events_rx) = mpsc::channel::<CoreEvent>(EVENTS_BUFFER);
        let (receipts_tx, receipts_rx) = mpsc::unbounded_channel::<CoreEvent>();
        let (commands_tx, _commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
        let cancel = CancellationToken::new();

        // A stand-in for node_loop: holds exactly the clones that a
        // real one would (via `EventSink` in `finalize_start`), and crashes —
        // without network/identity/transport, which the subject of the test does not need.
        let join = tokio::spawn(async move {
            let _keep_channels_open_until_panic = (events_tx, receipts_tx);
            panic!("simulated node_loop crash — event_channel_closed_tests");
            #[allow(unreachable_code)]
            Ok::<(), std::convert::Infallible>(())
        });

        *api.events_rx.lock().await = Some(events_rx);
        *api.receipts_rx.lock().await = Some(receipts_rx);
        *api.state.lock().await = Some(RunState {
            cancel,
            join,
            commands_tx,
            local: None,
        });

        let result = tokio::time::timeout(std::time::Duration::from_secs(5), api.recv_event())
            .await
            .expect(
                "recv_event hung — did not notice the death of the task (PANIC-IN-BACKGROUND-TASK-IS-SILENT)",
            );

        match result {
            Err(FfiError::Transport(msg)) => {
                assert!(
                    msg.contains("panicked"),
                    "message must name the panic, not replace it: {msg}"
                );
            }
            other => panic!("expected Err(FfiError::Transport(..)) with a panic, got {other:?}"),
        }

        // `state` has already been taken by `event_channel_closed`: a repeated call must not
        // report the same death again (otherwise Kotlin would see
        // an endless stream of errors instead of one terminal
        // signal) — it either quietly receives `Ok(None)` (channel closed,
        // `state` empty), or expires by timeout (the same thing, by another
        // instrument).
        let second =
            tokio::time::timeout(std::time::Duration::from_millis(200), api.recv_event()).await;
        assert!(
            !matches!(second, Ok(Err(_))),
            "second recv_event repeated the error instead of Ok(None)/timeout: {second:?}"
        );
    });
}
