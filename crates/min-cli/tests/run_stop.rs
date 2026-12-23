// SPDX-License-Identifier: Apache-2.0
//! TASK-866: `min run` stops by itself on SIGTERM and on Ctrl-C, as `min
//! serve` does (`serve_stop.rs`), so the node loop writes on its way out
//! what still waits for its debounce — the pairs first of all. Killed by the
//! signal's default action it wrote nothing. A process that shut itself down
//! exits with status 0; one the signal killed has no exit code.

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a stopping node may take.
const STOP_WAIT: Duration = Duration::from_secs(10);

#[test]
fn run_stops_itself_on_a_stop_signal() {
    let root = std::env::temp_dir().join(format!("min-cli-run-stop-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let min = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_min"));
        cmd.args(args)
            .current_dir(&root)
            .env("XDG_CONFIG_HOME", root.join("xdg"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("HOME", &root)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        cmd
    };
    let made = min(&["identity-create", "--name", "stopper", "--allow-non-tty"])
        .stdout(Stdio::null())
        .status()
        .expect("identity-create");
    assert!(made.success());

    for signal in ["-TERM", "-INT"] {
        let mut node = min(&["run", "--identity", "stopper", "--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("start min run");
        // The chat's first line comes right before the node loop starts.
        let mut out = BufReader::new(node.stdout.take().unwrap()).lines();
        assert!(
            out.any(|line| line.is_ok_and(|l| l.starts_with("chat:"))),
            "scene: min run is up"
        );
        let sent = Command::new("kill")
            .args([signal, &node.id().to_string()])
            .status()
            .expect("kill");
        assert!(sent.success());

        let since = Instant::now();
        let status = loop {
            if let Some(status) = node.try_wait().unwrap() {
                break status;
            }
            if since.elapsed() > STOP_WAIT {
                let _ = node.kill();
                panic!("{signal}: no stop in {STOP_WAIT:?}");
            }
            // A plain #[test]: no runtime here for the sleep to block.
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            (status.code(), status.signal()),
            (Some(0), None),
            "{signal}: the node did not shut itself down"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}
