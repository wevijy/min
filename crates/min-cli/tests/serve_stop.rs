// SPDX-License-Identifier: Apache-2.0
//! TASK-628: `min serve` stops by itself on SIGTERM from the moment it has
//! printed its link.
//!
//! In a container the node is PID 1, and PID 1 has no default action for
//! SIGTERM: a signal that comes before the handler is installed is dropped,
//! and `docker stop` waits out its timeout and kills. On the host the same
//! early signal kills the process outright, which this test can see: a
//! process that shut down itself exits with status 0, one the signal killed
//! has no exit code at all.
//!
//! The scene is the worst case: SIGTERM the instant the link line is read,
//! several times over, on a fresh node directory each time.

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Starts, each stopped right after its link.
const ROUNDS: usize = 5;
/// How long a stopping node may take.
const STOP_WAIT: Duration = Duration::from_secs(10);

#[test]
fn serve_stops_on_sigterm_right_after_the_link() {
    let root = std::env::temp_dir().join(format!("min-cli-serve-stop-{}", std::process::id()));
    for round in 0..ROUNDS {
        let home = root.join(round.to_string());
        let mut node = Command::new(env!("CARGO_BIN_EXE_min"))
            .args(["serve", "--plain", "--host", "203.0.113.7"])
            .arg("--home")
            .arg(&home)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start min serve");
        let mut line = String::new();
        BufReader::new(node.stdout.take().unwrap())
            .read_line(&mut line)
            .expect("read the link");
        assert!(line.starts_with("min://node?"), "round {round}: {line:?}");

        let term = Command::new("kill")
            .args(["-TERM", &node.id().to_string()])
            .status()
            .expect("kill -TERM");
        assert!(term.success());

        let since = Instant::now();
        let status = loop {
            if let Some(status) = node.try_wait().unwrap() {
                break status;
            }
            if since.elapsed() > STOP_WAIT {
                let _ = node.kill();
                panic!("round {round}: no stop in {STOP_WAIT:?}");
            }
            // A plain #[test]: no runtime here for the sleep to block.
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            (status.code(), status.signal()),
            (Some(0), None),
            "round {round}: the node did not shut itself down"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}
