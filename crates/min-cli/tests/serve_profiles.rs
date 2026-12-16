// SPDX-License-Identifier: Apache-2.0
//! TASK-776: `min serve --also <port>` puts the road into the link and the
//! node answers on it — the road a phone tries when the first one is
//! blocked. Counterfactual: the node's own port answers too, so a refused
//! connect on the `--also` port is the road missing, not the node down.

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "../../min-transport/tests/support/port.rs"]
mod port;

/// How long a fresh node may take to bind after printing its link.
const BIND_WAIT: Duration = Duration::from_secs(10);

fn answers(port: u16) -> bool {
    let since = Instant::now();
    while since.elapsed() < BIND_WAIT {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        // A plain #[test]: no runtime here for the sleep to block.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn serve_listens_on_each_also_port_of_its_link() {
    let home = std::env::temp_dir().join(format!("min-cli-serve-also-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let own = port::free_port();
    let also = port::free_port();
    let mut node = Command::new(env!("CARGO_BIN_EXE_min"))
        .args(["serve", "--plain", "--host", "203.0.113.7"])
        .args([
            "--port",
            &own.to_string(),
            "--also",
            &format!("{also}/wifi"),
        ])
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
    let own_answers = answers(own);
    let also_answers = answers(also);
    let _ = node.kill();
    let _ = node.wait();
    let _ = std::fs::remove_dir_all(&home);

    assert!(
        line.contains(&format!("&h1=203.0.113.7&p1={also}&m1=w")),
        "{line:?}"
    );
    assert!(own_answers, "the node's own port");
    assert!(also_answers, "the --also port of the link");
}
