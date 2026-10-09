// SPDX-License-Identifier: Apache-2.0
//! `PROP-NODE-DEST-HEX-TYPO-SILENT`: a typo in `propagation.node_dest_hex`
//! must be audible.
//!
//! The discriminator is not "`node_dest()` returned `None`" (it returned `None` even before
//! the fix), but the **log line**: the caller gets the same `None` for "not hex", "wrong width" and
//! "field not set", so the only place where these
//! three cases can still be told apart is the parsing itself. Neighbors in the `impl` block
//! (`allow_unstamped_hashes`, `allowed_uploader_hashes`) shout on the same two
//! failures; here we check that this one shouts too.
//!
//! Proof of execution: each arm asserts that it **went through** its parse —
//! `node_dest()` was called, and its verdict is checked together with the count of log lines.

use min_identity::ADDRESS_LEN;
use min_node::config::PropagationConfig;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

/// Message tail shared by both warn lines of the `node_dest_hex` parse.
const NODE_DEST_LINE: &str = "propagation.node_dest_hex:";

#[derive(Clone, Default)]
struct WarnLines(Arc<Mutex<Vec<String>>>);

impl WarnLines {
    fn matching(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(NODE_DEST_LINE))
            .cloned()
            .collect()
    }

    fn drain(&self) {
        self.0.lock().unwrap().clear();
    }
}

impl io::Write for WarnLines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(buf).to_string());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for WarnLines {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

static CAPTURE: OnceLock<WarnLines> = OnceLock::new();

/// The subscriber is installed once per binary; the tests of this file run one by one
/// (the `serial` effect comes from a shared accumulator + `drain` at the start of each arm),
/// so the binary runs on one thread — see the `#[test]` comments below.
fn capture() -> WarnLines {
    CAPTURE
        .get_or_init(|| {
            let sink = WarnLines::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(sink.clone())
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            sink
        })
        .clone()
}

fn cfg_with(hex: Option<&str>) -> PropagationConfig {
    PropagationConfig {
        node_dest_hex: hex.map(str::to_string),
        ..PropagationConfig::default()
    }
}

/// Both typos — non-hex and wrong width — produce a log line, not silence.
/// An unset field and a correct address stay silent: these are normal configurations.
#[test]
fn node_dest_hex_typo_is_logged_and_valid_stays_quiet() {
    let sink = capture();
    let good = "ab".repeat(ADDRESS_LEN);
    assert_eq!(good.len(), ADDRESS_LEN * 2, "сцена: ровно та ширина");

    // Arm 1: a non-hex character in the middle of a correctly sized string.
    sink.drain();
    let mut typo: Vec<char> = good.chars().collect();
    typo[7] = 'z';
    let typo: String = typo.into_iter().collect();
    let verdict = cfg_with(Some(&typo)).node_dest();
    let lines = sink.matching();
    assert!(verdict.is_none(), "разбор исполнен: не-hex ⇒ None");
    assert_eq!(
        lines.len(),
        1,
        "не-hex обязан кричать ровно один раз, увидено: {lines:?}"
    );

    // Arm 2: hex is valid, the width is wrong (one byte shorter).
    sink.drain();
    let short = &good[..good.len() - 2];
    let verdict = cfg_with(Some(short)).node_dest();
    let lines = sink.matching();
    assert!(verdict.is_none(), "разбор исполнен: не та ширина ⇒ None");
    assert_eq!(
        lines.len(),
        1,
        "не та ширина обязана кричать ровно один раз, увидено: {lines:?}"
    );
    assert!(
        lines[0].contains(&format!("want={ADDRESS_LEN}")),
        "строка обязана назвать ожидаемую ширину, увидено: {lines:?}"
    );
    assert!(
        lines[0].contains(&format!("got={}", ADDRESS_LEN - 1)),
        "строка обязана назвать полученную ширину, увидено: {lines:?}"
    );

    // Arm 3 (silence control): the field is unset — this is not an operator error.
    sink.drain();
    let verdict = cfg_with(None).node_dest();
    assert!(verdict.is_none(), "разбор исполнен: поля нет ⇒ None");
    assert!(
        sink.matching().is_empty(),
        "незаданное поле обязано молчать, увидено: {:?}",
        sink.matching()
    );

    // Arm 4 (silence control): a valid address — also without a line.
    sink.drain();
    let verdict = cfg_with(Some(&good)).node_dest();
    assert!(verdict.is_some(), "разбор исполнен: валидный hex ⇒ Some");
    assert!(
        sink.matching().is_empty(),
        "валидный адрес обязан молчать, увидено: {:?}",
        sink.matching()
    );
}
