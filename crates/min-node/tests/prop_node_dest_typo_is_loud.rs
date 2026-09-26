// SPDX-License-Identifier: Apache-2.0
//! `PROP-NODE-DEST-HEX-TYPO-SILENT`: опечатка в `propagation.node_dest_hex`
//! обязана быть слышна.
//!
//! Различитель — не «`node_dest()` вернул `None`» (он возвращал `None` и до
//! лечения), а **строка лога**: у вызывающего на «не hex», «не та ширина» и
//! «поле не задано» один и тот же `None`, поэтому единственное место, где эти
//! три случая ещё различимы, — сам разбор. Соседи по `impl`-блоку
//! (`allow_unstamped_hashes`, `allowed_uploader_hashes`) на тех же двух
//! отказах кричат; здесь проверяется, что кричит и этот.
//!
//! Справка об исполнении: каждая рука утверждает, что **прошла** свой разбор —
//! `node_dest()` вызван, и его вердикт сверен вместе со счётом строк лога.

use min_identity::ADDRESS_LEN;
use min_node::config::PropagationConfig;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

/// Хвост сообщения, общий у обеих warn-строк разбора `node_dest_hex`.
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

/// Подписчик ставится один раз на бинарь; тесты этого файла идут по одному
/// (`serial`-эффект даёт общий накопитель + `drain` в начале каждой руки),
/// поэтому бинарь запускается в один поток — см. `#[test]`-комментарии ниже.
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

/// Обе опечатки — и не-hex, и не та ширина — дают строку лога, а не тишину.
/// Незаданное поле и корректный адрес молчат: штатные конфигурации.
#[test]
fn node_dest_hex_typo_is_logged_and_valid_stays_quiet() {
    let sink = capture();
    let good = "ab".repeat(ADDRESS_LEN);
    assert_eq!(good.len(), ADDRESS_LEN * 2, "сцена: ровно та ширина");

    // Рука 1: не-hex символ в середине корректной по длине строки.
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

    // Рука 2: hex верный, ширина не та (на байт короче).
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

    // Рука 3 (контроль тишины): поле не задано — это не ошибка оператора.
    sink.drain();
    let verdict = cfg_with(None).node_dest();
    assert!(verdict.is_none(), "разбор исполнен: поля нет ⇒ None");
    assert!(
        sink.matching().is_empty(),
        "незаданное поле обязано молчать, увидено: {:?}",
        sink.matching()
    );

    // Рука 4 (контроль тишины): корректный адрес — тоже без строки.
    sink.drain();
    let verdict = cfg_with(Some(&good)).node_dest();
    assert!(verdict.is_some(), "разбор исполнен: валидный hex ⇒ Some");
    assert!(
        sink.matching().is_empty(),
        "валидный адрес обязан молчать, увидено: {:?}",
        sink.matching()
    );
}
