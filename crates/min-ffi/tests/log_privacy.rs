// SPDX-License-Identifier: Apache-2.0
//! `FFI-SEC13-NAME-LEAKS-TO-LOG` — SEC-13 убирает человекочитаемое имя
//! identity из имён файлов; лог не имеет права возвращать его обратно.
//!
//! Прибор: собственный `tracing::Subscriber`, складывающий поля каждого
//! события в строку. `tracing-subscriber` не нужен (и не в зависимостях
//! min-ffi на хосте) — `Subscriber`/`Visit` живут в самом `tracing`.

use min_ffi::NodeApi;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::{span, Event, Metadata, Subscriber};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

struct FieldSink<'a>(&'a mut String);

impl Visit for FieldSink<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _meta: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _attrs: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _id: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _id: &span::Id, _follows: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut line = String::new();
        event.record(&mut FieldSink(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _id: &span::Id) {}
    fn exit(&self, _id: &span::Id) {}
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-logpriv-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Переименовать hashed-файлы identity обратно в legacy-вид `{name}.{ext}` —
/// это ровно та сцена, на которой `migrate_legacy_pair_if_needed` работает.
fn downgrade_to_legacy_names(dir: &std::path::Path, name: &str) -> usize {
    let mut moved = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext == "identity" || ext == "seed" {
            std::fs::rename(&path, dir.join(format!("{name}.{ext}"))).unwrap();
            moved += 1;
        }
    }
    moved
}

#[test]
fn sec13_legacy_migration_does_not_log_identity_name() {
    // Имя нарочно неотличимо от hex НЕ является: буквы вне [0-9a-f]
    // гарантируют, что совпадение с hashed-стемом невозможно.
    const NAME: &str = "zzprobe-identity-name";
    let dir = temp_dir("sec13");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x77u8; 32])).unwrap();
    api.identity_create(NAME.into(), false, false).unwrap();
    // identity + seed (DEK задан ⇒ sealed-entropy пишется).
    assert_eq!(
        downgrade_to_legacy_names(&dir, NAME),
        2,
        "сцена: обе половины пары должны стать legacy"
    );

    let capture = Capture::default();
    tracing::subscriber::with_default(capture.clone(), || {
        api.identity_load(NAME.into()).unwrap();
    });
    let lines = capture.0.lock().unwrap().clone();

    // Справка об исполнении: путь миграции ПРОЙДЕН, обе ветки.
    let migrated_id = lines
        .iter()
        .filter(|l| l.contains("migrated legacy identity filename"))
        .count();
    let migrated_seed = lines
        .iter()
        .filter(|l| l.contains("migrated legacy seed filename"))
        .count();
    assert_eq!(
        (migrated_id, migrated_seed),
        (1, 1),
        "обе ветки миграции обязаны исполниться, события: {lines:?}"
    );

    // Собственно находка: имени identity в логе быть не должно.
    let leaking: Vec<&String> = lines.iter().filter(|l| l.contains(NAME)).collect();
    assert!(
        leaking.is_empty(),
        "SEC-13: имя identity утекло в лог: {leaking:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}
