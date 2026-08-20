//! `GROUP-META-CAP-DEAD-BUILDERS` + `MIN-CRYPTO-GROUP-API-DEAD`: живой
//! публичный API, которым продакшн не пользуется, обязан оставаться
//! тест-инструментом — и это должно проверяться, а не подразумеваться.
//!
//! Записи назывались «заряженное ружьё: новый call-сайт вернёт дыру», и это
//! ровно так: `build_mls_welcome` строит Welcome **без якоря создателя**, а
//! `GroupRegistry::handle_welcome` вступает **без проверки, что Welcome от
//! создателя группы**. Продакшн после `f6a5e2a` ходит только якорным путём и
//! fail-closed дропает Welcome без якоря — то есть дыра закрыта поведением
//! вызывающего, а не самой функцией. Один новый вызов возвращает
//! `SEC-1-P1b-WELCOME-ANCHOR-STRIP`.
//!
//! Удалять эти функции — не автономное решение (сиблинг-строка
//! `WELCOME-BUILDERS-TEST-ONLY` помечена 🔒). Поэтому здесь не удаление, а
//! **гейт**: пока их нет в продакшн-коде, тест зелёный; появятся — упадёт, и
//! автор правки прочитает, почему.
//!
//! ## Чего этот гейт НЕ ловит, и это надо знать
//!
//! Тест-код отделяется от продакшн-кода двумя способами: файл целиком
//! пропускается, если он называется `tests.rs` (такой подключают как
//! `#[cfg(test)] mod tests;`, и маркера внутри него нет), а в остальных
//! файлах тестовым считается всё после первого `#[cfg(test)]`. Отсюда две
//! известные границы: продакшн-функция, дописанная ПОСЛЕ тест-модуля, гейтом
//! замечена не будет, и продакшн-код, положенный в файл с именем `tests.rs`,
//! — тоже. Лучше знать границу инструмента, чем считать её нулевой.

use std::path::{Path, PathBuf};

/// Символы, которые обязаны остаться тест-инструментом, и почему.
const TEST_ONLY: &[(&str, &str)] = &[
    (
        "build_mls_welcome",
        "строит Welcome без якоря создателя — продакшн шлёт только *_anchored",
    ),
    (
        "build_mls_welcome_with_owner_override",
        "подменяет owner'а в Welcome — инструмент wire-тестов, не путь узла",
    ),
    (
        "handle_welcome",
        "вступает без проверки «Welcome от создателя» — продакшн зовёт \
         handle_welcome_from_creator",
    ),
    (
        "seal_group_message",
        "групповое шифрование min-crypto: продакшн шифрует через MLS-сессию",
    ),
    (
        "open_group_message",
        "пара к seal_group_message, тот же случай",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/min-node → crates → repo root")
        .to_path_buf()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs")
            && path.file_name().is_some_and(|f| f != "tests.rs")
        {
            // `tests.rs` — файл, подключаемый как `#[cfg(test)] mod tests;`,
            // то есть тестовый ЦЕЛИКОМ. Внутри него маркера `#[cfg(test)]`
            // нет, поэтому построчное отсечение его не распознаёт.
            out.push(path);
        }
    }
}

/// Продакшн-половина файла: всё до первого `#[cfg(test)]`.
fn production_part(text: &str) -> &str {
    match text.find("#[cfg(test)]") {
        Some(i) => &text[..i],
        None => text,
    }
}

#[test]
fn test_only_api_has_no_production_call_sites() {
    let root = repo_root();
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(root.join("crates")).expect("crates/") {
        let src = crate_dir.expect("dir entry").path().join("src");
        if src.is_dir() {
            rust_sources(&src, &mut files);
        }
    }
    assert!(
        files.len() > 20,
        "сцена не собралась: найдено {} исходников — гейт бы прошёл вхолостую",
        files.len()
    );

    let mut offenders = Vec::new();
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let prod = production_part(&text);
        for (sym, why) in TEST_ONLY {
            let call = format!("{sym}(");
            let definition = format!("fn {sym}(");
            for (n, line) in prod.lines().enumerate() {
                if !line.contains(&call) || line.contains(&definition) {
                    continue;
                }
                // Ссылка в комментарии/докстринге — не вызов.
                let code = line.trim_start();
                if code.starts_with("//") || code.starts_with("///") || code.starts_with("*") {
                    continue;
                }
                offenders.push(format!(
                    "{}:{} — {sym}: {why}",
                    file.strip_prefix(&root).unwrap_or(file).display(),
                    n + 1,
                ));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "в продакшн-коде появились вызовы тест-инструментов:\n  {}\n\n\
         Если вызов намеренный — значит функция перестала быть тест-\
         инструментом, и решать это надо строкой бэклога \
         (`WELCOME-BUILDERS-TEST-ONLY`), а не молча.",
        offenders.join("\n  ")
    );
}

/// Контрольная рука: гейт обязан уметь ЛОВИТЬ, а не только зеленеть.
///
/// Без неё «нарушений нет» неотличимо от «сканер ничего не ищет» — ровно тот
/// класс, из-за которого урок `feedback_no_instrument_reads_as_coverage` и
/// записан.
#[test]
fn the_gate_actually_detects_a_call_site() {
    let sample = "fn caller() {\n    let _ = build_mls_welcome(&me, dest, 1.0, &w);\n}\n\
                  #[cfg(test)]\nmod tests {\n    let _ = handle_welcome(&bob);\n}\n";
    let prod = production_part(sample);
    assert!(
        prod.contains("build_mls_welcome("),
        "продакшн-половина обязана содержать вызов из продакшн-части"
    );
    assert!(
        !prod.contains("handle_welcome("),
        "вызов из тест-модуля обязан быть отсечён"
    );
}
