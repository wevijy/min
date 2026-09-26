// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-CAP-DEAD-BUILDERS` + `MIN-CRYPTO-GROUP-API-DEAD`: живой
//! публичный API, которым продакшн не пользуется, обязан оставаться
//! тест-инструментом — и это должно проверяться, а не подразумеваться.
//!
//! The entries used to include `build_mls_welcome` and
//! `GroupRegistry::handle_welcome`: a Welcome without the creator's anchor and
//! a join without the creator check. Since
//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` both are the production path — the
//! Welcome names its owner in its own GroupContext, and `handle_welcome`
//! checks the owner binding and the signer itself — so they left the list,
//! and `build_mls_welcome_with_owner_override` no longer exists.
//!
//! The gate stays for what remains: while these symbols have no production
//! call site the test is green; once one appears it fails, and the author of
//! the change reads why.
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
        "seal_group_message",
        "групповое шифрование min-crypto: продакшн шифрует через MLS-сессию",
    ),
    (
        "open_group_message",
        "пара к seal_group_message, тот же случай",
    ),
    (
        "export_group_info_for_test",
        "TASK-122: models a modified client; Min exports no GroupInfo",
    ),
    (
        "add_member_with_registry_for_test",
        "TASK-139 arm T11c: models a modified client's Add plus registry \
         rewrite in one commit; Min never builds one",
    ),
    (
        "install_role_registry_for_test",
        "TASK-136 probe: installs a registry without V; Min commits one only \
         through commit_role_registry",
    ),
    (
        "join_by_external_commit_for_test",
        "TASK-122: models an outsider's external commit; Min builds none",
    ),
    (
        "peek_owned_welcome_on_this_identity_for_test",
        "TASK-124 arm D2: stages a Welcome on the identity handed in and spends \
         its private init key; production reads a Welcome on a copy",
    ),
    (
        "prejoin_identity_for_test",
        "TASK-124 arm D2: hands the pre-join singleton out so the counterfactual \
         can spend it; production never needs it outside the registry",
    ),
    (
        "set_invite_prompt_limits_for_test",
        "TASK-124 arms D3/W2: replaces the two queue limits; production reads \
         the constants",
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
/// класс, в котором ноль без контрольной руки читается как покрытие.
#[test]
fn the_gate_actually_detects_a_call_site() {
    let sample = "fn caller() {\n    let _ = seal_group_message(&key, &pt);\n}\n\
                  #[cfg(test)]\nmod tests {\n    let _ = open_group_message(&key, &ct);\n}\n";
    let prod = production_part(sample);
    assert!(
        prod.contains("seal_group_message("),
        "продакшн-половина обязана содержать вызов из продакшн-части"
    );
    assert!(
        !prod.contains("open_group_message("),
        "вызов из тест-модуля обязан быть отсечён"
    );
}
