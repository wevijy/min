// SPDX-License-Identifier: Apache-2.0
//! Сгенерировать identity и destination, вывести в stdout в формате для interop-теста.
//!
//! Запуск: `cargo run -p min-identity --example dump_identity -- --app min --aspect chat`
//!
//! Формат stdout (по строкам, по KEY=VALUE — стабильный для парсинга):
//!   pub_bytes_hex=<128 hex chars>           (X25519 pub || Ed25519 pub)
//!   identity_hash_hex=<32 hex chars>
//!   app=<app_name>
//!   aspects=<aspect1,aspect2,...>          (пустая строка если нет aspects)
//!   destination_hash_hex=<32 hex chars>
//!
//! Python-скрипт `tests/interop/verify_with_rns.py` парсит этот вывод и сверяет
//! хеши с тем, что выдаёт reference `python-rns`.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut app: Option<String> = None;
    let mut aspects: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--app" => {
                i += 1;
                app = Some(args[i].clone());
            }
            "--aspect" => {
                i += 1;
                aspects.push(args[i].clone());
            }
            other => {
                eprintln!("неизвестный аргумент: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let app = app.expect("--app обязателен");

    let priv_id = PrivateIdentity::generate();
    let pub_id = priv_id.public();

    let aspect_refs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
    let dest = Destination::single_input(&pub_id, &app, &aspect_refs)
        .expect("app/aspects не должны содержать точку");

    let pub_bytes = pub_id.to_bytes();
    println!("pub_bytes_hex={}", hex::encode(pub_bytes));
    println!("identity_hash_hex={}", hex::encode(pub_id.hash()));
    println!("app={}", app);
    println!("aspects={}", aspects.join(","));
    println!("destination_hash_hex={}", hex::encode(dest.hash));
}
