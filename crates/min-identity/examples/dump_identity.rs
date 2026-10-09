// SPDX-License-Identifier: Apache-2.0
//! Generate an identity and destination, print them to stdout in the format for the interop test.
//!
//! Run: `cargo run -p min-identity --example dump_identity -- --app min --aspect chat`
//!
//! stdout format (line by line, KEY=VALUE — stable for parsing):
//!   pub_bytes_hex=<128 hex chars>           (X25519 pub || Ed25519 pub)
//!   identity_hash_hex=<32 hex chars>
//!   app=<app_name>
//!   aspects=<aspect1,aspect2,...>          (empty line if there are no aspects)
//!   destination_hash_hex=<32 hex chars>
//!
//! The Python script `tests/interop/verify_with_rns.py` parses this output and checks
//! the hashes against what the reference `python-rns` produces.

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in libraries" (workspace lint
// print_stdout) does not apply to it, so it is lifted locally, not globally.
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
