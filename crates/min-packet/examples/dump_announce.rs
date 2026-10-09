// SPDX-License-Identifier: Apache-2.0
//! Generate an announce packet deterministically from seeds, output to stdout as KEY=VALUE.
//!
//! Run:
//! ```sh
//! cargo run -p min-packet --example dump_announce -- \
//!     --sign-seed <hex32> --enc-seed <hex32> \
//!     --app min --aspect chat \
//!     --random-hash <hex10> [--app-data <hex>]
//! ```
//!
//! Used in the interop golden test against the reference python-rns
//! (`tests/interop/verify_announce.py`). Seeds in hex, 64 characters = 32 bytes each.

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in the library" (workspace lint
// print_stdout) does not apply to it, so it is allowed locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;

fn parse_hex_array<const N: usize>(s: &str, label: &str) -> [u8; N] {
    let bytes = hex::decode(s).unwrap_or_else(|e| panic!("{label} не hex: {e}"));
    assert_eq!(
        bytes.len(),
        N,
        "{label} должен быть {N} байт ({} hex chars), получено {} байт",
        N * 2,
        bytes.len()
    );
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut sign_seed: Option<String> = None;
    let mut enc_seed: Option<String> = None;
    let mut app: Option<String> = None;
    let mut aspects: Vec<String> = Vec::new();
    let mut random_hash: Option<String> = None;
    let mut app_data_hex: String = String::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sign-seed" => {
                i += 1;
                sign_seed = Some(args[i].clone());
            }
            "--enc-seed" => {
                i += 1;
                enc_seed = Some(args[i].clone());
            }
            "--app" => {
                i += 1;
                app = Some(args[i].clone());
            }
            "--aspect" => {
                i += 1;
                aspects.push(args[i].clone());
            }
            "--random-hash" => {
                i += 1;
                random_hash = Some(args[i].clone());
            }
            "--app-data" => {
                i += 1;
                app_data_hex = args[i].clone();
            }
            other => {
                eprintln!("неизвестный аргумент: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let sign_seed_bytes = parse_hex_array::<32>(&sign_seed.expect("--sign-seed"), "sign_seed");
    let enc_seed_bytes = parse_hex_array::<32>(&enc_seed.expect("--enc-seed"), "enc_seed");
    let random_hash_bytes =
        parse_hex_array::<10>(&random_hash.expect("--random-hash"), "random_hash");
    let app = app.expect("--app");
    let app_data: Vec<u8> = if app_data_hex.is_empty() {
        Vec::new()
    } else {
        hex::decode(&app_data_hex).expect("--app-data не hex")
    };

    let identity = PrivateIdentity::from_seeds(sign_seed_bytes, enc_seed_bytes);
    let aspect_refs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
    let destination = Destination::single_input(&identity.public(), &app, &aspect_refs)
        .expect("app/aspects не должны содержать точку");

    let announce = AnnouncePacket::build(&identity, &destination, random_hash_bytes, &app_data);
    let bytes = announce.to_bytes();

    println!("sign_seed_hex={}", hex::encode(sign_seed_bytes));
    println!("enc_seed_hex={}", hex::encode(enc_seed_bytes));
    println!("app={app}");
    println!("aspects={}", aspects.join(","));
    println!("random_hash_hex={}", hex::encode(random_hash_bytes));
    println!("app_data_hex={app_data_hex}");
    println!("destination_hash_hex={}", hex::encode(destination.hash));
    println!("announce_bytes_hex={}", hex::encode(&bytes));
}
