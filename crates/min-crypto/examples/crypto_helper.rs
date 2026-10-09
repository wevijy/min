// SPDX-License-Identifier: Apache-2.0
//! CLI helper for the Step 2b interop tests: the single-packet envelope under
//! a pair (TASK-170 §8); the classic identity envelope is gone.
//!
//! Subcommands:
//!   encrypt --recipient-priv-hex <128> --pair-seed-hex <64> --plaintext-hex <hex>  -> envelope_hex=<hex>
//!   decrypt --my-priv-hex <128> --pair-seed-hex <64> --envelope-hex <hex>          -> plaintext_hex=<hex>

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in libraries" (workspace lint
// print_stdout) does not apply to it, so it is lifted locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_crypto::pair_envelope::{self, PAIR_SEED_LEN};
use min_identity::PrivateIdentity;

fn parse_hex(label: &str, s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("{label} не hex: {e}"))
}

fn load_priv(label: &str, hex_s: &str) -> PrivateIdentity {
    let bytes = parse_hex(label, hex_s);
    assert_eq!(bytes.len(), 64, "{label} должен быть 64 байта (128 hex)");
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&bytes);
    PrivateIdentity::from_private_bytes(&arr)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: crypto_helper {{encrypt|decrypt}} ...");
        std::process::exit(2);
    }

    let mut recipient_priv: Option<String> = None;
    let mut my_priv: Option<String> = None;
    let mut plaintext_hex: Option<String> = None;
    let mut envelope_hex: Option<String> = None;
    let mut pair_seed_hex: Option<String> = None;

    let cmd = args[1].as_str();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--recipient-priv-hex" => {
                i += 1;
                recipient_priv = Some(args[i].clone());
            }
            "--my-priv-hex" => {
                i += 1;
                my_priv = Some(args[i].clone());
            }
            "--plaintext-hex" => {
                i += 1;
                plaintext_hex = Some(args[i].clone());
            }
            "--envelope-hex" => {
                i += 1;
                envelope_hex = Some(args[i].clone());
            }
            "--pair-seed-hex" => {
                i += 1;
                pair_seed_hex = Some(args[i].clone());
            }
            other => {
                eprintln!("неизвестный аргумент: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let seed: [u8; PAIR_SEED_LEN] =
        parse_hex("pair-seed", &pair_seed_hex.expect("--pair-seed-hex"))
            .try_into()
            .expect("pair-seed должен быть 32 байта");

    match cmd {
        "encrypt" => {
            let recipient = load_priv(
                "recipient-priv",
                &recipient_priv.expect("--recipient-priv-hex"),
            );
            let plain = parse_hex("plaintext", &plaintext_hex.expect("--plaintext-hex"));
            let envelope = pair_envelope::seal(&recipient.public(), &seed, &plain);
            println!("envelope_hex={}", hex::encode(envelope));
        }
        "decrypt" => {
            let me = load_priv("my-priv", &my_priv.expect("--my-priv-hex"));
            let env = parse_hex("envelope", &envelope_hex.expect("--envelope-hex"));
            let plain = pair_envelope::open(&me, &env, |_| Some(zeroize::Zeroizing::new(seed)))
                .expect("decrypt должен пройти")
                .plaintext;
            println!("plaintext_hex={}", hex::encode(plain));
        }
        other => {
            eprintln!("неизвестная команда: {other}");
            std::process::exit(2);
        }
    }
}
