// SPDX-License-Identifier: Apache-2.0
//! Generate a DataPacket for the given recipient, output to stdout as KEY=VALUE.
//!
//! Run:
//!   cargo run -p min-packet --example dump_data -- \
//!     --recipient-priv-hex <128> --app min --aspect lxmf --aspect delivery \
//!     --pair-seed-hex <64> --plaintext-hex <hex>
//!
//! The recipient identity is created from the given priv bytes (for determinism).
//! Destination — `app[.aspect…]` relative to the recipient identity. The token
//! is the single-packet envelope under the given pair (TASK-170 §8).

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in the library" (workspace lint
// print_stdout) does not apply to it, so it is allowed locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_crypto::pair_envelope::{self, PAIR_SEED_LEN};
use min_identity::{Destination, PrivateIdentity};
use min_packet::DataPacket;

fn parse_hex(label: &str, s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("{label} не hex: {e}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut recipient_priv: Option<String> = None;
    let mut app: Option<String> = None;
    let mut aspects: Vec<String> = Vec::new();
    let mut plaintext_hex: Option<String> = None;
    let mut pair_seed_hex: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--recipient-priv-hex" => {
                i += 1;
                recipient_priv = Some(args[i].clone());
            }
            "--app" => {
                i += 1;
                app = Some(args[i].clone());
            }
            "--aspect" => {
                i += 1;
                aspects.push(args[i].clone());
            }
            "--plaintext-hex" => {
                i += 1;
                plaintext_hex = Some(args[i].clone());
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

    let prv_bytes = parse_hex(
        "recipient-priv",
        &recipient_priv.expect("--recipient-priv-hex"),
    );
    assert_eq!(prv_bytes.len(), 64, "recipient-priv должен быть 64 байта");
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&prv_bytes);
    let recipient = PrivateIdentity::from_private_bytes(&arr);

    let app = app.expect("--app");
    let aspect_refs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
    let dest = Destination::single_input(&recipient.public(), &app, &aspect_refs)
        .expect("точки запрещены");

    let plaintext = parse_hex("plaintext", &plaintext_hex.expect("--plaintext-hex"));

    let seed: [u8; PAIR_SEED_LEN] =
        parse_hex("pair-seed", &pair_seed_hex.expect("--pair-seed-hex"))
            .try_into()
            .expect("pair-seed должен быть 32 байта");
    let envelope = pair_envelope::seal(&recipient.public(), &seed, &plaintext);
    let packet = DataPacket::new(dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();

    println!("destination_hash_hex={}", hex::encode(dest.hash));
    println!(
        "encrypted_token_hex={}",
        hex::encode(&packet.encrypted_token)
    );
    println!("packet_bytes_hex={}", hex::encode(wire));
}
