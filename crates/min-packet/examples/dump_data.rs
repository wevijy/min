// SPDX-License-Identifier: Apache-2.0
//! Сгенерировать DataPacket к заданному recipient'у, вывести в stdout как KEY=VALUE.
//!
//! Запуск:
//!   cargo run -p min-packet --example dump_data -- \
//!     --recipient-priv-hex <128> --app min --aspect lxmf --aspect delivery \
//!     --plaintext-hex <hex>
//!
//! Recipient identity создаётся из заданных priv-байт (для детерминизма).
//! Destination — `app[.aspect…]` относительно recipient identity.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_crypto::encrypt;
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

    let envelope = encrypt(&recipient.public(), &plaintext);
    let packet = DataPacket::new(dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();

    println!("destination_hash_hex={}", hex::encode(dest.hash));
    println!(
        "encrypted_token_hex={}",
        hex::encode(&packet.encrypted_token)
    );
    println!("packet_bytes_hex={}", hex::encode(wire));
}
