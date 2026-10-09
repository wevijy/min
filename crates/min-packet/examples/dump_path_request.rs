// SPDX-License-Identifier: Apache-2.0
//! Generate path-request bytes deterministically from pinned inputs
//! for the cross-test with `tests/interop/verify_path_request.py`.
//!
//! CLI:
//!   --target-hash <32hex>      required 16-byte target destination_hash
//!   --tag <32hex>              required 16-byte tag
//!   --transport-id <32hex>     optional 16-byte transport_id (relay mode)
//!
//! Outputs KV lines:
//!   target_hash=<hex>
//!   tag=<hex>
//!   transport_id=<hex|none>
//!   path_request_dest_hash=<hex>
//!   bytes=<hex>
//!   bytes_len=<int>

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in the library" (workspace lint
// print_stdout) does not apply to it, so it is allowed locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::ADDRESS_LEN;
use min_packet::{path_request_destination_hash, PathRequest};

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
    let mut target: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut transport_id: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--target-hash" => {
                target = Some(args.get(i + 1).expect("--target-hash <hex>").clone());
                i += 2;
            }
            "--tag" => {
                tag = Some(args.get(i + 1).expect("--tag <hex>").clone());
                i += 2;
            }
            "--transport-id" => {
                transport_id = Some(args.get(i + 1).expect("--transport-id <hex>").clone());
                i += 2;
            }
            other => panic!("неизвестный аргумент: {other}"),
        }
    }

    let target =
        parse_hex_array::<ADDRESS_LEN>(&target.expect("--target-hash обязателен"), "--target-hash");
    let tag = parse_hex_array::<16>(&tag.expect("--tag обязателен"), "--tag");
    let transport_id = transport_id.map(|s| parse_hex_array::<ADDRESS_LEN>(&s, "--transport-id"));

    let pr = PathRequest {
        target_hash: target,
        tag,
        transport_id,
        hops: 0,
    };
    let bytes = pr.to_bytes();

    println!("target_hash={}", hex::encode(target));
    println!("tag={}", hex::encode(tag));
    match transport_id {
        Some(tid) => println!("transport_id={}", hex::encode(tid)),
        None => println!("transport_id=none"),
    }
    println!(
        "path_request_dest_hash={}",
        hex::encode(path_request_destination_hash())
    );
    println!("bytes={}", hex::encode(&bytes));
    println!("bytes_len={}", bytes.len());
}
