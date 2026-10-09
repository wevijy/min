// SPDX-License-Identifier: Apache-2.0
//! Generate a LINK_REQUEST packet deterministically from pinned keys and output
//! to stdout as KEY=VALUE. Used by `tests/interop/verify_link_request.py`
//! for a byte round-trip comparison with the reference RNS 1.2.5.
//!
//! Run:
//! ```sh
//! cargo run -p min-packet --example dump_link_request -- \
//!     --dest-hash <hex32> \
//!     --x25519-pub <hex64> \
//!     --ed25519-pub <hex64> \
//!     [--no-signalling]
//! ```

// Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// debug trace. The rule "only tracing in the library" (workspace lint
// print_stdout) does not apply to it, so it is allowed locally, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::ADDRESS_LEN;
use min_packet::link::{compute_link_id, signalling_bytes, LinkRequest, RNS_MTU, SIGNALLING_MODE};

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
    let mut dest_hash: Option<String> = None;
    let mut x25519_pub: Option<String> = None;
    let mut ed25519_pub: Option<String> = None;
    let mut no_signalling = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dest-hash" => {
                dest_hash = Some(args[i + 1].clone());
                i += 2;
            }
            "--x25519-pub" => {
                x25519_pub = Some(args[i + 1].clone());
                i += 2;
            }
            "--ed25519-pub" => {
                ed25519_pub = Some(args[i + 1].clone());
                i += 2;
            }
            "--no-signalling" => {
                no_signalling = true;
                i += 1;
            }
            other => panic!("неизвестный аргумент {other}"),
        }
    }

    let dest = parse_hex_array::<ADDRESS_LEN>(&dest_hash.expect("--dest-hash"), "--dest-hash");
    let xpub = parse_hex_array::<32>(&x25519_pub.expect("--x25519-pub"), "--x25519-pub");
    let edpub = parse_hex_array::<32>(&ed25519_pub.expect("--ed25519-pub"), "--ed25519-pub");

    let signalling = if no_signalling {
        None
    } else {
        Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE))
    };

    let lr = LinkRequest {
        destination_hash: dest,
        hops: 0,
        initiator_x25519_pub: xpub,
        initiator_ed25519_pub: edpub,
        signalling,
        restore_marker: None,
        initiator_mlkem_ek: None,
    };
    let bytes = lr.to_bytes();
    let link_id = compute_link_id(&lr);

    println!("dest_hash_hex={}", hex::encode(dest));
    println!("x25519_pub_hex={}", hex::encode(xpub));
    println!("ed25519_pub_hex={}", hex::encode(edpub));
    println!("signalling_present={}", !no_signalling);
    println!("lr_bytes_hex={}", hex::encode(&bytes));
    println!("link_id_hex={}", hex::encode(link_id));
}
