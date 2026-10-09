// SPDX-License-Identifier: Apache-2.0
//! Identity decoding and the `min-crypto` openers under fixed keys: the
//! layout checks run before any authentication fails. The only verdict is
//! "no panic".

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_crypto::LINK_SESSION_BASE_LEN;

const LINK_BASE: [u8; LINK_SESSION_BASE_LEN] = [0x33; LINK_SESSION_BASE_LEN];

fuzz_target!(|data: &[u8]| {
    let _ = min_identity::PublicIdentity::from_bytes(data);
    let _ = min_crypto::propagation::parse_envelope_outer(data);
    let _ = min_crypto::link::open_link(&LINK_BASE, &[0x44; 16], 0, data);
    let _ = min_crypto::aead::open(&[0x55; 32], b"ctx", data);
    let _ = min_crypto::at_rest::unseal_importing_v1(data, &[0x66; 32], b"d", b"p");
});
