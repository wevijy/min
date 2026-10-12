// SPDX-License-Identifier: Apache-2.0
//! `IFAC-SIZE-CONFIG-UNDERFLOW`: the IFAC token size arrives from the config in
//! BITS and is divided by 8 with no upper bound (`min-node/src/config.rs`
//! `InterfaceConfig::ifac_size_bytes`, `Some(bits) if bits >= 8 => bits / 8`).
//! The token is cut from the Ed25519 signature as `signature[64 - ifac_size..]`, so
//! when `ifac_size > 64` the index underflows: in debug — an overflow panic,
//! in release — a `usize` wrap and a panic already on the slice.
//!
//! The value does not come from the wire but from the config — so this is not an attack,
//! but a missing
//! validation: `ifac_size = 1000` in `config.toml` takes the node down on the FIRST
//! packet in either direction.

use min_transport::ifac::{clamp_ifac_size, IFAC_MAX_SIZE_BYTES, IFAC_MIN_SIZE_BYTES};
use min_transport::{apply_inbound, apply_outbound, derive_ifac_key, unwrap_inbound, IfacContext};

/// A known-valid "packet": two header bytes + body.
const RAW: &[u8] = &[0x00, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x42];

/// The range bounds are named as numbers, not derived from the code under test.
///
/// 64 — the length of the Ed25519 signature the token is cut from; 1 — RNS
/// `IFAC_MIN_SIZE` (`Reticulum.py:148`). The literals are here on purpose:
/// binding by name to the constant would silently follow its change.
#[test]
fn the_ifac_size_range_is_pinned_to_the_signature_length() {
    assert_eq!(IFAC_MIN_SIZE_BYTES, 1);
    assert_eq!(IFAC_MAX_SIZE_BYTES, 64);
    assert_eq!(clamp_ifac_size(0), 1, "a 0-byte token does not exist");
    assert_eq!(clamp_ifac_size(1), 1);
    assert_eq!(clamp_ifac_size(16), 16, "a value in range is not touched");
    assert_eq!(clamp_ifac_size(64), 64);
    assert_eq!(
        clamp_ifac_size(65),
        64,
        "the first value beyond the boundary"
    );
    assert_eq!(
        clamp_ifac_size(125),
        64,
        "ifac_size = 1000 bits from config = 125 bytes"
    );
}

/// The scene is the same as the production path: the context is built from the config
/// (`Config::resolve_ifac` → `IfacContext::new`), and the size already arrives in
/// bytes. `ifac_size = 1000` bits ⇒ 125 bytes ⇒ `64 - 125`.
///
/// Execution proof: the arm asserts that BOTH sides of the wrapper were PASSED —
/// so what is checked is not "did not fail", but that the unpacked value equals the original and
/// that the frame was actually wrapped (length grew, the high bit is set).
#[test]
fn an_out_of_range_config_size_wraps_and_unwraps_instead_of_panicking() {
    const OVERSIZE_BYTES: usize = 1000 / 8; // 125

    let ctx = IfacContext::new(Some("min-test-net"), None, OVERSIZE_BYTES);
    let wrapped = apply_outbound(Some(&ctx), RAW)
        .expect("frame fits IFAC")
        .into_owned();

    assert_eq!(
        wrapped.len(),
        RAW.len() + IFAC_MAX_SIZE_BYTES,
        "the frame is wrapped with a token of the clamped length, not the requested one"
    );
    assert_eq!(wrapped[0] & 0x80, 0x80, "the wrapper bit is set");

    let unwrapped = apply_inbound(Some(&ctx), wrapped).expect("the wrapper must be removed");
    assert_eq!(unwrapped, RAW, "the round-trip passed in full");
}

/// The free functions take the size as a parameter, bypassing [`IfacContext`] —
/// they have the same bound, otherwise it would hold only on one entry point.
#[test]
fn the_free_functions_carry_the_same_bound() {
    let key = derive_ifac_key(Some("min-test-net"), None);

    // A clamped size gives byte-for-byte the same as an explicit 64.
    let via_oversize = min_transport::wrap_outbound(RAW, &key, 125).expect("frame fits IFAC");
    let via_max =
        min_transport::wrap_outbound(RAW, &key, IFAC_MAX_SIZE_BYTES).expect("frame fits IFAC");
    assert_eq!(
        via_oversize, via_max,
        "clamping is equivalent to the ceiling"
    );

    assert_eq!(
        unwrap_inbound(&via_oversize, &key, 125).as_deref(),
        Some(RAW),
        "RX with the same out-of-range size removes the wrapper"
    );

    // And a zero size does not crash either: 0 → 1.
    let via_zero = min_transport::wrap_outbound(RAW, &key, 0).expect("frame fits IFAC");
    let via_one =
        min_transport::wrap_outbound(RAW, &key, IFAC_MIN_SIZE_BYTES).expect("frame fits IFAC");
    assert_eq!(via_zero, via_one);
}

/// Non-regression: for sizes INSIDE the range the wrapper does not change by a single byte.
/// Without this arm, "clamping" cannot be told apart from "broke everything".
#[test]
fn in_range_sizes_are_untouched() {
    let key = derive_ifac_key(None, Some("passphrase"));
    let mut checked = 0usize;
    for size in [1usize, 2, 8, 16, 32, 63, 64] {
        let wrapped = min_transport::wrap_outbound(RAW, &key, size).expect("frame fits IFAC");
        assert_eq!(
            wrapped.len(),
            RAW.len() + size,
            "size {size} must stay itself"
        );
        assert_eq!(
            unwrap_inbound(&wrapped, &key, size).as_deref(),
            Some(RAW),
            "round-trip at size {size}"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "7 range sizes examined");
}
