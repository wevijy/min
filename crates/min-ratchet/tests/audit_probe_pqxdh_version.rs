// SPDX-License-Identifier: Apache-2.0
//! The PQXDH wire version byte is checked on both decoders for every value.
//!
//! `InitiatorBundle::from_wire_bytes` and `ResponderResponse::from_wire_bytes`
//! (`src/pqxdh.rs`) are the only places the version byte is read from the
//! wire; their callers (`handshake.rs`, `link_upgrade.rs`) slice a
//! fixed-length window and pass it through. The unit test next to the codec
//! flips one value (`0xFF`); this file walks all 256, so a decoder that starts
//! accepting a second version (for example the pre-cutover `0x01`) turns red.

use min_ratchet::pqxdh::{
    initiator_start, responder_complete, InitiatorBundle, ResponderResponse, PQXDH_WIRE_VERSION,
};

#[test]
fn bundle_accepts_only_the_current_version() {
    let (_eph, bundle) = initiator_start();
    let mut wire = bundle.to_wire_bytes();
    let mut accepted = Vec::new();
    for version in 0..=u8::MAX {
        wire[0] = version;
        if InitiatorBundle::from_wire_bytes(&wire).is_ok() {
            accepted.push(version);
        }
    }
    assert_eq!(accepted, vec![PQXDH_WIRE_VERSION]);
}

#[test]
fn response_accepts_only_the_current_version() {
    let (_eph, bundle) = initiator_start();
    let (_secret, response) =
        responder_complete(&bundle, b"audit-probe").expect("responder completes");
    let mut wire = response.to_wire_bytes();
    let mut accepted = Vec::new();
    for version in 0..=u8::MAX {
        wire[0] = version;
        if ResponderResponse::from_wire_bytes(&wire).is_ok() {
            accepted.push(version);
        }
    }
    assert_eq!(accepted, vec![PQXDH_WIRE_VERSION]);
}
