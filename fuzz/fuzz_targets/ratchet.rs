// SPDX-License-Identifier: Apache-2.0
//! `min-ratchet` decoders: the Link upgrade, PQ bundles, PQXDH, the offline
//! envelope, and the state files another device or an older build wrote.
//! The only verdict is "no panic".

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_ratchet::{
    link_upgrade, offline_envelope, owner_binding, pair_registry, pq_bundle, pqxdh,
    prekey_rotation, role_registry,
};

fuzz_target!(|data: &[u8]| {
    let _ = link_upgrade::parse_m1(data);
    let _ = link_upgrade::parse_announce(data);
    let _ = link_upgrade::parse_announce_ack(data);
    let _ = pq_bundle::PqBundlePartA::from_bytes(data);
    let _ = pq_bundle::PqBundlePartB::from_bytes(data);
    let _ = pq_bundle::PqBundleCached::from_bytes(data);
    let _ = pq_bundle::decode_bundle_busy(data);
    let _ = pq_bundle::decode_split_bundle_request(data);
    let _ = offline_envelope::parse_offline_envelope(data);
    let _ = pqxdh::InitiatorBundle::from_wire_bytes(data);
    let _ = pqxdh::ResponderResponse::from_wire_bytes(data);
    let _ = owner_binding::OwnerBinding::decode(data);
    let _ = role_registry::Registry::decode(data);
    let _ = pair_registry::PairRegistry::from_bytes(data);
    let _ = prekey_rotation::OfflinePrekeyStore::from_bytes(data);
});
