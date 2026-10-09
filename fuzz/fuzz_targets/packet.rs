// SPDX-License-Identifier: Apache-2.0
//! Packet-level parsers of `min-packet`: what a node reads from any peer
//! before authentication. The only verdict is "no panic".

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_packet::channel::{Envelope, StreamDataMessage};
use min_packet::request::{Request, Response};
use min_packet::resource::{unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement};

fuzz_target!(|data: &[u8]| {
    let _ = min_packet::AnnouncePacket::from_bytes(data);
    let _ = min_packet::DataPacket::from_bytes(data);
    let _ = min_packet::ProofPacket::from_bytes(data);
    let _ = min_packet::LinkRequest::from_bytes(data);
    let _ = min_packet::LinkProof::from_bytes(data);
    let _ = min_packet::path::PathRequest::from_bytes(data);
    let _ = min_packet::IdentifyProof::unpack(data);
    let _ = Envelope::from_bytes(data);
    let _ = StreamDataMessage::from_bytes(data);
    let _ = Request::unpack(data);
    let _ = Response::unpack(data);
    let _ = ResourceAdvertisement::unpack(data);
    let _ = unpack_resource_req(data);
    let _ = unpack_resource_hmu(data);
    let _ = min_packet::decode_rtt(data);
});
