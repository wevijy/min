// SPDX-License-Identifier: Apache-2.0
//! Wire format of Reticulum packets and HDLC framing for the TCP transport.
//!
//! Packet types follow Reticulum's layout; the cryptography inside them does
//! not (suite `0x02`, `min_crypto::suite`), so the wire is not RNS-compatible.
//!
//! Reference (read as a format description, code is not copied):
//! `python-rns/RNS/Packet.py`, `python-rns/RNS/Destination.py::announce`,
//! `python-rns/RNS/Interfaces/TCPInterface.py::HDLC`.

#![warn(missing_docs)]

pub mod announce;
pub mod channel;
pub(crate) mod data;
pub mod hdlc;
pub(crate) mod header;
pub mod identify;
pub mod link;
pub mod lrrtt;
pub mod mtu;
pub mod path;
pub(crate) mod proof;
pub mod request;
pub mod resource;

pub use announce::{AnnouncePacket, AnnounceParseError, AnnounceVerifyError};
pub use channel::{
    decode_channel_proof, encode_channel_proof, ChannelCodecError, Envelope, StreamDataMessage,
    CHANNEL_CONTEXT, CHANNEL_PROOF_CONTEXT, CHANNEL_PROOF_LEN, CHANNEL_PROOF_TAG, MSGTYPE_RESERVED,
    SMT_STREAM_DATA, STREAM_ID_MAX,
};
pub use data::{
    DataPacket, DataParseError, DataTarget, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, CONTEXT_NEARBY,
    CONTEXT_NONE, CONTEXT_PAIR_ACK, CONTEXT_PQ_BUNDLE_REQ, CONTEXT_RATCHET,
};
pub use hdlc::{
    drain_hdlc_frames, hdlc_decode_frame, hdlc_encode, split_hdlc_frames_consumed, HdlcError,
};
pub use header::{
    link_target, DestinationType as PacketDestinationType, HeaderType, PacketFlags, PacketType,
    ReservedHeaderType, TransportType,
};
pub use identify::{
    IdentifyError, IdentifyProof, LINKIDENTIFY_CONTEXT, LINK_ID_LEN as IDENTIFY_LINK_ID_LEN,
    PROOF_DATA_LEN as IDENTIFY_PROOF_DATA_LEN, PUBKEY_LEN as IDENTIFY_PUBKEY_LEN,
};
pub use link::{
    compute_link_id, negotiate_mtu, parse_signalling, signalled_mtu, signalling_bytes,
    signed_data_for_proof, LinkParseError, LinkProof, LinkRequest, LINK_ID_LEN, LRPROOF_CONTEXT,
    LR_CONTEXT_NONE, RNS_MTU, SIGNALLING_LEN, SIGNALLING_MODE,
};
pub use lrrtt::{decode_rtt, encode_rtt, LrrttError, LRRTT_CONTEXT};
pub use mtu::{
    ensure_relayable, ensure_within_mtu, link_mdu_for, OversizeError, ENCRYPTED_MDU, LINK_MDU, MDU,
    MTU, ORIGINATOR_WIRE_MAX,
};
pub use path::{
    path_request_destination_hash, PathParseError, PathRequest, PATH_REQUEST_CONTEXT,
    PATH_REQUEST_FULL_NAME, TAG_LEN,
};
pub use proof::{
    compute_packet_hash, ProofKind, ProofPacket, ProofParseError, PROOF_CONTEXT_LXMF,
    PROOF_CONTEXT_PACKET, PROOF_PACKET_LEN, SIGNATURE_LEN,
};
pub use request::{
    truncated_hash as request_truncated_hash, Request, RequestCodecError, Response,
    REQUEST_CONTEXT, RESPONSE_CONTEXT, TRUNCATED_HASH_LEN as REQUEST_TRUNCATED_HASH_LEN,
};
pub use resource::{
    compose_adv_flags, decompose_adv_flags, pack_resource_cancel, pack_resource_hmu,
    pack_resource_proof, pack_resource_req, unpack_resource_hmu, unpack_resource_req,
    ResourceAdvertisement, ResourceCodecError, ResourceReq, ADV_FLAG_COMPRESSED_SHIFT,
    ADV_FLAG_ENCRYPTED_SHIFT, ADV_FLAG_HAS_METADATA_SHIFT, ADV_FLAG_IS_REQUEST_SHIFT,
    ADV_FLAG_IS_RESPONSE_SHIFT, ADV_FLAG_SPLIT_SHIFT, ADV_OVERHEAD, COLLISION_GUARD_SIZE,
    HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED, HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE,
    RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT, RESOURCE_HASH_LEN, RESOURCE_HMU_CONTEXT,
    RESOURCE_ICL_CONTEXT, RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};
