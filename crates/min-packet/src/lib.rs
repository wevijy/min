// SPDX-License-Identifier: Apache-2.0
//! Wire-формат Reticulum-пакетов и HDLC-кадрирование для TCP-транспорта.
//!
//! Шаг 1b покрывает только тип пакета `ANNOUNCE` без ratchet и без поддержки
//! `HEADER_2` (transport-relay). Этого достаточно для smoke-test'а wire-compat
//! с reference Python `rnsd` через TCP.
//!
//! Reference (читается как описание формата, код не копируется):
//! `python-rns/RNS/Packet.py`, `python-rns/RNS/Destination.py::announce`,
//! `python-rns/RNS/Interfaces/TCPInterface.py::HDLC`.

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
    ChannelCodecError, Envelope, StreamDataMessage, CHANNEL_CONTEXT, MSGTYPE_RESERVED,
    SMT_STREAM_DATA, STREAM_ID_MAX,
};
pub use data::{
    DataPacket, DataParseError, DataTarget, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, CONTEXT_NONE,
    CONTEXT_PAIR_ACK, CONTEXT_PQ_BUNDLE_REQ, CONTEXT_RATCHET,
};
pub use hdlc::{
    drain_hdlc_frames, hdlc_decode_frame, hdlc_encode, split_hdlc_frames_consumed, HdlcError,
};
pub use header::{
    DestinationType as PacketDestinationType, HeaderType, PacketFlags, PacketType, TransportType,
};
pub use identify::{
    IdentifyError, IdentifyProof, LINKIDENTIFY_CONTEXT, LINK_ID_LEN as IDENTIFY_LINK_ID_LEN,
    PROOF_DATA_LEN as IDENTIFY_PROOF_DATA_LEN, PUBKEY_LEN as IDENTIFY_PUBKEY_LEN,
};
pub use link::{
    compute_link_id, parse_signalling, signalling_bytes, signed_data_for_proof, LinkParseError,
    LinkProof, LinkRequest, LINK_ID_LEN, LRPROOF_CONTEXT, LR_CONTEXT_NONE, MODE_AES256_CBC,
    RNS_MTU, SIGNALLING_LEN,
};
pub use lrrtt::{decode_rtt, encode_rtt, LrrttError, LRRTT_CONTEXT};
pub use mtu::{
    ensure_relayable, ensure_within_mtu, OversizeError, ENCRYPTED_MDU, LINK_MDU, MDU, MTU,
    ORIGINATOR_WIRE_MAX,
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
