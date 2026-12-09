// SPDX-License-Identifier: Apache-2.0
//! TASK-387: which mechanism sent a frame, read from its open header.
//!
//! Born in `min-sim` as `PktCtx` (`SIM-COVERAGE-MATRIX`), where it splits the
//! simulated wire by mechanism. It lives here so the node can count its own
//! frames in the same markup (`Metrics::tx_by_ctx`): a device and a scene are
//! then compared cell by cell, and the simulator classifies with this very
//! function (`min_sim::PktCtx` is this type), so the markups cannot drift.

use min_transport::tcp_client::{try_parse_packet, IncomingPacket};

/// `SIM-COVERAGE-MATRIX`: the purpose of a packet within its class.
///
/// The packet class (announce, data, proof…) answers "what type of packet",
/// `WireCtx` — "which mechanism sent it". The difference matters exactly for `Data`: this class
/// holds ALL intra-link traffic (Resource ARQ, MLS handshake, keepalive,
/// LRRTT, LINKIDENTIFY, PQ-bundle request, Channel), and without the split the rows of
/// `docs/packet-reliability-matrix.md` §2 are indistinguishable from each other in the trace.
///
/// Source — **the open `context` byte in the packet header**
/// ([`min_packet::DataPacket::context`]); decryption is not needed, the wire does not
/// change. For announce the same byte distinguishes a periodic announce from a reply
/// to a path-request, for PROOF — packet confirmation and LXMF confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireCtx {
    /// Announce: periodic / forced announce (`context = 0x00`).
    Announce,
    /// Announce: reply to a path-request (`context = 0x0B`).
    PathResponse,
    /// PROOF of a packet (`context = 0xFF`).
    ProofPacket,
    /// PROOF of LXMF delivery (`context = 0x00`).
    ProofLxmf,
    /// Data `0x00`: LXMF — opportunistic to the destination or a body over a Link.
    Lxmf,
    /// Data `0x01`: part of a Resource.
    ResourcePart,
    /// Data `0x02`: advertisement of a Resource.
    ResourceAdv,
    /// Data `0x03`: request for parts (ARQ).
    ResourceReq,
    /// Data `0x04`: hashmap update.
    ResourceHmu,
    /// Data `0x05`: proof of an assembled Resource.
    ResourceProof,
    /// Data `0x06`: cancel by the receiver.
    ResourceIcl,
    /// Data `0x07`: cancel by the sender.
    ResourceRcl,
    /// Data `0x0E`: a frame of a Link's Channel (TASK-22).
    Channel,
    /// Data `0xFD`: the proof of a Channel frame (TASK-22).
    ChannelProof,
    /// Data `0x10`: PQXDH→MLS handshake or an app message in MLS.
    Ratchet,
    /// Data `0x11`: request for the peer's PQ bundle.
    PqBundleReq,
    /// Data `0xFA`: Link keepalive.
    Keepalive,
    /// Data `0xFB`: LINKIDENTIFY.
    LinkIdentify,
    /// Data `0xFC`: LINKCLOSE.
    LinkClose,
    /// Data `0xFE`: LRRTT (measurement of the link RTT).
    Lrrtt,
    /// Data `0x15`: the "is a contact of mine next to me" exchange with a
    /// direct neighbour (TASK-593).
    Nearby,
    /// Data with a context outside those listed — everything not yet
    /// in the matrix lands here. The cell "unknown mechanism on the air" is deliberately
    /// visible: silently filing it under `Lxmf` would hide a new packet type.
    DataOther,
    /// PathRequest (the class has no context of its own).
    PathRequest,
    /// LinkRequest.
    LinkRequest,
    /// LinkProof.
    LinkProof,
    /// Fragment of the pre-Link PQ handshake.
    Preauth,
    /// Not parsed by any known parser.
    Unparsed,
}

impl WireCtx {
    /// Data-packet context from the open header byte.
    pub fn from_data_context(context: u8) -> Self {
        use min_packet::{
            CHANNEL_CONTEXT, CHANNEL_PROOF_CONTEXT, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE,
            CONTEXT_NEARBY, CONTEXT_NONE, CONTEXT_PQ_BUNDLE_REQ, CONTEXT_RATCHET,
            LINKIDENTIFY_CONTEXT, LRRTT_CONTEXT, RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT,
            RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT, RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT,
            RESOURCE_REQ_CONTEXT,
        };
        match context {
            CONTEXT_NONE => Self::Lxmf,
            RESOURCE_CONTEXT => Self::ResourcePart,
            RESOURCE_ADV_CONTEXT => Self::ResourceAdv,
            RESOURCE_REQ_CONTEXT => Self::ResourceReq,
            RESOURCE_HMU_CONTEXT => Self::ResourceHmu,
            RESOURCE_PRF_CONTEXT => Self::ResourceProof,
            RESOURCE_ICL_CONTEXT => Self::ResourceIcl,
            RESOURCE_RCL_CONTEXT => Self::ResourceRcl,
            CHANNEL_CONTEXT => Self::Channel,
            CHANNEL_PROOF_CONTEXT => Self::ChannelProof,
            CONTEXT_RATCHET => Self::Ratchet,
            CONTEXT_PQ_BUNDLE_REQ => Self::PqBundleReq,
            CONTEXT_KEEPALIVE => Self::Keepalive,
            LINKIDENTIFY_CONTEXT => Self::LinkIdentify,
            CONTEXT_LINKCLOSE => Self::LinkClose,
            LRRTT_CONTEXT => Self::Lrrtt,
            CONTEXT_NEARBY => Self::Nearby,
            _ => Self::DataOther,
        }
    }

    /// Number of mechanisms: the length of [`Self::ALL`].
    pub const COUNT: usize = Self::Unparsed as usize + 1;

    /// Every mechanism, in declaration order: `ALL[c as usize] == c`.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Announce,
        Self::PathResponse,
        Self::ProofPacket,
        Self::ProofLxmf,
        Self::Lxmf,
        Self::ResourcePart,
        Self::ResourceAdv,
        Self::ResourceReq,
        Self::ResourceHmu,
        Self::ResourceProof,
        Self::ResourceIcl,
        Self::ResourceRcl,
        Self::Channel,
        Self::ChannelProof,
        Self::Ratchet,
        Self::PqBundleReq,
        Self::Keepalive,
        Self::LinkIdentify,
        Self::LinkClose,
        Self::Lrrtt,
        Self::Nearby,
        Self::DataOther,
        Self::PathRequest,
        Self::LinkRequest,
        Self::LinkProof,
        Self::Preauth,
        Self::Unparsed,
    ];

    /// The mechanism of a parsed frame; `None` (no parser knew it) is
    /// [`Self::Unparsed`].
    pub fn of_parsed(packet: Option<&IncomingPacket>) -> Self {
        use min_packet::ProofKind;
        match packet {
            Some(IncomingPacket::Announce(p)) if p.is_path_response => Self::PathResponse,
            Some(IncomingPacket::Announce(_)) => Self::Announce,
            Some(IncomingPacket::Data(p)) => Self::from_data_context(p.context),
            Some(IncomingPacket::PathRequest(_)) => Self::PathRequest,
            Some(IncomingPacket::LinkRequest(_)) => Self::LinkRequest,
            Some(IncomingPacket::LinkProof(_)) => Self::LinkProof,
            Some(IncomingPacket::Proof(p)) => match p.kind {
                ProofKind::Packet => Self::ProofPacket,
                ProofKind::Lxmf => Self::ProofLxmf,
            },
            Some(IncomingPacket::PreauthFragment(_)) => Self::Preauth,
            None => Self::Unparsed,
        }
    }

    /// The mechanism of a wire frame as the node hands it to its transport.
    pub fn of(wire: &[u8]) -> Self {
        Self::of_parsed(try_parse_packet(wire).as_ref())
    }

    /// The `snake_case` name, the same string `serde` writes into
    /// `summary.json`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Announce => "announce",
            Self::PathResponse => "path_response",
            Self::ProofPacket => "proof_packet",
            Self::ProofLxmf => "proof_lxmf",
            Self::Lxmf => "lxmf",
            Self::ResourcePart => "resource_part",
            Self::ResourceAdv => "resource_adv",
            Self::ResourceReq => "resource_req",
            Self::ResourceHmu => "resource_hmu",
            Self::ResourceProof => "resource_proof",
            Self::ResourceIcl => "resource_icl",
            Self::ResourceRcl => "resource_rcl",
            Self::Channel => "channel",
            Self::ChannelProof => "channel_proof",
            Self::Ratchet => "ratchet",
            Self::PqBundleReq => "pq_bundle_req",
            Self::Keepalive => "keepalive",
            Self::LinkIdentify => "link_identify",
            Self::LinkClose => "link_close",
            Self::Lrrtt => "lrrtt",
            Self::Nearby => "nearby",
            Self::DataOther => "data_other",
            Self::PathRequest => "path_request",
            Self::LinkRequest => "link_request",
            Self::LinkProof => "link_proof",
            Self::Preauth => "preauth",
            Self::Unparsed => "unparsed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lists_every_mechanism_at_its_own_index() {
        for (i, ctx) in WireCtx::ALL.iter().enumerate() {
            assert_eq!(*ctx as usize, i, "{ctx:?}");
        }
    }

    /// `name` is what the node's counters print, serde is what `summary.json`
    /// prints: one markup only while the two agree.
    #[test]
    fn name_is_the_serde_name() {
        for ctx in WireCtx::ALL {
            let json = serde_json::to_string(&ctx).expect("serialize");
            assert_eq!(json, format!("\"{}\"", ctx.name()), "{ctx:?}");
        }
    }

    #[test]
    fn an_empty_frame_is_unparsed() {
        assert_eq!(WireCtx::of(&[]), WireCtx::Unparsed);
    }
}
