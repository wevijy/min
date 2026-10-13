// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-UPGRADE`: the post-quantum upgrade of an established Link
//! (commit 1 of four).
//!
//! Sans-io: the codec with parsing by version, the channel binding `TB`,
//! [`link_upgrade_context`], the key schedule, the checks of design §3.5 and
//! the constants of §9. The node owns the state machine, the timers, the
//! budgets, the quarantine and the transport.
//!
//! ```text
//! I (initiator)                                   R (responder, address dest_R)
//!  ANNOUNCE      [ctx 0x13, base_classic]  ─────▶ admission by Link state
//!                ◀───── ANNOUNCE_ACK (echo of m1_len)
//!  M1 UPG_INIT   [Resource]  ───────────────────▶ parse_m1, verify_peer_claim,
//!                                                 responder_respond
//!                ◀───── M2 UPG_RESP [Resource, ver = selected version]
//!  initiator_on_m2
//!  M3 UPG_FIN    [Resource, AEAD k_hs]  ────────▶ responder_on_m3 → base'
//!                ◀───── M4 UPG_DONE [ctx 0x13, sealed under base']
//!  initiator_on_m4 → base'
//! ```
//!
//! Transcript and key schedule (§3.3, §3.4):
//!
//! ```text
//! TB    = link_id(16) ‖ dest_R(24) ‖ lr.initiator_x25519(32)
//!         ‖ lr.initiator_ed25519(32) ‖ lp.responder_x25519(32)          136 B
//! T1    = LABEL ‖ TB ‖ M1
//! ctx   = link_id ‖ suite_tag ‖ SHA-256(T1)                               49 B
//! TH2   = SHA-256(ctx ‖ M2 without its two signatures)
//! σ_R   = Ed25519_R(LABEL_R ‖ TH2) and ML-DSA-65_R(LABEL_R ‖ TH2)
//! TH3   = SHA-256(TH2 ‖ σ_R.ed ‖ σ_R.mldsa ‖ flags3 ‖ core_I ‖ PqBundlePartA_I)
//! σ_I   = Ed25519_I(LABEL_I ‖ TH3) and ML-DSA-65_I(LABEL_I ‖ TH3)
//! TH4   = SHA-256(TH3 ‖ σ_I.ed ‖ σ_I.mldsa)
//! σ_claim = Ed25519_P(LABEL_CLAIM ‖ SHA-256(TB))       peer leg only
//! hyb   = PQXDH(ctx), 32 B
//! k_hs  = HKDF-SHA256(ikm = hyb, salt = TH2, info = HS_INITIATOR_INFO, 32)
//! base' = HKDF-SHA256(ikm = hyb ‖ base_classic, salt = TH4, info = LINK_BASE_INFO, 64)
//! ```
//!
//! Two classes of refusal (§3.5): a message that is not recognised is not a
//! failure — the node drops it (the ADV gate, [`AdvReject`]; a `0x13` packet
//! that is not the expected message, [`DoneStep::NotM4`]); a recognised
//! message that fails a check is an [`UpgradeError`], and the Link closes.
//! A peer claim is neither: a bad one looks like an unverifiable one from
//! outside (revision 6, [`ClaimVerdict`]).

use std::time::Duration;

use min_crypto::aead::{self, AEAD_MIN_WIRE_LEN};
use min_crypto::hkdf_kdf::derive_array;
use min_crypto::link::{LINK_DIR_INITIATOR, LINK_SESSION_BASE_LEN};
use min_crypto::suite::{CryptoSuite, SUITE_TAG_XCHACHA_PQ_HYBRID};
use min_identity::{
    compute_destination_hash_from_name_hash, mldsa_verify, Destination, PrivateIdentity,
    PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN, ED25519_PUB_LEN, ED25519_SIG_LEN, HYBRID_SIG_LEN,
    ML_DSA_65_SIG_LEN, NAME_HASH_LEN, X25519_PUB_LEN,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::pq_bundle::{PqBundlePartA, PQ_BUNDLE_PART_A_WIRE_LEN};
use crate::pqxdh::{
    self, InitiatorBundle, InitiatorEphemeral, ResponderResponse, PQXDH_BUNDLE_WIRE_LEN,
    PQXDH_HYBRID_SECRET_LEN, PQXDH_RESPONSE_WIRE_LEN,
};
use crate::RatchetError;

// ─────────────────────────────── wire constants ───────────────────────────────

/// Link-packet context of the upgrade's own packets: ANNOUNCE, ANNOUNCE_ACK
/// and M4 (§3.2). M1–M3 travel as Resources on the ordinary Resource
/// contexts. No other Link context uses this byte (pinned by U15).
pub const CONTEXT_LINK_PQ_UPGRADE: u8 = 0x13;

/// First byte of every upgrade message. A codec self-check, not a demux key:
/// messages are recognised by Link state and exact size (§3.2 item 5).
pub const LINK_PQ_UPGRADE_MAGIC: u8 = 0xC7;

/// Version byte of the frozen negotiation layer: ANNOUNCE, ANNOUNCE_ACK and
/// M1 always carry it (§3.8).
pub const LINK_PQ_NEGOTIATION_VER: u8 = 1;

/// Upgrade version 1: the layouts of M2–M4 and the key schedule of this module.
pub const LINK_PQ_UPGRADE_V1: u8 = 1;

/// Largest version a [`VersionSet`] can name: `supported_versions` is one byte,
/// bit `v - 1` for version `v` (§3.2).
pub const LINK_PQ_MAX_VERSION: u8 = u8::BITS as u8;

/// Versions this codec can parse and build.
pub const LINK_PQ_KNOWN_VERSIONS: VersionSet = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1);

/// Message type `ANNOUNCE`, I→R, Link packet under `base_classic`.
pub const MSG_ANNOUNCE: u8 = 0x00;
/// Message type M1 `UPG_INIT`, I→R, Resource.
pub const MSG_UPG_INIT: u8 = 0x01;
/// Message type M2 `UPG_RESP`, R→I, Resource.
pub const MSG_UPG_RESP: u8 = 0x02;
/// Message type M3 `UPG_FIN`, I→R, Resource, AEAD under `k_hs`.
pub const MSG_UPG_FIN: u8 = 0x03;
/// Message type M4 `UPG_DONE`, R→I, Link packet under `base'`.
pub const MSG_UPG_DONE: u8 = 0x04;
/// Message type `ANNOUNCE_ACK`, R→I, Link packet under `base_classic`.
pub const MSG_ANNOUNCE_ACK: u8 = 0x05;

/// Header of every message: `magic ‖ ver ‖ type`.
pub const HEADER_LEN: usize = 3;
const HEADER_VER_AT: usize = 1;
const HEADER_TYPE_AT: usize = 2;

const FLAGS_LEN: usize = 1;
const VERSIONS_LEN: usize = 1;
const M1_LEN_FIELD_LEN: usize = 2;
const DIGEST_LEN: usize = 32;
const PEER_CLAIM_LEN: usize = ADDRESS_LEN + ED25519_SIG_LEN;

/// ANNOUNCE plaintext: header ‖ `m1_len` (u16 BE).
pub const ANNOUNCE_LEN: usize = HEADER_LEN + M1_LEN_FIELD_LEN;
/// ANNOUNCE_ACK plaintext: header ‖ echo of `m1_len` (revision 4).
pub const ANNOUNCE_ACK_LEN: usize = HEADER_LEN + M1_LEN_FIELD_LEN;

const M1_FLAGS_AT: usize = HEADER_LEN;
const M1_VERSIONS_AT: usize = M1_FLAGS_AT + FLAGS_LEN;
const M1_BUNDLE_AT: usize = M1_VERSIONS_AT + VERSIONS_LEN;
/// M1 without a peer claim: header ‖ flags ‖ supported_versions ‖ `InitiatorBundle`.
pub const M1_LEN: usize = M1_BUNDLE_AT + PQXDH_BUNDLE_WIRE_LEN;
/// M1 with a peer claim: plus `claim_addr ‖ σ_claim`.
pub const M1_WITH_CLAIM_LEN: usize = M1_LEN + PEER_CLAIM_LEN;
/// A lane ticket: what a past upgrade left both ends (§17.2).
pub const LANE_TICKET_LEN: usize = 16;
/// M1 with a lane ticket: plus the ticket.
pub const M1_WITH_TICKET_LEN: usize = M1_LEN + LANE_TICKET_LEN;

const M2_RESPONSE_AT: usize = HEADER_LEN;
const M2_FLAGS_AT: usize = M2_RESPONSE_AT + PQXDH_RESPONSE_WIRE_LEN;
const M2_PART_A_AT: usize = M2_FLAGS_AT + FLAGS_LEN;
/// M2 of version 1 without the responder's part A.
pub const M2_V1_LEN: usize = M2_PART_A_AT + HYBRID_SIG_LEN;
/// M2 of version 1 with the responder's part A (first contact).
pub const M2_V1_WITH_PART_A_LEN: usize = M2_V1_LEN + PQ_BUNDLE_PART_A_WIRE_LEN;

const M3_FLAGS_AT: usize = 0;
const M3_CORE_AT: usize = M3_FLAGS_AT + FLAGS_LEN;
const M3_PART_A_AT: usize = M3_CORE_AT + CORE_PUBLIC_LEN;
const M3_SIG_AT: usize = M3_PART_A_AT + PQ_BUNDLE_PART_A_WIRE_LEN;
const M3_V1_PLAINTEXT_LEN: usize = M3_SIG_AT + HYBRID_SIG_LEN;
/// M3 of version 1: header ‖ `aead::seal` of `flags3 ‖ core_I ‖ part A ‖ σ_I`.
pub const M3_V1_LEN: usize = HEADER_LEN + AEAD_MIN_WIRE_LEN + M3_V1_PLAINTEXT_LEN;
/// AAD context of M3: `link_id ‖ dir_I ‖ M3 header`.
const M3_AAD_LEN: usize = LINK_ID_LEN + 1 + HEADER_LEN;

/// M4 of version 1: the header alone.
pub const M4_V1_LEN: usize = HEADER_LEN;

/// M1 bit 0: the initiator asks for the responder's part A (first contact).
pub const M1_FLAG_WANT_RESPONDER_PART_A: u8 = 1 << 0;
/// M1 bit 1: the message carries a signed peer claim (§6.4).
pub const M1_FLAG_PEER_CLAIM: u8 = 1 << 1;
/// M1 bit 2: the message carries a lane ticket (§17.2). Never with a claim.
pub const M1_FLAG_LANE_TICKET: u8 = 1 << 2;
/// M2 bit 0: the responder's part A is attached; must match the request.
pub const M2_FLAG_PART_A_ATTACHED: u8 = 1 << 0;
/// Bits 0–3 of every flags byte are critical: an unknown one is a codec error.
/// Bits 4–7 are ignorable: skipped, but part of the transcript (§3.2).
pub const FLAGS_CRITICAL_MASK: u8 = 0x0F;
const M1_KNOWN_CRITICAL: u8 =
    M1_FLAG_WANT_RESPONDER_PART_A | M1_FLAG_PEER_CLAIM | M1_FLAG_LANE_TICKET;
const M2_V1_KNOWN_CRITICAL: u8 = M2_FLAG_PART_A_ATTACHED;
const M3_V1_KNOWN_CRITICAL: u8 = 0;

/// Transcript label, the prefix of every signing label (§3.3).
pub const LABEL: &[u8] = b"min-link-pq-upgrade-v1";
/// Length of a signing label. Every signed message is `label(32) ‖ hash(32)`.
pub const SIGNED_LABEL_LEN: usize = 32;
/// Length of every message signed by this module.
pub const SIGNED_MESSAGE_LEN: usize = SIGNED_LABEL_LEN + DIGEST_LEN;
/// Label of σ_R.
pub const LABEL_RESPONDER: &[u8; SIGNED_LABEL_LEN] = b"min-link-pq-upgrade-v1/responder";
/// Label of σ_I.
pub const LABEL_INITIATOR: &[u8; SIGNED_LABEL_LEN] = b"min-link-pq-upgrade-v1/initiator";
/// Label of σ_claim.
pub const LABEL_PEER_CLAIM: &[u8; SIGNED_LABEL_LEN] = b"min-link-pq-upgrade-v1/peerclaim";
/// HKDF `info` of `k_hs`, the key of M3.
pub const HS_INITIATOR_INFO: &[u8] = b"min-link-pq-upgrade-v1/hs-initiator";
/// HKDF `info` of `base'`, the new Link base.
pub const LINK_BASE_INFO: &[u8] = b"min-link-pq-upgrade-v1/link-base";
/// HKDF `info` of the lane ticket (§17.2).
pub const LANE_TICKET_INFO: &[u8] = b"min-link-pq-upgrade-v1/lane-ticket";
/// Length of `k_hs`.
pub const K_HS_LEN: usize = 32;

/// Length of a `link_id`.
pub const LINK_ID_LEN: usize = 16;
/// Length of `TB`.
pub const TB_LEN: usize =
    LINK_ID_LEN + ADDRESS_LEN + X25519_PUB_LEN + ED25519_PUB_LEN + X25519_PUB_LEN;
/// Length of the PQXDH context: `link_id ‖ suite_tag ‖ SHA-256(T1)`.
pub const LINK_UPGRADE_CONTEXT_LEN: usize = LINK_ID_LEN + 1 + DIGEST_LEN;

// ──────────────────────────── timers and budgets ─────────────────────────────
//
// Consumed by the node's state machine (commit 2). The design fixes
// `LINK_PQ_MAX_AGE` (decision) and gives the budgets and the deadline
// floor as starting values; the resend floors and the M4 resend count it names
// without values. S2 (§12, `LINK-PQ-CONSTANTS-UNMEASURED`) measured them on
// `ble_secure_1_1`, `p_frag` 0.005/0.02/0.05 × 50 seeds, and `ble_crowd` × 3;
// none of them is on the wire.

/// I: from the first ANNOUNCE to M4; R: from admission to M3. S2: the
/// design's 30 s cut live upgrades at `p_frag` 0.05 (4 timeouts of 144, and 4
/// of 356 on `ble_crowd`); 60 s on the same point gave 0 of 138.
pub const LINK_PQ_UPGRADE_DEADLINE: Duration = Duration::from_secs(60);
/// Floor of the ANNOUNCE resend period `max(2·rtt, floor)`.
pub const LINK_PQ_ANNOUNCE_RESEND_FLOOR: Duration = Duration::from_secs(1);
/// Floor of the M4 resend period `max(2·rtt, floor)`.
pub const LINK_PQ_DONE_RESEND_FLOOR: Duration = Duration::from_secs(1);
/// How many times R resends M4 before the first packet of I under `base'`.
pub const LINK_PQ_DONE_RESENDS: u32 = 4;
/// M1 without a claim or with an unverifiable one, per window.
pub const LINK_PQ_ANON_BUDGET_PER_WINDOW: u32 = 8;
/// Window of [`LINK_PQ_ANON_BUDGET_PER_WINDOW`].
pub const LINK_PQ_ANON_BUDGET_WINDOW: Duration = Duration::from_secs(1);
/// M1 with a verified claim, per configured peer and window.
pub const LINK_PQ_PEER_BUDGET_PER_WINDOW: u32 = 2;
/// Window of [`LINK_PQ_PEER_BUDGET_PER_WINDOW`].
pub const LINK_PQ_PEER_BUDGET_WINDOW: Duration = Duration::from_secs(60);
/// M1 without a known ticket, over every neighbour, per
/// [`LINK_PQ_ANON_BUDGET_WINDOW`] (§17.3): 32 M1 at p95 2.36 ms each is
/// about 7.5 % of a host core; on a phone `UNCONFIRMED`.
pub const LINK_PQ_ANON_GLOBAL_PER_WINDOW: u32 = 32;
/// M1 with a known lane ticket, per proved initiator address and window.
/// Measured (§17.4 item 4): a PN draining 48 envelopes to one recipient over
/// loopback peaked at 8, 10 and 11 M1 in a second; 8 refused it 4–6 times.
pub const LINK_PQ_KNOWN_BUDGET_PER_WINDOW: u32 = 16;
/// M1 with a known lane ticket, over every initiator, per
/// [`LINK_PQ_KNOWN_BUDGET_WINDOW`] (§17.3): a ticket costs one anonymous
/// upgrade, so without this ceiling many identities would each bring their
/// own lane past [`LINK_PQ_ANON_GLOBAL_PER_WINDOW`]. 64 M1 at p95 2.36 ms is
/// about 15 % of a host core; on a phone `UNCONFIRMED`.
pub const LINK_PQ_KNOWN_GLOBAL_PER_WINDOW: u32 = 64;
/// Window of [`LINK_PQ_KNOWN_BUDGET_PER_WINDOW`].
pub const LINK_PQ_KNOWN_BUDGET_WINDOW: Duration = Duration::from_secs(1);
/// How long a lane ticket stays valid after the upgrade that issued it.
pub const LANE_TICKET_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Tickets each end keeps; past it the expired go first, then the oldest.
pub const LANE_TICKETS_MAX: usize = 4096;
/// How long an upgraded Link is kept before a new Link and a new upgrade (Q3).
pub const LINK_PQ_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

// ───────────────────────────── Resource geometry ──────────────────────────────
//
// Mirrors of the Resource layer, used by the ADV gate (§3.2 item 3). This crate
// does not depend on `min-packet` / `min-resource`, so the values are literals
// here, as `min_packet::mtu::AEAD_WIRE_OVERHEAD` mirrors `min-crypto`. Their
// equality with the owners, and the gate on real advertisements, is pinned by
// `crates/min-node/tests/link_upgrade_adv_gate.rs` (U19).

/// `min_packet::resource::RANDOM_HASH_SIZE`: random prefix before the payload.
pub const RESOURCE_RANDOM_PREFIX_LEN: usize = 4;
/// `min_resource::consts::SDU` = `min_packet::mtu::LINK_MDU`.
pub const RESOURCE_SDU: usize = 414;
/// `min_packet::resource::compose_adv_flags(true, false, false, false, false,
/// false)`: the only flag byte an upgrade advertisement may carry.
pub const RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY: u8 = 1 << 0;

// ─────────────────────────────── peer-claim names ─────────────────────────────
//
// Mirrors of `min_node::propagation::peer::{LXMF_APP_NAME, PROPAGATION_ASPECT}`: the
// name a claimed address is recomputed with (§6.4). Pinned against the owners
// in `crates/min-node/tests/link_upgrade_adv_gate.rs`.

/// App name of a propagation node's destination.
pub const PROPAGATION_APP_NAME: &str = "lxmf";
/// Aspect of a propagation node's destination.
pub const PROPAGATION_ASPECT: &str = "propagation";

// ────────────────────────────────── errors ────────────────────────────────────

/// A recognised message that does not parse. Counter `link_pq_failed_codec`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodecError {
    /// The message is shorter than the header or not the exact length its
    /// type and version require.
    #[error("link upgrade: {what} is {got} bytes, expected {expected}")]
    BadLength {
        /// Name of the message being parsed (e.g. `"M2"`).
        what: &'static str,
        /// Length received, in bytes.
        got: usize,
        /// Length required, in bytes.
        expected: usize,
    },
    /// The first byte is not [`LINK_PQ_UPGRADE_MAGIC`].
    #[error("link upgrade: bad magic {got:#04x} in {what}")]
    BadMagic {
        /// Name of the message being parsed.
        what: &'static str,
        /// The first byte received.
        got: u8,
    },
    /// The header's type byte names another message than the one expected
    /// at this step.
    #[error("link upgrade: message type {got:#04x} where {expected:#04x} ({what}) was expected")]
    UnexpectedType {
        /// Name of the message expected.
        what: &'static str,
        /// Type byte received.
        got: u8,
        /// Type byte expected.
        expected: u8,
    },
    /// The header's version is unknown, or not the version this step is
    /// bound to.
    #[error("link upgrade: version {got} is not acceptable for {what}")]
    UnexpectedVersion {
        /// Name of the message being parsed.
        what: &'static str,
        /// Version byte received.
        got: u8,
    },
    /// A flag bit in the critical range is set that this version does not
    /// know.
    #[error("link upgrade: unknown critical flag bits {bits:#04x} in {what}")]
    UnknownCriticalFlags {
        /// Name of the message being parsed.
        what: &'static str,
        /// The unknown critical bits, masked out of the flags byte.
        bits: u8,
    },
    /// M2's part-A-attached bit does not answer what M1 requested.
    #[error("link upgrade: M2 flags {got:#04x} do not match the request {expected:#04x}")]
    FlagsMismatch {
        /// M2's flags byte as received.
        got: u8,
        /// The part-A-attached bit M1's request calls for (`0` if none).
        expected: u8,
    },
    /// A field of the right length does not decode (key material, part A,
    /// identity).
    #[error("link upgrade: malformed {what}")]
    Malformed {
        /// Name of the field that failed to decode.
        what: &'static str,
    },
}

/// A recognised message that failed a check: the upgrade is `Failed` and the
/// Link closes (§3.5). One variant per `link_pq_failed_*` counter of §9 that
/// this module can decide; deadlines, budgets and Resource reception are the
/// node's.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpgradeError {
    /// A recognised message did not parse.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The local and the peer's version sets share no version this module
    /// knows.
    #[error("link upgrade: no common version")]
    NoCommonVersion,
    /// Caller error, never a wire outcome: the local destination passed in is
    /// not `me`'s, or at R not the Link's `dest_R`, or I's `me` changed
    /// between M1 and M2.
    #[error("link upgrade: the local destination is not this identity's or this Link's")]
    WrongLocalDestination,
    /// R: the address recomputed from M3's keys and name is not the one the
    /// initiator claimed in M1.
    #[error("link upgrade: the initiator's address is not the claimed peer address")]
    ClaimMismatch,
    /// I: either half of the responder's hybrid signature over TH2 fails.
    #[error("link upgrade: σ_R does not verify")]
    BadResponderSig,
    /// I: the responder's identity (from the table, or from M2's part A)
    /// is not PQ-bound or does not recompute to the Link's `dest_R`.
    #[error("link upgrade: the responder's identity does not recompute to dest_R")]
    ResponderAddrMismatch,
    /// R: either half of the initiator's hybrid signature over TH3 fails.
    #[error("link upgrade: σ_I does not verify")]
    BadInitiatorSig,
    /// R: M3's AEAD tag does not verify under the handshake key `k_hs`.
    #[error("link upgrade: M3 does not open under k_hs")]
    Aead,
    /// The X25519 half of the PQXDH exchange gave an all-zero shared secret
    /// (low-order peer point).
    #[error("link upgrade: degenerate X25519 half")]
    DegenerateX25519,
    /// I: the ANNOUNCE_ACK echoes another `m1_len` than the ANNOUNCE carried.
    #[error("link upgrade: ANNOUNCE_ACK echoes m1_len {got}, announced {expected}")]
    AckMismatch {
        /// The `m1_len` this side announced.
        expected: u16,
        /// The `m1_len` the ACK echoed.
        got: u16,
    },
}

fn from_pqxdh(err: RatchetError) -> UpgradeError {
    match err {
        RatchetError::DegenerateX25519 => UpgradeError::DegenerateX25519,
        _ => CodecError::Malformed {
            what: "PQXDH material",
        }
        .into(),
    }
}

// ────────────────────────────────── versions ──────────────────────────────────

/// `supported_versions` / `accepted_versions`: a bitmask, bit `v - 1` for
/// version `v` (§3.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionSet(u8);

impl VersionSet {
    /// No version.
    pub const EMPTY: Self = Self(0);

    /// The set as it travels in M1.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// The wire byte.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Versions in both sets.
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// This set plus `version` (`1..=`[`LINK_PQ_MAX_VERSION`]).
    pub const fn with(self, version: u8) -> Self {
        assert!(version >= 1 && version <= LINK_PQ_MAX_VERSION);
        Self(self.0 | (1 << (version - 1)))
    }

    /// Whether `version` is in the set.
    pub fn contains(self, version: u8) -> bool {
        (1..=LINK_PQ_MAX_VERSION).contains(&version) && self.0 & (1 << (version - 1)) != 0
    }

    /// The highest version in both sets.
    pub fn highest_common(self, other: Self) -> Option<u8> {
        let common = self.0 & other.0;
        (common != 0).then(|| (u8::BITS - common.leading_zeros()) as u8)
    }

    /// Versions in the set, ascending.
    pub fn iter(self) -> impl Iterator<Item = u8> {
        (1..=LINK_PQ_MAX_VERSION).filter(move |v| self.contains(*v))
    }
}

/// R: `max(supported_versions ∩ accepted_versions)`, restricted to versions
/// this codec can build (§3.5 R1.3). Empty ⇒ `no_common_version`.
pub fn select_version(offered: VersionSet, accepted: VersionSet) -> Result<u8, UpgradeError> {
    let speakable = accepted.intersect(LINK_PQ_KNOWN_VERSIONS);
    offered
        .highest_common(speakable)
        .ok_or(UpgradeError::NoCommonVersion)
}

/// Length of M1: the negotiation layer is frozen, one layout for all versions.
pub fn m1_len(with_claim: bool) -> usize {
    if with_claim {
        M1_WITH_CLAIM_LEN
    } else {
        M1_LEN
    }
}

/// Whether an announced `m1_len` is one of the three M1 lengths (admission,
/// §3.2 item 2, §17.2). Not a codec check: a wrong value is
/// `announce_not_admitted`.
pub fn is_m1_len(len: u16) -> bool {
    let len = usize::from(len);
    len == M1_LEN || len == M1_WITH_CLAIM_LEN || len == M1_WITH_TICKET_LEN
}

/// The lane ticket both ends derive from `base'` after an upgrade (§17.2).
/// One-way: showing it under the classical layer of a later Link reveals
/// nothing of `base'`.
pub fn lane_ticket(base: &[u8; LINK_SESSION_BASE_LEN]) -> [u8; LANE_TICKET_LEN] {
    *derive_array::<LANE_TICKET_LEN>(base, None, LANE_TICKET_INFO)
}

/// Length of M2 of `version`; `None` for a version this codec does not know.
pub fn m2_len(version: u8, with_part_a: bool) -> Option<usize> {
    match version {
        LINK_PQ_UPGRADE_V1 if with_part_a => Some(M2_V1_WITH_PART_A_LEN),
        LINK_PQ_UPGRADE_V1 => Some(M2_V1_LEN),
        _ => None,
    }
}

/// Length of M3 of `version`; `None` for a version this codec does not know.
pub fn m3_len(version: u8) -> Option<usize> {
    match version {
        LINK_PQ_UPGRADE_V1 => Some(M3_V1_LEN),
        _ => None,
    }
}

/// Length of M4 of `version`; `None` for a version this codec does not know.
pub fn m4_len(version: u8) -> Option<usize> {
    match version {
        LINK_PQ_UPGRADE_V1 => Some(M4_V1_LEN),
        _ => None,
    }
}

// ──────────────────────────── binding and transcript ───────────────────────────

/// `TB`: the canonical fields of the classical handshake that the upgrade binds
/// (§3.3). Canonical, not the LR wire: a relay rewrites `hops` (§1.3).
#[derive(Clone, PartialEq, Eq)]
pub struct Tb([u8; TB_LEN]);

impl Tb {
    /// `link_id ‖ dest_R ‖ lr.initiator_x25519 ‖ lr.initiator_ed25519 ‖
    /// lp.responder_x25519`.
    pub fn new(
        link_id: &[u8; LINK_ID_LEN],
        dest_r: &[u8; ADDRESS_LEN],
        lr_initiator_x25519: &[u8; X25519_PUB_LEN],
        lr_initiator_ed25519: &[u8; ED25519_PUB_LEN],
        lp_responder_x25519: &[u8; X25519_PUB_LEN],
    ) -> Self {
        let mut tb = [0u8; TB_LEN];
        let fields: [&[u8]; 5] = [
            link_id,
            dest_r,
            lr_initiator_x25519,
            lr_initiator_ed25519,
            lp_responder_x25519,
        ];
        let mut at = 0;
        for field in fields {
            tb[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        Self(tb)
    }

    /// The 136 bytes.
    pub fn as_bytes(&self) -> &[u8; TB_LEN] {
        &self.0
    }

    /// The Link this upgrade belongs to.
    pub fn link_id(&self) -> [u8; LINK_ID_LEN] {
        let mut out = [0u8; LINK_ID_LEN];
        out.copy_from_slice(&self.0[..LINK_ID_LEN]);
        out
    }

    /// The responder's address the LR named.
    pub fn dest_r(&self) -> [u8; ADDRESS_LEN] {
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(&self.0[LINK_ID_LEN..LINK_ID_LEN + ADDRESS_LEN]);
        out
    }
}

impl std::fmt::Debug for Tb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tb")
            .field("link_id", &self.link_id())
            .finish_non_exhaustive()
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The PQXDH context of the upgrade: `link_id ‖ suite_tag ‖ SHA-256(t1)`,
/// where `t1 = LABEL ‖ TB ‖ M1` (§3.3). A new function on purpose:
/// [`pqxdh::link_handshake_context`] keeps serving the pre-auth handshake,
/// which hashes the LR wire with `hops`.
pub fn link_upgrade_context(
    link_id: &[u8; LINK_ID_LEN],
    suite_tag: u8,
    t1: &[u8],
) -> [u8; LINK_UPGRADE_CONTEXT_LEN] {
    let mut ctx = [0u8; LINK_UPGRADE_CONTEXT_LEN];
    ctx[..LINK_ID_LEN].copy_from_slice(link_id);
    ctx[LINK_ID_LEN] = suite_tag;
    ctx[LINK_ID_LEN + 1..].copy_from_slice(&sha256(&[t1]));
    ctx
}

/// `ctx` of this upgrade: T1 over the exact M1 bytes, suite of the wire.
fn upgrade_context(tb: &Tb, m1: &[u8]) -> [u8; LINK_UPGRADE_CONTEXT_LEN] {
    let mut t1 = Vec::with_capacity(LABEL.len() + TB_LEN + m1.len());
    t1.extend_from_slice(LABEL);
    t1.extend_from_slice(tb.as_bytes());
    t1.extend_from_slice(m1);
    link_upgrade_context(&tb.link_id(), SUITE_TAG_XCHACHA_PQ_HYBRID, &t1)
}

fn th2_of(ctx: &[u8; LINK_UPGRADE_CONTEXT_LEN], m2_unsigned: &[u8]) -> [u8; DIGEST_LEN] {
    sha256(&[ctx, m2_unsigned])
}

fn th3_of(
    th2: &[u8; DIGEST_LEN],
    sig_r: &HybridSig,
    flags3: u8,
    core_i: &[u8],
    part_a_i: &[u8],
) -> [u8; DIGEST_LEN] {
    sha256(&[
        th2,
        &sig_r.ed25519,
        &sig_r.mldsa,
        &[flags3],
        core_i,
        part_a_i,
    ])
}

fn th4_of(th3: &[u8; DIGEST_LEN], sig_i: &HybridSig) -> [u8; DIGEST_LEN] {
    sha256(&[th3, &sig_i.ed25519, &sig_i.mldsa])
}

// ──────────────────────────────── key schedule ────────────────────────────────

/// `k_hs = HKDF-SHA256(ikm = hyb, salt = TH2, info = HS_INITIATOR_INFO)`.
fn derive_k_hs(
    hyb: &[u8; PQXDH_HYBRID_SECRET_LEN],
    th2: &[u8; DIGEST_LEN],
) -> Zeroizing<[u8; K_HS_LEN]> {
    derive_array::<K_HS_LEN>(hyb, Some(th2), HS_INITIATOR_INFO)
}

/// `base' = HKDF-SHA256(ikm = hyb ‖ base_classic, salt = TH4, info = LINK_BASE_INFO)`.
fn derive_link_base(
    hyb: &[u8; PQXDH_HYBRID_SECRET_LEN],
    base_classic: &[u8; LINK_SESSION_BASE_LEN],
    th4: &[u8; DIGEST_LEN],
) -> Zeroizing<[u8; LINK_SESSION_BASE_LEN]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        PQXDH_HYBRID_SECRET_LEN + LINK_SESSION_BASE_LEN,
    ));
    ikm.extend_from_slice(hyb);
    ikm.extend_from_slice(base_classic);
    derive_array::<LINK_SESSION_BASE_LEN>(&ikm, Some(th4), LINK_BASE_INFO)
}

// ───────────────────────────────── signatures ─────────────────────────────────

/// σ: Ed25519 and ML-DSA-65 over the same 64-byte message.
#[derive(Clone)]
struct HybridSig {
    ed25519: [u8; ED25519_SIG_LEN],
    mldsa: [u8; ML_DSA_65_SIG_LEN],
}

impl HybridSig {
    fn from_slice(bytes: &[u8]) -> Self {
        let mut ed25519 = [0u8; ED25519_SIG_LEN];
        ed25519.copy_from_slice(&bytes[..ED25519_SIG_LEN]);
        let mut mldsa = [0u8; ML_DSA_65_SIG_LEN];
        mldsa.copy_from_slice(&bytes[ED25519_SIG_LEN..HYBRID_SIG_LEN]);
        Self { ed25519, mldsa }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa);
    }
}

fn signed_message(
    label: &[u8; SIGNED_LABEL_LEN],
    digest: &[u8; DIGEST_LEN],
) -> [u8; SIGNED_MESSAGE_LEN] {
    let mut msg = [0u8; SIGNED_MESSAGE_LEN];
    msg[..SIGNED_LABEL_LEN].copy_from_slice(label);
    msg[SIGNED_LABEL_LEN..].copy_from_slice(digest);
    msg
}

// One signing site per format, each with its label fixed in place: U15 counts
// the sites (`crates/min-ratchet/tests/link_upgrade_signature_domains.rs`).

/// σ_R over TH2.
fn sign_responder(me: &PrivateIdentity, th2: &[u8; DIGEST_LEN]) -> HybridSig {
    let msg = signed_message(LABEL_RESPONDER, th2);
    HybridSig {
        ed25519: me.sign(&msg),
        mldsa: me.mldsa_sign(&msg),
    }
}

/// σ_I over TH3.
fn sign_initiator(me: &PrivateIdentity, th3: &[u8; DIGEST_LEN]) -> HybridSig {
    let msg = signed_message(LABEL_INITIATOR, th3);
    HybridSig {
        ed25519: me.sign(&msg),
        mldsa: me.mldsa_sign(&msg),
    }
}

/// σ_claim over SHA-256(TB).
fn sign_peer_claim(me: &PrivateIdentity, tb: &Tb) -> [u8; ED25519_SIG_LEN] {
    me.sign(&signed_message(LABEL_PEER_CLAIM, &sha256(&[tb.as_bytes()])))
}

/// Both halves must verify; an identity without its ML-DSA key fails closed
/// (`PQLINK-MLDSA-CHECK-CONDITIONAL`).
fn verify_hybrid(
    signer: &PublicIdentity,
    label: &[u8; SIGNED_LABEL_LEN],
    digest: &[u8; DIGEST_LEN],
    sig: &HybridSig,
) -> bool {
    let Some(mldsa_public) = signer.mldsa_public() else {
        return false;
    };
    let msg = signed_message(label, digest);
    signer.verify(&msg, &sig.ed25519) && mldsa_verify(mldsa_public, &msg, &sig.mldsa)
}

// ─────────────────────────────── header and flags ─────────────────────────────

fn encode_header(version: u8, msg_type: u8) -> [u8; HEADER_LEN] {
    [LINK_PQ_UPGRADE_MAGIC, version, msg_type]
}

/// Magic and type of a message at least [`HEADER_LEN`] long; returns `ver`.
fn read_header(bytes: &[u8], what: &'static str, msg_type: u8) -> Result<u8, CodecError> {
    if bytes.len() < HEADER_LEN {
        return Err(CodecError::BadLength {
            what,
            got: bytes.len(),
            expected: HEADER_LEN,
        });
    }
    if bytes[0] != LINK_PQ_UPGRADE_MAGIC {
        return Err(CodecError::BadMagic {
            what,
            got: bytes[0],
        });
    }
    if bytes[HEADER_TYPE_AT] != msg_type {
        return Err(CodecError::UnexpectedType {
            what,
            got: bytes[HEADER_TYPE_AT],
            expected: msg_type,
        });
    }
    Ok(bytes[HEADER_VER_AT])
}

fn exact_len(bytes: &[u8], what: &'static str, expected: usize) -> Result<(), CodecError> {
    if bytes.len() != expected {
        return Err(CodecError::BadLength {
            what,
            got: bytes.len(),
            expected,
        });
    }
    Ok(())
}

fn check_critical(flags: u8, known: u8, what: &'static str) -> Result<(), CodecError> {
    let unknown = flags & FLAGS_CRITICAL_MASK & !known;
    if unknown != 0 {
        return Err(CodecError::UnknownCriticalFlags {
            what,
            bits: unknown,
        });
    }
    Ok(())
}

// ─────────────────────────── ANNOUNCE, ACK and M4 ────────────────────────────

fn encode_m1_len_message(msg_type: u8, m1_len: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(ANNOUNCE_LEN);
    out.extend_from_slice(&encode_header(LINK_PQ_NEGOTIATION_VER, msg_type));
    out.extend_from_slice(&m1_len.to_be_bytes());
    out
}

fn parse_m1_len_message(bytes: &[u8], what: &'static str, msg_type: u8) -> Result<u16, CodecError> {
    exact_len(bytes, what, ANNOUNCE_LEN)?;
    let version = read_header(bytes, what, msg_type)?;
    if version != LINK_PQ_NEGOTIATION_VER {
        return Err(CodecError::UnexpectedVersion { what, got: version });
    }
    Ok(u16::from_be_bytes([
        bytes[HEADER_LEN],
        bytes[HEADER_LEN + 1],
    ]))
}

/// ANNOUNCE plaintext; the node seals every resend afresh (§3.2 item 6).
pub fn encode_announce(m1_len: u16) -> Vec<u8> {
    encode_m1_len_message(MSG_ANNOUNCE, m1_len)
}

/// ANNOUNCE_ACK plaintext with the echo of `m1_len`.
pub fn encode_announce_ack(m1_len: u16) -> Vec<u8> {
    encode_m1_len_message(MSG_ANNOUNCE_ACK, m1_len)
}

/// The announced `m1_len`. Admission is the node's (§3.2 item 2, [`is_m1_len`]).
pub fn parse_announce(plain: &[u8]) -> Result<u16, CodecError> {
    parse_m1_len_message(plain, "ANNOUNCE", MSG_ANNOUNCE)
}

/// The echoed `m1_len` of an ANNOUNCE_ACK.
pub fn parse_announce_ack(plain: &[u8]) -> Result<u16, CodecError> {
    parse_m1_len_message(plain, "ANNOUNCE_ACK", MSG_ANNOUNCE_ACK)
}

/// I in `AwaitAck` (§3.5 I0): an ACK whose echo is not the announced `m1_len`
/// is `Failed{ack_mismatch}`.
pub fn check_announce_ack(plain: &[u8], announced_m1_len: u16) -> Result<(), UpgradeError> {
    let echo = parse_announce_ack(plain)?;
    if echo != announced_m1_len {
        return Err(UpgradeError::AckMismatch {
            expected: announced_m1_len,
            got: echo,
        });
    }
    Ok(())
}

/// M4 plaintext of `version`; the node seals it under `base'`, every resend
/// afresh.
pub fn encode_m4(version: u8) -> Vec<u8> {
    encode_header(version, MSG_UPG_DONE).to_vec()
}

/// I2: M4 carries the version of M2 and nothing else. Length, magic and type
/// come first, so that only an M4-shaped plaintext reaches the version check:
/// anything else is not an M4 ([`DoneStep::NotM4`]).
fn parse_m4(plain: &[u8], version: u8) -> Result<(), CodecError> {
    const WHAT: &str = "M4";
    let expected = m4_len(version).ok_or(CodecError::UnexpectedVersion {
        what: WHAT,
        got: version,
    })?;
    exact_len(plain, WHAT, expected)?;
    let got = read_header(plain, WHAT, MSG_UPG_DONE)?;
    if got != version {
        return Err(CodecError::UnexpectedVersion { what: WHAT, got });
    }
    Ok(())
}

// ───────────────────────────────────── M1 ─────────────────────────────────────

/// A peer claim of M1: `claim_addr ‖ σ_claim` (§6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerClaim {
    /// The `lxmf.propagation` address the initiator claims to be.
    pub addr: [u8; ADDRESS_LEN],
    /// Ed25519 over `LABEL_CLAIM ‖ SHA-256(TB)`.
    pub signature: [u8; ED25519_SIG_LEN],
}

/// What R learns from a claim before any PQ work (§6.4). Only `Verified`
/// changes what R does; `Unverifiable` and `Bad` look the same from outside
/// (revision 6) and differ only in their counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimVerdict {
    /// No proved identity of `claim_addr`: `link_pq_claim_unverifiable`,
    /// anonymous budget.
    Unverifiable,
    /// The proved identity of `claim_addr` did not sign it:
    /// `link_pq_claim_bad`, anonymous budget, not a failure — failing here
    /// would tell anyone with a Link whether R has proved that address.
    Bad,
    /// Signed by the proved identity of `claim_addr`: that peer's budget.
    Verified,
}

/// M1 as R parsed it. The raw bytes stay: T1 hashes the message as received.
pub struct ParsedM1 {
    raw: Vec<u8>,
    flags: u8,
    supported: VersionSet,
    bundle: InitiatorBundle,
    claim: Option<PeerClaim>,
    ticket: Option<[u8; LANE_TICKET_LEN]>,
}

impl ParsedM1 {
    /// The initiator's `supported_versions`.
    pub fn supported(&self) -> VersionSet {
        self.supported
    }

    /// The peer claim, if the initiator made one.
    pub fn claim(&self) -> Option<&PeerClaim> {
        self.claim.as_ref()
    }

    /// The lane ticket, if the initiator showed one (§17.2).
    pub fn ticket(&self) -> Option<&[u8; LANE_TICKET_LEN]> {
        self.ticket.as_ref()
    }

    /// Whether the initiator asked for the responder's part A.
    pub fn wants_part_a(&self) -> bool {
        self.flags & M1_FLAG_WANT_RESPONDER_PART_A != 0
    }
}

impl std::fmt::Debug for ParsedM1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedM1")
            .field("flags", &self.flags)
            .field("supported", &self.supported)
            .field("claim", &self.claim)
            .field("ticket", &self.ticket.is_some())
            .finish_non_exhaustive()
    }
}

fn encode_m1(
    flags: u8,
    supported: VersionSet,
    bundle: &InitiatorBundle,
    claim: Option<&PeerClaim>,
    ticket: Option<&[u8; LANE_TICKET_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(M1_WITH_CLAIM_LEN);
    out.extend_from_slice(&encode_header(LINK_PQ_NEGOTIATION_VER, MSG_UPG_INIT));
    out.push(flags);
    out.push(supported.bits());
    out.extend_from_slice(&bundle.to_wire_bytes());
    if let Some(claim) = claim {
        out.extend_from_slice(&claim.addr);
        out.extend_from_slice(&claim.signature);
    }
    if let Some(ticket) = ticket {
        out.extend_from_slice(ticket);
    }
    out
}

/// R1.1: parse M1 and its flags.
pub fn parse_m1(bytes: &[u8]) -> Result<ParsedM1, CodecError> {
    const WHAT: &str = "M1";
    if bytes.len() < M1_LEN {
        return Err(CodecError::BadLength {
            what: WHAT,
            got: bytes.len(),
            expected: M1_LEN,
        });
    }
    let version = read_header(bytes, WHAT, MSG_UPG_INIT)?;
    if version != LINK_PQ_NEGOTIATION_VER {
        return Err(CodecError::UnexpectedVersion {
            what: WHAT,
            got: version,
        });
    }
    let flags = bytes[M1_FLAGS_AT];
    check_critical(flags, M1_KNOWN_CRITICAL, WHAT)?;
    let with_claim = flags & M1_FLAG_PEER_CLAIM != 0;
    let with_ticket = flags & M1_FLAG_LANE_TICKET != 0;
    if with_claim && with_ticket {
        return Err(CodecError::Malformed {
            what: "M1 with both a claim and a ticket",
        });
    }
    let expected = if with_ticket {
        M1_WITH_TICKET_LEN
    } else {
        m1_len(with_claim)
    };
    exact_len(bytes, WHAT, expected)?;
    let bundle = InitiatorBundle::from_wire_bytes(&bytes[M1_BUNDLE_AT..M1_LEN]).map_err(|_| {
        CodecError::Malformed {
            what: "M1 initiator bundle",
        }
    })?;
    let claim = with_claim.then(|| {
        let mut addr = [0u8; ADDRESS_LEN];
        addr.copy_from_slice(&bytes[M1_LEN..M1_LEN + ADDRESS_LEN]);
        let mut signature = [0u8; ED25519_SIG_LEN];
        signature.copy_from_slice(&bytes[M1_LEN + ADDRESS_LEN..]);
        PeerClaim { addr, signature }
    });
    let ticket = with_ticket.then(|| {
        let mut ticket = [0u8; LANE_TICKET_LEN];
        ticket.copy_from_slice(&bytes[M1_LEN..]);
        ticket
    });
    Ok(ParsedM1 {
        raw: bytes.to_vec(),
        flags,
        supported: VersionSet::from_bits(bytes[M1_VERSIONS_AT]),
        bundle,
        claim,
        ticket,
    })
}

/// R1.2: the claim is checked only against `proved` — the identity R holds
/// for `claim.addr`, read where §6.4 item 6 writes it. The lookup is the
/// caller's; an identity from a visiting card is not proved (§6.4 item 1).
/// The address is recomputed here as well: an identity that is not PQ-bound,
/// or whose `lxmf.propagation` address is not `claim.addr`, proves nothing
/// about it ⇒ [`ClaimVerdict::Unverifiable`].
pub fn verify_peer_claim(
    tb: &Tb,
    claim: &PeerClaim,
    proved: Option<&PublicIdentity>,
) -> ClaimVerdict {
    let Some(identity) = proved.filter(|id| propagation_address(id) == Some(claim.addr)) else {
        return ClaimVerdict::Unverifiable;
    };
    let msg = signed_message(LABEL_PEER_CLAIM, &sha256(&[tb.as_bytes()]));
    if !identity.verify(&msg, &claim.signature) {
        return ClaimVerdict::Bad;
    }
    ClaimVerdict::Verified
}

/// The `lxmf.propagation` address of a PQ-bound identity, as
/// `min_node::propagation::peer::propagation_dest_of` computes it; `None` for a
/// core-only identity, whose hash is not an address.
fn propagation_address(identity: &PublicIdentity) -> Option<[u8; ADDRESS_LEN]> {
    if !identity.is_pq_bound() {
        return None;
    }
    Destination::single_input(identity, PROPAGATION_APP_NAME, &[PROPAGATION_ASPECT])
        .ok()
        .map(|dest| dest.hash)
}

// ───────────────────────────────────── M2 ─────────────────────────────────────

struct ParsedM2 {
    version: u8,
    response: ResponderResponse,
    part_a: Option<PqBundlePartA>,
    unsigned_len: usize,
    sig: HybridSig,
}

fn encode_m2_unsigned(
    version: u8,
    response: &ResponderResponse,
    flags: u8,
    part_a: Option<&PqBundlePartA>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(M2_V1_WITH_PART_A_LEN);
    out.extend_from_slice(&encode_header(version, MSG_UPG_RESP));
    out.extend_from_slice(&response.to_wire_bytes());
    out.push(flags);
    if let Some(part_a) = part_a {
        out.extend_from_slice(&part_a.to_bytes());
    }
    out
}

/// I1.2–I1.3: the version is one I offered, the message is parsed by it, and
/// the flags answer the request.
fn parse_m2(
    bytes: &[u8],
    supported: VersionSet,
    want_part_a: bool,
) -> Result<ParsedM2, CodecError> {
    const WHAT: &str = "M2";
    let version = read_header(bytes, WHAT, MSG_UPG_RESP)?;
    if !supported.contains(version) {
        return Err(CodecError::UnexpectedVersion {
            what: WHAT,
            got: version,
        });
    }
    match version {
        LINK_PQ_UPGRADE_V1 => parse_m2_v1(bytes, want_part_a),
        got => Err(CodecError::UnexpectedVersion { what: WHAT, got }),
    }
}

fn parse_m2_v1(bytes: &[u8], want_part_a: bool) -> Result<ParsedM2, CodecError> {
    const WHAT: &str = "M2";
    let expected = if want_part_a {
        M2_V1_WITH_PART_A_LEN
    } else {
        M2_V1_LEN
    };
    exact_len(bytes, WHAT, expected)?;
    let flags = bytes[M2_FLAGS_AT];
    check_critical(flags, M2_V1_KNOWN_CRITICAL, WHAT)?;
    let expected_part_a_bit = if want_part_a {
        M2_FLAG_PART_A_ATTACHED
    } else {
        0
    };
    if flags & M2_FLAG_PART_A_ATTACHED != expected_part_a_bit {
        return Err(CodecError::FlagsMismatch {
            got: flags,
            expected: expected_part_a_bit,
        });
    }
    let response = ResponderResponse::from_wire_bytes(&bytes[M2_RESPONSE_AT..M2_FLAGS_AT])
        .map_err(|_| CodecError::Malformed {
            what: "M2 responder response",
        })?;
    let unsigned_len = bytes.len() - HYBRID_SIG_LEN;
    let part_a = if want_part_a {
        Some(
            PqBundlePartA::from_bytes(&bytes[M2_PART_A_AT..unsigned_len])
                .map_err(|_| CodecError::Malformed { what: "M2 part A" })?,
        )
    } else {
        None
    };
    Ok(ParsedM2 {
        version: LINK_PQ_UPGRADE_V1,
        response,
        part_a,
        unsigned_len,
        sig: HybridSig::from_slice(&bytes[unsigned_len..]),
    })
}

// ───────────────────────────────────── M3 ─────────────────────────────────────

struct OpenedM3 {
    flags3: u8,
    core: [u8; CORE_PUBLIC_LEN],
    part_a_bytes: Vec<u8>,
    sig: HybridSig,
}

fn m3_aad(link_id: &[u8; LINK_ID_LEN], header: &[u8; HEADER_LEN]) -> [u8; M3_AAD_LEN] {
    let mut aad = [0u8; M3_AAD_LEN];
    aad[..LINK_ID_LEN].copy_from_slice(link_id);
    aad[LINK_ID_LEN] = LINK_DIR_INITIATOR;
    aad[LINK_ID_LEN + 1..].copy_from_slice(header);
    aad
}

fn encode_m3_plaintext(
    flags3: u8,
    core_i: &[u8; CORE_PUBLIC_LEN],
    part_a_i: &[u8],
    sig_i: &HybridSig,
) -> Zeroizing<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(M3_V1_PLAINTEXT_LEN));
    plain.push(flags3);
    plain.extend_from_slice(core_i);
    plain.extend_from_slice(part_a_i);
    sig_i.write_to(&mut plain);
    plain
}

fn seal_m3(
    link_id: &[u8; LINK_ID_LEN],
    version: u8,
    k_hs: &[u8; K_HS_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let header = encode_header(version, MSG_UPG_FIN);
    let sealed = aead::seal(
        CryptoSuite::XChaChaPqHybrid,
        k_hs,
        &m3_aad(link_id, &header),
        plaintext,
    );
    let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    out
}

/// R2.1: header with the selected version, exact length, AEAD under `k_hs`,
/// critical bits of `flags3`. The length is checked before the AEAD so that a
/// message of the wrong size is a codec error (U10), not an `aead` one.
fn open_m3(
    bytes: &[u8],
    link_id: &[u8; LINK_ID_LEN],
    version: u8,
    k_hs: &[u8; K_HS_LEN],
) -> Result<OpenedM3, UpgradeError> {
    const WHAT: &str = "M3";
    let got = read_header(bytes, WHAT, MSG_UPG_FIN)?;
    if got != version {
        return Err(CodecError::UnexpectedVersion { what: WHAT, got }.into());
    }
    let expected = m3_len(version).ok_or(CodecError::UnexpectedVersion { what: WHAT, got })?;
    exact_len(bytes, WHAT, expected)?;
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&bytes[..HEADER_LEN]);
    let plain = Zeroizing::new(
        aead::open(k_hs, &m3_aad(link_id, &header), &bytes[HEADER_LEN..])
            .map_err(|_| UpgradeError::Aead)?,
    );
    exact_len(&plain, "M3 plaintext", M3_V1_PLAINTEXT_LEN)?;
    let flags3 = plain[M3_FLAGS_AT];
    check_critical(flags3, M3_V1_KNOWN_CRITICAL, WHAT)?;
    let mut core = [0u8; CORE_PUBLIC_LEN];
    core.copy_from_slice(&plain[M3_CORE_AT..M3_PART_A_AT]);
    Ok(OpenedM3 {
        flags3,
        core,
        part_a_bytes: plain[M3_PART_A_AT..M3_SIG_AT].to_vec(),
        sig: HybridSig::from_slice(&plain[M3_SIG_AT..]),
    })
}

// ───────────────────────────────── outcomes ───────────────────────────────────

/// The peer an upgrade proved: an address recomputed from a PQ-bound identity
/// (§3.6 I4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// `dest_R` at I; `addr_I` at R.
    pub address: [u8; ADDRESS_LEN],
    /// The hybrid identity behind the address.
    pub identity: PublicIdentity,
}

/// A finished upgrade: the new Link base and the proved peer.
pub struct UpgradeOutcome {
    /// `base'`, 64 bytes; replaces the Link key (§5.3).
    pub base: Zeroizing<[u8; LINK_SESSION_BASE_LEN]>,
    /// The peer, proved by Ed25519 and ML-DSA-65 over the transcript.
    pub peer: VerifiedPeer,
}

impl std::fmt::Debug for UpgradeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeOutcome")
            .field("peer", &self.peer.address)
            .finish_non_exhaustive()
    }
}

// ───────────────────────────────── initiator ──────────────────────────────────

/// What I knows about R's key before the upgrade (§4.1).
#[derive(Clone, Debug)]
pub enum ResponderKey {
    /// A PQ-bound identity. Its address is recomputed with `name_hash` of the
    /// target destination, never trusted from the table.
    Bound {
        /// R's PQ-bound public identity, which σ_R is checked against.
        identity: PublicIdentity,
        /// Name hash of the target destination, used to recompute `dest_R`.
        name_hash: [u8; NAME_HASH_LEN],
    },
    /// Core keys only: M1 asks for R's part A, M2 must carry it.
    NeedsBundle {
        /// R's core keys (X25519 + Ed25519, no ML-DSA), which part A is
        /// verified against.
        core: PublicIdentity,
    },
}

impl ResponderKey {
    fn wants_part_a(&self) -> bool {
        matches!(self, Self::NeedsBundle { .. })
    }
}

/// I after M1 is built, waiting for M2.
pub struct InitiatorAwaitResp {
    tb: Tb,
    eph: InitiatorEphemeral,
    m1: Vec<u8>,
    ctx: [u8; LINK_UPGRADE_CONTEXT_LEN],
    supported: VersionSet,
    responder: ResponderKey,
    /// The destination I acts for: its `name_hash` goes into I's part A, its
    /// address binds `me` at M2 to the identity of M1.
    my_name_hash: [u8; NAME_HASH_LEN],
    my_address: [u8; ADDRESS_LEN],
}

impl InitiatorAwaitResp {
    /// M1, to be sent as a Resource without compression after the ACK.
    pub fn m1(&self) -> &[u8] {
        &self.m1
    }

    /// `m1_len` of ANNOUNCE.
    pub fn m1_len(&self) -> u16 {
        u16::try_from(self.m1.len()).expect("M1 is at most M1_WITH_CLAIM_LEN, the longest")
    }

    /// Lengths an M2 advertisement may have: the union over the versions I
    /// offered that the codec knows, with I's part-A flag (§3.2 item 3).
    pub fn expected_m2_lens(&self) -> Vec<usize> {
        let want_part_a = self.responder.wants_part_a();
        self.supported
            .iter()
            .filter_map(|v| m2_len(v, want_part_a))
            .collect()
    }
}

impl std::fmt::Debug for InitiatorAwaitResp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorAwaitResp")
            .field("tb", &self.tb)
            .field("supported", &self.supported)
            .finish_non_exhaustive()
    }
}

/// I after M3 is built, waiting for M4.
pub struct InitiatorAwaitDone {
    version: u8,
    base: Zeroizing<[u8; LINK_SESSION_BASE_LEN]>,
    peer: VerifiedPeer,
}

impl InitiatorAwaitDone {
    /// The version R selected; M4 must carry it.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// `base'`, to open M4 with before switching (§3.5 I2).
    pub fn pending_base(&self) -> &[u8; LINK_SESSION_BASE_LEN] {
        &self.base
    }

    /// R as M2 proved it: I1.7 saves a part A from M2 as a binding before M4.
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }
}

impl std::fmt::Debug for InitiatorAwaitDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorAwaitDone")
            .field("version", &self.version)
            .field("peer", &self.peer.address)
            .finish_non_exhaustive()
    }
}

/// I0/I1: build M1, after the checks that need nothing from R.
///
/// - `supported` is I's `supported_versions` (its config); M1 offers only the
///   versions this codec can parse, symmetric to R1.3. None ⇒
///   `NoCommonVersion`, nothing is sent.
/// - A [`ResponderKey::Bound`] key must recompute to `dest_R` of `tb` (I1.4,
///   checked before M1 rather than at M2) ⇒ `ResponderAddrMismatch`.
/// - `my_dest` is the destination I acts for on this leg (§3.3); its
///   `name_hash` goes into I's part A. It must be `me`'s ⇒
///   `WrongLocalDestination`. On the peer leg (`claim`) it must be `me`'s
///   `lxmf.propagation` — the only address R can verify a claim to — and the
///   claim is to that recomputed address, so the claim and M3 cannot
///   disagree (R2.3).
pub fn initiator_start(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    claim: bool,
) -> Result<InitiatorAwaitResp, UpgradeError> {
    start_m1(tb, supported, responder, me, my_dest, claim, None)
}

/// [`initiator_start`] without a claim, showing the lane ticket a past
/// upgrade with this responder left (§17.2).
pub fn initiator_start_with_ticket(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    ticket: [u8; LANE_TICKET_LEN],
) -> Result<InitiatorAwaitResp, UpgradeError> {
    start_m1(tb, supported, responder, me, my_dest, false, Some(ticket))
}

fn start_m1(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    claim: bool,
    ticket: Option<[u8; LANE_TICKET_LEN]>,
) -> Result<InitiatorAwaitResp, UpgradeError> {
    let supported = supported.intersect(LINK_PQ_KNOWN_VERSIONS);
    if supported == VersionSet::EMPTY {
        return Err(UpgradeError::NoCommonVersion);
    }
    if let ResponderKey::Bound {
        identity,
        name_hash,
    } = &responder
    {
        let recomputed = compute_destination_hash_from_name_hash(name_hash, &identity.hash());
        if !identity.is_pq_bound() || recomputed != tb.dest_r() {
            return Err(UpgradeError::ResponderAddrMismatch);
        }
    }
    let my_address = compute_destination_hash_from_name_hash(&my_dest.name_hash, &me.hash());
    let claimable = !claim || propagation_address(&me.public()) == Some(my_address);
    if my_address != my_dest.hash || !claimable {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let (eph, bundle) = pqxdh::initiator_start();
    let claim = claim.then(|| PeerClaim {
        addr: my_address,
        signature: sign_peer_claim(me, &tb),
    });
    let mut flags = 0;
    if responder.wants_part_a() {
        flags |= M1_FLAG_WANT_RESPONDER_PART_A;
    }
    if claim.is_some() {
        flags |= M1_FLAG_PEER_CLAIM;
    }
    if ticket.is_some() {
        flags |= M1_FLAG_LANE_TICKET;
    }
    let m1 = encode_m1(flags, supported, &bundle, claim.as_ref(), ticket.as_ref());
    let ctx = upgrade_context(&tb, &m1);
    Ok(InitiatorAwaitResp {
        tb,
        eph,
        m1,
        ctx,
        supported,
        responder,
        my_name_hash: my_dest.name_hash,
        my_address,
    })
}

/// I1: check M2 and build M3. `me` must be the identity [`initiator_start`]
/// was given ⇒ otherwise `WrongLocalDestination`, before any work; I's part A
/// carries the `name_hash` of its `my_dest`.
pub fn initiator_on_m2(
    state: InitiatorAwaitResp,
    m2: &[u8],
    me: &PrivateIdentity,
    base_classic: &[u8; LINK_SESSION_BASE_LEN],
) -> Result<(InitiatorAwaitDone, Vec<u8>), UpgradeError> {
    let InitiatorAwaitResp {
        tb,
        eph,
        ctx,
        supported,
        responder,
        my_name_hash,
        my_address,
        ..
    } = state;
    if compute_destination_hash_from_name_hash(&my_name_hash, &me.hash()) != my_address {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let parsed = parse_m2(m2, supported, responder.wants_part_a())?;

    // I1.4: the identity σ_R is checked against recomputes to dest_R. A Bound
    // key was recomputed by `initiator_start`.
    let dest_r = tb.dest_r();
    let responder_identity = match &responder {
        ResponderKey::Bound { identity, .. } => identity.clone(),
        ResponderKey::NeedsBundle { core } => parsed
            .part_a
            .as_ref()
            .ok_or(CodecError::Malformed { what: "M2 part A" })?
            .verify(&dest_r, core)
            .map_err(|_| UpgradeError::ResponderAddrMismatch)?,
    };

    // I1.5: both halves of σ_R.
    let th2 = th2_of(&ctx, &m2[..parsed.unsigned_len]);
    if !verify_hybrid(&responder_identity, LABEL_RESPONDER, &th2, &parsed.sig) {
        return Err(UpgradeError::BadResponderSig);
    }

    // I1.6: hybrid secret, M3, and the keys it leads to.
    let hyb = pqxdh::initiator_finish(eph, &parsed.response, &ctx).map_err(from_pqxdh)?;
    let k_hs = derive_k_hs(&hyb, &th2);
    let core_i = me.public_bytes();
    let part_a_i = PqBundlePartA {
        mldsa_public: me.mldsa_public_bytes(),
        name_hash: my_name_hash,
    }
    .to_bytes();
    let flags3 = 0;
    let th3 = th3_of(&th2, &parsed.sig, flags3, &core_i, &part_a_i);
    let sig_i = sign_initiator(me, &th3);
    let plaintext = encode_m3_plaintext(flags3, &core_i, &part_a_i, &sig_i);
    let m3 = seal_m3(&tb.link_id(), parsed.version, &k_hs, &plaintext);
    let th4 = th4_of(&th3, &sig_i);
    let base = derive_link_base(&hyb, base_classic, &th4);

    Ok((
        InitiatorAwaitDone {
            version: parsed.version,
            base,
            peer: VerifiedPeer {
                address: dest_r,
                identity: responder_identity,
            },
        },
        m3,
    ))
}

/// What a `0x13` packet opened under `base'` was to I in `AwaitDone`.
#[derive(Debug)]
pub enum DoneStep {
    /// M4 of the selected version: the Link switches to `base'`.
    Upgraded(UpgradeOutcome),
    /// Not an M4 — wrong length, magic or type. Context is outside the AAD, so
    /// a packet whose context was rewritten to `0x13` on the path lands here:
    /// dropped, not fatal (§3.2 item 5). The state is handed back.
    NotM4(InitiatorAwaitDone),
}

/// I2: a `0x13` packet, already opened under
/// [`InitiatorAwaitDone::pending_base`]. An M4 carrying the version of M2
/// finishes the upgrade; an M4 of another version is `Failed`; anything else
/// is [`DoneStep::NotM4`].
pub fn initiator_on_m4(
    state: InitiatorAwaitDone,
    m4_plain: &[u8],
) -> Result<DoneStep, UpgradeError> {
    match parse_m4(m4_plain, state.version) {
        Ok(()) => Ok(DoneStep::Upgraded(UpgradeOutcome {
            base: state.base,
            peer: state.peer,
        })),
        Err(err @ CodecError::UnexpectedVersion { .. }) => Err(err.into()),
        Err(_) => Ok(DoneStep::NotM4(state)),
    }
}

// ───────────────────────────────── responder ──────────────────────────────────

/// R after M2 is built, waiting for M3.
pub struct ResponderAwaitFin {
    link_id: [u8; LINK_ID_LEN],
    version: u8,
    th2: [u8; DIGEST_LEN],
    sig_r: HybridSig,
    hyb: Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>,
    k_hs: Zeroizing<[u8; K_HS_LEN]>,
    claim_addr: Option<[u8; ADDRESS_LEN]>,
}

impl ResponderAwaitFin {
    /// The selected version; M3 and M4 carry it.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The only length an M3 advertisement may have (§3.2 item 3).
    pub fn expected_m3_len(&self) -> usize {
        m3_len(self.version).expect("the selected version is a known one")
    }

    /// The address M1 claimed, if it made a claim; M3 must prove it (R2.3).
    pub fn claim_addr(&self) -> Option<[u8; ADDRESS_LEN]> {
        self.claim_addr
    }
}

impl std::fmt::Debug for ResponderAwaitFin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderAwaitFin")
            .field("version", &self.version)
            .field("claim_addr", &self.claim_addr)
            .finish_non_exhaustive()
    }
}

/// R1.3–R1.5, after the claim and the budget: select the version, run PQXDH,
/// attach part A if asked, sign TH2 with both keys. `my_dest` is the
/// destination the LR named: `me`'s, with the address `dest_R` of `tb` ⇒
/// otherwise `WrongLocalDestination`, before any work.
pub fn responder_respond(
    tb: &Tb,
    m1: &ParsedM1,
    accepted: VersionSet,
    me: &PrivateIdentity,
    my_dest: &Destination,
) -> Result<(ResponderAwaitFin, Vec<u8>), UpgradeError> {
    if compute_destination_hash_from_name_hash(&my_dest.name_hash, &me.hash()) != tb.dest_r() {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let version = select_version(m1.supported, accepted)?;
    let ctx = upgrade_context(tb, &m1.raw);
    let (hyb, response) = pqxdh::responder_complete(&m1.bundle, &ctx).map_err(from_pqxdh)?;
    let part_a = m1.wants_part_a().then(|| PqBundlePartA::build(me, my_dest));
    let flags = if part_a.is_some() {
        M2_FLAG_PART_A_ATTACHED
    } else {
        0
    };
    let mut m2 = encode_m2_unsigned(version, &response, flags, part_a.as_ref());
    let th2 = th2_of(&ctx, &m2);
    let sig_r = sign_responder(me, &th2);
    sig_r.write_to(&mut m2);
    let k_hs = derive_k_hs(&hyb, &th2);
    Ok((
        ResponderAwaitFin {
            link_id: tb.link_id(),
            version,
            th2,
            sig_r,
            hyb,
            k_hs,
            claim_addr: m1.claim.as_ref().map(|c| c.addr),
        },
        m2,
    ))
}

/// R2: open and check M3, derive `base'`, build M4. The caller switches the
/// Link key after the PRF of M3 and before sending M4 (§5.3 item 3).
pub fn responder_on_m3(
    state: ResponderAwaitFin,
    m3: &[u8],
    base_classic: &[u8; LINK_SESSION_BASE_LEN],
) -> Result<(UpgradeOutcome, Vec<u8>), UpgradeError> {
    let opened = open_m3(m3, &state.link_id, state.version, &state.k_hs)?;

    // R2.2: the initiator's address from its own keys and name.
    let part_a = PqBundlePartA::from_bytes(&opened.part_a_bytes)
        .map_err(|_| CodecError::Malformed { what: "M3 part A" })?;
    let identity = PublicIdentity::from_core_and_mldsa(&opened.core, &part_a.mldsa_public)
        .map_err(|_| CodecError::Malformed {
            what: "M3 identity",
        })?;
    let addr_i = compute_destination_hash_from_name_hash(&part_a.name_hash, &identity.hash());

    // R2.3: a claim binds the address.
    if state.claim_addr.is_some_and(|claimed| claimed != addr_i) {
        return Err(UpgradeError::ClaimMismatch);
    }

    // R2.4: both halves of σ_I over TH3.
    let th3 = th3_of(
        &state.th2,
        &state.sig_r,
        opened.flags3,
        &opened.core,
        &opened.part_a_bytes,
    );
    if !verify_hybrid(&identity, LABEL_INITIATOR, &th3, &opened.sig) {
        return Err(UpgradeError::BadInitiatorSig);
    }

    // R2.5: TH4, base', M4.
    let th4 = th4_of(&th3, &opened.sig);
    let base = derive_link_base(&state.hyb, base_classic, &th4);
    Ok((
        UpgradeOutcome {
            base,
            peer: VerifiedPeer {
                address: addr_i,
                identity,
            },
        },
        encode_m4(state.version),
    ))
}

// ─────────────────────────────────── ADV gate ─────────────────────────────────

/// The fields of a Resource advertisement the gate reads (§3.2 item 3). The
/// node fills it from `min_packet::resource::ResourceAdvertisement` as is:
/// the raw flag byte, not its decomposition, so that bits no decomposition
/// names are seen too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvShape {
    /// Transfer size: length of the encrypted stream.
    pub t: u64,
    /// Uncompressed data size.
    pub d: u64,
    /// Number of parts.
    pub n: u64,
    /// Segment index, 1-based.
    pub i: u64,
    /// Total segments.
    pub l: u64,
    /// The flag byte `f`.
    pub f: u8,
    /// Whether `q` (the request id) is present.
    pub has_request_id: bool,
}

/// An advertisement that is not an upgrade message: dropped, counted in
/// `link_pq_quarantine_drops`, the upgrade waits for its deadline (§3.2 item 3).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdvReject {
    /// The flag byte is not exactly [`RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY`].
    #[error("upgrade ADV: flags {f:#04x}, expected exactly `encrypted`")]
    Flags {
        /// The advertised flag byte.
        f: u8,
    },
    /// The advertisement carries a request id.
    #[error("upgrade ADV: carries a request id")]
    RequestId,
    /// The Resource is not a single segment (`i` and `l` not both 1).
    #[error("upgrade ADV: segment {i} of {l}")]
    Segmented {
        /// Advertised segment index.
        i: u64,
        /// Advertised total segments.
        l: u64,
    },
    /// The data size `d` matches none of the expected payload lengths.
    #[error("upgrade ADV: d = {got} is none of the expected lengths")]
    DataLen {
        /// Advertised data size, in bytes.
        got: u64,
    },
    /// The transfer size `t` is not the stream length of the matched payload.
    #[error("upgrade ADV: t = {got}, expected {expected}")]
    StreamLen {
        /// Advertised transfer size, in bytes.
        got: u64,
        /// [`upgrade_stream_len`] of the matched payload length.
        expected: u64,
    },
    /// The part count `n` is not the part count of the matched stream.
    #[error("upgrade ADV: n = {got}, expected {expected}")]
    Parts {
        /// Advertised number of parts.
        got: u64,
        /// [`upgrade_parts`] of the matched stream length.
        expected: u64,
    },
    /// The assembled payload is not the length the gate admitted
    /// ([`check_assembled_len`]).
    #[error("upgrade Resource assembled to {got} bytes, expected {expected}")]
    AssembledLen {
        /// Assembled payload length, in bytes.
        got: usize,
        /// Length [`adv_gate`] matched, in bytes.
        expected: usize,
    },
}

/// `t` of an uncompressed, encrypted single-segment Resource of `payload_len`:
/// `L + 4`, since the stream cipher adds no bytes (§7.1).
pub fn upgrade_stream_len(payload_len: usize) -> usize {
    payload_len + RESOURCE_RANDOM_PREFIX_LEN
}

/// `n` of a stream of `stream_len` bytes: `⌈t / SDU⌉`.
pub fn upgrade_parts(stream_len: usize) -> usize {
    stream_len.div_ceil(RESOURCE_SDU)
}

/// The ADV gate: accept only an advertisement of exactly one of
/// `expected_lens`, with the flag byte exactly
/// [`RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY`], no request id, one segment, and `t`
/// and `n` of that length. Returns the length it matched; the assembled
/// payload must then be exactly that long ([`check_assembled_len`]). "First
/// ADV in this state" is the node's.
pub fn adv_gate(adv: &AdvShape, expected_lens: &[usize]) -> Result<usize, AdvReject> {
    if adv.f != RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY {
        return Err(AdvReject::Flags { f: adv.f });
    }
    if adv.has_request_id {
        return Err(AdvReject::RequestId);
    }
    if adv.i != 1 || adv.l != 1 {
        return Err(AdvReject::Segmented { i: adv.i, l: adv.l });
    }
    let len = expected_lens
        .iter()
        .copied()
        .find(|len| u64::try_from(*len).is_ok_and(|len| len == adv.d))
        .ok_or(AdvReject::DataLen { got: adv.d })?;
    let stream_len = upgrade_stream_len(len) as u64;
    if adv.t != stream_len {
        return Err(AdvReject::StreamLen {
            got: adv.t,
            expected: stream_len,
        });
    }
    let parts = upgrade_parts(upgrade_stream_len(len)) as u64;
    if adv.n != parts {
        return Err(AdvReject::Parts {
            got: adv.n,
            expected: parts,
        });
    }
    Ok(len)
}

/// The assembled payload of an admitted advertisement is exactly `expected`.
pub fn check_assembled_len(assembled: usize, expected: usize) -> Result<(), AdvReject> {
    if assembled != expected {
        return Err(AdvReject::AssembledLen {
            got: assembled,
            expected,
        });
    }
    Ok(())
}

// U1–U14, U16–U18 and the sans-io arms of U19 (the design's test plan).
// U15 scans the workspace: `tests/link_upgrade_signature_domains.rs`.
// U19 on real advertisements: `min-node/tests/link_upgrade_adv_gate.rs`.
#[cfg(test)]
mod tests;
