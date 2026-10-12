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
// Mirrors of `min_node::prop_peer::{LXMF_APP_NAME, PROPAGATION_ASPECT}`: the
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
/// `min_node::prop_peer::propagation_dest_of` computes it; `None` for a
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
mod tests {
    use super::*;
    use hkdf::Hkdf;
    use min_crypto::link::seal_link;

    const LXMF: &str = "lxmf";
    const DELIVERY: &str = "delivery";
    const PROPAGATION: &str = "propagation";
    const LINK_ID: [u8; LINK_ID_LEN] = [0x11; LINK_ID_LEN];
    const OTHER_LINK_ID: [u8; LINK_ID_LEN] = [0x12; LINK_ID_LEN];
    const LR_X25519: [u8; X25519_PUB_LEN] = [0x21; X25519_PUB_LEN];
    const LR_ED25519: [u8; ED25519_PUB_LEN] = [0x22; ED25519_PUB_LEN];
    const LP_X25519: [u8; X25519_PUB_LEN] = [0x23; X25519_PUB_LEN];
    const BASE_CLASSIC: [u8; LINK_SESSION_BASE_LEN] = [0x5A; LINK_SESSION_BASE_LEN];
    const V2: u8 = LINK_PQ_UPGRADE_V1 + 1;
    /// An ignorable flag bit (4–7): skipped by the codec, bound by the transcript.
    const IGNORABLE_BIT: u8 = 1 << 4;
    /// A critical flag bit no version defines.
    const UNKNOWN_CRITICAL_BIT: u8 = 1 << 2;
    /// u = 0, a low-order Curve25519 point: X25519 with it is all zeroes.
    const LOW_ORDER_X25519: [u8; X25519_PUB_LEN] = [0; X25519_PUB_LEN];

    struct Party {
        id: PrivateIdentity,
        delivery: Destination,
        propagation: Destination,
    }

    fn party(seed: u8) -> Party {
        let id = PrivateIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]);
        let public = id.public();
        Party {
            delivery: Destination::single_input(&public, LXMF, &[DELIVERY]).expect("valid name"),
            propagation: Destination::single_input(&public, LXMF, &[PROPAGATION])
                .expect("valid name"),
            id,
        }
    }

    /// R serves its propagation destination; I is a client (delivery) or, with a
    /// claim, a peer (propagation).
    struct Scene {
        r: Party,
        i: Party,
        tb: Tb,
    }

    fn scene() -> Scene {
        let r = party(0x31);
        let i = party(0x41);
        let tb = Tb::new(
            &LINK_ID,
            &r.propagation.hash,
            &LR_X25519,
            &LR_ED25519,
            &LP_X25519,
        );
        Scene { r, i, tb }
    }

    #[derive(Clone, Copy, Debug)]
    enum Key {
        Bound,
        NeedsBundle,
    }

    impl Scene {
        fn responder_key(&self, key: Key) -> ResponderKey {
            match key {
                Key::Bound => ResponderKey::Bound {
                    identity: self.r.id.public(),
                    name_hash: self.r.propagation.name_hash,
                },
                Key::NeedsBundle => ResponderKey::NeedsBundle {
                    core: PublicIdentity::from_bytes(&self.r.id.public_bytes()).expect("core"),
                },
            }
        }

        fn i_dest(&self, claim: bool) -> &Destination {
            if claim {
                &self.i.propagation
            } else {
                &self.i.delivery
            }
        }

        fn start_with(
            &self,
            supported: VersionSet,
            key: Key,
            claim: bool,
        ) -> Result<InitiatorAwaitResp, UpgradeError> {
            initiator_start(
                self.tb.clone(),
                supported,
                self.responder_key(key),
                &self.i.id,
                self.i_dest(claim),
                claim,
            )
        }

        fn start(&self, key: Key, claim: bool) -> InitiatorAwaitResp {
            self.start_with(LINK_PQ_KNOWN_VERSIONS, key, claim)
                .expect("an honest start")
        }

        /// I whose M1 offers `offered` as is. `initiator_start` offers only
        /// known versions; the arms that need an unknown one offered (another
        /// implementation's I) set the byte here and rebind the transcript.
        fn start_offering(&self, offered: VersionSet) -> InitiatorAwaitResp {
            let mut st = self.start(Key::Bound, false);
            st.m1[M1_VERSIONS_AT] = offered.bits();
            st.supported = offered;
            st.ctx = upgrade_context(&st.tb, &st.m1);
            st
        }

        fn respond_on(&self, tb: &Tb, m1: &ParsedM1) -> (ResponderAwaitFin, Vec<u8>) {
            responder_respond(
                tb,
                m1,
                LINK_PQ_KNOWN_VERSIONS,
                &self.r.id,
                &self.r.propagation,
            )
            .expect("an honest M1 is answered")
        }

        fn on_m2(
            &self,
            st: InitiatorAwaitResp,
            m2: &[u8],
        ) -> Result<(InitiatorAwaitDone, Vec<u8>), UpgradeError> {
            initiator_on_m2(st, m2, &self.i.id, &BASE_CLASSIC)
        }

        fn core_i(&self) -> [u8; CORE_PUBLIC_LEN] {
            self.i.id.public_bytes()
        }

        fn part_a_i(&self) -> Vec<u8> {
            PqBundlePartA::build(&self.i.id, &self.i.delivery).to_bytes()
        }
    }

    struct UpToM2 {
        st: InitiatorAwaitResp,
        m1: ParsedM1,
        r_fin: ResponderAwaitFin,
        m2: Vec<u8>,
    }

    fn up_to_m2(s: &Scene, key: Key, claim: bool) -> UpToM2 {
        let st = s.start(key, claim);
        let m1 = parse_m1(st.m1()).expect("an honest M1 parses");
        let (r_fin, m2) = s.respond_on(&s.tb, &m1);
        UpToM2 { st, m1, r_fin, m2 }
    }

    struct UpToM3 {
        m1: Vec<u8>,
        m2: Vec<u8>,
        m3: Vec<u8>,
        i_done: InitiatorAwaitDone,
        r_fin: ResponderAwaitFin,
    }

    fn up_to_m3(s: &Scene, key: Key, claim: bool) -> UpToM3 {
        let up = up_to_m2(s, key, claim);
        let m1 = up.m1.raw.clone();
        let (i_done, m3) = s.on_m2(up.st, &up.m2).expect("an honest M2 passes");
        UpToM3 {
            m1,
            m2: up.m2,
            m3,
            i_done,
            r_fin: up.r_fin,
        }
    }

    fn finish(run: UpToM3) -> (UpgradeOutcome, UpgradeOutcome) {
        let (r_out, m4) =
            responder_on_m3(run.r_fin, &run.m3, &BASE_CLASSIC).expect("an honest M3 passes");
        (on_m4(run.i_done, &m4), r_out)
    }

    fn on_m4(i_done: InitiatorAwaitDone, m4: &[u8]) -> UpgradeOutcome {
        match initiator_on_m4(i_done, m4) {
            Ok(DoneStep::Upgraded(out)) => out,
            other => panic!("an honest M4 upgrades: {other:?}"),
        }
    }

    /// R1.4–R1.5 as a malicious or broken responder would run them: any
    /// version, flags, part A, a tampered response and any signer. With honest
    /// arguments it is `responder_respond` (`forge_helpers_are_honest`).
    fn respond_forged(
        tb: &Tb,
        m1: &ParsedM1,
        version: u8,
        flags: u8,
        part_a: Option<&PqBundlePartA>,
        tamper: impl FnOnce(&mut ResponderResponse),
        sign: impl FnOnce(&[u8; DIGEST_LEN]) -> HybridSig,
    ) -> (ResponderAwaitFin, Vec<u8>) {
        let ctx = upgrade_context(tb, &m1.raw);
        let (hyb, mut response) =
            pqxdh::responder_complete(&m1.bundle, &ctx).expect("an honest bundle");
        tamper(&mut response);
        let mut m2 = encode_m2_unsigned(version, &response, flags, part_a);
        let th2 = th2_of(&ctx, &m2);
        let sig_r = sign(&th2);
        sig_r.write_to(&mut m2);
        let k_hs = derive_k_hs(&hyb, &th2);
        let fin = ResponderAwaitFin {
            link_id: tb.link_id(),
            version,
            th2,
            sig_r,
            hyb,
            k_hs,
            claim_addr: m1.claim.as_ref().map(|c| c.addr),
        };
        (fin, m2)
    }

    /// M3 as an initiator would build it for `r_fin`, with any flags, identity
    /// fields and signer.
    fn forge_m3(
        r_fin: &ResponderAwaitFin,
        flags3: u8,
        core_i: &[u8; CORE_PUBLIC_LEN],
        part_a_i: &[u8],
        sign: impl FnOnce(&[u8; DIGEST_LEN]) -> HybridSig,
    ) -> Vec<u8> {
        let th3 = th3_of(&r_fin.th2, &r_fin.sig_r, flags3, core_i, part_a_i);
        let sig_i = sign(&th3);
        seal_m3(
            &r_fin.link_id,
            r_fin.version,
            &r_fin.k_hs,
            &encode_m3_plaintext(flags3, core_i, part_a_i, &sig_i),
        )
    }

    fn hybrid_sig_by(
        ed: &PrivateIdentity,
        mldsa: &PrivateIdentity,
        label: &[u8; SIGNED_LABEL_LEN],
        digest: &[u8; DIGEST_LEN],
    ) -> HybridSig {
        let msg = signed_message(label, digest);
        HybridSig {
            ed25519: ed.sign(&msg),
            mldsa: mldsa.mldsa_sign(&msg),
        }
    }

    fn no_tamper(_: &mut ResponderResponse) {}

    fn shorter(bytes: &[u8]) -> &[u8] {
        &bytes[..bytes.len() - 1]
    }

    fn longer(bytes: &[u8]) -> Vec<u8> {
        [bytes, &[0]].concat()
    }

    fn with_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[at] = value;
        out
    }

    fn is_bad_len<T>(result: Result<T, CodecError>) -> bool {
        matches!(result, Err(CodecError::BadLength { .. }))
    }

    // ───────────────────────────── U1 ─────────────────────────────

    #[test]
    fn u01_honest_run_agrees_on_base_and_proves_both_addresses() {
        let s = scene();
        let arms = [
            (Key::Bound, false),
            (Key::NeedsBundle, false),
            (Key::Bound, true),
            (Key::NeedsBundle, true),
        ];
        for (key, claim) in arms {
            let (i_out, r_out) = finish(up_to_m3(&s, key, claim));
            assert_eq!(*i_out.base, *r_out.base, "{key:?} claim={claim}");
            assert_ne!(*i_out.base, BASE_CLASSIC, "the Link key is replaced");
            assert_eq!(i_out.peer.address, s.r.propagation.hash);
            assert_eq!(i_out.peer.identity, s.r.id.public());
            assert_eq!(r_out.peer.address, s.i_dest(claim).hash);
            assert_eq!(r_out.peer.identity, s.i.id.public());
        }
    }

    #[test]
    fn u01_message_sizes_are_the_design_sizes() {
        // §3.2 layouts and §7.2: 1606 / 1694, 4978 / 6942, 5446; 5, 5, 3.
        let s = scene();
        let client = up_to_m3(&s, Key::Bound, false);
        assert_eq!(
            (client.m1.len(), client.m2.len(), client.m3.len()),
            (1606, 4978, 5446)
        );
        let first_contact_peer = up_to_m3(&s, Key::NeedsBundle, true);
        assert_eq!(
            (
                first_contact_peer.m1.len(),
                first_contact_peer.m2.len(),
                first_contact_peer.m3.len()
            ),
            (1694, 6942, 5446)
        );
        assert_eq!(
            (
                M1_LEN,
                M1_WITH_CLAIM_LEN,
                M2_V1_LEN,
                M2_V1_WITH_PART_A_LEN,
                M3_V1_LEN
            ),
            (1606, 1694, 4978, 6942, 5446)
        );
        let announce = encode_announce(1606);
        let ack = encode_announce_ack(1606);
        let m4 = encode_m4(LINK_PQ_UPGRADE_V1);
        assert_eq!((announce.len(), ack.len(), m4.len()), (5, 5, 3));
        assert_eq!((ANNOUNCE_LEN, ANNOUNCE_ACK_LEN, M4_V1_LEN), (5, 5, 3));
        // Under `seal_link`. The 19-byte Link header takes them to 66 / 66 / 64,
        // pinned against `min-packet` in U19's file.
        for (plain, sealed) in [(&announce, 47), (&ack, 47), (&m4, 45)] {
            let wire = seal_link(&BASE_CLASSIC, &LINK_ID, LINK_DIR_INITIATOR, 0, plain);
            assert_eq!(wire.len(), sealed);
        }
    }

    #[test]
    fn forge_helpers_are_honest() {
        // Control for every forged arm below: with honest arguments the test
        // builders are the real path, so a refusal there is the tampering's.
        let s = scene();
        let up = up_to_m2(&s, Key::Bound, false);
        let (r_fin, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            None,
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        let (i_done, _) = s.on_m2(up.st, &m2).expect("forged-honest M2");
        let m3 = forge_m3(&r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
            sign_initiator(&s.i.id, th3)
        });
        let (r_out, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("forged-honest M3");
        let i_out = on_m4(i_done, &m4);
        assert_eq!(*i_out.base, *r_out.base);
    }

    // ─────────────────────────── U2–U4 ────────────────────────────

    #[test]
    fn u02_forged_mldsa_half_of_sigma_r_is_refused() {
        let s = scene();
        let up = up_to_m2(&s, Key::Bound, false);
        let mut m2 = up.m2;
        let last = m2.len() - 1;
        m2[last] ^= 0x01;
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig
        );
    }

    #[test]
    fn u03_forged_ed25519_half_of_sigma_r_is_refused() {
        let s = scene();
        let up = up_to_m2(&s, Key::Bound, false);
        let mut m2 = up.m2;
        let ed_at = m2.len() - HYBRID_SIG_LEN;
        m2[ed_at] ^= 0x01;
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig
        );
    }

    #[test]
    fn u04_quantum_attacker_with_real_ed25519_and_own_mldsa_is_refused() {
        // Shor gives the attacker R's Ed25519 key, not its ML-DSA key.
        let s = scene();
        let attacker = party(0x51);
        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            None,
            no_tamper,
            |th2| hybrid_sig_by(&s.r.id, &attacker.id, LABEL_RESPONDER, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig
        );
    }

    // ─────────────────────────── U5, U6 ───────────────────────────

    #[test]
    fn u05_part_a_of_a_foreign_identity_in_m2_is_refused() {
        let s = scene();
        let attacker = party(0x51);
        // First contact: the attacker holds R's Ed25519 and attaches its own
        // ML-DSA key under R's name, so only the address equation can tell.
        let foreign = PqBundlePartA {
            mldsa_public: attacker.id.mldsa_public_bytes(),
            name_hash: s.r.propagation.name_hash,
        };
        let up = up_to_m2(&s, Key::NeedsBundle, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            M2_FLAG_PART_A_ATTACHED,
            Some(&foreign),
            no_tamper,
            |th2| hybrid_sig_by(&s.r.id, &attacker.id, LABEL_RESPONDER, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::ResponderAddrMismatch
        );

        // Bound: `initiator_start_checks_what_needs_nothing_from_r`.
    }

    #[test]
    fn initiator_start_checks_what_needs_nothing_from_r() {
        // N4: I1.4 for a Bound key and the claimed address, before M1 is sent.
        let s = scene();
        let attacker = party(0x51);
        let start = |responder: ResponderKey, my_dest: &Destination, claim: bool| {
            initiator_start(
                s.tb.clone(),
                LINK_PQ_KNOWN_VERSIONS,
                responder,
                &s.i.id,
                my_dest,
                claim,
            )
            .err()
        };
        let bound =
            |identity: PublicIdentity, name_hash: [u8; NAME_HASH_LEN]| ResponderKey::Bound {
                identity,
                name_hash,
            };
        let core_r = PublicIdentity::from_bytes(&s.r.id.public_bytes()).expect("core");
        let mismatch = Some(UpgradeError::ResponderAddrMismatch);
        let wrong_dest = Some(UpgradeError::WrongLocalDestination);
        let name_r = s.r.propagation.name_hash;
        for (arm, key) in [
            ("foreign identity", bound(attacker.id.public(), name_r)),
            ("core-only identity", bound(core_r, name_r)),
            (
                "R's other name",
                bound(s.r.id.public(), s.r.delivery.name_hash),
            ),
        ] {
            assert_eq!(start(key, &s.i.delivery, false), mismatch, "{arm}");
        }
        let r_key = || s.responder_key(Key::Bound);
        assert_eq!(start(r_key(), &attacker.delivery, false), wrong_dest);
        assert_eq!(start(r_key(), &attacker.propagation, true), wrong_dest);
        assert_eq!(
            start(r_key(), &s.i.delivery, true),
            wrong_dest,
            "a claim is to I's own lxmf.propagation address"
        );

        // Controls: the honest starts, and the claim carries I's address.
        assert_eq!(start(r_key(), &s.i.delivery, false), None);
        assert_eq!(
            start(s.responder_key(Key::NeedsBundle), &s.i.delivery, false),
            None
        );
        let st = s.start(Key::Bound, true);
        let m1 = parse_m1(st.m1()).expect("M1");
        assert_eq!(m1.claim().map(|c| c.addr), Some(s.i.propagation.hash));

        // `me` at M2 is the identity of M1.
        let up = up_to_m2(&s, Key::Bound, false);
        assert_eq!(
            initiator_on_m2(up.st, &up.m2, &attacker.id, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::WrongLocalDestination
        );
    }

    #[test]
    fn initiator_offers_only_versions_it_can_parse() {
        // S2, symmetric to R1.3: unknown versions never reach the wire.
        let s = scene();
        let v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1);
        for offered in [v1, v1.with(V2), VersionSet::from_bits(0xFF)] {
            let st = s
                .start_with(offered, Key::Bound, false)
                .expect("v1 is known");
            assert_eq!(st.m1()[M1_VERSIONS_AT], v1.bits(), "{offered:?}");
            assert_eq!(parse_m1(st.m1()).expect("M1").supported(), v1);
            assert_eq!(st.expected_m2_lens(), vec![M2_V1_LEN]);
        }
        for offered in [VersionSet::EMPTY.with(V2), VersionSet::EMPTY] {
            assert_eq!(
                s.start_with(offered, Key::Bound, false).err(),
                Some(UpgradeError::NoCommonVersion),
                "{offered:?}"
            );
        }
    }

    #[test]
    fn u06_part_a_of_a_foreign_identity_in_m3_is_refused() {
        let s = scene();
        let foreign = party(0x51);
        let run = up_to_m3(&s, Key::Bound, false);
        let part_a = PqBundlePartA::build(&foreign.id, &foreign.delivery).to_bytes();
        let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &part_a, |th3| {
            sign_initiator(&s.i.id, th3)
        });
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::BadInitiatorSig
        );
    }

    #[test]
    fn initiator_signature_halves_are_both_required() {
        // R2.4: each half of σ_I alone is refused.
        let s = scene();
        let other = party(0x51);
        for (ed, mldsa) in [(&other.id, &s.i.id), (&s.i.id, &other.id)] {
            let run = up_to_m3(&s, Key::Bound, false);
            let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
                hybrid_sig_by(ed, mldsa, LABEL_INITIATOR, th3)
            });
            assert_eq!(
                responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
                UpgradeError::BadInitiatorSig
            );
        }
    }

    // ───────────────────────────── U7 ─────────────────────────────

    #[test]
    fn u07_signatures_do_not_cross_roles() {
        let s = scene();
        // Right key, right transcript hash, the other role's label.
        let run = up_to_m3(&s, Key::Bound, false);
        let m3 = forge_m3(&run.r_fin, 0, &s.core_i(), &s.part_a_i(), |th3| {
            hybrid_sig_by(&s.i.id, &s.i.id, LABEL_RESPONDER, th3)
        });
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::BadInitiatorSig,
            "σ made with the responder label is not a σ_I"
        );

        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            None,
            no_tamper,
            |th2| hybrid_sig_by(&s.r.id, &s.r.id, LABEL_INITIATOR, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig,
            "σ made with the initiator label is not a σ_R"
        );

        // At the verifier: one key, one digest, three labels.
        let digest = [0x42u8; DIGEST_LEN];
        let public = s.i.id.public();
        let sig = hybrid_sig_by(&s.i.id, &s.i.id, LABEL_RESPONDER, &digest);
        assert!(verify_hybrid(&public, LABEL_RESPONDER, &digest, &sig));
        assert!(!verify_hybrid(&public, LABEL_INITIATOR, &digest, &sig));
        assert!(!verify_hybrid(&public, LABEL_PEER_CLAIM, &digest, &sig));
    }

    // ───────────────────────────── U8 ─────────────────────────────

    #[test]
    fn u08_messages_spliced_from_another_run_are_refused() {
        let s = scene();
        let run_a = up_to_m3(&s, Key::Bound, false);
        let run_b = up_to_m3(&s, Key::Bound, false);
        assert_eq!(
            responder_on_m3(run_a.r_fin, &run_b.m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::Aead
        );

        let up_a = up_to_m2(&s, Key::Bound, false);
        let up_b = up_to_m2(&s, Key::Bound, false);
        assert_eq!(
            s.on_m2(up_a.st, &up_b.m2).unwrap_err(),
            UpgradeError::BadResponderSig
        );
    }

    // ───────────────────────────── U9 ─────────────────────────────

    #[test]
    fn u09_every_field_of_tb_binds_sigma_r() {
        // R's view of the classical handshake differs from I's in one field.
        let s = scene();
        let other = [0x99u8; 32];
        let dest = s.r.propagation.hash;
        let arms = [
            (
                "link_id",
                Tb::new(&OTHER_LINK_ID, &dest, &LR_X25519, &LR_ED25519, &LP_X25519),
            ),
            (
                "dest_R",
                Tb::new(
                    &LINK_ID,
                    &s.r.delivery.hash,
                    &LR_X25519,
                    &LR_ED25519,
                    &LP_X25519,
                ),
            ),
            (
                "lr.initiator_x25519",
                Tb::new(&LINK_ID, &dest, &other, &LR_ED25519, &LP_X25519),
            ),
            (
                "lr.initiator_ed25519",
                Tb::new(&LINK_ID, &dest, &LR_X25519, &other, &LP_X25519),
            ),
            (
                "lp.responder_x25519",
                Tb::new(&LINK_ID, &dest, &LR_X25519, &LR_ED25519, &other),
            ),
        ];
        for (field, r_tb) in arms {
            assert_ne!(r_tb, s.tb, "{field}: the arm changes TB");
            let st = s.start(Key::Bound, false);
            let m1 = parse_m1(st.m1()).expect("M1");
            // R serves the destination its own view of the LR names.
            let r_dest = [&s.r.propagation, &s.r.delivery]
                .into_iter()
                .find(|d| d.hash == r_tb.dest_r())
                .expect("R's destination");
            let (_, m2) = responder_respond(&r_tb, &m1, LINK_PQ_KNOWN_VERSIONS, &s.r.id, r_dest)
                .expect("R answers its own view");
            assert_eq!(
                s.on_m2(st, &m2).unwrap_err(),
                UpgradeError::BadResponderSig,
                "{field}"
            );
        }
    }

    // ───────────────────────────── U10 ────────────────────────────

    #[test]
    fn u10_every_message_one_byte_longer_or_shorter_is_a_codec_error() {
        let s = scene();
        let claim_run = up_to_m3(&s, Key::NeedsBundle, true);
        let plain_run = up_to_m3(&s, Key::Bound, false);
        for msg in [encode_announce(1606), encode_announce_ack(1606)] {
            for bytes in [shorter(&msg), &longer(&msg)] {
                assert!(is_bad_len(parse_announce(bytes)));
                assert!(is_bad_len(parse_announce_ack(bytes)));
            }
        }
        for m1 in [&claim_run.m1, &plain_run.m1] {
            assert!(is_bad_len(parse_m1(shorter(m1))));
            assert!(is_bad_len(parse_m1(&longer(m1))));
        }
        for (m2, want_part_a) in [(&claim_run.m2, true), (&plain_run.m2, false)] {
            let known = LINK_PQ_KNOWN_VERSIONS;
            assert!(is_bad_len(parse_m2(shorter(m2), known, want_part_a)));
            assert!(is_bad_len(parse_m2(&longer(m2), known, want_part_a)));
        }
        let k_hs = *claim_run.r_fin.k_hs;
        for m3 in [shorter(&claim_run.m3), &longer(&claim_run.m3)] {
            let err = open_m3(m3, &LINK_ID, LINK_PQ_UPGRADE_V1, &k_hs).err();
            assert!(
                matches!(err, Some(UpgradeError::Codec(CodecError::BadLength { .. }))),
                "{err:?}"
            );
        }
        let m4 = encode_m4(LINK_PQ_UPGRADE_V1);
        assert!(is_bad_len(parse_m4(shorter(&m4), LINK_PQ_UPGRADE_V1)));
        assert!(is_bad_len(parse_m4(&longer(&m4), LINK_PQ_UPGRADE_V1)));
    }

    #[test]
    fn u10_foreign_magic_version_or_type_is_a_codec_error() {
        let s = scene();
        let run = up_to_m3(&s, Key::Bound, false);
        let k_hs = *run.r_fin.k_hs;
        let known = LINK_PQ_KNOWN_VERSIONS;
        let v1 = LINK_PQ_UPGRADE_V1;
        let announce = encode_announce(1606);
        let ack = encode_announce_ack(1606);
        let m4 = encode_m4(v1);
        let open = |m3: &[u8]| open_m3(m3, &LINK_ID, v1, &k_hs).err();

        let bad = LINK_PQ_UPGRADE_MAGIC ^ 0xFF;
        let is_magic = |e: Option<CodecError>| matches!(e, Some(CodecError::BadMagic { .. }));
        assert!(is_magic(
            parse_announce(&with_byte(&announce, 0, bad)).err()
        ));
        assert!(is_magic(parse_announce_ack(&with_byte(&ack, 0, bad)).err()));
        assert!(is_magic(parse_m1(&with_byte(&run.m1, 0, bad)).err()));
        assert!(is_magic(
            parse_m2(&with_byte(&run.m2, 0, bad), known, false).err()
        ));
        assert!(matches!(
            open(&with_byte(&run.m3, 0, bad)),
            Some(UpgradeError::Codec(CodecError::BadMagic { .. }))
        ));
        assert!(is_magic(parse_m4(&with_byte(&m4, 0, bad), v1).err()));

        let t = HEADER_TYPE_AT;
        let is_type = |e: Option<CodecError>| matches!(e, Some(CodecError::UnexpectedType { .. }));
        assert!(is_type(parse_announce(&ack).err()));
        assert!(is_type(parse_announce_ack(&announce).err()));
        assert!(is_type(
            parse_m1(&with_byte(&run.m1, t, MSG_UPG_RESP)).err()
        ));
        assert!(is_type(
            parse_m2(&with_byte(&run.m2, t, MSG_UPG_INIT), known, false).err()
        ));
        assert!(matches!(
            open(&with_byte(&run.m3, t, MSG_UPG_DONE)),
            Some(UpgradeError::Codec(CodecError::UnexpectedType { .. }))
        ));
        assert!(is_type(parse_m4(&with_byte(&m4, t, MSG_UPG_FIN), v1).err()));

        // The negotiation layer is frozen at 1; M2–M4 carry the selected version.
        let at = HEADER_VER_AT;
        let is_ver =
            |e: Option<CodecError>| matches!(e, Some(CodecError::UnexpectedVersion { .. }));
        assert!(is_ver(parse_announce(&with_byte(&announce, at, V2)).err()));
        assert!(is_ver(parse_announce_ack(&with_byte(&ack, at, V2)).err()));
        assert!(is_ver(parse_m1(&with_byte(&run.m1, at, V2)).err()));
        assert!(is_ver(
            parse_m2(&with_byte(&run.m2, at, V2), known, false).err()
        ));
        assert!(matches!(
            open(&with_byte(&run.m3, at, V2)),
            Some(UpgradeError::Codec(CodecError::UnexpectedVersion { .. }))
        ));
        assert!(is_ver(parse_m4(&with_byte(&m4, at, V2), v1).err()));
    }

    #[test]
    fn u10_unknown_critical_bits_are_codec_errors() {
        let s = scene();
        let st = s.start(Key::Bound, false);
        // M1 bit 2 is the lane ticket (§17.2); bit 3 is the one left.
        let bit = UNKNOWN_CRITICAL_BIT << 1;
        let m1 = with_byte(st.m1(), M1_FLAGS_AT, bit);
        assert_eq!(
            parse_m1(&m1).unwrap_err(),
            CodecError::UnknownCriticalFlags {
                what: "M1",
                bits: bit
            }
        );

        // M2 correctly signed by R.
        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            UNKNOWN_CRITICAL_BIT,
            None,
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::UnknownCriticalFlags {
                what: "M2",
                bits: UNKNOWN_CRITICAL_BIT
            })
        );

        // M3 correctly signed by I and sealed under k_hs; version 1 defines no bit.
        let run = up_to_m3(&s, Key::Bound, false);
        let m3 = forge_m3(&run.r_fin, 1, &s.core_i(), &s.part_a_i(), |th3| {
            sign_initiator(&s.i.id, th3)
        });
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::Codec(CodecError::UnknownCriticalFlags {
                what: "M3",
                bits: 1
            })
        );
    }

    #[test]
    fn u10_control_ignorable_bits_parse_and_are_bound_by_the_transcript() {
        let s = scene();

        // M1: I sets bit 4 and the run completes…
        let mut st = s.start(Key::Bound, false);
        st.m1[M1_FLAGS_AT] |= IGNORABLE_BIT;
        st.ctx = upgrade_context(&st.tb, &st.m1);
        let m1 = parse_m1(st.m1()).expect("an ignorable bit parses");
        let (r_fin, m2) = s.respond_on(&s.tb, &m1);
        let (i_done, m3) = s.on_m2(st, &m2).expect("M2");
        let (_, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("M3");
        on_m4(i_done, &m4);
        // …and the bit is in T1: set on the way, σ_R no longer matches.
        let st = s.start(Key::Bound, false);
        let m1 = with_byte(st.m1(), M1_FLAGS_AT, IGNORABLE_BIT);
        let (_, m2) = s.respond_on(&s.tb, &parse_m1(&m1).expect("parses"));
        assert_eq!(s.on_m2(st, &m2).unwrap_err(), UpgradeError::BadResponderSig);

        // M2: R sets bit 4 and signs it; I accepts. Set on the way: σ_R fails.
        let up = up_to_m2(&s, Key::Bound, false);
        let (r_fin, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            IGNORABLE_BIT,
            None,
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        let (i_done, m3) = s.on_m2(up.st, &m2).expect("an ignorable bit parses");
        let (_, m4) = responder_on_m3(r_fin, &m3, &BASE_CLASSIC).expect("M3");
        on_m4(i_done, &m4);
        let up = up_to_m2(&s, Key::Bound, false);
        let m2 = with_byte(&up.m2, M2_FLAGS_AT, IGNORABLE_BIT);
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::BadResponderSig
        );

        // M3: I sets bit 4 and signs it; R accepts. Signed without it: σ_I fails.
        let run = up_to_m3(&s, Key::Bound, false);
        let m3 = forge_m3(
            &run.r_fin,
            IGNORABLE_BIT,
            &s.core_i(),
            &s.part_a_i(),
            |th3| sign_initiator(&s.i.id, th3),
        );
        responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).expect("an ignorable bit parses");
        let run = up_to_m3(&s, Key::Bound, false);
        let th3_without = th3_of(
            &run.r_fin.th2,
            &run.r_fin.sig_r,
            0,
            &s.core_i(),
            &s.part_a_i(),
        );
        let m3 = forge_m3(
            &run.r_fin,
            IGNORABLE_BIT,
            &s.core_i(),
            &s.part_a_i(),
            |_| sign_initiator(&s.i.id, &th3_without),
        );
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::BadInitiatorSig
        );
    }

    #[test]
    fn a_0x13_packet_that_is_not_m4_is_dropped_and_the_state_kept() {
        // N3, §3.2 item 5: context is outside the AAD, so any plaintext under
        // base' may arrive on a rewritten 0x13. Not an M4 ⇒ dropped, not fatal.
        let s = scene();
        let run = up_to_m3(&s, Key::Bound, false);
        let (r_out, m4) = responder_on_m3(run.r_fin, &run.m3, &BASE_CLASSIC).expect("M3");
        let lxmf_like = [0x42u8; 120];
        let mut i_done = run.i_done;
        for foreign in [
            &[LINK_PQ_UPGRADE_MAGIC][..],
            &[][..],
            &lxmf_like[..],
            shorter(&m4),
            &longer(&m4),
            &with_byte(&m4, 0, 0x00),
            &with_byte(&m4, HEADER_TYPE_AT, MSG_ANNOUNCE_ACK),
            &encode_announce_ack(1606),
            // An M4 header of another version at another length: the length
            // is checked first, so this is not an M4 rather than a wrong one.
            &[LINK_PQ_UPGRADE_MAGIC, V2, MSG_UPG_DONE, 0x00][..],
        ] {
            i_done = match initiator_on_m4(i_done, foreign) {
                Ok(DoneStep::NotM4(kept)) => kept,
                other => panic!("{foreign:02x?}: {other:?}"),
            };
        }
        // The kept state still finishes on the real M4.
        let i_out = on_m4(i_done, &m4);
        assert_eq!(*i_out.base, *r_out.base);
    }

    // ───────────────────────────── U11 ────────────────────────────

    #[test]
    fn u11_degenerate_x25519_is_refused_on_both_sides() {
        let s = scene();
        // R: the initiator's bundle point is low-order.
        let st = s.start(Key::Bound, false);
        let mut m1 = st.m1().to_vec();
        let x_at = M1_BUNDLE_AT + 1;
        m1[x_at..x_at + X25519_PUB_LEN].copy_from_slice(&LOW_ORDER_X25519);
        let parsed = parse_m1(&m1).expect("the codec does not judge points");
        let err = responder_respond(
            &s.tb,
            &parsed,
            LINK_PQ_KNOWN_VERSIONS,
            &s.r.id,
            &s.r.propagation,
        )
        .unwrap_err();
        assert_eq!(err, UpgradeError::DegenerateX25519);

        // I: R signs a low-order response point; σ_R passes, the DH does not.
        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            None,
            |r| r.x25519_pub = LOW_ORDER_X25519,
            |th2| sign_responder(&s.r.id, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::DegenerateX25519
        );
    }

    // ───────────────────────────── U12 ────────────────────────────

    #[test]
    fn u12_corrupted_ciphertext_makes_the_keys_diverge() {
        // Signed as corrupted, so σ_R passes: the keys part, not the signature.
        let s = scene();
        let up = up_to_m2(&s, Key::Bound, false);
        let (r_fin, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            None,
            |r| r.mlkem_ct[0] ^= 0xFF,
            |th2| sign_responder(&s.r.id, th2),
        );
        let (_, m3) = s
            .on_m2(up.st, &m2)
            .expect("σ_R covers the corrupted ciphertext");
        assert_eq!(
            responder_on_m3(r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::Aead
        );
    }

    // ───────────────────────────── U13 ────────────────────────────

    #[test]
    fn u13_without_the_mlkem_secret_neither_k_hs_nor_base_is_derivable() {
        // HNDL: the attacker broke X25519 (knows x_ss) and holds everything
        // public (ctx, TH2, TH4, even base_classic); only mlkem_ss is guessed.
        let ctx = link_upgrade_context(&LINK_ID, SUITE_TAG_XCHACHA_PQ_HYBRID, b"T1");
        let (eph, bundle) = pqxdh::initiator_start();
        let (hyb_r, response) = pqxdh::responder_complete(&bundle, &ctx).expect("R");
        let (x_ss, mlkem_ss) = pqxdh::initiator_halves_for_test(&eph, &response);
        let th2 = [0x42u8; DIGEST_LEN];
        let th4 = [0x43u8; DIGEST_LEN];
        let k_hs = derive_k_hs(&hyb_r, &th2);
        let base = derive_link_base(&hyb_r, &BASE_CLASSIC, &th4);

        // Control: the true halves rebuild hyb, k_hs and base'.
        let rebuilt = pqxdh::combine_for_test(&x_ss, &mlkem_ss, &ctx);
        assert_eq!(*rebuilt, *hyb_r);
        assert_eq!(*derive_k_hs(&rebuilt, &th2), *k_hs);
        assert_eq!(*derive_link_base(&rebuilt, &BASE_CLASSIC, &th4), *base);

        let mut ct_prefix = [0u8; 32];
        ct_prefix.copy_from_slice(&response.mlkem_ct[..32]);
        for guess in [[0u8; 32], [0xFFu8; 32], ct_prefix, x_ss] {
            assert_ne!(guess, mlkem_ss);
            let hyb = pqxdh::combine_for_test(&x_ss, &guess, &ctx);
            assert_ne!(*derive_k_hs(&hyb, &th2), *k_hs);
            assert_ne!(*derive_link_base(&hyb, &BASE_CLASSIC, &th4), *base);
        }
    }

    // ───────────────────────────── U14 ────────────────────────────

    #[test]
    fn u14_golden_announce_ack_and_m4() {
        assert_eq!(encode_announce(1606), [0xC7, 0x01, 0x00, 0x06, 0x46]);
        assert_eq!(encode_announce(1694), [0xC7, 0x01, 0x00, 0x06, 0x9E]);
        assert_eq!(encode_announce_ack(1606), [0xC7, 0x01, 0x05, 0x06, 0x46]);
        assert_eq!(encode_m4(1), [0xC7, 0x01, 0x04]);
        assert_eq!(parse_announce(&[0xC7, 0x01, 0x00, 0x06, 0x9E]), Ok(1694));
        assert_eq!(
            parse_announce_ack(&[0xC7, 0x01, 0x05, 0x06, 0x46]),
            Ok(1606)
        );
        assert_eq!(parse_m4(&[0xC7, 0x01, 0x04], 1), Ok(()));
    }

    #[test]
    fn u14_golden_layouts_of_m1_m2_m3() {
        // The ephemerals and the AEAD nonce come from the OS RNG inside `pqxdh`
        // and `aead`, so M1–M3 are pinned by offsets and fixed bytes (§3.2).
        let s = scene();
        let run = up_to_m3(&s, Key::NeedsBundle, true);

        let m1 = &run.m1;
        assert_eq!(&m1[..3], &[0xC7, 0x01, 0x01]);
        assert_eq!(m1[3], 0x03, "WANT_RESPONDER_PART_A | PEER_CLAIM");
        assert_eq!(m1[4], 0x01, "supported_versions = {{1}}");
        assert_eq!(m1[5], 0x02, "PQXDH wire version of the bundle");
        assert_eq!(&m1[1606..1630], &s.i.propagation.hash[..]);
        let claim_sig: [u8; 64] = m1[1630..1694].try_into().expect("64");
        let claim_msg = [
            &b"min-link-pq-upgrade-v1/peerclaim"[..],
            Sha256::digest(s.tb.as_bytes()).as_slice(),
        ]
        .concat();
        assert!(s.i.id.public().verify(&claim_msg, &claim_sig));

        let m2 = &run.m2;
        assert_eq!(&m2[..3], &[0xC7, 0x01, 0x02]);
        assert_eq!(m2[3], 0x02, "PQXDH wire version of the response");
        assert_eq!(m2[1604], 0x01, "part A attached");
        assert_eq!(&m2[1605..1607], &[0xC3, 0x02], "part A prefix and version");
        assert_eq!(
            &m2[1605..3569],
            &PqBundlePartA::build(&s.r.id, &s.r.propagation).to_bytes()[..]
        );
        let th2 = sha256(&[&upgrade_context(&s.tb, m1)[..], &m2[..3569]]);
        let sig_r = HybridSig::from_slice(&m2[3569..6942]);
        assert!(verify_hybrid(
            &s.r.id.public(),
            LABEL_RESPONDER,
            &th2,
            &sig_r
        ));

        let m3 = &run.m3;
        assert_eq!(&m3[..3], &[0xC7, 0x01, 0x03]);
        assert_eq!(m3[3], 0x02, "suite tag of the AEAD envelope");
        let aad = [&LINK_ID[..], &[0x00], &m3[..3]].concat();
        let plain =
            aead::open(&run.r_fin.k_hs, &aad, &m3[3..]).expect("AAD = link_id ‖ 0 ‖ header");
        assert_eq!(plain.len(), 5402);
        assert_eq!(plain[0], 0x00, "flags3");
        assert_eq!(&plain[1..65], &s.i.id.public_bytes()[..]);
        assert_eq!(
            &plain[65..2029],
            &PqBundlePartA::build(&s.i.id, &s.i.propagation).to_bytes()[..]
        );

        // N6: the client leg, M1 without a claim and M2 without part A.
        let client = up_to_m3(&s, Key::Bound, false);
        let m1 = &client.m1;
        assert_eq!(m1.len(), 1606);
        assert_eq!(&m1[..5], &[0xC7, 0x01, 0x01, 0x00, 0x01]);
        let m2 = &client.m2;
        assert_eq!(m2.len(), 4978);
        assert_eq!(&m2[..3], &[0xC7, 0x01, 0x02]);
        assert_eq!(m2[3], 0x02, "PQXDH wire version of the response");
        assert_eq!(m2[1604], 0x00, "no part A");
        let th2 = sha256(&[&upgrade_context(&s.tb, m1)[..], &m2[..1605]]);
        let sig_r = HybridSig::from_slice(&m2[1605..4978]);
        assert!(verify_hybrid(
            &s.r.id.public(),
            LABEL_RESPONDER,
            &th2,
            &sig_r
        ));
    }

    #[test]
    fn u14_tb_context_and_signed_messages_are_the_design_layout() {
        let tb = Tb::new(&[1; 16], &[2; 24], &[3; 32], &[4; 32], &[5; 32]);
        let expected = [
            vec![1u8; 16],
            vec![2; 24],
            vec![3; 32],
            vec![4; 32],
            vec![5; 32],
        ]
        .concat();
        assert_eq!(expected.len(), 136);
        assert_eq!(&tb.as_bytes()[..], &expected[..]);

        let m1 = b"any M1";
        let ctx = upgrade_context(&tb, m1);
        assert_eq!(ctx.len(), 49);
        assert_eq!(&ctx[..16], &[1; 16]);
        assert_eq!(ctx[16], 0x02, "suite tag XChaCha / PQ hybrid");
        let t1 = [&b"min-link-pq-upgrade-v1"[..], &expected[..], &m1[..]].concat();
        assert_eq!(&ctx[17..], Sha256::digest(&t1).as_slice());

        let digest = [7u8; 32];
        for (label, text) in [
            (LABEL_RESPONDER, &b"min-link-pq-upgrade-v1/responder"[..]),
            (LABEL_INITIATOR, &b"min-link-pq-upgrade-v1/initiator"[..]),
            (LABEL_PEER_CLAIM, &b"min-link-pq-upgrade-v1/peerclaim"[..]),
        ] {
            let msg = signed_message(label, &digest);
            assert_eq!(msg.len(), 64);
            assert_eq!(&msg[..32], text);
            assert_eq!(&msg[32..], &digest);
        }
    }

    #[test]
    fn u14_key_schedule_is_the_design_formula() {
        // Every value recomputed from the wire bytes by §3.3–§3.4 with the HKDF
        // crate directly, labels typed out rather than taken from constants.
        let s = scene();
        let run = up_to_m3(&s, Key::Bound, false);
        let hyb = *run.r_fin.hyb;

        let t1 = [&b"min-link-pq-upgrade-v1"[..], s.tb.as_bytes(), &run.m1].concat();
        let ctx = [&LINK_ID[..], &[0x02], Sha256::digest(&t1).as_slice()].concat();
        // σ_R = Ed25519 (64) ‖ ML-DSA-65 (3309) at the end of M2.
        let sig_r_at = run.m2.len() - 64 - 3309;
        let th2: [u8; 32] = Sha256::digest([&ctx[..], &run.m2[..sig_r_at]].concat()).into();
        assert_eq!(th2, run.r_fin.th2);

        let mut k_hs = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&th2[..]), &hyb)
            .expand(b"min-link-pq-upgrade-v1/hs-initiator", &mut k_hs)
            .expect("32 bytes");
        assert_eq!(k_hs, *run.r_fin.k_hs);

        let aad = [&LINK_ID[..], &[0x00], &run.m3[..3]].concat();
        let plain = aead::open(&k_hs, &aad, &run.m3[3..]).expect("M3 under k_hs");
        // flags3 (1) ‖ core_I (64) ‖ part A (1964) ‖ σ_I.
        let sig_i_at = 1 + 64 + 1964;
        let th3 = Sha256::digest([&th2[..], &run.m2[sig_r_at..], &plain[..sig_i_at]].concat());
        let th4 = Sha256::digest([&th3[..], &plain[sig_i_at..]].concat());
        let mut base = [0u8; 64];
        Hkdf::<Sha256>::new(Some(&th4[..]), &[&hyb[..], &BASE_CLASSIC[..]].concat())
            .expand(b"min-link-pq-upgrade-v1/link-base", &mut base)
            .expect("64 bytes");

        let (i_out, r_out) = finish(run);
        assert_eq!(*r_out.base, base);
        assert_eq!(*i_out.base, base);
    }

    // ───────────────────────────── U16 ────────────────────────────

    #[test]
    fn u16_truncated_supported_versions_break_sigma_r() {
        let s = scene();
        let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);

        // Control: the full set reaches R, R picks v1, I accepts.
        let st = s.start_offering(offered);
        let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
        s.on_m2(st, &m2).expect("an honest v1 answer to {1, 2}");

        let st = s.start_offering(offered);
        let only_v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).bits();
        let m1 = with_byte(st.m1(), M1_VERSIONS_AT, only_v1);
        let (_, m2) = s.respond_on(&s.tb, &parse_m1(&m1).expect("M1"));
        assert_eq!(s.on_m2(st, &m2).unwrap_err(), UpgradeError::BadResponderSig);
    }

    // ───────────────────────────── U17 ────────────────────────────

    #[test]
    fn u17_m2_version_outside_the_offered_set_is_refused() {
        // I offers only v2; R answers v1, correctly signed.
        let s = scene();
        let st = s.start_offering(VersionSet::EMPTY.with(V2));
        let m1 = parse_m1(st.m1()).expect("M1");
        let (_, m2) = respond_forged(&s.tb, &m1, LINK_PQ_UPGRADE_V1, 0, None, no_tamper, |th2| {
            sign_responder(&s.r.id, th2)
        });
        assert_eq!(
            s.on_m2(st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::UnexpectedVersion {
                what: "M2",
                got: LINK_PQ_UPGRADE_V1
            })
        );
    }

    #[test]
    fn u17_m2_parsed_by_its_version_and_length() {
        let s = scene();
        let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);
        // A v1 body under a v2 header: offered, but no layout this codec knows.
        let st = s.start_offering(offered);
        let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
        let m2 = with_byte(&m2, HEADER_VER_AT, V2);
        assert_eq!(
            s.on_m2(st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::UnexpectedVersion {
                what: "M2",
                got: V2
            })
        );
        // The v1 header with the length of v1-with-part-A.
        let st = s.start_offering(offered);
        let (_, m2) = s.respond_on(&s.tb, &parse_m1(st.m1()).expect("M1"));
        let long = [&m2[..], &[0u8; PQ_BUNDLE_PART_A_WIRE_LEN]].concat();
        assert!(matches!(
            s.on_m2(st, &long).unwrap_err(),
            UpgradeError::Codec(CodecError::BadLength { .. })
        ));
    }

    #[test]
    fn u17_m3_and_m4_must_carry_the_selected_version() {
        let s = scene();
        let run = up_to_m3(&s, Key::Bound, false);
        let m3 = with_byte(&run.m3, HEADER_VER_AT, V2);
        assert_eq!(
            responder_on_m3(run.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::Codec(CodecError::UnexpectedVersion {
                what: "M3",
                got: V2
            })
        );
        assert_eq!(
            initiator_on_m4(run.i_done, &encode_m4(V2)).unwrap_err(),
            UpgradeError::Codec(CodecError::UnexpectedVersion {
                what: "M4",
                got: V2
            })
        );
    }

    #[test]
    fn select_version_takes_the_highest_common_known_version() {
        let v1 = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1);
        let v2 = VersionSet::EMPTY.with(V2);
        assert_eq!(select_version(v1, v1), Ok(LINK_PQ_UPGRADE_V1));
        assert_eq!(
            select_version(v1.with(V2), v1.with(V2)),
            Ok(LINK_PQ_UPGRADE_V1),
            "v2 is common but unknown to this codec"
        );
        assert_eq!(select_version(v2, v1), Err(UpgradeError::NoCommonVersion));
        assert_eq!(select_version(v1, v2), Err(UpgradeError::NoCommonVersion));
        assert_eq!(
            select_version(VersionSet::EMPTY, v1),
            Err(UpgradeError::NoCommonVersion)
        );
        assert_eq!(
            v1.with(3)
                .with(7)
                .highest_common(VersionSet::from_bits(0xFF)),
            Some(7)
        );

        // R1.3 through the responder: I offers only v2, R accepts only v1.
        let s = scene();
        let st = s.start_offering(v2);
        let m1 = parse_m1(st.m1()).expect("M1");
        let err = responder_respond(&s.tb, &m1, v1, &s.r.id, &s.r.propagation).unwrap_err();
        assert_eq!(err, UpgradeError::NoCommonVersion);
    }

    // ───────────────────────────── U18 ────────────────────────────

    #[test]
    fn u18_peer_claim_is_checked_against_the_proved_identity() {
        let s = scene();
        let q = party(0x51);
        let proved = |addr: &[u8; ADDRESS_LEN]| {
            [&s.i, &q]
                .into_iter()
                .find(|p| p.propagation.hash == *addr)
                .map(|p| p.id.public())
        };
        let verdict =
            |claim: &PeerClaim| verify_peer_claim(&s.tb, claim, proved(&claim.addr).as_ref());

        // Control: the claim I puts into M1.
        let st = s.start(Key::Bound, true);
        let m1 = parse_m1(st.m1()).expect("M1");
        let honest = m1.claim().expect("claim").clone();
        assert_eq!(verdict(&honest), ClaimVerdict::Verified);

        let other_tb = Tb::new(
            &OTHER_LINK_ID,
            &s.r.propagation.hash,
            &LR_X25519,
            &LR_ED25519,
            &LP_X25519,
        );
        let arms = [
            (
                "foreign signer",
                PeerClaim {
                    addr: s.i.propagation.hash,
                    signature: sign_peer_claim(&q.id, &s.tb),
                },
            ),
            (
                "foreign TB",
                PeerClaim {
                    addr: s.i.propagation.hash,
                    signature: sign_peer_claim(&s.i.id, &other_tb),
                },
            ),
            (
                "foreign address",
                PeerClaim {
                    addr: q.propagation.hash,
                    signature: sign_peer_claim(&s.i.id, &s.tb),
                },
            ),
        ];
        for (arm, claim) in arms {
            assert_eq!(verdict(&claim), ClaimVerdict::Bad, "{arm}");
        }

        // No proved identity of the address: anonymous budget, whatever the
        // caller passes. S1: an identity proves only its own lxmf.propagation
        // address — refuter's p6, Q's identity on P's address, was `Verified`.
        let core_only = PublicIdentity::from_bytes(&s.i.id.public_bytes()).expect("core");
        let q_signs_for_i = PeerClaim {
            addr: s.i.propagation.hash,
            signature: sign_peer_claim(&q.id, &s.tb),
        };
        let i_claims_delivery = PeerClaim {
            addr: s.i.delivery.hash,
            signature: sign_peer_claim(&s.i.id, &s.tb),
        };
        let q_public = q.id.public();
        let i_public = s.i.id.public();
        let unverifiable = [
            ("no identity", &honest, None),
            ("core-only identity", &honest, Some(&core_only)),
            (
                "proven identity of a different address",
                &q_signs_for_i,
                Some(&q_public),
            ),
            (
                "I's identity, not a propagation address",
                &i_claims_delivery,
                Some(&i_public),
            ),
        ];
        for (arm, claim, proved) in unverifiable {
            assert_eq!(
                verify_peer_claim(&s.tb, claim, proved),
                ClaimVerdict::Unverifiable,
                "{arm}"
            );
        }
    }

    #[test]
    fn claimed_address_must_be_the_initiators_address_in_m3() {
        // R2.3: I claims its propagation address but proves its delivery one.
        // `initiator_start` cannot build that (N4), so M3 is forged.
        let s = scene();
        let up = up_to_m2(&s, Key::Bound, true);
        assert_eq!(up.r_fin.claim_addr(), Some(s.i.propagation.hash));
        let delivery_part_a = PqBundlePartA::build(&s.i.id, &s.i.delivery).to_bytes();
        let m3 = forge_m3(&up.r_fin, 0, &s.core_i(), &delivery_part_a, |th3| {
            sign_initiator(&s.i.id, th3)
        });
        assert_eq!(
            responder_on_m3(up.r_fin, &m3, &BASE_CLASSIC).unwrap_err(),
            UpgradeError::ClaimMismatch
        );
        // Control: the same forge with the claimed address passes.
        let up = up_to_m2(&s, Key::Bound, true);
        let claimed_part_a = PqBundlePartA::build(&s.i.id, &s.i.propagation).to_bytes();
        let m3 = forge_m3(&up.r_fin, 0, &s.core_i(), &claimed_part_a, |th3| {
            sign_initiator(&s.i.id, th3)
        });
        responder_on_m3(up.r_fin, &m3, &BASE_CLASSIC).expect("the claimed address");
    }

    #[test]
    fn responder_exposes_the_claimed_address() {
        // N2: the claim stays readable in AwaitFin, not only inside R2.3.
        let s = scene();
        assert_eq!(
            up_to_m2(&s, Key::NeedsBundle, true).r_fin.claim_addr(),
            Some(s.i.propagation.hash)
        );
        assert_eq!(up_to_m2(&s, Key::Bound, false).r_fin.claim_addr(), None);
    }

    #[test]
    fn responder_refuses_a_destination_that_is_not_the_links() {
        // N1: `my_dest` is `me`'s and has the address dest_R of TB.
        let s = scene();
        let q = party(0x51);
        let m1 = parse_m1(s.start(Key::Bound, false).m1()).expect("M1");
        let respond = |me: &PrivateIdentity, my_dest: &Destination| {
            responder_respond(&s.tb, &m1, LINK_PQ_KNOWN_VERSIONS, me, my_dest).err()
        };
        let wrong = Some(UpgradeError::WrongLocalDestination);
        assert_eq!(
            respond(&s.r.id, &s.r.delivery),
            wrong,
            "R's other destination"
        );
        assert_eq!(
            respond(&q.id, &s.r.propagation),
            wrong,
            "a foreign identity"
        );
        assert_eq!(
            respond(&q.id, &q.propagation),
            wrong,
            "a foreign destination"
        );
        assert_eq!(respond(&s.r.id, &s.r.propagation), None, "control");
    }

    #[test]
    fn m2_flags_must_answer_the_request() {
        let s = scene();
        let r_part_a = PqBundlePartA::build(&s.r.id, &s.r.propagation);
        // Part A flagged but absent (the length still fits the request).
        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            M2_FLAG_PART_A_ATTACHED,
            None,
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::FlagsMismatch {
                got: M2_FLAG_PART_A_ATTACHED,
                expected: 0
            })
        );
        // Part A asked for and present, the flag not set.
        let up = up_to_m2(&s, Key::NeedsBundle, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            0,
            Some(&r_part_a),
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        assert_eq!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::FlagsMismatch {
                got: 0,
                expected: M2_FLAG_PART_A_ATTACHED
            })
        );
        // Part A attached unasked.
        let up = up_to_m2(&s, Key::Bound, false);
        let (_, m2) = respond_forged(
            &s.tb,
            &up.m1,
            LINK_PQ_UPGRADE_V1,
            M2_FLAG_PART_A_ATTACHED,
            Some(&r_part_a),
            no_tamper,
            |th2| sign_responder(&s.r.id, th2),
        );
        assert!(matches!(
            s.on_m2(up.st, &m2).unwrap_err(),
            UpgradeError::Codec(CodecError::BadLength { .. })
        ));
    }

    #[test]
    fn ack_must_echo_the_announced_m1_len() {
        assert_eq!(check_announce_ack(&encode_announce_ack(1606), 1606), Ok(()));
        assert_eq!(
            check_announce_ack(&encode_announce_ack(1694), 1606),
            Err(UpgradeError::AckMismatch {
                expected: 1606,
                got: 1694
            })
        );
        assert!(is_m1_len(1606) && is_m1_len(1694));
        assert!(!is_m1_len(1605) && !is_m1_len(1607) && !is_m1_len(0));
    }

    #[test]
    fn expected_lengths_follow_the_offer_and_the_part_a_flag() {
        let s = scene();
        let offered = VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1).with(V2);
        assert_eq!(
            s.start_offering(offered).expected_m2_lens(),
            vec![M2_V1_LEN]
        );
        assert_eq!(
            s.start(Key::NeedsBundle, false).expected_m2_lens(),
            vec![M2_V1_WITH_PART_A_LEN]
        );
        assert!(s
            .start_offering(VersionSet::EMPTY.with(V2))
            .expected_m2_lens()
            .is_empty());
        let up = up_to_m2(&s, Key::Bound, false);
        assert_eq!(up.r_fin.expected_m3_len(), M3_V1_LEN);
        assert_eq!(s.start(Key::Bound, true).m1_len(), 1694);
    }

    // ───────────────────────── U19, sans-io ─────────────────────────

    fn honest_shape(len: usize) -> AdvShape {
        let t = upgrade_stream_len(len);
        AdvShape {
            t: t as u64,
            d: len as u64,
            n: upgrade_parts(t) as u64,
            i: 1,
            l: 1,
            f: RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY,
            has_request_id: false,
        }
    }

    #[test]
    fn u19_adv_gate_admits_the_exact_shape_only() {
        // §7.1 spot value: t(1606) = 1606 + 4 = 1610, n = ⌈1610/414⌉ = 4.
        assert_eq!(upgrade_stream_len(1606), 1610);
        assert_eq!(upgrade_parts(1610), 4);
        for len in [
            M1_LEN,
            M1_WITH_CLAIM_LEN,
            M2_V1_LEN,
            M2_V1_WITH_PART_A_LEN,
            M3_V1_LEN,
        ] {
            let ok = honest_shape(len);
            assert_eq!(adv_gate(&ok, &[len]), Ok(len), "{len}");
            assert_eq!(check_assembled_len(len, len), Ok(()));

            for t in [ok.t - 16, ok.t + 16, ok.t + 1] {
                let shape = AdvShape { t, ..ok };
                assert!(
                    matches!(adv_gate(&shape, &[len]), Err(AdvReject::StreamLen { .. })),
                    "right d, wrong t: {len}"
                );
            }
            for n in [ok.n - 1, ok.n + 1] {
                let shape = AdvShape { n, ..ok };
                assert!(matches!(
                    adv_gate(&shape, &[len]),
                    Err(AdvReject::Parts { .. })
                ));
            }
            for shape in [AdvShape { l: 2, ..ok }, AdvShape { i: 2, l: 2, ..ok }] {
                assert!(matches!(
                    adv_gate(&shape, &[len]),
                    Err(AdvReject::Segmented { .. })
                ));
            }
            // e = bit 0, c 1, s 2, u 3, p 4, x 5; bits 6–7 are named by no
            // decomposition. N8: the byte is compared whole.
            let e = RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY;
            for f in [
                0x00,
                e | 1 << 1,
                e | 1 << 2,
                e | 1 << 3,
                e | 1 << 4,
                e | 1 << 5,
            ]
            .into_iter()
            .chain([e | 1 << 6, e | 1 << 7, 1 << 6])
            {
                let shape = AdvShape { f, ..ok };
                assert_eq!(adv_gate(&shape, &[len]), Err(AdvReject::Flags { f }));
            }
            let with_q = AdvShape {
                has_request_id: true,
                ..ok
            };
            assert_eq!(adv_gate(&with_q, &[len]), Err(AdvReject::RequestId));
            assert!(matches!(
                adv_gate(&ok, &[len + 1]),
                Err(AdvReject::DataLen { .. })
            ));
            assert!(matches!(
                check_assembled_len(len + 1, len),
                Err(AdvReject::AssembledLen { .. })
            ));
        }
        // I's union: either length of its offer is admitted, the matched one returned.
        assert_eq!(
            adv_gate(
                &honest_shape(M2_V1_LEN),
                &[M2_V1_WITH_PART_A_LEN, M2_V1_LEN]
            ),
            Ok(M2_V1_LEN)
        );
    }

    // ───────────────────────── §17.2, the lane ticket ─────────────────────────

    const TICKET: [u8; LANE_TICKET_LEN] = [0x5a; LANE_TICKET_LEN];

    fn start_with_ticket(s: &Scene) -> InitiatorAwaitResp {
        initiator_start_with_ticket(
            s.tb.clone(),
            LINK_PQ_KNOWN_VERSIONS,
            s.responder_key(Key::Bound),
            &s.i.id,
            &s.i.delivery,
            TICKET,
        )
        .expect("an honest start with a ticket")
    }

    #[test]
    fn m1_with_a_ticket_has_the_third_length_and_carries_it() {
        let s = scene();
        let st = start_with_ticket(&s);
        assert_eq!(usize::from(st.m1_len()), M1_WITH_TICKET_LEN);
        assert!(is_m1_len(st.m1_len()));
        let m1 = parse_m1(st.m1()).expect("M1 with a ticket parses");
        assert_eq!(m1.ticket(), Some(&TICKET));
        assert!(m1.claim().is_none());
        let plain = parse_m1(s.start(Key::Bound, false).m1()).expect("M1 parses");
        assert!(plain.ticket().is_none());
    }

    #[test]
    fn m1_ticket_flag_without_its_tail_or_with_a_claim_is_refused() {
        let s = scene();
        let mut short = s.start(Key::Bound, false).m1().to_vec();
        short[M1_FLAGS_AT] |= M1_FLAG_LANE_TICKET;
        assert!(matches!(
            parse_m1(&short),
            Err(CodecError::BadLength { .. })
        ));
        let mut both = s.start(Key::Bound, true).m1().to_vec();
        both[M1_FLAGS_AT] |= M1_FLAG_LANE_TICKET;
        assert!(matches!(parse_m1(&both), Err(CodecError::Malformed { .. })));
    }

    /// Both ends derive the same ticket from `base'`, and it differs from
    /// one upgrade to the next.
    #[test]
    fn both_ends_derive_the_same_ticket_after_an_upgrade() {
        let s = scene();
        let st = start_with_ticket(&s);
        let m1 = parse_m1(st.m1()).expect("M1 parses");
        let (r_fin, m2) = s.respond_on(&s.tb, &m1);
        let (i_done, m3) = s.on_m2(st, &m2).expect("an honest M2 passes");
        let (i_out, r_out) = finish(UpToM3 {
            m1: m1.raw.clone(),
            m2,
            m3,
            i_done,
            r_fin,
        });
        assert_eq!(lane_ticket(&i_out.base), lane_ticket(&r_out.base));
        let (other, _) = finish(up_to_m3(&s, Key::Bound, false));
        assert_ne!(lane_ticket(&i_out.base), lane_ticket(&other.base));
    }
}
