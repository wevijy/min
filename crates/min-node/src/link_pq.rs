//! `LINK-PQ-UPGRADE`: the node's side of the post-quantum upgrade inside an
//! established Link (`plans/link-pq-upgrade.md`). The protocol itself — codec,
//! transcript, checks — is `min_ratchet::link_upgrade`; this module holds what
//! the node adds around it: outcomes and their counters.

use min_ratchet::link_upgrade::UpgradeError;

/// Why an upgrade failed (§3.5, §6.2). One variant per `link_pq_failed_*`
/// counter of §9, plus [`Self::PeerUnknown`]: I has no key of the responder
/// and never sends a `LinkRequest` (§4.1), which is counted as
/// `link_pq_peer_unknown`, not as a failure of an upgrade that never started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPqFailure {
    /// I in `AwaitAck` ran out of time: R never answered or did not admit.
    AnnounceUnacked,
    /// I in `AwaitAck` got an `ANNOUNCE_ACK` echoing another `m1_len`.
    AckMismatch,
    /// Any other stage ran out of time, or the `LinkProof` never came.
    Timeout,
    /// Reception of the expected upgrade message failed.
    ResourceRx,
    /// A recognised upgrade message did not parse.
    Codec,
    NoCommonVersion,
    ClaimMismatch,
    BadResponderSig,
    ResponderAddrMismatch,
    BadInitiatorSig,
    Aead,
    DegenerateX25519,
    /// R: the anonymous budget of the previous hop is spent.
    BudgetAnon,
    /// R: the budget of the claimed peer is spent.
    BudgetPeer,
    /// I: no key of the responder at all; no Link was attempted.
    PeerUnknown,
}

impl LinkPqFailure {
    /// The failure a check of the sans-io module decided.
    ///
    /// `WrongLocalDestination` is a caller error, never a wire outcome: the
    /// node passes its own identity with its own destination, and R upgrades
    /// only on its `lxmf.propagation`, which is the Link's `dest_R`. It has no
    /// counter in §9; it is reported as `Codec` and logged as an error.
    pub fn of(err: &UpgradeError) -> Self {
        match err {
            UpgradeError::Codec(_) => Self::Codec,
            UpgradeError::NoCommonVersion => Self::NoCommonVersion,
            UpgradeError::WrongLocalDestination => {
                tracing::error!("link upgrade: local destination mismatch (caller bug)");
                Self::Codec
            }
            UpgradeError::ClaimMismatch => Self::ClaimMismatch,
            UpgradeError::BadResponderSig => Self::BadResponderSig,
            UpgradeError::ResponderAddrMismatch => Self::ResponderAddrMismatch,
            UpgradeError::BadInitiatorSig => Self::BadInitiatorSig,
            UpgradeError::Aead => Self::Aead,
            UpgradeError::DegenerateX25519 => Self::DegenerateX25519,
            UpgradeError::AckMismatch { .. } => Self::AckMismatch,
        }
    }
}

/// A counter of §9. Each has one reason; the metric it feeds is named after
/// that reason (`EventSink::note_link_pq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPqCounter {
    /// I sent its first `ANNOUNCE`; R admitted one.
    UpgradeStarted,
    /// The Link switched to `base'`.
    UpgradeOk,
    /// R: an `ANNOUNCE` that §3.2 item 2 does not admit.
    AnnounceNotAdmitted,
    /// I: an `ANNOUNCE` sent again, freshly sealed.
    AnnounceResent,
    /// An upgrade failed, or I could not start one (`PeerUnknown`).
    Failed(LinkPqFailure),
    /// I asked R for its part A: R's identity was core-only (§4.1).
    ResponderKeyInline,
    /// R: a peer claim with no proved identity of the claimed address.
    ClaimUnverifiable,
    /// R: a peer claim the proved identity did not sign (revision 6).
    ClaimBad,
    /// A packet the quarantine refused (§3.6 I2).
    QuarantineDrop,
    /// A packet on an upgraded Link that `base'` does not open (§5.3 item 4).
    UnopenedAfterSwitch,
    /// Rule E withheld `allow_unstamped` from a classically bound peer core.
    IdentifyPeerCoreClassic,
    /// An honest late copy of a stage already passed (§3.2 item 2).
    StaleDuplicate,
    /// `ANNOUNCE` or `ACK` with another `m1_len` where it decides nothing.
    M1LenConflict,
}
