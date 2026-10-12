// SPDX-License-Identifier: Apache-2.0
//! Propagation node ingestion (Step 4.5 Phase 2a).
//!
//! Pure logic of accepting a batch of LXMF from a client into the propagation queue. Wiring in
//! `node_loop` (the Link-data path under node-mode) + `NodeCommand::Propagation*` —
//! Phase 2b. The reusable harness `node_loop_stress.rs` (DEBT-4) will cover
//! propagation-cmd-during-resolve in Phase 2b.
//!
//! **Anti-spam (`PKT-F10b`) sits here and works on the bytes of the envelope.**
//! The live production entry is exactly one: [`ingest_propagation_envelope`], and the envelope for
//! the node is opaque. The LXMF stamp (`validate_pn_stamp`) is computed over the plaintext
//! which the node does not have by construction (SEC-3), so it is NOT checked; instead the
//! envelope stamp: PoW over `SHA-256(envelope without the trailing 32 bytes)`. The node
//! computes it without decrypting anything; the privacy invariant holds.
//!
//! What it protects and what it does not, honestly: the stamp guards the **node's storage**, not
//! the air — a flood occupies the radio before any check. Nothing here protects the air;
//! storage is protected by TWO levers, and both are needed:
//! queue caps (eviction, [`min_store::Store::propagation_evict_to_fit`])
//! and the entry cost for a stranger.
//!
//! Dedup by the first 16 bytes of `SHA-256(envelope)`.

// Used only in this file's tests (several test modules).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use min_store::Store;

/// `PKT-F10b-UPLOAD-REJECT-SILENT` + `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`:
/// context of the Link packet with which the node **tells the client the outcome of the upload**.
///
/// Originally the channel was one-way — only refusal — and success was signalled by
/// silence. While the client booked `Delivered` on the transport Resource-proof,
/// this went unnoticed; as soon as the bookkeeping stops lying, silence becomes
/// indistinguishable from `IngestOutcome::NodeFault`, and the upload cannot be closed:
/// the row would
/// hang `in_flight` until TTL, and then be read as "not delivered" on
/// the success path. Hence the channel is symmetric: the outcome has both signs.
///
/// **Why a separate packet, not a RESPONSE.** The upload has no REQUEST: the envelope
/// arrives as raw link-data or as a Resource, so `request_id` has nowhere to come from, and the
/// `/get` mechanism ([`crate::propagation_sync::SyncResponse`]) is
/// inapplicable as a whole — not "a variant is missing from the enum", but there is no channel.
/// LXMF solves this exactly the same way — **with a separate packet over the same Link**:
/// `reject_data = msgpack.packb([LXMPeer.ERROR_INVALID_STAMP]);
/// RNS.Packet(packet.link, reject_data).send()` (`LXMRouter.py:2136-2138`), and the
/// client parses it with a separate callback
/// `propagation_transfer_signalling_packet` (`LXMRouter.py:2498-2511`).
/// The only divergence from the reference is the body: we have two bytes instead of an
/// msgpack list, because we carry msgpack on the wire nowhere except
/// REQUEST/RESPONSE.
///
/// The byte `0x12` — the next free Min extension next to
/// `min_packet::CONTEXT_RATCHET` (`0x10`) and `CONTEXT_PQ_BUNDLE_REQ` (`0x11`):
/// outside Resource `0x01–0x07`, REQUEST/RESPONSE `0x09/0x0A`, Channel `0x0E`,
/// RNS `0xFA–0xFE`. The demux goes by CONTEXT, not by the first byte of the body —
/// otherwise `BUG-ENVELOPE-PREFIX-COLLISION` would recur.
///
/// The constant lives here, not in `min-packet`, together with the body codec: it is
/// not part of the Reticulum format but of the propagation protocol (like
/// `PROP_SYNC_V1` of `/get`). Uniqueness of the byte is held by a test
/// `verdict_context_collides_with_nothing_the_link_dispatch_knows`.
pub const PROPAGATION_VERDICT_CONTEXT: u8 = 0x12;

/// Version of the verdict-packet body — the same trick as in `/get`
/// (`propagation_sync::PROP_SYNC_V1`): one byte in front, so that
/// a second format version differs from the first not by length.
const PROP_VERDICT_V1: u8 = 0x01;

/// Length of the verdict-packet body: version + code.
const PROP_VERDICT_LEN: usize = 2;

/// Code "envelope accepted for storage".
///
/// **Why not from the LXMF range.** `LXMPeer.py:24-30` is the table of ERRORS
/// (`0xF4`/`0xF5`/`0xF6`), and there is no free "all is well" in it: in LXMF the success of
/// an upload is silent too. In particular `0xF6` is now taken for
/// `ERROR_THROTTLED` ([`UploadReject::Throttled`]), and it cannot be reused for
/// the meaning of the opposite sign. Therefore the success code is taken from OUR
/// range, below the whole error table.
///
/// **Compatibility holds by itself.** An old client parses the body with
/// `decode_upload_reject`, does not know the code `0x01` and **silently ignores** it
/// (the `None` branch — "one cannot invent a reason on the sender's behalf"), that is, it
/// rolls back exactly to today's behaviour. No separate version negotiation is needed:
/// the body version did not change, and the length did not change.
const PROP_VERDICT_ACCEPTED: u8 = 0x01;

/// `PKT-F10b-UPLOAD-REJECT-SILENT`: why the node rejected the upload.
///
/// The numbers are the same as LXMF's (`LXMPeer.py:24-30`), for the same reason as for
/// [`crate::propagation_sync::SyncStatus`]: with divergent implementations one and the
/// same refusal would be read as two different codes, and there would be
/// nothing to compare them with.
/// Ported: `ERROR_INVALID_DATA`, `ERROR_INVALID_STAMP` and — with the arrival of
/// [`PropagationThrottle`] — `ERROR_THROTTLED` (`0xF6`,
/// `LXMRouter.py:60,2280-2286`): previously there was no code, because there was no
/// mechanism; `PROP-NO-ADMISSION-NO-THROTTLE` created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadReject {
    /// The bytes did not parse as an envelope. `LXMPeer.ERROR_INVALID_DATA`.
    InvalidData,
    /// An envelope without a valid envelope stamp, while the operator requires work.
    /// `LXMPeer.ERROR_INVALID_STAMP` — the very code with which LXMF rejects an
    /// unpaid upload (`LXMRouter.py:2137`).
    InvalidStamp,
    /// `PROP-EVICT-AFTER-ACCEPT-SILENT`: the envelope did not survive eviction by the
    /// queue cap — it was also the heaviest one.
    ///
    /// **There is no code from LXMF here and there cannot be one:** in the reference "did not fit"
    /// is not signalled at all (`clean_message_store` cleans silently), so the
    /// byte is taken from OUR range, next to [`UploadVerdict::Accepted`]
    /// (`0x01`) and below the whole LXMF error table.
    QueueFull,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: a private node (`AllowList`) does not admit
    /// this uploader at all. **Not** `InvalidStamp`: no point paying, it would not be
    /// accepted for any work; and **not** `Throttled`: "not admitted here" ≠
    /// "you are too frequent". A code from OUR range (LXMF has no admission).
    NotAdmitted,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: too many refusals in a row from this identity
    /// ([`PropagationThrottle`]). `LXMPeer.ERROR_THROTTLED` (`0xF6`).
    /// **Not** `NotAdmitted`: admitted, but too frequent; it is cured by waiting, not by a list.
    Throttled,
}

impl UploadReject {
    /// The wire code of this refusal (the `LXMPeer.ERROR_*` values where one exists).
    pub fn to_byte(self) -> u8 {
        match self {
            UploadReject::QueueFull => 0x02,
            UploadReject::NotAdmitted => 0x03,
            UploadReject::InvalidData => 0xF4,
            UploadReject::InvalidStamp => 0xF5,
            UploadReject::Throttled => 0xF6,
        }
    }

    /// Parse a wire refusal code; `None` for any byte that is not one.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x02 => Some(UploadReject::QueueFull),
            0x03 => Some(UploadReject::NotAdmitted),
            0xF4 => Some(UploadReject::InvalidData),
            0xF5 => Some(UploadReject::InvalidStamp),
            0xF6 => Some(UploadReject::Throttled),
            _ => None,
        }
    }

    /// The reason in the form in which the user will see it
    /// (`SendStatus::Failed { reason }` → FFI → UI). The strings are a contract with
    /// Kotlin to the same extent as with `PropagationSyncStatus`: they must not be changed
    /// without fixing the UI. This distinction is what the task exists for:
    /// "not paid" must read differently from "did not arrive".
    pub fn reason(self) -> &'static str {
        match self {
            UploadReject::InvalidData => "propagation node rejected the upload: malformed envelope",
            UploadReject::InvalidStamp => {
                "propagation node rejected the upload: envelope stamp not paid"
            }
            UploadReject::QueueFull => "propagation node dropped the upload: its queue is full",
            UploadReject::NotAdmitted => {
                "propagation node rejected the upload: this node does not admit you"
            }
            UploadReject::Throttled => {
                "propagation node throttled the upload: too many rejects, try later"
            }
        }
    }
}

/// The outcome of an upload in the form in which the node reports it to the client.
///
/// Two signs, not one: while the sign was only negative, "accepted" and
/// "the node dropped the insert" (`IngestOutcome::NodeFault`) reached the client
/// as the same silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadVerdict {
    /// Envelope accepted for storage. Corresponds to `IngestOutcome::Stored` and
    /// `IngestOutcome::Duplicate` — for the uploader this is one and the same outcome.
    ///
    /// ⚠️ "Accepted for storage" ≠ "delivered to the addressee", and one must not be
    /// substituted for the other:
    /// the addressee picks up the envelope with its sync, and the node learns of it through
    /// delete-on-proof, and this fact does not reach the uploader at all.
    Accepted,
    /// A refusal with a named reason.
    Rejected(UploadReject),
}

impl UploadVerdict {
    /// The one-byte verdict sent back to the uploader:
    /// `0x01` for acceptance or the refusal code.
    pub fn to_byte(self) -> u8 {
        match self {
            UploadVerdict::Accepted => PROP_VERDICT_ACCEPTED,
            UploadVerdict::Rejected(r) => r.to_byte(),
        }
    }

    /// Parse a verdict byte; `None` when it is neither acceptance nor a known refusal.
    pub fn from_byte(b: u8) -> Option<Self> {
        if b == PROP_VERDICT_ACCEPTED {
            return Some(UploadVerdict::Accepted);
        }
        UploadReject::from_byte(b).map(UploadVerdict::Rejected)
    }
}

/// Body of the verdict packet: `[version, code]`.
pub fn encode_upload_verdict(verdict: UploadVerdict) -> [u8; PROP_VERDICT_LEN] {
    [PROP_VERDICT_V1, verdict.to_byte()]
}

/// Parse the body of the verdict packet. `None` — a foreign version or an unknown code:
/// silently ignored, because an outcome cannot be invented on the sender's behalf.
pub fn decode_upload_verdict(buf: &[u8]) -> Option<UploadVerdict> {
    if buf.len() != PROP_VERDICT_LEN || buf[0] != PROP_VERDICT_V1 {
        return None;
    }
    UploadVerdict::from_byte(buf[1])
}

/// Build a verdict packet over a live Link (mirror of
/// `crate::link_state::build_response_packet`, but with its own context and
/// body). It lives next to the codec, not in `link_state`, for the same reason as
/// [`PROPAGATION_VERDICT_CONTEXT`].
///
/// `dir` — the SENDER's `tx_dir`: the verdict is issued by the node, that is, in the live scene the
/// responder, but the role stays a parameter — the Link to the node is raised by the client, and
/// there is nothing here to rely on for that.
pub fn build_upload_verdict_packet(
    link_id: [u8; min_packet::LINK_ID_LEN],
    derived_key: &[u8; 64],
    dir: u8,
    verdict: UploadVerdict,
) -> min_packet::DataPacket {
    let plain = encode_upload_verdict(verdict);
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &plain);
    min_packet::DataPacket::new_for_link(link_id, cipher, PROPAGATION_VERDICT_CONTEXT)
}

/// The outcome of accepting one envelope on the node.
///
/// Previously this was a `bool`, and it collapsed THREE different outcomes into one value:
/// a new envelope (`true`), a duplicate and a refusal (both `false`). While the value went
/// into `tracing`, the difference was worth nothing; as soon as one must answer the
/// client by it, it becomes decisive — sending a refusal for a duplicate means
/// rejecting an upload that has in fact already been accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The envelope went into the queue.
    ///
    /// ⚠️ "Went in" ≠ "lies there": the queue caps act next, and eviction
    /// computes the weight `max(age_in_quarter_weeks, 1) × size`
    /// (`min-store::propagation::evict_heaviest`). A fresh row's age is clamped to one,
    /// so a large envelope may outweigh old small items
    /// and be deleted by the same call that accepted it. This is not counted as a refusal
    /// and is not reported to the client — there is no "did not fit" code in `LXMPeer.py:24-30`,
    /// and there is no reason to invent one within this change. A named carry:
    /// eviction right after acceptance is a silent loss, and it is cured together with
    /// **G4** (transfer limits), not here.
    Stored,
    /// The envelope already lay there (captured-replay or an honest client retry).
    /// **Not a refusal:** for the uploader the outcome is the same as `Stored`.
    Duplicate,
    /// A refusal with a named reason — it travels to the client in a reject packet.
    Rejected(UploadReject),
    /// Failure on the node side (the write to the queue failed). There is no code for this in
    /// `LXMPeer.py:24-30`, and there is no reason to invent one within this change:
    /// a named refusal is terminal (a retry of the same upload is rejected the same way), while a
    /// storage failure is not — its correct outcome is precisely a retry.
    ///
    /// ⚠️ **But here, today, silence is not read as "retry".** On the live
    /// Resource path the client has already received the node's transport Resource-proof
    /// and from it
    /// marked the row as delivered (`node.rs`, arm `r.delivered` →
    /// `outbox_mark_delivered`). So on a failed insert the sender sees
    /// "delivered" and will never retry. A named carry: while the upload
    /// is booked as `Delivered` on the transport proof, ANY silence of the node
    /// is read as success, and no refusal code cures this — it is cured
    /// where `Delivered` is booked.
    NodeFault,
}

impl IngestOutcome {
    /// Whether the envelope was accepted (new or duplicate) — what used to mean `true`.
    pub fn accepted(self) -> bool {
        matches!(self, IngestOutcome::Stored | IngestOutcome::Duplicate)
    }

    /// What to tell the uploader. `None` — there is nothing to say, and this is NOT "all
    /// is well": the only such outcome is [`IngestOutcome::NodeFault`], for which
    /// the correct client reaction is a retry, not a terminal status.
    /// Silence works as "retry" exactly since acceptance stopped
    /// being booked on the transport proof
    /// (`PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`); before that it was read
    /// as success, and therefore no code for the failure was created.
    pub fn verdict(self) -> Option<UploadVerdict> {
        match self {
            IngestOutcome::Stored | IngestOutcome::Duplicate => Some(UploadVerdict::Accepted),
            IngestOutcome::Rejected(r) => Some(UploadVerdict::Rejected(r)),
            IngestOutcome::NodeFault => None,
        }
    }

    /// The refusal reason, if the outcome is a refusal.
    pub fn reject(self) -> Option<UploadReject> {
        match self {
            IngestOutcome::Rejected(r) => Some(r),
            _ => None,
        }
    }
}

/// The acceptance policy on a propagation node (`PKT-F10b`). Assembled from
/// `config.propagation` + what is known about the SPECIFIC uploader.
#[derive(Debug, Clone, Copy)]
pub struct IngestPolicy {
    /// Require a paid envelope from everyone except those admitted by the operator.
    pub enforce_stamps: bool,
    /// PoW cost in bits (`config.propagation.stamp_cost`).
    pub stamp_cost: u32,
    /// The uploader identified itself by `LINKIDENTIFY` AND is in
    /// `allow_unstamped_from` ⇒ we do not require work from it. The caller computes it:
    /// this module has neither a Link nor a session registry.
    pub uploader_allowed_unstamped: bool,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: the uploader is admitted to the node at all.
    /// With [`crate::config::PropagationAdmission::Open`] — always `true`; with
    /// `AllowList` — only if the core hash is in `allowed_uploaders`.
    /// Checked BEFORE payment: "not admitted here" ≠ "not paid".
    pub admitted: bool,
    /// Queue cap in bytes; `0` = disabled.
    pub max_queue_bytes: i64,
    /// Cap per single recipient; `0` = disabled.
    pub max_queue_bytes_per_dest: i64,
}

impl IngestPolicy {
    /// Policy for the path where the uploader is certainly unknown (a single
    /// packet: there is no Link ⇒ and `LINKIDENTIFY` could not have happened).
    pub fn anonymous(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            enforce_stamps: cfg.enforce_stamps,
            stamp_cost: cfg.stamp_cost,
            uploader_allowed_unstamped: false,
            // A path without a Link cannot prove identity, so with
            // `AllowList` it is not admitted: a private node does not admit anonymous ones.
            admitted: cfg.admission == crate::config::PropagationAdmission::Open,
            max_queue_bytes: cfg.max_queue_bytes,
            max_queue_bytes_per_dest: cfg.max_queue_bytes_per_dest,
        }
    }

    /// The same policy, but the uploader proved the key and is admitted by the operator.
    pub fn with_allowed_uploader(mut self, allowed: bool) -> Self {
        self.uploader_allowed_unstamped = allowed;
        self
    }

    /// The same policy with an explicit admission verdict.
    pub fn with_admitted(mut self, admitted: bool) -> Self {
        self.admitted = admitted;
        self
    }
}

/// The node config + the parsed allow-list in one place: so that "who is admitted"
/// is decided by ONE function, not by three similar ones on three acceptance paths.
#[derive(Debug, Clone)]
pub struct PropagationGate {
    base: IngestPolicy,
    allow_unstamped: Vec<[u8; min_identity::ADDRESS_LEN]>,
    admission: crate::config::PropagationAdmission,
    allowed_uploaders: Vec<[u8; min_identity::ADDRESS_LEN]>,
    stamp_work: std::sync::Arc<std::sync::Mutex<StampWorkBudget>>,
}

impl PropagationGate {
    /// Gate for the `[propagation]` section: its policy, allow-lists and
    /// admission mode, with a fresh default stamp-work budget.
    pub fn from_config(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            base: IngestPolicy::anonymous(cfg),
            allow_unstamped: cfg.allow_unstamped_hashes(),
            admission: cfg.admission,
            allowed_uploaders: cfg.allowed_uploader_hashes(),
            stamp_work: std::sync::Arc::new(std::sync::Mutex::new(StampWorkBudget::default())),
        }
    }

    /// The bucket of stamp checks of this node
    /// ([`StampWorkBudget`], `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`).
    ///
    /// It lives in the gate, not as a separate argument of the three acceptance paths, for the same
    /// reason the admission lives in the gate: the lever is one per node, and three
    /// its copies would diverge. A clone of the gate shares the same bucket — the node has
    /// one core, however many copies of the policy are assembled.
    ///
    /// A poisoned lock is read via `into_inner`: the bucket is a counter, not an
    /// invariant, and there is no reason for it to fail because of someone else's panic.
    pub fn stamp_work(&self) -> std::sync::MutexGuard<'_, StampWorkBudget> {
        self.stamp_work
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the proven key is admitted. `Open` — always; `AllowList` — only from
    /// the list. The shared half of both arms (upload and sync).
    fn admits(&self, core_hash: Option<[u8; min_identity::ADDRESS_LEN]>) -> bool {
        match self.admission {
            crate::config::PropagationAdmission::Open => true,
            crate::config::PropagationAdmission::AllowList => {
                core_hash.is_some_and(|h| self.allowed_uploaders.contains(&h))
            }
        }
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE`: whether the sync admits the one who proved
    /// `verified_identity`. The sync arm calls this before checking ownership of the address.
    pub fn admits_sync(&self, verified_identity: Option<[u8; 64]>) -> bool {
        self.admits(core_hash_of(verified_identity))
    }

    /// The path without a Link: the uploader is unknown, so it pays (and with
    /// `AllowList` — not admitted, see [`IngestPolicy::anonymous`]).
    pub fn anonymous(&self) -> IngestPolicy {
        self.base
    }

    /// The uploader proved the key via `LINKIDENTIFY` (`LinkSession::
    /// verified_identity`, 64 bytes `X25519_pub ‖ Ed25519_pub`).
    ///
    /// We compare the hash of the CORE keys, not the address: there is no ML-DSA key
    /// in `LINKIDENTIFY`,
    /// and the address of a PQ-bound identity is not derived from these 64 bytes
    /// (`PublicIdentity::hash` computes it with ML-DSA). The core hash is unambiguous
    /// exactly to the extent that the proven thing — the key itself — is unambiguous.
    pub fn for_uploader(&self, verified_identity: Option<[u8; 64]>) -> IngestPolicy {
        self.for_link_uploader(verified_identity, false).0
    }

    /// [`Self::for_uploader`] with rule E of `LINK-PQ-UPGRADE` (§5.4):
    /// `classic_peer_core` — the core was bound by a classical `LINKIDENTIFY`
    /// and is a configured peer's core. Then `allow_unstamped` does not apply:
    /// a quantum attacker would otherwise pass for the peer. Admission is
    /// untouched, so the peer's own classical uploads still go in, with a
    /// stamp. The flag says whether the exception was withheld, which is the
    /// one reason of `link_identify_peer_core_classic`.
    pub fn for_link_uploader(
        &self,
        verified_identity: Option<[u8; 64]>,
        classic_peer_core: bool,
    ) -> (IngestPolicy, bool) {
        let core = core_hash_of(verified_identity);
        let listed = core.is_some_and(|h| self.allow_unstamped.contains(&h));
        let withheld = listed && classic_peer_core;
        let policy = self
            .base
            .with_allowed_uploader(listed && !withheld)
            .with_admitted(self.admits(core));
        (policy, withheld)
    }
}

/// Hash of the CORE keys from the 64 bytes of `LINKIDENTIFY` (`X25519_pub ‖ Ed25519_pub`).
/// `None` — the identity is not proven or the bytes did not parse. Shared for admission
/// and for the allow-list: both compare the same core hash, not the address (in
/// `LINKIDENTIFY` there is no ML-DSA key from which the address is computed).
fn core_hash_of(verified_identity: Option<[u8; 64]>) -> Option<[u8; min_identity::ADDRESS_LEN]> {
    verified_identity
        .and_then(|pk| min_identity::PublicIdentity::from_bytes(&pk).ok())
        .map(|id| id.hash())
}

/// The share of ONE core that the node is ready to give to checking someone else's, not yet
/// confirmed, work. A denominator, not percentages: the quantity is semantic —
/// "one sixteenth of a core", and in this form it reads the same on any machine.
const STAMP_WORK_CPU_SHARE_DENOM: f64 = 16.0;

/// Nominal cost of one envelope-stamp check, ms — **a measurement, not an estimate**.
///
/// `tests/envelope_stamp_cost_asymmetry.rs` (release, N=200, envelope 90 B):
/// p50 = **1.20 ms** on the machine of this change, **3.02 ms** on the machine that took
/// the row. The LARGER of the two is taken: an understated nominal gives an overstated
/// rate, that is, an error in the attacker's favour.
const STAMP_CHECK_NOMINAL_MS: f64 = 3.0;

/// `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: the bucket's rate — how many
/// stamp checks the node is ready to compute per second. `1000 ms / core share /
/// cost of one check` ≈ 20.8 per s.
pub const STAMP_WORK_CHECKS_PER_SEC: f64 =
    1000.0 / STAMP_WORK_CPU_SHARE_DENOM / STAMP_CHECK_NOMINAL_MS;

/// Bucket capacity, in seconds of rate (≈62 checks). Anchor — a batch of uploads
/// after a reconnect: a client idle offline uploads what accumulated
/// in a burst, and a rate without a burst would stretch it over minutes.
pub const STAMP_WORK_BURST_SECS: f64 = 3.0;

/// `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: token bucket on the **number
/// of envelope-stamp checks**, not on bytes.
///
/// # What exactly is cured
///
/// The stamp check computes a 256 000-byte workblock **before** it becomes
/// known whether the sender paid ([`crate::stamp::validate_envelope_stamp`]),
/// and the cost does not depend on the envelope size — the body folds into 32 bytes.
/// So 90 bytes of garbage from an anonymous source cost the node a whole check: the PoW asymmetry
/// for which the stamp was introduced is turned against the NON-PAYING sender.
/// Measurement: 160 garbage envelopes — 160 workblocks, 183 ms of core
/// (`tests/envelope_stamp_work_budget.rs`).
///
/// A cheap full cure does not exist and cannot: while the verdict is issued
/// after the work, the cost of ONE check cannot be cut. One can only limit
/// the **frequency**, and the bucket limits it so that a flow of any length buys
/// no more than a burst.
///
/// # Why a bucket, not a key by source
///
/// A key by source address is cheaper, but degrades under rotation — the boundary
/// already named `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`: on
/// `auto_iface` the attacker chooses the address. The bucket is global precisely because
/// it protects a resource the node has only one of — the core.
///
/// # The price of the cure, named honestly
///
/// Under the flow an honest anonymous upload gets `0xF6`
/// ([`UploadReject::Throttled`], "you are too frequent, try later") instead of acceptance.
/// This is a refusal, not a loss: the code is not terminal, a retry is legitimate.
/// An uploader admitted by the operator (`allow_unstamped_from`) does not pay at all
/// and does not touch the bucket — `must_pay` is `false` for it.
///
/// `per_sec == 0.0` — the rate is removed ([`Self::unlimited`]): the counterfactual arm
/// of the measurement and an emergency switch, by the same device as
/// [`crate::resource_budget::GlobalRxBudget`].
#[derive(Debug, Clone, Copy)]
pub struct StampWorkBudget {
    tokens: f64,
    per_sec: f64,
    cap: f64,
    /// `None` — the bucket has not seen a clock yet: the first upload sets the reference.
    last_ms: Option<i64>,
    refused: u64,
}

impl Default for StampWorkBudget {
    fn default() -> Self {
        Self::new(STAMP_WORK_CHECKS_PER_SEC, STAMP_WORK_BURST_SECS)
    }
}

impl StampWorkBudget {
    /// A bucket with rate `per_sec` checks/s and capacity `burst_secs` seconds
    /// of this rate. It starts full — the node loads ready to absorb a batch.
    pub fn new(per_sec: f64, burst_secs: f64) -> Self {
        let cap = per_sec * burst_secs;
        Self {
            tokens: cap,
            per_sec,
            cap,
            last_ms: None,
            refused: 0,
        }
    }

    /// The bucket is removed: the stamp check is always computed.
    pub fn unlimited() -> Self {
        Self::new(0.0, 0.0)
    }

    /// `true` when the rate is removed (`per_sec == 0.0`).
    pub fn is_unlimited(&self) -> bool {
        self.per_sec == 0.0
    }

    /// Take the right to compute ONE workblock. `false` ⇒ no right, and the caller
    /// must refuse BEFORE the work, otherwise the bucket is meaningless.
    ///
    /// The clock here is the caller's `unix_ms`, that is, NOT monotonic: a step back
    /// gives no refill (`max(0)`), and does not rewind the bucket.
    pub fn try_spend(&mut self, now_ms: i64) -> bool {
        if self.is_unlimited() {
            return true;
        }
        let last = *self.last_ms.get_or_insert(now_ms);
        let elapsed_secs = (now_ms - last).max(0) as f64 / 1000.0;
        self.last_ms = Some(now_ms);
        self.tokens = (self.tokens + elapsed_secs * self.per_sec).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return true;
        }
        self.refused = self.refused.saturating_add(1);
        false
    }

    /// How many checks the bucket rejected over its life. A counter of what was examined:
    /// zero refusals with a live bucket means "there was no flow", not "the bucket
    /// does not work" — and this can be told apart only by this number.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// The remaining right, in checks.
    pub fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// Capacity of the throttle map: on inserting a new identity, expired buckets are swept
/// out. An identity enters the map only when proven
/// (`LINKIDENTIFY` over an established Link), so filling it costs
/// handshakes, not for free; but we bound the map anyway, so that
/// an enabled throttle does not itself become a memory leak.
const THROTTLE_MAP_CAP: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct ThrottleBucket {
    rejects: u32,
    window_start: f64,
}

/// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): a refusal counter for a **proven
/// identity** with a sliding window. After `after` refusals within the `window`
/// seconds the identity counts as throttled, and both arms (upload and sync)
/// answer it with `0xF6` until the window expires.
///
/// Fed by upload refusals; checked on both arms. The key is the hash of the CORE
/// keys: the anonymous path (without a Link) is not throttled at all — it has no
/// identity, and it is held back by stamps and the global budget.
///
/// ⚠️ This is an **operator tool**, not an anti-DoS measure: a new identity is free and
/// resets the counter (see [`crate::config::PropagationConfig::
/// throttle_after_rejects`]). `after == 0` — disabled.
#[derive(Debug)]
pub struct PropagationThrottle {
    after: u32,
    window: f64,
    seen: std::collections::HashMap<[u8; min_identity::ADDRESS_LEN], ThrottleBucket>,
}

impl PropagationThrottle {
    /// `after` refusals within a `window_secs` window ⇒ throttle. `after == 0` —
    /// disabled.
    pub fn new(after: u32, window_secs: f64) -> Self {
        Self {
            after,
            window: window_secs,
            seen: std::collections::HashMap::new(),
        }
    }

    /// Throttle with `throttle_after_rejects` refusals within `throttle_secs`.
    pub fn from_config(cfg: &crate::config::PropagationConfig) -> Self {
        Self::new(cfg.throttle_after_rejects, cfg.throttle_secs as f64)
    }

    /// `true` when `after == 0`: no identity is ever throttled.
    pub fn is_disabled(&self) -> bool {
        self.after == 0
    }

    /// Record a refusal of a proven identity. No-op with the throttle disabled or
    /// an unproven identity. The window slides: a refusal older than the window resets the count.
    pub fn record_reject(&mut self, verified_identity: Option<[u8; 64]>, now: f64) {
        if self.is_disabled() {
            return;
        }
        let Some(core) = core_hash_of(verified_identity) else {
            return;
        };
        if self.seen.len() >= THROTTLE_MAP_CAP && !self.seen.contains_key(&core) {
            let w = self.window;
            self.seen.retain(|_, b| now - b.window_start <= w);
        }
        let bucket = self.seen.entry(core).or_insert(ThrottleBucket {
            rejects: 0,
            window_start: now,
        });
        if now - bucket.window_start > self.window {
            bucket.rejects = 0;
            bucket.window_start = now;
        }
        bucket.rejects = bucket.rejects.saturating_add(1);
    }

    /// Whether the identity is throttled now: ≥ `after` refusals in the live window.
    pub fn is_throttled(&self, verified_identity: Option<[u8; 64]>, now: f64) -> bool {
        if self.is_disabled() {
            return false;
        }
        let Some(core) = core_hash_of(verified_identity) else {
            return false;
        };
        self.seen
            .get(&core)
            .is_some_and(|b| now - b.window_start <= self.window && b.rejects >= self.after)
    }
}

/// Lifetime of a queued envelope, counted from local receipt: LXMF
/// `MESSAGE_EXPIRY`, 30 days. The TTL-GC of the queue uses it.
pub const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// `PROP-SEEN-TABLE`: how long the node remembers an envelope that left its
/// queue (delivered or expired). 60 days, `2 × PROP_TTL_MS` — decided
/// 2026-09-19 (design `PROP-PEER-SYNC`).
///
/// Why not shorter than twice the queue TTL: a queue row's age counts from
/// LOCAL receipt and restarts on every hop (the envelope carries no creation
/// time), so a copy can circulate longer than one queue lifetime, and a seen
/// window shorter than that lets an old copy come back as new mail (risk R6).
pub const SEEN_TTL_MS: i64 = 2 * PROP_TTL_MS;
const _: () = assert!(
    SEEN_TTL_MS >= 2 * PROP_TTL_MS,
    "the seen table must outlive two queue lifetimes"
);

/// `transient_id` of the envelope — the first 16 bytes of the `SHA-256` of its bytes
/// (design `PROP-PEER-SYNC`).
///
/// A function of the BYTES ALONE, and the whole layer 3 rests on this: on every node of the chain
/// the same envelope gets the same id with no agreement at all,
/// so the queue dedup and the seen-table recognise an echo that came by a roundabout path.
pub fn transient_id_of(envelope_bytes: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(envelope_bytes);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&hash[..16]);
    tid
}

/// C-S2 SEC-3: store the propagation envelope in the queue opaque (without decrypting it).
/// `tid` is deterministic = the first 16B of SHA-256(envelope) → duplicates
/// (captured-replay) are deduplicated at the propagation level.
///
/// Returns [`IngestOutcome`], not `bool`: the refusal now has an addressee
/// (`PKT-F10b-UPLOAD-REJECT-SILENT`), and "duplicate" and "not paid" come apart.
///
/// Order of checks — from cheap to expensive: header parsing (microseconds) →
/// payment (one workblock, single-digit ms) → write. The reverse order would give
/// a free CPU-DoS: making the node compute a PoW check of garbage.
///
/// `work` — the [`StampWorkBudget`] bucket: the order "cheap before expensive"
/// by itself does not close the free CPU-DoS, because the expensive part is still
/// computed for EVERY envelope that reached payment.
/// (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`).
pub fn ingest_propagation_envelope(
    store: &Store,
    envelope_bytes: &[u8],
    now_ms: i64,
    policy: IngestPolicy,
    work: &mut StampWorkBudget,
) -> IngestOutcome {
    use min_crypto::propagation::parse_envelope_outer;

    let outer = match parse_envelope_outer(envelope_bytes) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = ?e, "propagation envelope parse_outer failed");
            return IngestOutcome::Rejected(UploadReject::InvalidData);
        }
    };

    // `PROP-NO-ADMISSION-NO-THROTTLE`: admission comes BEFORE payment. "Not admitted here"
    // is rejected before any work on the stamp, with its own code:
    // a stranger at a private node has no reason to pay — it would be rejected anyway.
    if !policy.admitted {
        tracing::warn!(
            dest = %hex::encode(outer.dest_hash),
            "propagation ingest: uploader not on the admission allow-list — drop (NotAdmitted)"
        );
        return IngestOutcome::Rejected(UploadReject::NotAdmitted);
    }

    // `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE`: dedup comes BEFORE payment.
    // A repeat of an already accepted envelope is distinguishable by one SHA-256 over its bytes and
    // one index `SELECT`, whereas the stamp check costs a whole
    // workblock (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: 2.78 ms on
    // 90 bytes). The order skips nothing: the queue holds only what has already passed
    // payment, so a "duplicate" here cannot be an unpaid envelope, and an unpaid one
    // cannot be a duplicate.
    let tid = transient_id_of(envelope_bytes);
    match store.propagation_contains(&tid) {
        Ok(true) => return IngestOutcome::Duplicate,
        Ok(false) => {}
        // We could not ask — we do not pass a guess off as a fact: we go the common path,
        // where the same row is caught by `ON CONFLICT(transient_id) DO NOTHING`.
        Err(e) => tracing::warn!(error = %e, "propagation_contains before payment failed"),
    }
    // `PROP-SEEN-TABLE`: the same envelope that already left the queue by the
    // end of its life (delivered, or expired) is an echo, not new mail — the
    // live queue alone forgot it the moment the row was deleted. Same place
    // as the queue check: before the stamp, for the same reason.
    //
    // A failed lookup is NOT waved through: unlike the queue there is no
    // conflict clause behind it to catch the repeat, and storing a
    // delivered envelope again delivers it twice. Silence (`NodeFault`) reads
    // as "retry" to the uploader.
    match store.propagation_seen_contains(&tid) {
        Ok(true) => return IngestOutcome::Duplicate,
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "propagation_seen_contains failed before the stamp");
            return IngestOutcome::NodeFault;
        }
    }

    // Payment is required only if the operator did not admit this uploader.
    let must_pay = policy.enforce_stamps && !policy.uploader_allowed_unstamped;
    if must_pay {
        // `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: the right to compute a
        // workblock is taken BEFORE the workblock itself. Otherwise the order "cheap
        // before expensive" protects only against repeats: fresh garbage has its own
        // hash, dedup lets it through, and the expensive part is computed for each one.
        if !work.try_spend(now_ms) {
            tracing::warn!(
                refused = work.refused(),
                per_sec = STAMP_WORK_CHECKS_PER_SEC,
                "propagation ingest: stamp check budget exhausted — 0xF6 before work"
            );
            return IngestOutcome::Rejected(UploadReject::Throttled);
        }
        if !crate::stamp::validate_envelope_stamp(envelope_bytes, policy.stamp_cost) {
            tracing::warn!(
                version = outer.version,
                stamped = outer.stamp.is_some(),
                cost = policy.stamp_cost,
                "propagation ingest: envelope without a valid envelope stamp — drop (PKT-F10b)"
            );
            return IngestOutcome::Rejected(UploadReject::InvalidStamp);
        }
    }

    let stored = match store.propagation_store(&tid, &outer.dest_hash, envelope_bytes, now_ms, None)
    {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(error = %e, "propagation_store (envelope) failed");
            return IngestOutcome::NodeFault;
        }
    };

    // Caps are applied AFTER the insert (a port of `clean_message_store`): the decision
    // "who is surplus" is taken by weight over the whole queue, including the newcomer —
    // otherwise fresh flood would always win over old honest rows.
    //
    // `PROP-EVICT-AFTER-ACCEPT-SILENT`: this same call may carry off the newcomer
    // itself — a fresh row's age in the weight is clamped to one, so the weight
    // reduces to size, and a large envelope outweighs old small items. The
    // policy itself is right and stays untouched: if we protected the newcomer from the contest,
    // a flooder would evict honest old rows guaranteed. What was wrong here was
    // the OUTCOME — `Stored` was returned regardless of whether the envelope survived
    // eviction. Hence we cure not the eviction but the answer to the client.
    if stored {
        match store.propagation_evict_to_fit(
            now_ms,
            policy.max_queue_bytes,
            policy.max_queue_bytes_per_dest,
        ) {
            Ok(n) if n > 0 => {
                tracing::info!(evicted = n, "propagation queue: evicted by the ceiling")
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "propagation_evict_to_fit failed"),
        }
        // We ask the store rather than count from the returned number: it could have deleted
        // other rows, ours, or both at once — this cannot be told apart by the counter
        // alone.
        match store.propagation_contains(&tid) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    tid = %hex::encode(tid),
                    size = envelope_bytes.len(),
                    "propagation ingest: envelope evicted by the same call that accepted it — \
                        refusal instead of silence"
                );
                return IngestOutcome::Rejected(UploadReject::QueueFull);
            }
            // We could not ask — we do not pass a guess off as a fact: silence
            // (`NodeFault`) the client reads as "retry", and a false `Stored` would
            // cost it the message.
            Err(e) => {
                tracing::warn!(error = %e, "propagation_contains after eviction failed");
                return IngestOutcome::NodeFault;
            }
        }
    }
    if stored {
        IngestOutcome::Stored
    } else {
        IngestOutcome::Duplicate
    }
}

/// Store a batch of raw LXMF wire messages in the propagation queue.
/// Unparseable messages are skipped (warn). With `enforce_stamps`
/// messages with an invalid stamp-PoW are dropped (SEC-2). Duplicates
/// (by `transient_id`) are ignored. Returns the number of NEW stored ones.
///
/// ⚠️ **There are NO production calls** (checked by grep over the whole workspace,
/// 2026-07-30): the only callers are `#[cfg(test)]` of this same file.
/// The production path of the plain batch was removed under CC-1 (`handlers.rs`:
/// "legacy propagation batch (without envelope) — drop"), and the live envelope does not
/// reach here. The function
/// is kept as the only consumer of the byte-exact port of `crate::stamp`
/// (cross-tested against golden from the real python-LXMF) — there is no reason to delete it
/// together with this coverage, but **one must not build plans on it**:
/// the anti-spam premise that broadcast stamp-PoW can reuse this function
/// ("the main ready lever") is false for exactly that reason (`PKT-F10`).
pub fn ingest_propagation_batch(
    store: &Store,
    messages: &[Vec<u8>],
    now_ms: i64,
    enforce_stamps: bool,
) -> usize {
    // SEC: a cap on the batch size — otherwise a client could feed the propagation node
    // a batch of hundreds of thousands of messages (parse+insert of each = CPU/IO DoS).
    const MAX_BATCH_INGEST: usize = 512;
    if messages.len() > MAX_BATCH_INGEST {
        tracing::warn!(
            total = messages.len(),
            cap = MAX_BATCH_INGEST,
            "propagation ingest: batch truncated (flood guard)"
        );
    }
    let messages = &messages[..messages.len().min(MAX_BATCH_INGEST)];
    let mut stored = 0usize;
    for raw in messages {
        if enforce_stamps && !crate::stamp::validate_pn_stamp(raw, crate::stamp::MIN_ACCEPTED_COST)
        {
            tracing::warn!("propagation ingest: invalid LXMF stamp-PoW — drop (SEC-2 enforce)");
            continue;
        }
        let parsed = match min_lxmf::parse(raw) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "propagation ingest: unparseable LXMF — skip");
                continue;
            }
        };
        let tid = min_lxmf::transient_id(raw);
        match store.propagation_store(&tid, &parsed.destination_hash, raw, now_ms, None) {
            Ok(true) => stored += 1,
            Ok(false) => {} // duplicate — idempotent
            Err(e) => {
                tracing::warn!(error = %e, "propagation_store failed");
            }
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    fn dest_hash(recipient: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&recipient.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    #[test]
    fn ingest_stores_dedups_and_groups_by_dest() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let carol_d = dest_hash(&carol);

        let m1 = min_lxmf::build(&alice, bob_d, 1.0, b"to-bob-1");
        let m2 = min_lxmf::build(&alice, bob_d, 2.0, b"to-bob-2");
        let m3 = min_lxmf::build(&alice, carol_d, 3.0, b"to-carol");

        // Distinct received_at_ms → deterministic FIFO (secondary
        // sorting by transient_id would fire only on an equal
        // received_at_ms — hash order, not insertion order.
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m1), 1000, false),
            1
        );
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m2), 1001, false),
            1
        );
        assert_eq!(ingest_propagation_batch(&store, &[m3], 1002, false), 1);
        // Repeated ingest — dedup by transient_id, zero new.
        let dup = ingest_propagation_batch(&store, &[m1.clone(), m2.clone()], 2000, false);
        assert_eq!(dup, 0);

        // Grouping by recipient + FIFO by receive time.
        let bob_q = store.propagation_list_for_dest(&bob_d).unwrap();
        assert_eq!(bob_q.len(), 2);
        assert_eq!(bob_q[0].payload, m1); // received_at_ms 1000 < 1001
        assert_eq!(bob_q[1].payload, m2);
        assert!(bob_q[0].stamp_value.is_none()); // SEC-2 accept-all
        assert_eq!(store.propagation_list_for_dest(&carol_d).unwrap().len(), 1);
    }

    #[test]
    fn ingest_skips_unparseable_keeps_valid() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let good = min_lxmf::build(&alice, dest_hash(&bob), 1.0, b"ok");
        let garbage = vec![0u8; 8]; // shorter than an LXMF header → parse Err

        let n = ingest_propagation_batch(&store, &[garbage, good.clone()], 500, false);
        assert_eq!(n, 1);
        assert_eq!(
            store
                .propagation_list_for_dest(&dest_hash(&bob))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn enforce_stamps_drops_unstamped_messages() {
        // SEC-2: with enforce_stamps an ordinary LXMF message WITHOUT a valid
        // PoW-stamp is dropped (the last 32B are treated as the stamp,
        // the PoW almost certainly did not match). accept-all (false) — stores.
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let unstamped = min_lxmf::build(&alice, bob_d, 1.0, b"no-stamp-here");

        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&unstamped), 100, true),
            0,
            "enforce=true must drop a message without a valid stamp"
        );
        assert!(store.propagation_list_for_dest(&bob_d).unwrap().is_empty());

        assert_eq!(
            ingest_propagation_batch(&store, &[unstamped], 101, false),
            1,
            "enforce=false (accept-all) stores as before"
        );
        assert_eq!(store.propagation_list_for_dest(&bob_d).unwrap().len(), 1);
    }
}

/// `PKT-F10b`: the envelope acceptance policy on a propagation node.
///
/// The envelopes here are real (`min_ratchet::offline_envelope`), not stubs:
/// the path is checked end to end — from the version on the wire to the write into the queue.
#[cfg(test)]
mod ingest_policy_tests {
    use super::*;
    use crate::config::PropagationConfig;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    /// A cheap cost: the test must compute in milliseconds. The production 13
    /// is measured separately — this is not the place to measure the price.
    const COST: u32 = 4;

    fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 1568]) {
        let bob = PrivateIdentity::generate();
        let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        (bob, dest, ek)
    }

    /// An unpaid envelope `ver=3` — exactly what a client sends with
    /// `upload_auth = "identify"`.
    fn unstamped_envelope(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=3")
    }

    /// A paid envelope `ver=4`: body + work over its final bytes —
    /// the same sequence as in production (`try_pq_offline_propagation`).
    fn stamped_envelope(
        bob: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        body: &[u8],
        cost: u32,
    ) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=4 body");
        let material = crate::stamp::envelope_stamp_material(&envelope);
        envelope.extend_from_slice(&crate::stamp::generate_envelope_stamp(&material, cost));
        envelope
    }

    fn enforcing_config() -> PropagationConfig {
        PropagationConfig {
            enforce_stamps: true,
            stamp_cost: COST,
            ..Default::default()
        }
    }

    #[test]
    fn unstamped_envelope_is_rejected_when_work_is_required() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"free ride");
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp),
            "ver=3 from a stranger = entry without payment, and the reason is named"
        );
        assert!(store.propagation_list_for_dest(&dest).unwrap().is_empty());
    }

    #[test]
    fn stamped_envelope_is_accepted_and_stored_byte_identical() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"paid up", COST);
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        let q = store.propagation_list_for_dest(&dest).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(
            q[0].payload, envelope,
            "the envelope is stored whole, together with the stamp: the recipient must be \
                delivered exactly the bytes that arrived"
        );
    }

    /// `PROP-EVICT-AFTER-ACCEPT-SILENT`: eviction may carry off the envelope with the SAME
    /// call that accepted it (a fresh row's age in the weight is clamped to one,
    /// so the weight = size). Before the fix the function still answered `Stored`, and the
    /// client — after the unit 1 — would read it as `Accepted`, that is, "lies on the node",
    /// although nothing lies there.
    ///
    /// The eviction policy is NOT changed by this: the newcomer must take part in the
    /// contest of weights, otherwise a flooder would evict honest old
    /// rows guaranteed. Only the truthfulness of the outcome changes.
    #[test]
    fn an_envelope_evicted_by_the_call_that_accepted_it_is_refused_not_stored() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
        let gate = PropagationGate::from_config(&PropagationConfig {
            // A cap certainly smaller than the envelope ⇒ eviction will carry off exactly it:
            // there are no other rows in the queue at all.
            max_queue_bytes: 512,
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::QueueFull),
            "no envelope in the queue — so `Stored` cannot be either"
        );
        assert!(
            store.propagation_list_for_dest(&dest).unwrap().is_empty(),
            "and the store confirms: it did not land"
        );
    }

    /// A control arm for the previous one: the same envelope, the same path, only
    /// ONE lever changed — the queue cap. Without it the "answer QueueFull" change would pass
    /// the test by answering a refusal always.
    #[test]
    fn the_same_envelope_is_stored_when_the_ceiling_fits_it() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
        let gate = PropagationGate::from_config(&PropagationConfig {
            max_queue_bytes: 1024 * 1024,
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// Paying less than requested does not count as payment — otherwise the operator's
    /// cost cap would mean nothing.
    #[test]
    fn cheaper_stamp_is_rejected() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"underpaid", 1);
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: true,
            stamp_cost: 20,
            ..Default::default()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp)
        );
    }

    /// The operator admitted a specific key ⇒ its `ver=3` is accepted. This is exactly
    /// what the second arm `upload_auth` pays with — metadata, not work.
    #[test]
    fn allow_listed_uploader_pays_with_its_name() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"known uploader");

        let uploader = PrivateIdentity::generate();
        let pubkey64 = uploader.public_bytes();
        let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
            .unwrap()
            .hash();
        let gate = PropagationGate::from_config(&PropagationConfig {
            allow_unstamped_from: vec![hex::encode(core_hash)],
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(Some(pubkey64)),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored,
            "an operator-admitted uploader uploads without work"
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// `LINK-PQ-UPGRADE` rule E (§5.4): the listed core bound classically AND
    /// being a configured peer's core loses the stamp exception — and nothing
    /// else: it is still admitted. Either condition alone keeps the exception.
    /// Counterfactual 10 (rule E off) turns the first arm red.
    #[test]
    fn rule_e_withholds_only_the_stamp_exception_of_a_classic_peer_core() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"peer as a client");

        let peer = PrivateIdentity::generate();
        let pubkey64 = peer.public_bytes();
        let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
            .unwrap()
            .hash();
        let gate = PropagationGate::from_config(&PropagationConfig {
            allow_unstamped_from: vec![hex::encode(core_hash)],
            ..enforcing_config()
        });

        let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), true);
        assert!(withheld, "listed + classic peer core: withheld");
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                policy,
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp),
            "the peer core pays a stamp on a classical Link"
        );

        let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), false);
        assert!(!withheld);
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                policy,
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored,
            "control: not a peer core — the exception holds"
        );

        let stranger = PrivateIdentity::generate();
        let (_, withheld) = gate.for_link_uploader(Some(stranger.public_bytes()), true);
        assert!(
            !withheld,
            "not listed: nothing to withhold, nothing counted"
        );
    }

    /// Proving the key is not enough — one must be on the list. Otherwise `LINKIDENTIFY` would be
    /// not a pass, but a way to bypass payment: anyone can claim to be someone.
    #[test]
    fn identified_but_unlisted_uploader_still_pays() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"stranger with a name");

        let stranger = PrivateIdentity::generate();
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp)
        );
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE`: a private node (`AllowList`) rejects a
    /// stranger BEFORE payment, while `Open` accepts the same PAID envelope —
    /// the scene has exactly one lever (membership in the list), payment is taken out
    /// of the equation.
    #[test]
    fn admission_allowlist_refuses_the_unlisted_before_payment() {
        let store_open = Store::open_in_memory().unwrap();
        let store_priv = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();

        let member = PrivateIdentity::generate();
        let member_core = hex::encode(
            min_identity::PublicIdentity::from_bytes(&member.public_bytes())
                .unwrap()
                .hash(),
        );
        let stranger = PrivateIdentity::generate();
        // The envelope is PAID: had the refusal been InvalidStamp, it would not have fired —
        // so the red "NotAdmitted" answers for admission, not for payment.
        let envelope = stamped_envelope(&bob, dest, b"paid but unlisted", COST);

        // Counterfactual — Open: the same stranger with the same envelope is accepted.
        let open = PropagationGate::from_config(&enforcing_config());
        assert_eq!(
            ingest_propagation_envelope(
                &store_open,
                &envelope,
                1000,
                open.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Stored,
            "Open admits everyone — a stranger's paid envelope is stored"
        );

        // Product — AllowList with one member.
        let private = PropagationGate::from_config(&PropagationConfig {
            admission: crate::config::PropagationAdmission::AllowList,
            allowed_uploaders: vec![member_core],
            ..enforcing_config()
        });
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Rejected(UploadReject::NotAdmitted),
            "a private node does not admit a stranger even though the envelope is paid"
        );
        // The anonymous path (there is no Link ⇒ no identity) is not admitted either.
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::NotAdmitted),
            "a private node does not admit an anonymous one"
        );
        // A list member is admitted; the paid envelope is stored.
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.for_uploader(Some(member.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Stored,
            "a list member passes admission"
        );
        assert_eq!(
            store_priv.propagation_list_for_dest(&dest).unwrap().len(),
            1
        );
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): N refusals in a row from one
    /// identity → `0xF6`, and on expiry of the window the throttle is lifted. The composition
    /// is exactly the one in `node_loop`: an ingest refusal feeds the counter, the next
    /// request reads it.
    #[test]
    fn throttle_after_n_rejects_then_clears_after_window() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let uploader = PrivateIdentity::generate();
        let vi = Some(uploader.public_bytes());
        let gate = PropagationGate::from_config(&enforcing_config());

        // after=3, window 60 s.
        let mut throttle = PropagationThrottle::new(3, 60.0);

        // Three unpaid uploads in a row: each is rejected and feeds the counter.
        for i in 0..3 {
            assert!(
                !throttle.is_throttled(vi, 0.0),
                "up to the threshold ({i}) not yet throttled"
            );
            let envelope = unstamped_envelope(&bob, dest, b"free ride");
            let ingest = ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(vi),
                &mut StampWorkBudget::unlimited(),
            );
            assert!(ingest.reject().is_some(), "an unpaid envelope is rejected");
            throttle.record_reject(vi, 0.0);
        }

        // The threshold is reached — the next request is throttled (both arms read this).
        assert!(
            throttle.is_throttled(vi, 0.0),
            "3 refusals in the window ⇒ 0xF6"
        );
        // The window has expired — the throttle is lifted.
        assert!(
            !throttle.is_throttled(vi, 61.0),
            "past the window the throttle is lifted (TTL)"
        );
    }

    /// A disabled throttle and the anonymous path are no-ops: `after = 0` never throttles,
    /// and without a proven identity there is nothing to throttle (the anonymous one is held back
    /// by stamps and the budget).
    #[test]
    fn throttle_disabled_and_anonymous_are_noops() {
        let uploader = PrivateIdentity::generate();
        let vi = Some(uploader.public_bytes());

        // Disabled (after=0): however much it is fed — it does not throttle.
        let mut off = PropagationThrottle::new(0, 60.0);
        assert!(off.is_disabled());
        for _ in 0..100 {
            off.record_reject(vi, 0.0);
        }
        assert!(!off.is_throttled(vi, 0.0), "after=0 never throttles");

        // Enabled, but there is no identity — record and is_throttled are both no-ops.
        let mut on = PropagationThrottle::new(1, 60.0);
        for _ in 0..100 {
            on.record_reject(None, 0.0);
        }
        assert!(
            !on.is_throttled(None, 0.0),
            "an anonymous one is not throttled"
        );
    }

    /// `enforce_stamps = false` — a node without anti-spam. A valid configuration
    /// (and exactly what was before `PKT-F10b`), therefore checked explicitly.
    #[test]
    fn disabled_enforcement_accepts_unstamped() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"open node");
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            ..Default::default()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
    }

    /// The cap is applied at the ingest itself, not only by a timer: otherwise
    /// between sweeps the queue grows without bound — and the flooder needs exactly this
    /// interval.
    #[test]
    fn per_dest_cap_is_applied_at_ingest() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        // An envelope ≈1.7 KB (ML-KEM ct) ⇒ a 4 KB cap holds two of them.
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            max_queue_bytes_per_dest: 4096,
            ..Default::default()
        });

        for i in 0..5u8 {
            let envelope = unstamped_envelope(&bob, dest, &[b'a' + i; 32]);
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000 + i as i64,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited(),
            );
        }

        let total: i64 = store
            .propagation_list_for_dest(&dest)
            .unwrap()
            .iter()
            .map(|e| e.payload.len() as i64)
            .sum();
        assert!(
            total <= 4096,
            "the recipient's queue held under the ceiling: {total} B"
        );
        assert!(
            !store.propagation_list_for_dest(&dest).unwrap().is_empty(),
            "eviction must not empty the queue entirely"
        );
    }

    /// A repeated upload of the same envelope is **not a refusal**. Before the
    /// decomposition of `bool`
    /// both outcomes were `false`, and the signal would reject every honest
    /// retransmission of a client that simply did not wait for the proof.
    #[test]
    fn a_repeated_upload_is_a_duplicate_and_never_a_refusal() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"sent twice", COST);
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        let second = ingest_propagation_envelope(
            &store,
            &envelope,
            1001,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited(),
        );
        assert_eq!(second, IngestOutcome::Duplicate);
        assert!(second.accepted(), "the duplicate is accepted, not rejected");
        assert_eq!(
            second.reject(),
            None,
            "there is no reason to refuse the duplicate"
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// Garbage instead of an envelope is also a named refusal, but with another code: the client
    /// must distinguish "your bytes are not an envelope" from "your envelope is not paid".
    #[test]
    fn bytes_that_are_not_an_envelope_are_refused_as_invalid_data() {
        let store = Store::open_in_memory().unwrap();
        let gate = PropagationGate::from_config(&enforcing_config());
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &[0xC0, 0x00, 0x01],
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidData)
        );
    }
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT`: the codec of the refusal signal in the upload.
#[cfg(test)]
mod upload_verdict_tests {
    use super::*;

    /// The numbers are checked against `LXMPeer.py:24-30` — not "some two free bytes".
    #[test]
    fn reject_codes_are_the_same_numbers_lxmf_uses() {
        assert_eq!(UploadReject::InvalidData.to_byte(), 0xF4);
        assert_eq!(UploadReject::InvalidStamp.to_byte(), 0xF5);
        assert_eq!(
            UploadReject::from_byte(0xF4),
            Some(UploadReject::InvalidData)
        );
        assert_eq!(
            UploadReject::from_byte(0xF5),
            Some(UploadReject::InvalidStamp)
        );
        // `ERROR_THROTTLED` (`0xF6`) is now ported — the mechanism created it
        // `PROP-NO-ADMISSION-NO-THROTTLE`.
        assert_eq!(UploadReject::Throttled.to_byte(), 0xF6);
        assert_eq!(UploadReject::from_byte(0xF6), Some(UploadReject::Throttled));
    }

    #[test]
    fn verdict_body_is_version_then_code_and_round_trips() {
        assert_eq!(
            encode_upload_verdict(UploadVerdict::Rejected(UploadReject::InvalidStamp)),
            [0x01, 0xF5]
        );
        assert_eq!(
            decode_upload_verdict(&[0x01, 0xF5]),
            Some(UploadVerdict::Rejected(UploadReject::InvalidStamp))
        );
        assert_eq!(encode_upload_verdict(UploadVerdict::Accepted), [0x01, 0x01]);
        assert_eq!(
            decode_upload_verdict(&[0x01, 0x01]),
            Some(UploadVerdict::Accepted)
        );
        // A foreign version / foreign length / unknown code — we stay silent, we do not guess.
        assert_eq!(decode_upload_verdict(&[0x02, 0xF5]), None);
        assert_eq!(decode_upload_verdict(&[0x01, 0xF5, 0x00]), None);
        assert_eq!(decode_upload_verdict(&[0x01]), None);
        assert_eq!(decode_upload_verdict(&[0x01, 0x00]), None);
    }

    /// The accept code must not coincide with any code of the LXMF error table —
    /// including `ERROR_THROTTLED` (`0xF6`), now ported. Without this arm
    /// "accepted" and "held" would someday arrive as one byte.
    #[test]
    fn the_accept_code_cannot_collide_with_any_lxmf_error_code() {
        for err in [0xF4u8, 0xF5, 0xF6] {
            assert_ne!(
                PROP_VERDICT_ACCEPTED, err,
                "the accept code took the place of the LXMF error code"
            );
        }
        // `ERROR_THROTTLED` is now parsed as a refusal, not as "accepted".
        assert_eq!(
            UploadVerdict::from_byte(0xF6),
            Some(UploadVerdict::Rejected(UploadReject::Throttled)),
        );
        // Our own range is narrow (`0x01` accept, `0x02` queue full,
        // `0x03` not admitted), and a collision inside it would read as
        // "accepted" on a refusal. The list — all refusal variants; a new one must
        // fall under this arm.
        for reject in [
            UploadReject::QueueFull,
            UploadReject::NotAdmitted,
            UploadReject::InvalidData,
            UploadReject::InvalidStamp,
            UploadReject::Throttled,
        ] {
            assert_ne!(
                PROP_VERDICT_ACCEPTED,
                reject.to_byte(),
                "the accept code matched the refusal code {reject:?}"
            );
            assert_eq!(
                UploadVerdict::from_byte(reject.to_byte()),
                Some(UploadVerdict::Rejected(reject)),
                "a refusal code must be parsed as a refusal, not as an acceptance"
            );
        }
    }

    /// A control arm for the choice of the byte `0x12`: it must not coincide with any
    /// context that `handlers::handle_incoming_link_data` parses —
    /// otherwise the verdict would go into another demux branch.
    #[test]
    fn verdict_context_collides_with_nothing_the_link_dispatch_knows() {
        let known = [
            min_packet::CONTEXT_NONE,
            min_packet::CONTEXT_RATCHET,
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            min_packet::CONTEXT_KEEPALIVE,
            min_packet::CONTEXT_LINKCLOSE,
            min_packet::LRRTT_CONTEXT,
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            min_packet::request::REQUEST_CONTEXT,
            min_packet::request::RESPONSE_CONTEXT,
            min_packet::channel::CHANNEL_CONTEXT,
        ];
        assert!(!known.contains(&PROPAGATION_VERDICT_CONTEXT));
        // The Resource range is parsed before the demux — by `is_resource_context`.
        assert!(!crate::resource_session::is_resource_context(
            PROPAGATION_VERDICT_CONTEXT
        ));
    }

    /// The packet must be readable by exactly the same `open_link` that its reader
    /// the client uses — and in the opposite direction (the sender's `dir`).
    #[test]
    fn verdict_packet_opens_with_the_peers_directional_key() {
        let link_id = [0x7Au8; min_packet::LINK_ID_LEN];
        let dk = [0x5Cu8; 64];
        for verdict in [
            UploadVerdict::Rejected(UploadReject::InvalidStamp),
            UploadVerdict::Accepted,
        ] {
            let pkt =
                build_upload_verdict_packet(link_id, &dk, min_crypto::LINK_DIR_RESPONDER, verdict);
            assert_eq!(pkt.context, PROPAGATION_VERDICT_CONTEXT);
            let (_flags, plain) = min_crypto::open_link(
                &dk,
                &link_id,
                min_crypto::LINK_DIR_RESPONDER,
                &pkt.encrypted_token,
            )
            .expect("the client opens the verdict with the key of the same Link");
            assert_eq!(decode_upload_verdict(&plain), Some(verdict));
        }
    }
}
