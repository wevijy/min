// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F4: per-node registry of MLS groups + pending-invite state machine.
//!
//! Unlike [`crate::ratchet_session::RatchetRegistry`] (1:1 PQXDH/MLS handshake sessions),
//! `GroupRegistry` holds **groups of N≥2 members** and
//! **long-lived singleton-Identity** per node — this is load-bearing for
//! Welcome decode (the private init-key of a KeyPackage lives in
//! `Identity.provider.storage()`; a per-handshake Identity would break Bob,
//! who generates a KP now and receives Alice's Welcome later).
//!
//! The pre-join state survives a restart: a snapshot of the singleton `Identity` (together
//! with the private init-keys of the issued KeyPackages) and the invite maps live in the
//! sealed `group_prejoin` (`0025_group_prejoin`), written through on KP issue and
//! restored in the same boot `spawn_blocking` as `restore_from_store`.
//! One map is deliberately kept in RAM only — `buffered_app_msgs`: its loss
//! buries nothing (undecrypted app msgs arrive again).
//!
//! Scope F4 (advisor 2026-05-27):
//! - `create_group` (Identity-per-group, Session::create_group + save).
//! - `handle_kp_request` (singleton pre-join Identity, `keypackage()`).
//! - `handle_kp_response` (lookup pending, add_member, save_cas, issue Welcome).
//! - `handle_welcome` (join_from_welcome via the singleton, save).
//! - `gc_expired_pending` (1h TTL, mirror handshake gc_expired pattern).
//!
//! The send path for kp_req/kp_resp/welcome = **clear LXMF (signed only, without
//! the PQXDH wrapper)** — all group meta goes through `send_opportunistic`.
//! A PQXDH-protected Welcome over the Link tunnel is still NOT done: the subject is
//! alive, but it has not been filed as a separate task.
//!
//! Commit fan-out to existing members — NOT F4 (in a 2-node first invite there are no
//! "existing" ones). This is F6 (multi-recipient distribution).

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use min_identity::PrivateIdentity;
use min_ratchet::role_registry::{EffectiveRole, Entry, EntryRole, Registry, SigningKey};
use min_ratchet::{Identity, RatchetError, Session, WelcomeArtifacts};

use crate::roles::{can, Action, GroupCtx, GroupKind, Openness, Role};

/// GROUP-ROLES S6c: per-target LWW register for admin block (sync between nodes).
/// `member_dest_hash → (blocked, last_ts)`. Presence with `true` = blocked,
/// `false` = tombstone (unblocked at `ts`) — the tombstone is mandatory, otherwise a
/// replayed old block would re-block after an unblock. `ts` = the signed
/// LXMF timestamp of the action (S6a pattern). BTreeMap ⇒ deterministic
/// serialisation.
type BlockTable = BTreeMap<[u8; ADDRESS_LEN], (bool, f64)>;

/// An entry of the `blocked` table (and the legacy `role_table` V5-V7) in the entry blob:
/// `dest_hash ‖ u8 (blocked|role) ‖ f64-bits LE`.
///
/// Expressed through [`ADDRESS_LEN`], not a number: before the 16→24 cutover this held
/// 25 (`16+1+8`); the width change did not touch it, and the capacity estimate drifted.
const ENTRY_TABLE_REC_LEN: usize = ADDRESS_LEN + 1 + 8;

/// Minimal record `dest_hash → credential` in the entry blob: an address plus a `u32`
/// length of the credential (the credential itself may be empty).
///
/// Serves as the lower bound on record size used by `with_capacity`
/// when decoding: otherwise an `n` from an untrusted blob would allocate gigabytes.
const ENTRY_MAP_REC_MIN_LEN: usize = ADDRESS_LEN + 4;

/// GROUP-ROLES S6c: migration of the legacy `blocked` (a bare `BTreeSet` of dest_hash from
/// blob V1-V5, where LWW did not exist yet) → [`BlockTable`]: each = `(true, 0.0)`
/// (blocked, baseline ts ⇒ any real signed action with `ts>0`
/// overrides it).
fn migrate_blocked_set(set: BTreeSet<[u8; ADDRESS_LEN]>) -> BlockTable {
    set.into_iter().map(|dh| (dh, (true, 0.0))).collect()
}
use sha2::{Digest, Sha256};
use thiserror::Error;

/// TTL of a pending invite: 1 hour. The owner redirects KP requests; if within
/// the hour Bob has not replied — the UI gets `GroupMemberInviteFailed{reason=
/// "timeout"}`. Within this hour `kp_req` is repeated automatically —
/// the tick of `KP_REQ_RETRY_INTERVAL` (5 s) on top of [`GroupRegistry::pending_invites_due`].
pub const PENDING_INVITE_TTL_MS: i64 = 3_600_000;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many prompt rows one sender
/// may hold. One, and it is the only one of the three limits below that is
/// **derived** rather than chosen: the question is about the identity of the
/// sender, so a second simultaneous question about the same identity gives
/// the user nothing he could decide differently. A new Welcome from a sender
/// who already has a row replaces it, and the row counts the replacements.
///
/// The rule holds by construction — [`GroupRegistry::pending_invite_offers`]
/// is keyed by sender — so the constant names the number rather than
/// enforcing it.
pub const UNPINNED_INVITE_PROMPTS_PER_SENDER: usize = 1;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many prompt rows the queue
/// holds at once.
///
/// **A chosen value, not a derived one.** It caps two things, both on the
/// victim's side: how many questions the user keeps in front of him, and how
/// many Welcome bytes the prejoin snapshot carries (up to 16 × 8192 B = 128 KB
/// at [`min_lxmf::MAX_WELCOME_BYTES`]). The order of magnitude is borrowed
/// from the neighbours already visible in this code — `BUFFER_PER_GROUP_MAX`
/// and `MAX_ROLE_REGISTRY_ENTRIES` — which is an analogy and not a
/// derivation: any value well under 64 would serve as well. Whether
/// it stays is still open (design `GROUP-ROLE-CERTS-V2`), so
/// it lives here alone and no call site repeats it.
pub const UNPINNED_INVITE_PROMPTS_MAX: usize = 16;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many of the
/// [`UNPINNED_INVITE_PROMPTS_MAX`] rows senders we have never written to may
/// occupy.
///
/// Without this the queue is captured for free: 16 addresses cost an attacker
/// nothing (a slim announce may name any address), and 32 messages an hour
/// hold all 16 rows — after which every honest unpinned invite is refused and
/// neither side is told why. The remaining rows are out of his reach **by
/// construction**: to take one he needs the victim to have written to him
/// first, and that row is created by the victim's own action
/// ([`min_store::Store::outbox_has_any_to`]).
///
/// The value itself does not change the capture — these rows are taken for
/// free whatever it is — it only sets how much room the unknown path has in
/// quiet times. A chosen value; whether it stays is still open
/// (design `GROUP-ROLE-CERTS-V2`).
pub const UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX: usize = 4;

/// `ROLE-LWW-TS-ATTACKER-CHOSEN`: the clock-skew ceiling within which
/// a foreign LXMF timestamp is accepted as the LWW ordering token.
///
/// The order in [`GroupRegistry::apply_member_block`] is set by the **sender's own**
/// `timestamp`. The only sanity check on receipt is `finite_or_zero` in
/// `min-lxmf` (NaN/±Inf → 0.0); it has no upper bound, and an Admin who set
/// `ts = 1e18` received a register that no honest action of the owner
/// (whose ts is the real current time) can override any more: a role demotion silently
/// returns `Ok(None)` without an event, and an address block becomes permanent in
/// all groups at once ([`GroupRegistry::is_blocked_anywhere`]).
///
/// 300 s — certainly more than the clock divergence between honest nodes, and certainly
/// less than the period for which it is worth handing the LWW register into others' hands.
pub const MAX_TS_SKEW_SECS: f64 = 300.0;

/// Clamps a foreign LWW timestamp to the ceiling `now_secs + `[`MAX_TS_SKEW_SECS`].
///
/// Deliberately not fail-closed: a node with clocks running ahead must remain
/// functional — it merely loses the privilege of "my ts is always newer". The lower
/// bound is not needed: a stale ts does not dominate anyway.
///
/// `NaN` must not reach here (`finite_or_zero` has already removed it), but the comparison
/// is chosen so that a `NaN` passes UNclamped and then dominates nothing
/// — unlike `f64::min`, which would return the ceiling itself for it.
pub fn clamp_lww_ts(ts: f64, now_secs: f64) -> f64 {
    let ceiling = now_secs + MAX_TS_SKEW_SECS;
    if ts > ceiling {
        ceiling
    } else {
        ts
    }
}

/// SEC-1 P1: LXMF dest_hash for `me` (owner side of `create_group`).
///
/// Mirror of the private `my_lxmf_dest_hash` in `node.rs:3784` — the derivation
/// of the `lxmf/delivery` Destination from `PublicIdentity`. Moved here so that
/// `create_group` could record owner_dest_hash in `GroupEntry` without depending
/// on node.rs (group_session is the lower layer). The failure path (Destination
/// derivation error) yields a zero hash — defensive, mirrors node.rs.
fn my_lxmf_dest_hash_for_owner(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: ceiling on the number of entries in
/// the LWW table of one group (`blocked`).
///
/// Both tables accept `target_dest` without a membership check, and this is
/// **deliberate** — what gets blocked is usually a non-member (a `kp_req` spammer).
/// So what must be bounded is not the set of addresses but the number of entries: the whole
/// entry blob is re-encoded and CAS-saved on EVERY insert, so
/// growth costs O(n) per write, and `is_blocked_anywhere` walks the tables of all
/// groups on every incoming `kp_req`. The driver is Owner/Admin, but everyone pays:
/// `min:member_block` is signed and applied on every device.
///
/// The value is a compromise: 256 addresses per group is more than a real
/// spammer list, and still only a few kilobytes of blob.
pub const MAX_LWW_TABLE_ENTRIES: usize = 256;

/// `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: one step of the node clock
/// (`Clock::unix_secs_f64` counts milliseconds), by which an own block action
/// is stamped past the stored LWW ts.
const OWN_BLOCK_TS_STEP_SECS: f64 = 0.001;

/// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: free space for a NEW
/// LWW-table entry by dropping the oldest ones by `ts`.
///
/// Eviction, not refusal: a refusal would leave a fresh block unserved —
/// that is, exactly the spammer who arrived last — whereas
/// the entry with the oldest `ts` is evicted, and its effect by default
/// is recoverable (a missing entry reads as `(not blocked, 0.0)` /
/// `Member`). The order is deterministic (`total_cmp` by `ts`, tiebreak by
/// address), so all members of the group evict the same entry.
///
/// `protect` — an address that must not be removed (owner: its entry carries
/// the `ts = 0.0` baseline and would otherwise be evicted first).
fn evict_lww_over_cap<V: Copy>(
    table: &mut BTreeMap<[u8; ADDRESS_LEN], (V, f64)>,
    protect: Option<[u8; ADDRESS_LEN]>,
) {
    while table.len() >= MAX_LWW_TABLE_ENTRIES {
        let oldest = table
            .iter()
            .filter(|(dest, _)| protect != Some(**dest))
            .min_by(|a, b| a.1 .1.total_cmp(&b.1 .1).then_with(|| a.0.cmp(b.0)))
            .map(|(dest, _)| *dest);
        let Some(oldest) = oldest else {
            // Only one protected entry is left — nothing to remove.
            break;
        };
        table.remove(&oldest);
    }
}

/// GROUP-FS F6 S3: minimum interval between repeats of the Welcome/Commit
/// fan-out. The owner re-sends an unacked Welcome/Commit once per 60 s until
/// either an ack (a successful decrypt from target_epoch) or expiry.
pub const OUTSTANDING_RETRY_MIN_MS: i64 = 60_000;

/// GROUP-FS F6 S3: TTL of an outstanding fan-out — after this period the owner
/// reports `GroupMemberInviteFailed{reason="commit-ack-timeout"}` to the UI.
/// Mirrors `PENDING_INVITE_TTL_MS` for semantic symmetry.
///
/// `GROUP-CONTROL-NO-APPLY-ACK` decision 5 (2026-09-14): this IS the retry
/// budget for a silent/offline member — capped backoff, N tries over T
/// hours, not an unbounded auto-retry. `T` = this constant;
/// [`OUTSTANDING_RETRY_BUDGET_TRIES`] names `N`. After the budget is spent,
/// `GroupMemberInviteFailed` is the "offline" signal and further retry is
/// manual only (`NodeCommand::AddGroupMember` again).
pub const OUTSTANDING_EXPIRE_MS: i64 = PENDING_INVITE_TTL_MS;

/// `GROUP-CONTROL-NO-APPLY-ACK` decision 5: `N` in "N tries over T hours" —
/// named so no call site re-derives the budget from a magic number. Retries
/// fire every [`OUTSTANDING_RETRY_MIN_MS`] until [`OUTSTANDING_EXPIRE_MS`]
/// (`T`), so the cadence bounds the count structurally; this constant makes
/// that bound explicit for logs/UI rather than leaving `N` implicit.
pub const OUTSTANDING_RETRY_BUDGET_TRIES: i64 = OUTSTANDING_EXPIRE_MS / OUTSTANDING_RETRY_MIN_MS;

/// GROUP-FS F6 S3: DoS cap on buffered app msgs per group. If the
/// queue is full the oldest is dropped (FIFO), so that an attacker cannot
/// inflate memory by spamming undecryptable messages.
pub const BUFFER_PER_GROUP_MAX: usize = 16;

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: DoS cap on deferred commits per group.
/// The cap is SMALLER than [`BUFFER_PER_GROUP_MAX`] deliberately: each incoming commit
/// runs the whole queue through `apply_commit_gated`, so the queue is a
/// multiplier of crypto work per packet, not just memory. 8 is the ceiling of this
/// multiplier.
pub const DEFERRED_COMMITS_PER_GROUP_MAX: usize = 8;

/// How many deferred entries a group holds on ONE epoch.
///
/// The queue is keyed by epoch, not only by group, because the structure of
/// the chain requires it: MLS is linear, so exactly one commit may be applicable at
/// epoch E, while an honest chain occupies one entry per
/// epoch — E, E+1, E+2. Without this quota, one burst on one epoch took the whole
/// queue and carried away with it the links of OTHER epochs — measurement
/// `group_deferred_queue_sybil`: 11 different actors with one entry each wiped
/// the three-link chain entirely (`honest_left = 0`).
///
/// **Who the quota locks out and who it does not — read together.** On the gate branch
/// the attacker is locked into one bucket by construction: a gate refusal is possible
/// only on the victim's CURRENT epoch, otherwise the commit does not reach the gate. On
/// the epoch branch there is no such limit — the epoch is read from the public header and is not
/// checked by anything, so nothing stops spreading a burst across several buckets;
/// the quota limits it in each, but it will still pick the group cap
/// anyway. Measurement (`sybil_entries_spread_across_epochs_…`): so
/// the burst that arrived first locked the chain entirely; the cure —
/// [`make_room_for`].
///
/// Why 2, not 1: two entries per epoch are needed for the committer race (two
/// members commit at the same time; a laggard does not know whose commit won).
/// A third and further one on the same epoch is certainly dead, in at least two copies
/// out of three.
pub const DEFERRED_COMMITS_PER_EPOCH_MAX: usize = 2;

/// How long a deferred entry holds its slot before it yields it to a
/// newcomer that finds no room — the queue's clock, modelled on the KeyPackage
/// mint window (`handle_kp_request`).
///
/// Without it, whoever filled a bucket first held it until the victim reached
/// that epoch by another route: an attacker who got there before the honest
/// link kept every re-send of it out (`an_attacker_holding_a_link_bucket_…`).
///
/// Five fan-out retry periods: long enough that an honest entry is not bumped
/// by the next packet, short enough that the owner's re-sends
/// ([`OUTSTANDING_RETRY_MIN_MS`] apart until [`OUTSTANDING_EXPIRE_MS`]) keep
/// arriving long after an attacker's hold has run out.
pub const DEFERRED_COMMIT_HOLD_MS: i64 = 5 * OUTSTANDING_RETRY_MIN_MS;
const _: () = assert!(DEFERRED_COMMIT_HOLD_MS + OUTSTANDING_RETRY_MIN_MS < OUTSTANDING_EXPIRE_MS);

/// GROUP-FS F6 S3: TTL of a buffered app msg. After this period
/// `gc_expired_buffered` drops the message even if flush was not
/// called (e.g. the Commit is lost → the buffer is not cleared via flush).
pub const BUFFER_TTL_MS: i64 = 5 * 60_000;

/// GROUP-FS F6 S4: TTL of the welcome dedup record. Intent: on a mesh relay
/// the same Welcome may arrive 3-5 times (direct + relay copies from
/// several members). A 5-minute dedup window is short enough that a
/// reorder does not trigger a second join, yet short enough that a legitimate repeat
/// (Alice removed Bob and invited him again with the same identity)
/// goes through.
pub const WELCOME_DEDUP_TTL_MS: i64 = 5 * 60_000;

/// `WELCOME-DEDUP-GC-NEVER-CALLED`: ceiling on the Welcome dedup window.
///
/// The previous revision relied on "realistically tens of welcomes per hour", and
/// the map had no ceiling at all; measurement showed 500 001 entries and **RSS
/// +42 MB** — the rate is set by the sender, not by our estimate, and the hash is computed over
/// RAW bytes, so they need not be a valid Welcome. The whole map
/// goes into the sealed `group_prejoin` blob on every write-through, so its
/// size is also the cost of every snapshot write.
///
/// 4096 — comfortably more than any honest relay burst (one Welcome arrives
/// 3-5 times) and small enough that the snapshot stays cheap.
pub const MAX_WELCOME_DEDUP_ENTRIES: usize = 4096;

/// Why a [`GroupRegistry`] operation failed.
#[derive(Debug, Error)]
pub enum GroupRegistryError {
    /// An MLS operation of `min-ratchet` failed.
    #[error("min-ratchet error: {0}")]
    Ratchet(#[from] RatchetError),
    /// A store read or write failed; the string names the call and its error.
    #[error("min-store error: {0}")]
    Store(String),
    /// Any other refusal of the registry — an unknown group, a malformed
    /// persisted entry, a request it cannot serve; the string says which.
    #[error("registry: {0}")]
    Registry(String),
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: a member cannot be removed — by his
    /// `dest_hash` the MLS credential is not known, and `remove_member_by_identity`
    /// accepts only that.
    ///
    /// A separate variant, not `Registry(String)`, because this is a **routine refusal that must
    /// reach the UI**: the administrator presses "remove", and without an event exactly
    /// nothing happens — neither removal nor message.
    /// A string cannot be parsed up the stack, but a variant can.
    #[error("member dest_hash={member_dest_hash} is not matched to an MLS credential")]
    MemberCredentialUnknown {
        /// The group, hex-encoded.
        group_id: String,
        /// The member asked to be removed, hex-encoded.
        member_dest_hash: String,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: the removal target is the group owner.
    ///
    /// The local `remove_member` does not do its own authorisation (it lives
    /// with the recipients, in `apply_commit_gated`), so without this check the
    /// administrator would advance the epoch locally, and everyone else would reject
    /// his Commit by `can(Admin, Kick, Owner) = false`. The result is not a
    /// removal but a silent split of the group: the initiator alone on the new epoch.
    #[error("the group owner cannot be removed (dest_hash={member_dest_hash})")]
    MemberIsOwner {
        /// The group, hex-encoded.
        group_id: String,
        /// The owner's `dest_hash`, hex-encoded.
        member_dest_hash: String,
    },
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: the local side did not check its own rights at all —
    /// neither Invite nor Kick. All authorisation lived with the recipients
    /// (`apply_commit_gated`), so an unauthorised action **managed** to advance the epoch
    /// at the initiator, was rejected by everyone else, and left him alone on the new epoch:
    /// not a refusal but a silent split, of which nobody informed the initiator.
    /// of which nobody informed the initiator.
    ///
    /// `target_role` = `None` for untargeted actions (`Invite`).
    #[error(
        "role {actor_role:?} does not grant {action:?} (target {target_role:?}) in group \
            {group_id}"
    )]
    NotAuthorized {
        /// The group, hex-encoded.
        group_id: String,
        /// The action that was refused.
        action: Action,
        /// The role this node holds for the action.
        actor_role: Role,
        /// The role of the member the action targets.
        target_role: Option<Role>,
    },
    /// `GROUP-SIZE-CEILING-IS-SILENT`, Commit side: the Add would not fit its
    /// carrier, so it was refused before the commit merged. A normal refusal
    /// the inviter has to be told about, hence a variant and not a string.
    ///
    /// Before this, an over-cap Commit was refused only by the sender after
    /// the owner's epoch had moved: no member could follow, and the owner
    /// was left alone on the new epoch without a word.
    #[error(
        "invitation to group {} does not fit the carrier: {refused}",
        hex::encode(group_id)
    )]
    InviteTooLarge {
        /// The group the invite was for.
        group_id: Vec<u8>,
        /// The carrier's refusal, naming what did not fit.
        refused: min_lxmf::GroupMetaTooLarge,
    },
    /// TASK-259: the Commit's epoch is below this node's, which is at
    /// `epoch` — a retry of a Commit already behind it. Not a failure: the
    /// caller acks `epoch` to whoever delivered it, or the sender retries it
    /// every `OUTSTANDING_RETRY_MIN_MS` until it expires.
    #[error("commit below epoch {epoch} of group {}", hex::encode(group_id))]
    PastEpoch {
        /// The group the Commit is for.
        group_id: Vec<u8>,
        /// This node's current epoch of the group.
        epoch: u64,
    },
}

/// The result of processing an incoming `min:kp_resp`. On success the caller builds
/// `build_mls_welcome` over `welcome_bytes` and sends it to the new member
/// (source_hash from kp_resp). `commit_bytes` is broadcast to the existing members
/// (F6 S2): the caller fans out HIT-only via path_table, using the
/// credentials from [`HandleKpRespOut::existing_members_credentials`].
#[derive(Debug, Clone)]
pub struct HandleKpRespOut {
    /// The group the new member is added to.
    pub group_id: Vec<u8>,
    /// The serialized MLS Welcome for the new member.
    pub welcome_bytes: Vec<u8>,
    /// The serialized MLS Commit of the Add, for the existing members.
    pub commit_bytes: Vec<u8>,
    /// GROUP-FS F6 S2: snapshot of the existing members **BEFORE** `add_member`
    /// (i.e. self + all prior members, EXCLUDING the new one). For the F4 case
    /// (initial add) it is empty (only the owner was in the group). The caller
    /// fans out `commit_bytes` per-cred via path_table (mirror of F5
    /// `SendGroupMessage` resolution: iterate + match `sign_pub_bytes`).
    pub existing_members_credentials: Vec<Vec<u8>>,
    /// GROUP-FS F6 S2: the group's epoch AFTER `add_member` (the owner merges the
    /// pending commit at once ⇒ it is incremented). Emitted in
    /// `GroupMemberAdded.new_epoch`.
    pub new_epoch: u64,
    /// GROUP-FS F6 S3: the new member's credential (computed as the set-diff of
    /// `other_members_credentials` after vs before). The owner records
    /// `Outstanding{kind=Welcome, target_cred=new_member_credential}`,
    /// to ack the Welcome on the first app msg from Carol.
    pub new_member_credential: Vec<u8>,
}

/// GROUP-FS F6 S3: type of a deferred fan-out. The owner keeps a pending
/// Welcome (for the new member) and a pending Commit (for each existing member),
/// re-sends once per 60 s until ack or expiry.
///
/// The two role variants (`RoleChange`, `RoleCert`) are gone — a
/// role now travels inside a commit, and a commit rides `Commit`.
///
/// The payload is shared: one invite's Commit goes to every existing member,
/// so each of their queue rows holds the same `Arc`, not a copy. A copy per
/// row made the queue — and its sealed snapshot — grow as n × commit(n).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanoutKind {
    /// The Welcome bytes, for the new member.
    Welcome(Arc<[u8]>),
    /// The Commit bytes, for an existing member.
    Commit(Arc<[u8]>),
}

impl FanoutKind {
    /// Whether the repeat goes as a single add packet (`build_mls_add_burst`).
    ///
    /// A burst gathers the Welcome+Commit of ONE invite and is picked up in
    /// `node_loop` by `(group_id, target_epoch)`.
    ///
    /// An exhaustive `match`, not `matches!`: the next variant must choose a
    /// side, not silently get `false`.
    pub fn rides_the_add_burst(&self) -> bool {
        match self {
            FanoutKind::Welcome(_) | FanoutKind::Commit(_) => true,
        }
    }
}

#[derive(Debug, Clone)]
struct OutstandingFanout {
    /// The credential of the target member (for the ack signal match via
    /// `session.current_epoch()` after a successful decrypt of an app msg).
    target_cred: Vec<u8>,
    /// Welcome(welcome_bytes) for the new member or Commit(commit_bytes)
    /// for the existing members.
    kind: FanoutKind,
    /// The epoch up to which we want to bring target_cred. Ack rule:
    /// `observed_epoch >= target_epoch` ⇒ the outstanding is removed.
    target_epoch: u64,
    /// When we last sent it (initial send or retry).
    /// Re-send every `OUTSTANDING_RETRY_MIN_MS` after this moment.
    last_sent_ms: i64,
    /// When the outstanding expires. After expires_at_ms we emit
    /// `GroupMemberInviteFailed{reason="commit-ack-timeout"}` and remove it.
    expires_at_ms: i64,
}

/// Description of one retry operation for the caller (node_loop) — what to resend,
/// to whom, and where (via a path_table lookup by `target_cred`).
#[derive(Debug, Clone)]
pub struct OutstandingRetry {
    /// The group the repeat belongs to.
    pub group_id: Vec<u8>,
    /// The credential of the member the repeat goes to.
    pub target_cred: Vec<u8>,
    /// What to resend.
    pub kind: FanoutKind,
    /// `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`: the epoch of the invite to which
    /// the repeat belongs. One `add_member` moves the epoch by one and yields
    /// one Welcome and one set of commit bytes for all the old members, so
    /// `(group_id, target_epoch)` names exactly one invite; keyed by group_id alone,
    /// the repeat of the first newcomer went out with the last one's Welcome.
    pub target_epoch: u64,
}

/// An expired outstanding — the caller emits `GroupMemberInviteFailed`.
#[derive(Debug, Clone)]
pub struct OutstandingExpired {
    /// The group the outstanding belonged to.
    pub group_id: Vec<u8>,
    /// The credential of the member that never acked.
    pub target_cred: Vec<u8>,
    /// What exactly expired: a Welcome or a Commit. A role-change commit
    /// goes as [`FanoutKind::Commit`] and on expiry is indistinguishable from a commit
    /// Add/Remove.
    pub kind: FanoutKind,
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: a commit that does not land now, but
/// may land later: the commit's epoch is ahead of ours — we missed the
/// previous commit, and the MLS chain is linear. (A gate refusal is no longer
/// recoverable — the actor's role is read from the same state everyone has.)
///
/// The actor is stored together with the bytes: the gate [`GroupRegistry::apply_commit_for_group`]
/// decides on the pair (actor, commit), and on a repeat it must be the same one.
#[derive(Debug, Clone)]
struct DeferredCommit {
    commit_bytes: Vec<u8>,
    actor_dest: [u8; ADDRESS_LEN],
    actor_identity: [u8; ADDRESS_LEN],
    actor_sign_pub: [u8; ED25519_PUB_LEN],
    /// The commit's epoch, read once from the public header on entry
    /// to the queue. This is the key of the quota [`DEFERRED_COMMITS_PER_EPOCH_MAX`], and it
    /// is unforgeable in the sense needed here: it CAN be forged, but a forged epoch
    /// moves the entry into someone else's bucket, not into the bucket of an
    /// honest link.
    epoch: u64,
    /// When the entry took its slot. Set once on entry and never
    /// refreshed — a re-send of the same bytes is deduplicated, so holding a
    /// slot longer than [`DEFERRED_COMMIT_HOLD_MS`] costs a new string.
    deferred_at_ms: i64,
}

/// Whether the queue has room for an entry on epoch `epoch`. Two caps, and
/// each guards its own pair: [`DEFERRED_COMMITS_PER_GROUP_MAX`] — memory and
/// crypto work per packet, [`DEFERRED_COMMITS_PER_EPOCH_MAX`] — that a burst
/// on one epoch must not spend the slots of other epochs.
///
/// A pure function over the queue: the rule is checkable without an MLS scene
/// (`the_quota_is_per_epoch_and_a_full_epoch_leaves_the_others_open`).
fn has_room_for(queue: &VecDeque<DeferredCommit>, epoch: u64) -> bool {
    queue.len() < DEFERRED_COMMITS_PER_GROUP_MAX
        && queue.iter().filter(|d| d.epoch == epoch).count() < DEFERRED_COMMITS_PER_EPOCH_MAX
}

/// Free room for an entry on epoch `epoch`, if there is none.
/// A full bucket of the epoch refuses, as before. A full QUEUE yields
/// only to an entry strictly below the farthest one: the farthest is evicted.
///
/// The MLS chain is linear, so the lower link is needed before the upper one, and the
/// upper one never applies without it. Without this, a burst spread across
/// `DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX` epochs above the victim
/// BEFORE the honest chain locked the queue entirely
/// (`sybil_entries_spread_across_epochs_…`: Carol 8 → 8, links admitted 0).
///
/// Cost (reasoning, `UNCONFIRMED`): a chain longer than
/// `DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX` links,
/// arriving first, may lose its upper links under the attacker's entries in
/// its own buckets; only a repeat of the fan-out, after the lower links unwind,
/// can restore them.
///
/// A cap that still refuses yields to time — an entry that has held
/// its slot for [`DEFERRED_COMMIT_HOLD_MS`] gives it up, the oldest first. A
/// full bucket yields only its own entries, so a stale bucket never spends a
/// slot of another epoch; a full queue yields any.
fn make_room_for(queue: &mut VecDeque<DeferredCommit>, epoch: u64, now_ms: i64) -> bool {
    if has_room_for(queue, epoch) {
        return true;
    }
    if queue.iter().filter(|d| d.epoch == epoch).count() >= DEFERRED_COMMITS_PER_EPOCH_MAX {
        return yield_held_past_window(queue, now_ms, |d| d.epoch == epoch);
    }
    let Some((farthest, farthest_epoch)) = queue
        .iter()
        .enumerate()
        .max_by_key(|(_, d)| d.epoch)
        .map(|(i, d)| (i, d.epoch))
    else {
        return false;
    };
    if farthest_epoch <= epoch {
        return yield_held_past_window(queue, now_ms, |_| true);
    }
    queue.remove(farthest);
    true
}

/// Drop the oldest entry among `in_scope` that has held its slot for
/// at least [`DEFERRED_COMMIT_HOLD_MS`]. `false` — every such entry is still
/// inside its window, and the newcomer is refused as before.
fn yield_held_past_window(
    queue: &mut VecDeque<DeferredCommit>,
    now_ms: i64,
    in_scope: impl Fn(&DeferredCommit) -> bool,
) -> bool {
    let Some(oldest) = queue
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            in_scope(d) && now_ms.saturating_sub(d.deferred_at_ms) >= DEFERRED_COMMIT_HOLD_MS
        })
        .min_by_key(|(_, d)| d.deferred_at_ms)
        .map(|(i, _)| i)
    else {
        return false;
    };
    queue.remove(oldest);
    true
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: the outcome of one attempt to apply a commit.
/// Separate from `Option<HandleCommitOut>` because it distinguishes "junk / not our
/// group" (`Dropped`, forget) from "does not land now" (`Deferred`, postpone).
/// Before this fork both outcomes were one `Ok(None)`, and it was exactly that merging
/// that made falling behind unrecoverable.
enum CommitStep {
    Applied(HandleCommitOut),
    /// The commit's epoch is above ours: a link of the chain is missing.
    Deferred(Vec<u8>),
    /// TASK-259: the commit's epoch is below ours, which is the second
    /// field: this node is past it.
    Past(Vec<u8>, u64),
    Dropped,
}

#[derive(Debug, Clone)]
struct BufferedAppMsg {
    ciphertext: Vec<u8>,
    /// Source hash from the enclosing LXMF (for diagnostics/logs; not for
    /// crypto-decisions).
    sender_hint: [u8; ADDRESS_LEN],
    buffered_at_ms: i64,
}

/// The contents of a flush — the caller (node_loop) re-runs each ct
/// through `session.decrypt` again, and on success emits
/// `GroupMessageReceived`. A failure on the repeat ⇒ silent drop (either an old
/// epoch, or garbage, or a forgery).
#[derive(Debug, Clone)]
pub struct BufferedAppMsgOut {
    /// The buffered ciphertext, as it arrived.
    pub ciphertext: Vec<u8>,
    /// Source hash of the enclosing LXMF; for diagnostics, not for crypto decisions.
    pub sender_hint: [u8; ADDRESS_LEN],
}

/// GROUP-FS F6 S2: the result of processing an incoming `min:mls_commit`. On
/// success the caller needs only the `group_id` (optionally new_epoch for the
/// event emission). `None` ⇒ unknown group (silent drop, not for us or
/// stale).
#[derive(Debug, Clone)]
pub struct HandleCommitOut {
    /// The group the commit applied to.
    pub group_id: Vec<u8>,
    /// The new epoch of the group after `apply_commit`. The UI may show
    /// "group membership updated", but in F6 S2 this is emitted as an event and
    /// is spent only on logs/diagnostics.
    pub new_epoch: u64,
    /// Every dest whose role `F` computes differently after the
    /// commit (and the deferred commits it unlocked) than before, with its
    /// new role. The caller emits `GroupRoleChanged` for each.
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
    /// A commit from someone other than the inviter confirmed the
    /// group for the first time. The caller emits `GroupLivenessConfirmed`.
    pub vouched: bool,
}

/// The dests whose role differs between two
/// [`GroupEntry::role_holders`] readings, with the role `post` gives them.
fn role_diff(
    pre: &BTreeMap<[u8; ADDRESS_LEN], Role>,
    post: &BTreeMap<[u8; ADDRESS_LEN], Role>,
) -> Vec<([u8; ADDRESS_LEN], Role)> {
    let dests: BTreeSet<&[u8; ADDRESS_LEN]> = pre.keys().chain(post.keys()).collect();
    dests
        .into_iter()
        .filter_map(|dest| {
            let before = pre.get(dest).copied().unwrap_or(Role::Member);
            let after = post.get(dest).copied().unwrap_or(Role::Member);
            (before != after).then_some((*dest, after))
        })
        .collect()
}

/// The result of processing an incoming `min:mls_welcome`. On success the caller
/// emits `NodeEvent::GroupCreated{group_id, members=…, previous_membership}`.
///
/// `previous_membership` (F11-S1): the value of the sticky flag from `mls_groups`
/// after save_cas. `true` ⇒ rejoin (we had left this group earlier via
/// leave/remove and the Welcome now brings us back); `false` ⇒ fresh join.
/// The UI uses it for the divider "new messages from [welcome arrival ts]".
#[derive(Debug, Clone)]
pub struct HandleWelcomeOut {
    /// The group joined.
    pub group_id: Vec<u8>,
    /// `true` on a rejoin of a group this node had left, `false` on a fresh join.
    pub previous_membership: bool,
}

struct GroupEntry {
    session: Session,
    /// `credential.serialized_content()` for save_cas. Remembered when
    /// created/joined, so as not to peek inside the session.
    credential_pk: Vec<u8>,
    /// Monotonic CAS counter from `mls_groups.version` — protection against rollback.
    persisted_version: u64,
    /// GROUP-FS F8 S1: per-group map `dest_hash → MLS credential bytes`.
    /// Three sources, all checkable: `handle_kp_response` (whom we invited
    /// ourselves), the owner binding from the Welcome (the owner's pair), and
    /// [`GroupRegistry::learn_member_credentials`] on join — the tree's membership,
    /// admitted by the announce-verified `path_table`
    /// (`GROUP-ROSTER-NEVER-REACHES-JOINERS`). Only those who have never announced
    /// remain invisible; learning a pair from the packet's sender is not allowed — a
    /// forwarder of someone else's commit would bind the author's credential to
    /// its own address.
    /// Persisted into the sealed blob together with `session.snapshot()` via
    /// [`encode_entry_blob`] (an internal contract of the sealed blob — NOT an
    /// SQL migration).
    dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    /// GROUP-FS F9: sticky `previous_membership` flag (in-memory mirror of
    /// `mls_groups.previous_membership`). On rejoin, handle_welcome reads the
    /// existing row → if it was a tombstone (prev=true) → the new active
    /// entry inherits the flag (sticky semantics). All save_cas sites pass this
    /// field into the store, which prevents a silent reset via UPSERT.
    previous_membership: bool,
    /// GROUP-FS F10 S1 / S6c: admin block — the dest_hash of an LXMF address whose kp_req's
    /// and add_member attempts the owner/admin silently discards. **S6c:**
    /// a per-target LWW register `(blocked, ts)`
    /// — NO LONGER per-node-local: the signed `min:member_block` syncs
    /// between nodes, and convergence is by the signed ts (like S6a role_change).
    /// `(true, ts)` = blocked, `(false, ts)` = unblock tombstone. Persisted
    /// in blob V6; legacy V1-V5 are migrated via [`migrate_blocked_set`].
    blocked: BlockTable,
    /// SEC-1 P1: the LXMF dest_hash of the group's creator (owner).
    ///
    /// `Some` for fresh entries created via `create_group`/`handle_welcome`
    /// after SEC-1 P1; source:
    /// - owner side: `my_lxmf_dest_hash(me)` at `create_group`;
    /// - welcomed member: the `source_hash` of the arriving `min:mls_welcome`
    ///   (the sender of the welcome is only the owner in the current F4/F6 model,
    ///   with forge protection SEC-5 strip verified before the handler).
    ///
    /// `None` for legacy entries read from a V1/V2 blob (see
    /// [`decode_entry_blob`]). The Mls_kicked handler in `node.rs` (F9 S3)
    /// is **fail-closed** on `None` — it drops the kicked hint instead of an
    /// unsafe fall-back to "any verified member".
    owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    /// GROUP-ROLES S1: openness of the group (the Member's invite right). Default
    /// `Closed` (the current behaviour: invites are owner-driven). Flipping open↔closed is
    /// a future slice (open question §8 of the design doc). Persisted in blob V4.
    openness: Openness,
    /// The inviter's credential while nobody else has confirmed the
    /// epoch we joined at. A newcomer invited by a dishonest inviter can sit
    /// in a fork only the inviter shares; a group message or commit from
    /// any other leaf proves the group is alive and clears this for good.
    /// No timer: silence for days is normal in an offline mesh. `None` for
    /// the creator, for a join into a group of two, and once cleared.
    /// Persisted in blob V9.
    sole_voucher: Option<Vec<u8>>,
    /// TASK-252: RAM holds state the row does not, because a locked store
    /// refused the write. [`GroupRegistry::persist_unsaved`] writes it at
    /// unlock.
    unsaved: bool,
    /// TASK-252: joined on a locked store, so the row this group may have
    /// had before (a tombstone from an earlier leave) is not read yet. The
    /// first save reads it for the CAS version and the sticky
    /// `previous_membership`.
    prior_unread: bool,
    /// TASK-252: the unsaved state has changed since its last journal row
    /// (or has none). [`GroupRegistry::journal_unsaved`] seals it to the
    /// spool, so a process death before unlock does not lose it.
    unjournaled: bool,
    /// The spool row holding this entry's journal. The next save that lands
    /// removes it, and so does a newer journal row.
    journal_row: Option<i64>,
}

/// The node role `F` gives a key or a dest.
fn node_role(role: EffectiveRole) -> Role {
    match role {
        EffectiveRole::Owner => Role::Owner,
        EffectiveRole::Admin => Role::Admin,
        EffectiveRole::Member => Role::Member,
    }
}

impl GroupEntry {
    /// The role of an address's owner in this group: owner pin → `F` over the group's state
    /// → default `Member` (unknown ⇒ unprivileged,
    /// fail-closed).
    ///
    /// **The only carrier of the rule.** The public
    /// [`GroupRegistry::role_of`] is a thin wrapper over it; all authorisation sites call
    /// this method directly.
    ///
    /// There are two keys, because `owner_dest_hash` has mixed semantics: on the create side
    /// the LXMF dest landed there, on the welcome side the identity_hash of the arriving
    /// `min:mls_welcome`. A call with the same value twice = single-key semantics (which the
    /// wrapper does).
    ///
    /// Every node computes the same answer from the same epoch —
    /// there is no local table left to disagree.
    fn effective_role(&self, dest: &[u8; ADDRESS_LEN], identity: &[u8; ADDRESS_LEN]) -> Role {
        if self.owner_pin_matches(dest, identity) {
            return Role::Owner;
        }
        self.session
            .group_roles()
            .map(|roles| node_role(roles.role_of_dest(dest)))
            .unwrap_or(Role::Member)
    }

    /// The role `F` gives a leaf signature key. Outside an owned
    /// group only the binding's key is an owner.
    fn role_of_key(&self, key: &[u8]) -> Role {
        let Ok(key) = SigningKey::try_from(key) else {
            return Role::Member;
        };
        match self.session.group_roles() {
            Some(roles) => node_role(roles.role_of_key(&key)),
            None if self
                .session
                .owner_binding()
                .is_some_and(|binding| binding.sign_pub == key) =>
            {
                Role::Owner
            }
            None => Role::Member,
        }
    }

    /// Every dest `F` names with a role above `Member`. The diff of
    /// two of these is what `GroupRoleChanged` reports.
    fn role_holders(&self) -> BTreeMap<[u8; ADDRESS_LEN], Role> {
        let Some(roles) = self.session.group_roles() else {
            return BTreeMap::new();
        };
        let mut holders = BTreeMap::new();
        for entry in roles.admins() {
            holders.insert(entry.subject_dest, Role::Admin);
        }
        for entry in roles.co_owners() {
            holders.insert(entry.subject_dest, Role::Owner);
        }
        if let Some(dest) = roles.root().and_then(|root| roles.dest_of_key(&root)) {
            holders.insert(dest, Role::Owner);
        }
        holders
    }

    /// Whether `dest`/`identity` names the binding owner (owner-pin, mixed
    /// LXMF-dest / identity-hash semantics — see [`Self::effective_role`]).
    /// `GROUP-OWNERSHIP-CONTINUITY` U-CO4: distinguishes the cryptographic
    /// root from a co-owner, who also reads `Role::Owner` but is not this.
    fn owner_pin_matches(&self, dest: &[u8; ADDRESS_LEN], identity: &[u8; ADDRESS_LEN]) -> bool {
        self.owner_dest_hash == Some(*dest) || self.owner_dest_hash == Some(*identity)
    }

    /// The `GroupCtx` of this group. `kind` — `Group`: it is not stored in the blob, and the
    /// channel semantics do not affect these actions (see [`can`]).
    fn ctx(&self) -> GroupCtx {
        GroupCtx {
            openness: self.openness,
            kind: GroupKind::Group,
        }
    }

    /// We hold the key the owner binding names.
    fn is_binding_owner(&self) -> bool {
        self.session
            .owner_binding()
            .is_some_and(|binding| binding.sign_pub.as_slice() == self.credential_pk.as_slice())
    }

    /// The role our own Add is authorized with by members and the newcomer:
    /// what `F` gives our key.
    fn own_invite_role(&self) -> Role {
        self.role_of_key(&self.credential_pk)
    }
}

/// What [`GroupEntry::save_or_rollback`] puts back.
struct Checkpoint {
    session: Vec<u8>,
    dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    sole_voucher: Option<Vec<u8>>,
}

/// Saves `entry` at its current epoch with the CAS version it holds.
fn persist_entry(
    entry: &mut GroupEntry,
    group_id: &[u8],
    store: &mut min_store::Store,
) -> Result<(), GroupRegistryError> {
    let epoch = entry.session.current_epoch();
    entry.save(group_id, store, epoch)
}

impl GroupEntry {
    /// Saves the entry at `epoch` with the CAS version it holds.
    ///
    /// TASK-252: a locked store is not an error. RAM stays authoritative,
    /// the entry is marked [`Self::unsaved`], and the node writes it at
    /// unlock. Any other store error is returned as before.
    fn save(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        epoch: u64,
    ) -> Result<(), GroupRegistryError> {
        if self.prior_unread {
            match store.mls_group_load(group_id) {
                Ok(prior) => {
                    if let Some(row) = prior {
                        self.persisted_version = row.version;
                        self.previous_membership |= row.previous_membership;
                    }
                    self.prior_unread = false;
                }
                Err(min_store::StoreError::Locked) => {
                    self.unsaved = true;
                    self.unjournaled = true;
                    return Ok(());
                }
                Err(e) => return Err(GroupRegistryError::Store(format!("mls_group_load: {e}"))),
            }
        }
        let blob = self.entry_blob()?;
        match store.mls_group_save_cas(
            group_id,
            &self.credential_pk,
            &blob,
            epoch,
            self.previous_membership,
            self.persisted_version,
        ) {
            Ok(version) => {
                self.persisted_version = version;
                self.unsaved = false;
                self.unjournaled = false;
                self.drop_journal_row(store);
                Ok(())
            }
            Err(min_store::StoreError::Locked) => {
                self.unsaved = true;
                self.unjournaled = true;
                Ok(())
            }
            Err(e) => Err(GroupRegistryError::Store(format!(
                "mls_group_save_cas: {e}"
            ))),
        }
    }

    /// TASK-276: the state to put back when a save after a mutation fails.
    fn checkpoint(&self) -> Result<Checkpoint, GroupRegistryError> {
        Ok(Checkpoint {
            session: self.session.snapshot()?,
            dest_hash_map: self.dest_hash_map.clone(),
            sole_voucher: self.sole_voucher.clone(),
        })
    }

    /// Saves at `epoch`; a store error puts the entry back to `pre`. A
    /// locked store is not an error (see [`Self::save`]), so this is the
    /// case the journal does not cover: without the rollback RAM would sit
    /// in an epoch whose Commit was never sent, apart from every peer.
    fn save_or_rollback(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        epoch: u64,
        pre: Checkpoint,
    ) -> Result<(), GroupRegistryError> {
        let Err(e) = self.save(group_id, store, epoch) else {
            return Ok(());
        };
        match Session::from_snapshot(&pre.session) {
            Ok(session) => {
                self.session = session;
                self.dest_hash_map = pre.dest_hash_map;
                self.sole_voucher = pre.sole_voucher;
            }
            Err(rollback) => tracing::warn!(
                group = %hex::encode(group_id),
                error = ?rollback,
                "TASK-276: session rollback after a failed save failed",
            ),
        }
        Err(e)
    }

    /// The sealed-blob contents of this entry: the session snapshot and the
    /// node-side maps.
    fn entry_blob(&self) -> Result<Vec<u8>, GroupRegistryError> {
        let session_blob = self.session.snapshot()?;
        Ok(encode_entry_blob(
            &session_blob,
            &self.dest_hash_map,
            &self.blocked,
            self.owner_dest_hash,
            self.openness,
            self.sole_voucher.as_deref(),
        ))
    }

    /// Remove this entry's journal row, if it has one. A row left behind is
    /// harmless: the next start finds its base moved and drops it.
    fn drop_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
            }
        }
    }

    /// TASK-252: seal the unsaved state to the spool and replace the
    /// previous journal row with it.
    fn journal(
        &mut self,
        group_id: &[u8],
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let rec = crate::spool::GroupStateSpoolRecord {
            group_id: group_id.to_vec(),
            credential_pk: self.credential_pk.clone(),
            blob: self.entry_blob()?,
            epoch: self.session.current_epoch(),
            base_version: self.persisted_version,
            previous_membership: self.previous_membership,
            prior_unread: self.prior_unread,
        };
        let sealed = crate::spool::seal_group_state_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_journal_row(store);
        self.journal_row = Some(id);
        self.unjournaled = false;
        Ok(())
    }
}

/// Why the gate refused. The variants are the rows of the refusal
/// table of design `GROUP-ROLE-CERTS-V2`.
///
/// Every row is final. The role is a function of the state the
/// commit applies to (§6.4), so no knowledge the node can receive later turns
/// a refusal into an admission, and a refused commit is dropped, not queued.
/// A leaf carrying a forbidden extension (V0) never reaches the gate —
/// `require_commit_leaves_valid` fails `apply_commit_gated` with its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitRefusal {
    /// §6.5 rows 1-2: the committer's role, as `F` gives it over the state
    /// before the commit, did not permit the Add or the Remove.
    NotPermitted,
    /// §6.5 row 3: the signer is not a member (`sender_is_member`).
    NotAMember,
    /// §6.5 row 4: a proposal outside {Add, Remove, GCE}.
    OffListProposal,
    /// §6.5 row 6: the commit rewrites the GroupContext extensions of a group
    /// that has no role registry for `V` to check the rewrite against.
    TouchesGce,
    /// §6.5 row 5: the LXMF sender is not the MLS committer.
    SignerIsNotSender,
    /// §6.5 row 7: the commit removes the key the owner binding names (V7a).
    RemovesTheBindingOwner,
}

/// HUNT-C2: may the committer land this commit? Pure over the commit
/// summary, so the rule is testable without an MLS scene. `target_role`
/// names the role of a removed member by its credential.
///
/// `committer_role` is what `F` gives the committer's key over the
/// state before the commit — the same value on every member and on the
/// newcomer, so an Add and a Remove read one role
/// (`INVITE-AUTHORITY-ONE-PREDICATE`).
///
/// `binding_owner_key` is the signature key the owner binding
/// names (`None` outside an owned group); nobody but its holder removes her.
fn authorize_commit(
    info: &min_ratchet::CommitAuthInfo,
    committer_role: Role,
    ctx: GroupCtx,
    target_role: impl Fn(&[u8]) -> Role,
    binding_owner_key: Option<&[u8]>,
) -> Result<(), CommitRefusal> {
    // An external commit joins its own signer without an Add
    // proposal, so the Invite check below never sees it, and openmls accepts
    // one whatever the wire-format policy says. Min builds no external commit
    // and sends a group no proposal outside Add, Remove and GCE, so either is
    // refused before any role is read.
    if !info.sender_is_member {
        return Err(CommitRefusal::NotAMember);
    }
    if !info.proposals_on_allow_list {
        return Err(CommitRefusal::OffListProposal);
    }
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner binding lives in the
    // GroupContext extensions. Where the group carries a registry,
    // `V` checks the rewrite right after this gate (`facts` is `Some`);
    // without one nothing checks it, and no role may land it.
    if info.touches_gce && info.facts.is_none() {
        return Err(CommitRefusal::TouchesGce);
    }
    // Add ⇒ the actor needs Invite (takes Openness into account via ctx).
    if info.has_add() && !can(committer_role, Action::Invite, None, ctx) {
        return Err(CommitRefusal::NotPermitted);
    }
    // `can` ranks a co-owner as `Owner` and lets `Owner` kick
    // `Owner`, so a co-owner's Remove of the binding owner passed the Kick
    // check below at every receiver; the sender-side `MemberIsOwner` is one
    // skipped call for a modified client. The owner's own leave is not in
    // `removed_others` (her own proposal, or she commits it), so it stays.
    // Credentials are signature keys in an owned group (design R6).
    if binding_owner_key.is_some_and(|owner| info.removed_others().any(|cred| cred == owner)) {
        return Err(CommitRefusal::RemovesTheBindingOwner);
    }
    // Remove of someone else ⇒ Kick with the hierarchy against the target's role.
    let kick_allowed = info.removed_others().all(|removed_cred| {
        can(
            committer_role,
            Action::Kick,
            Some(target_role(removed_cred)),
            ctx,
        )
    });
    if kick_allowed {
        Ok(())
    } else {
        Err(CommitRefusal::NotPermitted)
    }
}

/// The local actor is always `me`, and both of its keys are derived here rather than
/// taken as a parameter: one can pass "one's own" hash in two different ways
/// (LXMF dest and identity_hash), and a caller who got it wrong would silently receive
/// `Member` instead of `Owner`. See [`GroupRegistry::role_of`].
fn my_role_keys(me: &PrivateIdentity) -> ([u8; ADDRESS_LEN], [u8; ADDRESS_LEN]) {
    (my_lxmf_dest_hash_for_owner(me), me.public().hash())
}

/// `KP-REQ-NO-RATE-LIMIT`: a KeyPackage already issued to a specific source.
/// Kept exactly so that a repeat of its request does not mint a new one —
/// see [`GroupRegistry::handle_kp_request`].
#[derive(Clone)]
struct IssuedKeyPackage {
    /// The serialised public part — exactly the bytes that have already gone out.
    bytes: Vec<u8>,
    /// When it was issued. TTL = `PENDING_INVITE_TTL_MS`.
    minted_at_ms: i64,
}

/// F8 S1: the result of `remove_member`. The caller (`node_loop`) fans out
/// `commit_bytes` to each of `fanout_targets` via path_table.
#[derive(Debug, Clone)]
pub struct RemoveOutcome {
    /// MLS Commit (the Remove inside) — broadcast to the remaining members.
    pub commit_bytes: Vec<u8>,
    /// Credentials of the remaining members (after remove, excluding self) —
    /// fan-out targets. Path resolution via path_table in node.rs.
    pub fanout_targets: Vec<Vec<u8>>,
    /// The group's epoch after remove (merge_pending_commit increments it).
    pub new_epoch: u64,
    /// Credential of the removed member (for logs/diagnostics).
    pub removed_credential: Vec<u8>,
    /// dest_hash of the removed member (passed back to
    /// `NodeEvent::GroupMemberRemoved`).
    pub removed_dest_hash: [u8; ADDRESS_LEN],
    /// Whose roles the commit changed: a removed co-owner takes away the admins
    /// it issued (a cleanup cascade).
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
}

/// F8 S2: the result of `leave_group`. The caller (`node_loop`) sends `min:mls_left`
/// to each of `fanout_targets` via path_table (a best-effort UI hint).
#[derive(Debug, Clone)]
pub struct LeaveOutcome {
    /// Credentials of the remaining members (excluding self) at the moment of leave —
    /// fan-out targets. Path resolution via path_table in node.rs.
    pub fanout_targets: Vec<Vec<u8>>,
    /// Held catch-ups of the group, dropped with it.
    pub held_catchups: usize,
}

/// The result of [`GroupRegistry::change_role`]. The caller fans out
/// `commit_bytes` to each of `fanout_targets`, as for a removal Commit.
#[derive(Debug, Clone)]
pub struct RoleChangeOutcome {
    /// GroupContextExtensions Commit with the new role registry.
    pub commit_bytes: Vec<u8>,
    /// Credentials of the other members (excluding self).
    pub fanout_targets: Vec<Vec<u8>>,
    /// The group's epoch after the commit.
    pub new_epoch: u64,
    /// Whose roles the commit changed (including the cascade of admins of the demoted co-owner).
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
}

/// GROUP-ROLES S6c: the reason for a fail-closed drop of an admin-block action.
/// Returned by [`GroupRegistry::apply_member_block`]; node.rs logs it and
/// drops it (warn). All variants ⇒ the block was NOT applied and NOT persisted.
#[derive(Debug)]
pub enum MemberBlockReject {
    /// `group_id` is unknown locally (we are not members).
    UnknownGroup,
    /// The actor (role by `F`, default Member) is not entitled to block
    /// `target` under this hierarchy (`can(actor, Kick, target)` = `false`).
    NotAuthorized,
    /// The CAS persist of blob V6 failed (version mismatch / store error).
    Persist(String),
}

/// F8 S1: magic+v1 prefix for the sealed entry blob (session snapshot +
/// dest_hash_map). V1 layout: `MAGIC(10) | n_map(u32 BE) | map_entries |
/// session_len(u32 BE) | session_blob`. Kept for backward-compat
/// reading of dev states from the F8 era; new encodes write V2 ([`ENTRY_BLOB_MAGIC_V2`]).
const ENTRY_BLOB_MAGIC_V1: &[u8] = b"min-ge-v1\0";

/// GROUP-FS F10 S1: the V2 format, adding the `blocked` list.
/// V2 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | session_len(u32) | session_blob`. Tombstone
/// blob (`b""`) is valid in both versions (the decoder returns an empty session).
const ENTRY_BLOB_MAGIC_V2: &[u8] = b"min-ge-v2\0";

/// SEC-1 P1: the V3 format, adding `owner_dest_hash` (the LXMF dest_hash of the
/// group's creator) for the production-grade check of `min:mls_kicked`
/// ("the sender must be the owner").
///
/// V3 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | session_len(u32) | session_blob`.
///
/// `owner_present` — a flag for `Option<[u8; ADDRESS_LEN]>` semantics: 0 = None (no
/// owner info, legacy/unknown), 1 = Some. The tombstone blob (`b""`)
/// is valid in all versions (the decoder returns an empty session).
const ENTRY_BLOB_MAGIC_V3: &[u8] = b"min-ge-v3\0";

/// GROUP-ROLES S1: the V4 format, adding `openness` + `role_table`
/// (Owner/Admin/Member per-member).
///
/// V4 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN]+role(u8))* | session_len(u32) | session_blob`.
///
/// `openness`: 0=Closed, 1=Open. `role(u8)`: 0=Owner/1=Admin/2=Member
/// ([`Role::to_u8`]). An unknown role byte ⇒ the entry is skipped (fail-open
/// to Member on the next `role_change`; decode does not fail —
/// forward-compat for the reserved 3/4). The tombstone blob (`b""`) is valid in all versions.
const ENTRY_BLOB_MAGIC_V4: &[u8] = b"min-ge-v4\0";

/// GROUP-ROLES S6a: the V5 format — the role entry is extended with the LWW token `ts` (f64
/// LXMF timestamp, 8 bytes `to_bits` LE) after the role byte.
///
/// V5 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* | session_len(u32) |
/// session_blob`.
///
/// The only difference from V4 is +8 bytes of `ts` per role record (25 vs 17). V4 blobs
/// are read by the legacy branch of [`decode_entry_blob`] with `ts=0.0`. The tombstone (`b""`)
/// is valid in all versions.
const ENTRY_BLOB_MAGIC_V5: &[u8] = b"min-ge-v5\0";

/// GROUP-ROLES S6c: the V6 format — the blocked section is extended with a per-target LWW
/// `(blocked, ts)`. A record = `dest_hash[ADDRESS_LEN] +
/// blocked(u8 0/1) + ts_bits(u64 LE)` = `ENTRY_TABLE_REC_LEN` (vs only dest_hash in V1-V5).
///
/// V6 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* | owner_present(u8)
/// | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1] | openness(u8) |
/// n_roles(u32) | role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* |
/// session_len(u32) | session_blob`.
///
/// The only difference from V5 is the blocked record 25 vs 16 bytes. V5 blobs are read by the
/// legacy branch of [`decode_entry_blob`] with migration `(true, 0.0)`. The tombstone
/// (`b""`) is valid in all versions.
const ENTRY_BLOB_MAGIC_V6: &[u8] = b"min-ge-v6\0";

/// Length of the role certificate a V7 blob may carry. The format left with
/// C4; the persisted layout still has to be read past it.
const V7_ROLE_CERT_LEN: usize = 106;

/// M2: V7 appends the certificate state after the role table.
///
/// V7 layout: the V6 layout up to the role entries, then `own_present(u8) |
/// [own certificate (V7_ROLE_CERT_LEN) if own_present==1] | n_pending(u32) |
/// pending_entries([u8; ADDRESS_LEN])* | session_len(u32) | session_blob`.
/// Read by skipping the certificate state: roles are read off the group
/// state now, so nothing is left to put it in.
const ENTRY_BLOB_MAGIC_V7: &[u8] = b"min-ge-v7\0";

/// V8 drops the role table and the certificate state — roles are
/// a function of the group state the session blob carries.
///
/// V8 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* |
/// owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1]
/// | openness(u8) | session_len(u32) | session_blob`. V1-V7 blobs decode with
/// their roles and certificates discarded.
const ENTRY_BLOB_MAGIC_V8: &[u8] = b"min-ge-v8\0";

/// V9 is V8 plus the sole voucher right after openness:
/// `voucher_present(u8) | [voucher_len(u32) | voucher] if voucher_present==1`.
const ENTRY_BLOB_MAGIC_V9: &[u8] = b"min-ge-v9\0";

// The V6 through V9 layouts share one decoder branch that skips the magic
// by the V6 length.
const _: () = assert!(
    ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V7.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V8.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V9.len()
);

/// Steps over `count` legacy role entries of `rec_len` bytes each.
fn skip_role_entries(
    blob: &[u8],
    p: usize,
    count: usize,
    rec_len: usize,
    version: &str,
) -> Result<usize, GroupRegistryError> {
    count
        .checked_mul(rec_len)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob {version}: truncated role entry"
            ))
        })
}

/// Steps over the V7 certificate state.
fn skip_cert_state(blob: &[u8], mut p: usize) -> Result<usize, GroupRegistryError> {
    let truncated = |what: &str| {
        GroupRegistryError::Registry(format!("decode_entry_blob v7: truncated {what}"))
    };
    let own_present = *blob.get(p).ok_or_else(|| truncated("own_present"))?;
    p += 1;
    match own_present {
        0 => {}
        1 => p += V7_ROLE_CERT_LEN,
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "decode_entry_blob v7: bad own_present flag {other}"
            )));
        }
    }
    let count_bytes = blob.get(p..p + 4).ok_or_else(|| truncated("n_pending"))?;
    let count = u32::from_be_bytes(count_bytes.try_into().expect("four bytes")) as usize;
    p += 4;
    count
        .checked_mul(ADDRESS_LEN)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| truncated("pending entry"))
}

fn encode_entry_blob(
    session_blob: &[u8],
    map: &HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    blocked: &BlockTable,
    owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    openness: Openness,
    sole_voucher: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ENTRY_BLOB_MAGIC_V9.len()
            + 4
            + map.len() * 64
            + 4
            + blocked.len() * ENTRY_TABLE_REC_LEN
            + 1
            + ADDRESS_LEN
            + 1
            + 1
            + 4
            + sole_voucher.map_or(0, <[u8]>::len)
            + 4
            + session_blob.len(),
    );
    out.extend_from_slice(ENTRY_BLOB_MAGIC_V9);
    let n = u32::try_from(map.len()).expect("map.len fits u32 (group bounded)");
    out.extend_from_slice(&n.to_be_bytes());
    // Deterministic order (test stability + reproducible blob): sort
    // by dest_hash. The Map is a HashMap by itself — the iter order varies.
    let mut items: Vec<(&[u8; ADDRESS_LEN], &Vec<u8>)> = map.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    for (dh, cred) in items {
        out.extend_from_slice(dh.as_slice());
        let cl = u32::try_from(cred.len()).expect("credential bytes fit u32");
        out.extend_from_slice(&cl.to_be_bytes());
        out.extend_from_slice(cred);
    }
    // F10 S1 / S6c: the blocked LWW register (BTreeMap ⇒ a deterministic
    // iterator). Each record `ENTRY_TABLE_REC_LEN`: dest_hash + blocked(u8 0/1) +
    // ts_bits(u64 LE).
    let nb = u32::try_from(blocked.len()).expect("blocked.len fits u32");
    out.extend_from_slice(&nb.to_be_bytes());
    for (dh, (blk, ts)) in blocked {
        out.extend_from_slice(dh.as_slice());
        out.push(u8::from(*blk));
        out.extend_from_slice(&ts.to_bits().to_le_bytes());
    }
    // SEC-1 P1: owner_dest_hash (V3+).
    match owner_dest_hash {
        Some(owner) => {
            out.push(1u8);
            out.extend_from_slice(&owner);
        }
        None => {
            out.push(0u8);
        }
    }
    // GROUP-ROLES S1 (V4): openness. V8: no role table after it.
    out.push(openness.to_u8());
    // V9: the sole voucher.
    match sole_voucher {
        Some(voucher) => {
            out.push(1u8);
            let vl = u32::try_from(voucher.len()).expect("credential bytes fit u32");
            out.extend_from_slice(&vl.to_be_bytes());
            out.extend_from_slice(voucher);
        }
        None => out.push(0u8),
    }
    let sl = u32::try_from(session_blob.len()).expect("session blob fits u32");
    out.extend_from_slice(&sl.to_be_bytes());
    out.extend_from_slice(session_blob);
    out
}

/// F8 S1 (F10 S1 extended, SEC-1 P1): the result type of [`decode_entry_blob`] —
/// (session-blob, dest_hash→credential, blocked, owner_dest_hash). An alias,
/// moved out of the signature to satisfy `clippy::type_complexity`.
type DecodedEntryBlob = (
    Vec<u8>,
    HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    BlockTable,
    Option<[u8; ADDRESS_LEN]>,
    Openness,
    Option<Vec<u8>>,
);

/// The mirror of [`encode_entry_blob`]. Used by the production restart restore
/// (see [`GroupRegistry::restore_from_store`]) — at startup the sealed
/// blob from `mls_groups` is read and decoded into `(session_blob, dest_hash_map, blocked)`,
/// `Session::from_snapshot` restores the MLS state, and it is bound into the
/// active [`GroupEntry`].
fn decode_entry_blob(blob: &[u8]) -> Result<DecodedEntryBlob, GroupRegistryError> {
    let read_u32 = |buf: &[u8], pos: usize| -> Result<u32, GroupRegistryError> {
        if buf.len() < pos + 4 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob: truncated u32".into(),
            ));
        }
        Ok(u32::from_be_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
        ]))
    };

    // V6 (current, GROUP-ROLES S6c): V5 + the blocked LWW register (25-byte record:
    // dest_hash + blocked(u8 0/1) + ts_bits(u64 LE)).
    // M2: V7 is V6 plus the certificate state before the session blob.
    // V8 is V6 without the role table.
    let v7 = blob.starts_with(ENTRY_BLOB_MAGIC_V7);
    // V9 is V8 plus the sole voucher.
    let v9 = blob.starts_with(ENTRY_BLOB_MAGIC_V9);
    let v8 = v9 || blob.starts_with(ENTRY_BLOB_MAGIC_V8);
    if v7 || v8 || blob.starts_with(ENTRY_BLOB_MAGIC_V6) {
        let mut p = ENTRY_BLOB_MAGIC_V6.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BlockTable::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN + 1 + 8 {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated blocked entry".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let blk = blob[p] != 0;
            p += 1;
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&blob[p..p + 8]);
            p += 8;
            let ts = f64::from_bits(u64::from_le_bytes(ts_bytes));
            // NaN/Inf not from a valid encode; defensively → 0.0 (oldest).
            let ts = if ts.is_finite() { ts } else { 0.0 };
            blocked.insert(dh, (blk, ts));
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v6-v8: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v6-v8: bad owner_present flag {other}"
                )));
            }
        };
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v6-v8: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        let mut sole_voucher = None;
        if v9 {
            let present = *blob.get(p).ok_or_else(|| {
                GroupRegistryError::Registry(
                    "decode_entry_blob v9: truncated voucher_present".into(),
                )
            })?;
            p += 1;
            match present {
                0 => {}
                1 => {
                    let vl = read_u32(blob, p)? as usize;
                    p += 4;
                    let voucher = blob.get(p..p.saturating_add(vl)).ok_or_else(|| {
                        GroupRegistryError::Registry(
                            "decode_entry_blob v9: truncated voucher".into(),
                        )
                    })?;
                    sole_voucher = Some(voucher.to_vec());
                    p += vl;
                }
                other => {
                    return Err(GroupRegistryError::Registry(format!(
                        "decode_entry_blob v9: bad voucher_present flag {other}"
                    )));
                }
            }
        }
        if !v8 {
            let nr = read_u32(blob, p)? as usize;
            p = skip_role_entries(blob, p + 4, nr, ENTRY_TABLE_REC_LEN, "v6/v7")?;
        }
        if v7 {
            p = skip_cert_state(blob, p)?;
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((session_blob, map, blocked, owner, openness, sole_voucher));
    }

    // V5 (legacy, GROUP-ROLES S6a; S6c: blocked migrated as (true, 0.0)): V4 +
    // per-role LWW token ts (f64 bits LE).
    if blob.starts_with(ENTRY_BLOB_MAGIC_V5) {
        let mut p = ENTRY_BLOB_MAGIC_V5.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v5: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v5: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v5: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table (S6a: each record `ENTRY_TABLE_REC_LEN` — dest_hash + role + ts_bits).
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ENTRY_TABLE_REC_LEN, "v5")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V4 (legacy, GROUP-ROLES S1; S6a: decoded with ts=0.0): V3 + openness + role_table.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V4) {
        let mut p = ENTRY_BLOB_MAGIC_V4.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v4: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v4: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v4: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table.
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ADDRESS_LEN + 1, "v4")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V3 (legacy SEC-1 P1): magic + map + blocked + owner + session.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V3) {
        let mut p = ENTRY_BLOB_MAGIC_V3.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: capacity bounded by the actual blob length (entry ≥ `ENTRY_MAP_REC_MIN_LEN`) —
        // otherwise a malicious n=0xFFFFFFFF would allocate gigabytes before the loop
        // (the loop itself on a bogus n hits a truncation Err).
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v3: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v3: bad owner_present flag {other}"
                )));
            }
        };
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            Openness::Closed,
            None,
        ));
    }

    // V2 (legacy F10-S1 era): magic + map + blocked + session. owner = None.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V2) {
        let mut p = ENTRY_BLOB_MAGIC_V2.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: see V3 — bound the capacity by the blob length.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v2: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            None,
            Openness::Closed,
            None,
        ));
    }

    // V1 (legacy F8 era): magic + map + session. There was no blocked.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V1) {
        let mut p = ENTRY_BLOB_MAGIC_V1.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: see V3 — bound the capacity by the blob length.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v1: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((
            session_blob,
            map,
            BlockTable::new(),
            None,
            Openness::Closed,
            None,
        ));
    }

    // Legacy F4–F6 raw Session::snapshot (no magic).
    Ok((
        blob.to_vec(),
        HashMap::new(),
        BlockTable::new(),
        None,
        Openness::Closed,
        None,
    ))
}

// ─── `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin ───

/// One unanswered question: a Welcome that arrived without a QR pin, held
/// until the user says yes or no.
///
/// The bytes are kept because consent has to be executable: on "yes" the node
/// joins from exactly these bytes, and there is no way to ask the sender for
/// them again.
#[derive(Debug, Clone, PartialEq)]
struct PendingInviteOffer {
    /// The Welcome itself, as it arrived.
    welcome_bytes: Vec<u8>,
    /// Group the Welcome invites into (from the staged GroupContext).
    group_id: Vec<u8>,
    /// LXMF dest the owner binding claims. A claim, not a proof — see
    /// [`InviteOffer::owner_unverified`].
    owner_dest: [u8; ADDRESS_LEN],
    /// Whether we have never written to this sender ourselves. Decided once,
    /// when the row is created, and kept so the reserve accounting survives a
    /// restart without re-reading the store.
    from_stranger: bool,
    /// How many earlier Welcomes from this sender this row replaced
    /// ([`UNPINNED_INVITE_PROMPTS_PER_SENDER`]).
    superseded: u32,
    /// When the row stops being shown; TTL is [`PENDING_INVITE_TTL_MS`], for
    /// symmetry with the invite window: a question that outlived the
    /// invitation leads to a Welcome its sender already considers dead.
    expires_at_ms: i64,
}

/// What the node shows the user about one held invitation, and what
/// `NodeEvent::GroupInviteOffered` carries.
#[derive(Debug, Clone, PartialEq)]
pub struct InviteOffer {
    /// Who delivered the Welcome (SEC-5 verified `source_hash`).
    pub sender: [u8; ADDRESS_LEN],
    /// The group the Welcome invites to.
    pub group_id: Vec<u8>,
    /// The owner the binding names.
    pub owner_dest: [u8; ADDRESS_LEN],
    /// Always `true` on this path, and said out loud rather than implied: the
    /// address in an owner binding is not tied to the key beside it, so a
    /// group entered without a QR pin shows an owner nobody has verified.
    /// The mark is cleared by nothing short of a pin, which this group by
    /// definition never had.
    pub owner_unverified: bool,
    /// How many earlier Welcomes from this sender the row has replaced.
    pub superseded: u32,
}

/// What an incoming `min:mls_welcome` turned into.
#[derive(Debug)]
pub enum ReceivedWelcome {
    /// The QR pin names the signer of this Welcome: joined, as before.
    Joined(Box<HandleWelcomeOut>),
    /// No pin: a question is now waiting for the user.
    Offered(InviteOffer),
    /// No pin, and this sender already had a question waiting: it was
    /// replaced by this one.
    Superseded(InviteOffer),
    /// No pin and no room. Nothing is sent back to the sender — a refusal
    /// that answered would confirm to a flooder that the address is live.
    Refused {
        /// Distinct senders refused inside the current window; the UI shows
        /// this as one aggregate line, not as rows.
        refused_senders: usize,
    },
}

/// What answering a held invitation did.
#[derive(Debug)]
pub enum InviteAnswer {
    /// "Yes": joined from the held bytes.
    Joined(Box<HandleWelcomeOut>),
    /// "No": the row and its bytes are gone, and the KeyPackage the Welcome
    /// would have spent is released.
    Refused,
    /// No row for that sender — it expired, or was already answered.
    Unknown,
}

/// The three prompt-queue limits as the registry reads them.
///
/// A field rather than three direct constant reads for one reason: arms D3
/// and W2 (`tests/group_unpinned_invite_consent.rs`) are counterfactuals that have
/// to switch a limit off and be seen to go red. Production never writes it —
/// [`GroupRegistry::set_invite_prompt_limits_for_test`] is test-only and
/// `test_only_api_stays_test_only` holds that.
#[derive(Debug, Clone, Copy)]
struct InvitePromptLimits {
    max: usize,
    from_strangers_max: usize,
}

impl Default for InvitePromptLimits {
    fn default() -> Self {
        Self {
            max: UNPINNED_INVITE_PROMPTS_MAX,
            from_strangers_max: UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        }
    }
}

// ─────────────── F4-PREJOIN: pre-join state snapshot ───────────────

/// The magic of the pre-join state snapshot. The version is in the magic itself: a foreign/old blob
/// is rejected whole, not parsed halfway. Earlier versions are not
/// enumerated here: a snapshot with a foreign magic is not read, and parsing it
/// halfway is exactly what the version in the magic does not allow.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: v3, because the snapshot now also carries
/// the questions awaiting a human answer (together with the Welcome bytes by which the
/// answer is executed), and groups whose owner nobody verified. A v2 snapshot
/// must be rejected whole, not read as v3 with an empty queue:
/// read that way, a restart would lose the questions while leaving alive the private
/// init-keys they belong to — which is the silent half of the defect being cured.
const PREJOIN_BLOB_MAGIC_V3: &[u8] = b"min-gp-v3\0";

/// v4 changes only the outstanding section: each group's distinct payloads
/// are written once in a table, and a queue row names its payload by index.
/// In v3 every row carried its own copy, so one Commit fanned out to n
/// members was written n times. A v3 snapshot is still read — the sections
/// are the same, so reading it is not reading half of something else.
const PREJOIN_BLOB_MAGIC_V4: &[u8] = b"min-gp-v4\0";

/// On-disk layout of the outstanding section; the rest of the snapshot is
/// the same in both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PrejoinFormat {
    /// Payload inline in every row.
    V3,
    /// Payload table per group, rows reference it by `u32` index.
    V4,
}

/// The read cursor of the snapshot. A separate type, because there are seven fields and manual
/// `p += …` arithmetic on each of them is exactly the class where a slice drifts
/// silently (`WIDTH-DRIFT`: the compiler does not see slice arithmetic).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], GroupRegistryError> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            GroupRegistryError::Registry("prejoin blob: length overflowed usize".into())
        })?;
        if end > self.buf.len() {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: truncated at {}..{} of {}",
                self.pos,
                end,
                self.buf.len()
            )));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, GroupRegistryError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, GroupRegistryError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    fn i64(&mut self) -> Result<i64, GroupRegistryError> {
        Ok(self.u64()? as i64)
    }

    fn u8(&mut self) -> Result<u8, GroupRegistryError> {
        Ok(self.take(1)?[0])
    }

    /// A length-prefixed chunk.
    fn blob(&mut self) -> Result<Vec<u8>, GroupRegistryError> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn addr(&mut self) -> Result<[u8; ADDRESS_LEN], GroupRegistryError> {
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(self.take(ADDRESS_LEN)?);
        Ok(out)
    }

    fn hash32(&mut self) -> Result<[u8; 32], GroupRegistryError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }

    /// Ed25519 signing key. Kept separate from [`Self::hash32`], although the width today
    /// is the same: the width is named by `ED25519_PUB_LEN`, and these two must not drift
    /// apart silently — that is, they need not (`WIDTH-DRIFT`).
    fn sign_pub(&mut self) -> Result<[u8; ED25519_PUB_LEN], GroupRegistryError> {
        let mut out = [0u8; ED25519_PUB_LEN];
        out.copy_from_slice(self.take(ED25519_PUB_LEN)?);
        Ok(out)
    }

    /// Record count of the section. A cap against an inflated `u32` from an untrusted
    /// snapshot: the row is sealed under our DEK, but a forged/corrupt blob has no right to
    /// request an allocation by a number read from disk (`WITH-CAPACITY`, `d33085b`).
    /// The upper bound is how many minimum-size records would fit in the rest of the buffer.
    fn count(&mut self) -> Result<usize, GroupRegistryError> {
        let n = self.u32()? as usize;
        let remaining = self.buf.len().saturating_sub(self.pos);
        if n > remaining {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: {n} entries declared with {remaining} bytes left"
            )));
        }
        Ok(n)
    }
}

fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    let n = u32::try_from(bytes.len()).expect("prejoin: chunk fits in u32");
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_count(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("prejoin: entry count fits in u32");
    out.extend_from_slice(&n.to_be_bytes());
}

/// The variant tag of [`FanoutKind`] on disk. Numbers, not strings: a separator from
/// a string literal has already once drifted onto a trailing space.
const FANOUT_TAG_WELCOME: u8 = 0x01;
const FANOUT_TAG_COMMIT: u8 = 0x02;
/// Retired tags of the two role fan-outs. A snapshot written
/// before the cutover can still hold such a row; it is read past and
/// dropped, the role now travelling in a commit.
const FANOUT_TAG_ROLE_CHANGE: u8 = 0x03;
const FANOUT_TAG_ROLE_CERT: u8 = 0x04;

/// The order of the snapshot's sections. Changing it ⇒ the magic changes, otherwise an old blob
/// would parse as the new one and yield plausible garbage.
#[derive(Default)]
struct PrejoinSnapshot {
    identity_state: Option<Vec<u8>>,
    pending_invites: Vec<([u8; ADDRESS_LEN], PendingInvite)>,
    issued_keypackages: Vec<([u8; ADDRESS_LEN], IssuedKeyPackage)>,
    outstanding_fanouts: Vec<(Vec<u8>, Vec<OutstandingFanout>)>,
    recent_welcomes: Vec<([u8; 32], i64)>,
    pending_qr_tokens: Vec<([u8; 32], PendingQrToken)>,
    expected_welcome_owners: Vec<([u8; ADDRESS_LEN], ExpectedWelcomeOwner)>,
    pending_invite_offers: Vec<([u8; ADDRESS_LEN], PendingInviteOffer)>,
    unverified_owner_groups: Vec<Vec<u8>>,
}

fn encode_prejoin_blob(snap: &PrejoinSnapshot) -> Vec<u8> {
    encode_prejoin_blob_as(snap, PrejoinFormat::V4)
}

/// The format is a parameter only so that tests can write the v3 snapshot
/// that a node upgraded from it will read; production writes v4.
fn encode_prejoin_blob_as(snap: &PrejoinSnapshot, format: PrejoinFormat) -> Vec<u8> {
    let magic = match format {
        PrejoinFormat::V3 => PREJOIN_BLOB_MAGIC_V3,
        PrejoinFormat::V4 => PREJOIN_BLOB_MAGIC_V4,
    };
    let mut out = Vec::with_capacity(magic.len() + 512);
    out.extend_from_slice(magic);

    match snap.identity_state.as_deref() {
        Some(state) => {
            out.push(1u8);
            put_blob(&mut out, state);
        }
        None => out.push(0u8),
    }

    put_count(&mut out, snap.pending_invites.len());
    for (peer, inv) in &snap.pending_invites {
        out.extend_from_slice(peer);
        put_blob(&mut out, &inv.group_id);
        out.extend_from_slice(&(inv.expires_at_ms as u64).to_be_bytes());
        out.extend_from_slice(&(inv.last_kp_req_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.issued_keypackages.len());
    for (source, issued) in &snap.issued_keypackages {
        out.extend_from_slice(source);
        put_blob(&mut out, &issued.bytes);
        out.extend_from_slice(&(issued.minted_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.outstanding_fanouts.len());
    for (group_id, queue) in &snap.outstanding_fanouts {
        put_blob(&mut out, group_id);
        let table = fanout_payload_table(queue);
        if format == PrejoinFormat::V4 {
            put_count(&mut out, table.len());
            for payload in &table {
                put_blob(&mut out, payload);
            }
        }
        put_count(&mut out, queue.len());
        for f in queue {
            put_blob(&mut out, &f.target_cred);
            let (tag, payload) = match &f.kind {
                FanoutKind::Welcome(b) => (FANOUT_TAG_WELCOME, b),
                FanoutKind::Commit(b) => (FANOUT_TAG_COMMIT, b),
            };
            out.push(tag);
            match format {
                PrejoinFormat::V3 => put_blob(&mut out, payload),
                PrejoinFormat::V4 => {
                    let index = table
                        .iter()
                        .position(|t| same_payload(t, payload))
                        .expect("prejoin: the table was built from this queue");
                    put_count(&mut out, index);
                }
            }
            out.extend_from_slice(&f.target_epoch.to_be_bytes());
            out.extend_from_slice(&(f.last_sent_ms as u64).to_be_bytes());
            out.extend_from_slice(&(f.expires_at_ms as u64).to_be_bytes());
        }
    }

    put_count(&mut out, snap.recent_welcomes.len());
    for (key, first_seen_ms) in &snap.recent_welcomes {
        out.extend_from_slice(key);
        out.extend_from_slice(&(*first_seen_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_qr_tokens.len());
    for (token, pending) in &snap.pending_qr_tokens {
        out.extend_from_slice(token);
        put_blob(&mut out, &pending.group_id);
        out.extend_from_slice(&(pending.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.expected_welcome_owners.len());
    for (owner, pin) in &snap.expected_welcome_owners {
        out.extend_from_slice(owner);
        out.extend_from_slice(&pin.signing_key);
        put_blob(&mut out, &pin.group_id);
        out.extend_from_slice(&(pin.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_invite_offers.len());
    for (sender, offer) in &snap.pending_invite_offers {
        out.extend_from_slice(sender);
        put_blob(&mut out, &offer.welcome_bytes);
        put_blob(&mut out, &offer.group_id);
        out.extend_from_slice(&offer.owner_dest);
        out.push(u8::from(offer.from_stranger));
        out.extend_from_slice(&offer.superseded.to_be_bytes());
        out.extend_from_slice(&(offer.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.unverified_owner_groups.len());
    for group_id in &snap.unverified_owner_groups {
        put_blob(&mut out, group_id);
    }

    out
}

/// Distinct payloads of one group's queue, in first-seen order.
fn fanout_payload_table(queue: &[OutstandingFanout]) -> Vec<&Arc<[u8]>> {
    let mut table: Vec<&Arc<[u8]>> = Vec::new();
    for f in queue {
        let payload = match &f.kind {
            FanoutKind::Welcome(b) | FanoutKind::Commit(b) => b,
        };
        if !table.iter().any(|t| same_payload(t, payload)) {
            table.push(payload);
        }
    }
    table
}

/// Pointer first: rows of one invite share the `Arc`, so the byte compare
/// runs only between payloads that really differ, and stops at the length.
fn same_payload(a: &Arc<[u8]>, b: &Arc<[u8]>) -> bool {
    Arc::ptr_eq(a, b) || a == b
}

fn decode_prejoin_blob(blob: &[u8]) -> Result<PrejoinSnapshot, GroupRegistryError> {
    let mut cur = Cursor::new(blob);
    // Both magics have one length; the assert keeps the single `take` honest.
    const _: () = assert!(PREJOIN_BLOB_MAGIC_V3.len() == PREJOIN_BLOB_MAGIC_V4.len());
    let magic = cur.take(PREJOIN_BLOB_MAGIC_V4.len())?;
    let format = if magic == PREJOIN_BLOB_MAGIC_V4 {
        PrejoinFormat::V4
    } else if magic == PREJOIN_BLOB_MAGIC_V3 {
        PrejoinFormat::V3
    } else {
        return Err(GroupRegistryError::Registry(
            "prejoin blob: foreign magic — the snapshot is not ours or is another version".into(),
        ));
    };

    let identity_state = match cur.u8()? {
        0 => None,
        1 => Some(cur.blob()?),
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: unknown identity flag {other}"
            )))
        }
    };

    let n = cur.count()?;
    let mut pending_invites = Vec::with_capacity(n);
    for _ in 0..n {
        let peer = cur.addr()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        let last_kp_req_ms = cur.i64()?;
        pending_invites.push((
            peer,
            PendingInvite {
                group_id,
                expires_at_ms,
                last_kp_req_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut issued_keypackages = Vec::with_capacity(n);
    for _ in 0..n {
        let source = cur.addr()?;
        let bytes = cur.blob()?;
        let minted_at_ms = cur.i64()?;
        issued_keypackages.push((
            source,
            IssuedKeyPackage {
                bytes,
                minted_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut outstanding_fanouts = Vec::with_capacity(n);
    for _ in 0..n {
        let group_id = cur.blob()?;
        let table: Vec<Arc<[u8]>> = match format {
            PrejoinFormat::V3 => Vec::new(),
            PrejoinFormat::V4 => {
                let t = cur.count()?;
                let mut table = Vec::with_capacity(t);
                for _ in 0..t {
                    table.push(Arc::from(cur.blob()?));
                }
                table
            }
        };
        let m = cur.count()?;
        let mut queue = Vec::with_capacity(m);
        for _ in 0..m {
            let target_cred = cur.blob()?;
            let tag = cur.u8()?;
            let payload: Arc<[u8]> = match format {
                PrejoinFormat::V3 => Arc::from(cur.blob()?),
                PrejoinFormat::V4 => {
                    let index = cur.u32()? as usize;
                    table.get(index).cloned().ok_or_else(|| {
                        GroupRegistryError::Registry(format!(
                            "prejoin blob: payload reference {index} with a table of {}",
                            table.len()
                        ))
                    })?
                }
            };
            let kind = match tag {
                FANOUT_TAG_WELCOME => Some(FanoutKind::Welcome(payload)),
                FANOUT_TAG_COMMIT => Some(FanoutKind::Commit(payload)),
                FANOUT_TAG_ROLE_CERT | FANOUT_TAG_ROLE_CHANGE => None,
                other => {
                    return Err(GroupRegistryError::Registry(format!(
                        "prejoin blob: unknown fanout tag 0x{other:02x}"
                    )))
                }
            };
            let target_epoch = cur.u64()?;
            let last_sent_ms = cur.i64()?;
            let expires_at_ms = cur.i64()?;
            let Some(kind) = kind else { continue };
            queue.push(OutstandingFanout {
                target_cred,
                kind,
                target_epoch,
                last_sent_ms,
                expires_at_ms,
            });
        }
        outstanding_fanouts.push((group_id, queue));
    }

    let n = cur.count()?;
    let mut recent_welcomes = Vec::with_capacity(n);
    for _ in 0..n {
        let key = cur.hash32()?;
        recent_welcomes.push((key, cur.i64()?));
    }

    let n = cur.count()?;
    let mut pending_qr_tokens = Vec::with_capacity(n);
    for _ in 0..n {
        let token = cur.hash32()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        pending_qr_tokens.push((
            token,
            PendingQrToken {
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut expected_welcome_owners = Vec::with_capacity(n);
    for _ in 0..n {
        let owner = cur.addr()?;
        let signing_key = cur.sign_pub()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        expected_welcome_owners.push((
            owner,
            ExpectedWelcomeOwner {
                signing_key,
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut pending_invite_offers = Vec::with_capacity(n);
    for _ in 0..n {
        let sender = cur.addr()?;
        let welcome_bytes = cur.blob()?;
        let group_id = cur.blob()?;
        let owner_dest = cur.addr()?;
        let from_stranger = cur.u8()? != 0;
        let superseded = cur.u32()?;
        let expires_at_ms = cur.i64()?;
        pending_invite_offers.push((
            sender,
            PendingInviteOffer {
                welcome_bytes,
                group_id,
                owner_dest,
                from_stranger,
                superseded,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut unverified_owner_groups = Vec::with_capacity(n);
    for _ in 0..n {
        unverified_owner_groups.push(cur.blob()?);
    }

    if cur.pos != blob.len() {
        return Err(GroupRegistryError::Registry(format!(
            "prejoin blob: {} extra bytes in the tail",
            blob.len() - cur.pos
        )));
    }

    Ok(PrejoinSnapshot {
        identity_state,
        pending_invites,
        issued_keypackages,
        outstanding_fanouts,
        recent_welcomes,
        pending_qr_tokens,
        expected_welcome_owners,
        pending_invite_offers,
        unverified_owner_groups,
    })
}

#[derive(Debug, Clone)]
struct PendingInvite {
    group_id: Vec<u8>,
    expires_at_ms: i64,
    /// ANNOUNCE-A5: when the last `kp_req` went to this peer. `kp_req`
    /// was one-shot, and before the slim this almost always worked: the very first
    /// message arrived
    /// (signed and checkable).
    /// After the slim, **the first message to a new peer is certainly not verifiable** —
    /// he knows us only by core keys and must first fetch the bundle. Without a repeat,
    /// the invite would die silently and the group would not be created at all.
    last_kp_req_ms: i64,
}

/// GROUP-FS F10 S4: per-token pending state on the owner side. Each
/// generate_invite_token(group_id) produces an independent 32-byte token and
/// expiry (PENDING_INVITE_TTL_MS = 1 hour; mirrors pending_invites). On an
/// incoming min:qr_invite from a scanner the token is looked up by its 32-byte key;
/// match ⇒ one-shot consume + trigger AddGroupMember.
#[derive(Debug, Clone)]
struct PendingQrToken {
    group_id: Vec<u8>,
    expires_at_ms: i64,
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`: the scanner-side pin from the scanned QR.
///
/// Previously the pin was a single address, and that is what broke it: an address is a hash
/// of three keys, and a group binding may name ANY address next to ANY signing key. Mallory,
/// holding our KeyPackage, made a group with Alice's address and his own key, and the pin matched.
/// The anchor is therefore the signing key itself, read by a human from Alice's screen,
/// not a value derived from it.
///
/// `group_id` is the same binding for "where to": a pin on one inviter alone would otherwise
/// accept a Welcome into any of his groups, not the one whose QR was scanned.
/// It is never empty: `InviteUri.parse` without a `gid` gives `null`, and the FFI
/// rejects an empty `group_id_hex`. So the check is unconditional — there is no branch
/// "gid not named ⇒ do not check", it would be fail-open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedWelcomeOwner {
    /// The inviter's Ed25519 signing key from the QR. Checked against the signer of
    /// GroupInfo (`provenance.signer_signature_key`) — this is the same key as
    /// `PrivateIdentity::public().sign_pub_bytes()`, because
    /// `Identity::from_min_identity` puts it into both the credential and the signer.
    signing_key: [u8; ED25519_PUB_LEN],
    /// `gid` from the same QR.
    group_id: Vec<u8>,
    expires_at_ms: i64,
}

/// The node's MLS groups and everything around joining them: pending
/// invites, held Welcomes, outstanding fan-outs and buffered messages.
pub struct GroupRegistry {
    /// The pre-join singleton Identity per node. Used for:
    /// (1) `handle_kp_request` — generating a fresh KP via `keypackage()`;
    /// (2) `handle_welcome` — decode (the private init-key lives in this provider).
    /// Lazy init. `join_from_welcome` takes the `Identity` by value, but
    /// receives a COPY (`Identity::try_clone`), so the singleton survives both
    /// a successful join and a rejected Welcome — overlapping invites no longer burn each
    /// other (`F4-MULTI-GROUP-IDENTITY`, `WELCOME-IDENTITY-BURN`). The snapshot in
    /// `group_prejoin` survives a restart.
    identity: Option<Identity>,
    /// TASK-170 §5: group messages this process has delivered.
    dedup: crate::group_dedup::GroupDedup,
    /// `group_id` (raw bytes from `Session::group_id_bytes()`) → entry.
    groups: HashMap<Vec<u8>, GroupEntry>,
    /// `source_hash` of a future member → `(group_id, expires_at_ms)`. On an
    /// incoming kp_resp the lookup is by `source_hash` (an atomic match: only
    /// the one we are actually waiting for may call add_member).
    /// `PENDING-INVITE-KEYED-BY-PEER-ONLY`: the key is the pair `(peer, group_id)`,
    /// not a bare `peer`. By the address alone, a second invite of the same
    /// person into another group overwrote the first silently: `insert` returned
    /// the previous value, which nobody read.
    pending_invites: HashMap<([u8; ADDRESS_LEN], Vec<u8>), PendingInvite>,
    /// `KP-REQ-NO-RATE-LIMIT`: what we have already issued to this source. The key is
    /// the `source_hash` of the requester; see [`GroupRegistry::handle_kp_request`].
    issued_keypackages: HashMap<[u8; ADDRESS_LEN], IssuedKeyPackage>,
    /// `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: the moments of mints over the last
    /// `PENDING_INVITE_TTL_MS` window. Kept apart from `issued_keypackages`,
    /// because a successful join wipes that map entirely (`join_welcome`),
    /// while the budget must survive the join — otherwise after each joining a window
    /// opens of exactly `MAX_PENDING_KEY_PACKAGES` mints, i.e. an eviction of all
    /// the still-pending invites.
    mint_window: VecDeque<i64>,
    /// GROUP-FS F6 S3: the per-group queue of deferred fan-outs (Welcome to the
    /// new member + Commit to the existing ones). A 60 s tick repeats the un-acked ones.
    outstanding_fanouts: HashMap<Vec<u8>, Vec<OutstandingFanout>>,
    /// GROUP-FS F6 S3: the per-group ring buffer of app msgs that did not
    /// decrypt (our epoch lags the sender's). On `apply_commit` the flush repeats the
    /// decrypt; gc drops them by TTL.
    buffered_app_msgs: HashMap<Vec<u8>, VecDeque<BufferedAppMsg>>,
    /// TASK-170 §5: catch-ups from senders that are not yet a leaf here,
    /// waiting for the Commit that makes them one. In memory only.
    catchup_hold: crate::catchup_hold::CatchupHold,
    /// TASK-220: this node's recent group messages, kept for a NACK.
    sent_keep: crate::group_nack::SentKeep,
    /// TASK-220: messages this node gave up on, to name to their carriers.
    nack_queue: crate::group_nack::NackQueue,
    /// TASK-220: ciphertexts this node opened lately; a second copy of one
    /// is not named as lost.
    opened: crate::group_nack::Opened,
    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: the per-group queue of commits that did not
    /// land but may still land (see [`DeferredCommit`]). It is re-run on
    /// every incoming commit up to a fixed point. In RAM (a mirror of
    /// `buffered_app_msgs`): losing it buries nothing — the commit comes again via a
    /// repeat from the sender's `outstanding_fanouts`.
    deferred_commits: HashMap<Vec<u8>, VecDeque<DeferredCommit>>,
    /// Incoming commits deferred, by reason — counted on
    /// arrival, whether or not the queue admits them; drain retries are not
    /// counted.
    deferred_by_future_epoch: u64,
    /// GROUP-FS F6 S4: the dedup window of recently seen Welcomes.
    /// Key = `blake3(welcome_bytes)[..32]` (deterministic, not linkable on the
    /// wire); value = `first_seen_ms`. On a repeat Welcome with the same hash —
    /// a silent drop. TTL `WELCOME_DEDUP_TTL_MS`.
    recent_welcomes: HashMap<[u8; 32], i64>,
    /// GROUP-FS F10 S4: QR-invite tokens (owner-side pending-table). Key =
    /// The 32-byte token from `min://invite?token=…`; value = (group_id, expiry).
    /// One-shot: consumed on an incoming `min:qr_invite` from a scanner.
    /// GC via `gc()` on TTL (a mirror of pending_invites).
    pending_qr_tokens: HashMap<[u8; 32], PendingQrToken>,
    /// GROUP-ROLES S6b: the scanner-side TOFU pin of the expected welcome owners.
    /// Key = `inviter_dest_hash` from the scanned QR (the one the newcomer
    /// trusts out-of-band); value — see [`ExpectedWelcomeOwner`].
    /// Filled on `AcceptInviteByQr`. Consumed on a successful join; GC by TTL
    /// (mirror pending_invites).
    expected_welcome_owners: HashMap<[u8; ADDRESS_LEN], ExpectedWelcomeOwner>,
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Welcomes held for the user's
    /// answer, keyed by the sender who delivered them — which is what makes
    /// [`UNPINNED_INVITE_PROMPTS_PER_SENDER`] true by construction. Persisted
    /// in the prejoin snapshot: a row that did not survive a restart would
    /// leave the private init key alive with nothing left to ask about.
    pending_invite_offers: HashMap<[u8; ADDRESS_LEN], PendingInviteOffer>,
    /// Senders whose Welcome found no room, and when. Distinct senders, not
    /// refusals: the aggregate line says "invitations from new senders are
    /// not shown", and a flooder repeating from one address is one sender.
    /// Aged out by the same TTL pass as everything else here.
    refused_invite_senders: HashMap<[u8; ADDRESS_LEN], i64>,
    /// Groups entered through a question rather than a pin. Their owner is
    /// shown as unverified for as long as they exist, because nothing short
    /// of a QR pin can tie the binding's address to its key.
    unverified_owner_groups: BTreeSet<Vec<u8>>,
    /// See [`InvitePromptLimits`]: constants in production, switchable only
    /// by the counterfactual arms.
    invite_prompt_limits: InvitePromptLimits,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the reassembly buffer for a split
    /// (`min:group_meta_frag`), key `(source_hash, blob_id)`. Different
    /// senders and concurrent splits from one sender (a different
    /// `blob_id`) do not overlap. See [`GroupRegistry::record_fragment`].
    frag_bufs: HashMap<([u8; ADDRESS_LEN], [u8; min_lxmf::GROUP_META_FRAG_ID_LEN]), FragBuf>,
    /// TASK-256: new cuts refused for want of room in [`Self::frag_bufs`].
    frag_refused_full: u64,
    /// TASK-253: the `group_prejoin` row version last read or written (0:
    /// none seen), the base a journaled snapshot is applied over.
    prejoin_version: u64,
    /// TASK-253: a locked store refused the snapshot, and the spool holds
    /// no row of it yet.
    prejoin_unjournaled: bool,
    /// TASK-253: the spool row holding the snapshot a locked store refused.
    prejoin_journal_row: Option<i64>,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: an unfinished assembly of one
/// split. `chunks[i] = Some(..)` ⇔ fragment `i` has already been received.
struct FragBuf {
    total: u16,
    chunks: Vec<Option<Vec<u8>>>,
    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: the moment the first fragment of this
    /// split arrived. The TTL is counted from it, not from the last fragment — otherwise
    /// a sender topping up one chunk per TTL would keep the buffer
    /// alive forever.
    first_seen_ms: i64,
    /// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: the sender was not known when the
    /// split began (see [`GroupRegistry::frag_source_is_known`]).
    /// Such buffers share the pool [`MAX_STRANGER_FRAG_BUFS`].
    stranger: bool,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the ceiling on SIMULTANEOUSLY started
/// (unfinished) splits — DoS resistance against flooding the map with an endless
/// number of `(source_hash, blob_id)` pairs with `total>1` and one chunk each.
/// Existing unfinished splits keep being assembled; new ones above the ceiling
/// are dropped silently (mirror of `MAX_BLOCKED_SEND_PEERS`) — a sender who has the
/// path bandwidth will repeat the split on the next retry tick.
const MAX_FRAG_BUFS: usize = 64;

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: the ceiling on the parts DECLARED
/// by all unfinished splits together (the sum of `total`).
///
/// While the index was a `u8`, the collector's memory was bounded by the type itself:
/// 64 buffers of ≤ 255 parts. With `u16` one split may declare up to
/// [`min_lxmf::MAX_GROUP_META_FRAG_PARTS`] parts, and without this ceiling an
/// outsider filling 64 buffers would order four times the former amount.
/// The number equals the former worst case — raising the index does not raise
/// memory, it redistributes it: fewer simultaneous splits, but each longer.
/// The pin — `record_fragment_refuses_past_the_declared_parts_budget`.
const MAX_FRAG_PARTS_DECLARED: usize = MAX_FRAG_BUFS * u8::MAX as usize;

/// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: the share of the pool that splits of
/// unknown senders may occupy — by buffers and by declared parts.
///
/// A stranger is legitimate: a Welcome comes from an owner we do not yet
/// know, so non-members are not rejected outright. But without its own share, a set of
/// one-off identities held all [`MAX_FRAG_BUFS`] for [`FRAG_BUF_TTL_MS`],
/// and a split of a group member was never assembled. The pin —
/// `tests/group_fragment_buffer_exhaustion.rs`.
const MAX_STRANGER_FRAG_BUFS: usize = MAX_FRAG_BUFS / 2;
const MAX_STRANGER_FRAG_PARTS: usize = MAX_FRAG_PARTS_DECLARED / 2;

/// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: how many unfinished splits one unknown
/// sender may hold. An honest sender is enough: it sends one invite, and a full repeat
/// comes once per `OUTSTANDING_RETRY_MIN_MS`.
const MAX_FRAG_BUFS_PER_STRANGER: usize = 4;

/// `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: whether the split carries a parity part.
///
/// The sender adds parity only when there are two or more data parts,
/// so it NEVER produces `total == 2`: one part gives `total = 1`,
/// two — `total = 3`. Hence a two can come only from a sender without parity, and it must
/// be read the old way, otherwise half of someone else's message would silently
/// go into "redundancy". The pin — the test
/// `a_total_of_two_is_read_as_two_data_chunks`.
fn has_parity(total: u16) -> bool {
    total >= 3
}

/// How many parts of the split are data (i.e. go into the assembled wire).
///
/// It is public for the sake of ONE copy of the rule: the integration tests have their own
/// split assembler (`tests/common/mod.rs::group_meta_messages`), and on 2026-09-18, when
/// parity appeared, it diverged from this one — it glued parity into the data, and
/// `group_control_apply_ack` went red on `BadSignature`. Tests must not recompute the rule
/// on their own.
pub fn data_parts(total: u16) -> usize {
    if has_parity(total) {
        total as usize - 1
    } else {
        total as usize
    }
}

/// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: the TTL of an unfinished split. A mirror of
/// [`BUFFER_TTL_MS`]/[`WELCOME_DEDUP_TTL_MS`] — the same codebase standard
/// "5 minutes" for short-lived assembly state, with the same instrument
/// (`gc_expired_frag_bufs`, called from the tick of `on_group_pending`, a mirror of
/// `gc_expired_buffered`/`gc_expired_welcome_dedup`), and the same reason:
/// an honest split arrives within seconds (a partial repeat of a fragment —
/// `GROUP_META_FRAG_SEND_RETRIES` × `GROUP_META_FRAG_SEND_BACKOFF`, milliseconds;
/// a repeat of the WHOLE message — `OUTSTANDING_RETRY_MIN_MS` = 60 s, and it
/// comes with a NEW `blob_id`, so the old buffer is orphaned anyway).
/// TTL only, with no LRU eviction of live buffers on overflow: unlike
/// `recent_welcomes` (a dedup cache, where losing an entry is safe — at worst a
/// duplicate gets through), eviction here erases chunks ALREADY received
/// of someone else's message being assembled — so current traffic would suffer more
/// than a temporary refusal to a newcomer. A pathological sender sending one chunk of
/// `total>1` 64 times in a row gets the budget again every 5 minutes —
/// the same budget as before this fix (overflow), but not forever.
const FRAG_BUF_TTL_MS: i64 = 5 * 60_000;

impl Default for GroupRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupRegistry {
    /// An empty registry: no group, no pending invite, no pre-join identity yet.
    pub fn new() -> Self {
        Self {
            identity: None,
            dedup: crate::group_dedup::GroupDedup::default(),
            groups: HashMap::new(),
            pending_invites: HashMap::new(),
            issued_keypackages: HashMap::new(),
            mint_window: VecDeque::new(),
            outstanding_fanouts: HashMap::new(),
            buffered_app_msgs: HashMap::new(),
            catchup_hold: crate::catchup_hold::CatchupHold::default(),
            sent_keep: crate::group_nack::SentKeep::default(),
            nack_queue: crate::group_nack::NackQueue::default(),
            opened: crate::group_nack::Opened::default(),
            deferred_commits: HashMap::new(),
            deferred_by_future_epoch: 0,
            recent_welcomes: HashMap::new(),
            pending_qr_tokens: HashMap::new(),
            expected_welcome_owners: HashMap::new(),
            pending_invite_offers: HashMap::new(),
            refused_invite_senders: HashMap::new(),
            unverified_owner_groups: BTreeSet::new(),
            invite_prompt_limits: InvitePromptLimits::default(),
            frag_bufs: HashMap::new(),
            frag_refused_full: 0,
            prejoin_version: 0,
            prejoin_unjournaled: false,
            prejoin_journal_row: None,
        }
    }

    /// A registry whose dedup set holds `cap` entries.
    #[cfg(test)]
    pub(crate) fn with_dedup_capacity(cap: usize) -> Self {
        let mut reg = Self::new();
        reg.dedup = crate::group_dedup::GroupDedup::with_capacity(cap);
        reg
    }

    /// TASK-170 §5: remember a delivered group message, or name a repeat.
    pub fn sight_message(
        &mut self,
        group_id: &[u8],
        sender_key: &[u8],
        msg_ts_ms: i64,
        body: &[u8],
        now_ms: i64,
    ) -> crate::group_dedup::Sighting {
        self.dedup
            .sight(group_id, sender_key, msg_ts_ms, body, now_ms)
    }

    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: accept one fragment of a split.
    /// Returns `Some(reassembled_wire)` when this fragment completes all `total` pieces
    /// (the buffer is removed at once — one-shot); otherwise
    /// `None` (the fragment is counted and we wait for the rest, or it was rejected).
    ///
    /// A different `total` for an existing `(source_hash, blob_id)` — a desync/substitution
    /// of indices ⇒ the fragment is rejected and the existing buffer is NOT touched (we do not let
    /// one broken/malicious packet spoil an honest split already accumulated). A new `(source_hash,
    /// blob_id)` beyond [`MAX_FRAG_BUFS`] — first [`Self::gc_expired_frag_bufs`]
    /// (`GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: live buffers younger than
    /// [`FRAG_BUF_TTL_MS`] are not freed by this), and only if there is still no room
    /// after that — it is rejected whole.
    pub fn record_fragment(
        &mut self,
        source_hash: [u8; ADDRESS_LEN],
        frag: &min_lxmf::GroupMetaFragRef,
        now_ms: i64,
    ) -> Option<Vec<u8>> {
        // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: the parser already cuts such
        // fragments, but the method is public, and a buffer with `total == 0` would
        // never assemble.
        if frag.total == 0 || frag.index >= frag.total {
            return None;
        }
        let key = (source_hash, frag.blob_id);
        if !self.frag_bufs.contains_key(&key) {
            let stranger = !self.frag_source_is_known(&source_hash);
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.gc_expired_frag_bufs(now_ms);
            }
            while !self.frag_pool_has_room(frag.total)
                && self.evict_heaviest_frag_buf(&source_hash, false)
            {}
            // TASK-258: the strangers' share frees a place the same way,
            // among strangers only.
            while stranger
                && !self.frag_buf_has_room(frag.total, Some(&source_hash))
                && self.evict_heaviest_frag_buf(&source_hash, true)
            {}
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.frag_refused_full += 1;
                return None;
            }
            self.frag_bufs.insert(
                key,
                FragBuf {
                    total: frag.total,
                    chunks: vec![None; frag.total as usize],
                    first_seen_ms: now_ms,
                    stranger,
                },
            );
        }
        let buf = self.frag_bufs.get_mut(&key)?;
        if buf.total != frag.total || (frag.index as usize) >= buf.chunks.len() {
            return None;
        }
        buf.chunks[frag.index as usize] = Some(frag.chunk.clone());

        // `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: the last part is parity, not
        // data, and it does not go into the output. It can be assembled in two cases: all
        // data is in place, or exactly one part is erased and the parity is present.
        let n_data = data_parts(buf.total);
        let parity_index = buf.total as usize - 1;
        let mut missing = (0..n_data).filter(|i| buf.chunks[*i].is_none());
        let first_missing = missing.next();
        let more_than_one_missing = missing.next().is_some();
        let repairable = first_missing.is_some()
            && !more_than_one_missing
            && has_parity(buf.total)
            && buf.chunks[parity_index].is_some();
        if first_missing.is_some() && !repairable {
            return None;
        }

        let mut buf = self.frag_bufs.remove(&key).expect("just inserted/updated");

        if let Some(gap) = first_missing {
            let mut recovered = buf.chunks[parity_index]
                .as_ref()
                .expect("repairable checked presence")
                .clone();
            // The XOR width is the parity length: the sender computes it over the
            // chunks padded with zeros to the full part width.
            for (i, chunk) in buf.chunks.iter().enumerate().take(n_data) {
                if i == gap {
                    continue;
                }
                let chunk = chunk.as_ref().expect("exactly one part erased");
                if chunk.len() > recovered.len() {
                    // A part longer than the parity — the split is not the one it claims
                    // to be. Silently returning garbage is not allowed.
                    return None;
                }
                for (o, b) in recovered.iter_mut().zip(chunk.iter()) {
                    *o ^= *b;
                }
            }
            if gap + 1 == n_data {
                // The last part is shorter than the others, and its true length the
                // receiver does not learn from the parity — only from the trailing zeros of the
                // padding. The guess is safe: the assembled split is further verified by the
                // signature (`node.rs`, `min_lxmf::verify`), so a miss degrades into
                // "message lost", not into corruption.
                while recovered.last() == Some(&0) {
                    recovered.pop();
                }
            }
            buf.chunks[gap] = Some(recovered);
        }

        let mut out = Vec::new();
        for chunk in buf.chunks.into_iter().take(n_data) {
            out.extend_from_slice(&chunk.expect("all data in place or restored"));
        }
        Some(out)
    }

    /// GROUP-ROLES S6b: remember the inviter from the scanned QR as a
    /// trusted welcome owner (TOFU). Idempotently updates the expiry.
    /// `now_ms` — the moment of the scan; TTL = `PENDING_INVITE_TTL_MS` (a mirror of
    /// pending-invite). Called from `AcceptInviteByQr` after the token is sent.
    pub fn expect_welcome_owner(
        &mut self,
        inviter_dest: [u8; ADDRESS_LEN],
        inviter_key: [u8; ED25519_PUB_LEN],
        group_id: Vec<u8>,
        now_ms: i64,
    ) {
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.expected_welcome_owners.insert(
            inviter_dest,
            ExpectedWelcomeOwner {
                signing_key: inviter_key,
                group_id,
                expires_at_ms,
            },
        );
    }

    /// GROUP-ROLES S6b + `GROUP-FABRICATED-IN-OWNERS-NAME`: the TOFU decision on the
    /// welcome owner (pure, testable).
    ///
    /// `true` ⇔ there are no active expectations (a non-QR join — fallback to the SEC-5
    /// source-verify / the earlier S5 baseline; there is no authenticity there, this is
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`) OR a pin on `inviter_dest` exists and
    /// matched **entirely**: the signing key and the group_id.
    ///
    /// All three quantities are needed separately.
    /// - An address without a key — the old rule, and it is fabricated: the binding may
    ///   place a foreign address next to its own key.
    /// - A key without an address would not say WHO the inviter is to the group
    ///   (the owner by the binding or the admin by certificate) — this half is
    ///   resolved by `join_welcome` before the call.
    /// - A key without a group_id would accept a Welcome into any group of the inviter, and
    ///   not into the one whose QR was scanned.
    pub fn welcome_owner_allowed(
        &self,
        inviter_dest: &[u8; ADDRESS_LEN],
        signer_key: &[u8],
        group_id: &[u8],
    ) -> bool {
        if self.expected_welcome_owners.is_empty() {
            return true;
        }
        self.expected_welcome_owners
            .get(inviter_dest)
            .is_some_and(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// GROUP-ROLES S6b: consume the expectation after a successful join (one-shot,
    /// a mirror of pending_invites). A no-op if there was no expectation.
    pub fn consume_expected_welcome_owner(&mut self, owner_dest: &[u8; ADDRESS_LEN]) {
        self.expected_welcome_owners.remove(owner_dest);
    }

    /// Number of active welcome-owner expectations (tests + diagnostics).
    pub fn expected_welcome_owner_count(&self) -> usize {
        self.expected_welcome_owners.len()
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: does an armed QR pin name the
    /// leaf that signed this Welcome's GroupInfo?
    ///
    /// Separate from [`Self::welcome_owner_allowed`], which answers a
    /// different question and answers `true` on an empty map — that is the
    /// join rule, and "nothing to compare against" is a legitimate pass for
    /// it. Here an empty map is the whole defect: it means nobody was
    /// scanned, and the user has to be asked instead. The key is the signer,
    /// because that is the one value in a Welcome that openmls has already
    /// checked against the tree.
    pub fn welcome_is_pinned(&self, signer_key: &[u8], group_id: &[u8]) -> bool {
        self.expected_welcome_owners
            .values()
            .any(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// Incoming `min:mls_welcome`, one decision: join it or hold it.
    ///
    /// The Welcome is read first ([`Session::peek_owned_welcome`], on a
    /// throwaway copy of the pre-join identity — never on the singleton,
    /// whose private init key the join on "yes" still needs). If a pin names
    /// its signer, this is the QR path and the join happens exactly as
    /// before. Otherwise the node does **not** join: it files a question,
    /// and `NodeEvent::GroupInviteOffered` puts it in front of the user.
    ///
    /// Nothing is sent back to the sender on any outcome, refusal included.
    pub fn receive_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        source_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<ReceivedWelcome, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        let preview = Session::peek_owned_welcome(identity, welcome_bytes)?;
        if self.welcome_is_pinned(&preview.signer_signature_key, &preview.group_id) {
            return self
                .join_welcome(me, welcome_bytes, store)
                .map(|out| ReceivedWelcome::Joined(Box::new(out)));
        }
        let from_stranger = !store
            .outbox_has_any_to(&source_hash)
            .map_err(|e| GroupRegistryError::Store(format!("outbox_has_any_to: {e}")))?;
        let superseded = match self.pending_invite_offers.get(&source_hash) {
            // The sender already holds the one row he is entitled to, so this
            // Welcome replaces it instead of taking a second.
            //
            // The replaced bytes are dropped WITHOUT releasing their
            // KeyPackage: a repeat from the same sender is encrypted to the
            // same minted KeyPackage (`handle_kp_request` returns what it
            // already gave him), so forgetting it here would disarm the very
            // row that replaced it.
            Some(existing) => Some(existing.superseded.saturating_add(1)),
            None => {
                let limits = self.invite_prompt_limits;
                let strangers = self.invite_offers_from_strangers();
                let full = self.pending_invite_offers.len() >= limits.max;
                let strangers_full = from_stranger && strangers >= limits.from_strangers_max;
                if full || strangers_full {
                    // Refuse the new one rather than evict a waiting one: a
                    // row the user has not seen yet is the thing the queue
                    // exists to protect. The sender is told nothing.
                    self.refused_invite_senders.insert(source_hash, now_ms);
                    tracing::info!(
                        sender = %hex::encode(source_hash),
                        from_stranger,
                        rows = self.pending_invite_offers.len(),
                        strangers,
                        "unpinned invite refused: the prompt queue is full for this sender's class",
                    );
                    return Ok(ReceivedWelcome::Refused {
                        refused_senders: self.refused_invite_senders.len(),
                    });
                }
                None
            }
        };
        let offer = PendingInviteOffer {
            welcome_bytes: welcome_bytes.to_vec(),
            group_id: preview.group_id.clone(),
            owner_dest: preview.owner_dest,
            // Kept from the row being replaced: whether the victim ever wrote
            // to this address is a fact about the pair, not about the
            // Welcome, and re-reading it per Welcome would let a flooder
            // change his class by resending.
            from_stranger: self
                .pending_invite_offers
                .get(&source_hash)
                .map(|existing| existing.from_stranger)
                .unwrap_or(from_stranger),
            superseded: superseded.unwrap_or(0),
            expires_at_ms: now_ms.saturating_add(PENDING_INVITE_TTL_MS),
        };
        let out = InviteOffer {
            sender: source_hash,
            group_id: offer.group_id.clone(),
            owner_dest: offer.owner_dest,
            owner_unverified: true,
            superseded: offer.superseded,
        };
        self.pending_invite_offers.insert(source_hash, offer);
        // The row has to survive a restart: without it the spent slot of the
        // key-package pool stays taken and there is nothing left to ask
        // about.
        self.persist_prejoin(me, store);
        match superseded {
            Some(_) => Ok(ReceivedWelcome::Superseded(out)),
            None => Ok(ReceivedWelcome::Offered(out)),
        }
    }

    /// The user's answer to one held invitation.
    ///
    /// "Yes" joins from the held bytes — from the singleton identity, whose
    /// private init key the question deliberately did not spend. "No" drops
    /// the row and releases that key
    /// ([`Identity::forget_welcome_keypackages`]), so that a refusal frees a
    /// pool slot exactly as joining does.
    pub fn answer_group_invite(
        &mut self,
        me: &PrivateIdentity,
        sender: &[u8; ADDRESS_LEN],
        accept: bool,
        store: &mut min_store::Store,
        _now_ms: i64,
    ) -> Result<InviteAnswer, GroupRegistryError> {
        let Some(offer) = self.pending_invite_offers.remove(sender) else {
            return Ok(InviteAnswer::Unknown);
        };
        if !accept {
            self.forget_offer_keypackages(&offer.welcome_bytes);
            self.persist_prejoin(me, store);
            return Ok(InviteAnswer::Refused);
        }
        let joined = self.join_welcome(me, &offer.welcome_bytes, store);
        match &joined {
            // Nothing verified who owns this group: the user vouched for the
            // sender, not for the binding.
            Ok(out) => {
                self.unverified_owner_groups.insert(out.group_id.clone());
            }
            // TASK-289: the store refused, not the Welcome; the question
            // stays for another yes, its init key kept by `join_welcome`.
            Err(GroupRegistryError::Store(_)) => {
                self.pending_invite_offers.insert(*sender, offer);
            }
            Err(_) => {}
        }
        self.persist_prejoin(me, store);
        joined.map(|out| InviteAnswer::Joined(Box::new(out)))
    }

    /// `KP-MINT-UNBOUNDED`: release the KeyPackage a held Welcome would have
    /// spent. Called when the user says no and when a row expires — the two
    /// ways a question ends without a join.
    fn forget_offer_keypackages(&self, welcome_bytes: &[u8]) {
        let Some(identity) = self.identity.as_ref() else {
            return;
        };
        match identity.forget_welcome_keypackages(welcome_bytes) {
            Ok(freed) => tracing::debug!(freed, "kp-cap: released after a declined invitation"),
            Err(e) => tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed"),
        }
    }

    /// TASK-225: whether the identity still holds the private half of a
    /// memoized KeyPackage. An error reads as "no": a fresh mint is the
    /// answer that cannot be dead.
    fn holds_issued_keypackage(&self, kp_bytes: &[u8]) -> bool {
        let Some(identity) = self.identity.as_ref() else {
            return false;
        };
        identity.holds_keypackage(kp_bytes).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, "kp memo: holds_keypackage failed — minting afresh");
            false
        })
    }

    /// How many prompt rows belong to senders we have never written to.
    fn invite_offers_from_strangers(&self) -> usize {
        self.pending_invite_offers
            .values()
            .filter(|offer| offer.from_stranger)
            .count()
    }

    /// Unanswered questions (tests, diagnostics, UI count).
    pub fn pending_invite_offer_count(&self) -> usize {
        self.pending_invite_offers.len()
    }

    /// Unanswered questions from senders we have never written to.
    pub fn pending_invite_offers_from_strangers(&self) -> usize {
        self.invite_offers_from_strangers()
    }

    /// How many earlier Welcomes this sender's row has replaced; `None` when
    /// he holds no row.
    pub fn pending_invite_offer_superseded(&self, sender: &[u8; ADDRESS_LEN]) -> Option<u32> {
        self.pending_invite_offers
            .get(sender)
            .map(|offer| offer.superseded)
    }

    /// Distinct senders refused for lack of room inside the current window.
    pub fn refused_invite_senders(&self) -> usize {
        self.refused_invite_senders.len()
    }

    /// Was this group entered by answering a question rather than by a pin?
    /// `true` ⇒ its owner is a claim nobody checked, and the UI says so.
    pub fn group_owner_unverified(&self, group_id: &[u8]) -> bool {
        self.unverified_owner_groups.contains(group_id)
    }

    /// Size of the pre-join identity's serialised state (tests +
    /// diagnostics). Arm D2 reads it before and after a question is staged:
    /// unchanged ⇒ the staging really happened somewhere else.
    pub fn identity_state_len(&mut self, me: &PrivateIdentity) -> usize {
        self.ensure_identity(me)
            .ok()
            .and_then(|identity| identity.serialize_state().ok())
            .map(|state| state.len())
            .unwrap_or(0)
    }

    /// Counterfactual instrument for arms D3 and W2: replaces the two queue
    /// limits. Test-only; `test_only_api_stays_test_only` fails if production
    /// ever calls it.
    pub fn set_invite_prompt_limits_for_test(&mut self, max: usize, from_strangers_max: usize) {
        self.invite_prompt_limits = InvitePromptLimits {
            max,
            from_strangers_max,
        };
    }

    /// Counterfactual instrument for arm D2: hands out the singleton pre-join
    /// identity itself, so the arm can stage a Welcome on it instead of on a
    /// copy and spend the private init key a later join needs. Test-only —
    /// `test_only_api_stays_test_only` lists it, and it is deliberately not
    /// wrapped here: a wrapper would be a production-half call site of
    /// `Session::peek_owned_welcome_on_this_identity_for_test` and would keep
    /// that symbol off the same list.
    pub fn prejoin_identity_for_test(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&Identity, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        Ok(&*identity)
    }

    /// Lazy-init pre-join singleton-Identity.
    fn ensure_identity(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&mut Identity, GroupRegistryError> {
        if self.identity.is_none() {
            self.identity = Some(Identity::from_min_identity(me)?);
        }
        Ok(self.identity.as_mut().expect("identity just set"))
    }

    /// Number of active groups (for tests and diagnostics).
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Number of pending invites (for tests and diagnostics).
    pub fn pending_count(&self) -> usize {
        self.pending_invites.len()
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: addresses of group members,
    /// that the node knows **itself**, not from the caller's word.
    ///
    /// Why: the group roster in the UI is assembled only from events, and they get lost
    /// (bus overflow on the Rust side; no subscriber after
    /// `onStop` on the Kotlin side). There was nobody to resynchronise with:
    /// the role snapshot was filtered by a list that the caller itself had sent,
    /// so it mirrored the same lost copy.
    ///
    /// The authority and its boundary are named precisely: membership is taken from the MLS
    /// tree (`other_members_credentials`), and the address for a credential comes from
    /// `dest_hash_map`, which is filled with **announce-verified** pairs
    /// (`learn_member_credentials`). So a member who has never announced itself
    /// will not appear here — the same boundary named in the doc block of
    /// [`Self::member_credential`], not a separate defect.
    /// The owner is added separately: its pair is an authorization pin, not a record
    /// map.
    pub fn known_member_dests(&self, group_id: &[u8]) -> Vec<[u8; ADDRESS_LEN]> {
        let Some(entry) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let live = entry.session.other_members_credentials();
        let mut out: Vec<[u8; ADDRESS_LEN]> = entry
            .dest_hash_map
            .iter()
            .filter(|(_, cred)| live.iter().any(|c| c == *cred))
            .map(|(dest, _)| *dest)
            .collect();
        if let Some(owner) = entry.owner_dest_hash {
            out.push(owner);
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: addresses blocked in the group
    /// **right now**. Until then only predicates were exposed (`is_blocked`,
    /// `is_blocked_anywhere`), so asking "who is blocked" was
    /// impossible — one could only check a guess. Because of this, the UI, whose map
    /// of blocks is live-only and empty at process start, did not show, after a restart,
    /// the "Unblock" item: Rust kept blocking, while lifting the block
    /// had become impossible.
    ///
    /// Only entries with `blocked == true` are returned: an `(false, ts)` entry
    /// exists for the LWW replay and is not a block. Order is
    /// by address (`BTreeMap`), so it is stable across calls.
    /// Unknown group ⇒ an empty vector.
    pub fn blocked_snapshot(&self, group_id: &[u8]) -> Vec<[u8; ADDRESS_LEN]> {
        self.groups
            .get(group_id)
            .map(|e| {
                e.blocked
                    .iter()
                    .filter(|(_, (blocked, _))| *blocked)
                    .map(|(dest, _)| *dest)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: size of the LWW table
    /// `blocked` of the group, bounded by [`MAX_LWW_TABLE_ENTRIES`]. `None` —
    /// no such group.
    pub fn lww_table_size(&self, group_id: &[u8]) -> Option<usize> {
        self.groups.get(group_id).map(|e| e.blocked.len())
    }

    /// `KP-MINT-UNBOUNDED`: how many issued KeyPackages are still held
    /// by the pre-join identity. Ceiling: `min_ratchet::MAX_PENDING_KEY_PACKAGES`;
    /// `0` until the first `kp_req` (the identity is created lazily).
    pub fn pending_keypackage_count(&self) -> usize {
        self.identity
            .as_ref()
            .map(|i| i.pending_keypackage_count())
            .unwrap_or(0)
    }

    /// How many incoming commits were deferred for a missing
    /// earlier epoch — since C3 the only reason a commit waits. Repeats
    /// driven from the queue are not counted.
    pub fn deferred_future_epoch_count(&self) -> u64 {
        self.deferred_by_future_epoch
    }

    /// `KP-MINT-UNBOUNDED`: how many KeyPackages the cap has evicted. `> 0` ⇒
    /// more incoming `kp_req` than the node can hold at once —
    /// either spam, or the cap is too tight for the real load.
    pub fn evicted_keypackage_count(&self) -> u64 {
        self.identity
            .as_ref()
            .map(|i| i.evicted_keypackage_count())
            .unwrap_or(0)
    }

    /// Production load path: at startup
    /// (`node.rs`, after `GroupRegistry::new()`) every sealed
    /// `mls_groups` row for the current identity is re-read and restored as active
    /// [`GroupEntry`] in memory. Without this wiring, active groups do not
    /// survive a node restart (saved on disk, never reloaded).
    ///
    /// Contract:
    /// - Idempotent: a repeated call on a full registry — overwrites
    ///   entries with the same session snapshots (consistency-safe; session
    ///   self-contained). The caller usually calls it exactly once, right after `new()`.
    /// - Skip tombstones: a row with an empty `blob` (left/removed/wiped) OR
    ///   a tombstone decoded to an empty `session_blob` (`session_blob.is_empty()`) is skipped
    ///   without error. The `previous_membership` flag is stored in the row → the UI knows that
    ///   it was a member via [`min_store::Store::mls_group_load`], not via restore.
    /// - Skip corrupt: a row with an unreadable `blob` (unseal/decode err) is logged
    ///   with `warn!` and skipped — better to lose one group than to brick
    ///   the whole startup pipeline (mirror of the `replay_outbox_at_startup` policy).
    ///
    /// All groups for the current identity sit under one `credential_pk` =
    /// `Identity::from_min_identity(me).credential_pubkey()` (determinism:
    /// signer pubkey = `me.public().sign_pub` — `from_min_identity` does not
    /// randomise it). Therefore `mls_group_list_by_cred(cred_pk)` returns
    /// exactly the group_ids that belong to the current node.
    ///
    /// Returns the number of restored active entries (without tombstone/
    /// corrupt ones). `Err` only if `list_by_cred` itself failed at the SQL level —
    /// per-group errors are logged and skipped, not propagated.
    pub fn restore_from_store(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<usize, GroupRegistryError> {
        let identity = Identity::from_min_identity(me)?;
        let credential_pk = identity.credential_pubkey();
        let group_ids = store
            .mls_group_list_by_cred(&credential_pk)
            .map_err(|e| GroupRegistryError::Store(format!("list_by_cred: {e}")))?;
        let mut restored = 0usize;
        for gid in group_ids {
            let row = match store.mls_group_load(&gid) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: mls_group_load failed, skipping");
                    continue;
                }
            };
            // Tombstone (legacy/explicit): empty raw blob → group left/
            // removed. The row is kept for the UI ("previous_membership"), but
            // no active entry is created.
            if row.blob.is_empty() {
                continue;
            }
            let (session_blob, dest_hash_map, blocked, owner_dest_hash, openness, sole_voucher) =
                match decode_entry_blob(&row.blob) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: decode_entry_blob failed, skipping");
                        continue;
                    }
                };
            // Tombstone-v2 (valid decoder but empty session_blob) — also skipped.
            if session_blob.is_empty() {
                continue;
            }
            let session = match Session::from_snapshot(&session_blob) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: Session::from_snapshot failed, skipping");
                    continue;
                }
            };
            self.groups.insert(
                gid,
                GroupEntry {
                    session,
                    credential_pk: row.credential_pk,
                    persisted_version: row.version,
                    dest_hash_map,
                    previous_membership: row.previous_membership,
                    blocked,
                    owner_dest_hash,
                    openness,
                    sole_voucher,
                    unsaved: false,
                    prior_unread: false,
                    unjournaled: false,
                    journal_row: None,
                },
            );
            restored += 1;
        }
        // `F4-PREJOIN`: the pre-join state is brought up by the SAME boot call, in the
        // same `spawn_blocking`. An error here must not bring down the group restore:
        // joined groups and unfinished invites are independent things, and losing the
        // second is no reason to lose the first.
        if let Err(e) = self.restore_prejoin(me, store) {
            tracing::warn!(error = %e, "GROUP restore: pre-join snapshot not restored — continuing without it");
        }
        Ok(restored)
    }

    /// TASK-252: writes every group a locked store refused. The node calls
    /// this on `DekUnlock`. Returns how many groups reached the disk; one the
    /// store still refuses stays unsaved and is tried again on the next
    /// unlock.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let mut saved = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unsaved) {
            match persist_entry(entry, group_id, store) {
                Ok(()) if !entry.unsaved => saved += 1,
                Ok(()) => {}
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP unlock: unsaved state not written"),
            }
        }
        saved
    }

    /// TASK-252: seal every group whose unsaved state changed to the spool,
    /// so a process death before unlock does not lose it. With «background
    /// delivery» off nothing is written while locked, and the state lives in
    /// memory only. Returns how many rows were written.
    pub fn journal_unsaved(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        background_delivery: bool,
        now_ms: i64,
    ) -> usize {
        if !background_delivery {
            return 0;
        }
        let mut written = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unjournaled) {
            match entry.journal(group_id, store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP journal: unsaved state not journaled"),
            }
        }
        if self.prejoin_unjournaled {
            match self.journal_prejoin(store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(error = %e, "pre-join journal: snapshot not journaled"),
            }
        }
        written
    }

    /// TASK-252: at start, before [`Self::restore_from_store`], write the
    /// journal a previous run left in the spool. The latest row of each
    /// group is applied when the disk has not moved past the state it was
    /// built on; every row of the group is used up either way. A locked
    /// store leaves the journal for a start that can write. The pre-join
    /// snapshot (TASK-253) is applied the same way. Returns how many rows
    /// were written, groups and snapshot together.
    pub fn apply_journal(me: &PrivateIdentity, store: &mut min_store::Store) -> usize {
        if store.is_locked() {
            return 0;
        }
        let rows = match store.spool_list() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "GROUP journal: spool_list failed");
                return 0;
            }
        };
        let mut latest: BTreeMap<Vec<u8>, (crate::spool::GroupStateSpoolRecord, Vec<i64>)> =
            BTreeMap::new();
        let mut prejoin: Option<(crate::spool::PrejoinSpoolRecord, Vec<i64>)> = None;
        for (id, sealed) in rows {
            let rec = match crate::spool::unseal(me, &sealed) {
                Ok(crate::spool::SpoolEntry::GroupState(rec)) => rec,
                Ok(crate::spool::SpoolEntry::Prejoin(rec)) => {
                    let mut ids = prejoin.take().map(|(_, ids)| ids).unwrap_or_default();
                    ids.push(id);
                    prejoin = Some((rec, ids));
                    continue;
                }
                _ => continue,
            };
            match latest.get_mut(&rec.group_id) {
                Some((last, ids)) => {
                    *last = rec;
                    ids.push(id);
                }
                None => {
                    latest.insert(rec.group_id.clone(), (rec, vec![id]));
                }
            }
        }
        let mut applied = 0usize;
        for (group_id, (rec, ids)) in latest {
            let row = match store.mls_group_load(&group_id) {
                Ok(row) => row,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: mls_group_load failed, the journal stays");
                    continue;
                }
            };
            let current = match &row {
                None => rec.prior_unread || rec.base_version == 0,
                Some(r) if rec.prior_unread => r.blob.is_empty() || r.epoch < rec.epoch,
                Some(r) => r.version == rec.base_version,
            };
            if current {
                let (expected, previous_membership) = match &row {
                    Some(r) => (r.version, rec.previous_membership || r.previous_membership),
                    None => (0, rec.previous_membership),
                };
                if let Err(e) = store.mls_group_save_cas(
                    &group_id,
                    &rec.credential_pk,
                    &rec.blob,
                    rec.epoch,
                    previous_membership,
                    expected,
                ) {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: save failed, the journal stays");
                    continue;
                }
                applied += 1;
            } else {
                tracing::info!(group_id = %hex::encode(&group_id),
                    "GROUP journal: the disk moved past the journal, dropped");
            }
            for id in ids {
                if let Err(e) = store.spool_delete(id) {
                    tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
                }
            }
        }
        if let Some((rec, ids)) = prejoin {
            applied += Self::apply_prejoin_journal(me, store, &rec, &ids);
        }
        applied
    }

    /// TASK-253: write the latest journaled pre-join snapshot when the row on
    /// disk is still the one it was built on, and use the journal up. A
    /// failed read or write leaves the journal for the next start.
    fn apply_prejoin_journal(
        me: &PrivateIdentity,
        store: &mut min_store::Store,
        rec: &crate::spool::PrejoinSpoolRecord,
        ids: &[i64],
    ) -> usize {
        let key = Self::prejoin_row_key(me);
        let disk_version = match store.group_prejoin_load(&key) {
            Ok(row) => row.map_or(0, |r| r.version),
            Err(e) => {
                tracing::warn!(error = %e, "pre-join journal: load failed, the journal stays");
                return 0;
            }
        };
        let mut applied = 0usize;
        if disk_version == rec.base_version {
            if let Err(e) = store.group_prejoin_save(&key, &rec.blob) {
                tracing::warn!(error = %e, "pre-join journal: save failed, the journal stays");
                return 0;
            }
            applied = 1;
        } else {
            tracing::info!(
                disk_version,
                base_version = rec.base_version,
                "pre-join journal: the disk moved past the journal, dropped"
            );
        }
        for &id in ids {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
        applied
    }

    /// Key of the `group_prejoin` row. Equals `Identity::credential_pubkey()` by construction:
    /// `Identity::from_min_identity` puts exactly the Ed25519 pubkey bytes into the credential,
    /// and builds the signer from them as well
    /// (`min-ratchet/src/lib.rs:262-272`). Taken directly, so as not to build an
    /// openmls provider just for 32 bytes on every snapshot entry.
    fn prejoin_row_key(me: &PrivateIdentity) -> Vec<u8> {
        me.public().sign_pub_bytes().to_vec()
    }

    /// `F4-PREJOIN`: write the pre-join state snapshot. Returns `true` if the snapshot
    /// landed on disk.
    ///
    /// **Fail-soft, and this is a requirement, not a convenience.** A locked Tier-2 DEK
    /// (`SEC-9`, screen locked) gives `Err(Locked)` on write. Propagating that error upward
    /// would mean that with the screen locked, `handle_kp_request`
    /// stops issuing KeyPackages, i.e. "you cannot be invited to a
    /// group" — whereas before persistence it worked via RAM in this situation.
    /// So **RAM remains authoritative**, and persistence is a best-effort write-through:
    /// if a write does not land —
    /// it is logged and we move on.
    ///
    /// `buffered_app_msgs` is deliberately NOT in the snapshot: it is the only one of the
    /// eight maps whose loss buries nothing (undecrypted app msgs come again
    /// from the sender), and it weighs ciphertexts and
    /// would be rewritten on every incoming message.
    ///
    /// TASK-253: a locked store marks the snapshot for the journal
    /// ([`Self::journal_unsaved`]); a save that lands uses the journal row up.
    pub fn persist_prejoin(&mut self, me: &PrivateIdentity, store: &mut min_store::Store) -> bool {
        let Some(blob) = self.prejoin_blob() else {
            return false;
        };
        match store.group_prejoin_save(&Self::prejoin_row_key(me), &blob) {
            Ok(version) => {
                tracing::trace!(version, bytes = blob.len(), "pre-join snapshot written");
                self.prejoin_version = version;
                self.prejoin_unjournaled = false;
                self.drop_prejoin_journal_row(store);
                true
            }
            Err(min_store::StoreError::Locked) => {
                tracing::debug!(
                    "pre-join not persisted: locked DEK — state lives in RAM until unlock"
                );
                self.prejoin_unjournaled = true;
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "pre-join snapshot not written");
                false
            }
        }
    }

    /// The encoded pre-join snapshot, or `None` when the identity state does
    /// not serialize.
    fn prejoin_blob(&self) -> Option<Vec<u8>> {
        let identity_state = match self.identity.as_ref().map(|i| i.serialize_state()) {
            Some(Ok(state)) => Some(state),
            Some(Err(e)) => {
                tracing::warn!(error = ?e, "pre-join: serialize_state failed — snapshot not written");
                return None;
            }
            None => None,
        };

        // Deterministic order: the maps are `HashMap`s, whose iterator order varies from
        // run to run, and the snapshot would be byte-unstable.
        let mut pending_invites: Vec<_> = self
            .pending_invites
            .iter()
            .map(|((peer, _), v)| (*peer, v.clone()))
            .collect();
        // The snapshot key is still a single `peer` (the format does not change:
        // `group_id` is already in the value), so the sort must
        // account for it, otherwise two invites from one address give
        // a byte-unstable snapshot.
        pending_invites.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.group_id.cmp(&b.1.group_id)));
        let mut issued_keypackages: Vec<_> = self
            .issued_keypackages
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        issued_keypackages.sort_by_key(|a| a.0);
        let mut outstanding_fanouts: Vec<_> = self
            .outstanding_fanouts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        outstanding_fanouts.sort_by(|a, b| a.0.cmp(&b.0));
        let mut recent_welcomes: Vec<_> =
            self.recent_welcomes.iter().map(|(k, v)| (*k, *v)).collect();
        recent_welcomes.sort_by_key(|a| a.0);
        let mut pending_qr_tokens: Vec<_> = self
            .pending_qr_tokens
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_qr_tokens.sort_by_key(|a| a.0);
        let mut expected_welcome_owners: Vec<_> = self
            .expected_welcome_owners
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        expected_welcome_owners.sort_by_key(|a| a.0);
        let mut pending_invite_offers: Vec<_> = self
            .pending_invite_offers
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_invite_offers.sort_by_key(|a| a.0);
        // `BTreeSet` ⇒ already ordered; collected rather than borrowed
        // because the snapshot owns its sections.
        let unverified_owner_groups: Vec<Vec<u8>> =
            self.unverified_owner_groups.iter().cloned().collect();

        Some(encode_prejoin_blob(&PrejoinSnapshot {
            identity_state,
            pending_invites,
            issued_keypackages,
            outstanding_fanouts,
            recent_welcomes,
            pending_qr_tokens,
            expected_welcome_owners,
            pending_invite_offers,
            unverified_owner_groups,
        }))
    }

    /// TASK-253: remove the pre-join journal row, if there is one. A row
    /// left behind is harmless: the next start finds its base moved.
    fn drop_prejoin_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.prejoin_journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
    }

    /// TASK-253: seal the snapshot a locked store refused to the spool and
    /// replace the previous journal row with it.
    fn journal_prejoin(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let blob = self
            .prejoin_blob()
            .ok_or_else(|| GroupRegistryError::Store("pre-join: no snapshot".into()))?;
        let rec = crate::spool::PrejoinSpoolRecord {
            base_version: self.prejoin_version,
            blob,
        };
        let sealed = crate::spool::seal_prejoin_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_prejoin_journal_row(store);
        self.prejoin_journal_row = Some(id);
        self.prejoin_unjournaled = false;
        Ok(())
    }

    /// `F4-PREJOIN`: restore the pre-join state snapshot. No row (a fresh install)
    /// ⇒ `Ok(())` and an empty state — this is the normal path, not an
    /// error. A locked store at startup is not an error either: the node starts without
    /// pre-join state, exactly as it did before persistence.
    fn restore_prejoin(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<(), GroupRegistryError> {
        let row = match store.group_prejoin_load(&Self::prejoin_row_key(me)) {
            Ok(Some(row)) => {
                self.prejoin_version = row.version;
                row
            }
            Ok(None) => return Ok(()),
            Err(min_store::StoreError::Locked) => {
                tracing::debug!("pre-join snapshot not read: locked DEK");
                return Ok(());
            }
            Err(e) => {
                return Err(GroupRegistryError::Store(format!(
                    "group_prejoin_load: {e}"
                )))
            }
        };
        let snap = decode_prejoin_blob(&row.blob)?;

        if let Some(state) = snap.identity_state.as_deref() {
            self.identity = Some(Identity::restore_state(state)?);
        }
        self.pending_invites = snap
            .pending_invites
            .into_iter()
            .map(|(peer, inv)| ((peer, inv.group_id.clone()), inv))
            .collect();
        self.issued_keypackages = snap.issued_keypackages.into_iter().collect();
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: the minting budget is not written there
        // into the snapshot (a wire change for it costs more than the finding), but
        // the issue marks are already in it. The window is rebuilt from them, otherwise
        // a restart would open the full budget on top of a non-empty queue
        // `Identity`. Boundary: issues erased by a successful join before the snapshot
        // are not restored this way — their share of the budget returns earlier than due.
        self.mint_window = {
            let mut w: Vec<i64> = self
                .issued_keypackages
                .values()
                .map(|kp| kp.minted_at_ms)
                .collect();
            w.sort_unstable();
            w.into()
        };
        self.outstanding_fanouts = snap.outstanding_fanouts.into_iter().collect();
        self.recent_welcomes = snap.recent_welcomes.into_iter().collect();
        self.pending_qr_tokens = snap.pending_qr_tokens.into_iter().collect();
        self.expected_welcome_owners = snap.expected_welcome_owners.into_iter().collect();
        self.pending_invite_offers = snap.pending_invite_offers.into_iter().collect();
        self.unverified_owner_groups = snap.unverified_owner_groups.into_iter().collect();

        tracing::info!(
            version = row.version,
            pending_invites = self.pending_invites.len(),
            issued_keypackages = self.issued_keypackages.len(),
            keypackages_in_pool = self.pending_keypackage_count(),
            "GROUP pre-join state restored"
        );
        Ok(())
    }

    /// CreateGroup: creates an MLS group with ourselves as owner, + save
    /// the snapshot atomically, + registers pending_invites. The caller gets
    /// `group_id` and then itself sends `build_kp_request` to each
    /// initial_member. Each group has **its own** Identity (a separate
    /// provider) — the group state lives in `Session.identity` and does not use
    /// pre-join singleton.
    pub fn create_group(
        &mut self,
        me: &PrivateIdentity,
        initial_members: &[[u8; ADDRESS_LEN]],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        let group_identity = Identity::from_min_identity(me)?;
        let credential_pk = group_identity.credential_pubkey();
        // SEC-1 P1: owner = whoever creates the group = `me` (LXMF dest_hash).
        let owner_dest_hash = my_lxmf_dest_hash_for_owner(me);
        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner binding goes into
        // the GroupContext, so every Welcome of this group names its owner
        // inside the bytes that openmls verifies, and no carrier has to.
        let session = Session::create_owned_group(group_identity, owner_dest_hash)?;
        let group_id = session.group_id_bytes();

        // Save-before-emit invariant: blob → mls_groups CAS expected=0.
        // F8 S1: empty map (initial — invites still pending).
        let dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed default. The creator's
        // role is the owner binding the session carries.
        let openness = Openness::Closed;
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest_hash),
            openness,
            sole_voucher: None,
            unsaved: false,
            prior_unread: false,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, /* epoch = */ 0)?;
        self.groups.insert(group_id.clone(), entry);

        // Register a pending invite for each initial_member.
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        for member in initial_members {
            self.pending_invites.insert(
                (*member, group_id.clone()),
                PendingInvite {
                    group_id: group_id.clone(),
                    expires_at_ms,
                    last_kp_req_ms: now_ms,
                },
            );
        }

        let _ = now_ms; // mls_group_save_cas itself sets updated_at_ms

        Ok(group_id)
    }

    /// Incoming `min:kp_req`: return a KeyPackage over the singleton Identity.
    /// A fresh one is minted only for a NEW source — a repeat from the same
    /// gets the SAME KP (`KP-REQ-NO-RATE-LIMIT`), otherwise a legitimate retry
    /// would itself rotate the pool. The private init-key settles in
    /// `identity.provider.storage()` — it will be needed in `handle_welcome`.
    ///
    /// Single use is ensured not by `KeyPackageIn::validate` (it does not
    /// track replay), but by consuming the private half on `into_group`.
    pub fn handle_kp_request(
        &mut self,
        me: &PrivateIdentity,
        source: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        // `KP-REQ-NO-RATE-LIMIT`: a repeat from the SAME source must get
        // the SAME KeyPackage.
        //
        // This was written as a defence against a spammer, but the mechanism turned out
        // to be standard. `KP_REQ_RETRY_INTERVAL` = 5 s, and the inviter repeats
        // kp_req until it gets a reply. One stuck invite — 12 requests
        // a minute, i.e. **on its own, with no attacker at all**, rotates the pool
        // `MAX_PENDING_KEY_PACKAGES` = 64 in about 5 minutes. After that,
        // the private init-key of the KeyPackage we issued is evicted, the arriving
        // Welcome does not decode, and the invite dies silently.
        //
        // Hence the cure: not a limit on entry (it would cut the legitimate retry),
        // but a memory of what has already been issued to this source. A repeat becomes
        // free — no HPKE keygen, no signature, no new pool entry.
        //
        // The record lives for `PENDING_INVITE_TTL_MS` — exactly as long as
        // the invite itself — and is cleared on a successful join: openmls
        // consumes the private part when joining, and serving after that
        // the same public half would mean answering with a known-dead one.
        //
        // TASK-225: and only while the private half is still with us. Refusal of
        // the invite and eviction from the pool release it, while the memo is keyed
        // by the requester's address and knows nothing of them — without this check a repeat
        // would get a KeyPackage whose Welcome can no longer be opened.
        if let Some(issued) = self.issued_keypackages.get(&source) {
            if now_ms.saturating_sub(issued.minted_at_ms) < PENDING_INVITE_TTL_MS
                && self.holds_issued_keypackage(&issued.bytes)
            {
                return Ok(issued.bytes.clone());
            }
        }
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: minting beyond the pool does not
        // "add a KeyPackage" — it **evicts the oldest private
        // init-key** (`min_ratchet::MAX_PENDING_KEY_PACKAGES`, eviction from
        // the head), i.e. exactly the one we will decrypt
        // the arriving Welcome with. The memo above makes a repeat from the same
        // address free, and so closes only the self-inflicted form of refusal;
        // an attacker takes it with a number of DIFFERENT addresses, each with its own
        // cap.
        //
        // Hence a budget per window, not a ceiling on the pool. The pool shrinks in exactly one
        // way — consumption of the private half on a join
        // (`tests/group_kp_flood.rs::joining_returns_the_slot`: 1 → 0) — whereas
        // minting for a stranger who invites us nowhere is never
        // consumed: a measurement of the same rig before the fix gave 256
        // mints ⇒ a pool of 64 and 192 evictions, i.e. an unconsumed slot was
        // released only by eviction. A ceiling on the pool would therefore lock
        // the node after 64 unconsumed mints — being invited by us would become
        // impossible forever.
        //
        // Why exactly `MAX_PENDING_KEY_PACKAGES` mints per
        // `PENDING_INVITE_TTL_MS`: to evict our record, one needs
        // `MAX_PENDING_KEY_PACKAGES` mints AFTER it, and together with it itself
        // that is one more than the budget of the same window. While the invite is alive
        // (its TTL is the same window), there is nothing to evict it with.
        //
        // Cost: the 65-th DIFFERENT inviter within an hour does not get a KeyPackage and
        // retries later. Refusing to serve a newcomer is better than silently killing an
        // already pending invite, whose death neither side would learn of.
        self.mint_window
            .retain(|minted| now_ms.saturating_sub(*minted) < PENDING_INVITE_TTL_MS);
        if self.mint_window.len() >= min_ratchet::MAX_PENDING_KEY_PACKAGES {
            return Err(GroupRegistryError::Registry(format!(
                "kp_req from {}: mint budget exhausted ({} per window) — refusing so as not to \
                    evict a live invitation",
                hex::encode(source),
                self.mint_window.len(),
            )));
        }
        let identity = self.ensure_identity(me)?;
        let bytes = identity.keypackage()?;
        self.mint_window.push_back(now_ms);
        self.issued_keypackages.insert(
            source,
            IssuedKeyPackage {
                bytes: bytes.clone(),
                minted_at_ms: now_ms,
            },
        );
        Ok(bytes)
    }

    /// Incoming `min:kp_resp` from source_hash. Lookup of the pending invite (if
    /// none — silent drop, forge protection: an attacker cannot force
    /// add_member without an existing pending one). Match → add_member → save_cas
    /// of the new epoch → issue the Welcome.
    pub fn handle_kp_response(
        &mut self,
        source: [u8; ADDRESS_LEN],
        kp_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Option<HandleKpRespOut>, GroupRegistryError> {
        // `PENDING-INVITE-KEYED-BY-PEER-ONLY`: `kp_resp` does not carry `group_id`
        // on the wire, so for one address with two live invites we still have to choose
        // ourselves. We take the oldest by deadline — the one whose `kp_req` went out
        // earlier; the second stays pending, and the standard retry of
        // `pending_invites_due` will push it along. The old code took not the "oldest"
        // but the "only survivor", because the second invite overwrote
        // the first.
        let Some(key) = self
            .pending_invites
            .iter()
            .filter(|((peer, _), _)| *peer == source)
            .min_by_key(|((_, gid), inv)| (inv.expires_at_ms, gid.as_slice()))
            .map(|(k, _)| k.clone())
        else {
            return Ok(None);
        };
        let pending = self
            .pending_invites
            .remove(&key)
            .expect("key just received from this same map");
        let entry = self.groups.get_mut(&pending.group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "kp_resp matched pending for group_id={} but the group is missing",
                hex::encode(&pending.group_id)
            ))
        })?;

        // M2: the right to invite is checked again when the Add is built.
        // The pending invite was registered earlier, and a demotion may have
        // arrived since; an Add that members and the newcomer refuse would
        // move our epoch alone.
        let invite_role = entry.own_invite_role();
        if !can(invite_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(&pending.group_id),
                action: Action::Invite,
                actor_role: invite_role,
                target_role: None,
            });
        }

        // F6 S2: snapshot of the existing members BEFORE add_member (excludes self
        // and the not-yet-added newcomer — this is exactly the audience of the Commit
        // fan-out). For F4 (initial add) the list is empty.
        let existing_members_credentials = entry.session.other_members_credentials();
        let pre = entry.checkpoint()?;

        // add_member itself merges the pending commit (min_ratchet:412-414) ⇒ the
        // epoch is incremented (F4 initial → 1; F6 S2 add-to-existing
        // → N+1 from the current epoch).
        // The committer's authority is the registry every member
        // and the newcomer read; the leaf carries nothing for it.
        //
        // The size check runs before the merge: an Add whose Welcome or
        // Commit the carrier refuses must not move our epoch (see
        // `GroupRegistryError::InviteTooLarge`).
        let welcome_cap = min_lxmf::MAX_WELCOME_CARRIED_BYTES;
        let commit_cap = min_lxmf::MAX_COMMIT_CARRIED_BYTES;
        let added = entry.session.add_member_within(
            kp_bytes,
            usize::try_from(welcome_cap).unwrap_or(usize::MAX),
            usize::try_from(commit_cap).unwrap_or(usize::MAX),
        );
        let WelcomeArtifacts { welcome, commit } = match added {
            Err(RatchetError::AddTooLarge {
                welcome_len,
                commit_len,
            }) => {
                let refused = if welcome_len as u64 > welcome_cap {
                    min_lxmf::GroupMetaTooLarge::Welcome {
                        len: welcome_len,
                        cap: welcome_cap,
                    }
                } else {
                    min_lxmf::GroupMetaTooLarge::Commit {
                        len: commit_len,
                        cap: commit_cap,
                    }
                };
                return Err(GroupRegistryError::InviteTooLarge {
                    group_id: pending.group_id,
                    refused,
                });
            }
            other => other?,
        };
        let new_epoch = entry.session.current_epoch();

        // F6 S3: the new member's cred = set-diff (after_add \ before_add).
        // before_add = existing_members_credentials (snapshot above);
        // after_add includes the new one. The owner records outstanding{Welcome}
        // for this cred.
        let after_add = entry.session.other_members_credentials();
        let new_member_credential = after_add
            .into_iter()
            .find(|c| !existing_members_credentials.contains(c))
            .ok_or_else(|| {
                GroupRegistryError::Registry(
                    "new member credential not found after add_member".into(),
                )
            })?;

        // F8 S1: remember (sender dest_hash → new_member credential)
        // BEFORE save_cas, so that persist reflects the current map. Owner-only
        // path: only the one who runs handle_kp_response accumulates the map.
        entry
            .dest_hash_map
            .insert(source, new_member_credential.clone());
        if let Err(e) = entry.save_or_rollback(&pending.group_id, store, new_epoch, pre) {
            // The Add is undone, so the invite is still owed: its retry
            // asks for a key package again.
            self.pending_invites.insert(key, pending);
            return Err(e);
        }

        Ok(Some(HandleKpRespOut {
            group_id: pending.group_id,
            welcome_bytes: welcome,
            commit_bytes: commit,
            existing_members_credentials,
            new_epoch,
            new_member_credential,
        }))
    }

    /// Incoming `min:mls_welcome`: join through the pre-join singleton
    /// Identity (it holds the private init keys) → `Session::join_owned_group`
    /// → save_cas.
    ///
    /// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the group owner is read from the
    /// owner binding (`0xFF4D`) in the verified GroupContext and nowhere else.
    /// The join is refused when the Welcome has no binding, when its signer is
    /// neither the owner the binding names nor a key the role registry lets
    /// invite (F1a), or when a QR pin names
    /// another inviter (TOFU). `_inviter_dest_hash` is ignored: a carrier
    /// cannot name the owner, and the argument stays only for the existing
    /// test call sites.
    pub fn handle_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        _inviter_dest_hash: Option<[u8; ADDRESS_LEN]>,
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        self.join_welcome(me, welcome_bytes, store)
    }

    fn join_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        let mut processed = false;
        let joined = self.join_welcome_keeping_key(me, welcome_bytes, store, &mut processed);
        // `KP-MINT-UNBOUNDED` (GC half): a Welcome was processed ⇒ its init-key
        // is spent under MLS semantics, and there is no reason to keep it any longer,
        // neither for memory nor for forward secrecy. openmls removes the consumed
        // KeyPackage itself, but in the provider that received the join — and the join
        // receives a **copy** (see `join_welcome_keeping_key`). In the singleton the
        // entry therefore stayed forever: until `4e8e8bb` the `take()` carried it away,
        // so the cleanup was a side effect, and now it has to be done explicitly.
        //
        // The key goes whether we accept the group or reject it as foreign.
        // TASK-289: not on a failed save — the store refused, not the Welcome,
        // and the held bytes must still join on a retry.
        if processed && !matches!(joined, Err(GroupRegistryError::Store(_))) {
            if let Some(id) = self.identity.as_ref() {
                match id.forget_welcome_keypackages(welcome_bytes) {
                    Ok(freed) => {
                        tracing::debug!(freed, "kp-cap: KeyPackages released after join")
                    }
                    Err(e) => {
                        tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed")
                    }
                }
            }
        }
        joined
    }

    /// The join itself; `processed` turns true once openmls has opened the
    /// Welcome, which is when its init key is spent.
    fn join_welcome_keeping_key(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
        processed: &mut bool,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        // `F4-MULTI-GROUP-IDENTITY` + `WELCOME-IDENTITY-BURN`: join receives a COPY
        // of the pre-join identity, not the singleton itself.
        //
        // `take()` here meant two different breakages with one root. A successful
        // join carried away the provider with ALL the private init-keys of the issued
        // KeyPackages ⇒ a second, overlapping invite arrived at an empty identity and was
        // rejected for good (the inviter, meanwhile, had already rolled the epoch and
        // counted us as a member). And the `?` below dropped the identity on an ERROR too
        // ⇒ any rejected Welcome — e.g. a foreign one that failed the check
        // "from the group creator" — zeroed all in-flight invites of the node
        // at once.
        //
        // Both outcomes are silent, so a copy, not a take.
        let identity = self.ensure_identity(me)?.try_clone()?;
        let credential_pk = identity.credential_pubkey();

        let (session, provenance) = Session::join_owned_group(identity, welcome_bytes)?;
        *processed = true;

        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner comes from the
        // binding in the GroupContext, which openmls has checked against the
        // tree and the GroupInfo signature. No carrier field takes part, so
        // every copy of these bytes — the owner's burst, a relay forward, a
        // member's bare copy — yields the same owner.
        let binding = provenance.binding;
        let owner_dest = binding.owner_dest;
        // F1a (M1): the Welcome must be signed by the owner the
        // binding names, or by a key the group's role registry lets invite.
        // A member holding a newcomer's KeyPackage can add him in his own
        // session, and the GroupContext he inherits still names the real
        // owner; only the signer and what `F` gives it tell the two apart.
        // Members applying the same Add compute the same role
        // (`INVITE-AUTHORITY-ONE-PREDICATE`); a closed group is the strictest
        // reading of openness. The leaf-0 check M1 replaced also trusted
        // whoever sat in leaf 0 after the creator was removed
        // (`owner_pin_does_not_drift_after_creator_removal`).
        let signer = provenance.signer_signature_key.as_slice();
        let newcomer_ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let roles = session.group_roles();
        let inviter = if signer == binding.sign_pub.as_slice() {
            owner_dest
        } else {
            SigningKey::try_from(signer)
                .ok()
                .zip(roles.as_ref())
                .filter(|(key, roles)| {
                    can(
                        node_role(roles.role_of_key(key)),
                        Action::Invite,
                        None,
                        newcomer_ctx,
                    )
                })
                .and_then(|(key, roles)| roles.dest_of_key(&key))
                .ok_or_else(|| {
                    GroupRegistryError::Registry(
                        "welcome signer is neither the owner named by the owner binding \
                         nor an inviter by the role registry"
                            .into(),
                    )
                })?
        };
        let group_id = session.group_id_bytes();
        // GROUP-ROLES S6b, moved here from `accept_welcome`: a newcomer who
        // scanned an inviter's QR accepts only a Welcome from that inviter —
        // the owner, or since M2 the admin whose certificate signed it. Without
        // an active pin any inviter is accepted (residual R5: a KeyPackage
        // holder can still invite into a group of his own).
        //
        // `GROUP-FABRICATED-IN-OWNERS-NAME`: the pin is the signing key and
        // the group id from the QR, not the address alone. The address the
        // binding names is not tied to the key it names — Mallory, holding
        // this node's KeyPackage, builds a group whose binding pairs his own
        // key with Alice's address, and an address-only pin converges on it.
        // The signer here is the key that signed the GroupInfo, which openmls
        // has already checked against the tree, so comparing it with the key
        // read off Alice's screen is the whole fix.
        if !self.welcome_owner_allowed(&inviter, signer, &group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome inviter {} / group {} does not match the QR pin \
                 (signing key {})",
                hex::encode(inviter),
                hex::encode(&group_id),
                hex::encode(signer),
            )));
        }
        // `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: the `(dest_hash → credential)`
        // pairs a joiner learns first-hand. The owner's halves come from the
        // verified binding, a role holder's from the registry entry `F` keeps,
        // and the credential equals the signature key in an owned group (R6,
        // enforced by `join_owned_group`). Ordinary members are resolved later
        // through the announce-verified `path_table`
        // (`learn_member_credentials`).
        let mut dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        dest_hash_map.insert(owner_dest, binding.sign_pub.to_vec());
        if let Some(roles) = &roles {
            for entry in roles.co_owners().iter().chain(roles.admins()) {
                if entry.subject_dest != owner_dest {
                    dest_hash_map.insert(entry.subject_dest, entry.subject_key.to_vec());
                }
            }
        }

        // A Welcome into a group we are already in is rejected.
        //
        // This used to hold by itself, and for the wrong reason: the join
        // burned the identity, so a repeat Welcome simply did not decrypt
        // after the first. Now the identity survives the join (see above), and
        // the used init-key stays in the singleton — so an old Welcome
        // arriving again would pass the join again, and the `insert`
        // below would overwrite the active record with the state at the join epoch,
        // i.e. roll the group back. The `recent_welcomes` dedup catches this only
        // within a 5-minute window.
        //
        // F9 rejoin is not affected: `leave_group` removes the group from `self.groups`
        // (the tombstone stays only in the store), so after leaving,
        // a re-join by a new Welcome goes through.
        if self.groups.contains_key(&group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome for group {}, which we are already in — rejected (rollback-protection)",
                hex::encode(&group_id)
            )));
        }

        // F4 initial join → epoch 1. F6 add-to-existing → epoch N (Carol
        // joins on Alice's current epoch after her add_member). Do NOT
        // hard-code 1 — take it from the session.
        let joined_epoch = session.current_epoch();

        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed default.
        let openness = Openness::Closed;
        // Until another leaf confirms this epoch, only the inviter
        // vouches for the group. A group of the inviter and us has nobody
        // else who could, so there is nothing to wait for.
        let sole_voucher = session
            .other_members_credentials()
            .iter()
            .any(|cred| cred.as_slice() != signer)
            .then(|| signer.to_vec());

        // F9: rejoin-aware save. If a row already exists (we left the group earlier
        // via leave_group → a tombstone with prev=true), then the new Welcome
        // must (a) use the current version as expected (rollback
        // protection) and (b) sticky-preserve `previous_membership`. If there is no row
        // (fresh join) — expected=0, prev=false. `prior_unread` makes the
        // save read that row; on a locked store both the read and the write
        // wait for unlock (TASK-252), and the join reports a fresh join.
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest),
            openness,
            sole_voucher,
            unsaved: false,
            prior_unread: true,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, joined_epoch)?;
        let previous_membership = entry.previous_membership;
        self.groups.insert(group_id.clone(), entry);
        // GROUP-ROLES S6b: the join consumed the QR pin (one-shot, mirror of
        // pending_invites). No-op for a join without a pin.
        self.consume_expected_welcome_owner(&inviter);

        // `KP-REQ-NO-RATE-LIMIT`: joining CONSUMED one of the KeyPackages we issued —
        // openmls removes its private part. Serving the same public half again after
        // that would mean answering with a known-dead one: a Welcome for it will no
        // longer decrypt.
        //
        // We clear all memory of issues, not the record of one specific source:
        // which KeyPackage was consumed is unknown here (the Welcome refers to its hash,
        // while we store issues by the requester's address).
        // The cost of erring the other way is
        // a dead invite; the cost of this bluntness is one extra mint per each
        // still-waiting inviter, i.e. units.
        self.issued_keypackages.clear();

        Ok(HandleWelcomeOut {
            group_id,
            previous_membership,
        })
    }

    /// GROUP-FS F10 S4: generate a new QR-invite token for an existing
    /// group. Owner side. Token = 32 bytes of `OsRng`; expiry =
    /// `now_ms + PENDING_INVITE_TTL_MS` (1h, mirror pending_invites).
    /// Returns the token bytes; the caller (FFI) shows the QR code
    /// `min://invite?gid=…&inviter=<self>&token=<token-hex>`.
    /// `Err` ⇒ unknown group_id (the UI gets `Failed`).
    pub fn generate_invite_token(
        &mut self,
        group_id: &[u8],
        now_ms: i64,
    ) -> Result<[u8; 32], GroupRegistryError> {
        use rand::Rng;
        if !self.groups.contains_key(group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        }
        let mut token = [0u8; 32];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut token);
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_qr_tokens.insert(
            token,
            PendingQrToken {
                group_id: group_id.to_vec(),
                expires_at_ms,
            },
        );
        Ok(token)
    }

    /// GROUP-FS F10 S4: consume a QR-invite token (one-shot). Lookup in
    /// `pending_qr_tokens`; if found and not expired → remove it and return
    /// `Some(group_id)`. Otherwise → `None` (unknown / expired / already consumed).
    /// The caller (node.rs handler `min:qr_invite`) on `Some` triggers
    /// AddGroupMember(source_hash) via the standard kp_req flow.
    pub fn consume_invite_token(&mut self, token: &[u8], now_ms: i64) -> Option<Vec<u8>> {
        if token.len() != 32 {
            return None;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(token);
        let entry = self.pending_qr_tokens.remove(&key)?;
        if entry.expires_at_ms < now_ms {
            return None; // expired ⇒ consumed via removal, the gid is not returned
        }
        Some(entry.group_id)
    }

    /// Number of active pending QR tokens (tests + diagnostics).
    pub fn pending_qr_token_count(&self) -> usize {
        self.pending_qr_tokens.len()
    }

    /// GROUP-FS F6 S2: register a pending invite for the add-to-existing-
    /// group flow. `Err` ⇒ unknown group_id or no Invite right (the UI gets
    /// `Failed`).
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: the former docstring promised that
    /// "the caller has already checked that we are the group's owner/admin" — **nobody
    /// checked it**. The Invite right was enforced only on the recipients of the Add commit
    /// (`apply_commit_gated`), so an ordinary member managed to send kp_req,
    /// receive kp_resp, and roll the epoch forward locally, which everyone then rejected.
    /// Now the right is checked right where the action starts.
    pub fn register_pending_invite(
        &mut self,
        // Our role is what `F` gives our leaf key.
        _me: &PrivateIdentity,
        group_id: &[u8],
        target_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let Some(entry) = self.groups.get(group_id) else {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        };
        // Members and the newcomer authorize our Add by what `F`
        // gives our key, so that is the role checked here.
        let actor_role = entry.own_invite_role();
        if !can(actor_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Invite,
                actor_role,
                target_role: None,
            });
        }
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_invites.insert(
            (target_hash, group_id.to_vec()),
            PendingInvite {
                group_id: group_id.to_vec(),
                expires_at_ms,
                last_kp_req_ms: now_ms,
            },
        );
        Ok(())
    }

    /// GROUP-FS F6 S2: incoming `min:mls_commit`. Pre-parse group_id from the
    /// commit bytes (without provider state) → session lookup. If none —
    /// `Ok(None)` (silent drop: either for another group, or stale).
    /// If there is one — `Session::apply_commit` (advance the epoch) + save_cas
    /// of the new snapshot.
    ///
    /// Forge protection: SEC-5 strip has already discarded an unverified commit at the
    /// `LxmfOutcome::from_parsed` level. OpenMLS `process_message`
    /// internally checks the sender signature (Ed25519 credential)
    /// + epoch + position.
    ///
    /// **HUNT-C2 authz:** MLS itself carries no roles (RFC 9750) ⇒ `process_message`
    /// only confirms THAT the commit is signed by a valid member, but NOT whether he is
    /// entitled to change the membership. Without the gate any member could add/remove
    /// anyone. Here `actor_dest`/`actor_identity` (the LXMF sender of the commit,
    /// a mirror of `apply_member_block`) resolve to a role (owner pin → `F` over the state
    /// BEFORE the commit → default `Member`), and via [`Session::apply_commit_gated`] each
    /// Add/Remove action is checked by the `can` matrix BEFORE merge. Self-actions
    /// (rotate own key = update-only; self-leave = removed == committer)
    /// always pass.
    ///
    /// Every role the gate reads is `F` over the pre-commit
    /// state, which every member and the newcomer hold alike, and a commit
    /// that touches the registry is judged by `V` inside the ratchet.
    ///
    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: a gate refusal is **not** a silent drop.
    /// A commit that did not land for a recoverable reason (the actor's role has not yet
    /// reached us / its epoch is ahead of ours) goes into the deferred queue and is
    /// re-run on every next incoming commit — up to a fixed point. The previous revision
    /// discarded the bytes, and a missing link of the linear MLS chain made EVERYTHING
    /// after it inapplicable forever. Outwardly the epoch of the LAST applied commit
    /// is returned, so a single call can lift us several steps at once.
    ///
    /// The Remove target's role is resolved credential→dest_hash through
    /// `dest_hash_map`; on a sparse map (a welcomed member) an unknown target =
    /// `Member` — the actor gate still holds (Member has no `Kick`), but the
    /// admin↔owner hierarchy on Remove is a residual: the map is incomplete exactly for
    /// those who have not yet announced themselves.
    ///
    /// `GROUP-COMMIT-GATE-BLIND-TO-SELF-ROLE`: **the node's own pair in `dest_hash_map`**
    /// never lies there (all its sources store OTHER credentials), so a commit removing
    /// US fell into the "target unknown" branch and resolved as `Member`, and
    /// `can(Admin, Kick, Member)` holds, i.e. an Admin kicked the Owner out of the owner's
    /// own group, and the owner applied it to himself.
    /// Our own role is taken from ourselves (`me` → `effective_role`),
    /// not from the map of others.
    ///
    /// `actor_sign_pub` is the LXMF sender's announce-verified
    /// Ed25519 key. A commit lands only when its MLS committer signed with
    /// that key, so the role read for the actor is the committer's own.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_commit_for_group(
        &mut self,
        // Kept for the callers; the gate reads roles off the state.
        _me: &PrivateIdentity,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Option<HandleCommitOut>, GroupRegistryError> {
        let entry_pre = min_ratchet::peek_group_id(commit_bytes)
            .ok()
            .and_then(|group_id| self.groups.get(&group_id));
        let holders_pre = entry_pre.map(GroupEntry::role_holders);
        let unvouched_pre = entry_pre.is_some_and(|entry| entry.sole_voucher.is_some());
        let step = self.apply_commit_once(
            commit_bytes,
            actor_dest,
            actor_identity,
            actor_sign_pub,
            store,
        )?;
        let (group_id, applied_now) = match step {
            CommitStep::Dropped => return Ok(None),
            CommitStep::Past(group_id, epoch) => {
                return Err(GroupRegistryError::PastEpoch { group_id, epoch })
            }
            CommitStep::Applied(out) => (out.group_id.clone(), Some(out)),
            CommitStep::Deferred(group_id) => {
                self.deferred_by_future_epoch += 1;
                self.defer_commit(
                    &group_id,
                    commit_bytes,
                    actor_dest,
                    actor_identity,
                    actor_sign_pub,
                    now_ms,
                );
                (group_id, None)
            }
        };
        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: any movement — an applied commit OR a new
        // deferred entry — is a reason to re-run the queue. The second is not superfluous:
        // missing knowledge (the actor's role) may have arrived between the refusal and
        // this packet, and then the queue unwinds exactly here.
        let drained = self.drain_deferred(&group_id, store);
        // Outwardly we return the LAST epoch: the caller emits `GroupCommitApplied`
        // by it, and re-runs the app-msg buffer by it as well.
        let mut out = drained.or(applied_now);
        if let (Some(out), Some(pre)) = (out.as_mut(), holders_pre.as_ref()) {
            if let Some(entry) = self.groups.get(&out.group_id) {
                out.role_changes = role_diff(pre, &entry.role_holders());
                out.vouched = unvouched_pre && entry.sole_voucher.is_none();
            }
        }
        Ok(out)
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: one attempt to apply a commit, without the
    /// deferred queue. The split is needed so that `drain_deferred` can call the same
    /// logic without recursing.
    fn apply_commit_once(
        &mut self,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        // Roles are read off the group state, not the sender's
        // address; kept so the deferred replay passes the same actor.
        _actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
    ) -> Result<CommitStep, GroupRegistryError> {
        let group_id = match min_ratchet::peek_group_id(commit_bytes) {
            Ok(g) => g,
            Err(_) => return Ok(CommitStep::Dropped), // malformed → silent drop
        };
        let Some(entry) = self.groups.get_mut(&group_id) else {
            return Ok(CommitStep::Dropped); // not our group / stale
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: a commit from the future. The MLS chain
        // is linear, so a missing link makes the next commit
        // inapplicable FOREVER — and until this fix it was discarded right away.
        // The epoch is read from the public header, before any processing.
        if let Ok(commit_epoch) = min_ratchet::peek_epoch(commit_bytes) {
            if commit_epoch > entry.session.current_epoch() {
                tracing::debug!(
                    group = %hex::encode(&group_id),
                    commit_epoch,
                    our_epoch = entry.session.current_epoch(),
                    "ROLE-CHANGE-FANOUT-NO-RESYNC: commit from the future — deferring",
                );
                return Ok(CommitStep::Deferred(group_id));
            }
            // TASK-259: a commit below our epoch is one we are past. Caught
            // before `process_message`, so no epoch secret is spent on it
            // and no snapshot is needed to roll it back.
            if commit_epoch < entry.session.current_epoch() {
                let epoch = entry.session.current_epoch();
                return Ok(CommitStep::Past(group_id, epoch));
            }
        }

        // The committer's role is `F` over the state the commit
        // applies to — computed from the session before the gate, never from
        // anything that travels separately. The owner pin still answers for
        // the binding owner's own leaf where the group has no registry.
        let ctx = entry.ctx();
        let roles_pre = entry.session.group_roles();
        let owner_sign_pub = entry.session.owner_binding().map(|b| b.sign_pub);
        let role_of_pre = |key: &[u8]| -> Role {
            let Ok(key) = SigningKey::try_from(key) else {
                return Role::Member;
            };
            match &roles_pre {
                Some(roles) => node_role(roles.role_of_key(&key)),
                None if owner_sign_pub == Some(key) => Role::Owner,
                None => Role::Member,
            }
        };
        // The gate closure owes `apply_commit_gated` a bool, so the
        // reason travels out here.
        let mut refusal: Option<CommitRefusal> = None;
        let gate = |info: &min_ratchet::CommitAuthInfo| {
            // A commit lands only from its own committer. Otherwise
            // whoever forwards a commit could be taken for its author. No
            // honest path forwards another node's commit: each
            // `min:mls_commit` is sent by its committer, and a deferred
            // commit keeps its sender. An external commit has no member
            // signature key and never matches.
            if info.committer_signature_key.as_slice() != actor_sign_pub.as_slice() {
                refusal = Some(CommitRefusal::SignerIsNotSender);
                return false;
            }
            // Credentials are signature keys in an owned group (design R6),
            // so a removed credential is read by the same `F`.
            match authorize_commit(
                info,
                role_of_pre(&info.committer_signature_key),
                ctx,
                role_of_pre,
                owner_sign_pub.as_ref().map(|key| key.as_slice()),
            ) {
                Ok(()) => true,
                Err(why) => {
                    refusal = Some(why);
                    false
                }
            }
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: snapshot BEFORE processing. The doc block of
        // `apply_commit_gated` promises 'refusal BEFORE merge ⇒ the group is not mutated',
        // and for the group itself that is true — but `process_message` has already, before
        // the gate, consumed the epoch secret for forward secrecy. Measured: a second pass over
        // the same bytes gives `The requested secret was deleted to preserve forward
        // secrecy`, i.e. without a rollback a refused commit becomes
        // inapplicable FOREVER — even once the actor's role finally arrives.
        // The cost is one extra serialisation per commit; commits are rare.
        let pre_gate = entry.session.snapshot()?;
        if let Err(why) = entry.session.apply_commit_gated(commit_bytes, gate) {
            // The rollback belongs to EVERY refusal, not to the
            // gate's alone. `apply_commit_gated` hands the bytes to
            // `process_message` before it can decide anything, so by the time
            // any of its errors is raised the epoch secret is already gone.
            // Measured (`group_refusal_outside_the_gate`): a commit covering a
            // by-reference proposal that the node does not have yet is refused with
            // `The proposal queue is missing a proposal for the commit`, and
            // the gate is NOT run at all — so a refusal happens even before the gate,
            // not only after it. Under a rollback the same bytes land;
            // without one they never land.
            //
            // The count of what was considered — all `RatchetError` variants (recount
            // 2026-09-25). Raised by `process_message` or later from
            // `apply_commit_gated` raises `Library`,
            // `MissingOwnerBinding`, `MalformedOwnerBinding`,
            // `CredentialNotSignatureKey`, `ForbiddenLeafExtension`,
            // `RegistryDenied`, `UnsupportedContent` and `Unauthorized`.
            // Exactly one was rolled back. `Codec` and `UnexpectedBody` are raised
            // before `process_message`, and for them the rollback is a no-op, not an extra
            // action; `DegenerateX` and `OfflineEnvelope` are not reachable
            // from here.
            //
            // A failed rollback ⇒ the bytes cannot be repeated; forgetting is more honest.
            let rolled_back = match Session::from_snapshot(&pre_gate) {
                Ok(session) => {
                    entry.session = session;
                    true
                }
                Err(e) => {
                    tracing::warn!(
                        group = %hex::encode(&group_id),
                        error = ?e,
                        "ROLE-CHANGE-FANOUT-NO-RESYNC: session rollback failed — commit dropped",
                    );
                    false
                }
            };
            if !matches!(why, RatchetError::Unauthorized) {
                // A refusal OUTSIDE the gate. The taxonomy of §6.5 is defined over the
                // cause of a gate refusal, but here the gate may not have run at all,
                // so the deferred queue does not take such a refusal: a rollback is
                // not 'put into the queue'. The bytes come back via the repeat
                // fan-out (`tick_outstanding`), and now they have somewhere to land.
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    actor = %hex::encode(actor_dest),
                    error = ?why,
                    rolled_back,
                    "TASK-127: commit rejected outside the gate — session rolled back",
                );
                return Err(GroupRegistryError::Ratchet(why));
            }
            tracing::warn!(
                group = %hex::encode(&group_id),
                actor = %hex::encode(actor_dest),
                refusal = ?refusal,
                "HUNT-C2: incoming commit rejected — the actor may not Add/Remove",
            );
            // Every refusal is final — the role is a function of
            // the state the commit applies to, and no later packet changes
            // that state for these bytes (see [`CommitRefusal`]).
            return Ok(CommitStep::Dropped);
        }
        let new_epoch = entry.session.current_epoch();
        let pre = Checkpoint {
            session: pre_gate,
            dest_hash_map: entry.dest_hash_map.clone(),
            sole_voucher: entry.sole_voucher.clone(),
        };
        // A commit that landed is signed by its committer,
        // so any committer but the inviter confirms the group.
        if entry
            .sole_voucher
            .as_deref()
            .is_some_and(|voucher| voucher != actor_sign_pub.as_slice())
        {
            entry.sole_voucher = None;
        }

        // Rolled back, the same bytes land again on their repeat.
        entry.save_or_rollback(&group_id, store, new_epoch, pre)?;

        Ok(CommitStep::Applied(HandleCommitOut {
            group_id,
            new_epoch,
            role_changes: Vec::new(),
            vouched: false,
        }))
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: put a commit into the deferred queue.
    /// A duplicate of the same bytes does not take a second slot (a repeated fan-out is a
    /// normal event, see `tick_outstanding`).
    ///
    /// The queue does not evict **by actor** across senders; a sender's newer
    /// entry on an epoch replaces only its own older one (TASK-290). A full epoch bucket
    /// ([`DEFERRED_COMMITS_PER_EPOCH_MAX`]) and a full group queue
    /// ([`DEFERRED_COMMITS_PER_GROUP_MAX`]) refuse the newcomer (with one
    /// exception — [`make_room_for`]: an entry below the farthest one evicts the farthest
    /// one) — the same trade-off already chosen in the tree for KeyPackage minting
    /// (`handle_kp_request`): refusing the new one is cheaper than silently killing a live one.
    ///
    /// Why the eviction had to be removed entirely, rather than fixing the choice of victim.
    /// The previous fix evicted the entry of the most numerous actor, but an honest
    /// chain is by construction the longest run of one committer, so 'the most numerous'
    /// pointed exactly at it. Measurements (`group_deferred_queue_sybil`, both arms red
    /// before this fix):
    /// 11 different members with one entry each — the three-link chain is wiped out
    /// entirely (Carol 15 → 15); 8 forgeries with an epoch above ours, each under
    /// its own fresh identity — the same (Carol 4 → 4), and on the epoch branch
    /// an identity costs nothing: the epoch is read from the public header BEFORE any check,
    /// the gate does not run, and the sender's committer check does not bind the leaf.
    /// The candidate 'evict the farthest epoch' is refuted by the same scene: it also
    /// drops the E+1/E+2 links of the honest chain, and the green arm of the previous
    /// fix (Carol 4 → 5 instead of 4 → 7).
    ///
    /// The per-epoch quota is not a garnish on refusal, but what stops a burst from
    /// taking the whole queue with ONE epoch; the links of a chain each live in their own.
    /// Who it locks out and who it does not is [`DEFERRED_COMMITS_PER_EPOCH_MAX`].
    ///
    /// Within a bucket the first to arrive still wins, but now only
    /// for [`DEFERRED_COMMIT_HOLD_MS`]: an entry that has held its slot
    /// longer than the window yields it to the newcomer (`make_room_for`).
    /// An attacker who takes the bucket BEFORE the honest link holds it for one window, not
    /// until the victim leaves the epoch; a repeat of the fan-out after the window lands
    /// (`an_attacker_holding_a_link_bucket_yields_it_after_the_window`).
    ///
    /// Cost and remainder (reasoning, `UNCONFIRMED`): the window cuts both ways — an honest
    /// entry that waited longer than the window also yields its slot under pressure and returns
    /// only via a repeat of the fan-out; an attacker who sends a new forgery into every freed
    /// bucket wins the race against the repeat with the cadence of [`OUTSTANDING_RETRY_MIN_MS`].
    fn defer_commit(
        &mut self,
        group_id: &[u8],
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        now_ms: i64,
    ) {
        // Fail-closed: the epoch was not read — there is nothing to compute the quota with, and
        // issuing a slot for an unknown key means issuing it outside the quota.
        let Ok(epoch) = min_ratchet::peek_epoch(commit_bytes) else {
            return;
        };
        // TASK-290: the header's epoch is unchecked, so the sender is what
        // the queue can hold to. A sender with no leaf in our tree takes no
        // slot: otherwise any linked node naming the group_id filled a bucket.
        // Cost: a committer added in the epochs we missed waits for its
        // fan-out re-send after the lower links land.
        let is_member = self
            .groups
            .get(group_id)
            .is_some_and(|entry| entry.session.has_member_signature_key(actor_sign_pub, None));
        if !is_member {
            return;
        }
        let queue = self.deferred_commits.entry(group_id.to_vec()).or_default();
        if queue.iter().any(|d| d.commit_bytes == commit_bytes) {
            return;
        }
        // TASK-290: one slot per sender per epoch, the newer string replacing
        // the older; a member alone can no longer fill a bucket that the
        // committer race needs two different senders for.
        if let Some(own) = queue
            .iter()
            .position(|d| d.epoch == epoch && d.actor_sign_pub == *actor_sign_pub)
        {
            queue.remove(own);
        }
        if !make_room_for(queue, epoch, now_ms) {
            return;
        }
        queue.push_back(DeferredCommit {
            commit_bytes: commit_bytes.to_vec(),
            actor_dest: *actor_dest,
            actor_identity: *actor_identity,
            actor_sign_pub: *actor_sign_pub,
            epoch,
            deferred_at_ms: now_ms,
        });
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: run the deferred commit queue
    /// **to a fixed point** — one applied commit opens the way for the next link in the chain,
    /// so a single pass is not enough.
    ///
    /// Returns the outcome of the LAST applied commit (`None` — the queue did not move).
    /// Entries that still do not land stay queued.
    /// Those that turned out to be garbage (`Dropped`) or hit a storage error are
    /// removed — there is nothing to retry them with.
    fn drain_deferred(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Option<HandleCommitOut> {
        let mut last: Option<HandleCommitOut> = None;
        while let Some(pending) = self.deferred_commits.remove(group_id) {
            let mut progressed = false;
            let mut leftover: VecDeque<DeferredCommit> = VecDeque::new();
            for deferred in pending {
                match self.apply_commit_once(
                    &deferred.commit_bytes,
                    &deferred.actor_dest,
                    &deferred.actor_identity,
                    &deferred.actor_sign_pub,
                    store,
                ) {
                    Ok(CommitStep::Applied(out)) => {
                        progressed = true;
                        last = Some(out);
                    }
                    Ok(CommitStep::Deferred(..)) => leftover.push_back(deferred),
                    // Its deliverer's retry, not this queue, gets the ack.
                    Ok(CommitStep::Dropped | CommitStep::Past(..)) => {}
                    Err(e) => {
                        tracing::warn!(
                            group = %hex::encode(group_id),
                            error = ?e,
                            "ROLE-CHANGE-FANOUT-NO-RESYNC: deferred commit failed with an error \
                                — dropped",
                        );
                    }
                }
            }
            if !leftover.is_empty() {
                self.deferred_commits.insert(group_id.to_vec(), leftover);
            }
            if !progressed {
                break;
            }
        }
        if let Some(out) = &last {
            tracing::debug!(
                group = %hex::encode(group_id),
                new_epoch = out.new_epoch,
                still_deferred = self.deferred_count_for_group(group_id),
                "ROLE-CHANGE-FANOUT-NO-RESYNC: deferred queue unwound",
            );
        }
        last
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: how many commits of the group are waiting for their
    /// link (tests + diagnostics).
    pub fn deferred_count_for_group(&self, group_id: &[u8]) -> usize {
        self.deferred_commits.get(group_id).map_or(0, |q| q.len())
    }

    /// GROUP-FS F8 S1: remove a member from an existing group.
    ///
    /// The target is given by the LXMF `dest_hash`, while MLS removes by credential, so the whole
    /// operation depends on [`GroupEntry::dest_hash_map`]. The map is filled by
    /// [`Self::handle_kp_response`] — that is, by whoever invited. One more pair,
    /// `(owner_dest → owner credential)`, is set up on joining from the Welcome's
    /// owner binding. Everything else — ordinary members we did not invite ourselves —
    /// does not get into the map today, and they cannot be removed:
    /// `MemberCredentialUnknown`.
    ///
    /// The refusals here are **typed, not strings**: they go up as a
    /// `GroupMemberRemoveFailed` event, and they must be told apart by matching the
    /// variant, not the text.
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: our own role is checked here with the same matrix
    /// [`can`] that the recipients use to check an incoming Commit. Until now the local side
    /// checked nothing, and an unauthorised removal advanced the epoch on the initiator, was
    /// rejected by everyone else, and
    /// left it alone on the new epoch — silently.
    ///
    /// The gate stands **after** the target checks (owner / unknown credential): they name
    /// the cause more precisely, and there is no mutation before it anyway.
    ///
    /// `epoch` is incremented (`remove_member_by_identity` merges the pending
    /// commit). `fanout_targets` = the remaining members (after remove) except self —
    /// the caller fans the commit out via path_table.
    pub fn remove_member(
        &mut self,
        me: &PrivateIdentity,
        group_id: &[u8],
        member_dest_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
    ) -> Result<RemoveOutcome, GroupRegistryError> {
        let (my_dest, my_identity) = my_role_keys(me);
        let entry = self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "remove_member: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;

        if entry.owner_dest_hash == Some(member_dest_hash) {
            return Err(GroupRegistryError::MemberIsOwner {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            });
        }

        let cred = entry
            .dest_hash_map
            .get(&member_dest_hash)
            .ok_or_else(|| GroupRegistryError::MemberCredentialUnknown {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            })?
            .clone();

        // Self-remove goes through `LeaveGroup` (F8 S2), not through remove_member.
        if cred == entry.credential_pk {
            return Err(GroupRegistryError::Registry(
                "remove_member: cannot remove self — use LeaveGroup (F8 S2)".into(),
            ));
        }

        let actor_role = entry.effective_role(&my_dest, &my_identity);
        let target_role = entry.effective_role(&member_dest_hash, &member_dest_hash);
        if !can(actor_role, Action::Kick, Some(target_role), entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Kick,
                actor_role,
                target_role: Some(target_role),
            });
        }

        let holders_pre = entry.role_holders();
        let pre = entry.checkpoint()?;
        let commit_bytes = entry.session.remove_member_by_identity(&cred)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());

        // fanout_targets snapshot AFTER the remove (other_members_credentials
        // excludes self; removed is no longer in session.members()).
        let fanout_targets = entry.session.other_members_credentials();

        // Map: remove the freed dest_hash.
        entry.dest_hash_map.remove(&member_dest_hash);

        entry.save_or_rollback(group_id, store, new_epoch, pre)?;

        Ok(RemoveOutcome {
            commit_bytes,
            fanout_targets,
            new_epoch,
            removed_credential: cred,
            removed_dest_hash: member_dest_hash,
            role_changes,
        })
    }

    /// Changes `target_dest`'s role as a GroupContextExtensions
    /// commit that installs the new role registry — the role is a function
    /// of the group state, so every member reads it off the same commit.
    /// `Ok(None)` when the target already holds `new_role`: nothing is sent.
    ///
    /// The local gate mirrors the matrix members apply: the actor may change
    /// a role [`can`] lets him touch, never to a role above his own, and only
    /// the binding owner grants or takes a co-owner seat. What the registry
    /// itself forbids (the co-owner ceiling, whose admin a co-owner may drop)
    /// is `V`'s, checked before the commit is merged and returned as
    /// [`RatchetError::RegistryDenied`] with the epoch unmoved.
    pub fn change_role(
        &mut self,
        group_id: &[u8],
        target_dest: [u8; ADDRESS_LEN],
        new_role: Role,
        store: &mut min_store::Store,
    ) -> Result<Option<RoleChangeOutcome>, GroupRegistryError> {
        let entry = self.known_group_mut(group_id)?;
        let actor_role = entry.own_invite_role();
        let target_role = entry.effective_role(&target_dest, &target_dest);
        let binding_owner = entry.is_binding_owner();
        let pinned = entry.owner_dest_hash == Some(target_dest);
        let my_key = SigningKey::try_from(entry.credential_pk.as_slice()).map_err(|_| {
            GroupRegistryError::Registry("change_role: our credential is not a signing key".into())
        })?;
        // R10: a holder may drop his own entry — `V` lets anyone resign —
        // though `can` never lets a role touch its own rank.
        let resigning = new_role == Role::Member
            && entry
                .session
                .role_registry()
                .and_then(|registry| registry.get(&my_key).copied())
                .is_some_and(|own| own.subject_dest == target_dest);
        let permitted = if binding_owner {
            !pinned
        } else {
            resigning
                || can(
                    actor_role,
                    Action::PromoteDemote,
                    Some(target_role),
                    entry.ctx(),
                ) && new_role.rank() <= actor_role.rank()
                    && new_role != Role::Owner
        };
        if !permitted {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::PromoteDemote,
                actor_role,
                target_role: Some(target_role),
            });
        }
        if new_role == target_role {
            return Ok(None);
        }
        let unknown = || GroupRegistryError::MemberCredentialUnknown {
            group_id: hex::encode(group_id),
            member_dest_hash: hex::encode(target_dest),
        };
        let target_key = if resigning {
            my_key
        } else {
            SigningKey::try_from(
                entry
                    .dest_hash_map
                    .get(&target_dest)
                    .ok_or_else(unknown)?
                    .as_slice(),
            )
            .map_err(|_| unknown())?
        };

        let current = entry.session.role_registry().unwrap_or_default();
        let held = current.get(&target_key).copied();
        if held.is_some_and(|held| held.role_kind() == Some(EntryRole::Heir)) {
            return Err(GroupRegistryError::Registry(format!(
                "change_role: {} holds the heir seat",
                hex::encode(target_dest)
            )));
        }
        let was_co_owner = held.is_some_and(|held| held.role_kind() == Some(EntryRole::Owner));
        let since = entry.session.current_epoch();
        let mut entries: Vec<Entry> = current
            .entries()
            .iter()
            .filter(|kept| kept.subject_key != target_key)
            // Dropping a co-owner takes the admins he issued with him.
            .filter(|kept| {
                !(was_co_owner
                    && kept.role_kind() == Some(EntryRole::Admin)
                    && kept.issuer_key == target_key)
            })
            .copied()
            .collect();
        match new_role {
            Role::Owner => entries.push(Entry::co_owner(target_key, target_dest, since, my_key)),
            Role::Admin => entries.push(Entry::admin(target_key, target_dest, since, my_key)),
            Role::Member => {}
        }
        let registry = Registry::new(entries)
            .map_err(|e| GroupRegistryError::Registry(format!("change_role: {}", e.0)))?;

        let holders_pre = entry.role_holders();
        let pre = entry.checkpoint()?;
        let commit_bytes = entry.session.commit_role_registry(&registry)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());
        entry.save_or_rollback(group_id, store, new_epoch, pre)?;
        Ok(Some(RoleChangeOutcome {
            commit_bytes,
            fanout_targets: entry.session.other_members_credentials(),
            new_epoch,
            role_changes,
        }))
    }

    /// The role of `dest` in the group: owner pin, otherwise `F` over the current state,
    /// default `Member`. Unknown group ⇒ `None`. Read-only — for UI
    /// affordances (S7) and assertions.
    pub fn role_of(&self, group_id: &[u8], dest: &[u8; ADDRESS_LEN]) -> Option<Role> {
        Some(self.groups.get(group_id)?.effective_role(dest, dest))
    }

    /// GROUP-ROLES S7: the group's openness (`Open` ⇒ a Member may invite;
    /// `Closed` ⇒ only Owner/Admin). Read-only for UI affordances; unknown
    /// group ⇒ `None`. The source is the persisted blob V4+ (`entry.openness`).
    pub fn openness_of(&self, group_id: &[u8]) -> Option<Openness> {
        self.groups.get(group_id).map(|e| e.openness)
    }

    /// The role our own invite is authorized with right now: what `F` gives
    /// our leaf key (the binding's key outside an owned group). Unknown
    /// group ⇒ `None`. Read-only, for UI affordances.
    /// Whether only the inviter has confirmed the epoch we joined
    /// at. `false` for an unknown group.
    pub fn only_inviter_vouches(&self, group_id: &[u8]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|entry| entry.sole_voucher.is_some())
    }

    /// An application message from `sender_cred` decrypted in
    /// `group_id`. A sender other than the inviter and us confirms the
    /// group; returns `true` when that happened just now.
    pub fn note_app_sender(
        &mut self,
        group_id: &[u8],
        sender_cred: &[u8],
        store: &mut min_store::Store,
    ) -> Result<bool, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(false);
        };
        let Some(voucher) = entry.sole_voucher.as_deref() else {
            return Ok(false);
        };
        if sender_cred == voucher || sender_cred == entry.credential_pk.as_slice() {
            return Ok(false);
        }
        entry.sole_voucher = None;
        persist_entry(entry, group_id, store)?;
        Ok(true)
    }

    /// The role this node's own Add in `group_id` is authorized with by the
    /// members; `None` for an unknown group.
    pub fn own_invite_role(&self, group_id: &[u8]) -> Option<Role> {
        Some(self.groups.get(group_id)?.own_invite_role())
    }

    fn known_group_mut(&mut self, group_id: &[u8]) -> Result<&mut GroupEntry, GroupRegistryError> {
        self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!("unknown group_id={}", hex::encode(group_id)))
        })
    }

    /// Credentials (Ed25519 sign pubkey) of all members of the group EXCEPT self —
    /// the fan-out targets. Unknown group ⇒ an empty vector.
    pub fn other_members_credentials(&self, group_id: &[u8]) -> Vec<Vec<u8>> {
        self.groups
            .get(group_id)
            .map(|e| e.session.other_members_credentials())
            .unwrap_or_default()
    }

    /// MLS credential (sign-pubkey) of `dest` in `group_id`'s
    /// `dest_hash_map`. `None` for an unknown group or dest.
    pub fn credential_of(&self, group_id: &[u8], dest: [u8; ADDRESS_LEN]) -> Option<Vec<u8>> {
        self.groups.get(group_id)?.dest_hash_map.get(&dest).cloned()
    }

    /// TASK-245: `group_id`'s `dest_hash_map` turned round, credential to
    /// dest, so a fan-out finds each member's address in one lookup.
    pub fn dests_by_credential(&self, group_id: &[u8]) -> HashMap<Vec<u8>, [u8; ADDRESS_LEN]> {
        self.groups
            .get(group_id)
            .map(|e| {
                e.dest_hash_map
                    .iter()
                    .map(|(dest, cred)| (cred.clone(), *dest))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Author dest of a group message whose MLS sender is `sender_cred` and
    /// whose LXMF envelope came from `carrier` (TASK-208).
    ///
    /// The carrier is only who delivered the packet: any member can forward
    /// another member's ciphertext. The author is the dest that
    /// `dest_hash_map` binds to `sender_cred`; the carrier stands in only
    /// when that binding is unknown and nothing contradicts it. `None` when
    /// the map proves the carrier is someone else — the author is then
    /// unknown, and naming the carrier would attribute the message to it.
    pub fn author_of(
        &self,
        group_id: &[u8],
        sender_cred: &[u8],
        carrier: [u8; ADDRESS_LEN],
    ) -> Option<[u8; ADDRESS_LEN]> {
        let map = &self.groups.get(group_id)?.dest_hash_map;
        if let Some((dest, _)) = map.iter().find(|(_, c)| c.as_slice() == sender_cred) {
            return Some(*dest);
        }
        match map.get(&carrier) {
            Some(c) if c.as_slice() != sender_cred => None,
            _ => Some(carrier),
        }
    }

    /// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: record the pairs
    /// `(dest_hash → credential)` permitted by the caller against the
    /// **announce-verified** signing key from `path_table`.
    ///
    /// Why this exists at all: `GroupMemberAdded` is emitted from exactly one place and
    /// only owner-side, so for someone who joined by Welcome the group membership stayed
    /// forever `{the inviter}` — they saw nobody they had not invited themselves, and
    /// could not remove them by construction
    /// (`MemberCredentialUnknown`). The MLS tree, meanwhile, contains ALL of them, but
    /// holds them by their Ed25519 keys, while the UI knows only LXMF addresses.
    ///
    /// **Why this is safe, and the cheap workaround is not.** The pair is taken from an
    /// announce signed by that very key, so 'this key belongs to this address' is proven.
    /// The rejected alternative — learning the pair from the packet's sender — would let
    /// any member who relayed to us a foreign fresh commit ahead of its author bind the
    /// author's credential to its own address,
    /// and the next removal would hit the wrong one.
    ///
    /// Pairs whose credential is not in the tree are dropped: the map must describe the
    /// group, not whatever the caller managed to find.
    ///
    /// Returns the dests that were NOT yet in the map — the caller emits the
    /// membership for them, without repeating what is already known.
    pub fn learn_member_credentials(
        &mut self,
        group_id: &[u8],
        pairs: &[([u8; ADDRESS_LEN], Vec<u8>)],
        store: &mut min_store::Store,
    ) -> Result<Vec<[u8; ADDRESS_LEN]>, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(Vec::new()); // not our group / stale
        };
        let in_tree = entry.session.other_members_credentials();
        let mut fresh = Vec::new();
        for (dest, cred) in pairs {
            if !in_tree.iter().any(|c| c == cred) {
                // GROUP-SESSION-CREDENTIAL-DROP-SILENT: the only silent drop of the session
                // layer (arm D, 2026-09-01: 93 candidates → 9 → 1). The reason is named in the log,
                // so that 'a member does not resolve' is told apart from 'nothing arrived'.
                tracing::debug!(
                    group_id = %hex::encode(group_id),
                    dest = %hex::encode(dest),
                    cred_len = cred.len(),
                    "peer credential not found in the group's MLS tree — pair dropped"
                );
                continue;
            }
            if entry.dest_hash_map.get(dest) == Some(cred) {
                continue; // already known: exactly this pair
            }
            entry.dest_hash_map.insert(*dest, cred.clone());
            fresh.push(*dest);
        }
        if fresh.is_empty() {
            return Ok(fresh);
        }

        persist_entry(entry, group_id, store)?;
        Ok(fresh)
    }

    /// GROUP-FS F8 S2: voluntarily leave the group.
    ///
    /// **Honest boundary**: we do not send a native SelfRemove. The blocker is NOT in
    /// openmls (`leave_group` and `leave_group_via_self_remove` there are public since
    /// 0.8.1) — `min-ratchet` has no Proposal handling at all, see the
    /// task `GROUP-SELF-REMOVE-NO-PROPOSAL`. So here it is a
    /// local drop + best-effort UI hint. The MLS epoch of the others is NOT advanced
    /// until an explicit `RemoveGroupMember` from the owner — the remaining members keep
    /// encrypting to our leaf, our stale copy of the session will see their
    /// messages, and forward secrecy is not ensured. **The UI stays silent about this**
    /// (`group_leave_body` promises only the deletion of local messages) —
    /// task `F8-leave-warn-ui`.
    ///
    /// Returns `fanout_targets` = the credentials of the remaining members (excluding
    /// self) at the moment of leave. Then it saves a tombstone row
    /// (`blob=&[]`, `previous_membership=true`) and drops the in-memory entry.
    ///
    /// **F9 tombstone semantics**: the row is kept (NOT deleted), so that
    /// on a repeated Welcome for the same `group_id` (rejoin) the UI can
    /// tell 'you are in group X again' from 'you joined a new group X'
    /// (see the `mls_groups.previous_membership` doc).
    /// The blob is zeroised (`&[]`) — the old MLS snapshot after leaving is
    /// useless for further operations, and forward secrecy for the leaver is not
    /// affected (the others advance the epoch without it).
    pub fn leave_group(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Result<LeaveOutcome, GroupRegistryError> {
        let entry = self.groups.get(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "leave_group: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;
        let fanout_targets = entry.session.other_members_credentials();
        let credential_pk = entry.credential_pk.clone();
        let expected_version = entry.persisted_version;
        let leave_epoch = entry.session.current_epoch();

        // F9 tombstone: blob=&[] + previous_membership=true. CAS expected
        // = the current version (atomic; UPSERT keeps the flag even on an empty blob).
        // We keep credential_pk/epoch as they were at the moment of leave
        // (for list_by_cred — this identity is still 'was' in the group).
        store
            .mls_group_save_cas(
                group_id,
                &credential_pk,
                /* state_bytes = */ &[],
                leave_epoch,
                /* previous_membership = */ true,
                expected_version,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas tombstone: {e}")))?;

        // Drop local state. Pending-invites / outstanding fan-outs / buffered
        // app messages for this group are no longer needed (ticks must not
        // try to do anything after leave).
        if let Some(mut entry) = self.groups.remove(group_id) {
            entry.drop_journal_row(store);
        }
        self.pending_invites
            .retain(|(_, gid), _| gid.as_slice() != group_id);
        self.outstanding_fanouts.remove(group_id);
        self.buffered_app_msgs.remove(group_id);
        self.deferred_commits.remove(group_id);
        let held_catchups = self.catchup_hold.drop_group(group_id);

        Ok(LeaveOutcome {
            fanout_targets,
            held_catchups,
        })
    }

    /// GROUP-ROLES S6c: apply an admin block/unblock of a member.
    /// A single core for wire receive (actor =
    /// `source_hash` of the incoming signed `min:member_block`) AND the local command
    /// (actor = self).
    ///
    /// `Ok(Some(blocked))` — the block state changed and was persisted (node.rs
    /// emit `GroupMemberBlocked`/`GroupMemberUnblocked`); `Ok(None)` — no-op
    /// (already in this state / stale ts / replay — does not dominate).
    /// `Err(MemberBlockReject)` — fail-closed drop (warn).
    ///
    /// **Authorisation:** block = a moderation action of the `Kick` rank. On top of the
    /// roles `F` over the current group state:
    /// 1. `actor_role`: owner pin (`owner_dest_hash` against the LXMF dest OR
    ///    identity_hash) ⇒ `Owner`; otherwise `F` by address, default
    ///    `Member` (least privilege ⇒ a forged 'I am admin' fails closed).
    /// 2. `target_role`: the owner pin protects the owner from being blocked by an admin;
    ///    otherwise the default `Member` (the blocked one is often a non-member).
    /// 3. `can(actor, Kick, Some(target))` — the hierarchy 'target ≤ actor'.
    ///
    /// **LWW/replay (S6c, as S6a):** `ts` = the signed LXMF timestamp of the
    /// action (receive passes `lxmf.timestamp`, send — the common `now_f64`).
    /// Applied ⇔ it dominates the stored `(blocked, last_ts)`: `ts >
    /// last_ts`, or on an equal `ts` — **block (true) overrides unblock**
    /// (fail-secure tiebreak ⇒ deterministic convergence). Stale/replay
    /// ⇒ `Ok(None)`. A dominating state with a newer ts → ts-bump persisted (without an
    /// event) — keeps the register at the maximum (arrival order does not split the nodes).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_member_block(
        &mut self,
        group_id: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        target_dest: &[u8; ADDRESS_LEN],
        blocked: bool,
        ts: f64,
        store: &mut min_store::Store,
    ) -> Result<Option<bool>, MemberBlockReject> {
        let entry = self
            .groups
            .get_mut(group_id)
            .ok_or(MemberBlockReject::UnknownGroup)?;

        // Roles — from `F` over the current group state; the owner pin protects
        // the owner, an unknown one (a forged 'I am admin') → Member, fail-closed.
        let actor_role = entry.effective_role(actor_dest, actor_identity);
        let target_role = entry.effective_role(target_dest, target_dest);

        let ctx = GroupCtx {
            openness: entry.openness,
            kind: GroupKind::Group,
        };
        if !can(actor_role, Action::Kick, Some(target_role), ctx) {
            return Err(MemberBlockReject::NotAuthorized);
        }

        // LWW/replay: applied ⇔ it dominates the stored `(blocked, last_ts)`.
        // The default for a missing entry = `(false, 0.0)` (not blocked, baseline).
        // Tiebreak on an equal ts: block (true) overrides unblock (fail-secure)
        // ⇒ determinism without storing the actor.
        let (stored_blocked, stored_ts) = entry
            .blocked
            .get(target_dest)
            .copied()
            .unwrap_or((false, 0.0));
        let dominates = ts > stored_ts || (ts == stored_ts && blocked && !stored_blocked);
        if !dominates {
            return Ok(None);
        }
        let state_changed = blocked != stored_blocked;

        // `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: the slot is freed
        // only for a NEW address — updating an already known one does not change the table size.
        if !entry.blocked.contains_key(target_dest) {
            evict_lww_over_cap(&mut entry.blocked, entry.owner_dest_hash);
        }
        entry.blocked.insert(*target_dest, (blocked, ts));
        persist_entry(entry, group_id, store)
            .map_err(|e| MemberBlockReject::Persist(e.to_string()))?;

        // An event only if the state really changed (a ts bump of the same
        // state is a silent persist).
        Ok(if state_changed { Some(blocked) } else { None })
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` for a group. Returns
    /// `false` if the group is unknown (silent — the caller decides itself how to
    /// handle unknown_group). Used in the node.rs handlers for
    /// add_group_member reject.
    pub fn is_blocked(&self, group_id: &[u8], dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }

    /// The LWW token for a block/unblock issued by this node at `now_secs`.
    ///
    /// `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the clock ticks in milliseconds, and
    /// on an equal ts [`Self::apply_member_block`] keeps the block, so an
    /// unblock issued in the block's millisecond was a silent no-op. The same
    /// went for a stored ts ahead of our clock (a peer's, within the skew cap).
    /// The own action is the latest one by construction, so it is stamped one
    /// clock step past the stored ts.
    pub fn own_member_block_ts(
        &self,
        group_id: &[u8],
        target: &[u8; ADDRESS_LEN],
        now_secs: f64,
    ) -> f64 {
        let stored_ts = self
            .groups
            .get(group_id)
            .and_then(|e| e.blocked.get(target))
            .map_or(f64::NEG_INFINITY, |(_, ts)| *ts);
        now_secs.max(stored_ts + OWN_BLOCK_TS_STEP_SECS)
    }

    /// Whether `dest` is a known member of any group held here, by the rule
    /// of [`Self::known_member_dests`]: the `CoMember` trust of a pair
    /// sender (`plans/pq-pair-envelope.md` §6).
    pub fn shares_a_group_with(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .keys()
            .any(|group_id| self.known_member_dests(group_id).contains(dest))
    }

    /// Whether `a` and `b` are both known members of one group held here, by
    /// the rule of [`Self::known_member_dests`]: a phone hands a member's
    /// bundle only to a member of the same group (`plans/pq-pair-envelope.md`
    /// §3.0, "who is given a foreign bundle").
    pub fn share_a_group(&self, a: &[u8; ADDRESS_LEN], b: &[u8; ADDRESS_LEN]) -> bool {
        self.groups.keys().any(|group_id| {
            let members = self.known_member_dests(group_id);
            members.contains(a) && members.contains(b)
        })
    }

    /// The known members of every group held here that `peer` is a known
    /// member of, `peer` left out, sorted: whom to ask for `peer`'s bundle
    /// (`plans/pq-pair-envelope.md` §3.0, source order item 3). The owner of
    /// a group may be this node.
    pub fn co_members_of(&self, peer: &[u8; ADDRESS_LEN]) -> Vec<[u8; ADDRESS_LEN]> {
        let mut out: Vec<[u8; ADDRESS_LEN]> = self
            .groups
            .keys()
            .map(|group_id| self.known_member_dests(group_id))
            .filter(|members| members.contains(peer))
            .flatten()
            .filter(|member| member != peer)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` in at least one of the
    /// active groups. Used in the node.rs kp_req handler for a
    /// silent drop: if the sender is blocked somewhere with us — we do not reply with
    /// kp_resp (anti-spam; the attacker does not get our KP even indirectly).
    pub fn is_blocked_anywhere(&self, dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }

    /// Tick prune of expired pending invites. Returns `[(source_hash,
    /// group_id), …]` for emitting `GroupMemberInviteFailed{reason="timeout"}`.
    /// Mirror handshake `gc_expired` pattern.
    /// ANNOUNCE-A5: invitations that are due to retry `kp_req`.
    ///
    /// Returns `(peer_dest, group_id)` for each pending invite whose
    /// last `kp_req` went out no later than `interval_ms` ago, and marks the
    /// attempt at once — the caller must send. A repeat is harmless by
    /// construction: `kp_req` is a stateless request, and a duplicate reply is served as a
    /// fresh one (SIM-FIND-4).
    pub fn pending_invites_due(
        &mut self,
        now_ms: i64,
        interval_ms: i64,
    ) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut due = Vec::new();
        for ((peer, _), invite) in self.pending_invites.iter_mut() {
            if now_ms.saturating_sub(invite.last_kp_req_ms) >= interval_ms {
                invite.last_kp_req_ms = now_ms;
                due.push((*peer, invite.group_id.clone()));
            }
        }
        due
    }

    /// Drop everything invite-related that expired by `now_ms`: pending invites,
    /// QR tokens, welcome-owner waits, issued KeyPackages, held invitation
    /// offers and refusals. Returns `(peer, group_id)` of each pending invite
    /// dropped.
    pub fn gc_expired_pending(&mut self, now_ms: i64) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut expired = Vec::new();
        self.pending_invites.retain(|(source, _), invite| {
            if now_ms >= invite.expires_at_ms {
                expired.push((*source, invite.group_id.clone()));
                false
            } else {
                true
            }
        });
        // GROUP-FS F10 S4: prune expired QR tokens. Silent (no events —
        // the owner simply regenerates the token, the scanner gets 'invalid token').
        self.pending_qr_tokens
            .retain(|_, qr| now_ms < qr.expires_at_ms);
        // GROUP-ROLES S6b: prune expired welcome-owner waits (mirror).
        self.expected_welcome_owners
            .retain(|_, pin| now_ms < pin.expires_at_ms);
        // `KP-REQ-NO-RATE-LIMIT`: issued KeyPackages live exactly the invite window —
        // beyond it, a repeat is more honest to serve with a fresh one.
        self.issued_keypackages
            .retain(|_, kp| now_ms.saturating_sub(kp.minted_at_ms) < PENDING_INVITE_TTL_MS);
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a question nobody answered
        // expires with the invitation it belongs to, and expiry releases the
        // KeyPackage exactly as a "no" does — otherwise the pool slot stays
        // taken by an invitation its sender has long given up on.
        let mut lapsed: Vec<Vec<u8>> = Vec::new();
        self.pending_invite_offers.retain(|_, offer| {
            if now_ms >= offer.expires_at_ms {
                lapsed.push(offer.welcome_bytes.clone());
                false
            } else {
                true
            }
        });
        for welcome_bytes in &lapsed {
            self.forget_offer_keypackages(welcome_bytes);
        }
        self.refused_invite_senders.retain(|_, refused_at_ms| {
            now_ms.saturating_sub(*refused_at_ms) < PENDING_INVITE_TTL_MS
        });
        expired
    }

    /// The Session of `group_id`, if this node holds the group.
    pub fn session(&self, group_id: &[u8]) -> Option<&Session> {
        self.groups.get(group_id).map(|e| &e.session)
    }

    /// Test/diagnostic: get a mutable Session for group_id (for the encrypt/
    /// decrypt capability check). Returns None if there is no such group.
    pub fn session_mut(&mut self, group_id: &[u8]) -> Option<&mut Session> {
        self.groups.get_mut(group_id).map(|e| &mut e.session)
    }

    /// GROUP-FS F6 S3: record pending Welcome/Commit fan-out for
    /// target_cred. The owner calls it after a successful `handle_kp_response`:
    /// 1× Welcome for the new member + N× Commit for the existing members.
    pub fn record_outstanding(
        &mut self,
        group_id: Vec<u8>,
        target_cred: Vec<u8>,
        kind: FanoutKind,
        target_epoch: u64,
        now_ms: i64,
    ) {
        let entry = OutstandingFanout {
            target_cred,
            kind,
            target_epoch,
            last_sent_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(OUTSTANDING_EXPIRE_MS),
        };
        self.outstanding_fanouts
            .entry(group_id)
            .or_default()
            .push(entry);
    }

    /// GROUP-FS F6 S3: an ack signal from the group based on a successful
    /// app-msg decrypt. It removes **all** outstandings of the group with
    /// `target_epoch <= observed_epoch` (semantics: 'at least one member
    /// reached this epoch' — so our fan-out of this epoch hit at least one valid
    /// receiver). Returns the number of removed entries.
    pub fn ack_outstanding_for_group(&mut self, group_id: &[u8], observed_epoch: u64) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| o.target_epoch > observed_epoch);
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK`: precise ack — clears only the
    /// outstanding entry whose `target_cred` matches AND `target_epoch <=
    /// observed_epoch`, instead of [`Self::ack_outstanding_for_group`]'s "any
    /// member reached this epoch" rule, which clears retries even for
    /// members who never received anything (maintainer diagnosis 2026-09-14: one
    /// member's app-msg was clearing the retry for members who never got
    /// the Commit). Two callers: the `min:group_ack` receive handler
    /// (decision 2026-09-14 — the primary signal, keyed by the acker's own
    /// credential via `credential_of`), and the app-msg decrypt path
    /// narrowed to the sender's credential from
    /// `Session::decrypt_with_sender` (same bug, second occurrence).
    /// Returns the number of entries removed (0 or 1 — `target_cred` is
    /// unique per `(group_id, kind)` by construction of `record_outstanding`).
    pub fn ack_outstanding_for_target(
        &mut self,
        group_id: &[u8],
        target_cred: &[u8],
        observed_epoch: u64,
    ) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| !(o.target_cred == target_cred && o.target_epoch <= observed_epoch));
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// TASK-234: `target_cred` has not acked the Welcome that added it to
    /// `group_id` yet — queued, but maybe not joined, and so unable to
    /// forward a Welcome (arm (4b) forwards only for its own groups).
    pub fn awaits_welcome_ack(&self, group_id: &[u8], target_cred: &[u8]) -> bool {
        self.outstanding_fanouts.get(group_id).is_some_and(|queue| {
            queue
                .iter()
                .any(|o| o.target_cred == target_cred && matches!(o.kind, FanoutKind::Welcome(_)))
        })
    }

    /// GROUP-FS F6 S3: tick — return `(retries, expired)`.
    /// • retries: outstandings that must be re-sent right now
    ///   (`last_sent_ms + RETRY_MIN <= now_ms`). On the caller side
    ///   `last_sent_ms` is updated automatically (the call = the fact of a retry).
    /// • expired: outstandings whose TTL has passed (`expires_at_ms <= now_ms`);
    ///   they are removed from the registry, the caller emits `GroupMemberInviteFailed`.
    pub fn tick_outstanding(
        &mut self,
        now_ms: i64,
    ) -> (Vec<OutstandingRetry>, Vec<OutstandingExpired>) {
        let mut retries = Vec::new();
        let mut expired = Vec::new();
        let mut empty_groups: Vec<Vec<u8>> = Vec::new();
        for (group_id, queue) in self.outstanding_fanouts.iter_mut() {
            queue.retain_mut(|o| {
                if now_ms >= o.expires_at_ms {
                    expired.push(OutstandingExpired {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                    });
                    return false;
                }
                if now_ms.saturating_sub(o.last_sent_ms) >= OUTSTANDING_RETRY_MIN_MS {
                    retries.push(OutstandingRetry {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                        target_epoch: o.target_epoch,
                    });
                    o.last_sent_ms = now_ms;
                }
                true
            });
            if queue.is_empty() {
                empty_groups.push(group_id.clone());
            }
        }
        for g in empty_groups {
            self.outstanding_fanouts.remove(&g);
        }
        (retries, expired)
    }

    /// GROUP-FS F6 S3: the number of outstanding fan-outs (tests+diagnostics).
    pub fn outstanding_count(&self) -> usize {
        self.outstanding_fanouts.values().map(|v| v.len()).sum()
    }

    /// GROUP-FS F6 S3 (receiver side): buffer a ciphertext that did not decrypt —
    /// we may be lagging by epoch. After
    /// `apply_commit` `flush_buffered_for_group` re-runs
    /// the ct through decrypt. The `BUFFER_PER_GROUP_MAX` cap drops the oldest
    /// (FIFO) — DoS-resistance.
    pub fn buffer_app_msg(
        &mut self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
        sender_hint: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) {
        let q = self.buffered_app_msgs.entry(group_id.clone()).or_default();
        if q.len() >= BUFFER_PER_GROUP_MAX {
            // TASK-220: the evicted message is lost; its carrier hears it.
            if let Some(evicted) = q.pop_front() {
                self.nack_queue.push(
                    evicted.sender_hint,
                    &group_id,
                    min_lxmf::group_msg_hash(&evicted.ciphertext),
                );
            }
        }
        q.push_back(BufferedAppMsg {
            ciphertext,
            sender_hint,
            buffered_at_ms: now_ms,
        });
    }

    /// GROUP-FS F6 S3 (receiver side): reset the group buffer — return
    /// all the accumulated cts and clear the queue. The caller re-runs
    /// each through `session.decrypt`; success ⇒ emit `GroupMessageReceived`,
    /// failure ⇒ silent drop (either garbage, or an even older epoch,
    /// or a forgery).
    pub fn flush_buffered_for_group(&mut self, group_id: &[u8]) -> Vec<BufferedAppMsgOut> {
        let Some(q) = self.buffered_app_msgs.remove(group_id) else {
            return Vec::new();
        };
        q.into_iter()
            .map(|b| BufferedAppMsgOut {
                ciphertext: b.ciphertext,
                sender_hint: b.sender_hint,
            })
            .collect()
    }

    /// TASK-170 §5: hold a catch-up message until its sender becomes a leaf.
    pub(crate) fn hold_catchup(
        &mut self,
        entry: crate::catchup_hold::HeldCatchup,
        now_ms: i64,
    ) -> crate::catchup_hold::HoldEvictions {
        self.catchup_hold.hold(entry, now_ms)
    }

    /// TASK-170 §5: the held catch-ups of `group_id` whose sender is now a
    /// leaf whose signature key and credential are that key; the rest keep
    /// waiting. Nothing when the group is not held.
    pub(crate) fn release_held_catchups(
        &mut self,
        group_id: &[u8],
    ) -> Vec<crate::catchup_hold::HeldCatchup> {
        let Some(entry) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let session = &entry.session;
        self.catchup_hold.release(group_id, |sender_key| {
            session.has_member_signature_key(sender_key, Some(sender_key))
        })
    }

    /// TASK-170 §5: drop the catch-ups held longer than
    /// [`crate::catchup_hold::GROUP_CATCHUP_HOLD_TTL_MS`]; returns how many.
    pub fn expire_held_catchups(&mut self, now_ms: i64) -> usize {
        self.catchup_hold.expire(now_ms)
    }

    /// Bytes of catch-ups held for `group_id`.
    pub fn held_catchup_bytes(&self, group_id: &[u8]) -> usize {
        self.catchup_hold.group_bytes(group_id)
    }

    /// GROUP-FS F6 S3 (receiver side): drop buffered app messages
    /// older than `BUFFER_TTL_MS` (called from tick — a Commit may have been
    /// lost entirely; they must not hang in the buffer forever). Returns the
    /// number of dropped entries.
    pub fn gc_expired_buffered(&mut self, now_ms: i64) -> usize {
        let mut dropped = 0;
        let mut empty: Vec<Vec<u8>> = Vec::new();
        for (gid, q) in self.buffered_app_msgs.iter_mut() {
            let before = q.len();
            let nack_queue = &mut self.nack_queue;
            q.retain(|b| {
                let live = now_ms.saturating_sub(b.buffered_at_ms) < BUFFER_TTL_MS;
                if !live {
                    // TASK-220: no Commit came for it; its carrier hears it.
                    nack_queue.push(b.sender_hint, gid, min_lxmf::group_msg_hash(&b.ciphertext));
                }
                live
            });
            dropped += before - q.len();
            if q.is_empty() {
                empty.push(gid.clone());
            }
        }
        for g in empty {
            self.buffered_app_msgs.remove(&g);
        }
        dropped
    }

    /// TASK-220: keep a group message this node sent, named by the hash of
    /// its ciphertext, for a NACK from one of `recipients`.
    pub(crate) fn keep_sent(
        &mut self,
        group_id: std::sync::Arc<[u8]>,
        ciphertext: &[u8],
        msg_ts_ms: i64,
        body: std::sync::Arc<[u8]>,
        recipients: Vec<Vec<u8>>,
        now_ms: i64,
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        self.sent_keep
            .keep(group_id, hash, msg_ts_ms, body, recipients, now_ms);
    }

    /// TASK-220: the kept message `hash` for the member `cred` that named it.
    pub(crate) fn take_kept(
        &mut self,
        group_id: &[u8],
        hash: &[u8; min_lxmf::GROUP_MSG_HASH_LEN],
        cred: &[u8],
        now_ms: i64,
    ) -> Result<crate::group_nack::Resend, crate::group_nack::NotResent> {
        self.sent_keep.take_for(group_id, hash, cred, now_ms)
    }

    /// TASK-220: name a message of `group_id` this node can never open to
    /// `carrier` — unless it is a copy of one opened lately, which is no
    /// loss. A full queue refuses it; [`Self::take_nacks`] counts that.
    pub(crate) fn queue_nack(
        &mut self,
        carrier: [u8; ADDRESS_LEN],
        group_id: &[u8],
        ciphertext: &[u8],
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        if self.opened.contains(&hash) {
            return;
        }
        self.nack_queue.push(carrier, group_id, hash);
    }

    /// TASK-220: remember a ciphertext this node opened.
    pub(crate) fn note_opened(&mut self, ciphertext: &[u8]) {
        self.opened.note(min_lxmf::group_msg_hash(ciphertext));
    }

    /// TASK-220: the NACKs waiting, and the losses the queue refused.
    pub(crate) fn take_nacks(&mut self) -> (Vec<([u8; ADDRESS_LEN], min_lxmf::GroupNack)>, usize) {
        self.nack_queue.take()
    }

    /// TASK-220: messages waiting to be named in a NACK (tests).
    pub fn nacks_waiting(&self) -> usize {
        self.nack_queue.len()
    }

    /// GROUP-FS F6 S3: the number of buffered app messages (tests + diagnostics).
    pub fn buffered_count(&self) -> usize {
        self.buffered_app_msgs.values().map(|q| q.len()).sum()
    }

    /// GROUP-FS F6 S4: check and mark welcome_bytes as 'seen'.
    /// `true` ⇒ already seen within the `WELCOME_DEDUP_TTL_MS` window (the caller drops it).
    /// `false` ⇒ the first time; the entry then ages out of this window.
    /// The hash = SHA-256 of the full welcome_bytes (deterministic, the MLS payload
    /// is unique per joiner_secret).
    pub fn is_welcome_duplicate(&mut self, welcome_bytes: &[u8], now_ms: i64) -> bool {
        let mut h = Sha256::new();
        h.update(welcome_bytes);
        let key: [u8; 32] = h.finalize().into();
        match self.recent_welcomes.get(&key) {
            Some(&first_seen_ms) if now_ms.saturating_sub(first_seen_ms) < WELCOME_DEDUP_TTL_MS => {
                true
            }
            _ => {
                self.trim_welcome_dedup(now_ms);
                self.recent_welcomes.insert(key, now_ms);
                false
            }
        }
    }

    /// `WELCOME-DEDUP-GC-NEVER-CALLED`: keeps the dedup window under
    /// [`MAX_WELCOME_DEDUP_ENTRIES`] before inserting a new entry.
    ///
    /// First by expiry — this does not change the window's semantics at all.
    /// If the cap is still reached after that (the window is full of FRESH entries,
    /// i.e. a burst is under way), we give up the older half: dedup is an optimisation
    /// against relay copies, not a join gate (the owner binding and the signer check own that),
    /// and a lost entry costs one extra Welcome parse.
    /// A half, not a single entry: the O(n) scan then happens on n/2 inserts.
    fn trim_welcome_dedup(&mut self, now_ms: i64) {
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        self.gc_expired_welcome_dedup(now_ms);
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        let mut stamps: Vec<i64> = self.recent_welcomes.values().copied().collect();
        let mid = stamps.len() / 2;
        let (_, &mut cutoff, _) = stamps.select_nth_unstable(mid);
        self.recent_welcomes.retain(|_, &mut t| t > cutoff);
    }

    /// GROUP-FS F6 S4: GC of the dedup window — drop entries older than the TTL.
    /// Returns the number of dropped entries.
    pub fn gc_expired_welcome_dedup(&mut self, now_ms: i64) -> usize {
        let before = self.recent_welcomes.len();
        self.recent_welcomes
            .retain(|_, &mut t| now_ms.saturating_sub(t) < WELCOME_DEDUP_TTL_MS);
        before - self.recent_welcomes.len()
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: drop unfinished slicings
    /// older than [`FRAG_BUF_TTL_MS`] (mirror of `gc_expired_buffered`/
    /// `gc_expired_welcome_dedup`). Returns the number of dropped entries.
    pub fn gc_expired_frag_bufs(&mut self, now_ms: i64) -> usize {
        let before = self.frag_bufs.len();
        self.frag_bufs
            .retain(|_, buf| now_ms.saturating_sub(buf.first_seen_ms) < FRAG_BUF_TTL_MS);
        before - self.frag_bufs.len()
    }

    /// Whether there is room for a new slicing of `total` parts: both by the number of
    /// buffers ([`MAX_FRAG_BUFS`]) and by the sum of declared parts
    /// ([`MAX_FRAG_PARTS_DECLARED`]). `stranger = Some(source)` additionally
    /// measures the share of strangers and this sender's quota
    /// (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
    fn frag_buf_has_room(&self, total: u16, stranger: Option<&[u8; ADDRESS_LEN]>) -> bool {
        let fits_pool = self.frag_pool_has_room(total);
        let Some(source) = stranger else {
            return fits_pool;
        };
        let strangers = || self.frag_bufs.values().filter(|b| b.stranger);
        let stranger_parts: usize = strangers().map(|b| usize::from(b.total)).sum();
        let from_source = self.frag_bufs.keys().filter(|(s, _)| s == source).count();
        fits_pool
            && strangers().count() < MAX_STRANGER_FRAG_BUFS
            && stranger_parts + usize::from(total) <= MAX_STRANGER_FRAG_PARTS
            && from_source < MAX_FRAG_BUFS_PER_STRANGER
    }

    /// [`Self::frag_buf_has_room`] for the whole pool, shares aside.
    fn frag_pool_has_room(&self, total: u16) -> bool {
        let declared: usize = self.frag_bufs.values().map(|b| usize::from(b.total)).sum();
        self.frag_bufs.len() < MAX_FRAG_BUFS
            && declared + usize::from(total) <= MAX_FRAG_PARTS_DECLARED
    }

    /// TASK-256: free a place for a new cut from `newcomer` in a full pool:
    /// the oldest unfinished cut of the sender holding the most goes. The
    /// newcomer's own oldest goes when it is that sender — its retries come
    /// under a new `blob_id`, so its old unfinished cut is orphaned anyway.
    /// Another sender gives one up only while it holds at least two more
    /// than the newcomer, so two senders never take turns evicting each
    /// other, and a sender holding few keeps its cuts. `strangers_only`
    /// counts and evicts only the strangers' cuts (TASK-258: the share they
    /// fill frees a place for a late stranger too). A tie with the newcomer
    /// takes the newcomer's own, so the outcome does not hang on the map's
    /// order. `false`: nothing to give up.
    fn evict_heaviest_frag_buf(
        &mut self,
        newcomer: &[u8; ADDRESS_LEN],
        strangers_only: bool,
    ) -> bool {
        let mut held: HashMap<[u8; ADDRESS_LEN], usize> = HashMap::new();
        for ((source, _), buf) in &self.frag_bufs {
            if buf.stranger || !strangers_only {
                *held.entry(*source).or_default() += 1;
            }
        }
        let own = held.get(newcomer).copied().unwrap_or(0);
        let Some((heaviest, count)) = held
            .into_iter()
            .max_by_key(|(source, n)| (*n, source == newcomer))
        else {
            return false;
        };
        if heaviest != *newcomer && count < own + 2 {
            return false;
        }
        let oldest = self
            .frag_bufs
            .iter()
            .filter(|((source, _), buf)| *source == heaviest && (buf.stranger || !strangers_only))
            .min_by_key(|(_, buf)| buf.first_seen_ms)
            .map(|(key, _)| *key);
        oldest.is_some_and(|key| self.frag_bufs.remove(&key).is_some())
    }

    /// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: a sender from whom we expect group meta is
    /// a member of one of our groups — invited by us, or
    /// the owner whose QR we scanned.
    fn frag_source_is_known(&self, source: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|g| g.dest_hash_map.contains_key(source))
            || self.pending_invites.keys().any(|(peer, _)| peer == source)
            || self.expected_welcome_owners.contains_key(source)
    }

    /// TASK-256: how many new cuts [`Self::record_fragment`] refused for want
    /// of room, since this registry was made.
    pub fn frag_refused_full(&self) -> u64 {
        self.frag_refused_full
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: the number of unfinished
    /// slicings (tests + diagnostics).
    pub fn frag_bufs_count(&self) -> usize {
        self.frag_bufs.len()
    }

    /// GROUP-FS F6 S4: forge protection — a relay may forward a Welcome
    /// ONLY if we are a current member of the same group. The caller
    /// (node.rs welcome_relay arm) does peek_group_id from welcome_bytes
    /// and asks this helper. `true` ⇒ may forward; `false` ⇒
    /// drop (a third-party attacker must not be able to turn us into a relay node).
    pub fn am_member_of(&self, group_id: &[u8]) -> bool {
        self.groups.contains_key(group_id)
    }

    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: the MLS credential of a member by their LXMF
    /// `dest_hash`, if we know it.
    ///
    /// This is exactly the question [`Self::remove_member`] answers, and exactly the reason
    /// it refuses: `None` ⇒ the member cannot be removed, because MLS removes by credential,
    /// not by address. It is exposed so that the UI does not show 'remove' where the press
    /// is certain to return
    /// [`GroupRegistryError::MemberCredentialUnknown`].
    ///
    /// The knowledge accumulates in three ways: [`Self::handle_kp_response`] (those
    /// we invited ourselves), joining via the Welcome's owner binding (the owner), and
    /// [`Self::learn_member_credentials`] on join (the tree membership, checked
    /// against the announce-verified `path_table`). Only those who have never
    /// announced themselves remain without an address binding.
    pub fn member_credential(
        &self,
        group_id: &[u8],
        dest_hash: &[u8; ADDRESS_LEN],
    ) -> Option<&[u8]> {
        self.groups
            .get(group_id)
            .and_then(|e| e.dest_hash_map.get(dest_hash))
            .map(Vec::as_slice)
    }

    /// SEC-1 F8 hardening: a check that the sender (`dest_hash` LXMF
    /// delivery + `identity_hash` Ed25519/X25519 identity-hash) — known
    /// member of group `group_id` (owner OR an entry in `dest_hash_map`).
    /// Used in the `mls_left` handler to discard spoofed
    /// hints from nodes that are not members of the group.
    ///
    /// Roster knowledge semantics:
    /// - **Owner side**: `dest_hash_map` accumulates (sender_dest →
    ///   credential) on each `handle_kp_response` → the owner knows all
    ///   invitees by their LXMF dest_hash. `owner_dest_hash` for the
    ///   owner covers self.
    /// - **Welcomed-member side**: the map is filled on join from the tree
    ///   via the announce-verified `path_table`
    ///   ([`Self::learn_member_credentials`]), plus `owner_dest_hash` from the
    ///   Welcome's owner binding. Members that never announced stay
    ///   unrecognised — their `mls_left` is dropped (false negative).
    ///
    /// **Why we compare TWO hashes.** Today `owner_dest_hash` is the LXMF
    /// delivery dest on both sides: `my_lxmf_dest_hash_for_owner` in
    /// `create_group` and `binding.owner_dest` in `join_welcome`. Comparing against
    /// `identity_hash` is a leftover of the earlier mixed semantics (when the welcome side
    /// wrote `lxmf.source_hash` there);
    /// the branch is kept for tolerance of old records.
    pub fn is_member(
        &self,
        group_id: &[u8],
        dest_hash: &[u8; ADDRESS_LEN],
        identity_hash: &[u8; ADDRESS_LEN],
    ) -> bool {
        self.groups.get(group_id).is_some_and(|e| {
            e.dest_hash_map.contains_key(dest_hash)
                || e.owner_dest_hash == Some(*dest_hash)
                || e.owner_dest_hash == Some(*identity_hash)
        })
    }

    /// SEC-1 P1: the LXMF dest_hash of the group's owner, for the production-grade check of
    /// `min:mls_kicked` ('the sender must be the owner').
    ///
    /// Returns:
    /// - `Some([u8; ADDRESS_LEN])` — for a fresh entry (created by `create_group` or
    ///   `handle_welcome` after SEC-1 P1).
    /// - `None` — for legacy V1/V2 blobs (the decoder put owner=None) OR
    ///   for an unknown group_id. The caller (the mls_kicked handler in node.rs) does
    ///   fail-closed on `None`.
    pub fn group_owner_dest_hash(&self, group_id: &[u8]) -> Option<[u8; ADDRESS_LEN]> {
        self.groups.get(group_id).and_then(|e| e.owner_dest_hash)
    }

    /// GROUP-FS F6 S4: the number of dedup records (tests + diagnostics).
    pub fn welcome_dedup_count(&self) -> usize {
        self.recent_welcomes.len()
    }
}

/// GROUP-FS F6 S5: a deterministic tiebreak helper for the concurrent-invite
/// scenario.
///
/// **Context** (read this first): OpenMLS direct commit (our mode)
/// does NOT support a propose/commit split. If two admins do
/// `add_member` in parallel (admin A adds X, admin B adds Y,
/// both on epoch=N):
/// - A locally → epoch=N+1 (its own), fans out Commit_A.
/// - B locally → epoch=N+1 (its own), fans out Commit_B.
/// - The receiver applies the first Commit that arrives; the second fails with
///   an epoch mismatch (`apply_commit_for_group` returns Err).
/// - **State diverges per receiver**: some members are on A's
///   epoch=N+1, some on B's epoch=N+1 — they cannot
///   decrypt each other.
///
/// **Current position (S5, advisor-sanctioned)**: the natural MLS divergence is
/// accepted as an honest boundary. **Reconciliation** (the losing admin
/// detects the loss + rolls back + re-issues Add on the winner's epoch) is
/// multi-week work (OpenMLS has no epoch rollback API)
/// and requires the F8+ UX flow. **NOT in scope for F6.**
///
/// **What this function gives**: a deterministic ordering on (sign_pub_A,
/// sign_pub_B). A future caller (UI/coordination layer) can use
/// this to (a) pick the winner once without a race, (b) show the loser
/// in the UI 'conflict — your Add was cancelled, retry' (instead of a silent divergence).
///
/// Lex-compare of the sign_pub bytes: the smaller one wins. The canonical
/// collision resolution (à la Bitcoin tiebreak): simple, does not depend on
/// timestamps (which are manipulable), and is fully locally computable.
pub fn sign_pub_tiebreak(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.cmp(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_group_persists_and_registers_pending_invites() {
        let me = PrivateIdentity::generate();
        let bob_dest = [1u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let group_id = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        assert_eq!(reg.group_count(), 1);
        assert_eq!(reg.pending_count(), 1);
        let loaded = store.mls_group_load(&group_id).expect("load");
        assert!(loaded.is_some(), "group persisted to mls_groups");
    }

    // ---- GROUP-ROLES accessors ----

    /// Setup: the owner creates a group; `member_dest` is a dest the group
    /// has never seen, so its role is the default.
    #[allow(clippy::type_complexity)]
    fn roles_setup() -> (
        PrivateIdentity,
        GroupRegistry,
        min_store::Store,
        Vec<u8>,
        [u8; ADDRESS_LEN],
        [u8; ADDRESS_LEN],
    ) {
        let owner = PrivateIdentity::generate();
        let member_dest = [0x11u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&owner, &[], &mut store, 1_000)
            .expect("create_group");
        let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");
        (owner, reg, store, gid, owner_dest, member_dest)
    }

    #[test]
    fn role_of_owner_member_unknown() {
        // S4 accessor: owner-pin → Owner; a dest with no registry entry →
        // the default Member; unknown group → None. Promotion is covered by
        // `change_role` in `tests/group_roles_are_state.rs`.
        let (_o, reg, _store, gid, owner_dest, member_dest) = roles_setup();
        assert_eq!(reg.role_of(&gid, &owner_dest), Some(Role::Owner));
        assert_eq!(reg.role_of(&gid, &member_dest), Some(Role::Member));
        assert_eq!(
            reg.role_of(&gid, &[0xEEu8; ADDRESS_LEN]),
            Some(Role::Member)
        );
        assert_eq!(reg.role_of(b"nope", &owner_dest), None);
    }

    #[test]
    fn openness_of_known_closed_unknown_none() {
        // S7 accessor: a known group → the default openness (Closed on create);
        // an unknown group → None. Comparison via to_u8 (no dependency on
        // derive PartialEq on Openness).
        let (_o, reg, _store, gid, _owner_dest, _member_dest) = roles_setup();
        assert_eq!(
            reg.openness_of(&gid).map(|o| o.to_u8()),
            Some(Openness::Closed.to_u8()),
            "known group reports its openness",
        );
        assert_eq!(
            reg.openness_of(b"nope").map(|o| o.to_u8()),
            None,
            "unknown group ⇒ None",
        );
    }

    #[test]
    fn other_members_credentials_unknown_group_empty() {
        // S4 fan-out accessor: an unknown group ⇒ an empty vector (the caller is a no-op).
        let (_o, reg, _store, _gid, _owner_dest, _member_dest) = roles_setup();
        assert!(reg.other_members_credentials(b"nope").is_empty());
    }

    #[test]
    fn handle_kp_request_returns_keypackage() {
        let me = PrivateIdentity::generate();
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(&me, [0x1a; ADDRESS_LEN], 1_000)
            .expect("kp_req");
        assert!(!kp.is_empty(), "non-empty KP bytes");
    }

    #[test]
    fn kp_response_without_pending_returns_none() {
        // Forge protection: an attacker sends a kp_resp without an existing
        // pending invite — we do NOT call add_member.
        let bob_dest = [2u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let out = reg
            .handle_kp_response(bob_dest, b"opaque-kp-bytes", &mut store)
            .expect("handle kp_resp");
        assert!(out.is_none(), "silent drop without pending");
    }

    #[test]
    fn full_2node_create_kp_welcome_flow() {
        // Alice creates a group with Bob as initial_member; they exchange
        // kp_req/kp_resp; Bob runs join_from_welcome; both sides have a group
        // with the same group_id and can encrypt/decrypt application messages.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        // 1. Alice: create_group → group_id, a pending invite for bob.
        let gid = alice_reg
            .create_group(&alice, &[bob_source], &mut alice_store, 1_000)
            .expect("create_group");
        assert_eq!(alice_reg.pending_count(), 1);

        // 2. Bob: handle_kp_request → a fresh KP.
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");

        // 3. Alice: handle_kp_response → add_member + save + Welcome.
        let out = alice_reg
            .handle_kp_response(bob_source, &bob_kp, &mut alice_store)
            .expect("kp_resp")
            .expect("Some(HandleKpRespOut)");
        assert_eq!(out.group_id, gid, "the same group_id that Alice created");
        assert_eq!(alice_reg.pending_count(), 0, "pending consumed");
        assert!(!out.welcome_bytes.is_empty());

        // 4. Bob: handle_welcome → join + save → the same group_id.
        let welc = bob_reg
            .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
            .expect("handle_welcome");
        assert_eq!(welc.group_id, gid, "byte-equal group_id");

        // 5. Capability proof: Alice.encrypt → Bob.decrypt (direct Session
        // API, no LXMF wire — that is F5 scope).
        let alice_session = alice_reg.session_mut(&gid).expect("alice session");
        let ct = alice_session.encrypt(b"hello, bob").expect("encrypt");
        let bob_session = bob_reg.session_mut(&gid).expect("bob session");
        let pt = bob_session.decrypt(&ct).expect("decrypt");
        assert_eq!(pt, b"hello, bob");
    }

    // ===== GROUP-FS F6 S3 unit tests =====

    fn dummy_outstanding_kind() -> FanoutKind {
        FanoutKind::Welcome(b"opaque-welcome-bytes".as_slice().into())
    }

    #[test]
    fn record_outstanding_accumulates_per_group() {
        let mut reg = GroupRegistry::new();
        let g1 = vec![0xAA; 8];
        let g2 = vec![0xBB; 8];
        reg.record_outstanding(g1.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g1.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g2.clone(), vec![3; 32], dummy_outstanding_kind(), 1, 1_000);
        assert_eq!(reg.outstanding_count(), 3);
    }

    #[test]
    fn tick_outstanding_returns_retries_after_60s() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        // Up to 60s — no retry.
        let (retries, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS - 1);
        assert!(retries.is_empty(), "no retry up to 60s");
        assert!(expired.is_empty());
        // At 60s — retry.
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
        assert_eq!(retries.len(), 1, "exactly one retry");
        assert_eq!(retries[0].group_id, g);
        // last_sent_ms updated ⇒ the next retry only after another 60s.
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS + 1);
        assert!(retries.is_empty(), "no immediate repeat");
    }

    /// `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`: a retry carries the epoch of its
    /// invite — `node_loop` uses it to assemble the Welcome and Commit into one packet.
    #[test]
    fn tick_outstanding_carries_each_entry_target_epoch() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 2, 1_000);
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
        let mut epochs: Vec<(Vec<u8>, u64)> = retries
            .into_iter()
            .map(|r| (r.target_cred, r.target_epoch))
            .collect();
        epochs.sort();
        assert_eq!(epochs, vec![(vec![1; 32], 1), (vec![2; 32], 2)]);
    }

    #[test]
    fn tick_outstanding_expires_after_ttl() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        let (_, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_EXPIRE_MS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].group_id, g);
        assert_eq!(
            reg.outstanding_count(),
            0,
            "expired removed from the registry"
        );
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: the single add packet is assembled by
    /// group_id, so the classification must live next to the variant, not in
    /// `node_loop`, where only the group_id is at hand.
    #[test]
    fn only_an_invitation_rides_the_add_burst() {
        assert!(FanoutKind::Welcome(vec![1].into()).rides_the_add_burst());
        assert!(FanoutKind::Commit(vec![2].into()).rides_the_add_burst());
    }

    #[test]
    fn ack_outstanding_for_group_removes_at_or_below_epoch() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        // 2 outstanding on epoch=1, 1 on epoch=2.
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![3; 32], dummy_outstanding_kind(), 2, 1_000);
        let removed = reg.ack_outstanding_for_group(&g, 1);
        assert_eq!(removed, 2, "epoch=1 outstandings cleared");
        assert_eq!(reg.outstanding_count(), 1, "epoch=2 remained");
        let removed = reg.ack_outstanding_for_group(&g, 2);
        assert_eq!(removed, 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn ack_outstanding_for_unknown_group_returns_zero() {
        let mut reg = GroupRegistry::new();
        let removed = reg.ack_outstanding_for_group(b"unknown", 1);
        assert_eq!(removed, 0);
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK`: the bug `ack_outstanding_for_group`
    /// has — a message from ANY member clears retries for EVERY member of
    /// the group, even one who never received their own Commit (maintainer
    /// diagnosis 2026-09-14). `ack_outstanding_for_target` is the fix:
    /// acking cred A at epoch=1 must leave cred B's still-outstanding
    /// epoch=1 entry alone.
    #[test]
    fn ack_outstanding_for_target_clears_only_matching_cred() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        let cred_a = vec![1u8; 32];
        let cred_b = vec![2u8; 32];
        reg.record_outstanding(
            g.clone(),
            cred_a.clone(),
            dummy_outstanding_kind(),
            1,
            1_000,
        );
        reg.record_outstanding(
            g.clone(),
            cred_b.clone(),
            dummy_outstanding_kind(),
            1,
            1_000,
        );
        let removed = reg.ack_outstanding_for_target(&g, &cred_a, 1);
        assert_eq!(removed, 1, "only cred_a cleared");
        assert_eq!(reg.outstanding_count(), 1, "cred_b still queued");
        // cred_b's own ack clears the remaining entry.
        let removed = reg.ack_outstanding_for_target(&g, &cred_b, 1);
        assert_eq!(removed, 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn ack_outstanding_for_target_respects_epoch_and_unknown_group() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xBB; 8];
        let cred = vec![9u8; 32];
        reg.record_outstanding(g.clone(), cred.clone(), dummy_outstanding_kind(), 2, 1_000);
        // Observed epoch below target_epoch ⇒ not yet caught up, entry stays.
        assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 1), 0);
        assert_eq!(reg.outstanding_count(), 1);
        // Unknown group ⇒ 0, mirror `ack_outstanding_for_unknown_group_returns_zero`.
        assert_eq!(reg.ack_outstanding_for_target(b"unknown", &cred, 5), 0);
        // Matching cred at/after target_epoch ⇒ cleared.
        assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 2), 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn buffer_app_msg_caps_at_max() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        for i in 0..(BUFFER_PER_GROUP_MAX + 5) {
            reg.buffer_app_msg(
                g.clone(),
                vec![i as u8],
                [0u8; ADDRESS_LEN],
                1_000 + i as i64,
            );
        }
        assert_eq!(reg.buffered_count(), BUFFER_PER_GROUP_MAX, "the cap holds");
        assert_eq!(
            reg.nacks_waiting(),
            5,
            "TASK-220: each evicted one is named"
        );
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed.len(), BUFFER_PER_GROUP_MAX);
        // FIFO drop — the first 5 cts fell out, the tail remained.
        assert_eq!(flushed.first().unwrap().ciphertext, vec![5u8]);
        assert_eq!(
            flushed.last().unwrap().ciphertext,
            vec![(BUFFER_PER_GROUP_MAX + 4) as u8]
        );
    }

    #[test]
    fn flush_buffered_for_unknown_group_returns_empty() {
        let mut reg = GroupRegistry::new();
        let flushed = reg.flush_buffered_for_group(b"unknown");
        assert!(flushed.is_empty());
    }

    #[test]
    fn flush_clears_queue() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        reg.buffer_app_msg(g.clone(), b"ct-1".to_vec(), [1u8; ADDRESS_LEN], 1_000);
        reg.buffer_app_msg(g.clone(), b"ct-2".to_vec(), [2u8; ADDRESS_LEN], 1_001);
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed.len(), 2);
        assert_eq!(reg.buffered_count(), 0, "queue cleared after flush");
        // sender_hint is kept for diagnostics.
        assert_eq!(flushed[0].sender_hint, [1u8; ADDRESS_LEN]);
        assert_eq!(flushed[1].sender_hint, [2u8; ADDRESS_LEN]);
    }

    // ===== GROUP-FS F6 S4 unit tests =====

    #[test]
    fn welcome_dedup_first_hit_returns_false_second_returns_true() {
        let mut reg = GroupRegistry::new();
        let w = b"opaque-welcome-bytes-stub";
        assert!(
            !reg.is_welcome_duplicate(w, 1_000),
            "first time — not a dup"
        );
        assert!(reg.is_welcome_duplicate(w, 1_001), "second time — dup");
        assert_eq!(reg.welcome_dedup_count(), 1);
    }

    #[test]
    fn welcome_dedup_distinct_bytes_distinct_entries() {
        let mut reg = GroupRegistry::new();
        assert!(!reg.is_welcome_duplicate(b"welcome-A", 1_000));
        assert!(!reg.is_welcome_duplicate(b"welcome-B", 1_001));
        assert_eq!(reg.welcome_dedup_count(), 2);
        assert!(reg.is_welcome_duplicate(b"welcome-A", 1_002), "A → dup");
        assert!(reg.is_welcome_duplicate(b"welcome-B", 1_003), "B → dup");
    }

    #[test]
    fn welcome_dedup_expires_after_ttl() {
        let mut reg = GroupRegistry::new();
        assert!(!reg.is_welcome_duplicate(b"old", 1_000));
        assert!(
            reg.is_welcome_duplicate(b"old", 1_500),
            "within the window — dup"
        );
        // At TTL+ — NOT a dup (the entry is not gc'd, but the check still works).
        assert!(
            !reg.is_welcome_duplicate(b"old", 1_000 + WELCOME_DEDUP_TTL_MS),
            "after TTL — NOT a dup (the entry is refreshed to the new now_ms)"
        );
    }

    #[test]
    fn gc_expired_welcome_dedup_drops_stale() {
        let mut reg = GroupRegistry::new();
        reg.is_welcome_duplicate(b"old", 1_000);
        reg.is_welcome_duplicate(b"new", 1_000 + WELCOME_DEDUP_TTL_MS / 2);
        assert_eq!(reg.welcome_dedup_count(), 2);
        let dropped = reg.gc_expired_welcome_dedup(1_000 + WELCOME_DEDUP_TTL_MS);
        assert_eq!(
            dropped, 1,
            "old (TTL expired) dropped, new (in window) kept"
        );
        assert_eq!(reg.welcome_dedup_count(), 1);
    }

    #[test]
    fn sign_pub_tiebreak_lex_compare() {
        use std::cmp::Ordering;
        assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 4]), Ordering::Less);
        assert_eq!(sign_pub_tiebreak(&[1, 2, 4], &[1, 2, 3]), Ordering::Greater);
        assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 3]), Ordering::Equal);
        // Short vs long: short is Less when it's a prefix of long.
        assert_eq!(sign_pub_tiebreak(&[1, 2], &[1, 2, 3]), Ordering::Less);
    }

    #[test]
    fn am_member_of_true_only_for_known_group_id() {
        let me = PrivateIdentity::generate();
        let bob_dest = [4u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .unwrap();
        assert!(reg.am_member_of(&gid), "our group");
        assert!(!reg.am_member_of(b"unknown-group-id"), "foreign → false");
    }

    #[test]
    fn gc_expired_buffered_drops_stale() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        reg.buffer_app_msg(g.clone(), b"old".to_vec(), [1u8; ADDRESS_LEN], 1_000);
        reg.buffer_app_msg(
            g.clone(),
            b"new".to_vec(),
            [2u8; ADDRESS_LEN],
            1_000 + BUFFER_TTL_MS,
        );
        let dropped = reg.gc_expired_buffered(1_000 + BUFFER_TTL_MS);
        assert_eq!(dropped, 1, "old dropped (exactly TTL = expired)");
        assert_eq!(reg.buffered_count(), 1);
        let (nacks, refused) = reg.take_nacks();
        assert_eq!(refused, 0);
        let [(carrier, nack)] = &nacks[..] else {
            panic!("TASK-220: the expired one is named, {}", nacks.len())
        };
        assert_eq!(*carrier, [1u8; ADDRESS_LEN], "to its carrier");
        assert_eq!(nack.hashes, [min_lxmf::group_msg_hash(b"old")]);
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed[0].ciphertext, b"new");
    }

    #[test]
    fn gc_expired_frag_bufs_drops_stale() {
        let mut reg = GroupRegistry::new();
        let source = [9u8; ADDRESS_LEN];
        let old_blob = [1u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        let new_blob = [2u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        reg.record_fragment(
            source,
            &min_lxmf::GroupMetaFragRef {
                blob_id: old_blob,
                index: 0,
                total: 2,
                chunk: vec![1],
            },
            1_000,
        );
        reg.record_fragment(
            source,
            &min_lxmf::GroupMetaFragRef {
                blob_id: new_blob,
                index: 0,
                total: 2,
                chunk: vec![2],
            },
            1_000 + FRAG_BUF_TTL_MS,
        );
        let dropped = reg.gc_expired_frag_bufs(1_000 + FRAG_BUF_TTL_MS);
        assert_eq!(dropped, 1, "old dropped (exactly TTL = expired)");
        assert_eq!(reg.frag_bufs_count(), 1);
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: before the fix — 64/64 unfinished
    /// slicings rejected ANY new pair `(source_hash, blob_id)`, including the
    /// honest single-part one, FOREVER (the buffer is freed only by a full
    /// assembly). Execution proof: `record_fragment` for all 64 filling calls really
    /// returned `None` (incomplete, not rejection for another reason) — checked by
    /// `assert!` in a loop, not by the fact of the counter filling up.
    #[test]
    fn record_fragment_evicts_stale_bufs_on_overflow() {
        // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: all senders here are
        // unknown, so the scene's ceiling is their share of the pool, one
        // buffer per sender.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        for i in 0..MAX_STRANGER_FRAG_BUFS {
            let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
            blob_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let frag = min_lxmf::GroupMetaFragRef {
                blob_id,
                index: 0,
                total: 2,
                chunk: vec![0xAA],
            };
            let mut filler = [0u8; ADDRESS_LEN];
            filler[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let out = reg.record_fragment(filler, &frag, 1_000);
            assert!(
                out.is_none(),
                "buf #{i} incomplete — waiting for the second chunk"
            );
        }
        assert_eq!(reg.frag_bufs_count(), MAX_STRANGER_FRAG_BUFS);

        // Beyond the ceiling, before the TTL — an honest slicing is still rejected
        // (the old buffers are still alive).
        let mut too_soon_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        too_soon_blob_id[0] = 0xEE;
        let too_soon = min_lxmf::GroupMetaFragRef {
            blob_id: too_soon_blob_id,
            index: 0,
            total: 1,
            chunk: b"too-soon".to_vec(),
        };
        assert_eq!(
            reg.record_fragment(source, &too_soon, 1_000 + FRAG_BUF_TTL_MS - 1),
            None,
            "buffer still full, TTL not yet reached",
        );
        assert_eq!(reg.frag_refused_full(), 1, "the refusal is counted");

        // After the TTL: 64 stale buffers free the space; the honest
        // single-part slicing is assembled at once by this same call.
        let mut honest_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        honest_blob_id[0] = 0xFF;
        let honest = min_lxmf::GroupMetaFragRef {
            blob_id: honest_blob_id,
            index: 0,
            total: 1,
            chunk: b"honest-reassembly".to_vec(),
        };
        let out = reg.record_fragment(source, &honest, 1_000 + FRAG_BUF_TTL_MS);
        assert_eq!(
            out,
            Some(b"honest-reassembly".to_vec()),
            "GROUP-META-FRAG-BUFS-NEVER-EXPIRE: TTL freed the space",
        );
        // 64 expired ones are dropped by the gc inside record_fragment; the new buffer
        // was assembled and at once removed (one-shot) — the map is empty again.
        assert_eq!(reg.frag_bufs_count(), 0);
    }

    /// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: long slicings hit
    /// the sum of declared parts before the number of buffers — the memory
    /// of the assembler did not grow along with the index.
    #[test]
    fn record_fragment_refuses_past_the_declared_parts_budget() {
        // All senders here are strangers, one cut each, so the budget in
        // play is the strangers' share (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
        let max_total = min_lxmf::MAX_GROUP_META_FRAG_PARTS;
        let fit = MAX_STRANGER_FRAG_PARTS / usize::from(max_total);
        assert!(
            fit < MAX_STRANGER_FRAG_BUFS,
            "the scene must hit parts, not buffers"
        );
        let mut reg = GroupRegistry::new();
        let source = |i: usize| {
            let mut source = [0u8; ADDRESS_LEN];
            source[..8].copy_from_slice(&(i as u64).to_be_bytes());
            source
        };
        let cut = |i: usize, total: u16| {
            let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
            blob_id.copy_from_slice(&(i as u64).to_be_bytes());
            min_lxmf::GroupMetaFragRef {
                blob_id,
                index: 0,
                total,
                chunk: vec![0xAA],
            }
        };
        for i in 0..fit {
            assert!(reg
                .record_fragment(source(i), &cut(i, max_total), 1_000)
                .is_none());
        }
        // Execution proof: every long cut above was admitted, not refused.
        assert_eq!(reg.frag_bufs_count(), fit);

        reg.record_fragment(source(fit), &cut(fit, max_total), 1_000);
        assert_eq!(reg.frag_bufs_count(), fit, "one more long cut is refused");

        // Control: the refusal is the parts budget, not the buffer count — a
        // short cut still fits in what is left.
        let left = MAX_STRANGER_FRAG_PARTS - fit * usize::from(max_total);
        assert!(left >= 2);
        reg.record_fragment(source(fit + 1), &cut(fit + 1, 2), 1_000);
        assert_eq!(reg.frag_bufs_count(), fit + 1);

        // After the TTL the stale cuts make room again.
        reg.record_fragment(
            source(fit + 2),
            &cut(fit + 2, max_total),
            1_000 + FRAG_BUF_TTL_MS,
        );
        assert_eq!(reg.frag_bufs_count(), 1);
    }

    /// A cut longer than 255 parts reassembles, and its parity still repairs
    /// one lost data part — the path the `u8` index made unreachable.
    #[test]
    fn a_cut_past_255_parts_reassembles_with_one_part_lost() {
        let n_data: u16 = 400;
        let total = n_data + 1;
        let chunks: Vec<Vec<u8>> = (0..n_data)
            .map(|i| vec![(i % 251) as u8, (i / 251) as u8, 0x5A])
            .collect();
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let parity = parity_of(&refs, 3);
        let mut reg = GroupRegistry::new();
        let source = [3u8; ADDRESS_LEN];
        let lost = 300u16;
        for i in (0..n_data).filter(|i| *i != lost) {
            let out = reg.record_fragment(source, &frag(i, total, &chunks[usize::from(i)]), 1_000);
            assert!(out.is_none(), "part {i} alone does not complete the cut");
        }
        let out = reg.record_fragment(source, &frag(n_data, total, &parity), 1_000);
        assert_eq!(out, Some(chunks.concat()), "parity repaired part {lost}");
    }

    /// Helper for parity tests: one slicing fragment.
    fn frag(index: u16, total: u16, chunk: &[u8]) -> min_lxmf::GroupMetaFragRef {
        min_lxmf::GroupMetaFragRef {
            blob_id: [0x5Au8; min_lxmf::GROUP_META_FRAG_ID_LEN],
            index,
            total,
            chunk: chunk.to_vec(),
        }
    }

    /// XOR of the chunks padded with zeros to `width` — the same as the sender computes.
    fn parity_of(chunks: &[&[u8]], width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for c in chunks {
            for (o, b) in out.iter_mut().zip(c.iter()) {
                *o ^= *b;
            }
        }
        out
    }

    #[test]
    fn parity_recovers_a_lost_middle_chunk() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        // total = 3 data + 1 parity. The middle chunk is lost on the air.
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(reg.record_fragment(source, &frag(2, 4, c), 1_000), None);
        let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
        assert_eq!(
            out,
            Some(b"AAAABBBBCC".to_vec()),
            "parity must restore one erased part",
        );
        assert_eq!(reg.frag_bufs_count(), 0, "buffer one-shot");
    }

    #[test]
    fn parity_recovers_a_lost_last_chunk_by_trimming_zero_padding() {
        // The last chunk is shorter than the others, and the receiver knows its true length
        // only from the trailing zeros. A wrong guess does not spoil the
        // message: the assembled slicing is then verified by the signature.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(reg.record_fragment(source, &frag(1, 4, b), 1_000), None);
        let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
        assert_eq!(out, Some(b"AAAABBBBCC".to_vec()));
    }

    #[test]
    fn parity_is_never_concatenated_into_the_output() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
        // Both data parts are in place — no parity is needed and none is awaited: the slicing
        // of `total = 3` is assembled from TWO fragments, not three.
        assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
        let out = reg.record_fragment(source, &frag(1, 3, b), 1_000);
        assert_eq!(
            out,
            Some(b"AAAABB".to_vec()),
            "parity is redundancy, not data; it does not reach the output",
        );
        assert_eq!(reg.frag_bufs_count(), 0, "buffer closed without parity");
    }

    #[test]
    fn parity_repairs_as_soon_as_it_can_not_only_at_the_end() {
        // Arrival order is arbitrary: if one part is erased and the parity has already
        // arrived, repair must happen at once — there is nothing to wait for ('all total'), since
        // this part will never arrive.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
        let par = parity_of(&[a, b], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
        let out = reg.record_fragment(source, &frag(2, 3, &par), 1_000);
        assert_eq!(out, Some(b"AAAABB".to_vec()));
    }

    #[test]
    fn two_lost_data_chunks_stay_unreassembled() {
        // The parity repairs exactly one erased part. Two — that is already the work of
        // requesting the missing ones, and silently returning garbage here is not allowed.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(
            reg.record_fragment(source, &frag(3, 4, &par), 1_000),
            None,
            "parity does not cover two erased parts",
        );
        assert_eq!(
            reg.frag_bufs_count(),
            1,
            "buffer alive, waiting for the rest"
        );
    }

    #[test]
    fn a_total_of_two_is_read_as_two_data_chunks() {
        // The sender sends parity only with two or more parts, so it NEVER produces
        // `total == 2`: one part gives total = 1, two give total = 3. So total == 2 can
        // only come from a sender without parity, and it must be read the old way — otherwise
        // half of someone else's message would silently go into 'redundancy'.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        assert_eq!(
            reg.record_fragment(source, &frag(0, 2, b"AAAA"), 1_000),
            None
        );
        let out = reg.record_fragment(source, &frag(1, 2, b"BB"), 1_000);
        assert_eq!(out, Some(b"AAAABB".to_vec()));
    }

    #[test]
    fn a_single_chunk_message_carries_no_parity() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let out = reg.record_fragment(source, &frag(0, 1, b"whole"), 1_000);
        assert_eq!(out, Some(b"whole".to_vec()));
    }

    #[test]
    fn gc_expired_pending_returns_expired_entries() {
        let me = PrivateIdentity::generate();
        let bob_dest = [3u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        // Before the TTL expires — the pending entry is present.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
        assert!(expired.is_empty());
        assert_eq!(reg.pending_count(), 1);
        // After the TTL expires — the pending entry is removed and returned.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, bob_dest);
        assert_eq!(expired[0].1, gid);
        assert_eq!(reg.pending_count(), 0);
    }

    // ===== GROUP-FS F8 S1 unit tests =====

    #[test]
    fn encode_decode_entry_blob_roundtrip_with_map() {
        let mut map = HashMap::new();
        map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
        map.insert([2u8; ADDRESS_LEN], vec![0xBB; 32]);
        let session_stub = b"opaque-session-snapshot-bytes";
        let blob = encode_entry_blob(
            session_stub,
            &map,
            &BlockTable::new(),
            None,
            Openness::Closed,
            None,
        );
        let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&[1u8; ADDRESS_LEN]), Some(&vec![0xAA; 32]));
        assert_eq!(m.get(&[2u8; ADDRESS_LEN]), Some(&vec![0xBB; 32]));
        assert!(b.is_empty(), "no F10 blocked entries");
        assert!(o.is_none(), "owner_dest_hash=None when not supplied");
    }

    #[test]
    fn encode_decode_entry_blob_roundtrip_empty_map() {
        let session_stub = b"empty-map-snapshot";
        let blob = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            None,
            Openness::Closed,
            None,
        );
        let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert!(m.is_empty());
        assert!(b.is_empty());
        assert!(o.is_none());
    }

    #[test]
    fn decode_entry_blob_falls_back_to_legacy_raw_snapshot() {
        // Legacy F4–F6 format: raw bytes without a header. The decoder must
        // return the raw bytes as session_blob, map=empty (carry-friendly, without a
        // forced migration of dev states).
        let legacy = b"legacy-raw-session-without-magic";
        let (sb, m, b, o, _op, _) = decode_entry_blob(legacy).expect("legacy fallback");
        assert_eq!(sb, legacy);
        assert!(m.is_empty());
        assert!(b.is_empty());
        assert!(o.is_none(), "legacy raw blob ⇒ owner=None");
    }

    #[test]
    fn decode_entry_blob_rejects_truncated_v1() {
        // Magic is present, but the payload is truncated → Err.
        let mut bad = ENTRY_BLOB_MAGIC_V1.to_vec();
        bad.extend_from_slice(&[0u8; 2]); // n: only 2 bytes instead of 4
        let res = decode_entry_blob(&bad);
        assert!(res.is_err(), "truncated v1 → Err");
    }

    // ===== F10 S1 entry_blob v2 + block/unblock unit tests =====

    #[test]
    fn f10_encode_decode_entry_blob_v2_roundtrip_with_blocked() {
        let mut map = HashMap::new();
        map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
        // S6c: blocked = BlockTable (LWW); here both are blocked with ts.
        let mut blocked = BlockTable::new();
        blocked.insert([9u8; ADDRESS_LEN], (true, 5.0));
        blocked.insert([3u8; ADDRESS_LEN], (true, 7.0));
        let session_stub = b"v4-snapshot";
        let blob = encode_entry_blob(session_stub, &map, &blocked, None, Openness::Closed, None);
        assert!(
            blob.starts_with(ENTRY_BLOB_MAGIC_V9),
            "encode writes the V9 magic (TASK-3)"
        );
        let (sb, m, b, _o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 1);
        assert_eq!(b.len(), 2);
        assert_eq!(
            b.get(&[3u8; ADDRESS_LEN]),
            Some(&(true, 7.0)),
            "blocked+ts round-trip"
        );
        assert_eq!(b.get(&[9u8; ADDRESS_LEN]), Some(&(true, 5.0)));
    }

    #[test]
    fn f10_decode_v1_blob_has_empty_blocked() {
        // Forward compat: a V1 blob without the F10 section is read as blocked=empty.
        let mut map = HashMap::new();
        map.insert([5u8; ADDRESS_LEN], vec![0xCC; 16]);
        // Build a v1 blob by hand (encode writes V2, to emulate legacy).
        let mut v1 = ENTRY_BLOB_MAGIC_V1.to_vec();
        v1.extend_from_slice(&1u32.to_be_bytes()); // n_map=1
        v1.extend_from_slice(&[5u8; ADDRESS_LEN]);
        v1.extend_from_slice(&16u32.to_be_bytes());
        v1.extend_from_slice(&[0xCC; 16]);
        let session_stub = b"v1-snapshot-bytes";
        v1.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v1.extend_from_slice(session_stub);
        let (sb, m, b, o, _op, _) = decode_entry_blob(&v1).expect("decode v1");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 1);
        assert!(b.is_empty(), "v1 blocked = empty by definition");
        assert!(o.is_none(), "v1 ⇒ owner=None (legacy)");
        let _ = map;
    }

    // ===== SEC-1 P1 entry_blob V3 + owner_dest_hash unit tests =====

    #[test]
    fn sec1_encode_decode_entry_blob_v3_roundtrip_with_owner() {
        let session_stub = b"v4-with-owner";
        let owner = Some([0x7Fu8; ADDRESS_LEN]);
        let blob = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            owner,
            Openness::Closed,
            None,
        );
        assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
        let (sb, _m, _b, o, _op, _) = decode_entry_blob(&blob).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(o, owner, "owner_dest_hash round-trip");
    }

    #[test]
    fn sec1_decode_v2_blob_has_owner_none() {
        // V2 blob (pre-SEC-1) — the decoder returns owner=None for fail-closed.
        let mut v2 = ENTRY_BLOB_MAGIC_V2.to_vec();
        v2.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        v2.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        let session_stub = b"v2-snapshot";
        v2.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v2.extend_from_slice(session_stub);
        let (sb, _m, _b, o, _op, _) = decode_entry_blob(&v2).expect("decode v2");
        assert_eq!(sb, session_stub);
        assert!(o.is_none(), "V2 ⇒ owner=None (legacy fail-closed)");
    }

    // ===== GROUP-ROLES entry_blob: openness (V8) and legacy role sections =====

    #[test]
    fn entry_blob_v8_round_trips_owner_and_openness() {
        let mut map = HashMap::new();
        map.insert([0x20; ADDRESS_LEN], vec![0xAB; 8]);
        let session_stub = b"v8-snapshot";
        let blob = encode_entry_blob(
            session_stub,
            &map,
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Open,
            None,
        );
        assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
        let (sb, m, _b, o, op, _) = decode_entry_blob(&blob).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(m, map);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(op, Openness::Open, "openness round-trip");
    }

    /// The sole voucher round-trips through V9, a V8 blob decodes
    /// without one, and no strict prefix of a V9 blob decodes.
    #[test]
    fn entry_blob_v9_carries_the_sole_voucher() {
        let session_stub = b"v9-snapshot";
        let voucher = [0x44u8; 32];
        let v9 = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Closed,
            Some(&voucher),
        );
        let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v9).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(
            sole.as_deref(),
            Some(voucher.as_slice()),
            "voucher round-trip"
        );

        let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V9.len()..v9.len())
            .filter(|len| decode_entry_blob(&v9[..*len]).is_ok())
            .collect();
        assert!(
            decoded_truncations.is_empty(),
            "v9 blob prefixes of these lengths decoded: {decoded_truncations:?}",
        );

        // A V8 blob is the V9 layout with no voucher byte.
        let none = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Closed,
            None,
        );
        let tail = 4 + session_stub.len();
        let mut v8 = ENTRY_BLOB_MAGIC_V8.to_vec();
        v8.extend_from_slice(&none[ENTRY_BLOB_MAGIC_V9.len()..none.len() - tail - 1]);
        v8.extend_from_slice(&none[none.len() - tail..]);
        let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v8).expect("decode v8");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert!(sole.is_none(), "V8 carries no voucher");
    }

    /// A V7 blob decodes with its role table and certificate state
    /// stepped over, and no strict prefix of it decodes.
    #[test]
    fn entry_blob_v7_decodes_past_the_role_and_certificate_state() {
        let session_stub = b"v7-certs-snapshot";
        let v8 = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Open,
            None,
        );
        // The encoder writes V9: drop its empty voucher byte to get the V8
        // prefix V7 shares.
        let tail = 4 + session_stub.len();
        let mut v7 = ENTRY_BLOB_MAGIC_V7.to_vec();
        v7.extend_from_slice(&v8[ENTRY_BLOB_MAGIC_V9.len()..v8.len() - tail - 1]);
        v7.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
        v7.extend_from_slice(&[0x21; ADDRESS_LEN]);
        v7.push(Role::Admin.to_u8());
        v7.extend_from_slice(&1_700_000_000.5f64.to_bits().to_le_bytes());
        v7.push(1); // own certificate present
        v7.extend_from_slice(&[0x5A; V7_ROLE_CERT_LEN]);
        v7.extend_from_slice(&2u32.to_be_bytes()); // n_pending=2
        v7.extend_from_slice(&[0x31; ADDRESS_LEN]);
        v7.extend_from_slice(&[0x32; ADDRESS_LEN]);
        v7.extend_from_slice(&v8[v8.len() - tail..]);

        let (sb, _m, _b, o, op, _) = decode_entry_blob(&v7).expect("decode v7");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(op, Openness::Open);

        let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V7.len()..v7.len())
            .filter(|len| decode_entry_blob(&v7[..*len]).is_ok())
            .collect();
        assert!(
            decoded_truncations.is_empty(),
            "v7 blob prefixes of these lengths decoded: {decoded_truncations:?}",
        );
    }

    #[test]
    fn roles_s1_v3_blob_decodes_as_closed() {
        // A hand-built V3 blob: owner=X, map={A,B}. It decodes with
        // openness=Closed; roles are no longer synthesized.
        let owner = [0x7A; ADDRESS_LEN];
        let a = [0x01; ADDRESS_LEN];
        let b = [0x02; ADDRESS_LEN];
        let mut v3 = ENTRY_BLOB_MAGIC_V3.to_vec();
        v3.extend_from_slice(&2u32.to_be_bytes()); // n_map=2
        for dh in [a, b] {
            v3.extend_from_slice(&dh);
            v3.extend_from_slice(&4u32.to_be_bytes());
            v3.extend_from_slice(&[0xCC; 4]);
        }
        v3.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        v3.push(1u8); // owner_present=1
        v3.extend_from_slice(&owner);
        let session_stub = b"v3-migrate-snapshot";
        v3.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v3.extend_from_slice(session_stub);

        let (sb, m, _b, o, op, _) = decode_entry_blob(&v3).expect("decode v3");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 2);
        assert_eq!(o, Some(owner));
        assert_eq!(op, Openness::Closed, "migration ⇒ Closed by default");
    }

    #[test]
    fn roles_s1_v4_role_section_is_stepped_over() {
        // A V4 role section, reserved role byte included, is read past and
        // discarded: the blob still decodes to its session.
        let mut v4 = ENTRY_BLOB_MAGIC_V4.to_vec();
        v4.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        v4.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        v4.push(0u8); // owner_present=0
        v4.push(Openness::Closed.to_u8()); // openness
        v4.extend_from_slice(&2u32.to_be_bytes()); // n_roles=2
        v4.extend_from_slice(&[0x55; ADDRESS_LEN]);
        v4.push(3u8); // reserved/unknown → skip
        v4.extend_from_slice(&[0x66; ADDRESS_LEN]);
        v4.push(Role::Admin.to_u8()); // known → kept
        let session_stub = b"fwd-compat";
        v4.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v4.extend_from_slice(session_stub);

        let (sb, _m, _b, _o, _op, _) = decode_entry_blob(&v4).expect("decode v4 fwd");
        assert_eq!(sb, session_stub);
    }

    #[test]
    fn roles_s1_v4_rejects_truncated_role_entry() {
        // n_roles=1, but the record is truncated (no role byte) → Err.
        let mut bad = ENTRY_BLOB_MAGIC_V4.to_vec();
        bad.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        bad.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        bad.push(0u8); // owner_present=0
        bad.push(0u8); // openness=Closed
        bad.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
        bad.extend_from_slice(&[0x55; 16]); // dest_hash, but the role byte is missing
        assert!(
            decode_entry_blob(&bad).is_err(),
            "truncated role entry → Err"
        );
    }

    #[test]
    fn f10_block_unblock_persists_through_save_cas() {
        // E2E (S6c): owner block(X) → reload row → blob V6 carries (X→true).
        // unblock(X, ts>) → reload → (X→false) tombstone (NOT empty). Via the blob.
        let alice = PrivateIdentity::generate();
        let target = [42u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&alice, &[], &mut store, 1_000)
            .expect("create_group");
        let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");

        assert!(!reg.is_blocked(&gid, &target));
        let added = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store,
            )
            .expect("block ok");
        assert_eq!(added, Some(true), "first block ⇒ Some(true)");
        assert!(reg.is_blocked(&gid, &target));

        // Idempotent repeat of the same state at a newer ts ⇒ ts bump without an event (None).
        let added2 = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_001.0,
                &mut store,
            )
            .expect("block ok 2");
        assert_eq!(
            added2, None,
            "repeated block (same state) ⇒ None (no event)"
        );
        assert!(reg.is_blocked(&gid, &target), "still blocked");

        // Reload via decode_entry_blob — we check the persist (blob V6 byte-level).
        let row = store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row exists");
        let (_, _, blocked, _, _, _) = decode_entry_blob(&row.blob).expect("decode row");
        assert_eq!(
            blocked.get(&target).map(|(b, _)| *b),
            Some(true),
            "blocked=true persisted in blob V6"
        );

        // Unblock (newer ts ⇒ dominates).
        let removed = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                2_000.0,
                &mut store,
            )
            .expect("unblock ok");
        assert_eq!(removed, Some(false), "unblock state change ⇒ Some(false)");
        assert!(!reg.is_blocked(&gid, &target));

        let row2 = store.mls_group_load(&gid).unwrap().unwrap();
        let (_, _, blocked2, _, _, _) = decode_entry_blob(&row2.blob).expect("decode row2");
        assert_eq!(
            blocked2.get(&target).map(|(b, _)| *b),
            Some(false),
            "unblock = (false, ts) tombstone, NOT a deletion (needed for LWW)"
        );
    }

    #[test]
    fn f10_block_unknown_group_errors() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let res = reg.apply_member_block(
            b"never-exists",
            &[0u8; ADDRESS_LEN],
            &[0u8; ADDRESS_LEN],
            &[1u8; ADDRESS_LEN],
            true,
            1.0,
            &mut store,
        );
        assert!(matches!(res, Err(MemberBlockReject::UnknownGroup)));
    }

    // ---- GROUP-ROLES S6c: apply_member_block authz + LWW convergence ----

    #[test]
    fn member_block_forge_by_member_fail_closed() {
        // A non-owner/non-admin (default Member) is NOT allowed to block (can(Kick) false).
        let (_o, mut reg, mut store, gid, _owner_dest, _member_dest) = roles_setup();
        let forger = [0x99u8; ADDRESS_LEN]; // not in role_table ⇒ Member
        let victim = [0x55u8; ADDRESS_LEN];
        let res =
            reg.apply_member_block(&gid, &forger, &forger, &victim, true, 1_000.0, &mut store);
        assert!(matches!(res, Err(MemberBlockReject::NotAuthorized)));
        assert!(!reg.is_blocked(&gid, &victim), "forgery not applied");
    }

    #[test]
    fn member_block_replay_and_stale_dropped() {
        // S6c LWW: block@1000 applies; replay@1000 (≤ stored) → None without a
        // change; unblock@999 (stale, < stored) → None, stays blocked.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x77u8; ADDRESS_LEN];
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store
            )
            .unwrap(),
            Some(true)
        );
        // Replay of the same block@1000: equal ts, same state ⇒ does not dominate
        // (the tiebreak requires block && !stored_blocked — here stored is already true).
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store
            )
            .unwrap(),
            None,
            "replay block@equal-ts ⇒ None"
        );
        // Stale unblock@999 (< stored 1000) ⇒ dropped, stays blocked.
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                999.0,
                &mut store
            )
            .unwrap(),
            None,
            "stale unblock ⇒ None"
        );
        assert!(
            reg.is_blocked(&gid, &target),
            "stale unblock did not unblock"
        );
    }

    #[test]
    fn own_unblock_in_the_same_millisecond_as_the_block_takes_effect() {
        // `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the local admin blocks and then
        // unblocks within one clock millisecond. On an equal ts the tiebreak
        // keeps the block, so the unblock must be stamped past the stored ts.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x72u8; ADDRESS_LEN];
        let now = 1_000.0;
        let block_ts = reg.own_member_block_ts(&gid, &target, now);
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            block_ts,
            &mut store,
        )
        .unwrap();
        let unblock_ts = reg.own_member_block_ts(&gid, &target, now);
        assert!(unblock_ts > block_ts, "the next own action must dominate");
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                unblock_ts,
                &mut store
            )
            .unwrap(),
            Some(false),
            "the own unblock in the same millisecond must apply"
        );
        assert!(!reg.is_blocked(&gid, &target));
    }

    #[test]
    fn member_block_converges_regardless_of_arrival_order() {
        // Two nodes apply block@1000 and unblock@2000 in a DIFFERENT order —
        // the final state is identical (LWW: unblock@2000 dominates).
        let target = [0x33u8; ADDRESS_LEN];
        let mk = || {
            let (_o, reg, store, gid, owner_dest, _m) = roles_setup();
            (reg, store, gid, owner_dest)
        };
        // Node A: block then unblock.
        let (mut ra, mut sa, ga, oda) = mk();
        ra.apply_member_block(&ga, &oda, &oda, &target, true, 1_000.0, &mut sa)
            .unwrap();
        ra.apply_member_block(&ga, &oda, &oda, &target, false, 2_000.0, &mut sa)
            .unwrap();
        // Node B: unblock then block (reverse arrival order).
        let (mut rb, mut sb, gb, odb) = mk();
        rb.apply_member_block(&gb, &odb, &odb, &target, false, 2_000.0, &mut sb)
            .unwrap();
        rb.apply_member_block(&gb, &odb, &odb, &target, true, 1_000.0, &mut sb)
            .unwrap();
        // Convergence: both unblocked (unblock@2000 won).
        assert!(!ra.is_blocked(&ga, &target));
        assert!(!rb.is_blocked(&gb, &target));
    }

    #[test]
    fn member_block_equal_ts_block_wins_tiebreak() {
        // Fail-secure tiebreak: at equal ts, block (true) overrides unblock.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x44u8; ADDRESS_LEN];
        // First unblock@1500 (dominates the baseline 0.0 ⇒ tombstone false).
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            false,
            1_500.0,
            &mut store,
        )
        .unwrap();
        assert!(!reg.is_blocked(&gid, &target));
        // block@1500 (equal ts) ⇒ block overrides (true && !stored_false).
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_500.0,
                &mut store
            )
            .unwrap(),
            Some(true),
            "equal-ts block wins"
        );
        assert!(reg.is_blocked(&gid, &target));
    }

    #[test]
    fn f10_is_blocked_unknown_group_false() {
        let reg = GroupRegistry::new();
        assert!(!reg.is_blocked(b"missing", &[0u8; ADDRESS_LEN]));
    }

    #[test]
    fn remove_member_unknown_dest_hash_errors() {
        // The owner creates a group with a pending invite for bob, but handle_kp_response
        // has not been called yet ⇒ dest_hash_map is empty ⇒ remove_member(bob) =
        // Err(NotInMap). This is the owner-only restriction: the map is filled
        // only when the KP exchange has actually happened.
        let me = PrivateIdentity::generate();
        let bob_dest = [7u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        let res = reg.remove_member(&me, &gid, bob_dest, &mut store);
        assert!(res.is_err(), "not yet an added member (only pending) → Err");
    }

    #[test]
    fn remove_member_unknown_group_errors() {
        let me = PrivateIdentity::generate();
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let res = reg.remove_member(&me, b"never-exists", [0u8; ADDRESS_LEN], &mut store);
        assert!(res.is_err(), "unknown group_id → Err");
    }

    /// Another writer moves the stored row on, so the next CAS save is
    /// refused with an error that is not `Locked`.
    fn move_row_behind_the_entry(store: &mut min_store::Store, gid: &[u8]) {
        let row = store.mls_group_load(gid).unwrap().expect("the group row");
        store
            .mls_group_save_cas(
                gid,
                &row.credential_pk,
                &row.blob,
                row.epoch,
                row.previous_membership,
                row.version,
            )
            .unwrap();
    }

    /// TASK-276 acceptance #2: a save refused after the Add leaves the epoch
    /// where it was and the invite still owed. Before, RAM moved to the next
    /// epoch with a Commit and Welcome nobody was sent.
    #[test]
    fn a_failed_save_undoes_the_add() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        let epoch = alice_reg.session(&gid).unwrap().current_epoch();
        move_row_behind_the_entry(&mut alice_store, &gid);

        let res = alice_reg.handle_kp_response(bob_dest, &bob_kp, &mut alice_store);
        assert!(matches!(res, Err(GroupRegistryError::Store(_))), "{res:?}");
        assert_eq!(alice_reg.session(&gid).unwrap().current_epoch(), epoch);
        assert_eq!(alice_reg.pending_count(), 1, "the invite is still owed");
    }

    /// TASK-276: the same for a Remove.
    #[test]
    fn a_failed_save_undoes_the_remove() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("kp_resp ok")
            .expect("some out");
        let epoch = alice_reg.session(&gid).unwrap().current_epoch();
        move_row_behind_the_entry(&mut alice_store, &gid);

        let res = alice_reg.remove_member(&alice, &gid, bob_dest, &mut alice_store);
        assert!(matches!(res, Err(GroupRegistryError::Store(_))), "{res:?}");
        assert_eq!(alice_reg.session(&gid).unwrap().current_epoch(), epoch);
        assert_eq!(
            alice_reg
                .session(&gid)
                .unwrap()
                .other_members_credentials()
                .len(),
            1,
            "Bob is still a member"
        );
    }

    #[test]
    fn remove_member_after_add_succeeds_and_advances_epoch() {
        // Alice creates + add(Bob) via the kp exchange → map[bob_dest] = cred.
        // remove_member(bob_dest) → Ok, the epoch advances, fanout_targets
        // no longer contains Bob (1:1 → empty after remove).
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");

        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("kp_resp ok")
            .expect("some out");
        let epoch_after_add = kp_out.new_epoch;
        assert_eq!(epoch_after_add, 1, "F4 initial join → epoch 1");

        // Alice has Bob in map.
        let out = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");
        assert_eq!(out.new_epoch, 2, "epoch advanced (Remove merges)");
        assert!(
            out.fanout_targets.is_empty(),
            "1:1 after remove → 0 fanout-targets"
        );
        assert_eq!(out.removed_dest_hash, bob_dest);

        // Repeated remove → Err (the map no longer contains bob_dest).
        let again = alice_reg.remove_member(&alice, &gid, bob_dest, &mut alice_store);
        assert!(again.is_err(), "repeated remove is idempotently Err");
    }

    #[test]
    fn remove_member_forward_secrecy_old_session_cannot_decrypt_new() {
        // Alice creates + add(Bob) → epoch 1. Alice removes Bob → Alice
        // epoch 2; Bob's session **stays on epoch 1** (he did not receive the
        // commit in this unit test — there is no wire stub). Alice encrypts a new
        // message on epoch 2 → Bob.decrypt must FAIL. This is forward
        // secrecy: a member removed from the group does not decrypt
        // subsequent traffic.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let _ = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        // Alice removes Bob.
        let _ = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");

        // Alice encrypts a new message on epoch=2.
        let ct = alice_reg
            .session_mut(&gid)
            .unwrap()
            .encrypt(b"post-remove-secret")
            .expect("alice encrypt epoch 2");

        // Bob (still on epoch=1) decrypt FAILs.
        let res = bob_reg.session_mut(&gid).unwrap().decrypt(&ct);
        assert!(
            res.is_err(),
            "forward secrecy: Bob (old epoch) does NOT decrypt Alice's message (new epoch)"
        );
    }

    #[test]
    fn remove_member_backward_remaining_rejects_old_epoch_from_removed() {
        // The same setup. Bob (on epoch=1) sends an application msg → Alice
        // (on epoch=2) rejects. This is the backward direction: even if the attacker kept an
        // old session, his attempts to write to the group after the remove are
        // discarded by the current-epoch members.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let _ = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let _ = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");

        // Bob (stale epoch=1) encrypt.
        let ct_stale = bob_reg
            .session_mut(&gid)
            .unwrap()
            .encrypt(b"stale-epoch-attack")
            .expect("bob encrypt on stale epoch");

        // Alice reject (epoch mismatch + removed leaf).
        let res = alice_reg.session_mut(&gid).unwrap().decrypt(&ct_stale);
        assert!(
            res.is_err(),
            "backward: Alice rejects an app message from removed Bob on the old epoch"
        );
    }

    #[test]
    fn leave_group_drops_state_and_returns_targets() {
        // Alice creates + add(Bob) → epoch 1. Alice leave_group → returns
        // fanout_targets with Bob's credential; the local state is dropped; the row is deleted.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();

        // Save Bob's credential for comparison.
        let bob_cred = alice_reg
            .session_mut(&gid)
            .unwrap()
            .other_members_credentials()
            .first()
            .cloned()
            .expect("bob in group");

        // Leave.
        let out = alice_reg
            .leave_group(&gid, &mut alice_store)
            .expect("leave ok");
        assert_eq!(out.fanout_targets.len(), 1);
        assert_eq!(out.fanout_targets[0], bob_cred);

        // The local state is gone.
        assert!(!alice_reg.am_member_of(&gid), "local entry dropped");
        assert!(alice_reg.session_mut(&gid).is_none());

        // F9 tombstone: the row is kept, the blob is empty, previous_membership=true.
        let row = alice_store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row remained a tombstone");
        assert!(row.blob.is_empty(), "blob zeroized after leave");
        assert!(row.previous_membership, "previous_membership=true sticky");

        // Repeated leave → Err (the in-memory entry is already dropped).
        let again = alice_reg.leave_group(&gid, &mut alice_store);
        assert!(
            again.is_err(),
            "repeated leave is Err (entry already dropped)"
        );
    }

    #[test]
    fn leave_group_unknown_returns_err() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let res = reg.leave_group(b"never-exists", &mut store);
        assert!(res.is_err());
    }

    #[test]
    fn entry_blob_persists_dest_hash_map_in_store() {
        // Proof that F8 persistence lives: after handle_kp_response the
        // map is updated; the raw blob in mls_groups contains ENTRY_MAGIC_V1
        // + dest_hash → cred, which decode returns correctly.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_reg = GroupRegistry::new();
        let mut alice_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("kp_resp")
            .expect("some");

        let row = alice_store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row exists");
        // Encode writes the V9 magic (V8 plus the sole voucher).
        assert!(
            row.blob.starts_with(ENTRY_BLOB_MAGIC_V9),
            "the blob starts with ENTRY_BLOB_MAGIC_V9"
        );
        let (_, map, _, _, _, _) = decode_entry_blob(&row.blob).expect("decode");
        assert_eq!(map.len(), 1, "alice persisted exactly 1 entry (bob)");
        assert!(map.contains_key(&bob_dest), "bob_dest → credential");
        // Roles come from the group state: bob is a Member, alice the Owner.
        let alice_dest = my_lxmf_dest_hash_for_owner(&alice);
        assert_eq!(alice_reg.role_of(&gid, &bob_dest), Some(Role::Member));
        assert_eq!(alice_reg.role_of(&gid, &alice_dest), Some(Role::Owner));
    }

    // ===== F9 S1 unit tests =====

    #[test]
    fn f9_leave_creates_tombstone_blob_empty_prev_true() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();

        let row_before = alice_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("row exists pre-leave");
        assert!(
            !row_before.blob.is_empty(),
            "blob non-empty while in the group"
        );
        assert!(!row_before.previous_membership, "prev=false before leave");

        alice_reg.leave_group(&gid, &mut alice_store).unwrap();

        let row_after = alice_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("tombstone remained");
        assert!(row_after.blob.is_empty(), "blob=&[] tombstone");
        assert!(row_after.previous_membership, "prev=true sticky");
        assert!(
            row_after.version > row_before.version,
            "version incremented atomically via save_cas"
        );
    }

    #[test]
    fn f9_welcome_fresh_join_sets_prev_false() {
        // Control: the first Welcome (no prior row) → prev=false, expected=0.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let bob_row = bob_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("bob row exists");
        assert!(
            !bob_row.previous_membership,
            "fresh join: prev=false (never was in the group)"
        );
    }

    #[test]
    fn f9_welcome_after_leave_preserves_prev_true() {
        // Sticky semantics: Bob joins → leaves (tombstone prev=true).
        // Alice (per the F9 plan — reacts to min:mls_left via node_loop by
        // calling remove_member; here we simulate this with a direct remove_member,
        // since this is a GroupRegistry unit test, not node_loop) → re-invites Bob
        // (a new KP) → Bob handle_welcome → row.prev stays true.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        // Round 1: create + invite + welcome.
        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        // Bob leaves → tombstone prev=true.
        bob_reg.leave_group(&gid, &mut bob_store).unwrap();
        let row_post_leave = bob_store.mls_group_load(&gid).unwrap().expect("tombstone");
        assert!(row_post_leave.previous_membership);
        let leave_version = row_post_leave.version;

        // Alice reacts to min:mls_left = remove Bob from her side
        // (frees Bob's leaf slot; openmls would otherwise reject a duplicate
        // signature key on the repeated add_member).
        alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .unwrap();

        // Round 2: Alice re-invites Bob.
        alice_reg
            .register_pending_invite(&alice, &gid, bob_dest, 2_000)
            .unwrap();
        let bob_kp2 = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out2 = alice_reg
            .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let row_post_rejoin = bob_store.mls_group_load(&gid).unwrap().expect("rejoin row");
        assert!(
            row_post_rejoin.previous_membership,
            "rejoin sticky: prev=true PRESERVED"
        );
        assert!(
            !row_post_rejoin.blob.is_empty(),
            "blob non-empty after rejoin"
        );
        assert!(
            row_post_rejoin.version > leave_version,
            "version advanced after rejoin (CAS expected=leave_version)"
        );
    }

    #[test]
    fn f9_welcome_after_leave_group_id_preserved() {
        // F9 group_id preservation: the rejoin uses the same group_id as
        // the first join — the old local history (a different mechanism) will
        // link. Here — a point assert of byte-equal gid pre/post.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let out1 = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        bob_reg.leave_group(&gid, &mut bob_store).unwrap();
        alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .unwrap();

        alice_reg
            .register_pending_invite(&alice, &gid, bob_dest, 2_000)
            .unwrap();
        let bob_kp2 = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out2 = alice_reg
            .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
            .unwrap()
            .unwrap();
        let out2 = bob_reg
            .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
            .unwrap();

        assert_eq!(
            out1.group_id, gid,
            "first join group_id == the one being created"
        );
        assert_eq!(out2.group_id, gid, "rejoin group_id == the original one");
    }

    // ===== GROUP-FS F10 S4: QR-invite token =====

    #[test]
    fn f10_generate_invite_token_then_consume_returns_gid() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
        assert_eq!(alice_reg.pending_qr_token_count(), 1);
        // One-shot consume → returns group_id.
        let got = alice_reg
            .consume_invite_token(&token, 2_000)
            .expect("consume");
        assert_eq!(got, gid);
        // A second consume of the same token → None (consumed).
        assert!(alice_reg.consume_invite_token(&token, 2_000).is_none());
        assert_eq!(alice_reg.pending_qr_token_count(), 0);
    }

    // ===== GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: commit gate =====

    /// The owner binding lives in the GroupContext extensions, so a commit
    /// that touches them is refused whoever signs it: no role may rename the
    /// owner. A synthetic summary with no Add and no Remove isolates the rule
    /// from the Invite and Kick checks.
    #[test]
    fn commit_touching_group_context_extensions_is_unauthorized_for_every_role() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let commit = |touches_gce: bool| min_ratchet::CommitAuthInfo {
            committer: vec![1; 32],
            added: Vec::new(),
            removed: Vec::new(),
            self_removed: Vec::new(),
            committer_signature_key: vec![1; 32],
            touches_gce,
            sender_is_member: true,
            proposals_on_allow_list: true,
            facts: None,
        };
        let any_target = |_: &[u8]| Role::Member;
        let roles = [Role::Owner, Role::Admin, Role::Member];

        let refused_plain: Vec<Role> = roles
            .into_iter()
            .filter(|role| authorize_commit(&commit(false), *role, ctx, any_target, None).is_err())
            .collect();
        assert!(
            refused_plain.is_empty(),
            "control: a commit with no Add, Remove or GCE is refused for {refused_plain:?}",
        );
        let allowed_gce: Vec<Role> = roles
            .into_iter()
            .filter(|role| authorize_commit(&commit(true), *role, ctx, any_target, None).is_ok())
            .collect();
        assert!(
            allowed_gce.is_empty(),
            "a GroupContextExtensions commit is authorized for {allowed_gce:?}",
        );
    }

    /// An external commit, and a commit carrying a proposal outside
    /// {Add, Remove, GCE} or sent by a non-member, are refused whatever the
    /// role. The summary has no Add, no Remove and no GCE, so the Invite and
    /// Kick checks cannot be what refuses it.
    #[test]
    fn external_or_off_list_commit_is_unauthorized_for_every_role() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let commit =
            |sender_is_member: bool, proposals_on_allow_list: bool| min_ratchet::CommitAuthInfo {
                committer: vec![1; 32],
                added: Vec::new(),
                removed: Vec::new(),
                self_removed: Vec::new(),
                committer_signature_key: vec![1; 32],
                touches_gce: false,
                sender_is_member,
                proposals_on_allow_list,
                facts: None,
            };
        let any_target = |_: &[u8]| Role::Member;
        let roles = [Role::Owner, Role::Admin, Role::Member];
        let allowed = |info: &min_ratchet::CommitAuthInfo| -> Vec<Role> {
            roles
                .into_iter()
                .filter(|role| authorize_commit(info, *role, ctx, any_target, None).is_ok())
                .collect()
        };

        let control = allowed(&commit(true, true));
        assert_eq!(
            control.len(),
            roles.len(),
            "control: a member's commit on the allow-list is authorized for {control:?}",
        );
        let external = allowed(&commit(false, true));
        assert!(
            external.is_empty(),
            "an external commit is authorized for {} of {} roles: {external:?}",
            external.len(),
            roles.len(),
        );
        let off_list = allowed(&commit(true, false));
        assert!(
            off_list.is_empty(),
            "an off-list proposal is authorized for {} of {} roles: {off_list:?}",
            off_list.len(),
            roles.len(),
        );
    }

    /// The rows of the refusal table (`GROUP-ROLE-CERTS-V2`), read back
    /// off the code. Each refusal names itself. Every row is final,
    /// so none of them is a reason to queue the commit.
    #[test]
    fn every_refusal_names_its_design_table_row() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let owner_key = vec![9u8; 32];
        let base = |f: &dyn Fn(&mut min_ratchet::CommitAuthInfo)| {
            let mut info = min_ratchet::CommitAuthInfo {
                committer: vec![1; 32],
                added: Vec::new(),
                removed: Vec::new(),
                self_removed: Vec::new(),
                committer_signature_key: vec![1; 32],
                touches_gce: false,
                sender_is_member: true,
                proposals_on_allow_list: true,
                facts: None,
            };
            f(&mut info);
            info
        };
        let any_target = |_: &[u8]| Role::Member;

        // §6.5 rows 3, 4, 6, 7. Each is refused by a rule that reads no role,
        // so the verdict is the same at every role.
        let no_role_read: [(&str, CommitRefusal, min_ratchet::CommitAuthInfo); 4] = [
            (
                "row 3: sender is not a member",
                CommitRefusal::NotAMember,
                base(&|i| i.sender_is_member = false),
            ),
            (
                "row 4: proposal off the allow-list",
                CommitRefusal::OffListProposal,
                base(&|i| i.proposals_on_allow_list = false),
            ),
            (
                "row 6: touches GroupContextExtensions",
                CommitRefusal::TouchesGce,
                base(&|i| i.touches_gce = true),
            ),
            (
                "row 7: removes the binding owner",
                CommitRefusal::RemovesTheBindingOwner,
                base(&|i| i.removed = vec![vec![9u8; 32]]),
            ),
        ];
        for (row, expected, info) in &no_role_read {
            for role in [Role::Owner, Role::Admin, Role::Member] {
                assert_eq!(
                    authorize_commit(info, role, ctx, any_target, Some(owner_key.as_slice())),
                    Err(*expected),
                    "{row}: refused the same way at {role:?}",
                );
            }
        }

        // §6.5 rows 1-2: the rules that read the committer's role.
        let add = base(&|i| i.added = vec![vec![2u8; 32]]);
        let kick = base(&|i| i.removed = vec![vec![2u8; 32]]);
        for (row, info) in [
            ("row 1: Add without Invite", &add),
            ("row 2: Remove without Kick", &kick),
        ] {
            assert_eq!(
                authorize_commit(info, Role::Member, ctx, any_target, None),
                Err(CommitRefusal::NotPermitted),
                "{row}: refused by the committer's role",
            );
            // Live control on the same summary: the refusal is about the role
            // and nothing else, so a role that may act lands it.
            assert_eq!(
                authorize_commit(info, Role::Owner, ctx, any_target, None),
                Ok(()),
                "{row}: control — an owner is authorized",
            );
        }
    }

    /// The quota is per epoch, so a crowd filling one epoch cannot
    /// spend the slot of a link that belongs to another.
    ///
    /// This replaces the earlier `eviction_takes_from_the_actor_holding_the_most`:
    /// the rule it tested is gone, because "the busiest actor" is exactly what
    /// an honest chain looks like (`group_deferred_queue_sybil`).
    #[test]
    fn the_quota_is_per_epoch_and_a_full_epoch_leaves_the_others_open() {
        let entry = |actor: u8, epoch: u64, seq: u8| DeferredCommit {
            commit_bytes: vec![actor, seq],
            actor_dest: [actor; ADDRESS_LEN],
            actor_identity: [actor; ADDRESS_LEN],
            actor_sign_pub: [actor; ED25519_PUB_LEN],
            epoch,
            deferred_at_ms: 0,
        };
        // A crowd of distinct actors fills epoch 7 to its quota.
        let crowded: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
            .map(|i| entry(i as u8, 7, i as u8))
            .collect();
        assert!(
            !has_room_for(&crowded, 7),
            "the contested epoch is full: {} of {DEFERRED_COMMITS_PER_EPOCH_MAX}",
            crowded.len(),
        );
        assert!(
            has_room_for(&crowded, 8),
            "the next epoch of the chain is untouched by the crowd",
        );
        // Live control: one entry short of the quota and the epoch is open, so
        // the two readings above are not one constant answering twice.
        let almost: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX - 1)
            .map(|i| entry(i as u8, 7, i as u8))
            .collect();
        assert!(has_room_for(&almost, 7), "one short of the quota is room");

        // The group cap still bounds the total, however many epochs are used.
        let spread: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
            .map(|i| entry(i as u8, i as u64, i as u8))
            .collect();
        assert!(
            !has_room_for(&spread, 999),
            "a full queue refuses even an epoch nobody has used",
        );
    }

    /// A full cap yields to time. The bucket gives up only its own
    /// entries and only past [`DEFERRED_COMMIT_HOLD_MS`], the oldest first; a
    /// full queue gives up any entry past the window.
    #[test]
    fn a_slot_held_past_the_window_yields_to_a_newcomer() {
        let entry = |seq: u8, epoch: u64, at: i64| DeferredCommit {
            commit_bytes: vec![seq],
            actor_dest: [seq; ADDRESS_LEN],
            actor_identity: [seq; ADDRESS_LEN],
            actor_sign_pub: [seq; ED25519_PUB_LEN],
            epoch,
            deferred_at_ms: at,
        };
        let t0 = 1_000;
        let bucket = || -> VecDeque<DeferredCommit> {
            (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
                .map(|i| entry(i as u8, 7, t0 + i as i64))
                .collect()
        };

        let mut young = bucket();
        assert!(
            !make_room_for(&mut young, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "inside the window a full bucket refuses",
        );
        assert_eq!(young.len(), DEFERRED_COMMITS_PER_EPOCH_MAX);

        let mut stale = bucket();
        assert!(
            make_room_for(&mut stale, 7, t0 + DEFERRED_COMMIT_HOLD_MS),
            "past the window a full bucket yields",
        );
        assert_eq!(
            stale.iter().map(|d| d.commit_bytes[0]).collect::<Vec<_>>(),
            (1..DEFERRED_COMMITS_PER_EPOCH_MAX as u8).collect::<Vec<_>>(),
            "the oldest entry yielded, and only it",
        );

        // A stale entry of ANOTHER epoch does not open a full bucket.
        let mut other = bucket();
        other.push_front(entry(0xEE, 8, 0));
        assert!(
            !make_room_for(&mut other, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "a full bucket yields only its own entries",
        );

        // A full queue, bucket open, no farther entry: the stale one yields.
        let mut full: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
            .map(|i| {
                entry(
                    i as u8,
                    i as u64 / DEFERRED_COMMITS_PER_EPOCH_MAX as u64,
                    t0,
                )
            })
            .collect();
        let above = DEFERRED_COMMITS_PER_GROUP_MAX as u64;
        assert!(
            !make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "control: inside the window a full queue refuses an entry above all",
        );
        assert!(
            make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS),
            "past the window a full queue yields",
        );
        assert_eq!(full.len(), DEFERRED_COMMITS_PER_GROUP_MAX - 1);
    }

    // ===== GROUP-ROLES S6b: welcome-owner TOFU-pin =====

    const PIN_KEY: [u8; ED25519_PUB_LEN] = [0xE1; ED25519_PUB_LEN];
    const PIN_GID: &[u8] = b"pinned-group";

    #[test]
    fn s6b_no_expectation_allows_any_owner() {
        // Non-QR join (no expectations) → fallback: allow any owner
        // (relying on the SEC-5 source-verify / S5 baseline). Non-regression for
        // the existing welcome-relay tests.
        let reg = GroupRegistry::new();
        assert!(reg.welcome_owner_allowed(&[0xAA; ADDRESS_LEN], &PIN_KEY, PIN_GID));
        assert!(reg.welcome_owner_allowed(&[0x00; ADDRESS_LEN], b"whatever", b"whatever"));
    }

    #[test]
    fn s6b_expected_owner_allowed_other_rejected() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        let relayer = [0x22; ADDRESS_LEN]; // a binding naming someone other than the inviter
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        assert_eq!(reg.expected_welcome_owner_count(), 1);
        // Honest welcome: inviter, its key and its group → allow.
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
        // Substitution: the relayer wrote itself in as owner → fail-closed reject.
        assert!(!reg.welcome_owner_allowed(&relayer, &PIN_KEY, PIN_GID));
    }

    /// `GROUP-FABRICATED-IN-OWNERS-NAME`, the clean half: the pin address matches,
    /// but the signing key does not. This is exactly fabrication: the binding may place
    /// a foreign address next to its own key, and before this fix such a Welcome
    /// passed.
    #[test]
    fn s6b_pinned_address_with_another_signing_key_is_refused() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        let forged = [0xE2; ED25519_PUB_LEN];
        assert!(!reg.welcome_owner_allowed(&inviter, &forged, PIN_GID));
        // One bit: the instrument distinguishes keys, not lengths.
        let mut off_by_one_bit = PIN_KEY;
        off_by_one_bit[0] ^= 0x01;
        assert!(!reg.welcome_owner_allowed(&inviter, &off_by_one_bit, PIN_GID));
        // A positive control of the same scene.
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
    }

    /// `GROUP-FABRICATED-IN-OWNERS-NAME`, binding to `gid` (NIT N-b): a pin for
    /// a single inviter must not let it into ANY of its groups.
    #[test]
    fn s6b_pinned_inviter_into_another_group_is_refused() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b"another-group"));
        // An empty gid — not 'skip the check', just not that gid.
        assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b""));
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
    }

    #[test]
    fn s6b_consume_on_join_clears_pin() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x33; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        reg.consume_expected_welcome_owner(&inviter);
        assert_eq!(reg.expected_welcome_owner_count(), 0);
        // After consume there are no expectations → allow-any again (fallback).
        assert!(reg.welcome_owner_allowed(&[0x44; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    }

    #[test]
    fn s6b_expired_pin_pruned_by_gc() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x55; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        // Until the TTL expires the pin is active.
        let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
        assert_eq!(reg.expected_welcome_owner_count(), 1);
        assert!(!reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
        // After the TTL expires — pruned ⇒ allow-any (the expectation has gone stale).
        let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
        assert_eq!(reg.expected_welcome_owner_count(), 0);
        assert!(reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    }

    #[test]
    fn f10_consume_invite_token_unknown_returns_none() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let random_token = [0xFFu8; 32];
        assert!(
            alice_reg
                .consume_invite_token(&random_token, 2_000)
                .is_none(),
            "random token ⇒ None"
        );
    }

    #[test]
    fn f10_consume_invite_token_expired_returns_none() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
        // PENDING_INVITE_TTL_MS = 1h; now_ms > expiry ⇒ stale.
        let after_expiry = 1_000 + PENDING_INVITE_TTL_MS + 1;
        assert!(
            alice_reg
                .consume_invite_token(&token, after_expiry)
                .is_none(),
            "expired token ⇒ None"
        );
    }

    #[test]
    fn f10_generate_invite_token_unknown_group_errors() {
        let mut alice_reg = GroupRegistry::new();
        let unknown_gid = b"no-such-group";
        let err = alice_reg.generate_invite_token(unknown_gid, 1_000);
        assert!(err.is_err());
    }

    #[test]
    fn f10_gc_expired_pending_also_prunes_qr_tokens() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let _t = alice_reg.generate_invite_token(&gid, 1_000).unwrap();
        assert_eq!(alice_reg.pending_qr_token_count(), 1);
        let _ = alice_reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS + 1);
        assert_eq!(
            alice_reg.pending_qr_token_count(),
            0,
            "gc must delete the expired QR token"
        );
    }

    #[test]
    fn f10_consume_invite_token_wrong_length_returns_none() {
        let mut alice_reg = GroupRegistry::new();
        let short = [0u8; 31];
        let long = [0u8; 33];
        assert!(alice_reg.consume_invite_token(&short, 1_000).is_none());
        assert!(alice_reg.consume_invite_token(&long, 1_000).is_none());
    }

    // ===== F-group-restart-restore unit tests =====

    #[test]
    fn restore_from_store_empty_returns_zero() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().expect("open");
        let mut reg = GroupRegistry::new();
        let n = reg.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 0);
        assert_eq!(reg.group_count(), 0);
    }

    #[test]
    fn restore_from_store_recovers_active_group() {
        // (1) Create group in one registry → persist to store.
        let me = PrivateIdentity::generate();
        let bob_dest = [9u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open");
        let mut reg1 = GroupRegistry::new();
        let gid = reg1
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create");
        assert_eq!(reg1.group_count(), 1);
        let persisted_version_before = reg1.groups.get(&gid).expect("entry").persisted_version;

        // (2) Drop reg1 (simulate process restart) → fresh registry.
        drop(reg1);
        let mut reg2 = GroupRegistry::new();
        assert_eq!(reg2.group_count(), 0, "fresh registry empty");

        // (3) Restore from same store → group returns.
        let n = reg2.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 1);
        assert_eq!(reg2.group_count(), 1);
        assert!(reg2.am_member_of(&gid), "restored group_id matches");

        // (4) persisted_version + credential survive — for subsequent
        // save_cas, so that rollback protection is not broken.
        let entry = reg2.groups.get(&gid).expect("restored entry");
        assert_eq!(entry.persisted_version, persisted_version_before);
        assert!(!entry.credential_pk.is_empty());
    }

    #[test]
    fn restore_from_store_skips_tombstone_row() {
        // Simulate a tombstone: save_cas with an empty session_blob (what
        // `leave_group` writes after leaving). Restore must not
        // register an active entry.
        let me = PrivateIdentity::generate();
        let identity = Identity::from_min_identity(&me).expect("identity");
        let credential_pk = identity.credential_pubkey();
        let mut store = min_store::Store::open_in_memory().expect("open");
        // Direct save: tombstone blob = b"" (legacy/empty raw → the decoder
        // returns an empty session_blob), version=1, prev=true.
        store
            .mls_group_save(b"fake-tombstone-gid", &credential_pk, b"", 1, true)
            .expect("save tombstone");
        let mut reg = GroupRegistry::new();
        let n = reg.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 0, "tombstone must be skipped");
        assert_eq!(reg.group_count(), 0);
    }

    #[test]
    fn restore_from_store_idempotent_double_call() {
        // Double restore — the entry overwrites itself; group_count == 1.
        let me = PrivateIdentity::generate();
        let bob_dest = [11u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open");
        let mut reg1 = GroupRegistry::new();
        let _gid = reg1
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create");
        drop(reg1);
        let mut reg2 = GroupRegistry::new();
        let n1 = reg2.restore_from_store(&me, &store).expect("restore-1");
        let n2 = reg2.restore_from_store(&me, &store).expect("restore-2");
        assert_eq!(n1, 1);
        assert_eq!(n2, 1, "repeated restore also sees the group");
        assert_eq!(reg2.group_count(), 1, "no duplicate, overwrite");
    }

    // ─── F4-PREJOIN: snapshot codec ─────────────────────────────────────
    //
    // Parsing by hand, and this is exactly the class where a slice drifts silently. So
    // tests come in pairs: 'full round-trip' and 'corrupted is rejected' —
    // one without the other would prove only half.

    fn populated_snapshot() -> PrejoinSnapshot {
        PrejoinSnapshot {
            identity_state: Some(vec![0xAB; 37]),
            pending_invites: vec![(
                [0x11; ADDRESS_LEN],
                PendingInvite {
                    group_id: vec![1, 2, 3],
                    expires_at_ms: 1_700_000_000_000,
                    last_kp_req_ms: -5,
                },
            )],
            issued_keypackages: vec![(
                [0x22; ADDRESS_LEN],
                IssuedKeyPackage {
                    bytes: vec![9; 64],
                    minted_at_ms: 42,
                },
            )],
            outstanding_fanouts: vec![(
                vec![7, 7],
                vec![
                    OutstandingFanout {
                        target_cred: vec![0xC1; 32],
                        kind: FanoutKind::Welcome(vec![0xE1; 8].into()),
                        target_epoch: u64::MAX,
                        last_sent_ms: 1,
                        expires_at_ms: 2,
                    },
                    OutstandingFanout {
                        target_cred: vec![0xC2; 32],
                        kind: FanoutKind::Commit(Vec::new().into()),
                        target_epoch: 0,
                        last_sent_ms: i64::MIN,
                        expires_at_ms: i64::MAX,
                    },
                ],
            )],
            recent_welcomes: vec![([0x33; 32], 777)],
            pending_qr_tokens: vec![(
                [0x44; 32],
                PendingQrToken {
                    group_id: vec![5],
                    expires_at_ms: 9,
                },
            )],
            expected_welcome_owners: vec![(
                [0x55; ADDRESS_LEN],
                ExpectedWelcomeOwner {
                    signing_key: [0x66; ED25519_PUB_LEN],
                    group_id: vec![7, 8, 9],
                    expires_at_ms: 12_345,
                },
            )],
            pending_invite_offers: vec![(
                [0x77; ADDRESS_LEN],
                PendingInviteOffer {
                    welcome_bytes: vec![0x88; 96],
                    group_id: vec![10, 11],
                    owner_dest: [0x99; ADDRESS_LEN],
                    from_stranger: true,
                    superseded: u32::MAX,
                    expires_at_ms: -7,
                },
            )],
            unverified_owner_groups: vec![vec![12, 13], vec![14]],
        }
    }

    #[test]
    fn prejoin_blob_roundtrips_every_section() {
        let snap = populated_snapshot();
        let back = decode_prejoin_blob(&encode_prejoin_blob(&snap)).expect("decode");

        assert_eq!(back.identity_state, snap.identity_state);
        assert_eq!(back.pending_invites.len(), 1);
        assert_eq!(back.pending_invites[0].0, [0x11; ADDRESS_LEN]);
        assert_eq!(back.pending_invites[0].1.group_id, vec![1, 2, 3]);
        // Negative timestamps survive the round-trip: `i64` goes through
        // `u64` bitwise, not through saturation.
        assert_eq!(back.pending_invites[0].1.last_kp_req_ms, -5);
        assert_eq!(back.issued_keypackages[0].1.bytes, vec![9; 64]);
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the held question and its
        // Welcome bytes, which are the only thing a "yes" can be executed
        // from.
        assert_eq!(back.pending_invite_offers.len(), 1);
        assert_eq!(back.pending_invite_offers[0].0, [0x77; ADDRESS_LEN]);
        assert_eq!(
            back.pending_invite_offers[0].1,
            snap.pending_invite_offers[0].1
        );
        assert_eq!(back.unverified_owner_groups, vec![vec![12, 13], vec![14]]);

        let (gid, queue) = &back.outstanding_fanouts[0];
        assert_eq!(gid, &vec![7, 7]);
        assert_eq!(queue.len(), 2);
        assert!(matches!(&queue[0].kind, FanoutKind::Welcome(b) if b[..] == [0xE1; 8]));
        assert!(matches!(&queue[1].kind, FanoutKind::Commit(b) if b.is_empty()));
        assert_eq!(queue[0].target_epoch, u64::MAX);
        assert_eq!(queue[1].last_sent_ms, i64::MIN);
        assert_eq!(queue[1].expires_at_ms, i64::MAX);
        assert_eq!(back.recent_welcomes, vec![([0x33; 32], 777)]);
        assert_eq!(back.pending_qr_tokens[0].1.group_id, vec![5]);
        assert_eq!(
            back.expected_welcome_owners,
            vec![(
                [0x55; ADDRESS_LEN],
                ExpectedWelcomeOwner {
                    signing_key: [0x66; ED25519_PUB_LEN],
                    group_id: vec![7, 8, 9],
                    expires_at_ms: 12_345,
                }
            )]
        );
    }

    /// A snapshot written before the role messages were retired
    /// still decodes; its role-change and certificate retries are dropped and
    /// the rows after them are read in place.
    #[test]
    fn prejoin_blob_drops_retired_role_fanouts() {
        let snap = populated_snapshot();
        // Retired rows exist only in snapshots written before v4.
        let blob = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        let cred = [0xC2u8; 32];
        let at = blob
            .windows(cred.len())
            .position(|w| w == cred)
            .expect("the commit row's target_cred")
            + cred.len();
        assert_eq!(blob[at], FANOUT_TAG_COMMIT, "control: the row's tag byte");

        for retired in [FANOUT_TAG_ROLE_CHANGE, FANOUT_TAG_ROLE_CERT] {
            let mut legacy = blob.clone();
            legacy[at] = retired;
            let back = decode_prejoin_blob(&legacy).expect("decode legacy");
            let (_, queue) = &back.outstanding_fanouts[0];
            assert_eq!(
                queue.len(),
                1,
                "tag 0x{retired:02x}: the retired row is dropped"
            );
            assert!(matches!(&queue[0].kind, FanoutKind::Welcome(_)));
            assert_eq!(
                back.recent_welcomes, snap.recent_welcomes,
                "later rows read in place"
            );
            assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
        }
    }

    /// A node upgraded from a v3 snapshot keeps its queue: the format
    /// changed, the sections did not.
    #[test]
    fn prejoin_blob_reads_v3() {
        let snap = populated_snapshot();
        let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        assert_eq!(&v3[..PREJOIN_BLOB_MAGIC_V3.len()], PREJOIN_BLOB_MAGIC_V3);
        let back = decode_prejoin_blob(&v3).expect("decode v3");
        let (_, queue) = &back.outstanding_fanouts[0];
        let (_, want) = &snap.outstanding_fanouts[0];
        assert_eq!(queue.len(), want.len());
        for (got, want) in queue.iter().zip(want) {
            assert_eq!(got.kind, want.kind);
            assert_eq!(got.target_cred, want.target_cred);
        }
        assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
    }

    /// One invite's Commit goes to every existing member. v3 wrote it once
    /// per row, so the snapshot grew as n × commit(n); v4 writes it once and
    /// the rows come back sharing one `Arc`.
    #[test]
    fn prejoin_blob_writes_a_shared_commit_once() {
        const TARGETS: usize = 50;
        const COMMIT_LEN: usize = 4096;
        let commit: Arc<[u8]> = vec![0xCC; COMMIT_LEN].into();
        let queue: Vec<OutstandingFanout> = (0..TARGETS)
            .map(|i| OutstandingFanout {
                target_cred: vec![i as u8; 32],
                kind: FanoutKind::Commit(commit.clone()),
                target_epoch: 3,
                last_sent_ms: 0,
                expires_at_ms: 1,
            })
            .collect();
        let snap = PrejoinSnapshot {
            outstanding_fanouts: vec![(vec![1], queue)],
            ..PrejoinSnapshot::default()
        };

        let v4 = encode_prejoin_blob(&snap);
        let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        // Control: the old format does carry n copies, so the bound below
        // is a statement about v4 and not about a small commit.
        assert!(v3.len() > TARGETS * COMMIT_LEN, "v3: {} bytes", v3.len());
        assert!(
            v4.len() < 2 * COMMIT_LEN,
            "v4 must hold the commit once, got {} bytes for {TARGETS} rows",
            v4.len()
        );

        let back = decode_prejoin_blob(&v4).expect("decode v4");
        let (_, rows) = &back.outstanding_fanouts[0];
        assert_eq!(rows.len(), TARGETS);
        let FanoutKind::Commit(first) = &rows[0].kind else {
            panic!("row 0 must be a Commit");
        };
        assert_eq!(first[..], commit[..]);
        assert!(rows.iter().all(|r| match &r.kind {
            FanoutKind::Commit(b) => Arc::ptr_eq(b, first),
            FanoutKind::Welcome(_) => false,
        }));
    }

    #[test]
    fn prejoin_blob_rejects_payload_index_past_the_table() {
        let snap = populated_snapshot();
        let mut blob = encode_prejoin_blob(&snap);
        // The Commit row is the second one and names payload 1 of 2.
        let cred = [0xC2u8; 32];
        let at = blob
            .windows(cred.len())
            .position(|w| w == cred)
            .expect("the commit row's target_cred")
            + cred.len()
            + 1;
        assert_eq!(blob[at..at + 4], 1u32.to_be_bytes(), "control: index 1");
        blob[at..at + 4].copy_from_slice(&2u32.to_be_bytes());
        let err = match decode_prejoin_blob(&blob) {
            Err(e) => e,
            Ok(_) => panic!("an index past the table must be rejected"),
        };
        assert!(format!("{err}").contains("payload reference 2"), "{err}");
    }

    #[test]
    fn empty_prejoin_blob_roundtrips() {
        let back = decode_prejoin_blob(&encode_prejoin_blob(&PrejoinSnapshot::default()))
            .expect("an empty snapshot is a legal node state before the first kp_req");
        assert!(back.identity_state.is_none());
        assert!(back.pending_invites.is_empty());
    }

    #[test]
    fn prejoin_blob_rejects_foreign_magic() {
        let mut blob = encode_prejoin_blob(&populated_snapshot());
        blob[0] = b'X';
        assert!(decode_prejoin_blob(&blob).is_err());
    }

    #[test]
    fn prejoin_blob_rejects_truncation_at_every_length() {
        // Truncation at ANY length must be an error, not half a snapshot:
        // a partially parsed snapshot would silently lose invitations.
        for format in [PrejoinFormat::V3, PrejoinFormat::V4] {
            let blob = encode_prejoin_blob_as(&populated_snapshot(), format);
            for cut in 0..blob.len() {
                assert!(
                    decode_prejoin_blob(&blob[..cut]).is_err(),
                    "{format:?}: truncation at {cut} bytes parsed as a valid snapshot"
                );
            }
            assert!(
                decode_prejoin_blob(&blob).is_ok(),
                "{format:?}: whole — parses"
            );
        }
    }

    #[test]
    fn prejoin_blob_rejects_trailing_bytes() {
        let mut blob = encode_prejoin_blob(&populated_snapshot());
        blob.push(0x00);
        assert!(
            decode_prejoin_blob(&blob).is_err(),
            "trailing data past the end of the snapshot — a sign of a foreign or broken blob"
        );
    }

    /// `WITH-CAPACITY` class: the record count comes from the blob, and an inflated `u32`
    /// must not be allowed to become a `Vec::with_capacity`. The control arm — an honest
    /// snapshot with non-empty sections (the test above) must pass.
    #[test]
    fn prejoin_blob_rejects_inflated_count() {
        let mut blob = encode_prejoin_blob(&PrejoinSnapshot::default());
        // The first section after the magic and the identity flag — the pending_invites counter.
        let at = PREJOIN_BLOB_MAGIC_V4.len() + 1;
        blob[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let err = match decode_prejoin_blob(&blob) {
            Err(e) => e,
            Ok(_) => panic!("an inflated counter must be rejected"),
        };
        assert!(
            format!("{err}").contains("entries"),
            "the error must name the cause, not be an unnamed truncation: {err}"
        );
    }
}
