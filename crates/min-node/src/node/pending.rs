// SPDX-License-Identifier: Apache-2.0
//! The records of work waiting on a path, a Link or a ratchet: path
//! waiters, queued send requests, pending secure sends and resolves, the
//! sync Link state and pending ratchet Links. Moved out of `node.rs`
//! verbatim (TASK-322).

use super::*;

/// One waiter on path resolution: a channel post waits until
/// the shared destination resolves (Phase 3b plan, Risk #2).
pub(super) struct PathWaiter {
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    /// TASK-188, TASK-170 §7.1: the post's signed LXMF, kept in its row
    /// too; it goes through the funnel once the path resolves.
    pub(super) post: Vec<u8>,
}

/// PQ-BODY-1 P1b: a 1-1 LXMF message waiting for an Established secure MLS session
/// (default flip: the 1-1 body goes via secure, NOT opportunistic). We keep the
/// plaintext parameters in memory — MLS ciphertext cannot be persisted for replay
/// (ratchet advance per encrypt). `outbox_id` = a row with an EMPTY payload,
/// promoted to `in_flight` (durability + UI history); on restart the startup
/// replay sees an empty payload → `mark_dead` (fail-closed: it NEVER goes out
/// opportunistically). It is flushed on the [`SECURE_FLUSH_TICK_MS`] tick when
/// `is_established`; establish-timeout ([`SECURE_SEND_ESTABLISH_TTL`]) →
/// `Failed` + outbox `mark_dead`.
/// `NODE-HELPERS-TAKE-TOO-MANY-ARGUMENTS`: the body of an outgoing 1-1 message in the
/// form in which it arrives from the command layer. Eight fields travelled scattered
/// through three signatures in a row and always together — here they are one argument.
///
/// This is NOT a clone of [`PendingSecureSend`], although the sets of fields overlap:
/// that one has no addressee (it is the key of the queue map), but it has queue state
/// (`outbox_id`, `enqueued_at`, `wire_ts`) that the request does not yet have and cannot
/// have — the queue row is created after the request itself.
pub(super) struct SendRequest {
    pub(super) send_id: String,
    pub(super) recipient_hash: [u8; ADDRESS_LEN],
    pub(super) title: Vec<u8>,
    pub(super) content: Vec<u8>,
    pub(super) ttl_secs: Option<u32>,
    pub(super) reply_quote: Option<String>,
    /// TASK-433: the message this one replies to, seen from this node.
    pub(super) reply_to: Option<min_lxmf::ReplyTarget>,
    pub(super) attach: OutAttach,
}

/// TASK-332 (`plans/large-files.md` §8): what an outgoing 1-1 message
/// carries, owned. The mixes `min_lxmf::Attach` refuses to build — a
/// reference beside inline content, a voice note beside an image — cannot be
/// held here either, so every layer between the command and the wire passes
/// one of three shapes.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum OutAttach {
    /// An image and files inside the message; both empty is text.
    Inline {
        image: Option<(String, Vec<u8>)>,
        files: Vec<(String, Vec<u8>)>,
    },
    /// One voice note `(file name, bytes)` inside the message.
    Voice((String, Vec<u8>)),
    /// A sealed file the receiver pulls.
    Reference(min_lxmf::FileRef),
}

impl OutAttach {
    /// A text message.
    pub(super) fn none() -> Self {
        Self::Inline {
            image: None,
            files: Vec::new(),
        }
    }

    /// The borrowed form the wire builder takes.
    pub(super) fn wire(&self) -> min_lxmf::Attach<'_> {
        match self {
            Self::Inline { image, files } => min_lxmf::Attach::Inline {
                image: image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
                files,
            },
            Self::Voice(note) => min_lxmf::Attach::Voice(note),
            Self::Reference(file) => min_lxmf::Attach::Reference(file),
        }
    }

    /// Anything besides text.
    pub(super) fn is_some(&self) -> bool {
        *self != Self::none()
    }

    /// Files riding inline; the queue keeps one (`SECURE_MULTI_FILE_UNSUPPORTED`).
    pub(super) fn inline_file_count(&self) -> usize {
        match self {
            Self::Inline { files, .. } => files.len(),
            Self::Voice(_) => 1,
            Self::Reference(_) => 0,
        }
    }

    /// The largest attachment riding inside the message, in bytes: the one
    /// the receiver's parse cap judges (`file_policy::INLINE_MAX_BYTES`).
    pub(super) fn largest_inline(&self) -> u64 {
        let len = |bytes: &Vec<u8>| bytes.len() as u64;
        match self {
            Self::Inline { image, files } => image
                .iter()
                .chain(files)
                .map(|(_, b)| len(b))
                .max()
                .unwrap_or(0),
            Self::Voice((_, b)) => len(b),
            Self::Reference(_) => 0,
        }
    }

    /// The image the queue row stores.
    pub(super) fn image(&self) -> Option<&(String, Vec<u8>)> {
        match self {
            Self::Inline { image, .. } => image.as_ref(),
            Self::Voice(_) | Self::Reference(_) => None,
        }
    }

    /// The one inline file the queue row stores.
    pub(super) fn file(&self) -> Option<&(String, Vec<u8>)> {
        match self {
            Self::Inline { files, .. } => files.first(),
            Self::Voice(note) => Some(note),
            Self::Reference(_) => None,
        }
    }

    /// The referenced file the queue row names.
    pub(super) fn file_id(&self) -> Option<&[u8; min_lxmf::FILE_REF_ID_LEN]> {
        match self {
            Self::Reference(file) => Some(file.file_id()),
            Self::Inline { .. } | Self::Voice(_) => None,
        }
    }

    /// The queue row's voice mark.
    pub(super) fn is_voice(&self) -> bool {
        matches!(self, Self::Voice(_))
    }
}

pub(super) struct PendingSecureSend {
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    pub(super) title: Vec<u8>,
    pub(super) content: Vec<u8>,
    pub(super) ttl_secs: Option<u32>,
    pub(super) reply_quote: Option<String>,
    /// TASK-433: the message this one replies to.
    pub(super) reply_to: Option<min_lxmf::ReplyTarget>,
    pub(super) attach: OutAttach,
    pub(super) enqueued_at: tokio::time::Instant,
    /// MSGR-DELIVERY: the LXMF wire timestamp fixed when enqueued. The same one is used
    /// on EVERY send attempt — otherwise a retry would build a different wire, with another hash,
    /// and the ACK for the earlier one would no longer find the row. It also goes into
    /// `lxmf_timestamp_f64`
    /// (the read-receipt cursor).
    pub(super) wire_ts: f64,
}

/// A pending path resolution for one destination. Phase 3d: several concurrent
/// `send_lxmf` calls to ONE unknown dest share one path
/// resolution — a single in-flight PathRequest and a shared retry clock.
/// Attaching a new waiter does NOT re-broadcast the PR and does NOT reset
/// `attempt`/`phase` (otherwise the second send would overwrite the first — a bug before 3d).
pub(super) struct PendingResolve {
    pub(super) waiters: Vec<PathWaiter>,
    /// Number of the current attempt (0-indexed). Incremented on retry before sending.
    pub(super) attempt: u32,
    pub(super) phase: PathPhase,
    /// TASK-767: when this resolve was opened, among all the process opened
    /// ([`next_resolve_made`]). The retry tick walks the resolves in this
    /// order: the map's own follows a random hasher over addresses, and in
    /// it two resolves expiring in one tick swapped their jitter draws.
    pub(super) made: u64,
}

/// TASK-767: the next [`PendingResolve::made`].
pub(super) fn next_resolve_made() -> u64 {
    static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The `PendingResolve` phase. Each phase carries the moment of the timer's next action —
/// the state machine does not need separate `last_sent_at` fields.
pub(super) enum PathPhase {
    /// PathRequest sent, waiting for AnnounceReceived until `deadline`.
    AwaitingResponse { deadline: tokio::time::Instant },
    /// The previous PR expired, waiting for `retry_at` before the next attempt.
    Grace { retry_at: tokio::time::Instant },
}

/// `PKT-F10d` **G1**: a Link to a propagation node, brought up by the CLIENT in order to
/// "fetch my mail".
///
/// `PKT-F10d` **G1**: an open request on a live sync Link (a minimal
/// `outstanding_requests`, now with a timeout too — see `response_wait`).
///
/// One slot, not a map: the sync is strictly sequential — the list, then the bodies.
/// A response with a foreign `request_id` is discarded, otherwise a late response to an earlier
/// request would restart the phase.
pub(super) struct SyncLinkState {
    pub(super) my_dest: [u8; ADDRESS_LEN],
    /// `request_id` of the request whose response we are waiting for.
    pub(super) awaiting: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: when [`Self::awaiting`] went out on the air.
    /// Updated on each phase (list → bodies): the sync is sequential, and we always
    /// wait for exactly one open request.
    pub(super) awaiting_since: tokio::time::Instant,
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: how long to wait for the response before declaring
    /// `Failed`.
    ///
    /// The value is the same as the one waited for the Link upgrade to this same node
    /// (`link::budget::link_proof_wait`): the distance is the same, and the response to a
    /// REQUEST is the same round trip, just over an already-open Link. A new constant
    /// cannot be introduced here — there is nothing to measure it with, and an invented number
    /// would diverge from the LP window at the first change of `PKT-F16`.
    pub(super) response_wait: Duration,
    /// `PKT-F10d-G1-SYNC-CAP`: the `transient_id`s already requested in this sync.
    ///
    /// The node advances the page (it excludes what is already flying over the Link), but
    /// one client cannot rely on this: an OLD node does not know the filter and
    /// will return the same page on a repeated `List`. Without this set a client would
    /// request the same bodies round after round; with it, a round that brought not a
    /// single new id honestly ends the sync.
    pub(super) requested: HashSet<[u8; crate::propagation::sync::TRANSIENT_ID_LEN]>,
    /// How many CONTINUATION pages have been requested — against
    /// [`crate::propagation::sync::MAX_SYNC_ROUNDS`]. It is counted where the continuation
    /// is sent, not where the list is parsed: the arm is chosen by the `op` in the node's
    /// response, and a counter living in a foreign arm
    /// the node could not advance at all.
    pub(super) list_rounds: u32,
    /// The last page came back FULL (`= MAX_SYNC_IDS`) ⇒ the node may have a continuation,
    /// and after the bodies it is worth asking again. An incomplete page means
    /// "the queue is exhausted", and an extra round trip is not needed.
    pub(super) more_expected: bool,
    /// `SYNC-IDENTIFY-RETRY`: the last `SyncRequest` sent on the air — needed so that on
    /// `SyncStatus::NoIdentity` exactly THE SAME request is repeated, rather than replaying
    /// the sync from the start. `None` until the first [`send_sync_request`].
    pub(super) last_request: Option<crate::propagation::sync::SyncRequest>,
    /// `SYNC-IDENTIFY-RETRY`: LINKIDENTIFY has already been re-sent once on this
    /// Link. It targets the loss of the identify packet ITSELF (the node learned nothing),
    /// not a repeated refusal from a node that already knows us — a second
    /// `NoIdentity` after the retry ends the sync as `Failed`, as before.
    pub(super) identify_retried: bool,
    /// TASK-594: the pairs' mailboxes on this node, walked after the
    /// addressed queue.
    pub(super) walk: MailboxWalk,
}

/// TASK-594: where a sync stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalkStage {
    /// The queue under this node's own address ([`SyncLinkState::my_dest`]).
    Addressed,
    /// Pages of what arrived in mailboxes since the cursor.
    News,
    /// The mailbox in [`SyncLinkState::my_dest`].
    Mailbox,
}

/// TASK-594: a sync's walk over the pairs' mailboxes of one storage node.
///
/// The node lists a prefix of the mailbox address of every envelope that
/// arrived after the client's cursor; the client picks its own and asks for
/// each by the whole address. The node learns neither the client's address
/// nor how many contacts it has.
pub(super) struct MailboxWalk {
    /// The storage node, the key of the cursor.
    pub(super) node: [u8; ADDRESS_LEN],
    pub(super) stage: WalkStage,
    /// This node's mailbox addresses by their listed part.
    pub(super) own: HashMap<[u8; crate::propagation::sync::PREFIX_LEN], Vec<[u8; ADDRESS_LEN]>>,
    /// The node's numbering and how far its news were read.
    pub(super) epoch: [u8; crate::propagation::sync::EPOCH_LEN],
    pub(super) through: u64,
    /// Pages of news read, against [`crate::propagation::sync::MAX_NEW_ROUNDS`].
    pub(super) rounds: u32,
    /// The node had more news when the reading stopped.
    pub(super) more: bool,
    /// Mailboxes with news, yet to be asked.
    pub(super) queue: std::collections::VecDeque<[u8; ADDRESS_LEN]>,
    pub(super) queued: HashSet<[u8; ADDRESS_LEN]>,
    /// A mailbox had mail in it. Its bodies are on their way and nothing on
    /// this Link says that they arrived, so the cursor stays: the next sync
    /// reads the same news, finds the mailbox empty and only then moves on.
    /// An envelope whose transfer broke is still on the node and is found
    /// again the same way.
    pub(super) had_mail: bool,
}

impl MailboxWalk {
    /// A walk that starts at `stage` with the mailboxes `own`.
    pub(super) fn new(
        node: [u8; ADDRESS_LEN],
        stage: WalkStage,
        own: Vec<[u8; ADDRESS_LEN]>,
    ) -> Self {
        let mut by_prefix: HashMap<_, Vec<_>> = HashMap::new();
        for mailbox in own {
            by_prefix
                .entry(min_crypto::rendezvous::mailbox_prefix(&mailbox))
                .or_default()
                .push(mailbox);
        }
        Self {
            node,
            stage,
            own: by_prefix,
            epoch: [0; crate::propagation::sync::EPOCH_LEN],
            through: 0,
            rounds: 0,
            more: false,
            queue: std::collections::VecDeque::new(),
            queued: HashSet::new(),
            had_mail: false,
        }
    }
}

/// R4b-integ: the **floor** of the wait window for `LinkProof` for an initiated Link.
/// Lesson of G1/G2 live_links — without GC the pending records would accumulate
/// against an unreachable peer. A config extraction = YAGNI (advisor).
///
/// `PKT-F16`: this is no longer the whole budget but its lower bound. The actual
/// window is computed by [`crate::link::budget::link_proof_wait`] from the distance to the
/// addressee.
pub(super) const RESOURCE_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// A-S4c2: an outgoing direct Link initiated under the PQXDH→MLS handshake.
pub(super) struct PendingRatchetLink {
    pub(super) pending: crate::link::initiator::PendingLink,
    pub(super) peer_dest_hash: [u8; ADDRESS_LEN],
    pub(super) created_at: tokio::time::Instant,
    /// A-S1 S3c: `Some` ⇒ restore mode (the initiator holds a persisted session,
    /// LP→`restore_established` without BUNDLE). `None` ⇒ vanilla (BUNDLE handshake).
    /// On RATCHET_LINK_TTL expiry, restore-pending falls back to a fresh
    /// vanilla init (the responder gave no match → silent drop → no LP).
    pub(super) restore: Option<crate::client_channel::RatchetResume>,
    /// §16.5 D5: the key M2 is checked against on the LP's upgrade, read
    /// before the LR went out.
    pub(super) key: min_ratchet::link_upgrade::ResponderKey,
    /// SIM-FIND-9: the wire bytes of the sent LR — for an immediate re-send
    /// on the announce of the returning peer (otherwise we waited RATCHET_LINK_TTL ≈ 9.3s
    /// of lag). A duplicate LR is safe: the responder is idempotent (SIM-FIND-4).
    pub(super) lr_wire: Vec<u8>,
    /// When the LR last went out on the air (init / announce re-send /
    /// backoff retransmit).
    pub(super) last_lr_sent: tokio::time::Instant,
    /// SIM-FIND-6: how many backoff retransmits have already been made (see
    /// [`lr_retransmit_due`]). The announce re-send (SIM-FIND-9) does NOT increment.
    pub(super) attempts: u32,
    /// `PKT-F16`: how long we wait for the LP from this addressee specifically —
    /// [`crate::link::budget::link_proof_wait`] from its distance in hops.
    pub(super) lp_wait: Duration,
    /// TASK-598: the rendezvous address and key the LR went to, when the
    /// peer is reached that way; a fallback LR goes the same way.
    pub(super) via: Option<crate::rendezvous::Found>,
}
