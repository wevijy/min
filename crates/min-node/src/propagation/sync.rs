// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G1**: offer/want between a client and a propagation node.
//!
//! Port of `LXMPeer.MESSAGE_GET_PATH` (`/get`, `LXMF/LXMPeer.py:16`) and of the
//! handler `LXMRouter.message_get_request` (`LXMF/LXMRouter.py:1426-1504`):
//! mail is fetched from the node **on the client's initiative**, not pushed by an announce.
//!
//! # What is taken from the reference, and what is not
//!
//! **Taken:** the `/get` path itself (and its 16-byte `request_path_hash`),
//! the two-phase shape "first the list, then the bodies", sorting the list by size
//! in ascending order (`LXMRouter.py:1444` — small ones go first, so that one
//! lost transfer does not block the whole sync) and the refusal codes
//! (`LXMPeer.py:24-30`, the same numbers).
//!
//! **Not taken, and this is deliberate:**
//! 1. **The payload is not msgpack, but our compact format.** The codec for
//!    REQUEST/RESPONSE (`min_packet::request`) is byte-exact against python-rns and
//!    supports `data` = nil/bin — lists/dicts are deliberately not part of it
//!    (the honest boundary in its own doc). Putting a msgpack array inside a bin would mean
//!    introducing a SECOND msgpack codec for a structure that cannot be reconciled with LXMF
//!    anyway: our address is 24 bytes against 16 (`ANNOUNCE-A1`), and the body is an opaque
//!    envelope SEC-3, not plain LXMF.
//! 2. **The `haves` phase (the client confirms receipt → the node deletes) is absent.**
//!    Our bodies travel as a Resource, and the record is deleted on the **Resource proof**
//!    of the recipient (`delete-on-proof`, `PQ-BODY-1 P2-A.2`) — that is, by a
//!    confirmation that already exists at the transport level. A separate
//!    round-trip would add a third REQUEST and prove nothing more.
//! 3. **The response is not promoted to a Resource.** In RNS a long response to a REQUEST
//!    travels as a Resource automatically; we have no such thing, so the list is
//!    hard-limited to [`MAX_SYNC_IDS`] records. This is the ceiling of **one
//!    response**, not of one sync: `PKT-F10d-G1-SYNC-CAP` — the client, having received
//!    a full page, asks for the next one itself over the same Link, while pages
//!    remain ([`MAX_SYNC_ROUNDS`] — the ceiling of rounds). A separate field
//!    "how much is left" on the wire is deliberately absent, see [`MAX_SYNC_ROUNDS`].
//!
//! # Format (all constants are integer literals)
//!
//! REQUEST `data` (bin inside `min_packet::request::Request`):
//! ```text
//! [0]      0x01              payload version (PROP_SYNC_V1)
//! [1]      op                0x01 = LIST, 0x02 = WANT
//! [2..26]  dest_hash         ADDRESS_LEN = 24 bytes
//! WANT:    [26..28] u16 BE   count ≤ MAX_SYNC_IDS
//!          then count × 16B transient_id
//! ```
//! TASK-594, mailboxes: `op` `0x04` (list) and `0x05` (want) have the layout
//! of `0x01` and `0x02` with a pair's mailbox address in `dest_hash`; the node
//! asks no identity for them. `op` `0x03` asks what arrived:
//! ```text
//! [2..10]  epoch             the numbering the client's cursor belongs to
//! [10..18] u64 BE after      the client's cursor in it
//! ```
//! and is answered, when OK, with
//! ```text
//! [3..11]  epoch             the node's numbering
//! [11..19] u64 BE through    the cursor after this page
//! [19]     more              0x01 = mailbox envelopes remain after `through`
//! [20..22] u16 BE count ≤ MAX_MAILBOX_PREFIXES, then count × 8B address prefix
//! ```
//!
//! RESPONSE `response` (bin inside `min_packet::request::Response`):
//! ```text
//! [0]      0x01              version
//! [1]      op                which request is answered (self-describing)
//! [2]      status            0x00 OK, otherwise a refusal code
//! LIST-OK: [3..5] u16 BE count, then count × (16B transient_id ‖ u32 BE size)
//! WANT-OK: [3..5] u16 BE     how many envelopes the node will send as a Resource
//! refusal: body is empty, or (TASK-824) says when to come back:
//!          [3] 0x01              not until something changes
//!          [3] 0x02, [4..6] u16 BE  not before this many seconds
//! ```
//!
//! TASK-824: the "when to come back" of a refusal rides under the same
//! Link encryption as the rest of the answer. A node from before it sends
//! the empty body, and its client keeps the pauses it had. A client from
//! before it reads the two forms as trailing bytes, a decode failure — the
//! same `Failed` and the same pauses a refusal gave it.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

/// The request path — the same as LXMF (`LXMPeer.MESSAGE_GET_PATH`).
pub const SYNC_PATH: &[u8] = b"/get";

/// The width of `transient_id` on the wire. The live ingest alone
/// ([`crate::propagation::ingest_propagation_envelope`]) puts the first
/// 16 bytes of `SHA-256(envelope)`. The dead batch path put 32 bytes
/// (`min_lxmf::transient_id`); the legacy of such rows was recomputed by a migration
/// `0026_propagation_transient_id_cutover` (`PROP-SYNC-LEGACY-TID`).
pub const TRANSIENT_ID_LEN: usize = 16;

/// The width the SQL cutover was written for must match the protocol one:
/// inside the migration there is a literal `16`, and the SQL compiler does not read it. A change
/// of [`TRANSIENT_ID_LEN`] without a new migration breaks the build HERE — otherwise the old
/// `DELETE … WHERE length(transient_id) <> 16` would wipe, on a fresh DB, rows that are
/// already correct, and it would show up as a vanished queue.
const _: () = assert!(
    TRANSIENT_ID_LEN == min_store::TRANSIENT_ID_LEN_AT_MIGRATION_0026,
    "transient_id width changed: `0026_propagation_transient_id_cutover.sql` was written for the \
        old one and will delete correct rows — add a new cutover migration"
);

/// Payload version. Not a flag: a change of the field set changes the length, and parsing
/// a new payload with old code is impossible (the same trick as `ver=4` for the envelope).
const PROP_SYNC_V1: u8 = 0x01;

/// The ceiling on the number of `transient_id`s in one request/response.
///
/// Not "just in case", but arithmetic: REQUEST/RESPONSE travel **in one
/// packet** over the Link (we have no Resource promotion of a response), and the budget of the
/// packet is `min_packet::mtu::ORIGINATOR_WIRE_MAX` = 499 B, of which the Link
/// header is 19 B, the AEAD envelope 41 B and the msgpack wrapper of REQUEST ≈ 31 B.
/// Leaves ≈ 408 B; a list record is 20 B (16 + 4), a want record 16 B.
/// 16 records = 320 B of list ⇒ fits with margin in either form.
/// The rest of the queue the client takes on the next page ([`MAX_SYNC_ROUNDS`]).
pub const MAX_SYNC_IDS: usize = 16;

/// `PKT-F10d-G1-SYNC-CAP`: the ceiling of pages (`list → bodies`) per sync.
///
/// # Why a continuation, and not a "remaining" field on the wire
///
/// There is no `remaining` field in [`SyncResponse`], and adding one **cannot** be done cheaply:
/// both decoders require the exact end of the buffer (`expect_eof`), so an extra
/// byte in the response breaks the OLD client (`Decode("trailing bytes")` →
/// `Failed`), and an extra byte in the request breaks the old node. It is done compatibly
/// only via a new `op` with a fallback to `InvalidData`, that is, by an extra
/// round-trip against every old node — for the sake of a number that the continuation
/// makes unnecessary: the client learns about the remainder by asking for the next page.
/// Therefore the bytes on the wire did not change in either direction.
///
/// # Where exactly this number comes from
///
/// It limits not "how much mail there is", but **how many transfers may
/// fly at once**. The next page is requested in response to the
/// `want`, that is, WITHOUT waiting for the bodies: there is nothing to wait for — the incoming
/// Resource has no `transient_id` written down, and the client cannot match it to a page.
/// So in the worst case (a slow Link, not one proof has arrived yet)
/// one Link carries `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` = 144 transfers. Before the
/// continuation the ceiling was 16 — exactly one page; 144 is a deliberate price for the queue
/// deeper than one response arriving by itself, and it is also what keeps it from 1024,
/// where a "generous" ceiling would go.
///
/// # Why a ceiling exists at all
///
/// The continuation is finite in itself: a round that brought NOT ONE new
/// `transient_id` finishes the sync (an old node that does not advance the page looks the same).
/// But a hostile node can emit an endless stream
/// of invented ids — there are no bodies behind them, but there will be rounds. The ceiling
/// limits this work too, by the same number.
///
/// Queues deeper than 144 envelopes exist: the default per-recipient ceiling
/// is 4 MiB (`config::DEFAULT_MAX_QUEUE_BYTES_PER_DEST`), and a `ver=3`
/// envelope is never under ~1.6 KiB (it carries an ML-KEM-1024 ciphertext,
/// 1568 B), so up to ~2600 of them. The remainder is taken by a continuation
/// sync [`crate::sync_debt::SYNC_CONTINUE_AFTER_CAP`] later
/// (`PROP-SYNC-PASS-CAP`): the cap bounds one Link's in-flight transfers, not
/// how much mail is taken.
pub const MAX_SYNC_ROUNDS: u32 = 8;

/// TASK-594: the ceiling of address prefixes in one answer to [`SyncOp::New`].
/// The same packet arithmetic as [`MAX_SYNC_IDS`]: 22 B of header and
/// 40 × 8 B of prefixes are 342 B of the ≈ 384 B a response has.
pub const MAX_MAILBOX_PREFIXES: usize = 40;

/// TASK-594: the ceiling of [`SyncOp::New`] pages one sync reads. A node
/// cannot keep a client reading for ever; a queue deeper than this is read
/// on by the continuation sync, as with [`MAX_SYNC_ROUNDS`].
pub const MAX_NEW_ROUNDS: u32 = 64;

/// Width of the name of a node's numbering.
pub const EPOCH_LEN: usize = min_store::propagation::MAILBOX_EPOCH_LEN;

/// Width of the listed part of a mailbox address.
pub const PREFIX_LEN: usize = min_crypto::rendezvous::MAILBOX_PREFIX_LEN;

/// What the client asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOp {
    /// "What is there for me?" — the answer is a list of `(transient_id, size)`.
    List,
    /// "Send these" — the answer is a counter; the bodies travel as a Resource.
    Want,
    /// TASK-594: "which mailboxes got mail after my cursor?" — the answer is
    /// a page of mailbox address prefixes. Asks no identity.
    New,
    /// TASK-594: [`SyncOp::List`] of a mailbox, opened by naming its address.
    MailboxList,
    /// TASK-594: [`SyncOp::Want`] from a mailbox.
    MailboxWant,
    /// TASK-618: "erase these envelopes of the mailbox": the delete keys of
    /// the envelopes the recipient opened. The answer is how many went.
    MailboxDone,
}

/// TASK-618: width of a delete key in [`SyncOp::MailboxDone`].
pub const DELETE_KEY_LEN: usize = min_crypto::propagation::MAILBOX_DELETE_KEY_LEN;

impl SyncOp {
    fn to_byte(self) -> u8 {
        match self {
            SyncOp::List => 0x01,
            SyncOp::Want => 0x02,
            SyncOp::New => 0x03,
            SyncOp::MailboxList => 0x04,
            SyncOp::MailboxWant => 0x05,
            SyncOp::MailboxDone => 0x06,
        }
    }

    /// The op lists a queue: an addressed one or a mailbox.
    pub fn is_list(self) -> bool {
        matches!(self, SyncOp::List | SyncOp::MailboxList)
    }

    /// The op asks for bodies.
    pub fn is_want(self) -> bool {
        matches!(self, SyncOp::Want | SyncOp::MailboxWant)
    }

    /// The op is answered by knowledge of a mailbox address, not by identity.
    pub fn is_mailbox(self) -> bool {
        matches!(
            self,
            SyncOp::MailboxList | SyncOp::MailboxWant | SyncOp::MailboxDone
        )
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(SyncOp::List),
            0x02 => Some(SyncOp::Want),
            0x03 => Some(SyncOp::New),
            0x04 => Some(SyncOp::MailboxList),
            0x05 => Some(SyncOp::MailboxWant),
            0x06 => Some(SyncOp::MailboxDone),
            _ => None,
        }
    }
}

/// The outcome of a request on the node's side. The numbers are the same as LXMF's
/// (`LXMPeer.py:24-30`): if the implementations diverged, the same refusal would be read
/// with two different codes, and there would be nothing to check them against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    /// The request was served.
    Ok,
    /// The client did not identify via `LINKIDENTIFY`: the node does not know whose mail to give.
    NoIdentity,
    /// The client identified itself, but the declared address is not its own.
    NoAccess,
    /// The payload was not parsed / the ceilings were violated.
    InvalidData,
    /// The node does not know this address (no card) ⇒ ownership cannot be checked.
    NotFound,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: too many refusals in a row from this
    /// identity — the node temporarily answers `0xF6`. `LXMPeer.ERROR_THROTTLED`.
    Throttled,
}

impl SyncStatus {
    /// `pub(crate)` for `crate::propagation::offer`: `/offer` answers with the same
    /// numbers, and a second table of them would be a second place to get
    /// them wrong.
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            SyncStatus::Ok => 0x00,
            SyncStatus::NoIdentity => 0xF0,
            SyncStatus::NoAccess => 0xF1,
            SyncStatus::InvalidData => 0xF4,
            SyncStatus::Throttled => 0xF6,
            SyncStatus::NotFound => 0xFD,
        }
    }

    /// See [`Self::to_byte`] for why this is `pub(crate)`.
    pub(crate) fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(SyncStatus::Ok),
            0xF0 => Some(SyncStatus::NoIdentity),
            0xF1 => Some(SyncStatus::NoAccess),
            0xF4 => Some(SyncStatus::InvalidData),
            0xF6 => Some(SyncStatus::Throttled),
            0xFD => Some(SyncStatus::NotFound),
            _ => None,
        }
    }

    /// `PKT-F10d-G1-NOTFOUND`: what the user should DO with this refusal.
    ///
    /// Outwardly the refusal goes out as text in `PropagationSyncStatus::Failed{reason}`, and
    /// from there into the `reason` field of the FFI event. Before that there stood
    /// `format!("the node refused: {status:?}")`, that is, the Rust variant name:
    /// `NotFound` in the UI reads as "a refusal without a reason", although the reason
    /// is known exactly and is cured by one action — an announce.
    ///
    /// The machine contract is not touched: `state` remains `"failed"`
    /// (`min-ffi/src/lib.rs`, "stable strings" — Kotlin matches on them),
    /// only the human-readable field changes.
    pub fn reason(self) -> &'static str {
        match self {
            SyncStatus::Ok => "node served the request",
            SyncStatus::NoIdentity => {
                "node did not accept LINKIDENTIFY: identification failed — retry the sync"
            }
            SyncStatus::NoAccess => {
                "the node knows this address with other keys — the claimed address is not yours"
            }
            SyncStatus::InvalidData => {
                "node could not parse the request — it probably runs another protocol version"
            }
            SyncStatus::NotFound => {
                "node does not know your address: announce yourself and retry the sync"
            }
            SyncStatus::Throttled => {
                "node temporarily throttled you for repeated refusals — wait and retry"
            }
        }
    }
}

/// TASK-824: when a refused client may come back, as the node says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comeback {
    /// Not until something changes: the node's announce, the node chosen in
    /// the settings, or the app's start.
    Never,
    /// Not before this many seconds from the answer.
    AfterSecs(u16),
}

impl Comeback {
    const NEVER: u8 = 0x01;
    const AFTER: u8 = 0x02;
}

#[cfg(any(test, feature = "test-utils"))]
thread_local! {
    /// TASK-824 measurement lever: the nodes run on this thread answer their
    /// refusals with the empty body, as a node from before TASK-824 does, so
    /// a scene can show what its clients do. Per thread, not per process: a
    /// scene's nodes run on the thread of its single-threaded runtime, and
    /// tests that share a binary under `cargo test` run on threads of their
    /// own. Behind `test-utils`: without it the lever does not exist and a
    /// node says when to come back.
    static REFUSALS_NAME_NO_COMEBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// See [`REFUSALS_NAME_NO_COMEBACK`].
#[cfg(any(test, feature = "test-utils"))]
pub fn set_refusals_name_no_comeback_measurement(on: bool) {
    REFUSALS_NAME_NO_COMEBACK.with(|lever| lever.set(on));
}

/// What a node puts on the wire for `comeback`: the measurement lever may
/// drop it.
pub(crate) fn comeback_on_the_wire(comeback: Option<Comeback>) -> Option<Comeback> {
    #[cfg(any(test, feature = "test-utils"))]
    if REFUSALS_NAME_NO_COMEBACK.with(std::cell::Cell::get) {
        return None;
    }
    comeback
}

/// Failure to decode a propagation-sync request or response.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SyncCodecError {
    /// The payload is truncated, has trailing bytes, or carries an unknown
    /// version, op, status or an over-cap count; the text names which.
    #[error("propagation-sync payload decode failed: {0}")]
    Decode(String),
}

/// One available record in the response to [`SyncOp::List`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncEntry {
    /// The envelope's id on the node, see [`TRANSIENT_ID_LEN`].
    pub transient_id: [u8; TRANSIENT_ID_LEN],
    /// The size of the envelope in bytes (the client decides what to pull first).
    pub size: u32,
}

/// The client's request to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    /// Whether the client asks for the list or for bodies.
    pub op: SyncOp,
    /// The address whose mail the client takes. The node **must** verify
    /// ownership (see `node.rs::authorize_sync_dest`): the address by itself is
    /// a claim, not a proof.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The requested envelopes ([`SyncOp::Want`]); for [`SyncOp::List`] it is empty.
    pub want: Vec<[u8; TRANSIENT_ID_LEN]>,
    /// [`SyncOp::New`]: the numbering `after` belongs to; zero otherwise.
    pub epoch: [u8; EPOCH_LEN],
    /// [`SyncOp::New`]: the client's cursor; zero otherwise.
    pub after: u64,
    /// [`SyncOp::MailboxDone`]: the delete keys; empty otherwise.
    pub delete_keys: Vec<[u8; DELETE_KEY_LEN]>,
}

impl SyncRequest {
    /// A request for the list "what is there for me".
    pub fn list(dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self::of(SyncOp::List, dest_hash, Vec::new())
    }

    fn of(op: SyncOp, dest_hash: [u8; ADDRESS_LEN], want: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        let mut want = want;
        want.truncate(MAX_SYNC_IDS);
        Self {
            op,
            dest_hash,
            want,
            epoch: [0; EPOCH_LEN],
            after: 0,
            delete_keys: Vec::new(),
        }
    }

    /// TASK-618: erase the envelopes of `mailbox` these keys belong to;
    /// `keys` is cut to [`MAX_SYNC_IDS`], as `want` is.
    pub fn mailbox_done(mailbox: [u8; ADDRESS_LEN], keys: Vec<[u8; DELETE_KEY_LEN]>) -> Self {
        let mut keys = keys;
        keys.truncate(MAX_SYNC_IDS);
        Self {
            delete_keys: keys,
            ..Self::of(SyncOp::MailboxDone, mailbox, Vec::new())
        }
    }

    /// TASK-594: what arrived in mailboxes after cursor `after` of numbering
    /// `epoch`. A client that never asked this node sends zeros.
    pub fn new_since(epoch: [u8; EPOCH_LEN], after: u64) -> Self {
        Self {
            epoch,
            after,
            ..Self::of(SyncOp::New, [0; ADDRESS_LEN], Vec::new())
        }
    }

    /// TASK-594: the list of mailbox `mailbox`.
    pub fn mailbox_list(mailbox: [u8; ADDRESS_LEN]) -> Self {
        Self::of(SyncOp::MailboxList, mailbox, Vec::new())
    }

    /// TASK-594: bodies from mailbox `mailbox`.
    pub fn mailbox_want(mailbox: [u8; ADDRESS_LEN], want: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        Self::of(SyncOp::MailboxWant, mailbox, want)
    }

    /// The same question about the same queue as `self` asks, as a list.
    pub fn list_again(&self) -> Self {
        let op = if self.op.is_mailbox() {
            SyncOp::MailboxList
        } else {
            SyncOp::List
        };
        Self::of(op, self.dest_hash, Vec::new())
    }

    /// Bodies `want` from the queue `self` listed.
    pub fn want_from(&self, want: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        let op = if self.op.is_mailbox() {
            SyncOp::MailboxWant
        } else {
            SyncOp::Want
        };
        Self::of(op, self.dest_hash, want)
    }

    /// A request for bodies. `want` is truncated to [`MAX_SYNC_IDS`] — the packet ceiling
    /// is cut HERE, not in the caller: otherwise each caller would count
    /// it anew and would one day count it differently.
    pub fn want(dest_hash: [u8; ADDRESS_LEN], want: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        Self::of(SyncOp::Want, dest_hash, want)
    }

    /// Serialize to the wire payload; `want` is written only for [`SyncOp::Want`],
    /// capped at [`MAX_SYNC_IDS`].
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + ADDRESS_LEN + 2 + self.want.len() * TRANSIENT_ID_LEN);
        out.push(PROP_SYNC_V1);
        out.push(self.op.to_byte());
        if self.op == SyncOp::New {
            out.extend_from_slice(&self.epoch);
            out.extend_from_slice(&self.after.to_be_bytes());
            return out;
        }
        out.extend_from_slice(&self.dest_hash);
        if self.op.is_want() {
            let n = self.want.len().min(MAX_SYNC_IDS);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            for tid in &self.want[..n] {
                out.extend_from_slice(tid);
            }
        }
        if self.op == SyncOp::MailboxDone {
            let n = self.delete_keys.len().min(MAX_SYNC_IDS);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            for key in &self.delete_keys[..n] {
                out.extend_from_slice(key);
            }
        }
        out
    }

    /// Read ONLY the `op`, without parsing the rest.
    ///
    /// This is needed exactly for the refusal: on an unreadable payload the node must answer
    /// `InvalidData`, and the response is self-describing — it has an `op` field. Without
    /// the peek one would have to substitute an arbitrary value there, that is,
    /// lie to the client about which request this is a response to.
    pub fn peek_op(buf: &[u8]) -> Option<SyncOp> {
        if buf.len() < 2 || buf[0] != PROP_SYNC_V1 {
            return None;
        }
        SyncOp::from_byte(buf[1])
    }

    /// Parse a request payload; refuses a count over [`MAX_SYNC_IDS`] and trailing bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, SyncCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let op = SyncOp::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown op".into()))?;
        if op == SyncOp::New {
            let epoch = cur.epoch()?;
            let after = cur.u64()?;
            cur.expect_eof()?;
            return Ok(Self::new_since(epoch, after));
        }
        let dest_hash = cur.address()?;
        let mut want = Vec::new();
        if op.is_want() {
            let n = cur.u16()? as usize;
            if n > MAX_SYNC_IDS {
                return Err(SyncCodecError::Decode(format!(
                    "want count {n} > cap {MAX_SYNC_IDS}"
                )));
            }
            for _ in 0..n {
                want.push(cur.transient_id()?);
            }
        }
        if op == SyncOp::MailboxDone {
            let n = cur.u16()? as usize;
            if n > MAX_SYNC_IDS {
                return Err(SyncCodecError::Decode(format!(
                    "delete key count {n} > cap {MAX_SYNC_IDS}"
                )));
            }
            let mut keys = Vec::with_capacity(n);
            for _ in 0..n {
                let mut key = [0u8; DELETE_KEY_LEN];
                key.copy_from_slice(cur.take(DELETE_KEY_LEN)?);
                keys.push(key);
            }
            cur.expect_eof()?;
            return Ok(Self::mailbox_done(dest_hash, keys));
        }
        cur.expect_eof()?;
        Ok(Self::of(op, dest_hash, want))
    }
}

/// The node's response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncResponse {
    /// Which request is answered — the response is self-describing, so that the client does not
    /// have to remember the op by `request_id` (and not mix it up with two
    /// requests in flight).
    pub op: SyncOp,
    /// Whether the node served the request; any other status carries no body.
    pub status: SyncStatus,
    /// [`SyncOp::List`]: what lies on the node. Otherwise empty.
    pub entries: Vec<SyncEntry>,
    /// [`SyncOp::Want`]: how many envelopes the node will send as a Resource.
    pub accepted: u16,
    /// [`SyncOp::New`]: the page of mailbox prefixes; `None` otherwise.
    pub news: Option<MailboxNews>,
    /// TASK-824: a refusal's word on when to come back; `None` from a node
    /// that says nothing, and always on a served request.
    pub comeback: Option<Comeback>,
}

/// TASK-594: the node's answer to [`SyncOp::New`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxNews {
    /// The node's numbering.
    pub epoch: [u8; EPOCH_LEN],
    /// The cursor after this page.
    pub through: u64,
    /// Mailbox envelopes remain after `through`.
    pub more: bool,
    /// The listed part of the mailbox address of each envelope on the page.
    pub prefixes: Vec<[u8; PREFIX_LEN]>,
}

impl SyncResponse {
    /// Refusal: the body is empty, the reason is in the status.
    pub fn error(op: SyncOp, status: SyncStatus) -> Self {
        Self {
            op,
            status,
            entries: Vec::new(),
            accepted: 0,
            news: None,
            comeback: None,
        }
    }

    /// TASK-824: a refusal that says when to come back.
    pub fn refusal(op: SyncOp, status: SyncStatus, comeback: Option<Comeback>) -> Self {
        Self {
            comeback,
            ..Self::error(op, status)
        }
    }

    /// TASK-594: the answer to [`SyncOp::New`]; `prefixes` is cut to
    /// [`MAX_MAILBOX_PREFIXES`].
    pub fn news(news: MailboxNews) -> Self {
        let mut news = news;
        news.prefixes.truncate(MAX_MAILBOX_PREFIXES);
        Self {
            news: Some(news),
            ..Self::error(SyncOp::New, SyncStatus::Ok)
        }
    }

    /// The answer to a list of either kind, named by the request's `op`.
    pub fn list_for(op: SyncOp, entries: Vec<SyncEntry>) -> Self {
        Self {
            op,
            ..Self::list(entries)
        }
    }

    /// The answer to a want of either kind, named by the request's `op`.
    pub fn accepted_for(op: SyncOp, n: u16) -> Self {
        Self {
            op,
            ..Self::accepted(n)
        }
    }

    /// The response to a list. Truncated to [`MAX_SYNC_IDS`] for the same reason
    /// as `want`.
    pub fn list(entries: Vec<SyncEntry>) -> Self {
        let mut entries = entries;
        entries.truncate(MAX_SYNC_IDS);
        Self {
            op: SyncOp::List,
            status: SyncStatus::Ok,
            entries,
            accepted: 0,
            news: None,
            comeback: None,
        }
    }

    /// The response to want: how many bodies will go.
    pub fn accepted(n: u16) -> Self {
        Self {
            op: SyncOp::Want,
            status: SyncStatus::Ok,
            entries: Vec::new(),
            accepted: n,
            news: None,
            comeback: None,
        }
    }

    /// Serialize to the wire payload; a non-`Ok` status is written with no
    /// body but its [`Comeback`], if any.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.entries.len() * (TRANSIENT_ID_LEN + 4));
        out.push(PROP_SYNC_V1);
        out.push(self.op.to_byte());
        out.push(self.status.to_byte());
        if self.status != SyncStatus::Ok {
            match self.comeback {
                None => {}
                Some(Comeback::Never) => out.push(Comeback::NEVER),
                Some(Comeback::AfterSecs(secs)) => {
                    out.push(Comeback::AFTER);
                    out.extend_from_slice(&secs.to_be_bytes());
                }
            }
            return out;
        }
        match self.op {
            SyncOp::List | SyncOp::MailboxList => {
                let n = self.entries.len().min(MAX_SYNC_IDS);
                out.extend_from_slice(&(n as u16).to_be_bytes());
                for e in &self.entries[..n] {
                    out.extend_from_slice(&e.transient_id);
                    out.extend_from_slice(&e.size.to_be_bytes());
                }
            }
            SyncOp::Want | SyncOp::MailboxWant | SyncOp::MailboxDone => {
                out.extend_from_slice(&self.accepted.to_be_bytes())
            }
            SyncOp::New => {
                let empty = MailboxNews {
                    epoch: [0; EPOCH_LEN],
                    through: 0,
                    more: false,
                    prefixes: Vec::new(),
                };
                let news = self.news.as_ref().unwrap_or(&empty);
                out.extend_from_slice(&news.epoch);
                out.extend_from_slice(&news.through.to_be_bytes());
                out.push(u8::from(news.more));
                let n = news.prefixes.len().min(MAX_MAILBOX_PREFIXES);
                out.extend_from_slice(&(n as u16).to_be_bytes());
                for prefix in &news.prefixes[..n] {
                    out.extend_from_slice(prefix);
                }
            }
        }
        out
    }

    /// Parse a response payload; refuses a count over [`MAX_SYNC_IDS`] and trailing bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, SyncCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let op = SyncOp::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown op".into()))?;
        let status = SyncStatus::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown status".into()))?;
        if status != SyncStatus::Ok {
            let comeback = if cur.pos == cur.buf.len() {
                None
            } else {
                match cur.byte()? {
                    Comeback::NEVER => Some(Comeback::Never),
                    Comeback::AFTER => Some(Comeback::AfterSecs(cur.u16()?)),
                    b => return Err(SyncCodecError::Decode(format!("comeback 0x{b:02X}"))),
                }
            };
            cur.expect_eof()?;
            return Ok(Self::refusal(op, status, comeback));
        }
        let mut entries = Vec::new();
        let mut accepted = 0u16;
        let mut news = None;
        match op {
            SyncOp::New => {
                let epoch = cur.epoch()?;
                let through = cur.u64()?;
                let more = match cur.byte()? {
                    0x00 => false,
                    0x01 => true,
                    b => return Err(SyncCodecError::Decode(format!("more flag 0x{b:02X}"))),
                };
                let n = cur.u16()? as usize;
                if n > MAX_MAILBOX_PREFIXES {
                    return Err(SyncCodecError::Decode(format!(
                        "prefix count {n} > cap {MAX_MAILBOX_PREFIXES}"
                    )));
                }
                let mut prefixes = Vec::with_capacity(n);
                for _ in 0..n {
                    prefixes.push(cur.prefix()?);
                }
                news = Some(MailboxNews {
                    epoch,
                    through,
                    more,
                    prefixes,
                });
            }
            SyncOp::List | SyncOp::MailboxList => {
                let n = cur.u16()? as usize;
                if n > MAX_SYNC_IDS {
                    return Err(SyncCodecError::Decode(format!(
                        "list count {n} > cap {MAX_SYNC_IDS}"
                    )));
                }
                for _ in 0..n {
                    let transient_id = cur.transient_id()?;
                    let size = cur.u32()?;
                    entries.push(SyncEntry { transient_id, size });
                }
            }
            SyncOp::Want | SyncOp::MailboxWant | SyncOp::MailboxDone => accepted = cur.u16()?,
        }
        cur.expect_eof()?;
        Ok(Self {
            op,
            status,
            entries,
            accepted,
            news,
            comeback: None,
        })
    }
}

/// `request_path_hash` for [`SYNC_PATH`] — `SHA-256("/get")[:16]`, mirror
/// `RNS.Identity.truncated_hash` (`Identity.py:360-367`).
pub fn sync_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(SYNC_PATH)
}

// ───────────────────────────── cursor primitives ─────────────────────────────

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SyncCodecError> {
        if self.pos + n > self.buf.len() {
            return Err(SyncCodecError::Decode(format!(
                "truncated: need {n} at {}, have {}",
                self.pos,
                self.buf.len()
            )));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, SyncCodecError> {
        Ok(self.take(1)?[0])
    }

    fn expect_version(&mut self) -> Result<(), SyncCodecError> {
        let v = self.byte()?;
        if v != PROP_SYNC_V1 {
            return Err(SyncCodecError::Decode(format!("unknown version 0x{v:02X}")));
        }
        Ok(())
    }

    fn u16(&mut self) -> Result<u16, SyncCodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, SyncCodecError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, SyncCodecError> {
        let b = self.take(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(b);
        Ok(u64::from_be_bytes(out))
    }

    fn epoch(&mut self) -> Result<[u8; EPOCH_LEN], SyncCodecError> {
        let b = self.take(EPOCH_LEN)?;
        let mut out = [0u8; EPOCH_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn prefix(&mut self) -> Result<[u8; PREFIX_LEN], SyncCodecError> {
        let b = self.take(PREFIX_LEN)?;
        let mut out = [0u8; PREFIX_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn address(&mut self) -> Result<[u8; ADDRESS_LEN], SyncCodecError> {
        let b = self.take(ADDRESS_LEN)?;
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn transient_id(&mut self) -> Result<[u8; TRANSIENT_ID_LEN], SyncCodecError> {
        let b = self.take(TRANSIENT_ID_LEN)?;
        let mut out = [0u8; TRANSIENT_ID_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn expect_eof(&mut self) -> Result<(), SyncCodecError> {
        if self.pos != self.buf.len() {
            return Err(SyncCodecError::Decode(format!(
                "trailing bytes: {} != {}",
                self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path matches LXMF byte for byte. The golden was computed **outside Rust**
    /// (`python3 -c "hashlib.sha256(b'/get').hexdigest()[:32]"`) — otherwise
    /// the check would be circular: the same function would be checked against itself.
    #[test]
    fn sync_path_hash_matches_lxmf_message_get_path() {
        assert_eq!(SYNC_PATH, b"/get");
        assert_eq!(
            hex::encode(sync_path_hash()),
            "9dc1a72883468f57fed571e796e9ce98"
        );
    }

    /// Golden bytes of the LIST request: version, op, address — and nothing more.
    #[test]
    fn golden_list_request_bytes() {
        let req = SyncRequest::list([0xAB; ADDRESS_LEN]);
        let mut want = vec![0x01, 0x01];
        want.extend_from_slice(&[0xAB; ADDRESS_LEN]);
        assert_eq!(req.encode(), want);
        assert_eq!(req.encode().len(), 2 + ADDRESS_LEN);
        assert_eq!(SyncRequest::decode(&req.encode()).unwrap(), req);
    }

    #[test]
    fn golden_want_request_bytes() {
        let req = SyncRequest::want([0x11; ADDRESS_LEN], vec![[0x22; 16], [0x33; 16]]);
        let mut want = vec![0x01, 0x02];
        want.extend_from_slice(&[0x11; ADDRESS_LEN]);
        want.extend_from_slice(&[0x00, 0x02]);
        want.extend_from_slice(&[0x22; 16]);
        want.extend_from_slice(&[0x33; 16]);
        assert_eq!(req.encode(), want);
        assert_eq!(SyncRequest::decode(&want).unwrap(), req);
    }

    #[test]
    fn golden_list_response_bytes() {
        let resp = SyncResponse::list(vec![SyncEntry {
            transient_id: [0x44; 16],
            size: 0x0102_0304,
        }]);
        let mut want = vec![0x01, 0x01, 0x00, 0x00, 0x01];
        want.extend_from_slice(&[0x44; 16]);
        want.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(resp.encode(), want);
        assert_eq!(SyncResponse::decode(&want).unwrap(), resp);
    }

    #[test]
    fn golden_accepted_response_bytes() {
        let resp = SyncResponse::accepted(3);
        assert_eq!(resp.encode(), vec![0x01, 0x02, 0x00, 0x00, 0x03]);
        assert_eq!(SyncResponse::decode(&resp.encode()).unwrap(), resp);
    }

    /// `PKT-F10d-G1-NOTFOUND`: the refusal must say WHAT TO DO. The text
    /// is checked exactly, not "a non-empty string": it is exactly that which goes to the UI.
    #[test]
    fn notfound_tells_the_user_to_announce() {
        assert_eq!(
            SyncStatus::NotFound.reason(),
            "node does not know your address: announce yourself and retry the sync"
        );
        // Four refusals — four DIFFERENT texts: if they matched, the UI would stop
        // distinguishing the causes, which is what all this was for.
        let mut reasons: Vec<&str> = [
            SyncStatus::NoIdentity,
            SyncStatus::NoAccess,
            SyncStatus::InvalidData,
            SyncStatus::NotFound,
        ]
        .iter()
        .map(|s| s.reason())
        .collect();
        reasons.sort_unstable();
        reasons.dedup();
        assert_eq!(reasons.len(), 4);
    }

    /// The refusal codes are the same numbers as `LXMPeer` (`LXMPeer.py:24-30`).
    #[test]
    fn error_codes_match_lxmf_numbers() {
        for (status, byte) in [
            (SyncStatus::NoIdentity, 0xF0u8),
            (SyncStatus::NoAccess, 0xF1),
            (SyncStatus::InvalidData, 0xF4),
            (SyncStatus::NotFound, 0xFD),
        ] {
            let resp = SyncResponse::error(SyncOp::List, status);
            assert_eq!(resp.encode(), vec![0x01, 0x01, byte], "status {status:?}");
            assert_eq!(SyncResponse::decode(&resp.encode()).unwrap(), resp);
        }
    }

    /// TASK-824: a refusal says when to come back after its status, and a
    /// refusal with an empty body — a node from before — says nothing.
    #[test]
    fn a_refusal_carries_when_to_come_back() {
        for (comeback, tail) in [
            (None, vec![]),
            (Some(Comeback::Never), vec![0x01]),
            (Some(Comeback::AfterSecs(600)), vec![0x02, 0x02, 0x58]),
        ] {
            let resp = SyncResponse::refusal(SyncOp::List, SyncStatus::Throttled, comeback);
            let mut wire = vec![0x01, 0x01, 0xF6];
            wire.extend_from_slice(&tail);
            assert_eq!(resp.encode(), wire, "{comeback:?}");
            assert_eq!(SyncResponse::decode(&wire).unwrap(), resp, "{comeback:?}");
        }
        for bad in [
            &[0x01, 0x01, 0xF6, 0x03][..],
            &[0x01, 0x01, 0xF6, 0x02, 0x00][..],
            &[0x01, 0x01, 0xF6, 0x01, 0x00][..],
        ] {
            assert!(SyncResponse::decode(bad).is_err(), "{bad:02X?}");
        }
    }

    /// The ceiling is cut by the codec, not by the caller: 40 requested ids
    /// turn into 16 both on the wire and after the round-trip.
    #[test]
    fn want_is_capped_at_max_sync_ids() {
        let ids: Vec<[u8; 16]> = (0..40u8).map(|i| [i; 16]).collect();
        let req = SyncRequest::want([0x01; ADDRESS_LEN], ids);
        assert_eq!(req.want.len(), MAX_SYNC_IDS);
        let back = SyncRequest::decode(&req.encode()).unwrap();
        assert_eq!(back.want.len(), MAX_SYNC_IDS);
    }

    /// A declared count above the ceiling is a parse refusal, not an allocation by
    /// a foreign number (`n` came from the wire).
    #[test]
    fn oversized_count_is_rejected_not_allocated() {
        let mut buf = vec![0x01, 0x02];
        buf.extend_from_slice(&[0x00; ADDRESS_LEN]);
        buf.extend_from_slice(&[0xFF, 0xFF]);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    #[test]
    fn unknown_version_is_rejected() {
        let mut buf = vec![0x02, 0x01];
        buf.extend_from_slice(&[0x00; ADDRESS_LEN]);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut buf = SyncRequest::list([0x07; ADDRESS_LEN]).encode();
        buf.push(0xEE);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    /// The full list (the ceiling) must fit into one packet — otherwise the sync
    /// would "work" exactly up to the point the queue fills up.
    #[test]
    fn full_list_response_fits_one_link_packet() {
        let entries: Vec<SyncEntry> = (0..MAX_SYNC_IDS as u8)
            .map(|i| SyncEntry {
                transient_id: [i; 16],
                size: 4096,
            })
            .collect();
        let payload = SyncResponse::list(entries).encode();
        let wire = min_packet::request::Response {
            request_id: [0; 16],
            response: Some(payload),
        }
        .pack();
        // Link header + AEAD envelope on top of the msgpack wrapper.
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(
            wire.len() <= budget,
            "full list {} B does not fit the packet budget {budget} B",
            wire.len()
        );
    }

    /// The same for the request: 16 want-ids + an address.
    #[test]
    fn full_want_request_fits_one_link_packet() {
        let ids: Vec<[u8; 16]> = (0..MAX_SYNC_IDS as u8).map(|i| [i; 16]).collect();
        let payload = SyncRequest::want([0x09; ADDRESS_LEN], ids).encode();
        let wire = min_packet::request::Request {
            time_s: 1_700_000_000.0,
            path_hash: sync_path_hash(),
            data: Some(payload),
        }
        .pack();
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(
            wire.len() <= budget,
            "full want {} B does not fit the packet budget {budget} B",
            wire.len()
        );
    }

    /// TASK-594: the three mailbox ops survive the wire, and the list and
    /// want of a mailbox differ from the addressed ones by the op alone.
    #[test]
    fn mailbox_ops_round_trip() {
        let since = SyncRequest::new_since([0xE1; EPOCH_LEN], 0x0102_0304_0506_0708);
        let wire = since.encode();
        assert_eq!(wire.len(), 2 + EPOCH_LEN + 8);
        assert_eq!(SyncRequest::decode(&wire).unwrap(), since);

        let mailbox = [0x5A; ADDRESS_LEN];
        let list = SyncRequest::mailbox_list(mailbox);
        assert_eq!(SyncRequest::decode(&list.encode()).unwrap(), list);
        assert_eq!(list.encode()[2..], SyncRequest::list(mailbox).encode()[2..]);
        let want = list.want_from(vec![[7; 16], [8; 16]]);
        assert_eq!(want.op, SyncOp::MailboxWant);
        assert_eq!(SyncRequest::decode(&want.encode()).unwrap(), want);
        assert_eq!(want.list_again(), list);
        assert_eq!(
            SyncRequest::list(mailbox).want_from(vec![[7; 16]]).op,
            SyncOp::Want
        );

        let news = SyncResponse::news(MailboxNews {
            epoch: [0xE1; EPOCH_LEN],
            through: 77,
            more: true,
            prefixes: vec![[1; PREFIX_LEN], [2; PREFIX_LEN]],
        });
        assert_eq!(SyncResponse::decode(&news.encode()).unwrap(), news);
        let listed = SyncResponse::list_for(
            SyncOp::MailboxList,
            vec![SyncEntry {
                transient_id: [3; 16],
                size: 9,
            }],
        );
        assert_eq!(SyncResponse::decode(&listed.encode()).unwrap(), listed);
        let accepted = SyncResponse::accepted_for(SyncOp::MailboxWant, 2);
        assert_eq!(SyncResponse::decode(&accepted.encode()).unwrap(), accepted);
    }

    /// TASK-618: the delete keys of a mailbox survive the wire, a full set
    /// fits one packet, and a longer one is refused rather than allocated.
    #[test]
    fn mailbox_done_round_trips_and_fits_one_link_packet() {
        let keys: Vec<[u8; DELETE_KEY_LEN]> = (0..MAX_SYNC_IDS as u8).map(|i| [i; 16]).collect();
        let done = SyncRequest::mailbox_done([0x5A; ADDRESS_LEN], keys.clone());
        assert_eq!(done.op, SyncOp::MailboxDone);
        assert!(done.op.is_mailbox());
        let payload = done.encode();
        assert_eq!(SyncRequest::decode(&payload).unwrap(), done);
        let wire = min_packet::request::Request {
            time_s: 1_700_000_000.0,
            path_hash: sync_path_hash(),
            data: Some(payload.clone()),
        }
        .pack();
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(wire.len() <= budget, "{} B > {budget} B", wire.len());

        let mut over = payload;
        let n_at = 2 + ADDRESS_LEN;
        over[n_at..n_at + 2].copy_from_slice(&((MAX_SYNC_IDS + 1) as u16).to_be_bytes());
        over.extend_from_slice(&[0; DELETE_KEY_LEN]);
        assert!(SyncRequest::decode(&over).is_err());

        let cut = SyncRequest::mailbox_done([0x5A; ADDRESS_LEN], vec![[1; 16]; MAX_SYNC_IDS + 3]);
        assert_eq!(cut.delete_keys.len(), MAX_SYNC_IDS);
        let answer = SyncResponse::accepted_for(SyncOp::MailboxDone, 3);
        assert_eq!(SyncResponse::decode(&answer.encode()).unwrap(), answer);
    }

    /// A full page of prefixes fits one packet, and a longer one is refused
    /// rather than allocated.
    #[test]
    fn a_full_page_of_prefixes_fits_one_link_packet() {
        let news = MailboxNews {
            epoch: [0xE1; EPOCH_LEN],
            through: u64::MAX,
            more: true,
            prefixes: vec![[0xAB; PREFIX_LEN]; MAX_MAILBOX_PREFIXES + 5],
        };
        let payload = SyncResponse::news(news).encode();
        assert_eq!(
            SyncResponse::decode(&payload)
                .unwrap()
                .news
                .unwrap()
                .prefixes
                .len(),
            MAX_MAILBOX_PREFIXES
        );
        let wire = min_packet::request::Response {
            request_id: [0; 16],
            response: Some(payload.clone()),
        }
        .pack();
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(wire.len() <= budget, "{} B > {budget} B", wire.len());

        let mut over = payload;
        let count_at = 3 + EPOCH_LEN + 8 + 1;
        over[count_at..count_at + 2]
            .copy_from_slice(&((MAX_MAILBOX_PREFIXES + 1) as u16).to_be_bytes());
        assert!(SyncResponse::decode(&over).is_err());
    }
}
