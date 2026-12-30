// SPDX-License-Identifier: Apache-2.0
//! TASK-333: the receiver pulls a file's
//! sealed content from its sender, segment by segment, over a Link it
//! raised itself, and resumes where it stopped.
//!
//! - **Request.** A link request on path `min:file`, data
//!   `file_id ‖ segment: u32 BE`, and from the node that holds the file the
//!   pull key after them ([`encode_request`]).
//! - **Answer.** A Resource of [`SEGMENT_HEADER_LEN`] header bytes (the same
//!   `file_id ‖ segment`) and then the segment's sealed chunks as they sit
//!   on the sender's disk ([`encode_segment`]); or a link response with a
//!   refusal ([`Refusal`]). The header binds the answer to the question: a
//!   Resource that answers no outstanding request is refused.
//! - **Segment.** [`SEGMENT_CHUNKS`] sealed chunks, the most that fit one
//!   Resource segment with the header, so the Resource format does not change.
//!   The receiver writes a segment only after every chunk in it opened.
//!
//! The sender keeps nothing per transfer: it serves whatever segment is asked
//! by whoever its message went to. The receiver keeps the pull in the store
//! (`file_transfers`) and the in-flight question here ([`FilePulls`]).
//!
//! TASK-336: when the sender named a node to hold the file, the pull asks
//! the node the same questions over its propagation destination, the node
//! first (TASK-799). A failed or refused try goes to the other source next;
//! only a refusal from both ends the pull. The node is shown the file's pull
//! key and no address (TASK-935, `min_crypto::file_hold`).
//!
//! Sans-io: no transport, no clock, no store; time comes in as an argument.
//! The node half is `crate::node::file_pull`.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::Duration;

use min_crypto::file_hold::HOLD_KEY_LEN;
use min_crypto::file_seal::{
    chunk_count, sealed_chunk_offset, sealed_len, CHUNK_OVERHEAD, FILE_CHUNK_LEN, FILE_ID_LEN,
};
use min_identity::ADDRESS_LEN;
use min_packet::request::TRUNCATED_HASH_LEN;
use min_packet::LINK_ID_LEN;
use min_resource::consts::part_rtx_timeout_for_rtt;
use min_transport::TransportAddr;
use tokio::time::Instant;

/// The link request path of a pull.
pub const FILE_PATH: &[u8] = b"min:file";

/// The path hash requests carry.
pub fn file_path_hash() -> [u8; TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(FILE_PATH)
}

/// `file_id ‖ segment: u32 BE`: the request's data and the answer's header.
pub const SEGMENT_HEADER_LEN: usize = FILE_ID_LEN + 4;

/// Sealed chunks per segment: the most whole 64 KiB chunks that fit one
/// Resource segment beside the header (plan §3.3, `K`).
pub const SEGMENT_CHUNKS: u64 = 15;

const SEALED_CHUNK_LEN: u64 = FILE_CHUNK_LEN as u64 + CHUNK_OVERHEAD;
const MAX_SEGMENT: u64 = min_resource::consts::MAX_EFFICIENT_SIZE as u64;
const _: () = assert!(SEGMENT_HEADER_LEN as u64 + SEGMENT_CHUNKS * SEALED_CHUNK_LEN <= MAX_SEGMENT);
const _: () =
    assert!(SEGMENT_HEADER_LEN as u64 + (SEGMENT_CHUNKS + 1) * SEALED_CHUNK_LEN > MAX_SEGMENT);

/// How many pulls run at once. More would split the same links' airtime and
/// hold a segment of memory each.
pub const MAX_PULLS: usize = 2;

/// A pull whose answer has not come for this long is dropped and resumed
/// later on a new Link: the Link broke, or the sender went away.
pub const PULL_STALL: Duration = Duration::from_secs(120);

/// The pause before a dropped or failed pull of the same file is tried
/// again.
pub const PULL_RETRY: Duration = Duration::from_secs(30);

/// TASK-701: how many times in a row a pull whose Link went stale may
/// raise a new Link at once, with no segment written in between. One: a
/// Link whose path died under it (the wire dropped, the relay holds no path
/// for it) is replaced by one whose LinkRequest finds the path there is now.
/// A second Link that also goes silent before a segment lands says the
/// peer, not the path, is the trouble: it accepted the Link, upgraded it and
/// answers nothing, and raising Links at once would cost a full PQ
/// handshake every ~20 s for as long as it does.
pub const STALE_RESTARTS_AT_ONCE: u32 = 1;

/// TASK-701: the longest pause between stale restarts without progress;
/// the pause doubles from [`PULL_RETRY`] up to it. A tap lifts it.
pub const STALE_RETRY_MAX: Duration = Duration::from_secs(15 * 60);

/// TASK-701: the pause after the `restarts`-th stale restart in a row
/// without progress: none for the first [`STALE_RESTARTS_AT_ONCE`], then
/// [`PULL_RETRY`] doubling up to [`STALE_RETRY_MAX`].
pub fn stale_pause(restarts: u32) -> Option<Duration> {
    let over = restarts.checked_sub(STALE_RESTARTS_AT_ONCE + 1)?;
    let factor = 1u32.checked_shl(over).unwrap_or(u32::MAX);
    Some(PULL_RETRY.saturating_mul(factor).min(STALE_RETRY_MAX))
}

/// TASK-911: the pause before a pull that moved to a faster connection, and
/// whose new Link came up on the slow one all the same, moves again: the
/// faster one was deaf for a moment. A move costs the Link's post-quantum
/// upgrade and the segment under way, so the pause doubles with each move,
/// up to [`MOVE_RETRY_MAX`], and the segments in between keep the pull going.
pub const MOVE_RETRY: Duration = Duration::from_secs(60);

/// TASK-911: the longest pause between two moves to one connection.
pub const MOVE_RETRY_MAX: Duration = Duration::from_secs(15 * 60);

/// TASK-911: the pause after the `moves`-th move to one connection.
pub fn move_pause(moves: u32) -> Duration {
    let factor = 1u32
        .checked_shl(moves.saturating_sub(1))
        .unwrap_or(u32::MAX);
    MOVE_RETRY.saturating_mul(factor).min(MOVE_RETRY_MAX)
}

/// The pause before a request the sender called busy is asked again.
pub const BUSY_RETRY: Duration = Duration::from_secs(1);

/// TASK-638: how long a pull may hear only "busy" before it gives its slot
/// up, as a stalled one does. As long as [`PULL_STALL`]: a sender that has
/// been busy for that long serves the pull no better than one that went
/// silent, and two such senders held both [`MAX_PULLS`] slots for good.
/// Measured from the first "busy" since the last progress, so a sender
/// that keeps saying it resets nothing.
pub const BUSY_GIVE_UP: Duration = PULL_STALL;

/// TASK-420: the shortest span between two progress events of one pull told
/// while a segment crosses. A segment is ≈ 960 KiB and BLE takes 35–55 s
/// over one, so progress told only per segment left the bubble at 0 %; told
/// per part it would be thousands of events a segment on a fast link, each
/// one crossing the FFI and redrawing the chat. A time step, not a byte one,
/// keeps the bubble moving at the same pace on every link and file size: a
/// percent of a 1 GiB file is minutes on BLE, while a second is at most one
/// event a second per pull, [`MAX_PULLS`] at once.
pub const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// TASK-437: how long a request nothing has answered waits before it is
/// asked again on the same Link. A lost request has no ARQ of its own, and
/// before this the pull waited out [`PULL_STALL`] and [`PULL_RETRY`].
///
/// TASK-822: one part timeout from the Link RTT, the window the sender's
/// own advertisement repeats on: the answer to a request that arrived is on
/// its way by then. The wait used to outlast the sender's whole
/// advertisement budget and the request grace of `Link.py` (5 part
/// timeouts and 10 s, 15 s on a fast Link), so that a repeat would not find
/// the sender busy with that very answer; the sender now knows a request
/// asked again (`ResourceLinkContext::segment_ask`), and the 15 s were the
/// whole cost of one lost request (the Wi-Fi bench's tail, seed 3: 17.57 s
/// of segments against 1.72).
pub fn reask_after(rtt: Option<f64>) -> Duration {
    Duration::from_secs_f64(part_rtx_timeout_for_rtt(rtt))
}

/// Segments of a file of `size` plaintext bytes in `chunk_len` chunks.
pub fn segment_count(size: u64, chunk_len: u32) -> u64 {
    chunk_count(size, chunk_len).div_ceil(SEGMENT_CHUNKS)
}

/// Plaintext bytes covered by the segments before `next_segment`: what a
/// receiver holds when it asks for `next_segment`.
pub fn bytes_before(size: u64, chunk_len: u32, next_segment: u64) -> u64 {
    let chunks = next_segment
        .saturating_mul(SEGMENT_CHUNKS)
        .min(chunk_count(size, chunk_len));
    (chunks * u64::from(chunk_len)).min(size)
}

/// TASK-420, TASK-669: plaintext bytes held when `fraction` of `segment`'s
/// answer has crossed: the segments before it and that share of this one,
/// never as much as its end before it is written. One formula for both
/// sides, so the sender's figure and the recipient's are on one scale.
pub fn received_at(size: u64, chunk_len: u32, segment: u64, fraction: f64) -> u64 {
    let held = bytes_before(size, chunk_len, segment);
    let plain = bytes_before(size, chunk_len, segment + 1) - held;
    held + ((fraction * plain as f64) as u64).min(plain.saturating_sub(1))
}

/// TASK-669: a segment this node serves to the recipient of its file. Its
/// Resource tells the sender, request by request, how much of the file the
/// recipient holds ([`Self::received`]), so the sender's bubble moves while
/// the segment crosses instead of once per segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    /// The file served.
    pub file_id: [u8; FILE_ID_LEN],
    /// The recipient: the address its Link proved.
    pub peer: [u8; ADDRESS_LEN],
    /// The segment served.
    pub segment: u32,
    /// Plaintext bytes of the file.
    pub size: u64,
    /// Plaintext bytes of a chunk.
    pub chunk_len: u32,
}

impl Served {
    /// Plaintext bytes the recipient holds once it confirmed `fraction` of
    /// this segment's answer.
    pub fn received(&self, fraction: f64) -> u64 {
        received_at(self.size, self.chunk_len, self.segment.into(), fraction)
    }
}

/// TASK-822: one segment of one file — what a request asks and its answer
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentOf {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// The segment.
    pub segment: u32,
}

/// The chunk indices of `segment`; `None` past the last.
pub fn segment_chunks(size: u64, chunk_len: u32, segment: u64) -> Option<Range<u64>> {
    let chunks = chunk_count(size, chunk_len);
    let start = segment.checked_mul(SEGMENT_CHUNKS)?;
    (start < chunks).then(|| start..(start + SEGMENT_CHUNKS).min(chunks))
}

/// The bytes of `segment` in the sealed file; `None` past the last.
pub fn segment_bytes(size: u64, chunk_len: u32, segment: u64) -> Option<Range<u64>> {
    let chunks = segment_chunks(size, chunk_len, segment)?;
    let end = if chunks.end == chunk_count(size, chunk_len) {
        sealed_len(size, chunk_len)
    } else {
        sealed_chunk_offset(chunks.end, chunk_len)
    };
    Some(sealed_chunk_offset(chunks.start, chunk_len)..end)
}

/// TASK-770: the segments a partial file of `held` bytes holds whole, from
/// the first: where a pull resumes when no row recorded its progress. Never
/// the last segment: a partial file that holds it was cut before its rename
/// to the sealed file, so the last is asked again and the rename done then.
pub fn segments_held(size: u64, chunk_len: u32, held: u64) -> u64 {
    let last = segment_count(size, chunk_len).saturating_sub(1);
    (0..last)
        .take_while(|&segment| {
            segment_bytes(size, chunk_len, segment).is_some_and(|r| r.end <= held)
        })
        .count() as u64
}

fn header(file_id: &[u8; FILE_ID_LEN], segment: u32) -> [u8; SEGMENT_HEADER_LEN] {
    let mut out = [0u8; SEGMENT_HEADER_LEN];
    out[..FILE_ID_LEN].copy_from_slice(file_id);
    out[FILE_ID_LEN..].copy_from_slice(&segment.to_be_bytes());
    out
}

fn split_header(buf: &[u8]) -> Option<([u8; FILE_ID_LEN], u32, &[u8])> {
    let head = buf.get(..SEGMENT_HEADER_LEN)?;
    let file_id = head[..FILE_ID_LEN].try_into().ok()?;
    let segment = u32::from_be_bytes(head[FILE_ID_LEN..].try_into().ok()?);
    Some((file_id, segment, &buf[SEGMENT_HEADER_LEN..]))
}

/// The data of a request for `segment` of `file_id`; `pull_key` goes to the
/// node that holds the file, and to no one else.
pub fn encode_request(
    file_id: &[u8; FILE_ID_LEN],
    segment: u32,
    pull_key: Option<&[u8; HOLD_KEY_LEN]>,
) -> Vec<u8> {
    let mut out = header(file_id, segment).to_vec();
    out.extend_from_slice(pull_key.map_or(&[][..], |key| key));
    out
}

/// A request's file, segment and pull key.
pub type PullRequest = ([u8; FILE_ID_LEN], u32, Option<[u8; HOLD_KEY_LEN]>);

/// A request's fields; `None` unless it is exactly that.
pub fn decode_request(data: &[u8]) -> Option<PullRequest> {
    let (file_id, segment, rest) = split_header(data)?;
    let pull_key = match rest {
        [] => None,
        key => Some(key.try_into().ok()?),
    };
    Some((file_id, segment, pull_key))
}

/// The answer to a request: the header, then the sealed bytes.
pub fn encode_segment(file_id: &[u8; FILE_ID_LEN], segment: u32, sealed: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEGMENT_HEADER_LEN + sealed.len());
    out.extend_from_slice(&header(file_id, segment));
    out.extend_from_slice(sealed);
    out
}

/// An answer's `(file_id, segment, sealed bytes)`.
pub fn decode_segment(buf: &[u8]) -> Option<([u8; FILE_ID_LEN], u32, &[u8])> {
    split_header(buf)
}

/// Why a sender did not serve a request, as its link response says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No such file for this asker. An unknown id and a file sent to someone
    /// else get the same answer: the refusal is no oracle of what exists.
    NotServed,
    /// A segment is already in flight on this Link; ask again.
    Busy,
}

impl Refusal {
    /// The response body.
    pub fn encode(self) -> Vec<u8> {
        vec![match self {
            Self::NotServed => 1,
            Self::Busy => 2,
        }]
    }

    /// A response body's refusal; `None` for anything else.
    pub fn decode(body: &[u8]) -> Option<Self> {
        match body {
            [1] => Some(Self::NotServed),
            [2] => Some(Self::Busy),
            _ => None,
        }
    }
}

/// TASK-420: the size and chunking of the file pulled, from its store row:
/// what turns the share of a segment received into bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileShape {
    /// Plaintext bytes.
    pub size: u64,
    /// Plaintext bytes per chunk.
    pub chunk_len: u32,
}

impl FileShape {
    /// The length of the answer to `segment`: the header and its sealed
    /// bytes, the data length the sender's Resource declares.
    fn answer_len(self, segment: u32) -> Option<u64> {
        segment_bytes(self.size, self.chunk_len, segment.into())
            .map(|r| SEGMENT_HEADER_LEN as u64 + r.end - r.start)
    }
}

/// TASK-420: what a pull tells its bubble while a segment crosses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartProgress {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// Plaintext bytes: the segments written and the share of this one
    /// received, never as much as the segment's end before it is written.
    pub received: u64,
    /// Plaintext bytes of the file.
    pub size: u64,
    /// Seconds left at the rate measured on this Link, the segment in
    /// flight counted.
    pub eta_secs: u64,
}

/// TASK-935: the key a pull shows the node that holds its file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PullKey(pub [u8; HOLD_KEY_LEN]);

impl std::fmt::Debug for PullKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PullKey(..)")
    }
}

/// One pull in flight: the Link raised to the sender, and the segment asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pull {
    /// The file pulled.
    pub file_id: [u8; FILE_ID_LEN],
    /// TASK-420: its size and chunking.
    pub shape: FileShape,
    /// The sender, by its `lxmf.delivery` address; or the holder node, by
    /// its propagation address, when `from_holder`.
    pub peer: [u8; ADDRESS_LEN],
    /// TASK-336: `peer` is the node holding the file, not its sender.
    pub from_holder: bool,
    /// TASK-935: what the holder is shown; `None` for a pull from the sender,
    /// which serves by the asker's address.
    pub pull_key: Option<PullKey>,
    /// The segment asked and not yet answered; `None` while the Link comes up
    /// or a busy answer waits for [`BUSY_RETRY`].
    pub asked: Option<u32>,
    /// Since when the pull waits for something: the open, the answer.
    pub waiting_since: Instant,
    /// TASK-437: when the request for `asked` last went out. A repeat moves
    /// only this, so a Link that answers nothing still stalls.
    pub asked_at: Option<Instant>,
    /// When the first segment was asked on this Link, and the sealed bytes
    /// written since: the measured rate.
    pub rate_from: Option<(Instant, u64)>,
    /// TASK-420: when progress of a segment in flight was last told.
    pub told_at: Option<Instant>,
    /// TASK-420: the user paused the file while this pull ran; it ends at
    /// its next step ([`Self::take_answer`]'s caller reads the row), and
    /// tells no progress until then.
    pub paused: bool,
    /// TASK-638: the first "busy" since the pull last made progress; see
    /// [`BUSY_GIVE_UP`].
    pub busy_since: Option<Instant>,
}

impl Pull {
    /// Bytes per second over this Link since the first segment was asked;
    /// `None` before a segment arrived.
    pub fn rate(&self, now: Instant) -> Option<u64> {
        let (from, bytes) = self.rate_from?;
        if bytes == 0 {
            return None;
        }
        let secs = now.saturating_duration_since(from).as_secs_f64().max(0.001);
        Some((bytes as f64 / secs) as u64)
    }
}

/// What the receiver does with an answer that came as a Resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<'a> {
    /// It answers the outstanding request: write `sealed` as `segment`.
    Segment {
        /// The file.
        file_id: [u8; FILE_ID_LEN],
        /// The segment answered.
        segment: u32,
        /// Its sealed bytes.
        sealed: &'a [u8],
    },
    /// Nothing was asked on this Link, or something else was: refused.
    Unasked,
}

/// TASK-420: why a pull of a file may not start now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartGate {
    /// It may start.
    Go,
    /// One already runs for the file.
    Running,
    /// The source's retry pause is not over.
    Paused,
    /// [`MAX_PULLS`] run: it waits in the queue.
    Full,
}

/// The pulls in flight, by the Link that carries each.
#[derive(Default)]
pub struct FilePulls {
    by_link: HashMap<[u8; LINK_ID_LEN], Pull>,
    /// The pause of each source of a file after a failure: `(file, holder)`.
    retry_at: HashMap<([u8; FILE_ID_LEN], bool), Instant>,
    /// TASK-336: the next try of a file goes to its holder.
    next_from_holder: HashMap<[u8; FILE_ID_LEN], bool>,
    /// TASK-336: which sources refused a file: `(sender, holder)`.
    refused: HashMap<[u8; FILE_ID_LEN], (bool, bool)>,
    /// TASK-420: the files whose bubble was told they wait in the queue;
    /// told once, not at every tick.
    queued: HashSet<[u8; FILE_ID_LEN]>,
    /// TASK-701: stale restarts of each file in a row with no segment
    /// written in between; see [`stale_pause`].
    stale_restarts: HashMap<[u8; FILE_ID_LEN], u32>,
    /// TASK-770: the pulls whose reference arrived under the lock.
    pub locked: LockedRefs,
    /// TASK-856: the faster connection each file's pull last moved to.
    moved_to: HashMap<[u8; FILE_ID_LEN], MovedTo>,
}

/// TASK-911: the moves of one file's pull to one faster connection.
struct MovedTo {
    to: TransportAddr,
    /// When it last moved there.
    at: Instant,
    /// How many times it has.
    moves: u32,
    /// The Link of the last move is not asked for yet.
    unasked: bool,
}

impl FilePulls {
    /// Whether a pull may start for `file_id` now from the sender, or from
    /// its holder: none runs for it, the cap has room and that source's
    /// retry pause is over. The pause is per source, so a sender that
    /// cannot be reached does not hold back its holder.
    pub fn may_start(&self, file_id: &[u8; FILE_ID_LEN], from_holder: bool, now: Instant) -> bool {
        self.start_gate(file_id, from_holder, now) == StartGate::Go
    }

    /// TASK-420: [`Self::may_start`] with the reason when not: a pull that
    /// waits only for a slot is in the queue, and its bubble is told so.
    pub fn start_gate(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        from_holder: bool,
        now: Instant,
    ) -> StartGate {
        if self.by_link.values().any(|p| &p.file_id == file_id) {
            StartGate::Running
        } else if self
            .retry_at
            .get(&(*file_id, from_holder))
            .is_some_and(|at| now < *at)
        {
            StartGate::Paused
        } else if self.by_link.len() >= MAX_PULLS {
            StartGate::Full
        } else {
            StartGate::Go
        }
    }

    /// TASK-420: `file_id` waits for a slot. `true` the first time since it
    /// last started or was tapped: the bubble is told once.
    pub fn note_queued(&mut self, file_id: [u8; FILE_ID_LEN]) -> bool {
        self.queued.insert(file_id)
    }

    /// TASK-420: the user asked for `file_id`. A tap does not wait out a
    /// retry pause — the user is the one who knows the sender is back — and
    /// is told again where the pull stands. `true` when a pull of it still
    /// runs (a pause, then a tap before its Link noticed): it goes on.
    pub fn note_tapped(&mut self, file_id: &[u8; FILE_ID_LEN]) -> bool {
        self.retry_at.remove(&(*file_id, false));
        self.retry_at.remove(&(*file_id, true));
        self.queued.remove(file_id);
        let mut running = false;
        for pull in self.by_link.values_mut().filter(|p| &p.file_id == file_id) {
            pull.paused = false;
            running = true;
        }
        running
    }

    /// TASK-420: the user paused `file_id`; a pull of it still running tells
    /// no more progress.
    pub fn note_paused(&mut self, file_id: &[u8; FILE_ID_LEN]) {
        for pull in self.by_link.values_mut().filter(|p| &p.file_id == file_id) {
            pull.paused = true;
        }
    }

    /// TASK-336: whether the next try of `file_id` goes to its holder. The
    /// holder comes first (TASK-799): a reference names one only when the
    /// message went through the node, that is, when the sender was out of
    /// reach, and a first try at a sender that left costs a Link timeout.
    /// Each failure or refusal turns to the other one.
    pub fn from_holder(&self, file_id: &[u8; FILE_ID_LEN], has_holder: bool) -> bool {
        has_holder && self.next_from_holder.get(file_id).copied().unwrap_or(true)
    }

    /// A Link `link_id` to `peer` is coming up for `file_id` of `shape`.
    pub fn note_opened(
        &mut self,
        link_id: [u8; LINK_ID_LEN],
        file_id: [u8; FILE_ID_LEN],
        shape: FileShape,
        peer: [u8; ADDRESS_LEN],
        from_holder: bool,
        now: Instant,
    ) {
        self.retry_at.remove(&(file_id, from_holder));
        self.queued.remove(&file_id);
        self.by_link.insert(
            link_id,
            Pull {
                file_id,
                shape,
                peer,
                from_holder,
                pull_key: None,
                asked: None,
                waiting_since: now,
                asked_at: None,
                rate_from: None,
                told_at: None,
                paused: false,
                busy_since: None,
            },
        );
    }

    /// TASK-935: the pull on `link_id` shows the holder `key`.
    pub fn note_pull_key(&mut self, link_id: &[u8; LINK_ID_LEN], key: PullKey) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            pull.pull_key = Some(key);
        }
    }

    /// TASK-420: whether a Resource of declared data length `data_len`
    /// arriving on `link_id` is the answer to the segment asked there. The
    /// answer's header is inside the stream and is read only once it is
    /// assembled, but its length is known from the question: the sender
    /// serves exactly the asked segment's sealed bytes. Another Resource on
    /// the Link — a long text, a picture (TASK-421) — is not the pull's.
    pub fn answers_asked(&self, link_id: &[u8; LINK_ID_LEN], data_len: u64) -> bool {
        self.by_link.get(link_id).is_some_and(|p| {
            p.asked
                .and_then(|segment| p.shape.answer_len(segment))
                .is_some_and(|len| len == data_len)
        })
    }

    /// TASK-420: `fraction` of the asked segment's answer has arrived on
    /// `link_id`. The progress to tell, or `None` when it is not due: told
    /// less than [`PROGRESS_EVERY`] ago, or the answer is whole and
    /// [`Self::take_answer`] decides what it is. The caller has checked
    /// [`Self::answers_asked`].
    pub fn part_progress(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        fraction: f64,
        now: Instant,
    ) -> Option<PartProgress> {
        let pull = self.by_link.get_mut(link_id)?;
        let segment = u64::from(pull.asked?);
        if pull.paused
            || !(0.0..1.0).contains(&fraction)
            || pull
                .told_at
                .is_some_and(|at| now.saturating_duration_since(at) < PROGRESS_EVERY)
        {
            return None;
        }
        let FileShape { size, chunk_len } = pull.shape;
        let sealed = segment_bytes(size, chunk_len, segment).map_or(0, |r| r.end - r.start);
        let received = received_at(size, chunk_len, segment, fraction);
        let (from, written) = pull.rate_from?;
        let crossed = written as f64 + fraction * sealed as f64;
        let secs = now.saturating_duration_since(from).as_secs_f64().max(0.001);
        let rate = (crossed / secs).max(1.0);
        pull.told_at = Some(now);
        Some(PartProgress {
            file_id: pull.file_id,
            received,
            size,
            eta_secs: ((size - received) as f64 / rate).ceil() as u64,
        })
    }

    /// `segment` was asked on `link_id`.
    pub fn note_asked(&mut self, link_id: &[u8; LINK_ID_LEN], segment: u32, now: Instant) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            pull.asked = Some(segment);
            pull.waiting_since = now;
            pull.asked_at = Some(now);
            pull.rate_from.get_or_insert((now, 0));
        }
    }

    /// TASK-437: the request on `link_id` went out again.
    pub fn note_reasked(&mut self, link_id: &[u8; LINK_ID_LEN], now: Instant) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            pull.asked_at = Some(now);
        }
    }

    /// TASK-437: the pulls whose request nothing has answered for
    /// `after(link)`: no part, no refusal, since it last went out.
    pub fn unanswered(
        &self,
        now: Instant,
        after: impl Fn(&[u8; LINK_ID_LEN]) -> Duration,
    ) -> Vec<[u8; LINK_ID_LEN]> {
        self.by_link
            .iter()
            .filter(|(link, p)| {
                let quiet_since = p
                    .asked_at
                    .map_or(p.waiting_since, |at| at.max(p.waiting_since));
                p.asked.is_some() && now.saturating_duration_since(quiet_since) >= after(link)
            })
            .map(|(link, _)| *link)
            .collect()
    }

    /// The pull on `link_id`.
    pub fn get(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<&Pull> {
        self.by_link.get(link_id)
    }

    /// Whether `link_id` carries a pull.
    pub fn carries(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.by_link.contains_key(link_id)
    }

    /// TASK-421: whether a Resource that completed on `link_id` is the
    /// pull's business: the Link carries a pull and the Resource's header
    /// names the pulled file. A pull rides the chat Link (TASK-349), so a
    /// long text or a picture completes there too; it names no file and
    /// goes where it would go on any Link. An answer for the pulled file is
    /// the pull's whether asked or not, and [`Self::take_answer`] decides.
    pub fn claims(&self, link_id: &[u8; LINK_ID_LEN], raw: &[u8]) -> bool {
        self.by_link
            .get(link_id)
            .zip(decode_segment(raw))
            .is_some_and(|(pull, (file_id, _, _))| file_id == pull.file_id)
    }

    /// Bind a Resource that completed on `link_id` to its request. A match
    /// clears the question: a second copy of the same answer is unasked.
    pub fn take_answer<'a>(&mut self, link_id: &[u8; LINK_ID_LEN], raw: &'a [u8]) -> Answer<'a> {
        let Some(pull) = self.by_link.get_mut(link_id) else {
            return Answer::Unasked;
        };
        match decode_segment(raw) {
            Some((file_id, segment, sealed))
                if file_id == pull.file_id && Some(segment) == pull.asked =>
            {
                pull.asked = None;
                Answer::Segment {
                    file_id,
                    segment,
                    sealed,
                }
            }
            _ => Answer::Unasked,
        }
    }

    /// `bytes` of a segment were written on `link_id`.
    pub fn note_written(&mut self, link_id: &[u8; LINK_ID_LEN], bytes: u64, now: Instant) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            self.stale_restarts.remove(&pull.file_id);
            pull.waiting_since = now;
            pull.busy_since = None;
            if let Some((_, written)) = pull.rate_from.as_mut() {
                *written += bytes;
            }
        }
    }

    /// A part of the answer arrived on `link_id`: the pull is alive. A
    /// segment on a slow link takes longer than [`PULL_STALL`] to cross,
    /// and only the silence between parts is a stall.
    pub fn note_alive(&mut self, link_id: &[u8; LINK_ID_LEN], now: Instant) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            pull.waiting_since = now;
            pull.busy_since = None;
        }
    }

    /// The sender said busy on `link_id`: the question is asked again after
    /// [`BUSY_RETRY`].
    pub fn note_busy(&mut self, link_id: &[u8; LINK_ID_LEN], now: Instant) {
        if let Some(pull) = self.by_link.get_mut(link_id) {
            pull.asked = None;
            pull.waiting_since = now;
            pull.busy_since.get_or_insert(now);
        }
    }

    /// The pulls whose busy pause is over: `(link_id, file_id)`.
    pub fn due_again(&self, now: Instant) -> Vec<([u8; LINK_ID_LEN], [u8; FILE_ID_LEN])> {
        self.by_link
            .iter()
            .filter(|(_, p)| {
                p.asked.is_none()
                    && p.rate_from.is_some()
                    && now.saturating_duration_since(p.waiting_since) >= BUSY_RETRY
            })
            .map(|(link, p)| (*link, p.file_id))
            .collect()
    }

    /// The pulls stalled past [`PULL_STALL`], or busy past
    /// [`BUSY_GIVE_UP`] (TASK-638): removed, each paused for [`PULL_RETRY`].
    pub fn take_stalled(&mut self, now: Instant) -> Vec<Pull> {
        let stalled: Vec<_> = self
            .by_link
            .iter()
            .filter(|(_, p)| {
                now.saturating_duration_since(p.waiting_since) >= PULL_STALL
                    || p.busy_since
                        .is_some_and(|at| now.saturating_duration_since(at) >= BUSY_GIVE_UP)
            })
            .map(|(link, _)| *link)
            .collect();
        stalled
            .into_iter()
            .filter_map(|link| self.end(&link, Some(now)))
            .collect()
    }

    /// The pull on `link_id` ends. `Some(now)` pauses its file for
    /// [`PULL_RETRY`] (a failure); `None` does not (it finished or waits for
    /// the user).
    pub fn end(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        retry_from: Option<Instant>,
    ) -> Option<Pull> {
        let pull = self.by_link.remove(link_id)?;
        if let Some(now) = retry_from {
            self.retry_at
                .insert((pull.file_id, pull.from_holder), now + PULL_RETRY);
            self.next_from_holder
                .insert(pull.file_id, !pull.from_holder);
        }
        Some(pull)
    }

    /// TASK-701: the pull on `link_id` ends because its Link went stale.
    /// The first [`STALE_RESTARTS_AT_ONCE`] such ends in a row without a
    /// segment written resume at once; each one after pauses the source as
    /// a failure does, for [`stale_pause`], and turns to the other source.
    /// The pull and the pause it got.
    pub fn end_stale(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        now: Instant,
    ) -> Option<(Pull, Option<Duration>)> {
        let pull = self.by_link.remove(link_id)?;
        let restarts = self.stale_restarts.entry(pull.file_id).or_default();
        *restarts = restarts.saturating_add(1);
        let pause = stale_pause(*restarts);
        if let Some(pause) = pause {
            self.retry_at
                .insert((pull.file_id, pull.from_holder), now + pause);
            self.next_from_holder
                .insert(pull.file_id, !pull.from_holder);
        }
        Some((pull, pause))
    }

    /// TASK-706: the pull on `link_id` ends because its Link failed: the
    /// LinkRequest or the PQ upgrade came to nothing. It counts with the
    /// stale restarts, so a sender that accepts each Link and breaks its
    /// upgrade is not redialled at a fixed pace: the source pauses for the
    /// doubling [`stale_pause`]. The pull and the pause it got.
    ///
    /// TASK-795: the first failure in a row resumes at once, as a stale end
    /// does ([`STALE_RESTARTS_AT_ONCE`]): a lost `LinkProof` cost the pull
    /// [`PULL_RETRY`] on top of the proof's wait
    /// (30 s of the 43.7 s BLE seed 1
    /// spent getting ready). It still turns to the other source, as every
    /// failure does: on the `mixed_holder` row (sender gone) staying on the
    /// sender cost a second failed Link, 23 s of setup against 12 s (§5). A
    /// second failure in a row pauses as before.
    pub fn end_failed(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        now: Instant,
    ) -> Option<(Pull, Duration)> {
        let pull = self.by_link.remove(link_id)?;
        let restarts = self.stale_restarts.entry(pull.file_id).or_default();
        *restarts = restarts.saturating_add(1);
        let pause = stale_pause(*restarts).unwrap_or(Duration::ZERO);
        self.retry_at
            .insert((pull.file_id, pull.from_holder), now + pause);
        self.next_from_holder
            .insert(pull.file_id, !pull.from_holder);
        Some((pull, pause))
    }

    /// TASK-587 item 8: `file_id` arrived whole; no refusal, pause or turn
    /// of it stays behind. Not part of [`Self::end`]: a refusal ends its
    /// pull with `end(.., None)` before it is noted, and forgetting the
    /// other source's refusal there would never let "both refused" come.
    pub fn note_finished(&mut self, file_id: &[u8; FILE_ID_LEN]) {
        self.moved_to.remove(file_id);
        self.stale_restarts.remove(file_id);
        self.refused.remove(file_id);
        self.retry_at.remove(&(*file_id, false));
        self.retry_at.remove(&(*file_id, true));
        self.next_from_holder.remove(file_id);
    }

    /// A pull of `file_id` could not start: its next try waits
    /// [`PULL_RETRY`], and goes to the other source.
    pub fn note_failed(&mut self, file_id: [u8; FILE_ID_LEN], from_holder: bool, now: Instant) {
        self.retry_at
            .insert((file_id, from_holder), now + PULL_RETRY);
        self.next_from_holder.insert(file_id, !from_holder);
    }

    /// TASK-336: one source refused `file_id`; the next try goes to the
    /// other one at once. `true` when both have refused: the pull ends.
    pub fn note_refused(&mut self, file_id: [u8; FILE_ID_LEN], from_holder: bool) -> bool {
        let refused = self.refused.entry(file_id).or_default();
        if from_holder {
            refused.1 = true;
        } else {
            refused.0 = true;
        }
        let both = refused.0 && refused.1;
        self.next_from_holder.insert(file_id, !from_holder);
        if both {
            self.refused.remove(&file_id);
            self.next_from_holder.remove(&file_id);
        }
        both
    }

    /// TASK-856: the pull on `link_id` ends to resume over the faster
    /// connection at `to`, without the pause of a failure. `None`, and
    /// nothing ends, while [`move_pause`] since its file last moved for `to`
    /// runs: a new Link that came up on the slow connection again is not
    /// closed in a loop, each time with a new upgrade.
    pub fn end_to_move(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        to: TransportAddr,
        now: Instant,
    ) -> Option<Pull> {
        let file_id = self.by_link.get(link_id)?.file_id;
        let before = match self.moved_to.get(&file_id) {
            Some(last) if last.to == to => {
                if now.duration_since(last.at) < move_pause(last.moves) {
                    return None;
                }
                last.moves
            }
            _ => 0,
        };
        let moved = MovedTo {
            to,
            at: now,
            moves: before.saturating_add(1),
            unasked: true,
        };
        self.moved_to.insert(file_id, moved);
        self.end(link_id, None)
    }

    /// TASK-911: where the LinkRequest of the move [`Self::end_to_move`] made
    /// goes, and nowhere else. Once per move: a request that got no answer
    /// there is asked again of every neighbour.
    pub fn take_move(&mut self, file_id: &[u8; FILE_ID_LEN]) -> Option<TransportAddr> {
        let moved = self.moved_to.get_mut(file_id)?;
        std::mem::take(&mut moved.unasked).then_some(moved.to)
    }

    /// TASK-856: the connection at `addr` is gone; a pull may move to it
    /// again once it is back.
    pub fn forget_moves_to(&mut self, addr: &TransportAddr) {
        self.moved_to.retain(|_, last| last.to != *addr);
    }

    /// The Links that carry a pull.
    pub fn link_ids(&self) -> Vec<[u8; LINK_ID_LEN]> {
        self.by_link.keys().copied().collect()
    }

    /// How many pulls are in flight.
    pub fn len(&self) -> usize {
        self.by_link.len()
    }

    /// `true` when none is.
    pub fn is_empty(&self) -> bool {
        self.by_link.is_empty()
    }
}

mod locked;
pub use locked::{LockedPull, LockedRefs};

#[cfg(test)]
mod tests;
