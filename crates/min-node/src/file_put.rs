// SPDX-License-Identifier: Apache-2.0
//! TASK-336 (`plans/large-files.md` §6.1, stage S7): the sender uploads a
//! file's sealed content to a propagation node, so its recipient can pull it
//! from there while the sender is away.
//!
//! - **Question.** A link request on path `min:file-put` over a client Link
//!   to the node's `lxmf.propagation`, data
//!   `file_id ‖ recipient ‖ size: u64 BE ‖ chunk_len: u32 BE`
//!   ([`PutRequest`]). The node answers with where the upload stands
//!   ([`PutAnswer`]): the segment it wants next, whole, or a refusal.
//! - **Segment.** The sender answers "upload segment N" with a Resource in
//!   the pull's own format (`crate::file_pull::encode_segment`), and asks
//!   again once it is proved. The node binds the Resource to the segment it
//!   named ([`PnUploads`]): anything else on the Link is refused.
//! - **Resume.** The node keeps the progress (`pn_files.next_segment`), so a
//!   broken Link or a restart on either side resumes where it stopped; the
//!   sender keeps only that the upload has work (`file_uploads`).
//!
//! The node has no key to the file and cannot check a chunk: the recipient
//! verifies each segment it pulls, as it does from the sender.
//!
//! Sans-io: no transport, no clock, no store. The node halves are
//! `crate::node::file_put` (sender) and `crate::node::pn_files` (node).

use std::collections::{HashMap, HashSet};

use min_crypto::file_seal::FILE_ID_LEN;
use min_identity::ADDRESS_LEN;
use min_packet::request::TRUNCATED_HASH_LEN;
use min_packet::LINK_ID_LEN;
use min_transport::TransportAddr;
use tokio::time::Instant;

use crate::file_policy::UploadMode;
use crate::file_pull::{decode_segment, PULL_RETRY, PULL_STALL};

/// The link request path of an upload.
pub const FILE_PUT_PATH: &[u8] = b"min:file-put";

/// The path hash requests carry.
pub fn file_put_path_hash() -> [u8; TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(FILE_PUT_PATH)
}

/// `file_id ‖ recipient ‖ size ‖ chunk_len`.
pub const PUT_REQUEST_LEN: usize = FILE_ID_LEN + ADDRESS_LEN + 8 + 4;

/// How many uploads run at once: one, so an upload does not split the
/// sender's airtime with its own pulls and messages more than it must.
pub const MAX_UPLOADS: usize = 1;

/// The sender's question: where does the upload of this file stand?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutRequest {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// The `lxmf.delivery` address the node serves it to.
    pub recipient: [u8; ADDRESS_LEN],
    /// Plaintext size.
    pub size: u64,
    /// Plaintext chunk length.
    pub chunk_len: u32,
}

impl PutRequest {
    /// The request's data.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUT_REQUEST_LEN);
        out.extend_from_slice(&self.file_id);
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.chunk_len.to_be_bytes());
        out
    }

    /// A request's fields; `None` unless the data is exactly that.
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != PUT_REQUEST_LEN {
            return None;
        }
        let (file_id, rest) = data.split_first_chunk::<FILE_ID_LEN>()?;
        let (recipient, rest) = rest.split_first_chunk::<ADDRESS_LEN>()?;
        let (size, rest) = rest.split_first_chunk::<8>()?;
        let (chunk_len, _) = rest.split_first_chunk::<4>()?;
        Some(Self {
            file_id: *file_id,
            recipient: *recipient,
            size: u64::from_be_bytes(*size),
            chunk_len: u32::from_be_bytes(*chunk_len),
        })
    }
}

/// Why a node will not hold a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutRefusal {
    /// The node holds no files, or none for this sender.
    Off,
    /// The file is over the node's per-file limit.
    TooBig,
    /// The quota or the disk has no room for it.
    Full,
    /// The node holds a different upload under this id.
    Taken,
}

/// The node's answer to a [`PutRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutAnswer {
    /// Upload this segment next.
    Upload {
        /// The first segment the node has not written.
        next_segment: u32,
    },
    /// The node holds the whole file.
    Complete,
    /// The node will not hold it.
    Refused(PutRefusal),
}

impl PutAnswer {
    /// The response body.
    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Upload { next_segment } => {
                let mut out = vec![0];
                out.extend_from_slice(&next_segment.to_be_bytes());
                out
            }
            Self::Complete => vec![1],
            Self::Refused(PutRefusal::Off) => vec![3],
            Self::Refused(PutRefusal::TooBig) => vec![4],
            Self::Refused(PutRefusal::Full) => vec![5],
            Self::Refused(PutRefusal::Taken) => vec![6],
        }
    }

    /// A response body's answer; `None` for anything else.
    pub fn decode(body: &[u8]) -> Option<Self> {
        Some(match body {
            [0, next @ ..] => Self::Upload {
                next_segment: u32::from_be_bytes(next.try_into().ok()?),
            },
            [1] => Self::Complete,
            [3] => Self::Refused(PutRefusal::Off),
            [4] => Self::Refused(PutRefusal::TooBig),
            [5] => Self::Refused(PutRefusal::Full),
            [6] => Self::Refused(PutRefusal::Taken),
            _ => return None,
        })
    }
}

/// TASK-638: how many times one segment may start on one Link before the
/// upload gives up, as a stalled one does. Each start is a whole Resource
/// with its own ARQ, so a send that failed already had its retransmits; the
/// repeats cover a write error on the node that passes. Past them the node
/// proves the segment and never writes it, and [`MAX_UPLOADS`] = 1 kept
/// every other upload waiting behind it.
pub const SEGMENT_SENDS_MAX: u32 = 4;

/// One upload in flight: the Link raised to the node, and what waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// The file uploaded.
    pub file_id: [u8; FILE_ID_LEN],
    /// The node, by its propagation address.
    pub node: [u8; ADDRESS_LEN],
    /// The segment sent and not yet proved; `None` while the Link comes up
    /// or the question is out.
    pub sent: Option<u32>,
    /// A question is out and not yet answered.
    pub asked: bool,
    /// Since when the upload waits for something.
    pub waiting_since: Instant,
    /// TASK-464: when the Link was asked for, and the segments started on
    /// it since, for the journal line at the end.
    pub opened_at: Instant,
    /// See [`Self::opened_at`].
    pub segments_sent: u32,
    /// TASK-638: how many times [`Self::sent`]'s segment started in a row;
    /// see [`SEGMENT_SENDS_MAX`].
    pub same_segment_sends: u32,
    /// The segment that started last, kept while a question is out.
    pub last_sent: Option<u32>,
}

/// The uploads in flight, by the Link that carries each.
#[derive(Default)]
pub struct FileUploads {
    by_link: HashMap<[u8; LINK_ID_LEN], Upload>,
    retry_at: HashMap<[u8; FILE_ID_LEN], Instant>,
    /// Connected peers that are not BLE, for [`UploadMode::NotOverBle`].
    ip_peers: HashSet<TransportAddr>,
}

impl FileUploads {
    /// A transport peer came or went. The node cannot tell which interface
    /// a path to its propagation node runs over, so "not over BLE" reads as
    /// "while some peer is not BLE".
    pub fn note_peer(&mut self, addr: TransportAddr, connected: bool) {
        let key = match addr {
            TransportAddr::Ble(_) => return,
            // One key per address, whatever scope it is told with.
            TransportAddr::Udp { addr, .. } => TransportAddr::Udp { addr, scope_id: 0 },
            tcp => tcp,
        };
        if connected {
            self.ip_peers.insert(key);
        } else {
            self.ip_peers.remove(&key);
        }
    }

    /// Whether pending uploads may run now under `mode`.
    pub fn may_run(&self, mode: UploadMode) -> bool {
        match mode {
            UploadMode::Never => false,
            UploadMode::NotOverBle => !self.ip_peers.is_empty(),
            UploadMode::Auto | UploadMode::ButtonOnly => true,
        }
    }

    /// Whether an upload may start for `file_id` now: none runs for it, the
    /// cap has room and its retry pause is over.
    pub fn may_start(&self, file_id: &[u8; FILE_ID_LEN], now: Instant) -> bool {
        self.by_link.len() < MAX_UPLOADS
            && !self.by_link.values().any(|u| &u.file_id == file_id)
            && self.retry_at.get(file_id).is_none_or(|at| now >= *at)
    }

    /// A Link `link_id` to `node` is coming up for `file_id`.
    pub fn note_opened(
        &mut self,
        link_id: [u8; LINK_ID_LEN],
        file_id: [u8; FILE_ID_LEN],
        node: [u8; ADDRESS_LEN],
        now: Instant,
    ) {
        self.retry_at.remove(&file_id);
        self.by_link.insert(
            link_id,
            Upload {
                file_id,
                node,
                sent: None,
                asked: false,
                waiting_since: now,
                opened_at: now,
                segments_sent: 0,
                same_segment_sends: 0,
                last_sent: None,
            },
        );
    }

    /// The question went out on `link_id`.
    pub fn note_asked(&mut self, link_id: &[u8; LINK_ID_LEN], now: Instant) {
        if let Some(up) = self.by_link.get_mut(link_id) {
            up.last_sent = up.sent.or(up.last_sent);
            up.sent = None;
            up.asked = true;
            up.waiting_since = now;
        }
    }

    /// `segment` started on `link_id`.
    pub fn note_sent(&mut self, link_id: &[u8; LINK_ID_LEN], segment: u32, now: Instant) {
        if let Some(up) = self.by_link.get_mut(link_id) {
            up.same_segment_sends = if up.last_sent == Some(segment) {
                up.same_segment_sends.saturating_add(1)
            } else {
                1
            };
            up.last_sent = Some(segment);
            up.sent = Some(segment);
            up.asked = false;
            up.waiting_since = now;
            up.segments_sent = up.segments_sent.saturating_add(1);
        }
    }

    /// A part of the segment went out or was asked for on `link_id`: the
    /// upload is alive, as a pull is while its parts arrive.
    pub fn note_alive(&mut self, link_id: &[u8; LINK_ID_LEN], now: Instant) {
        if let Some(up) = self.by_link.get_mut(link_id) {
            up.waiting_since = now;
        }
    }

    /// The upload on `link_id`.
    pub fn get(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<&Upload> {
        self.by_link.get(link_id)
    }

    /// Whether `link_id` carries an upload.
    pub fn carries(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.by_link.contains_key(link_id)
    }

    /// The Link carrying the upload of `file_id`.
    pub fn link_of(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<[u8; LINK_ID_LEN]> {
        self.by_link
            .iter()
            .find(|(_, u)| &u.file_id == file_id)
            .map(|(link, _)| *link)
    }

    /// The uploads whose next question is due: the segment sent left the
    /// Link (`sent_done` answers whether nothing is outgoing on it any more:
    /// proved or failed, the node's answer tells which). A proof asks at
    /// once; this catches the failure.
    pub fn due_again(
        &self,
        sent_done: impl Fn(&[u8; LINK_ID_LEN]) -> bool,
    ) -> Vec<[u8; LINK_ID_LEN]> {
        self.by_link
            .iter()
            .filter(|(link, u)| !u.asked && u.sent.is_some() && sent_done(link))
            .map(|(link, _)| *link)
            .collect()
    }

    /// The uploads stalled past [`PULL_STALL`], or past
    /// [`SEGMENT_SENDS_MAX`] starts of one segment (TASK-638): removed, each
    /// paused for [`PULL_RETRY`].
    pub fn take_stalled(&mut self, now: Instant) -> Vec<Upload> {
        let stalled: Vec<_> = self
            .by_link
            .iter()
            .filter(|(_, u)| {
                now.saturating_duration_since(u.waiting_since) >= PULL_STALL
                    || u.same_segment_sends > SEGMENT_SENDS_MAX
            })
            .map(|(link, _)| *link)
            .collect();
        stalled
            .into_iter()
            .filter_map(|link| self.end(&link, Some(now)))
            .collect()
    }

    /// The upload on `link_id` ends. `Some(now)` pauses its file for
    /// [`PULL_RETRY`] (a failure); `None` does not (it is settled).
    pub fn end(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        retry_from: Option<Instant>,
    ) -> Option<Upload> {
        let up = self.by_link.remove(link_id)?;
        if let Some(now) = retry_from {
            self.retry_at.insert(up.file_id, now + PULL_RETRY);
        }
        Some(up)
    }

    /// An upload of `file_id` could not start: its next try waits
    /// [`PULL_RETRY`].
    pub fn note_failed(&mut self, file_id: [u8; FILE_ID_LEN], now: Instant) {
        self.retry_at.insert(file_id, now + PULL_RETRY);
    }

    /// The Links that carry an upload.
    pub fn link_ids(&self) -> Vec<[u8; LINK_ID_LEN]> {
        self.by_link.keys().copied().collect()
    }
}

/// The node's side: the segment each upload Link was told to send. A
/// Resource on such a Link is taken only when it is that segment.
#[derive(Default)]
pub struct PnUploads {
    expected: HashMap<[u8; LINK_ID_LEN], ([u8; FILE_ID_LEN], u32)>,
}

impl PnUploads {
    /// `link_id` was told to send `segment` of `file_id`.
    pub fn expect(&mut self, link_id: [u8; LINK_ID_LEN], file_id: [u8; FILE_ID_LEN], segment: u32) {
        self.expected.insert(link_id, (file_id, segment));
    }

    /// Whether `link_id` was told to send a segment.
    pub fn carries(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.expected.contains_key(link_id)
    }

    /// Bind a Resource that completed on `link_id` to the segment expected:
    /// `(file_id, segment, sealed bytes)`. A match or not, the expectation
    /// is spent; the sender asks again either way.
    pub fn take<'a>(
        &mut self,
        link_id: &[u8; LINK_ID_LEN],
        raw: &'a [u8],
    ) -> Option<([u8; FILE_ID_LEN], u32, &'a [u8])> {
        let expected = self.expected.remove(link_id)?;
        decode_segment(raw).filter(|(file_id, segment, _)| (*file_id, *segment) == expected)
    }

    /// Keep only the Links `live` holds alive: a Link that died takes its
    /// expectation with it.
    pub fn retain_live(&mut self, live: impl Fn(&[u8; LINK_ID_LEN]) -> bool) {
        self.expected.retain(|link, _| live(link));
    }
}

#[cfg(test)]
mod tests;
