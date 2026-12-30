// SPDX-License-Identifier: Apache-2.0
//! TASK-336: the sender uploads a
//! file's sealed content to a propagation node, so its recipient can pull it
//! from there while the sender is away.
//!
//! - **Question.** A link request on path `min:file-put` over a client Link
//!   to the node's `lxmf.propagation`, data
//!   `file_id ‖ pull_commit ‖ put_key ‖ size: u64 BE ‖ chunk_len: u32 BE`,
//!   then `epoch: u64 BE ‖ stamp` when it pays ([`PutRequest`]). The node
//!   answers with where the upload stands ([`PutAnswer`]): the segment it
//!   wants next, whole, a price, or a refusal.
//! - **No address** (TASK-935). The question names neither correspondent:
//!   the file is pulled by the key `pull_commit` commits to, the upload
//!   resumed by `put_key` (`min_crypto::file_hold`), and the Link is raised
//!   under a throwaway identity.
//! - **The price.** A new claim pays for its place with a stamp, worked over
//!   the claim, the node and the hour ([`PutRequest::stamp_material`]); the
//!   node names the price ([`PutAnswer::Pay`]) once it has the room. An
//!   upload that goes on pays nothing.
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

use min_crypto::file_hold::{HOLD_COMMIT_LEN, HOLD_KEY_LEN};
use min_crypto::file_seal::FILE_ID_LEN;
use min_identity::{full_hash, ADDRESS_LEN};
use min_packet::request::TRUNCATED_HASH_LEN;
use min_packet::LINK_ID_LEN;
use min_transport::TransportAddr;
use tokio::time::Instant;

use crate::file_policy::UploadMode;
use crate::file_pull::{decode_segment, PULL_RETRY, PULL_STALL};
use crate::stamp::STAMP_SIZE;

/// The link request path of an upload.
pub const FILE_PUT_PATH: &[u8] = b"min:file-put";

/// The path hash requests carry.
pub fn file_put_path_hash() -> [u8; TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(FILE_PUT_PATH)
}

/// `file_id ‖ pull_commit ‖ put_key ‖ size ‖ chunk_len`.
pub const PUT_REQUEST_LEN: usize = FILE_ID_LEN + HOLD_COMMIT_LEN + HOLD_KEY_LEN + 8 + 4;
/// `epoch ‖ stamp`, after the request that pays.
pub const PUT_STAMP_LEN: usize = 8 + STAMP_SIZE;
/// Domain of the work a claim pays with.
const CLAIM_STAMP_DOMAIN: &[u8] = b"min-file-claim-v1";

/// TASK-935: how many stamps one claim is worked before its node counts as
/// refusing it: the second covers an hour that turned while the first was
/// worked, the third a node restarted with another price. Without an end a
/// node that takes no stamp would keep the phone working.
pub const MAX_CLAIM_STAMPS: u32 = 3;

/// How many uploads run at once: one, so an upload does not split the
/// sender's airtime with its own pulls and messages more than it must.
pub const MAX_UPLOADS: usize = 1;

/// TASK-935: the work a new claim pays with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutStamp {
    /// The hour it was worked for, as the node named it.
    pub epoch: u64,
    /// The stamp over [`PutRequest::stamp_material`].
    pub stamp: [u8; STAMP_SIZE],
}

/// The sender's question: where does the upload of this file stand?
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PutRequest {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// Commitment to the key the node serves it to.
    pub pull_commit: [u8; HOLD_COMMIT_LEN],
    /// The key that resumes this upload.
    pub put_key: [u8; HOLD_KEY_LEN],
    /// Plaintext size.
    pub size: u64,
    /// Plaintext chunk length.
    pub chunk_len: u32,
    /// What a new claim pays with; `None` until the node names a price.
    pub stamp: Option<PutStamp>,
}

/// Neither the keys nor what they open.
impl std::fmt::Debug for PutRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PutRequest")
            .field("size", &self.size)
            .field("chunk_len", &self.chunk_len)
            .field("stamp", &self.stamp.map(|s| s.epoch))
            .finish_non_exhaustive()
    }
}

impl PutRequest {
    fn claim(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUT_REQUEST_LEN + PUT_STAMP_LEN);
        out.extend_from_slice(&self.file_id);
        out.extend_from_slice(&self.pull_commit);
        out.extend_from_slice(&self.put_key);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.chunk_len.to_be_bytes());
        out
    }

    /// The request's data.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.claim();
        if let Some(paid) = &self.stamp {
            out.extend_from_slice(&paid.epoch.to_be_bytes());
            out.extend_from_slice(&paid.stamp);
        }
        out
    }

    /// A request's fields; `None` unless the data is exactly that.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let (file_id, rest) = data.split_first_chunk::<FILE_ID_LEN>()?;
        let (pull_commit, rest) = rest.split_first_chunk::<HOLD_COMMIT_LEN>()?;
        let (put_key, rest) = rest.split_first_chunk::<HOLD_KEY_LEN>()?;
        let (size, rest) = rest.split_first_chunk::<8>()?;
        let (chunk_len, rest) = rest.split_first_chunk::<4>()?;
        let stamp = match rest {
            [] => None,
            paid => {
                let (epoch, stamp) = paid.split_first_chunk::<8>()?;
                Some(PutStamp {
                    epoch: u64::from_be_bytes(*epoch),
                    stamp: stamp.try_into().ok()?,
                })
            }
        };
        Some(Self {
            file_id: *file_id,
            pull_commit: *pull_commit,
            put_key: *put_key,
            size: u64::from_be_bytes(*size),
            chunk_len: u32::from_be_bytes(*chunk_len),
            stamp,
        })
    }

    /// What the claim's stamp is worked over: the claim, the `node` it is
    /// made to and the `epoch`. A stamp pays for one file on one node, for
    /// an hour or two: an empty claim collected as stalled pays again.
    pub fn stamp_material(&self, node: &[u8; ADDRESS_LEN], epoch: u64) -> [u8; 32] {
        let mut out = CLAIM_STAMP_DOMAIN.to_vec();
        out.extend_from_slice(node);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&self.claim());
        full_hash(&out)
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
    /// The node holds this id under other keys.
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
    /// TASK-935: there is room; a stamp of `cost` over the claim and this
    /// `epoch` takes the place.
    Pay {
        /// Leading zero bits of the work.
        cost: u32,
        /// The hour the stamp is worked for.
        epoch: u64,
    },
    /// TASK-935: the node checks no more stamps now; ask again later.
    Later,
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
            Self::Pay { cost, epoch } => {
                let mut out = vec![7];
                out.extend_from_slice(&cost.to_be_bytes());
                out.extend_from_slice(&epoch.to_be_bytes());
                out
            }
            Self::Later => vec![8],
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
            [7, price @ ..] => {
                let (cost, epoch) = price.split_first_chunk::<4>()?;
                Self::Pay {
                    cost: u32::from_be_bytes(*cost),
                    epoch: u64::from_be_bytes(epoch.try_into().ok()?),
                }
            }
            [8] => Self::Later,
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

/// TASK-935: where the payment of one claim stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Payment {
    /// The stamp worked and not yet taken or refused by the node.
    stamp: Option<PutStamp>,
    /// A stamp is being worked off the loop.
    working: bool,
    /// Stamps worked since the upload last got further than ever.
    worked: u32,
    /// The furthest segment the node asked for.
    furthest: u32,
}

/// The uploads in flight, by the Link that carries each.
#[derive(Default)]
pub struct FileUploads {
    by_link: HashMap<[u8; LINK_ID_LEN], Upload>,
    /// By file and not by Link: a Link that dies while the stamp is worked
    /// does not lose it.
    payments: HashMap<[u8; FILE_ID_LEN], Payment>,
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

    /// Whether an upload may start for `file_id` now: none runs for it, no
    /// stamp is being worked for it, the cap has room and its retry pause is
    /// over.
    pub fn may_start(&self, file_id: &[u8; FILE_ID_LEN], now: Instant) -> bool {
        self.by_link.len() < MAX_UPLOADS
            && !self.is_paying(file_id)
            && !self.by_link.values().any(|u| &u.file_id == file_id)
            && self.retry_at.get(file_id).is_none_or(|at| now >= *at)
    }

    /// TASK-935: whether a stamp for `file_id` is being worked.
    pub fn is_paying(&self, file_id: &[u8; FILE_ID_LEN]) -> bool {
        self.payments.get(file_id).is_some_and(|p| p.working)
    }

    /// TASK-935: the stamp the claim of `file_id` goes out with.
    pub fn stamp_of(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<PutStamp> {
        self.payments.get(file_id)?.stamp
    }

    /// TASK-935: the node asks a stamp for `file_id`. `true`: one is to be
    /// worked, and [`Self::note_paid`] brings it. `false`: one is worked
    /// already, or [`MAX_CLAIM_STAMPS`] were and the node took none.
    pub fn start_paying(&mut self, file_id: [u8; FILE_ID_LEN]) -> bool {
        let payment = self.payments.entry(file_id).or_default();
        // The stamp it went out with is the one refused.
        payment.stamp = None;
        if payment.working || payment.worked >= MAX_CLAIM_STAMPS {
            return false;
        }
        payment.working = true;
        payment.worked += 1;
        true
    }

    /// TASK-935: the work for `file_id` ended, with a `stamp` or without. The
    /// upload that waited for it, if its Link still carries it, waits anew.
    pub fn note_paid(
        &mut self,
        file_id: &[u8; FILE_ID_LEN],
        stamp: Option<PutStamp>,
        now: Instant,
    ) -> Option<[u8; LINK_ID_LEN]> {
        if let Some(payment) = self.payments.get_mut(file_id) {
            payment.working = false;
            payment.stamp = stamp;
        }
        let link = self.link_of(file_id)?;
        self.note_alive(&link, now);
        Some(link)
    }

    /// TASK-935: the node took the claim of `file_id` and wants the segment
    /// `next`, if the file has it: the stamp is spent. The count of stamps
    /// starts over only when the upload is further than it ever was, or a
    /// node that takes the claim and asks a price again would be paid
    /// without end.
    pub fn note_taken(&mut self, file_id: &[u8; FILE_ID_LEN], next: Option<u32>) {
        let Some(payment) = self.payments.get_mut(file_id).filter(|p| !p.working) else {
            return;
        };
        payment.stamp = None;
        if let Some(next) = next.filter(|next| *next > payment.furthest) {
            payment.furthest = next;
            payment.worked = 0;
        }
    }

    /// TASK-935: the upload of `file_id` ended, and what was paid for it
    /// with it.
    pub fn forget_payment(&mut self, file_id: &[u8; FILE_ID_LEN]) {
        if !self.is_paying(file_id) {
            self.payments.remove(file_id);
        }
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
    /// paused for [`PULL_RETRY`]. One whose stamp is being worked waits for
    /// this device, not for the node.
    pub fn take_stalled(&mut self, now: Instant) -> Vec<Upload> {
        let stalled: Vec<_> = self
            .by_link
            .iter()
            .filter(|(_, u)| {
                (now.saturating_duration_since(u.waiting_since) >= PULL_STALL
                    && !self.is_paying(&u.file_id))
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
