// SPDX-License-Identifier: Apache-2.0
//! TASK-336: which node a sent file names, and when its upload starts and
//! stops, over a loop state with an in-memory store.

use min_crypto::file_seal::{FILE_CHUNK_LEN, FILE_KEY_LEN};
use min_identity::PrivateIdentity;
use min_store::files::SealedFile;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::*;
use crate::events::FileUploadStatus;
use crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state;
use crate::node::tests::secure_body_ack_tests::SilentTransport;

const ME: [u8; ADDRESS_LEN] = [0x0A; ADDRESS_LEN];
const BOB: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];
const CAROL: [u8; ADDRESS_LEN] = [0xCA; ADDRESS_LEN];
const ID: FileId = [0xF1; FILE_ID_LEN];
const KEY: [u8; FILE_KEY_LEN] = [1; FILE_KEY_LEN];
const SIZE: u64 = 3_000_000;
const MIB: u64 = 1 << 20;

struct Scene {
    state: NodeLoopState,
    cfg: crate::config::PropagationConfig,
    node: [u8; ADDRESS_LEN],
    events: mpsc::Receiver<NodeEvent>,
    sink: Option<EventSink>,
}

impl Scene {
    /// A sender whose configured node announced `max_file_bytes`; the
    /// file `ID` is recorded.
    fn new(max_file_bytes: Option<u64>) -> Self {
        let mut state = minimal_state(ME);
        let node_id = PrivateIdentity::generate();
        let node =
            min_identity::Destination::single_input(&node_id.public(), "lxmf", &["propagation"])
                .unwrap()
                .hash;
        if let Some(max) = max_file_bytes {
            state.paths.path_table.seed(
                node,
                min_path::PathEntry {
                    public_identity: node_id.public(),
                    hops: 1,
                    app_data: crate::pn_announce::encode(true, 0, 0, max, "pn"),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }
        let cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node)),
            ..Default::default()
        };
        let file = SealedFile {
            file_id: ID,
            file_key: Zeroizing::new(KEY),
            size: SIZE,
            chunk_len: FILE_CHUNK_LEN,
            content_hash: [2; 32],
        };
        state
            .store
            .file_record_reference(&file, "f.bin", "application/octet-stream", 1)
            .unwrap();
        let (tx, events) = mpsc::channel(16);
        Self {
            state,
            cfg,
            node,
            events,
            sink: Some(EventSink::test(tx)),
        }
    }

    fn holder(&mut self, recipient: [u8; ADDRESS_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        self.held(recipient).map(|h| h.node)
    }

    fn held(&mut self, recipient: [u8; ADDRESS_LEN]) -> Option<min_lxmf::FileHolder> {
        let file =
            min_lxmf::FileRef::new(ID, KEY, [2; 32], SIZE, "f.bin", "application/octet-stream")
                .unwrap();
        holder_for(&file, &recipient, &self.cfg, Clock::default(), &self.state)
    }

    fn upload_state(&self) -> Option<UploadState> {
        self.state.store.file_upload(&ID).unwrap().map(|u| u.state)
    }

    fn statuses(&mut self) -> Vec<FileUploadStatus> {
        let mut out = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            if let NodeEvent::FileUpload { file_id, status } = ev {
                assert_eq!(file_id, ID);
                out.push(status);
            }
        }
        out
    }

    /// The queue row of a message carrying `ID` to `dest`.
    fn queue(&self, dest: [u8; ADDRESS_LEN]) -> i64 {
        let send_id = hex::encode(dest);
        self.state
            .store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: &send_id,
                dest_hash: dest,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: None,
                content: b"",
                now_ms: 1,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1.5),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: Some(&ID),
                voice: false,
            })
            .unwrap()
    }
}

/// The node is named when its card holds a file this large, once per file,
/// for its first recipient; a card without files, a smaller limit, no path
/// or "never" name none and record nothing.
#[test]
fn the_holder_is_the_node_whose_card_takes_the_file() {
    let mut s = Scene::new(Some(4 * MIB));
    assert_eq!(s.holder(BOB), Some(s.node));
    assert_eq!(s.upload_state(), Some(UploadState::Waiting));
    // TASK-935: the node serves the file for the key in Bob's reference.
    let claim = |s: &Scene| s.state.store.file_upload(&ID).unwrap().unwrap().claim;
    let named = claim(&s).expect("the claim has its keys");
    let bobs = s.held(BOB).expect("the same one again");
    assert_eq!(bobs.node, s.node);
    assert_eq!(named.pull_commit, file_hold::pull_commit(&bobs.pull_key));
    assert!(s.held(BOB) == Some(bobs), "and the same key");
    assert!(claim(&s) == Some(named), "under the same claim");
    assert_eq!(s.holder(CAROL), None, "held for Bob only");

    for (max, why) in [
        (Some(0), "no files"),
        (Some(MIB), "too small"),
        (None, "no path"),
    ] {
        let mut s = Scene::new(max);
        assert_eq!(s.holder(BOB), None, "{why}");
        assert_eq!(s.upload_state(), None, "{why}");
    }
    let mut s = Scene::new(Some(4 * MIB));
    s.state.device.file_limits.upload = UploadMode::Never;
    assert_eq!(s.holder(BOB), None, "never");
    assert_eq!(s.upload_state(), None);
    let mut s = Scene::new(Some(4 * MIB));
    s.cfg.node_dest_hex = Some(hex::encode(BOB));
    assert_eq!(s.holder(BOB), None, "the node is the recipient");
}

/// A message on the node starts its file's upload in the automatic modes;
/// by hand it waits for the tap. A message to someone the file was not
/// named for starts nothing.
#[test]
fn a_message_on_the_node_starts_its_upload_unless_by_hand() {
    for (mode, started) in [
        (UploadMode::Auto, true),
        (UploadMode::NotOverBle, true),
        (UploadMode::ButtonOnly, false),
    ] {
        let mut s = Scene::new(Some(4 * MIB));
        s.state.device.file_limits.upload = mode;
        s.holder(BOB).unwrap();
        let other = s.queue(CAROL);
        on_message_stored(other, Clock::default(), &s.sink, &mut s.state);
        assert_eq!(s.upload_state(), Some(UploadState::Waiting), "{mode:?}");
        let id = s.queue(BOB);
        on_message_stored(id, Clock::default(), &s.sink, &mut s.state);
        let want = if started {
            UploadState::Pending
        } else {
            UploadState::Waiting
        };
        assert_eq!(s.upload_state(), Some(want), "{mode:?}");
        let told = if started {
            vec![FileUploadStatus::Uploading {
                sent: 0,
                size: SIZE,
            }]
        } else {
            vec![]
        };
        assert_eq!(s.statuses(), told, "{mode:?}");
        // The tap starts it whatever the mode.
        start(ID, Clock::default(), &s.sink, &mut s.state);
        assert_eq!(s.upload_state(), Some(UploadState::Pending), "{mode:?}");
    }
}

/// A recipient pulling directly cancels the upload named for it, and only
/// that one; an ended upload stays ended.
#[test]
fn a_direct_pull_cancels_the_upload_for_that_recipient() {
    let mut s = Scene::new(Some(4 * MIB));
    s.holder(BOB).unwrap();
    on_direct_pull(ID, CAROL, Clock::default(), &s.sink, &mut s.state);
    assert_eq!(s.upload_state(), Some(UploadState::Waiting), "not Carol's");
    on_direct_pull(ID, BOB, Clock::default(), &s.sink, &mut s.state);
    assert_eq!(s.upload_state(), Some(UploadState::Cancelled));
    assert_eq!(s.statuses(), vec![FileUploadStatus::Cancelled]);
    on_direct_pull(ID, BOB, Clock::default(), &s.sink, &mut s.state);
    assert!(s.statuses().is_empty(), "once");
    // Cancelled, the holder is still named: the message carries it.
    assert_eq!(s.holder(BOB), Some(s.node));
}

/// The user's cancel ends an upload in flight and frees its slot.
#[test]
fn cancelling_ends_the_upload_in_flight() {
    let mut s = Scene::new(Some(4 * MIB));
    s.holder(BOB).unwrap();
    start(ID, Clock::default(), &s.sink, &mut s.state);
    let link = [0x11; min_packet::LINK_ID_LEN];
    let now = tokio::time::Instant::now();
    s.state.file_uploads.note_opened(link, ID, s.node, now);
    cancel(ID, Clock::default(), &s.sink, &mut s.state);
    assert!(!s.state.file_uploads.carries(&link));
    assert_eq!(s.upload_state(), Some(UploadState::Cancelled));
    assert_eq!(
        s.statuses(),
        vec![
            FileUploadStatus::Uploading {
                sent: 0,
                size: SIZE
            },
            FileUploadStatus::Cancelled
        ]
    );
}

/// Run the stamp jobs to their end, as the loop's stamp arm does; how many.
async fn finish_stamps(s: &mut Scene, my_dest: &Destination) -> u32 {
    let mut worked = 0;
    while let Some(done) = s.state.propagation.stamps.next().await {
        worked += 1;
        crate::node::stamp_work::on_stamp_done(
            done,
            Clock::default(),
            my_dest,
            &SilentTransport,
            &s.sink,
            &mut s.state,
        )
        .await;
    }
    worked
}

/// TASK-935: a price that comes twice (an answer repeated on its way) is
/// worked once and refuses nothing; the stamp waits for the next Link when
/// this one is gone. A price over the ceiling is not worked at all.
#[tokio::test]
async fn a_price_named_twice_is_worked_once() {
    let mut s = Scene::new(Some(4 * MIB));
    s.holder(BOB).unwrap();
    start(ID, Clock::default(), &s.sink, &mut s.state);
    let over = crate::config::MAX_ACCEPTED_STAMP_COST + 1;
    assert!(!pay(ID, over, 7, &mut s.state), "over the ceiling");
    assert!(s.state.propagation.stamps.is_idle());

    assert!(pay(ID, 1, 7, &mut s.state));
    assert!(pay(ID, 1, 7, &mut s.state), "the same price again");
    let me = PrivateIdentity::generate();
    let my_dest =
        min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    assert_eq!(finish_stamps(&mut s, &my_dest).await, 1);
    assert_eq!(s.state.file_uploads.stamp_of(&ID).map(|p| p.epoch), Some(7));
    assert_eq!(s.upload_state(), Some(UploadState::Pending));

    // The user stops the upload while the next stamp is worked: it is
    // dropped with the upload.
    assert!(pay(ID, 1, 8, &mut s.state));
    cancel(ID, Clock::default(), &s.sink, &mut s.state);
    assert_eq!(finish_stamps(&mut s, &my_dest).await, 1);
    assert_eq!(s.state.file_uploads.stamp_of(&ID), None);
}

/// TASK-935 (review of `f95f4558e`): a node that says "upload" and then asks
/// a price again is not paid without end: its stamps are counted until the
/// upload gets further than it ever was, and a segment past the file is no
/// progress. Control: progress renews the count, so a claim that lapsed on a
/// long upload is paid for again.
#[tokio::test]
async fn a_node_that_asks_again_after_taking_is_not_paid_without_end() {
    let me = PrivateIdentity::generate();
    let my_dest =
        min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let link = [0x12; min_packet::LINK_ID_LEN];
    let past = u32::MAX - 20;
    for (taken_at, paid, end) in [
        (vec![0; 12], 3, UploadState::Refused),
        ((past..past + 12).collect(), 3, UploadState::Refused),
        (vec![0, 0, 1, 1, 1, 0, 1, 0, 1, 0], 6, UploadState::Refused),
        (vec![0, 0, 1, 1, 2, 2], 6, UploadState::Pending),
    ] {
        let mut s = Scene::new(Some(4 * MIB));
        s.holder(BOB).unwrap();
        start(ID, Clock::default(), &s.sink, &mut s.state);
        let mut worked = 0;
        for next_segment in taken_at.clone() {
            // A refused upload has no Link for another answer.
            if s.upload_state() != Some(UploadState::Pending) {
                break;
            }
            for answer in [
                PutAnswer::Pay { cost: 1, epoch: 7 },
                PutAnswer::Upload { next_segment },
            ] {
                let now = tokio::time::Instant::now();
                s.state.file_uploads.note_opened(link, ID, s.node, now);
                on_response(
                    link,
                    Some(&answer.encode()),
                    Clock::default(),
                    &SilentTransport,
                    &s.sink,
                    &mut s.state,
                )
                .await;
                worked += finish_stamps(&mut s, &my_dest).await;
            }
        }
        assert_eq!(worked, paid, "stamps, taken at {taken_at:?}");
        assert_eq!(s.upload_state(), Some(end), "taken at {taken_at:?}");
    }
}
