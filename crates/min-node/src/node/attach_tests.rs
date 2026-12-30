// SPDX-License-Identifier: Apache-2.0
//! TASK-332: the send side of an attachment — what is refused before the
//! queue, and how a queue row rebuilds the wire it was sent with.

use super::*;
use crate::file_policy::{FileLimits, INLINE_MAX_BYTES};

const DEK: [u8; 32] = [0x31; 32];
const NOW_MS: i64 = 1_800_000_000_000;

fn bytes(len: u64) -> Vec<u8> {
    vec![0xA5; len as usize]
}

fn reference(size: u64) -> min_lxmf::FileRef {
    min_lxmf::FileRef::new([1; 32], [2; 32], [3; 32], size, "a.bin", "application/x-a").unwrap()
}

/// Every refusal, with each boundary on both sides.
#[test]
fn attach_refusal_table() {
    let limits = FileLimits {
        max_send_bytes: 1000,
        ..FileLimits::default()
    };
    let at_cap = || ("a".to_string(), bytes(INLINE_MAX_BYTES));
    let past_cap = || ("a".to_string(), bytes(INLINE_MAX_BYTES + 1));
    let table: [(&str, OutAttach, Option<SendFailReason>); 11] = [
        ("text", OutAttach::none(), None),
        (
            "image at cap",
            OutAttach::Inline {
                image: Some(at_cap()),
                files: vec![],
            },
            None,
        ),
        (
            "image past cap",
            OutAttach::Inline {
                image: Some(past_cap()),
                files: vec![],
            },
            Some(SendFailReason::AttachmentTooLarge),
        ),
        (
            "inline file past cap",
            OutAttach::Inline {
                image: None,
                files: vec![past_cap()],
            },
            Some(SendFailReason::AttachmentTooLarge),
        ),
        (
            "two inline files",
            OutAttach::Inline {
                image: None,
                files: vec![at_cap(), at_cap()],
            },
            Some(SendFailReason::OneFilePerMessage),
        ),
        ("voice at cap", OutAttach::Voice(at_cap()), None),
        (
            "voice past cap",
            OutAttach::Voice(past_cap()),
            Some(SendFailReason::AttachmentTooLarge),
        ),
        (
            "reference at the send limit",
            OutAttach::Reference(reference(1000)),
            None,
        ),
        (
            "reference past the send limit",
            OutAttach::Reference(reference(1001)),
            Some(SendFailReason::FileOverLimit),
        ),
        // A reference is never judged by the inline cap.
        (
            "reference past the inline cap",
            OutAttach::Reference(reference(INLINE_MAX_BYTES + 1)),
            Some(SendFailReason::FileOverLimit),
        ),
        (
            "large reference under a large limit",
            OutAttach::Reference(reference(INLINE_MAX_BYTES + 1)),
            None,
        ),
    ];
    let mut ran = 0;
    for (row, attach, want) in table {
        let limits = if row == "large reference under a large limit" {
            FileLimits::default()
        } else {
            limits
        };
        assert_eq!(attach_refusal(&attach, &limits), want, "{row}");
        ran += 1;
    }
    assert_eq!(ran, 11, "execution note: the table ran whole");
}

/// A store on disk, so it has a files directory; removed on drop.
struct DiskStore {
    db: std::path::PathBuf,
    store: min_store::Store,
}

impl DiskStore {
    fn new(tag: &str) -> Self {
        let db =
            std::env::temp_dir().join(format!("min-node-attach-{tag}-{}.db", std::process::id()));
        let store = min_store::Store::open(&db, Some(DEK)).unwrap();
        Self { db, store }
    }

    fn import(&self, plain: &[u8], name: &str, mime: &str) -> [u8; 32] {
        let dir = self.store.files_dir().unwrap();
        let sealed = min_store::files::seal_into_dir(&dir, plain).unwrap();
        self.store.file_insert(&sealed, name, mime, NOW_MS).unwrap();
        sealed.file_id
    }

    /// The queue row `handle_send_lxmf_secure_routed` lays down.
    fn queue(&self, send_id: &str, attach: &OutAttach) -> i64 {
        let file = attach.file();
        let image = attach.image();
        self.store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id,
                dest_hash: [9; ADDRESS_LEN],
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: None,
                content: b"caption",
                now_ms: NOW_MS,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1.5),
                image_bytes: image.map(|(_, b)| b.as_slice()),
                image_type: image.map(|(t, _)| t.as_str()),
                file_name: file.map(|(n, _)| n.as_bytes()),
                file_bytes: file.map(|(_, b)| b.as_slice()),
                file_id: attach.file_id(),
                voice: attach.is_voice(),
            })
            .unwrap()
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(min_store::files::files_dir_for(&self.db));
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.db.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(name));
        }
    }
}

fn wire(me: &PrivateIdentity, attach: &OutAttach) -> Vec<u8> {
    min_lxmf::build_with_attach(
        me,
        [9; ADDRESS_LEN],
        1.5,
        b"caption",
        None,
        None,
        None,
        attach.wire(),
    )
}

/// Every shape comes back from its queue row as it went in, so a resend
/// builds the same wire and the same `msg_hash`.
#[test]
fn a_queue_row_rebuilds_every_attachment_shape() {
    let disk = DiskStore::new("rebuild");
    let me = PrivateIdentity::generate();
    let file_id = disk.import(&bytes(200_000), "big.bin", "application/octet-stream");
    let shapes = [
        ("text", OutAttach::none()),
        (
            "image",
            OutAttach::Inline {
                image: Some(("png".into(), bytes(10))),
                files: vec![],
            },
        ),
        (
            "inline file",
            OutAttach::Inline {
                image: None,
                files: vec![("voice_1.m4a".into(), bytes(10))],
            },
        ),
        ("voice", OutAttach::Voice(("voice_1.m4a".into(), bytes(10)))),
        (
            "reference",
            OutAttach::Reference(file_ref_of(&disk.store, &file_id).unwrap()),
        ),
    ];
    let mut ran = 0;
    for (i, (shape, attach)) in shapes.iter().enumerate() {
        let id = disk.queue(&format!("s{i}"), attach);
        let msg = load_queued_message(&disk.store, id).expect(shape);
        assert_eq!(&msg.attach, attach, "{shape}");
        assert_eq!(wire(&me, &msg.attach), wire(&me, attach), "{shape}");
        ran += 1;
    }
    assert_eq!(ran, 5, "execution note: every shape ran");
}

/// TASK-336: a reference sent naming its holder comes back from the queue
/// naming the same node, so the resend keeps its bytes; without the record
/// it would not, and a row to another recipient names none.
#[test]
fn a_queued_reference_names_the_holder_it_was_sent_with() {
    let disk = DiskStore::new("holder");
    let me = PrivateIdentity::generate();
    let file_id = disk.import(&bytes(70_000), "a.bin", "application/x-a");
    let node = [0x9A; ADDRESS_LEN];
    assert!(disk
        .store
        .file_upload_add(
            &file_id,
            &[9; ADDRESS_LEN],
            &node,
            &min_store::files::UploadClaim {
                put_key: [1; 32],
                pull_commit: [2; 32],
            },
            NOW_MS,
        )
        .unwrap());
    let sent = OutAttach::Reference(
        file_ref_of(&disk.store, &file_id)
            .unwrap()
            .with_holder(Some(min_lxmf::FileHolder {
                node,
                pull_key: min_crypto::file_hold::pull_key(
                    &disk.store.file_key(&file_id).unwrap().unwrap(),
                    &file_id,
                    &[1; 32],
                ),
            })),
    );
    let bare = OutAttach::Reference(file_ref_of(&disk.store, &file_id).unwrap());
    assert_ne!(
        wire(&me, &sent),
        wire(&me, &bare),
        "the holder is on the wire"
    );
    let id = disk.queue("held", &sent);
    let msg = load_queued_message(&disk.store, id).unwrap();
    assert_eq!(wire(&me, &msg.attach), wire(&me, &sent));

    let mut row = disk.store.outbox_get(id).unwrap().unwrap();
    row.dest_hash = [8; ADDRESS_LEN];
    assert_eq!(
        queued_attach(&disk.store, &row),
        Ok(bare),
        "another recipient"
    );
}

/// The reference is the one the import sealed: id, key, hash, size, name
/// and type all come from the `files` row.
#[test]
fn file_ref_of_carries_the_imported_file() {
    let disk = DiskStore::new("ref");
    let plain = bytes(70_000);
    let file_id = disk.import(&plain, "отчёт.pdf", "application/pdf");
    let file = file_ref_of(&disk.store, &file_id).unwrap();
    assert_eq!(file.file_id(), &file_id);
    assert_eq!(
        *file.file_key(),
        *disk.store.file_key(&file_id).unwrap().unwrap()
    );
    let info = disk.store.file_info(&file_id).unwrap().unwrap();
    assert_eq!(file.content_hash(), &info.content_hash);
    assert_eq!(file.size(), plain.len() as u64);
    assert_eq!((file.name(), file.mime()), ("отчёт.pdf", "application/pdf"));
}

/// Negative: a file never imported, and a queue row whose file is gone,
/// are refused by name instead of rebuilt into a different wire.
#[test]
fn a_missing_file_is_refused_by_name() {
    let disk = DiskStore::new("missing");
    assert_eq!(
        file_ref_of(&disk.store, &[0x77; 32]),
        Err(SendFailReason::FileMissing)
    );
    // A row naming a file this store does not hold, as after a delete.
    let id = disk.queue("s", &OutAttach::Reference(reference(10)));
    let row = disk.store.outbox_get(id).unwrap().unwrap();
    assert_eq!(row.file_id, Some([1; 32]), "the row names the file");
    assert_eq!(
        queued_attach(&disk.store, &row),
        Err(SendFailReason::FileMissing)
    );
    assert!(load_queued_message(&disk.store, id).is_none());
}

/// SEC-5: an unverified sender's voice mark does not reach the caller, and
/// no file is named; a verified one's does.
#[test]
fn an_unverified_message_carries_no_voice_mark() {
    let alice = PrivateIdentity::generate();
    let note = ("voice_1.m4a".to_string(), bytes(10));
    let wire = min_lxmf::build_with_attach(
        &alice,
        [9; ADDRESS_LEN],
        1.0,
        b"",
        None,
        None,
        None,
        min_lxmf::Attach::Voice(&note),
    );
    let parsed = min_lxmf::parse(&wire).unwrap();
    assert!(parsed.voice, "control: the mark is on the wire");
    let shown = crate::events::LxmfOutcome::from_parsed(parsed.clone(), true);
    assert!(shown.voice && shown.files == vec![note]);
    let hidden = crate::events::LxmfOutcome::from_parsed(parsed, false);
    assert!(!hidden.voice && hidden.files.is_empty() && hidden.file_id.is_none());
}

/// A reference and a voice note that arrived while the store was locked
/// come out of the spool as they went in: the drain records the reference
/// and the rows and events carry the mark.
#[test]
fn the_spool_drain_records_the_reference_and_keeps_the_voice_mark() {
    let disk = DiskStore::new("drain");
    let me = PrivateIdentity::generate();
    let file = reference(9_000);
    let row = |content: &[u8]| crate::spool::SpoolRecord {
        source_hash: [4; ADDRESS_LEN],
        title: None,
        content: content.to_vec(),
        received_at: NOW_MS,
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp: 1.0,
        image: None,
        file: None,
        msg_hash: None,
        voice: false,
        file_ref: None,
        attachments_dropped: 0,
    };
    let mut by_ref = row(b"see file");
    by_ref.file_ref = Some(Box::new(file.clone()));
    by_ref.msg_hash = Some([1; min_identity::TRUNCATED_HASH_LEN]);
    let mut note = row(b"");
    note.file = Some(("voice_1.m4a".into(), bytes(10)));
    note.voice = true;
    note.msg_hash = Some([2; min_identity::TRUNCATED_HASH_LEN]);
    for rec in [&by_ref, &note] {
        let sealed = crate::spool::seal_to_self(&me, rec).unwrap();
        disk.store.spool_append(&sealed, NOW_MS).unwrap();
    }

    let events = drain_inbound_spool_sync(&disk.store, &me);
    let marks: Vec<_> = events
        .iter()
        .filter_map(|ev| match ev {
            NodeEvent::LxmfReceived { file_id, voice, .. } => Some((*file_id, *voice)),
            _ => None,
        })
        .collect();
    assert_eq!(marks, vec![(Some([1; 32]), false), (None, true)]);
    let held = disk.store.file_info(&[1; 32]).unwrap().expect("recorded");
    assert_eq!((held.size, held.name.as_str()), (9_000, "a.bin"));
    let rows: Vec<_> = disk
        .store
        .inbox_list(10)
        .unwrap()
        .iter()
        .map(|r| (r.file_id, r.voice))
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.contains(&(Some([1; 32]), false)) && rows.contains(&(None, true)));
}

/// TASK-490: a spooled message the user erased before the drain (the
/// tombstone stands with no row yet) brings no file out of the spool.
#[test]
fn the_spool_drain_records_no_file_for_an_erased_message() {
    let disk = DiskStore::new("drain-erased");
    let me = PrivateIdentity::generate();
    let rec = crate::spool::SpoolRecord {
        source_hash: [4; ADDRESS_LEN],
        title: None,
        content: b"see file".to_vec(),
        received_at: NOW_MS,
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp: 1.0,
        image: None,
        file: None,
        msg_hash: Some([1; min_identity::TRUNCATED_HASH_LEN]),
        voice: false,
        file_ref: Some(Box::new(reference(9_000))),
        attachments_dropped: 0,
    };
    let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
    disk.store.spool_append(&sealed, NOW_MS).unwrap();
    disk.store
        .erase_direct(
            rec.source_hash,
            &min_store::erase::ChatMessage::ReceivedAt(rec.lxmf_timestamp),
            false,
            NOW_MS,
        )
        .unwrap();

    let events = drain_inbound_spool_sync(&disk.store, &me);
    assert!(events.is_empty(), "an erased message is not shown");
    assert_eq!(
        disk.store.spool_count().unwrap(),
        0,
        "its spool row is dealt with"
    );
    assert!(disk.store.file_info(&[1; 32]).unwrap().is_none());
    assert!(disk.store.file_transfer(&[1; 32]).unwrap().is_none());
    assert!(!disk.store.take_file_offered());
}

/// TASK-770, security review of `7927f2602`: what a pull under the lock left
/// on the disk is taken up by the drain only if it opens under the key of
/// the reference the drain records. The id is the sender's choice, so a
/// second reference may name it with another key (another sender, or the
/// first message refused by the drain); its row must not stand on bytes
/// pulled under the other one. The arms: the file whole or one segment of
/// it, under the recorded reference's own key (the control: taken up) or
/// under another key (left behind, the pull starts from nothing).
#[test]
fn the_drain_takes_up_only_bytes_its_reference_opens() {
    let me = PrivateIdentity::generate();
    let plain: Vec<u8> = (0..3 * (1u32 << 20) + 12_345)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut seen = Vec::new();
    for whole in [true, false] {
        for own_key in [true, false] {
            let disk = DiskStore::new(&format!("take-up-{whole}-{own_key}"));
            let dir = disk.store.files_dir().unwrap();
            // What the pull under the lock wrote, under its reference's key;
            // no row names it yet.
            let pulled = min_store::files::seal_into_dir(&dir, plain.as_slice()).unwrap();
            let id = pulled.file_id;
            let sealed = min_store::files::sealed_file_path(&dir, &id);
            let partial = min_store::files::pulling_file_path(&dir, &id);
            if !whole {
                let first =
                    crate::file_pull::segment_bytes(pulled.size, pulled.chunk_len, 0).unwrap();
                let bytes = std::fs::read(&sealed).unwrap();
                std::fs::write(&partial, &bytes[..first.end as usize]).unwrap();
                std::fs::remove_file(&sealed).unwrap();
            }
            let key = if own_key {
                *pulled.file_key
            } else {
                [0x5B; 32]
            };
            let reference = min_lxmf::FileRef::new(
                id,
                key,
                pulled.content_hash,
                pulled.size,
                "clip.mp4",
                "video/mp4",
            )
            .unwrap();
            let rec = crate::spool::SpoolRecord {
                source_hash: [4; ADDRESS_LEN],
                title: None,
                content: Vec::new(),
                received_at: NOW_MS,
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp: 1.0,
                image: None,
                file: None,
                msg_hash: Some([7; min_identity::TRUNCATED_HASH_LEN]),
                voice: false,
                file_ref: Some(Box::new(reference)),
                attachments_dropped: 0,
            };
            let row = crate::spool::seal_to_self(&me, &rec).unwrap();
            disk.store.spool_append(&row, NOW_MS).unwrap();

            let events = drain_inbound_spool_sync(&disk.store, &me);
            assert_eq!(events.len(), 1, "the message is told");
            let pull = disk.store.file_transfer(&id).unwrap().expect("a pull row");
            seen.push((
                whole,
                own_key,
                pull.state,
                pull.next_segment,
                sealed.exists(),
                partial.exists(),
            ));
            if whole && own_key {
                let read = disk.store.file_read(&id, 0, 1024).unwrap();
                assert_eq!(read, plain[..1024], "control: the file taken up opens");
            }
        }
    }
    use min_store::files::TransferState::{Done, Offered};
    assert_eq!(
        seen,
        vec![
            (true, true, Done, 4, true, false),
            (true, false, Offered, 0, false, false),
            (false, true, Offered, 1, false, true),
            (false, false, Offered, 0, false, false),
        ],
        "(whole, own key, state, next segment, sealed file, partial file)"
    );
}
