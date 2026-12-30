// SPDX-License-Identifier: Apache-2.0
use std::os::fd::IntoRawFd;

use super::*;

fn scene(tag: &str) -> (std::path::PathBuf, Arc<NodeApi>) {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-files-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    (dir, api)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

/// Where descriptor `fd` of this process points, if it is open.
fn fd_target(fd: i32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()
}

/// A file picked by fd is sealed, read back by range, and deleted; the fd
/// handed over is closed by the call.
#[test]
fn import_by_fd_then_read_then_delete() {
    let (dir, api) = scene("roundtrip");
    let plain = plaintext(200_000);
    let source = dir.join("picked.bin");
    std::fs::write(&source, &plain).expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let before = fd_target(fd);
    assert_eq!(before.as_deref(), Some(source.as_path()), "scene: fd open");
    let rt = runtime();

    let imported = rt
        .block_on(api.file_import_fd(
            "alice".into(),
            fd,
            "picked.bin".into(),
            "application/pdf".into(),
            None,
            u64::MAX,
        ))
        .expect("import");
    assert_eq!(imported.size, plain.len() as u64);
    assert_ne!(fd_target(fd), before, "the call closed the fd it took");

    let window = rt
        .block_on(api.file_read("alice".into(), imported.file_id_hex.clone(), 65_530, 20))
        .expect("read");
    assert_eq!(window, &plain[65_530..65_550]);
    let store = api.open_store("alice").expect("store");
    let id: [u8; 32] = hex::decode(&imported.file_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let info = store.file_info(&id).expect("info").expect("row");
    assert_eq!(
        (info.name.as_str(), info.mime.as_str()),
        ("picked.bin", "application/pdf")
    );
    drop(store);

    assert!(rt
        .block_on(api.file_delete("alice".into(), imported.file_id_hex.clone()))
        .expect("delete"));
    let gone = rt.block_on(api.file_read("alice".into(), imported.file_id_hex, 0, 1));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(gone, Err(FfiError::NotFound(_))), "{gone:?}");
}

/// TASK-708: a photo sent as a file goes byte-for-byte, its EXIF segment
/// (GPS included) with it: the import seals what it reads and strips nothing.
#[test]
fn a_jpeg_imported_as_a_file_keeps_its_exif_gps() {
    let (dir, api) = scene("exif");
    // SOI, APP1 "Exif\0\0" with a TIFF header and the GPS IFD pointer tag
    // (0x8825), then a scan of filler and EOI.
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x1C];
    jpeg.extend_from_slice(b"Exif\0\0");
    jpeg.extend_from_slice(&[b'I', b'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00]);
    jpeg.extend_from_slice(&[0x01, 0x00, 0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00]);
    jpeg.extend_from_slice(&[0xFF, 0xDA]);
    jpeg.extend_from_slice(&plaintext(100_000));
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    let source = dir.join("IMG_0001.jpg");
    std::fs::write(&source, &jpeg).expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let rt = runtime();
    let imported = rt
        .block_on(api.file_import_fd(
            "alice".into(),
            fd,
            "IMG_0001.jpg".into(),
            "image/jpeg".into(),
            None,
            u64::MAX,
        ))
        .expect("import");
    let back = rt
        .block_on(api.file_read("alice".into(), imported.file_id_hex, 0, jpeg.len() as u64))
        .expect("read");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(back.len(), jpeg.len(), "whole file read back");
    assert!(
        back == jpeg,
        "the sealed photo is the picked one, byte for byte"
    );
    let gps_tag = [0x25, 0x88];
    assert!(
        back.windows(6).any(|w| w == b"Exif\0\0") && back.windows(2).any(|w| w == gps_tag),
        "EXIF and its GPS pointer are still there"
    );
}

#[test]
fn bad_arguments_are_refused() {
    let (dir, api) = scene("args");
    let rt = runtime();
    let negative =
        rt.block_on(api.file_import_fd("alice".into(), -1, "a".into(), "b".into(), None, u64::MAX));
    let short = rt.block_on(api.file_read("alice".into(), "ab".repeat(16), 0, 1));
    let not_hex = rt.block_on(api.file_delete("alice".into(), "zz".repeat(32)));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(negative, Err(FfiError::InvalidArgument(_))),
        "{negative:?}"
    );
    assert!(
        matches!(short, Err(FfiError::InvalidArgument(_))),
        "{short:?}"
    );
    assert!(
        matches!(not_hex, Err(FfiError::InvalidArgument(_))),
        "{not_hex:?}"
    );
}

/// TASK-492 (5): a source that tells no size (a pipe) is read only up to
/// the ceiling; one past it is refused and leaves no sealed file behind.
#[test]
fn an_import_past_its_ceiling_is_refused_and_leaves_nothing() {
    let (dir, api) = scene("ceiling");
    let rt = runtime();
    let import = |len: usize, max_bytes: u64| {
        let source = dir.join(format!("picked-{len}.bin"));
        std::fs::write(&source, plaintext(len)).expect("source");
        let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
        rt.block_on(api.file_import_fd(
            "alice".into(),
            fd,
            "picked.bin".into(),
            "application/octet-stream".into(),
            None,
            max_bytes,
        ))
    };
    let at = import(4_096, 4_096);
    let files_dir = min_store::files::files_dir_for(&api.store_path("alice").expect("path"));
    let held_after_at = std::fs::read_dir(&files_dir).expect("files dir").count();
    let past = import(4_097, 4_096);
    let held_after_past = std::fs::read_dir(&files_dir).expect("files dir").count();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(at.expect("at the ceiling: imported").size, 4_096);
    assert!(
        matches!(past, Err(FfiError::InvalidArgument(_))),
        "past the ceiling: {past:?}"
    );
    assert_eq!(held_after_past, held_after_at, "nothing sealed is left");
}

/// The fd is taken before anything can fail: a call refused for its
/// identity name still closes the descriptor it was handed.
#[test]
fn a_refused_import_still_closes_the_fd() {
    let (dir, api) = scene("refused");
    let source = dir.join("picked.bin");
    std::fs::write(&source, b"x").expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let before = fd_target(fd);
    assert!(before.is_some(), "scene: fd open");
    let refused = runtime().block_on(api.file_import_fd(
        "../evil".into(),
        fd,
        "a".into(),
        "b".into(),
        None,
        u64::MAX,
    ));
    let after = fd_target(fd);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(refused.is_err(), "scene: the name is refused");
    assert_ne!(after, before, "the refused call closed the fd");
}

/// The defaults Kotlin reads are the node's, and a value survives the trip
/// across the boundary field by field.
#[test]
fn file_limits_cross_the_boundary_unchanged() {
    let node_default = min_node::file_policy::FileLimits::default();
    let ffi_default = file_limits_default();
    assert_eq!(
        min_node::file_policy::FileLimits::from(ffi_default),
        node_default
    );
    for upload in [
        FileUploadMode::Auto,
        FileUploadMode::NotOverBle,
        FileUploadMode::ButtonOnly,
        FileUploadMode::Never,
    ] {
        let set = FileLimits {
            max_send_bytes: 1,
            max_download_bytes: 2,
            auto_download_bytes: 3,
            slow_eta_secs: 4,
            keep_files_secs: 5,
            sender_hold_secs: 6,
            upload,
        };
        assert_eq!(
            FileLimits::from(min_node::file_policy::FileLimits::from(set)),
            set
        );
    }
}

/// TASK-336: the upload needs a running node, and a malformed id is
/// refused before that. TASK-502 (3): the cancel does not — with no node
/// it is written to the store, so the next start does not resume it.
#[test]
fn upload_commands_without_a_node_say_so() {
    let (dir, api) = scene("upload-cmd");
    let id = hex::encode([0xF1; 32]);
    let upload = runtime().block_on(api.file_upload(id.clone()));
    assert!(matches!(upload, Err(FfiError::NotRunning)), "{upload:?}");
    let cancel = runtime().block_on(api.file_upload_cancel("alice".into(), id.clone()));
    assert!(matches!(cancel, Ok(())), "{cancel:?}");
    assert!(matches!(
        runtime().block_on(api.file_upload("zz".into())),
        Err(FfiError::InvalidArgument(_))
    ));
    std::fs::remove_dir_all(&dir).ok();
}

/// Pushing limits before the node starts is not an error: Android pushes
/// again on start.
#[test]
fn set_file_limits_without_a_node_is_ok() {
    let (dir, api) = scene("limits");
    runtime()
        .block_on(api.set_file_limits(file_limits_default()))
        .expect("not running is fine");
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-332, with no node running: a file by reference and a voice note go
/// into the "waiting for transport" queue, and the history says which is
/// which from the row, not from a name. An id never imported is refused
/// before any row, and the live send paths answer `NotRunning`.
/// TASK-335: a preview given at import reads back in `file_info`; one the
/// wire would refuse is left off and the file still imports.
#[test]
fn a_preview_is_kept_at_import_unless_the_wire_would_refuse_it() {
    let (dir, api) = scene("preview");
    let rt = runtime();
    // The bound Kotlin compresses to is the wire's: an image of exactly
    // that many bytes is kept, one more is left off.
    let cap = api.file_preview_max_bytes() as usize;
    assert_eq!(cap, min_node::MAX_FILE_REF_PREVIEW_BYTES);
    let import = |name: &str, preview: FilePreview| {
        let source = dir.join(name);
        std::fs::write(&source, plaintext(1_000)).expect("source");
        let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
        let imported = rt
            .block_on(api.file_import_fd(
                "alice".into(),
                fd,
                name.into(),
                "video/mp4".into(),
                Some(preview),
                u64::MAX,
            ))
            .expect("import");
        rt.block_on(api.file_info("alice".into(), imported.file_id_hex))
            .expect("info")
            .expect("row")
            .preview
    };
    let kept = FilePreview {
        duration_ms: 61_500,
        image: vec![0x5A; 900],
    };
    let at_cap = FilePreview {
        duration_ms: 1,
        image: vec![0x5A; cap],
    };
    let over = FilePreview {
        duration_ms: 1,
        image: vec![0x5A; cap + 1],
    };
    let shown = import("clip.mp4", kept.clone());
    let full = import("full.mp4", at_cap.clone());
    let refused = import("long.mp4", over);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(shown, Some(kept));
    assert_eq!(full, Some(at_cap));
    assert_eq!(refused, None);
}

#[test]
fn a_file_and_a_voice_note_queue_offline_and_read_back_marked() {
    let (dir, api) = scene("queued");
    let rt = runtime();
    let source = dir.join("report.pdf");
    std::fs::write(&source, plaintext(70_000)).expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let imported = rt
        .block_on(api.file_import_fd(
            "alice".into(),
            fd,
            "report.pdf".into(),
            "application/pdf".into(),
            None,
            u64::MAX,
        ))
        .expect("import");
    let peer = hex::encode([0x7Au8; min_identity::ADDRESS_LEN]);
    let unknown = "77".repeat(32);

    let meta = rt.block_on(api.file_info("alice".into(), imported.file_id_hex.clone()));
    let no_meta = rt.block_on(api.file_info("alice".into(), unknown.clone()));
    let file_send = api.queue_file_offline(
        "alice".into(),
        Some("file-1".into()),
        peer.clone(),
        "the report".into(),
        None,
        None,
        None,
        imported.file_id_hex.clone(),
    );
    let refused = api.queue_file_offline(
        "alice".into(),
        Some("file-unknown".into()),
        peer.clone(),
        String::new(),
        None,
        None,
        None,
        unknown.clone(),
    );
    let note = Attachment {
        name: "voice_1.ogg".into(),
        bytes: vec![9; 500],
    };
    let voice_send = api.queue_voice_offline(
        "alice".into(),
        Some("voice-1".into()),
        peer.clone(),
        None,
        None,
        None,
        note.clone(),
    );
    let live_file = rt.block_on(api.send_file(
        None,
        peer.clone(),
        String::new(),
        None,
        None,
        None,
        imported.file_id_hex.clone(),
    ));
    let live_voice = rt.block_on(api.send_voice(None, peer, None, None, None, note));
    let history = api.history("alice".into(), 10);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        meta.expect("info"),
        Some(FileMeta {
            name: "report.pdf".into(),
            mime: "application/pdf".into(),
            size: 70_000,
            pull: None,
            dropped: false,
            peer_has_it: false,
            preview: None,
            upload: None,
        })
    );
    assert_eq!(no_meta.expect("info"), None);
    assert_eq!(file_send.expect("file queued"), "file-1");
    assert!(matches!(refused, Err(FfiError::NotFound(_))), "{refused:?}");
    assert_eq!(voice_send.expect("note queued"), "voice-1");
    assert!(
        matches!(live_file, Err(FfiError::NotRunning)),
        "{live_file:?}"
    );
    assert!(
        matches!(live_voice, Err(FfiError::NotRunning)),
        "{live_voice:?}"
    );
    let rows: Vec<_> = history
        .expect("history")
        .into_iter()
        .map(|i| (i.send_id, i.file_id_hex, i.voice, i.file_name))
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                Some("file-1".to_string()),
                Some(imported.file_id_hex),
                false,
                // TASK-468: a reference is named by its row in the files store.
                Some("report.pdf".to_string())
            ),
            (
                Some("voice-1".to_string()),
                None,
                true,
                Some("voice_1.ogg".to_string())
            ),
        ]
    );
}

/// TASK-334: a bubble drawn from history, after a restart, reads where the
/// download of its file stands from `file_info`: the state and the bytes
/// held. A file this device sealed has no pull.
/// TASK-336: a sent file whose message names a node tells where its
/// upload stands, from the row; one that names none tells nothing.
#[test]
fn file_info_tells_where_an_upload_stands() {
    let (dir, api) = scene("upload-state");
    let rt = runtime();
    let elsewhere = dir.join("files");
    let sealed =
        min_store::files::seal_into_dir(&elsewhere, plaintext(5000).as_slice()).expect("seal");
    let bob = [0xB0u8; min_identity::ADDRESS_LEN];
    let node = [0x9Au8; min_identity::ADDRESS_LEN];
    let store = api.open_store("alice").expect("store");
    let now = min_store::now_ms();
    assert!(store
        .file_record_reference(&sealed, "a.bin", "application/octet-stream", now)
        .expect("reference"));
    let id_hex = hex::encode(sealed.file_id);
    let info = |api: &NodeApi| {
        rt.block_on(api.file_info("alice".into(), id_hex.clone()))
            .expect("info")
            .expect("known")
            .upload
    };
    let named_none = info(&api);
    assert!(store
        .file_upload_add(
            &sealed.file_id,
            &bob,
            &node,
            &min_store::files::UploadClaim {
                put_key: [1; 32],
                pull_commit: [2; 32],
            },
            now,
        )
        .expect("add"));
    let waiting = info(&api);
    store
        .file_upload_start(&sealed.file_id, now)
        .expect("start");
    store
        .file_upload_set(&sealed.file_id, min_store::files::UploadState::OnNode, now)
        .expect("settle");
    let on_node = info(&api);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(named_none, None);
    assert_eq!(waiting, Some(FileUploadState::Waiting));
    assert_eq!(on_node, Some(FileUploadState::OnNode));
}

#[test]
fn file_info_tells_where_a_pull_stands() {
    let (dir, api) = scene("pull-state");
    let rt = runtime();
    let size = 32 * min_crypto::file_seal::FILE_CHUNK_LEN as usize + 777;
    let elsewhere = dir.join("sender-files");
    let sealed =
        min_store::files::seal_into_dir(&elsewhere, plaintext(size).as_slice()).expect("seal");
    let peer = [0x7Au8; min_identity::ADDRESS_LEN];
    let store = api.open_store("alice").expect("store");
    let now = min_store::now_ms();
    assert!(store
        .file_record_reference(&sealed, "film.mkv", "video/x-matroska", now)
        .expect("reference"));
    assert!(store
        .file_transfer_offer(&sealed.file_id, &peer, None, now)
        .expect("offer"));
    assert!(store
        .file_transfer_accept(&sealed.file_id, false, now)
        .expect("accept"));
    assert!(store
        .file_transfer_advance(&sealed.file_id, 1, now)
        .expect("advance"));
    drop(store);
    let id_hex = hex::encode(sealed.file_id);
    let meta = rt.block_on(api.file_info("alice".into(), id_hex.clone()));
    let paused = rt.block_on(api.file_pause("alice".into(), id_hex));
    let after = api
        .open_store("alice")
        .expect("store")
        .file_transfer(&sealed.file_id)
        .expect("pull");
    let _ = std::fs::remove_dir_all(&dir);

    let held = min_node::file_pull::bytes_before(size as u64, sealed.chunk_len, 1);
    assert!(
        held > 0 && held < size as u64,
        "scene: one segment of several"
    );
    assert_eq!(
        meta.expect("info"),
        Some(FileMeta {
            name: "film.mkv".into(),
            mime: "video/x-matroska".into(),
            size: size as u64,
            pull: Some(FilePull {
                state: FilePullState::Downloading,
                received: held,
            }),
            dropped: false,
            peer_has_it: false,
            preview: None,
            upload: None,
        })
    );
    // TASK-502 (3): with no node the pause is written to the store.
    assert!(matches!(paused, Ok(())), "{paused:?}");
    assert_eq!(
        after.map(|t| t.state),
        Some(min_store::files::TransferState::AskToDownload),
        "the paused pull waits for the tap, not for the next start"
    );
}

/// TASK-338: a file pulled whole counts in its chat; TASK-813: deleting the
/// files peers sent frees it and the bubble then reads it as cleared, its
/// pull back at the tap.
#[test]
fn storage_counts_a_chats_files_and_clears_them() {
    let (dir, api) = scene("storage");
    let rt = runtime();
    let sealed = min_store::files::seal_into_dir(&dir.join("sender-files"), &b"twelve bytes"[..])
        .expect("seal");
    let peer = [0x7Bu8; min_identity::ADDRESS_LEN];
    let store = api.open_store("alice").expect("store");
    let now = min_store::now_ms();
    store
        .file_record_reference(&sealed, "a.bin", "application/octet-stream", now)
        .expect("reference");
    store
        .file_transfer_offer(&sealed.file_id, &peer, None, now)
        .expect("offer");
    store
        .file_transfer_set(&sealed.file_id, min_store::files::TransferState::Done, now)
        .expect("done");
    store
        .inbox_insert_full(min_store::inbox::InboxInsertFull {
            from_hash: peer,
            title: None,
            content: b"",
            received_at_ms: now,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: Some(&sealed.file_id),
            voice: false,
            attachments_dropped: 0,
        })
        .expect("inbox");
    drop(store);
    let peer_hex = hex::encode(peer);
    let usage = rt
        .block_on(api.files_usage("alice".into(), file_limits_default()))
        .expect("usage");
    let other_chat = rt
        .block_on(api.files_clear(
            "alice".into(),
            FilesClearScope::Received,
            Some(hex::encode([0x01u8; min_identity::ADDRESS_LEN])),
            file_limits_default(),
        ))
        .expect("clear another chat");
    let freed = rt
        .block_on(api.files_clear(
            "alice".into(),
            FilesClearScope::Received,
            Some(peer_hex.clone()),
            file_limits_default(),
        ))
        .expect("clear");
    let meta = rt
        .block_on(api.file_info("alice".into(), hex::encode(sealed.file_id)))
        .expect("info")
        .expect("row kept");
    let bad_peer = rt.block_on(api.files_clear(
        "alice".into(),
        FilesClearScope::ChatFiles,
        Some("zz".into()),
        file_limits_default(),
    ));
    let _ = std::fs::remove_dir_all(&dir);

    let twelve = FilesTally {
        bytes: 12,
        files: 1,
    };
    let none = FilesTally { bytes: 0, files: 0 };
    // TASK-813 step 2: an untyped file is of the kind "other".
    let kinds: Vec<KindFilesUsage> = [
        FileKind::Photo,
        FileKind::Video,
        FileKind::Voice,
        FileKind::Document,
        FileKind::Other,
    ]
    .into_iter()
    .map(|kind| KindFilesUsage {
        kind,
        received: if kind == FileKind::Other {
            twelve
        } else {
            none
        },
        sent: none,
    })
    .collect();
    assert_eq!(
        usage,
        FilesUsage {
            held: twelve,
            pinned: none,
            noted: none,
            received: twelve,
            sent: none,
            partial: none,
            chats: vec![ChatFilesUsage {
                peer_hash_hex: peer_hex,
                held: twelve,
                pinned: none,
                received: twelve,
                sent: none,
                kinds: kinds.clone(),
            }],
            kinds,
        }
    );
    assert_eq!(other_chat, FilesTally { bytes: 0, files: 0 });
    assert_eq!(freed, twelve);
    assert!(meta.dropped);
    assert_eq!(
        meta.pull.map(|p| p.state),
        Some(FilePullState::AskToDownload)
    );
    assert!(
        matches!(bad_peer, Err(FfiError::InvalidArgument(_))),
        "{bad_peer:?}"
    );
}

/// TASK-813: what "Clear cache" may take, on a store holding one of each:
/// a file a peer sent, pulled whole; a file this device sent, its recipient
/// done with it; and a download stopped half-way.
struct CacheScene {
    dir: std::path::PathBuf,
    api: Arc<NodeApi>,
    received: [u8; min_crypto::file_seal::FILE_ID_LEN],
    sent: [u8; min_crypto::file_seal::FILE_ID_LEN],
    partial: [u8; min_crypto::file_seal::FILE_ID_LEN],
    partial_path: std::path::PathBuf,
}

/// Bytes of the half-downloaded file the [`CacheScene`] leaves on disk.
const PARTIAL_ON_DISK: usize = 4321;

fn cache_scene(tag: &str) -> CacheScene {
    let (dir, api) = scene(tag);
    let peer = [0x7Cu8; min_identity::ADDRESS_LEN];
    let bob = [0xB1u8; min_identity::ADDRESS_LEN];
    let store = api.open_store("alice").expect("store");
    let files = store.files_dir().expect("files dir");
    let now = min_store::now_ms();
    let elsewhere = dir.join("sender-files");

    let received =
        min_store::files::seal_into_dir(&elsewhere, &b"received bytes"[..]).expect("seal");
    store
        .file_record_reference(&received, "got.jpg", "image/jpeg", now)
        .expect("reference");
    store
        .file_transfer_offer(&received.file_id, &peer, None, now)
        .expect("offer");
    store
        .file_transfer_set(
            &received.file_id,
            min_store::files::TransferState::Done,
            now,
        )
        .expect("done");
    store
        .inbox_insert_full(min_store::inbox::InboxInsertFull {
            from_hash: peer,
            title: None,
            content: b"",
            received_at_ms: now,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: Some(&received.file_id),
            voice: false,
            attachments_dropped: 0,
        })
        .expect("inbox");

    let sent = min_store::files::seal_into_dir(&files, &b"sent bytes, mine"[..]).expect("seal");
    store
        .file_insert(&sent, "mine.pdf", "application/pdf", now)
        .expect("insert");
    store
        .outbox_insert_full(min_store::outbox::OutboxInsertFull {
            send_id: "sid-813",
            dest_hash: bob,
            payload: b"wire",
            payload_kind: min_store::outbox::PayloadKind::RawLxmf,
            title: None,
            content: b"",
            now_ms: now,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(2.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: Some(&sent.file_id),
            voice: false,
        })
        .expect("outbox");
    assert!(store
        .file_ack_record(&sent.file_id, &bob, now)
        .expect("ack"));

    let size = 8 * min_crypto::file_seal::FILE_CHUNK_LEN as usize;
    let partial =
        min_store::files::seal_into_dir(&elsewhere, plaintext(size).as_slice()).expect("seal");
    store
        .file_record_reference(&partial, "film.mkv", "video/x-matroska", now)
        .expect("reference");
    store
        .file_transfer_offer(&partial.file_id, &peer, None, now)
        .expect("offer");
    store
        .file_transfer_accept(&partial.file_id, false, now)
        .expect("accept");
    store
        .file_transfer_advance(&partial.file_id, 1, now)
        .expect("advance");
    let partial_path = min_store::files::pulling_file_path(&files, &partial.file_id);
    std::fs::write(&partial_path, vec![0x5A; PARTIAL_ON_DISK]).expect("partial");
    drop(store);
    CacheScene {
        dir,
        api,
        received: received.file_id,
        sent: sent.file_id,
        partial: partial.file_id,
        partial_path,
    }
}

impl CacheScene {
    fn dropped(
        &self,
        rt: &tokio::runtime::Runtime,
        id: &[u8; min_crypto::file_seal::FILE_ID_LEN],
    ) -> bool {
        rt.block_on(self.api.file_info("alice".into(), hex::encode(id)))
            .expect("info")
            .expect("known")
            .dropped
    }
}

impl Drop for CacheScene {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// TASK-813 AC #3: "Clear cache" takes the download stopped half-way, which
/// starts over, and leaves the files of chats: a file a peer sent may be
/// gone at its sender, and one this device sent has nowhere to come back
/// from (the user's objection, 2026-12-16).
#[test]
fn clear_cache_keeps_chat_files() {
    let scene = cache_scene("cache-keeps");
    let rt = runtime();
    rt.block_on(scene.api.files_clear(
        "alice".into(),
        FilesClearScope::Cache,
        None,
        file_limits_default(),
    ))
    .expect("clear");
    let pull = scene
        .api
        .open_store("alice")
        .expect("store")
        .file_transfer(&scene.partial)
        .expect("pull")
        .expect("row");

    assert!(
        !scene.dropped(&rt, &scene.received),
        "a file a peer sent stays"
    );
    assert!(
        !scene.dropped(&rt, &scene.sent),
        "a file this device sent stays"
    );
    assert!(
        !scene.partial_path.exists(),
        "the half-downloaded file goes"
    );
    assert_eq!(
        (pull.state, pull.next_segment),
        (min_store::files::TransferState::Downloading, 0),
        "the download starts over, as it stood"
    );
}

/// TASK-813 AC #4: the cache the storage screen shows from the core is what
/// "Clear cache" frees: the downloads stopped half-way, byte for byte.
#[test]
fn cache_size_matches_what_clear_frees() {
    let scene = cache_scene("cache-size");
    let rt = runtime();
    let usage = |rt: &tokio::runtime::Runtime| {
        rt.block_on(scene.api.files_usage("alice".into(), file_limits_default()))
            .expect("usage")
    };
    let shown = usage(&rt).partial;
    let freed = rt
        .block_on(scene.api.files_clear(
            "alice".into(),
            FilesClearScope::Cache,
            None,
            file_limits_default(),
        ))
        .expect("clear");
    let after = usage(&rt).partial;

    assert_eq!(
        shown,
        FilesTally {
            bytes: PARTIAL_ON_DISK as u64,
            files: 1
        },
        "scene"
    );
    assert_eq!(freed, shown);
    assert_eq!(after, FilesTally { bytes: 0, files: 0 });
}

/// TASK-813 AC #6, the boundary: the files of chats count and go by
/// origin; each scope takes its own and leaves the other.
#[test]
fn chat_files_clear_by_direction() {
    let scene = cache_scene("by-direction");
    let rt = runtime();
    let clear = |scope| {
        rt.block_on(
            scene
                .api
                .files_clear("alice".into(), scope, None, file_limits_default()),
        )
        .expect("clear")
    };
    let usage = rt
        .block_on(scene.api.files_usage("alice".into(), file_limits_default()))
        .expect("usage");
    let received = clear(FilesClearScope::Received);
    let sent_after_received = scene.dropped(&rt, &scene.sent);
    let sent = clear(FilesClearScope::Sent);

    assert_eq!(received, usage.received);
    assert_eq!(sent, usage.sent);
    assert_eq!((received.files, sent.files), (1, 1), "scene: one of each");
    assert!(!sent_after_received, "deleting received leaves sent");
    assert!(scene.dropped(&rt, &scene.received));
    assert!(scene.dropped(&rt, &scene.sent));
    assert!(scene.partial_path.exists(), "the cache is not theirs");
}

/// TASK-813 step 2 AC #2, the boundary: deleting the files of chats by
/// kind takes the kind chosen, as much as usage shows for it, and leaves
/// the others; the cache, which has no kinds, and an empty choice are
/// refused before anything is touched.
#[test]
fn chat_files_clear_by_kind() {
    let scene = cache_scene("by-kind");
    let rt = runtime();
    let usage = rt
        .block_on(scene.api.files_usage("alice".into(), file_limits_default()))
        .expect("usage");
    let of = |kind: FileKind| {
        *usage
            .kinds
            .iter()
            .find(|k| k.kind == kind)
            .expect("every kind")
    };
    let clear = |scope, kinds: Vec<FileKind>| {
        rt.block_on(scene.api.files_clear_kinds(
            "alice".into(),
            scope,
            kinds,
            None,
            file_limits_default(),
        ))
    };
    let cache = clear(FilesClearScope::Cache, vec![FileKind::Photo]);
    let nothing = clear(FilesClearScope::ChatFiles, vec![]);
    let documents = clear(FilesClearScope::ChatFiles, vec![FileKind::Document]).expect("clear");

    assert_eq!(usage.kinds.len(), 5, "every kind is listed");
    assert_eq!(
        of(FileKind::Photo).received.files,
        1,
        "scene: the received .jpg"
    );
    assert_eq!(of(FileKind::Document).sent.files, 1, "scene: the sent .pdf");
    assert_eq!(
        documents,
        of(FileKind::Document).sent,
        "frees what it shows"
    );
    assert!(scene.dropped(&rt, &scene.sent), "the document goes");
    assert!(!scene.dropped(&rt, &scene.received), "the photo stays");
    assert!(scene.partial_path.exists(), "the cache is not a kind");
    assert!(
        matches!(cache, Err(FfiError::InvalidArgument(_))),
        "{cache:?}"
    );
    assert!(
        matches!(nothing, Err(FfiError::InvalidArgument(_))),
        "{nothing:?}"
    );
}
