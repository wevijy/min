// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::intro_carrier;
use min_node::pq_bundle_session;
use min_node::{node_loop, CancellationToken, EventSink, NodeContext};
use min_store::Store;

fn scratch_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("min-cli-chat-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn content(seed: u32, len: usize) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (s >> 24) as u8
        })
        .collect()
}

fn fast_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.outbox.tick_interval_secs = 1;
    c
}

#[test]
fn meter_counts_bytes_since_its_start() {
    let t0 = Instant::now();
    let meter = Meter::new(t0, 1_000);
    assert_eq!(meter.rate(1_000, t0), 0, "no time, no rate");
    assert_eq!(
        meter.rate(3_001_000, t0 + Duration::from_secs(2)),
        1_500_000
    );
    assert_eq!(
        meter.rate(500, t0 + Duration::from_secs(1)),
        0,
        "never below its start"
    );
}

#[test]
fn the_cli_pulls_every_file_at_once_however_slow() {
    let limits = cli_file_limits();
    assert_eq!(limits.auto_download_bytes, limits.max_download_bytes);
    assert_eq!(limits.slow_eta_secs, u64::MAX);
}

#[test]
fn a_video_is_sent_with_a_type_the_phone_plays() {
    assert_eq!(mime_for(Path::new("/x/Clip.MP4")), "video/mp4");
    assert_eq!(mime_for(Path::new("voice.ogg")), "audio/ogg");
    assert_eq!(mime_for(Path::new("noext")), "application/octet-stream");
}

#[test]
fn a_saved_file_never_overwrites_and_keeps_only_its_name() {
    let dir = scratch_dir("free-path");
    assert_eq!(free_path(&dir, "../../etc/passwd"), dir.join("passwd"));
    std::fs::write(dir.join("clip.mp4"), b"x").unwrap();
    std::fs::write(dir.join("clip (1).mp4"), b"x").unwrap();
    assert_eq!(free_path(&dir, "clip.mp4"), dir.join("clip (2).mp4"));
}

/// Commands that need a peer say so, and a bad address is refused, before
/// anything reaches the node.
#[tokio::test]
async fn input_without_a_peer_or_with_a_bad_address_is_refused() {
    let (tx, mut rx) = mpsc::channel(4);
    let open: StoreOpener = Arc::new(|| Ok(Store::open_in_memory()?));
    let mut chat = Chat::new(tx, open, scratch_dir("refused"));
    let err = chat.input("hello").await.unwrap_err().to_string();
    assert!(err.contains("/to"), "{err}");
    assert!(chat.input("/to abcd").await.is_err());
    assert!(chat.input("/frobnicate").await.is_err());
    assert!(rx.try_recv().is_err(), "nothing was sent");
}

/// A node standing in for the phone: the same `node_loop` the FFI drives.
struct Phone {
    commands: mpsc::Sender<NodeCommand>,
    events: mpsc::Receiver<NodeEvent>,
}

impl Phone {
    async fn until<T>(&mut self, what: &str, mut pick: impl FnMut(NodeEvent) -> Option<T>) -> T {
        let wait = async {
            loop {
                match self.events.recv().await {
                    Some(event) => {
                        if let Some(got) = pick(event) {
                            return got;
                        }
                    }
                    None => panic!("phone events closed before {what}"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(120), wait)
            .await
            .unwrap_or_else(|_| panic!("phone: no {what}"))
    }
}

/// Lines the CLI printed, read until one matches.
async fn cli_line(lines: &mut mpsc::UnboundedReceiver<String>, needle: &str) -> String {
    let wait = async {
        loop {
            let line = lines.recv().await.expect("the chat stopped");
            if line.contains(needle) {
                return line;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(120), wait)
        .await
        .unwrap_or_else(|_| panic!("the CLI never printed {needle:?}"))
}

/// AC#2: the CLI's `run` chat and a phone's node swap cards, then text,
/// files both ways and a voice note. The CLI side is the code `min run`
/// runs (`Chat` + `run`, fed by typed lines); the phone side is a bare node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_and_a_phone_swap_cards_then_text_and_files() {
    let dir = scratch_dir("phone");
    let files_dir = dir.join("received");
    let pc = PrivateIdentity::generate();
    let phone = PrivateIdentity::generate();
    let pc_lxmf = Destination::single_input(&pc.public(), "lxmf", &["delivery"]).unwrap();
    let phone_lxmf = Destination::single_input(&phone.public(), "lxmf", &["delivery"]).unwrap();
    let (pc_dest, phone_dest) = (pc_lxmf.hash, phone_lxmf.hash);
    let pc_db = dir.join("pc.db");
    let phone_db = dir.join("phone.db");
    let now_ms = min_store::now_ms();
    let now_secs = u64::try_from(now_ms / 1000).unwrap();

    // 1. Cards, before either node runs. The phone takes the CLI's link in
    //    as `intro_card_import` does; the CLI takes the phone's card, built
    //    as `intro_card_export` builds it, with `card-add`.
    let pc_store = Store::open(&pc_db, None).unwrap();
    let phone_store = Store::open(&phone_db, None).unwrap();
    let pc_link =
        intro_carrier::link(&crate::card::own_card(&pc, &pc_store, "desk", now_secs).unwrap());
    let phone_spk = pq_bundle_session::load_own_prekeys(&phone_store, now_secs)
        .unwrap()
        .current();
    let phone_link = intro_carrier::link(&pq_bundle_session::build_own_intro_card(
        &phone,
        &phone_lxmf,
        &phone_spk,
        "Redmi",
    ));
    let on_phone = pq_bundle_session::bind_verified_intro_card(
        &intro_carrier::parse_link(&pc_link).unwrap(),
        &phone_store,
        now_ms,
    )
    .unwrap();
    assert_eq!(on_phone.dest_hash, pc_dest);
    let on_pc = crate::card::add_card(&pc_store, &phone_link, now_ms).unwrap();
    assert_eq!(on_pc.dest_hash, phone_dest);

    // The phone's video, imported as `file_import_fd` does. Over the
    // default auto-download threshold, so the pull starts only because the
    // CLI downloads without a tap.
    let video_len =
        usize::try_from(min_node::file_policy::DEFAULT_AUTO_DOWNLOAD_BYTES).unwrap() + 12_345;
    let video = content(0x458, video_len);
    let sealed =
        min_store::files::seal_into_dir(&phone_store.files_dir().unwrap(), video.as_slice())
            .unwrap();
    phone_store
        .file_insert(&sealed, "clip.mp4", "video/mp4", now_ms)
        .unwrap();

    // 2. The nodes: the CLI listens, the phone connects.
    let server = min_transport::serve("127.0.0.1:0", None).await.unwrap();
    let addr = server.local_addr.to_string();
    let (pc_ev_tx, pc_ev_rx) = mpsc::channel(1024);
    let (pc_cmd_tx, pc_cmd_rx) = mpsc::channel(64);
    let cancel_pc = CancellationToken::new();
    let pc_node = tokio::spawn(node_loop(
        server,
        NodeContext {
            clock: Default::default(),
            identity_name: "desk".into(),
            me: pc,
            my_lxmf_dest: pc_lxmf,
            my_propagation_dest: None,
            store: pc_store,
            seconds: 0,
            config: fast_config(),
            events_tx: Some(EventSink::test(pc_ev_tx)),
            shutdown: Some(cancel_pc.clone()),
            commands: Some(pc_cmd_rx),
        },
    ));
    let open_db = pc_db.clone();
    let open: StoreOpener = Arc::new(move || Ok(Store::open(&open_db, None)?));
    let chat = Chat::new(pc_cmd_tx, open, files_dir.clone());
    chat.start().await.unwrap();
    let (typed_tx, typed_rx) = mpsc::channel(16);
    let (lines_tx, mut lines) = mpsc::unbounded_channel();
    let chat_task = tokio::spawn(run(chat, pc_ev_rx, typed_rx, move |l| {
        let _ = lines_tx.send(l.to_owned());
    }));

    let client = min_transport::connect_persistent(&addr, None)
        .await
        .unwrap();
    let (ph_ev_tx, ph_ev_rx) = mpsc::channel(1024);
    let (ph_cmd_tx, ph_cmd_rx) = mpsc::channel(64);
    let cancel_phone = CancellationToken::new();
    let phone_node = tokio::spawn(node_loop(
        client,
        NodeContext {
            clock: Default::default(),
            identity_name: "Redmi".into(),
            me: phone,
            my_lxmf_dest: phone_lxmf,
            my_propagation_dest: None,
            store: phone_store,
            seconds: 0,
            config: fast_config(),
            events_tx: Some(EventSink::test(ph_ev_tx)),
            shutdown: Some(cancel_phone.clone()),
            commands: Some(ph_cmd_rx),
        },
    ));
    let mut ph = Phone {
        commands: ph_cmd_tx,
        events: ph_ev_rx,
    };
    ph.until("the CLI's announce", |e| match e {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if destination_hash == pc_dest => Some(()),
        _ => None,
    })
    .await;

    // 3. The phone writes first; the CLI prints it and replies to it.
    ph.commands
        .send(NodeCommand::SendLxmf {
            send_id: "ph-1".into(),
            recipient_hash: pc_dest,
            title: Vec::new(),
            content: b"hi desk".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
    let got = cli_line(&mut lines, "hi desk").await;
    assert!(!got.contains("unverified"), "{got}");
    typed_tx.send("hello phone".into()).await.unwrap();
    let reply = ph
        .until("the CLI's reply", |e| match e {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                verified,
                ..
            } if source_hash == pc_dest => Some((content, verified)),
            _ => None,
        })
        .await;
    assert_eq!(reply, (b"hello phone".to_vec(), true));

    // 4. The phone's video: the CLI pulls it at once and saves it.
    ph.commands
        .send(NodeCommand::SendFile {
            send_id: "ph-file".into(),
            recipient_hash: pc_dest,
            content: Vec::new(),
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            file_id: sealed.file_id,
        })
        .await
        .unwrap();
    let saved = cli_line(&mut lines, "file saved").await;
    assert!(
        saved.contains("B/s"),
        "the line names the pull rate: {saved}"
    );
    assert_eq!(std::fs::read(files_dir.join("clip.mp4")).unwrap(), video);

    // 5. A file from the CLI: the phone pulls it from the CLI's node.
    let outgoing = content(0x5EC, (1 << 20) + 3);
    let out_path = dir.join("desk-video.mp4");
    std::fs::write(&out_path, &outgoing).unwrap();
    typed_tx
        .send(format!("/file {}", out_path.display()))
        .await
        .unwrap();
    let offered = ph
        .until("the CLI's file", |e| match e {
            NodeEvent::LxmfReceived {
                source_hash,
                file_id: Some(id),
                ..
            } if source_hash == pc_dest => Some(id),
            _ => None,
        })
        .await;
    ph.until("the pulled file", |e| match e {
        NodeEvent::FileTransfer {
            file_id,
            status: FileTransferStatus::Done,
        } if file_id == offered => Some(()),
        _ => None,
    })
    .await;
    cli_line(&mut lines, "downloaded file").await;

    // 6. A voice note from the CLI arrives marked as one.
    let note = content(0x0CE, 3_000);
    let note_path = dir.join("note.ogg");
    std::fs::write(&note_path, &note).unwrap();
    typed_tx
        .send(format!("/voice {}", note_path.display()))
        .await
        .unwrap();
    let voice = ph
        .until("the CLI's voice note", |e| match e {
            NodeEvent::LxmfReceived {
                source_hash,
                voice: true,
                files,
                ..
            } if source_hash == pc_dest => Some(files),
            _ => None,
        })
        .await;
    assert_eq!(voice, vec![("note.ogg".to_string(), note)]);

    cancel_pc.cancel();
    cancel_phone.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), pc_node).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), phone_node).await;
    chat_task.abort();

    // What the phone holds is what the CLI sent.
    let phone_store = Store::open(&phone_db, None).unwrap();
    let mut read = Vec::new();
    while read.len() < outgoing.len() {
        let len = FILE_READ_MAX.min((outgoing.len() - read.len()) as u64);
        read.extend(
            phone_store
                .file_read(&offered, read.len() as u64, len)
                .unwrap(),
        );
    }
    assert!(read == outgoing, "the phone reads the CLI's file back");
    let info = phone_store.file_info(&offered).unwrap().unwrap();
    assert_eq!(
        (info.name.as_str(), info.mime.as_str()),
        ("desk-video.mp4", "video/mp4")
    );
}
