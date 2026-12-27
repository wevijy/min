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

/// What the node's own gate does with the CLI's limits: every file but an
/// empty one waits for a tap — 0 is no "off", and nothing reads it as "no
/// limit". The empty one is what `Chat` must not save unasked. The cap on
/// one file is the phone's.
#[test]
fn the_nodes_gate_at_zero_asks_of_every_file_but_an_empty_one() {
    use min_node::file_policy::{file_policy, FileDecision, FileQuery};
    let limits = cli_file_limits();
    let untapped = |size| FileQuery::Download {
        size,
        remaining: size,
        rate_bytes_per_sec: None,
        tapped: false,
        slow_accepted: false,
    };
    assert_eq!(file_policy(untapped(0), &limits), FileDecision::Allow);
    for size in [1, CONTACT_AUTO_DOWNLOAD_BYTES, limits.max_download_bytes] {
        assert_eq!(
            file_policy(untapped(size), &limits),
            FileDecision::AskToDownload,
            "{size}"
        );
    }
    assert_eq!(
        limits.max_download_bytes,
        FileLimits::default().max_download_bytes
    );
}

#[test]
fn a_peers_text_cannot_drive_the_terminal() {
    assert_eq!(
        printable("a\x1b[2Jb\u{9b}31mc\x07\x7f\u{202e}d"),
        "a\\u{1b}[2Jb\\u{9b}31mc\\u{7}\\u{7f}\\u{202e}d"
    );
    assert_eq!(
        printable("one\n\ttwo"),
        "one\n  \ttwo",
        "a new line is indented"
    );
    assert_eq!(printable("Привет 👋"), "Привет 👋");
    let dir = scratch_dir("disk-name");
    assert_eq!(free_path(&dir, "a\x1b[2J.mp4"), dir.join("a_[2J.mp4"));
}

/// A chat over a store on disk, with `contact` as its one `card-add`
/// contact, and the commands it sends.
fn chat_with_contact(
    test: &str,
    contact: [u8; ADDRESS_LEN],
) -> (Chat, mpsc::Receiver<NodeCommand>, PathBuf) {
    let dir = scratch_dir(test);
    let db = dir.join("pc.db");
    Store::open(&db, None).unwrap();
    let contacts = dir.join("desk.contacts");
    crate::contacts::remember(&contacts, &contact).unwrap();
    let open: StoreOpener = Arc::new(move || Ok(Store::open(&db, None)?));
    let (tx, rx) = mpsc::channel(8);
    let files_dir = dir.join("received");
    let chat = Chat::new(tx, open, files_dir.clone(), contacts);
    (chat, rx, files_dir)
}

/// A file a message referred to, recorded as the node records it, of the
/// `size` the reference states (its content is not read).
fn offered_file(chat: &Chat, size: u64) -> FileId {
    stored_file(chat, b"offer", Some(size))
}

/// A file the store holds whole, as a pull leaves it.
fn stored_file(chat: &Chat, content: &[u8], size: Option<u64>) -> FileId {
    let store = (chat.open_store)().unwrap();
    let mut sealed = min_store::files::seal_into_dir(&store.files_dir().unwrap(), content).unwrap();
    if let Some(size) = size {
        sealed.size = size;
    }
    store
        .file_insert(&sealed, "clip\x1b[2J.mp4", "video/mp4", 1)
        .unwrap();
    sealed.file_id
}

fn done(file_id: FileId) -> NodeEvent {
    NodeEvent::FileTransfer {
        file_id,
        status: FileTransferStatus::Done,
    }
}

fn message(
    from: [u8; ADDRESS_LEN],
    verified: bool,
    text: &str,
    files: Vec<(String, Vec<u8>)>,
    file_id: Option<FileId>,
) -> NodeEvent {
    NodeEvent::LxmfReceived {
        source_hash: from,
        timestamp: 0.0,
        title: Vec::new(),
        content: text.as_bytes().to_vec(),
        verified,
        reply_quote: None,
        reply_to: None,
        image: None,
        files,
        file_id,
        file_name: None,
        voice: false,
        resource_rhash_hex: None,
        via_relay: false,
        received_at_ms: 0,
        attachments_dropped: 0,
        arrival: None,
        disappears: false,
    }
}

fn taps(rx: &mut mpsc::Receiver<NodeCommand>) -> Vec<FileId> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|c| match c {
            NodeCommand::FileDownload { file_id, .. } => Some(file_id),
            _ => None,
        })
        .collect()
}

/// A stranger's message is shown, escaped, with how to answer it; the
/// stranger does not become the peer, and neither its inline attachment
/// nor its file is saved without `/get`. A message that names the contact's
/// address but did not verify is a stranger's too.
#[tokio::test]
async fn a_stranger_neither_takes_the_chat_nor_gets_a_file_saved() {
    let (contact, stranger) = ([0xC0; ADDRESS_LEN], [0x5E; ADDRESS_LEN]);
    let (mut chat, mut rx, files_dir) = chat_with_contact("stranger", contact);
    let file = offered_file(&chat, 1_000);
    let attachment = vec![("note.txt".to_string(), b"x".to_vec())];

    for (from, verified) in [(stranger, true), (contact, false)] {
        let lines = chat
            .event(message(
                from,
                verified,
                "hi\x1b[2J",
                attachment.clone(),
                Some(file),
            ))
            .await
            .unwrap();
        let all = lines.join("\n");
        assert!(!all.contains('\x1b'), "{all}");
        assert!(all.contains("hi\\u{1b}[2J"), "{all}");
        assert!(all.contains("not saved"), "{all}");
        assert!(
            all.contains(&format!("/get {}", hex::encode(file))),
            "{all}"
        );
        assert!(
            all.contains(&format!("from {}: /to", hex::encode(from))),
            "{all}"
        );
        assert_eq!(chat.peer, None, "{all}");
        assert_eq!(taps(&mut rx), Vec::<FileId>::new(), "{all}");
        assert!(!files_dir.exists(), "{all}");
    }

    // A pull the chat did not ask for ends unsaved — an empty file, which
    // the node's gate lets through, and any other.
    let empty = stored_file(&chat, b"", None);
    for id in [empty, stored_file(&chat, b"pulled", None)] {
        let lines = chat.event(done(id)).await.unwrap();
        assert!(lines[0].contains("not saved"), "{lines:?}");
        assert!(!files_dir.exists(), "{lines:?}");
    }

    // `/get` is the user's tap.
    chat.input(&format!("/get {}", hex::encode(file)))
        .await
        .unwrap();
    assert_eq!(taps(&mut rx), vec![file]);
}

/// A contact's verified message makes it the peer; its file up to the
/// phone's threshold is pulled at once, one over it waits for `/get`.
#[tokio::test]
async fn a_contacts_file_is_pulled_up_to_the_phones_threshold() {
    let contact = [0xC0; ADDRESS_LEN];
    let (mut chat, mut rx, files_dir) = chat_with_contact("contact", contact);
    let small = offered_file(&chat, CONTACT_AUTO_DOWNLOAD_BYTES);
    let big = offered_file(&chat, CONTACT_AUTO_DOWNLOAD_BYTES + 1);
    let attachment = vec![("note.txt".to_string(), b"x".to_vec())];

    let lines = chat
        .event(message(contact, true, "hi", attachment, Some(small)))
        .await
        .unwrap();
    assert_eq!(chat.peer, Some(contact), "{lines:?}");
    assert_eq!(taps(&mut rx), vec![small]);
    assert_eq!(std::fs::read(files_dir.join("note.txt")).unwrap(), b"x");
    assert!(!lines.join("\n").contains("/to it"), "{lines:?}");

    let lines = chat
        .event(message(contact, true, "", Vec::new(), Some(big)))
        .await
        .unwrap();
    assert!(
        lines[0].contains(&format!("/get {}", hex::encode(big))),
        "{lines:?}"
    );
    assert_eq!(taps(&mut rx), Vec::<FileId>::new());

    // A file it asked for is saved when its pull is done.
    let asked = stored_file(&chat, b"asked for", None);
    chat.event(message(contact, true, "", Vec::new(), Some(asked)))
        .await
        .unwrap();
    assert_eq!(taps(&mut rx), vec![asked]);
    let lines = chat.event(done(asked)).await.unwrap();
    assert!(lines[0].contains("file saved"), "{lines:?}");
    assert_eq!(
        std::fs::read(files_dir.join("clip_[2J.mp4")).unwrap(),
        b"asked for"
    );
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
    let dir = scratch_dir("refused");
    let mut chat = Chat::new(tx, open, dir.join("received"), dir.join("desk.contacts"));
    let err = chat.input("hello").await.unwrap_err().to_string();
    assert!(err.contains("/to"), "{err}");
    assert!(chat.input("/to abcd").await.is_err());
    assert!(chat.input("/get abcd").await.is_err());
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
    let phone_secret = [0x5C; 32];
    phone_store.card_secret_add(&phone_secret, now_ms).unwrap();
    let phone_link = intro_carrier::link(&pq_bundle_session::build_own_intro_card(
        &phone,
        &phone_lxmf,
        &phone_spk,
        "Redmi",
        &phone_secret,
    ));
    let on_phone = pq_bundle_session::bind_verified_intro_card(
        &intro_carrier::parse_link(&pc_link).unwrap(),
        &phone_store,
        now_ms,
    )
    .unwrap();
    assert_eq!(on_phone.dest_hash, pc_dest);
    let on_pc = crate::card::add_card(&pc_store, &phone_link, now_ms, &pc_dest).unwrap();
    assert_eq!(on_pc.dest_hash, phone_dest);
    let contacts = dir.join("desk.contacts");
    crate::contacts::remember(&contacts, &on_pc.dest_hash).unwrap();

    // The phone's video, imported as `file_import_fd` does. Over the
    // phone's auto-download threshold, so the CLI pulls it on `/get`.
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
            // The CLI listens, so it is a service, as `--listen` makes it
            // (TASK-592): it announces and answers on its address.
            config: {
                let mut c = fast_config();
                c.announce.personal = true;
                c.announce.answers_permanent = true;
                c
            },
            events_tx: Some(EventSink::test(pc_ev_tx)),
            shutdown: Some(cancel_pc.clone()),
            commands: Some(pc_cmd_rx),
        },
    ));
    let open_db = pc_db.clone();
    let open: StoreOpener = Arc::new(move || Ok(Store::open(&open_db, None)?));
    let chat = Chat::new(pc_cmd_tx, open, files_dir.clone(), contacts);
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

    // 4. The phone's video: offered, pulled on `/get`, saved.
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
    let offer = cli_line(&mut lines, "/get ").await;
    let get = offer
        .split_once("offered: ")
        .unwrap()
        .1
        .trim_end_matches(" to download");
    assert_eq!(get, format!("/get {}", hex::encode(sealed.file_id)));
    typed_tx.send(get.to_owned()).await.unwrap();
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

/// TASK-595: beside a running node a card goes through the node. `/card`
/// hands the card's secret to the node and leaves the store alone — the
/// node writes it and listens at once; `/add` tells the node the secret of
/// the pair the import made, and its owner becomes the peer.
#[tokio::test]
async fn cards_of_a_running_chat_go_through_the_node() {
    let dir = scratch_dir("cards");
    let db = dir.join("desk.db");
    let contacts = dir.join("desk.contacts");
    let now_secs = u64::try_from(min_store::now_ms() / 1000).unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    let open_db = db.clone();
    let open: StoreOpener = Arc::new(move || Ok(Store::open(&open_db, None)?));
    let me = PrivateIdentity::generate();
    let own = crate::card::own_address(&me).unwrap();
    let maker: CardMaker =
        Arc::new(move |store| crate::card::mint_card(&me, store, "desk", now_secs));
    let mut chat =
        Chat::new(tx, open.clone(), dir.join("received"), contacts.clone()).with_card(maker, own);

    let lines = chat.input("/card").await.unwrap();
    let card = intro_carrier::parse_link(lines.last().unwrap()).expect("a card link");
    let end = card.len() - 1 - "desk".len();
    let in_card: [u8; 32] = card[end - 32..end].try_into().unwrap();
    match rx.try_recv() {
        Ok(NodeCommand::AddCardSecret { secret }) => assert_eq!(*secret.expose(), in_card),
        other => panic!("the node was not handed the card's secret: {other:?}"),
    }
    assert!(
        open().unwrap().card_secrets_all().unwrap().is_empty(),
        "the chat wrote the node's store itself"
    );

    // A phone's card, as `intro_card_export` builds it.
    let phone = PrivateIdentity::generate();
    let phone_lxmf = Destination::single_input(&phone.public(), "lxmf", &["delivery"]).unwrap();
    let phone_store = Store::open_in_memory().unwrap();
    let spk = pq_bundle_session::load_own_prekeys(&phone_store, now_secs)
        .unwrap()
        .current();
    let phone_secret = [0x5C; 32];
    let link = intro_carrier::link(&pq_bundle_session::build_own_intro_card(
        &phone,
        &phone_lxmf,
        &spk,
        "Redmi",
        &phone_secret,
    ));
    chat.input(&format!("/add {link}")).await.unwrap();
    match rx.try_recv() {
        Ok(NodeCommand::SetRendezvousSecretFromCard { peer_hash, secret }) => {
            assert_eq!(peer_hash, phone_lxmf.hash);
            assert_eq!(*secret.expose(), phone_secret);
        }
        other => panic!("the node was not told the pair's secret: {other:?}"),
    }
    assert!(crate::contacts::load(&contacts)
        .unwrap()
        .contains(&phone_lxmf.hash));
    // The owner is the peer now: a line goes to it.
    chat.input("hello").await.unwrap();
    match rx.try_recv() {
        Ok(NodeCommand::SendLxmf { recipient_hash, .. }) => {
            assert_eq!(recipient_hash, phone_lxmf.hash)
        }
        other => panic!("no message to the card's owner: {other:?}"),
    }
}
