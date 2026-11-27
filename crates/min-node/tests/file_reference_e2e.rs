// SPDX-License-Identifier: Apache-2.0
//! TASK-332 (`plans/large-files.md` §3.2, §8): a file goes by reference and a
//! voice note goes marked, end to end between two full `node_loop`s over
//! loopback TCP.
//!
//! - `SendFile` carries `min:file`; the recipient records the reference in
//!   its `files` table (the key that will open the pulled content) and its
//!   inbox row names the file. The content itself is not sent (stage S4).
//! - `SendVoice` carries one inline entry marked `min:voice`; the recipient's
//!   event and inbox row say voice, from the mark, not from the name.
//! - A `file_id` this device never imported is refused loudly, before any
//!   queue row.
//! - TASK-335: the preview the sender stored goes with the reference, and
//!   the recipient stores it beside the key.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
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

/// What the recipient's collector lifts from `LxmfReceived`.
#[derive(Debug)]
struct Received {
    content: Vec<u8>,
    files: Vec<(String, Vec<u8>)>,
    file_id: Option<[u8; 32]>,
    file_name: Option<String>,
    voice: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_goes_by_reference_and_a_voice_note_goes_marked() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // Alice imports the file before her node owns the store.
    let db_a = tmp_db("a");
    let store_a = Store::open(&db_a, None).unwrap();
    let plain = content(0xF11E, 300_000);
    let sealed =
        min_store::files::seal_into_dir(&store_a.files_dir().unwrap(), plain.as_slice()).unwrap();
    store_a
        .file_insert(
            &sealed,
            "report.pdf",
            "application/pdf",
            min_store::now_ms(),
        )
        .unwrap();
    let file_id = sealed.file_id;
    // TASK-335: the preview rides in the reference.
    let preview = min_store::files::StoredPreview {
        duration_ms: 61_500,
        image: content(0x9E3, 900),
    };
    assert!(store_a.file_set_preview(&file_id, &preview).unwrap());

    // --- node-B (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let db_b = tmp_db("b");
    let store_b = Store::open(&db_b, None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });
    let (announced_tx, mut announced_rx) = mpsc::channel::<()>(4);
    let (got_tx, mut got_rx) = mpsc::channel::<Received>(8);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = announced_tx.try_send(());
                }
                NodeEvent::LxmfReceived {
                    content,
                    files,
                    file_id,
                    file_name,
                    voice,
                    ..
                } => {
                    let _ = got_tx
                        .send(Received {
                            content,
                            files,
                            file_id,
                            file_name,
                            voice,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob's announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("node-A learns the path to bob");
    tokio::time::timeout(Duration::from_secs(15), announced_rx.recv())
        .await
        .expect("node-B learns alice");

    // 1. Negative first: an id never imported is refused before any row.
    cmd_tx
        .send(NodeCommand::SendFile {
            send_id: "file-unknown".into(),
            recipient_hash: bob_dest_hash,
            content: Vec::new(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            file_id: [0x77; 32],
        })
        .await
        .unwrap();
    let refused = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed { reason },
                }) if send_id == "file-unknown" => break reason,
                Some(NodeEvent::SendReceipt { send_id, status }) if send_id == "file-unknown" => {
                    panic!("an unknown file must be refused, got {status:?}")
                }
                Some(_) => continue,
                None => panic!("node-A events closed before the refusal"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(10), refused)
        .await
        .expect("the refusal arrives");
    assert!(reason.contains("not found"), "{reason}");

    // 2. The file, by reference.
    cmd_tx
        .send(NodeCommand::SendFile {
            send_id: "file-1".into(),
            recipient_hash: bob_dest_hash,
            content: b"the report".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            file_id,
        })
        .await
        .unwrap();
    let by_ref = tokio::time::timeout(Duration::from_secs(30), got_rx.recv())
        .await
        .expect("node-B receives the reference")
        .expect("collector alive");
    assert_eq!(by_ref.content, b"the report");
    assert_eq!(by_ref.file_id, Some(file_id), "{by_ref:?}");
    // TASK-468: the event names the referenced file, as the chat list shows it.
    assert_eq!(
        by_ref.file_name.as_deref(),
        Some("report.pdf"),
        "{by_ref:?}"
    );
    assert!(by_ref.files.is_empty() && !by_ref.voice, "{by_ref:?}");

    // 3. The voice note, marked.
    let note = ("voice_1.m4a".to_string(), content(0x40CE, 2_000));
    cmd_tx
        .send(NodeCommand::SendVoice {
            send_id: "voice-1".into(),
            recipient_hash: bob_dest_hash,
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            name: note.0.clone(),
            bytes: note.1.clone(),
        })
        .await
        .unwrap();
    let voice = tokio::time::timeout(Duration::from_secs(30), got_rx.recv())
        .await
        .expect("node-B receives the note")
        .expect("collector alive");
    assert!(voice.voice, "{voice:?}");
    assert_eq!(voice.files, vec![note]);
    assert_eq!(voice.file_id, None);
    assert_eq!(voice.file_name, None);

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();

    // 4. What the stores kept. Bob holds the key Alice sealed with, under
    //    the name and type she gave, and the rows say what arrived.
    let alice_store = Store::open(&db_a, None).unwrap();
    let bob_store = Store::open(&db_b, None).unwrap();
    let held = bob_store
        .file_info(&file_id)
        .unwrap()
        .expect("reference recorded");
    assert_eq!(
        (held.name.as_str(), held.mime.as_str(), held.size),
        ("report.pdf", "application/pdf", plain.len() as u64)
    );
    assert_eq!(held.content_hash, sealed.content_hash);
    assert_eq!(held.preview, Some(preview));
    assert_eq!(
        *bob_store.file_key(&file_id).unwrap().unwrap(),
        *alice_store.file_key(&file_id).unwrap().unwrap()
    );
    let rows = bob_store.inbox_list(10).unwrap();
    let marks: Vec<_> = rows.iter().map(|r| (r.file_id, r.voice)).collect();
    assert_eq!(marks, vec![(None, true), (Some(file_id), false)]);
    let sent = alice_store
        .outbox_get_by_send_id("file-1")
        .unwrap()
        .unwrap();
    assert_eq!((sent.file_id, sent.voice), (Some(file_id), false));
    assert!(alice_store
        .outbox_get_by_send_id("file-unknown")
        .unwrap()
        .is_none());
}
