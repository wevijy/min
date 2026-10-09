// SPDX-License-Identifier: Apache-2.0
//! `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: a message composed while
//! the transports are off.
//!
//! Scene: there is no node at all — Android does not start `node_loop` until
//! any transport is enabled (`MinService.applyTransport`, the "else off" branch). In this
//! state the command path (`dispatch_command`) returns `NotRunning` **before**
//! any write to the DB, so what the user wrote was saved nowhere.
//!
//! A control arm on the same scene is a "Favorites" note
//! (`tests/saved_notes.rs`): it is store-direct and survives a switched-off
//! transport. Hence the shape of the fix: the "waiting for transport" queue is written by the
//! same store-direct path, and the node drains it on start.

use min_ffi::{FfiError, MsgStatus, NodeApi, NodeEvent, SendStatus};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// The waiting wall in `queued_message_is_delivered_after_the_transport_comes_back`
/// — for each of the two cycles (bob's receipts, alice's delivery).
///
/// The number was taken by measurement, not chosen: 288 simultaneous runs of the binary on
/// 24 cores (12-fold oversubscription) gave a maximum of **10.6 s** from the transport
/// restart to `LxmfReceived`, with a median of 1.3 s; on 192 simultaneous runs —
/// a maximum of 7.1 s. A 60 s wall is 5.7× that maximum and names "delivery did not make it
/// in time", not "the scene looked through N frames". The worst case of the pair of cycles
/// is 120 s, less than the former 200 s for the bob cycle alone (40 events at
/// 5 s each). There is no permanent statistics printing here: `print_stdout`/`print_stderr`
/// are forbidden across the whole workspace, so the number is re-measured with a temporary
/// print of `delivered_ms`, which is how it was taken.
const DELIVERY_WAIT: Duration = Duration::from_secs(60);

/// The name of the event variant — and only it: `Debug` of [`NodeEvent`] carries the bodies
/// of messages and addresses, while the instrument's report needs the kind, not the content.
fn kind(ev: &NodeEvent) -> String {
    format!("{ev:?}")
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or("?")
        .to_string()
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-offline-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Removes its directory on drop, so a red arm cleans up as well as a green
/// one. `temp_dir()` is a tmpfs here, i.e. RAM.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The directory comes first so that `let (_dir, api) = ...` drops the node
/// before its directory: bindings of one pattern drop in reverse order.
fn api_with_identity(tag: &str) -> (ScratchDir, Arc<NodeApi>) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (ScratchDir(dir), api)
}

/// A foreign LXMF delivery address: 24 bytes, different from one's own.
fn peer_hash_hex() -> String {
    hex::encode([0x7Au8; min_identity::ADDRESS_LEN])
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// MEASUREMENT (before the fix): an ordinary send without a node leaves **nothing** in the DB.
///
/// The test stays green after the fix too: we do not change the semantics of `send_lxmf` —
/// it still honestly refuses when there is nothing to send with. What changes is that the
/// caller gets somewhere to put what was written.
#[test]
fn plain_send_without_a_running_node_persists_nothing() {
    let (_dir, api) = api_with_identity("plain");
    let err = rt()
        .block_on(api.send_lxmf(
            None,
            peer_hash_hex(),
            String::new(),
            "это сообщение пропадало".to_string(),
            None,
            None,
            None,
            Vec::new(),
        ))
        .expect_err("узел не запущен — командный путь обязан отказать");
    assert!(
        matches!(err, FfiError::NotRunning),
        "ожидали NotRunning, получили {err:?}"
    );
    assert_eq!(
        api.history("alice".to_string(), 50).unwrap().len(),
        0,
        "строк в outbox после отказа быть не должно — это и есть потеря"
    );
}

/// FIX: the same scene through the "waiting for transport" queue — the row exists, the text
/// is intact, the status does not lie about delivery.
#[test]
fn queued_message_survives_with_the_node_never_started() {
    let (_dir, api) = api_with_identity("queue");
    let peer = peer_hash_hex();

    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer.clone(),
            String::new(),
            "напишу, включу сеть позже".to_string(),
            None,
            None,
            None,
            Vec::new(),
        )
        .expect("очередь обязана принять сообщение при выключенных транспортах");
    assert!(!send_id.is_empty());

    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1, "ровно одна строка очереди");
    let item = &hist[0];
    assert_eq!(item.peer_hash_hex, peer);
    assert!(item.mine, "строка исходящая");
    assert_eq!(item.text, "напишу, включу сеть позже");
    assert_eq!(
        item.status,
        MsgStatus::AwaitingTransport,
        "не Sending: ничего никуда не летит, транспорта нет"
    );
    assert_eq!(item.send_id.as_deref(), Some(send_id.as_str()));
}

/// The queue survives a process restart: a second `NodeApi` over the same directory sees the
/// same row. Without this, "saved" would mean "until the first swipe in the
/// task list".
#[test]
fn queued_message_survives_a_process_restart() {
    let (dir, api) = api_with_identity("restart");
    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer_hash_hex(),
            String::new(),
            "переживёт рестарт".to_string(),
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
    drop(api);

    let reopened = NodeApi::new(dir.0.to_string_lossy().into_owned(), None).unwrap();
    let hist = reopened.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].text, "переживёт рестарт");
    assert_eq!(hist[0].status, MsgStatus::AwaitingTransport);
    assert_eq!(hist[0].send_id.as_deref(), Some(send_id.as_str()));
}

/// An attachment and a quote must also survive a switched-off transport: silently losing
/// a picture is the same data loss, only quieter.
#[test]
fn queued_message_keeps_the_quote_and_the_attachment() {
    let (_dir, api) = api_with_identity("attach");
    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer_hash_hex(),
            String::new(),
            "смотри".to_string(),
            Some(3600),
            Some("процитированное".to_string()),
            Some(min_ffi::Attachment {
                name: "png".to_string(),
                bytes: vec![0x89, 0x50, 0x4E, 0x47],
            }),
            Vec::new(),
        )
        .unwrap();
    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].send_id.as_deref(), Some(send_id.as_str()));
    assert_eq!(hist[0].reply_quote.as_deref(), Some("процитированное"));
    assert_eq!(hist[0].image_type.as_deref(), Some("png"));
    assert_eq!(hist[0].image_size, Some(4));
}

/// The main check of the fix: the node starts — the queue went to the addressee.
///
/// The scene is assembled in the order the user sees it: first
/// the counterpart is known (the card was heard), then the transport is switched off,
/// the message is written "into the void", and only then the network returns.
/// `known_destinations` survives the node stop, so on start the path
/// is known and the queue drain takes the fast path (HIT) — without a race with the
/// path-request.
///
/// `OFFLINE-QUEUE-TEST-STARVES-UNDER-LOAD` (2026-09-21): the race lived **in the
/// scene**, and the production code was not touched. Both limits of the scene were
/// event counters, but the number of events is not set by the scene here.
///
/// 1. The delivery cycle read 30 events and gave up. The instrument at the moment of refusal
///    (`alice_rx_messages`, `alice_dropped_events`, the histogram by kind)
///    showed `rx=0`, `dropped=0` and **19 `ResourceReceiveProgress` out of the 30
///    read**: the budget was spent on progress frames of THE transfer that the arm
///    is waiting for, while the message was still in flight. The reading "the band
///    overflowed" was refuted by the same instrument: `dropped_events=0`.
/// 2. The receipt cycle declared a crash for any status other than `Queued`/`Sending`,
///    and under load it fell on `WaitingForPeer` — which is defined as "neither terminal
///    nor an error" (`min-node/src/events.rs`).
///
/// The count was taken by running the binary in full, `--test-threads=2`, on 24 cores.
/// The original tree: 2 red out of 96 simultaneous runs. Counterfactuals on 288
/// simultaneous runs, one per fix: the 30-event limit restored — **270 red out of 288**;
/// `WaitingForPeer` terminal again: **123 out of 288**. The same tree gives 0 out of 96
/// and 0 out of 288. That the limit was tight, not merely unlucky, is shown by the
/// measurement: waiting for delivery took more than 30 events in
/// 269 of the 288 runs.
#[test]
fn queued_message_is_delivered_after_the_transport_comes_back() {
    let dir_a = temp_dir("e2e-alice");
    let dir_b = temp_dir("e2e-bob");
    for d in [&dir_a, &dir_b] {
        std::fs::write(
            d.join("config.toml"),
            "[announce]\nself_interval_secs = 1\n",
        )
        .unwrap();
    }
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();
    let alice_dest = alice
        .identity_load("alice".to_string())
        .unwrap()
        .destination_hash_hex;

    let test_rt = rt();
    test_rt.block_on(async {
        // 1. Transport enabled, alice's card heard → the path is remembered on disk.
        let addr = alice
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice listen");
        bob.start_client("bob".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("bob client");

        let mut heard = false;
        for _ in 0..20 {
            match tokio::time::timeout(Duration::from_secs(3), bob.recv_event()).await {
                Ok(Ok(Some(NodeEvent::AnnounceReceived {
                    ref destination_hash_hex,
                    ..
                }))) if *destination_hash_hex == alice_dest => {
                    heard = true;
                    break;
                }
                Ok(Ok(Some(_))) => continue,
                _ => break,
            }
        }
        assert!(heard, "bob не услышал визитку alice — сцена не собралась");

        // 2. The user switches off all transports: the node stops.
        bob.stop().await.expect("bob stop");

        // Drain what alice has accumulated (bob's cards during step 1), so that
        // below her feed contains only delivery events. Otherwise the waiting budget
        // goes to parsing the old tail, and "not arrived" would mean
        // "not looked through" rather than "not delivered".
        while tokio::time::timeout(Duration::from_millis(300), alice.recv_event())
            .await
            .is_ok()
        {}

        // 3. Writes a message in this state.
        let send_id = bob
            .queue_lxmf_offline(
                "bob".to_string(),
                None,
                alice_dest.clone(),
                String::new(),
                "догонит, когда включу".to_string(),
                None,
                None,
                None,
                Vec::new(),
            )
            .expect("очередь принимает при остановленном узле");

        // 4. The transport returns — the node must drain the queue itself.
        bob.start_client("bob".to_string(), addr, "delivery".to_string())
            .await
            .expect("bob client restart");

        // Wait by MEANING, not by the number of events: between `Queued` and `Sending`
        // the first contact over ANNOUNCE-A5 (fetching the PQ bundle
        // via Link+Resource) legitimately stands. The wait order is as in `ffi_lifecycle`:
        // first both sender receipts, and only then the receiver's read,
        // otherwise alice's events are drained in vain while bob is still shaking hands.
        let restarted_at = std::time::Instant::now();
        let mut queued = false;
        let mut sending = false;
        let mut waiting_for_peer = 0usize;
        let mut bob_events_read = 0usize;
        let mut bob_kinds: BTreeMap<String, usize> = BTreeMap::new();
        while restarted_at.elapsed() < DELIVERY_WAIT {
            let left = DELIVERY_WAIT.saturating_sub(restarted_at.elapsed());
            let ev = match tokio::time::timeout(left, bob.recv_event()).await {
                Ok(Ok(Some(ev))) => ev,
                Err(_elapsed) => break,
                Ok(Ok(None)) => panic!(
                    "bob: канал событий закрыт до квитанций \
                     (events_read={bob_events_read} kinds={bob_kinds:?})"
                ),
                Ok(Err(e)) => panic!(
                    "bob: node_loop умер до квитанций: {e:?} \
                     (events_read={bob_events_read} kinds={bob_kinds:?})"
                ),
            };
            bob_events_read += 1;
            *bob_kinds.entry(kind(&ev)).or_default() += 1;
            if let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            {
                assert_eq!(sid, &send_id, "чужая квитанция в сцене");
                match status {
                    SendStatus::Queued => queued = true,
                    SendStatus::Sending => sending = true,
                    // Delivery took place ⇒ sending was all the more so; waiting for
                    // `Sending` after it would mean waiting for the past.
                    SendStatus::Delivered { .. } => sending = true,
                    // NOT a failure and not an end — that is how these two statuses are defined
                    // (`min-node/src/events.rs`, §`WaitingForPeer`): the row
                    // stays in the queue and goes out when the addressee appears.
                    // Under load the first contact does not come together with the first
                    // attempt, and declaring this a crash would read a transient
                    // state as terminal.
                    SendStatus::Resolving | SendStatus::WaitingForPeer => waiting_for_peer += 1,
                    // Terminal ones: no further events on this row will follow,
                    // and this is a different diagnosis than "did not make it in time".
                    other => panic!(
                        "отложенное сообщение ушло в терминальный статус: {other:?} \
                         (events_read={bob_events_read} waiting_for_peer={waiting_for_peer})"
                    ),
                }
            }
            if queued && sending {
                break;
            }
        }
        assert!(
            queued && sending,
            "узел не поднял отложенное сообщение при старте: queued={queued} sending={sending} \
             waiting_for_peer={waiting_for_peer} events_read={bob_events_read} \
             kinds={bob_kinds:?} waited_ms={}",
            restarted_at.elapsed().as_millis()
        );

        // Wait by MEANING, not by the number of events — as in bob's cycle above.
        // The former limit of "30 events in a row" was spent on `ResourceReceiveProgress`
        // of THE SAME transfer that the arm waits for: delivery travels as Resource-over-Link,
        // and the number of its progress frames is set by chunking, not by the scene. Under
        // load there are more frames, so the budget ran out before delivery — measured at
        // `DELIVERY_WAIT`. The limit here is a wall of time: it names
        // "delivery did not make it in N seconds", not "the scene looked through 30 frames".
        let alice_unread_ms = restarted_at.elapsed().as_millis();
        let wait_started = std::time::Instant::now();
        let mut delivered = false;
        let mut alice_events_read = 0usize;
        let mut alice_kinds: BTreeMap<String, usize> = BTreeMap::new();
        while wait_started.elapsed() < DELIVERY_WAIT {
            let left = DELIVERY_WAIT.saturating_sub(wait_started.elapsed());
            let ev = match tokio::time::timeout(left, alice.recv_event()).await {
                Ok(Ok(Some(ev))) => ev,
                // Silence until the wall is not a refusal in itself: we exit the loop and
                // report with the instrument below, together with everything read.
                Err(_elapsed) => break,
                // The channel closed / the node died by itself: nothing left to wait for, and
                // this is a different diagnosis than "did not make it in time".
                Ok(Ok(None)) => panic!(
                    "alice: канал событий закрыт до доставки \
                     (events_read={alice_events_read} kinds={alice_kinds:?})"
                ),
                Ok(Err(e)) => panic!(
                    "alice: node_loop умер до доставки: {e:?} \
                     (events_read={alice_events_read} kinds={alice_kinds:?})"
                ),
            };
            alice_events_read += 1;
            *alice_kinds.entry(kind(&ev)).or_default() += 1;
            if let NodeEvent::LxmfReceived {
                ref content,
                verified,
                ..
            } = ev
            {
                assert_eq!(content, "догонит, когда включу");
                assert!(verified, "подпись отправителя обязана проверяться");
                delivered = true;
                break;
            }
        }
        if !delivered {
            // The diagnosis is taken by the instrument, not by reasoning: `rx_messages`
            // is counted in `emit` BEFORE `try_send`, i.e. "arrived and decoded"
            // regardless of whether the event reached the consumer;
            // `dropped_events` — overflows of the bounded band.
            let am = alice.metrics();
            let bm = bob.metrics();
            alice.stop().await.ok();
            let inbox = alice
                .history("alice".to_string(), 50)
                .map(|h| h.len())
                .unwrap_or(usize::MAX);
            panic!(
                "alice не получила отложенное сообщение: \
                 alice_events_read={alice_events_read} alice_kinds={alice_kinds:?} \
                 alice_rx_messages={} alice_dropped_events={} alice_inbox_rows={inbox} \
                 bob_events_read={bob_events_read} bob_kinds={bob_kinds:?} \
                 bob_tx_messages={} alice_unread_ms={alice_unread_ms} \
                 waited_ms={}",
                am.rx_messages,
                am.dropped_events,
                bm.tx_messages,
                wait_started.elapsed().as_millis()
            );
        }

        bob.stop().await.ok();
        alice.stop().await.ok();

        // 5. The row no longer "waits for transport" — the ordinary send path took it.
        // We read after the stop: `history` opens a second connection to the same
        // DB, and a live node holds the lock (`database is locked`).
        let hist = bob.history("bob".to_string(), 50).unwrap();
        let row = hist
            .iter()
            .find(|h| h.send_id.as_deref() == Some(send_id.as_str()))
            .expect("строка отправки на месте");
        assert_ne!(
            row.status,
            MsgStatus::AwaitingTransport,
            "очередь разобрана — статус обязан смениться"
        );
    });
    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}
