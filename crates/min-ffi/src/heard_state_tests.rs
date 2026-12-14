// SPDX-License-Identifier: Apache-2.0
//! TASK-426: the "heard" receipt goes once in a voice note's life. The node
//! is not running here, so an attempted receipt is `Err(NotRunning)` and a
//! call that sends nothing is `Ok(())`: the result tells the two apart.

use super::*;

const PEER: [u8; min_identity::ADDRESS_LEN] = [0x5Au8; min_identity::ADDRESS_LEN];
const VOICE_TS: f64 = 1_761_000_000.25;

fn scene_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-heard-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn receive_voice(api: &NodeApi) {
    let store = api.open_store("alice").expect("store");
    store
        .inbox_insert_full(min_store::inbox::InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: b"",
            received_at_ms: 1_000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(VOICE_TS),
            image_bytes: None,
            image_type: None,
            file_name: Some(b"voice_1.m4a"),
            file_bytes: Some(b"opus"),
            msg_hash: None,
            file_id: None,
            voice: true,
            attachments_dropped: 0,
        })
        .expect("inbox")
        .expect("not a duplicate");
}

/// A fresh process over the same store: the old in-memory dedup is gone.
fn play(dir: &std::path::Path, receipt: bool) -> Result<(), FfiError> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    runtime().block_on(api.mark_voice_heard("alice".into(), hex::encode(PEER), VOICE_TS, receipt))
}

#[test]
fn a_replay_after_a_restart_sends_no_second_receipt() {
    let dir = scene_dir("restart");
    receive_voice(&NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi"));
    let first = play(&dir, true);
    let replay = play(&dir, true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(first, Err(FfiError::NotRunning)),
        "the scene: the first start tries the receipt: {first:?}"
    );
    assert!(
        replay.is_ok(),
        "the replay after a restart tried a receipt: {replay:?}"
    );
}

/// TASK-415: heard with receipts off, nothing goes; heard again once they
/// are on, the receipt goes then, and only once.
#[test]
fn a_voice_heard_with_receipts_off_is_reported_once_heard_with_them_on() {
    let dir = scene_dir("off");
    receive_voice(&NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi"));
    let off = play(&dir, false);
    let on_later = play(&dir, true);
    let again = play(&dir, true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(off.is_ok(), "receipts off tried a receipt: {off:?}");
    assert!(
        matches!(on_later, Err(FfiError::NotRunning)),
        "heard with receipts on, no receipt tried: {on_later:?}"
    );
    assert!(again.is_ok(), "a second receipt tried: {again:?}");
}

/// TASK-446: the history tells an incoming voice not heard yet from one
/// heard, so the "not heard" dot survives a restart and goes for good once
/// the voice is started.
#[test]
fn history_names_an_incoming_voice_heard_once_it_is_started() {
    let dir = scene_dir("history");
    let open = || NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let heard = |api: &NodeApi| {
        let items = api.history("alice".into(), 10).expect("history");
        let voices: Vec<_> = items.iter().filter(|i| !i.mine && i.voice).collect();
        assert_eq!(voices.len(), 1, "the scene: one incoming voice");
        voices[0].heard_at_ms
    };
    let api = open();
    receive_voice(&api);
    let before = heard(&api);
    let started = play(&dir, false);
    let after = heard(&open());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        started.is_ok(),
        "the scene: the start is marked: {started:?}"
    );
    assert_eq!(before, None, "a voice not started yet is not heard");
    assert!(after.is_some(), "the start is in the history: {after:?}");
}
