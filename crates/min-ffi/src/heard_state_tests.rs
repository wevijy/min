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

/// Heard with receipts off: turning them on later reports nothing for it.
#[test]
fn a_voice_first_heard_with_receipts_off_is_never_reported() {
    let dir = scene_dir("off");
    receive_voice(&NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi"));
    let off = play(&dir, false);
    let on_later = play(&dir, true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(off.is_ok(), "receipts off tried a receipt: {off:?}");
    assert!(
        on_later.is_ok(),
        "turning receipts on reported an old listen: {on_later:?}"
    );
}
