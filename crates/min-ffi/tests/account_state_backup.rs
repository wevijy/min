// SPDX-License-Identifier: Apache-2.0
//! TASK-568 AC#2/#3: the app's snapshot of the account (contacts, their
//! "verified" mark, aliases) goes round export -> wipe -> restore inside the
//! backup, and a backup without one restores with none.

use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};

use min_ffi::{
    account_state_read, backup_export_fd, backup_import_apply_fd, backup_import_parse,
    backup_read_head, NodeApi,
};

const PASS: &str = "S3cure-Backup-Pass!2026";
const DEK: [u8; 32] = [0x6B; 32];
const NAME: &str = "alice";
const KEY: &str = "android.contacts";
const SNAPSHOT: &[u8] = b"{\"contacts.list\":\"aa01\",\"contact.aa01.verified\":\"1\"}";

fn temp_dir(tag: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "acct-state-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Export an identity, with `snapshot` written first when given, and
/// restore it into a fresh directory, as a wiped phone would; what the
/// restored store holds under [`KEY`].
fn round(snapshot: Option<&[u8]>) -> Option<Vec<u8>> {
    let rt = runtime();
    let src = temp_dir("src");
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    let phrase = api
        .identity_create(NAME.into(), false)
        .unwrap()
        .mnemonic
        .unwrap();
    // The store exists before any snapshot, as on a phone in use.
    rt.block_on(api.account_state_get(NAME.into(), "nothing".into()))
        .unwrap();
    if let Some(value) = snapshot {
        rt.block_on(api.account_state_set(NAME.into(), KEY.into(), value.to_vec()))
            .unwrap();
    }
    let backup = src.join("backup.mnbf");
    let fd = std::fs::File::create(&backup).unwrap().into_raw_fd();
    backup_export_fd(
        src.to_string_lossy().into_owned(),
        NAME.into(),
        DEK.to_vec(),
        PASS.into(),
        fd,
        false,
    )
    .unwrap();

    let dst = temp_dir("dst");
    let fd = std::fs::File::open(&backup).unwrap().into_raw_fd();
    let head = backup_read_head(fd, 64 * 1024 * 1024).unwrap().unwrap();
    let content = backup_import_parse(head, PASS.into(), phrase).unwrap();
    let fd = std::fs::File::open(&backup).unwrap().into_raw_fd();
    let (name, dek) = (content.name.clone(), content.dek.clone());
    backup_import_apply_fd(dst.to_string_lossy().into_owned(), content, false, fd).unwrap();
    // As the app does: read right after the apply, with the backup's key.
    let got =
        account_state_read(dst.to_string_lossy().into_owned(), name, dek, KEY.into()).unwrap();
    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
    got
}

#[test]
fn the_contacts_snapshot_goes_round_a_backup() {
    assert_eq!(round(Some(SNAPSHOT)).as_deref(), Some(SNAPSHOT));
}

/// AC#3: a backup with no snapshot, as every one made before TASK-568,
/// restores, and holds none.
#[test]
fn a_backup_without_a_snapshot_restores_with_none() {
    assert_eq!(round(None), None);
}
