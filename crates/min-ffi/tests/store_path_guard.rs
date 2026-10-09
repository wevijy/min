// SPDX-License-Identifier: Apache-2.0
//! `FFI-OPEN-STORE-CREATES-ON-READ`: `store_path` did not call
//! `validate_identity_name` (unlike `identity_file_path`/`seed_file_path`),
//! so a read-side FFI call with a separator in the name created the directory and a full
//! empty `messages.db` **outside** `config_dir`.

use min_ffi::{FfiError, NodeApi};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-storepath-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn read_path_validates_identity_name_before_touching_the_filesystem() {
    let root = temp_dir("traversal");
    // config_dir is nested so that `..` targets an observable point.
    let cfg = root.join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    let api = NodeApi::new(cfg.to_string_lossy().into_owned(), Some(vec![0x45u8; 32])).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();

    // Scene control: the real path IS executed and the store is created for it.
    assert!(api.history("alice".into(), 10).unwrap().is_empty());
    assert!(
        cfg.join("alice").join("messages.db").exists(),
        "a legitimate name must keep creating the store"
    );

    for bad in ["../escaped", "a/b", "..", ".", ""] {
        let err = api.history(bad.into(), 10).unwrap_err();
        assert!(
            matches!(err, FfiError::InvalidArgument(_)),
            "{bad:?} ⇒ InvalidArgument, got {err:?}"
        );
    }
    assert!(
        !root.join("escaped").exists(),
        "a name with a separator created a directory OUTSIDE config_dir"
    );
    assert!(
        !cfg.join("a").exists(),
        "nested path in the name created a directory"
    );

    std::fs::remove_dir_all(&root).ok();
}
