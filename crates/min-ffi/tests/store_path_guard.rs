// SPDX-License-Identifier: Apache-2.0
//! `FFI-OPEN-STORE-CREATES-ON-READ` — `store_path` не звал
//! `validate_identity_name` (в отличие от `identity_file_path`/`seed_file_path`),
//! поэтому читающий FFI-вызов с сепаратором в имени заводил каталог и полную
//! пустую `messages.db` **вне** `config_dir`.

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
    // config_dir вложен, чтобы `..` целился в наблюдаемую точку.
    let cfg = root.join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    let api = NodeApi::new(cfg.to_string_lossy().into_owned(), Some(vec![0x45u8; 32])).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();

    // Контроль сцены: боевой путь ИСПОЛНЯЕТСЯ и стор для него заводится.
    assert!(api.history("alice".into(), 10).unwrap().is_empty());
    assert!(
        cfg.join("alice").join("messages.db").exists(),
        "законное имя обязано продолжать создавать стор"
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
        "имя с сепаратором создало каталог ВНЕ config_dir"
    );
    assert!(
        !cfg.join("a").exists(),
        "вложенный путь в имени создал каталог"
    );

    std::fs::remove_dir_all(&root).ok();
}
