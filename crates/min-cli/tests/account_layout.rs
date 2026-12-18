// SPDX-License-Identifier: Apache-2.0
//! TASK-775: the `min` binary keeps an account as the app does since
//! TASK-755 — nothing under its config directory is named by the account's
//! name — and opens an account an earlier build laid out by name.
//!
//! Each test runs the binary with `XDG_CONFIG_HOME` and `HOME` on a scratch
//! directory of its own, through the commands that take an account's name
//! and make or read its files.

use std::path::{Path, PathBuf};
use std::process::Command;

const ALICE: &str = "wonderland-alice";
const BOB: &str = "looking-glass-bob";

/// The account's nickname, the one place its name is on disk.
const NAME_FILE: &str = "account.name";

/// A scratch home for the binary, removed on drop.
struct Scene {
    root: PathBuf,
}

impl Scene {
    fn new(test: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "min-cli-account-layout-{}-{test}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["xdg", "home"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { root }
    }

    /// The CLI's config directory, `$XDG_CONFIG_HOME/min`.
    fn config(&self) -> PathBuf {
        self.root.join("xdg").join("min")
    }

    /// Run `min args`; its stdout, the run required to succeed.
    fn min(&self, args: &[&str]) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_min"))
            .args(args)
            .env("XDG_CONFIG_HOME", self.root.join("xdg"))
            .env("HOME", self.root.join("home"))
            .env("RUST_LOG", "warn")
            .output()
            .expect("run min");
        assert!(
            out.status.success(),
            "min {args:?}: {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Every path under `root`, relative to it, and those of them that hold
/// any of `names`.
fn paths_naming(root: &Path, names: &[&str]) -> (Vec<String>, usize) {
    let mut all = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path.clone());
            }
            all.push(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    let seen = all.len();
    let naming = all
        .into_iter()
        .filter(|p| names.iter().any(|n| p.contains(n)))
        .collect();
    (naming, seen)
}

/// The directories under `config` whose nickname is `name`.
fn dirs_nicknamed(config: &Path, name: &str) -> Vec<PathBuf> {
    std::fs::read_dir(config)
        .into_iter()
        .flatten()
        .map(|e| e.unwrap().path())
        .filter(|dir| std::fs::read(dir.join(NAME_FILE)).ok().as_deref() == Some(name.as_bytes()))
        .collect()
}

/// The value after `label` on its line of `out`.
fn field<'a>(out: &'a str, label: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in {out}"))
        .trim_start_matches([' ', ':'])
        .trim()
}

/// Every command that names an account and makes a file of it —
/// `identity-create`, `node-link --tls` (wrapper state, TLS pair),
/// `propagation-stats` (store, its key), `card-show` and `card-add`
/// (contacts) — leaves no path under the config directory that holds the
/// account's name; each name is found again by the nickname of one
/// directory.
#[test]
fn cli_account_paths_do_not_name_the_account() {
    let scene = Scene::new("paths");
    let created = scene.min(&["identity-create", "--name", ALICE, "--allow-non-tty"]);
    scene.min(&["identity-create", "--name", BOB, "--allow-non-tty"]);
    let shown = scene.min(&["identity-show", "--name", ALICE]);
    scene.min(&[
        "node-link",
        "--identity",
        ALICE,
        "--host",
        "127.0.0.1",
        "--port",
        "4242",
        "--tls",
    ]);
    scene.min(&["propagation-stats", "--identity", ALICE]);
    let card = scene.min(&["card-show", "--identity", BOB, "--link"]);
    scene.min(&["card-add", "--identity", ALICE, card.trim()]);
    assert_eq!(
        field(&shown, "identity_hash"),
        field(&created, "created identity"),
        "the account shown is the one created"
    );

    // Live control: the detector finds a name in a path that holds one.
    let control = scene.root.join("control");
    std::fs::create_dir_all(control.join(ALICE)).unwrap();
    std::fs::write(control.join(format!("{BOB}.identity")), b"").unwrap();
    assert_eq!(paths_naming(&control, &[ALICE, BOB]).0.len(), 2);

    let (naming, seen) = paths_naming(&scene.config(), &[ALICE, BOB]);
    // Two account directories, each with its key and nickname, and
    // Alice's wrapper state, TLS pair, contacts, store and store key.
    assert!(seen >= 11, "{seen} paths under the config directory");
    assert!(
        naming.is_empty(),
        "{} of {seen} paths name an account: {naming:?}",
        naming.len()
    );
    for name in [ALICE, BOB] {
        assert_eq!(dirs_nicknamed(&scene.config(), name).len(), 1, "{name}");
    }
}

/// An account an earlier build laid out by name — `<name>.identity`,
/// `.wrap`, `.tls`, `.contacts` beside the store's directory `<name>/` —
/// opens after the change with all of it: the same key, the same TLS pin
/// and wrapper key in its link, its store under its own key with the row
/// in it, its contacts; and then no path holds its name.
#[test]
fn an_old_layout_account_opens_after_the_change() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let scene = Scene::new("old");
    let config = scene.config();
    let store_dir = config.join(ALICE);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&store_dir)
        .unwrap();
    let side = |ext: &str| config.join(format!("{ALICE}.{ext}"));

    let me = min_identity::PrivateIdentity::generate();
    min_identity::storage::save_identity(&side("identity"), &me, false).unwrap();
    let tls = min_transport::tls::TlsIdentity::generate("127.0.0.1").unwrap();
    std::fs::write(side("tls"), tls.to_pem().unwrap()).unwrap();
    let wrap = min_transport::ServerObfs::new(
        min_crypto::obfs::StaticKey::generate(),
        min_transport::ObfsParams::random(),
    )
    .unwrap();
    std::fs::write(side("wrap"), wrap.to_state()).unwrap();
    let contact = [7u8; min_identity::ADDRESS_LEN];
    let contacts = format!("{}\n", hex::encode(contact));
    std::fs::write(side("contacts"), &contacts).unwrap();
    let key: [u8; 32] = rand::random();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(store_dir.join("db.key"))
        .unwrap();
    std::fs::write(store_dir.join("db.key"), hex::encode(key)).unwrap();
    let marker = [9u8; min_identity::ADDRESS_LEN];
    let row = min_node::node::open_store(&store_dir.join("messages.db"), key)
        .unwrap()
        .outbox_insert(marker, b"kept", 1)
        .unwrap();

    let shown = scene.min(&["identity-show", "--name", ALICE]);
    let link = scene.min(&[
        "node-link",
        "--identity",
        ALICE,
        "--host",
        "127.0.0.1",
        "--port",
        "4242",
        "--tls",
    ]);
    scene.min(&["propagation-stats", "--identity", ALICE]);
    assert_eq!(field(&shown, "identity_hash"), me.public().hex_hash());
    assert!(
        link.contains(&format!("k={}", tls.pin_hex().unwrap())),
        "{link}"
    );
    assert!(link.contains(&hex::encode(wrap.public_key())), "{link}");

    let (naming, seen) = paths_naming(&config, &[ALICE]);
    assert!(
        naming.is_empty(),
        "{} of {seen} paths name the account: {naming:?}",
        naming.len()
    );
    let dirs = dirs_nicknamed(&config, ALICE);
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    let dir = &dirs[0];
    let moved_key = std::fs::read_to_string(dir.join("db.key")).unwrap();
    assert_eq!(moved_key, hex::encode(key));
    let kept = min_node::node::open_store(&dir.join("messages.db"), key)
        .unwrap()
        .outbox_get(row)
        .unwrap();
    assert_eq!(kept.map(|r| r.dest_hash), Some(marker));
    assert_eq!(
        std::fs::read_to_string(dir.join("account.contacts")).unwrap(),
        contacts
    );
}
