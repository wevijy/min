// SPDX-License-Identifier: Apache-2.0
//! TASK-688 RELEASE-FIXTURE (plan `user-data-migration.md` M6): the data a
//! released build left on disk, which every later build must open, migrate
//! and read back unchanged.
//!
//! Each `crates/min-store/tests/fixtures/release-<N>/` holds two devices
//! (`alice/`, `bob/`: the `config_dir` of each phone, with `config.toml`,
//! `.identity_salt`, the `.identity` and `.seed` files, and
//! `<name>/messages.db` with its sidecars and files directory), the `MNBF`
//! backup of alice with her files (`alice.mnbf`), and `manifest.txt`: the
//! logical content those files held when the release wrote them: ids,
//! hashes of texts and of file contents, reactions, states. Never file
//! bytes: SQLCipher pages and sealed blobs change with every write.
//!
//! Everything in a snapshot is fictional and sealed under [`TEST_DEK`]; the
//! backup is under [`TEST_BACKUP_PASSWORD`] and the phrase of
//! [`ALICE_ENTROPY`]. They are test keys by name and value, never a user's.
//!
//! [`every_release_fixture_opens_and_matches_its_manifest`] copies each
//! snapshot to a scratch directory (the committed files are never opened in
//! place), opens it through the API the app uses, and compares the
//! projection with the manifest. It also compares the migrated schema with
//! the schema of a fresh store: a migration dropped from `MIGRATIONS`
//! shows there even when the snapshot is already at the latest version.
//!
//! The reads go through the store and the FFI read calls only; no node is
//! started over a snapshot. A start runs the clocks (TTL, prekey rotation,
//! files GC) and would change the content by the date it ran on.
//!
//! **A new snapshot is written for a NEW release only, never over an old
//! one** (the generator refuses an existing directory). On the release tag:
//!
//! ```text
//! MIN_RELEASE_FIXTURE_OUT=$PWD/crates/min-store/tests/fixtures/release-<N> \
//!   cargo test -p min-ffi --test release_fixture -- --ignored --exact generate_release_fixture
//! ```
//!
//! What a snapshot cannot hold, because it lives in Android prefs and the
//! Keystore (plan §3.3), is checked on an emulator, in this order: install
//! the release APK; create an identity, a PIN and a backup password; run the
//! same scenario (chat with an edit, a delete and a reaction, a group, a
//! file, a channel, a draft, contacts); install the current APK over it
//! with `adb install -r`; check the chats, the contacts, the settings and
//! that the PIN unlocks.

use min_ffi::{
    backup_export_fd, backup_import_apply_fd, backup_import_parse, backup_read_head, BackupContent,
    ChatMessageRef, DraftChatKind, FfiRosterPolicy, IdentityInfo, NodeApi, NodeEvent,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Device key of every snapshot. Fictional: a test key, committed.
const TEST_DEK: [u8; 32] = *b"TEST-ONLY-min-release-fixture-k1";
/// Password of the snapshot's backup. Fictional.
const TEST_BACKUP_PASSWORD: &str = "TEST-ONLY fixture backup 1";
/// Entropy of alice's recovery phrase; the backup opens with its phrase.
const ALICE_ENTROPY: [u8; 32] = [0xA1; 32];
/// Entropy of bob's recovery phrase.
const BOB_ENTROPY: [u8; 32] = [0xB0; 32];
/// The devices of a snapshot, each a `config_dir` holding one identity of the same name.
const DEVICES: [&str; 2] = ["alice", "bob"];
/// Alice's backup in a snapshot.
const BACKUP_FILE: &str = "alice.mnbf";
const MANIFEST_FILE: &str = "manifest.txt";
/// First line of a manifest; another layout is not read.
const MANIFEST_HEADER: &str = "min-release-fixture-manifest v1";
/// Where the snapshots live, relative to this crate.
const FIXTURES: &str = "../min-store/tests/fixtures";
/// Where the generator writes; unset, it does nothing.
const OUT_ENV: &str = "MIN_RELEASE_FIXTURE_OUT";
/// Rows a history read may return; far above a snapshot's.
const READ_LIMIT: u32 = 1000;
/// Hex digits of a content hash in the manifest (64 bits).
const HASH_HEX: usize = 16;
/// Key under which the Android contact book keeps its snapshot
/// (`ContactStore.kt` `CONTACTS_SNAPSHOT_KEY`).
const CONTACTS_KEY: &str = "android.contacts";
/// Layout byte of that snapshot (`ContactStore.kt` `SNAPSHOT_VERSION`).
const CONTACTS_SNAPSHOT_VERSION: u8 = 1;
/// The scene's config: announce every second and a cheap channel card.
const CONFIG: &str = "[announce]\nself_interval_secs = 1\n[channels]\ncard_stamp_cost = 4\n";
/// Body of the file alice sends.
const FILE_BODY: &[u8] = b"release fixture file: fictional content\n";
/// Events one wait may skip before giving up.
const EVENT_BUDGET: usize = 400;
/// Time one `recv_event` may take.
const EVENT_TIMEOUT: Duration = Duration::from_secs(15);
/// Lines of each kind a snapshot must carry, so a manifest that lost a
/// section cannot pass as an empty match.
const REQUIRED_KINDS: &[&str] = &[
    "identity ",
    "chat ",
    "file ",
    "group ",
    "roster ",
    "channel ",
    "draft ",
    "account_state ",
    "propagation ",
    "sidecar ",
    "tombstone ",
    "backup ",
];

fn h(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))[..HASH_HEX].to_string()
}

fn opt_h(s: &Option<String>) -> String {
    s.as_ref()
        .map_or_else(|| "-".to_string(), |s| h(s.as_bytes()))
}

fn opt<T: std::fmt::Debug>(v: &Option<T>) -> String {
    v.as_ref()
        .map_or_else(|| "-".to_string(), |v| format!("{v:?}"))
}

/// Short form of an address in a key; the full one is in the identity lines.
fn short(hex: &str) -> &str {
    &hex[..hex.len().min(12)]
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap()
}

/// A scratch directory, removed on drop so a red run cleans up too.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "min-release-fixture-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// TASK-755: where the node resolves the store of `name`; the snapshot's
/// account moves to its id on the first resolution.
fn db_path(config_dir: &Path, name: &str) -> PathBuf {
    min_ffi::account_store_path(config_dir, name, Some(TEST_DEK)).unwrap()
}

fn open_store(config_dir: &Path, name: &str) -> min_store::Store {
    min_store::Store::open(db_path(config_dir, name), Some(TEST_DEK)).unwrap()
}

/// The schema of `store`, one line per `sqlite_master` object, sorted.
fn schema(store: &min_store::Store) -> Vec<String> {
    store
        .test_query_rows(
            "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master \
             ORDER BY type, name",
        )
        .unwrap()
        .into_iter()
        .map(|r| r.join(" | "))
        .collect()
}

/// The highest migration `store` recorded.
fn schema_version(store: &min_store::Store) -> i64 {
    store
        .test_query_rows("SELECT MAX(version) FROM schema_version")
        .unwrap()[0][0]
        .parse()
        .unwrap()
}

// ─── Projection: what the manifest holds ────────────────────────────────

/// The logical content of identity `name` on the device `config_dir`, as
/// `(key, value)` lines under `prefix`. Reads only.
fn project_identity(
    api: &NodeApi,
    config_dir: &Path,
    name: &str,
    prefix: &str,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut put = |k: String, v: String| out.push((format!("{prefix}{k}"), v));
    let r = rt();

    let me = api.identity_load(name.to_string()).unwrap();
    put(
        "identity address".into(),
        format!(
            "hash={} dest={} hybrid={}",
            me.identity_hash_hex,
            me.destination_hash_hex,
            h(me.hybrid_identity_hex.as_bytes())
        ),
    );
    let phrase = api.identity_mnemonic(name.to_string()).unwrap();
    put("identity phrase".into(), h(phrase.as_bytes()));

    // 1:1 chats.
    let mut file_ids = Vec::new();
    let mut peers = Vec::new();
    for m in api.history(name.to_string(), READ_LIMIT).unwrap() {
        peers.push(m.peer_hash_hex.clone());
        if let Some(id) = &m.file_id_hex {
            file_ids.push(id.clone());
        }
        put(
            format!(
                "chat {} {} ts={}",
                short(&m.peer_hash_hex),
                if m.mine { "mine" } else { "theirs" },
                opt(&m.lxmf_timestamp_f64)
            ),
            format!(
                "at={} status={:?} text={} title={} edit={} deleted={} react_mine={} \
                 react_theirs={} reply={} reply_to={} file={} file_name={} read={} read_at={}",
                m.timestamp_ms,
                m.status,
                h(m.text.as_bytes()),
                opt_h(&m.title),
                opt_h(&m.edit_content),
                opt(&m.deleted_at_ms),
                opt(&m.reaction_mine_emoji),
                opt(&m.reaction_theirs_emoji),
                opt_h(&m.reply_quote),
                opt(&m.reply_to.as_ref().map(|r| (r.lxmf_timestamp_f64, r.mine))),
                opt(&m.file_id_hex),
                opt(&m.file_name),
                m.read,
                opt(&m.read_at_ms),
            ),
        );
    }

    // Files the chats name: their metadata, and what they hold.
    file_ids.sort();
    file_ids.dedup();
    for id in &file_ids {
        let info = r
            .block_on(api.file_info(name.to_string(), id.clone()))
            .unwrap();
        let value = match info {
            None => "absent".to_string(),
            Some(meta) => {
                let content = if meta.dropped || meta.pull.is_some() {
                    "-".to_string()
                } else {
                    r.block_on(api.file_read(name.to_string(), id.clone(), 0, meta.size))
                        .map_or_else(|e| format!("unreadable:{e:?}"), |b| h(&b))
                };
                format!(
                    "name={} mime={} size={} dropped={} pulling={} content={content}",
                    meta.name,
                    meta.mime,
                    meta.size,
                    meta.dropped,
                    meta.pull.is_some()
                )
            }
        };
        put(format!("file {}", short(id)), value);
    }
    let files_dir = min_store::files::files_dir_for(&db_path(config_dir, name));
    let on_disk = std::fs::read_dir(&files_dir).map_or(0, |d| d.count());
    put("file count_on_disk".into(), on_disk.to_string());

    // MLS groups, found as the node finds them on start: by its credential key.
    let store = open_store(config_dir, name);
    let cred = api
        .identity_public_keys(name.to_string())
        .unwrap()
        .ed25519_pub;
    let mut groups = store.mls_group_list_by_cred(&cred).unwrap();
    groups.sort();
    for gid in groups {
        let gid_hex = hex::encode(&gid);
        let row = store.mls_group_load(&gid).unwrap().expect("listed group");
        put(
            format!("group {}", short(&gid_hex)),
            format!(
                "epoch={} version={} previous_membership={}",
                row.epoch, row.version, row.previous_membership
            ),
        );
        for m in api
            .group_history(name.to_string(), gid_hex.clone(), READ_LIMIT)
            .unwrap()
        {
            put(
                format!("group {} message row={}", short(&gid_hex), m.row_id),
                format!(
                    "mine={} sender={} text={} at={} pending={}",
                    m.mine,
                    opt(&m.sender_hex),
                    h(m.text.as_bytes()),
                    m.ts_ms,
                    m.pending
                ),
            );
        }
    }

    // Rosters (groups and channels of the roster kind) and their posts.
    for roster in api.roster_list(name.to_string()).unwrap() {
        let rid = roster.roster_id_hex.clone();
        let mut members: Vec<String> = api
            .roster_members(name.to_string(), rid.clone())
            .unwrap()
            .into_iter()
            .map(|m| format!("{}:{:?}", short(&m.member_dest_hash_hex), m.role))
            .collect();
        members.sort();
        put(
            format!("roster {}", short(&rid)),
            format!(
                "name={} policy={:?} owner={} members={}",
                h(roster.name.as_bytes()),
                roster.policy,
                short(&roster.owner_dest_hash_hex),
                members.join(",")
            ),
        );
        for p in api
            .roster_posts(name.to_string(), rid.clone(), READ_LIMIT)
            .unwrap()
        {
            put(
                format!("roster {} post ts={:?}", short(&rid), p.lxmf_timestamp_f64),
                format!(
                    "from={} text={} pending={}",
                    short(&p.source_hash_hex),
                    h(p.content.as_bytes()),
                    p.pending
                ),
            );
        }
    }

    // Channels this identity hosts.
    for c in api.channels_hosted(name.to_string()).unwrap() {
        put(
            format!("channel {}", short(&c.channel_hex)),
            format!(
                "name={} description={} private={} card={} posts={}",
                h(c.name.as_bytes()),
                h(c.description.as_bytes()),
                c.is_private,
                c.card_hash_hex,
                c.posts
            ),
        );
        for p in r
            .block_on(api.channel_hosted_posts(name.to_string(), c.channel_hex.clone()))
            .unwrap()
        {
            put(
                format!("channel {} post seq={}", short(&c.channel_hex), p.seq),
                format!(
                    "publisher={} created={} body={}",
                    short(&p.publisher_hex),
                    p.created_at_s,
                    h(p.body.as_bytes())
                ),
            );
        }
    }

    // Drafts of every kind.
    for kind in [
        DraftChatKind::Direct,
        DraftChatKind::Group,
        DraftChatKind::Channel,
    ] {
        for d in r.block_on(api.draft_texts(name.to_string(), kind)).unwrap() {
            let full = r
                .block_on(api.draft_get(name.to_string(), kind, d.chat_hex.clone()))
                .unwrap()
                .expect("a listed draft");
            put(
                format!("draft {kind:?} {}", short(&d.chat_hex)),
                format!(
                    "text={} reply={}",
                    h(full.text.as_bytes()),
                    opt_h(&full.reply)
                ),
            );
        }
    }

    // The contact book the app keeps in the store.
    let book = r
        .block_on(api.account_state_get(name.to_string(), CONTACTS_KEY.to_string()))
        .unwrap();
    put(
        format!("account_state {CONTACTS_KEY}"),
        book.map_or_else(|| "-".to_string(), |b| h(&b)),
    );

    // The forwarding queue this node holds for others: rows for itself and
    // for the peers its chats name.
    peers.push(me.destination_hash_hex.clone());
    peers.sort();
    peers.dedup();
    let mut queued = Vec::new();
    for peer in &peers {
        let dest = hex::decode(peer).unwrap();
        for e in store.propagation_list_for_dest(&dest).unwrap() {
            queued.push((
                format!(
                    "propagation {} {}",
                    short(peer),
                    short(&hex::encode(&e.transient_id))
                ),
                format!(
                    "received={} size={} stamp={} payload={}",
                    e.received_at_ms,
                    e.msg_size,
                    opt(&e.stamp_value),
                    h(&e.payload)
                ),
            ));
        }
    }
    for (k, v) in queued {
        put(k, v);
    }
    put(
        "propagation stats".into(),
        format!("{:?}", store.propagation_stats().unwrap()),
    );

    // Sidecars: what they hold once unsealed, not their bytes.
    put(
        "sidecar own_prekeys".into(),
        store
            .own_prekeys_load()
            .unwrap()
            .map_or_else(|| "-".to_string(), |b| h(&b)),
    );
    put(
        "sidecar pair_secrets".into(),
        store
            .pair_secrets_load()
            .unwrap()
            .map_or_else(|| "-".to_string(), |b| h(&b)),
    );

    // Erased messages leave a tombstone that keeps a late copy out; the
    // typed API only answers "is this one erased", so the rows are read here.
    for row in store
        .test_query_rows(
            "SELECT hex(peer), mine, lxmf_ts, pending, notify, by_peer \
             FROM direct_tombstones ORDER BY peer, mine, lxmf_ts",
        )
        .unwrap()
    {
        put(
            format!(
                "tombstone {} {} ts={}",
                short(&row[0].to_lowercase()),
                if row[1] == "1" { "mine" } else { "theirs" },
                row[2]
            ),
            format!("pending={} notify={} by_peer={}", row[3], row[4], row[5]),
        );
    }
    out
}

/// The whole snapshot under `root` (a copy), as sorted manifest lines.
fn project_snapshot(root: &Path) -> BTreeMap<String, String> {
    let mut lines = BTreeMap::new();
    for name in DEVICES {
        let dir = root.join(name);
        let api =
            NodeApi::new(dir.to_string_lossy().into_owned(), Some(TEST_DEK.to_vec())).unwrap();
        lines.insert(
            format!("{name}.config"),
            format!(
                "fallback={} toml={}",
                api.config_fallback().is_some(),
                h(&std::fs::read(dir.join("config.toml")).unwrap())
            ),
        );
        for (k, v) in project_identity(&api, &dir, name, &format!("{name}.")) {
            assert!(lines.insert(k.clone(), v).is_none(), "duplicate key {k}");
        }
    }

    // The backup, restored into an empty device by the current build.
    let restored = Scratch::new("restore");
    let backup = root.join(BACKUP_FILE);
    let open = |p: &Path| std::fs::File::open(p).unwrap().into_raw_fd();
    let head = backup_read_head(open(&backup), u64::MAX)
        .unwrap()
        .expect("backup head");
    let phrase = min_identity::mnemonic::entropy_to_phrase(&ALICE_ENTROPY);
    let content = backup_import_parse(head, TEST_BACKUP_PASSWORD.to_string(), phrase).unwrap();
    let name = content.name.clone();
    let done = backup_import_apply_fd(
        restored.0.to_string_lossy().into_owned(),
        content,
        false,
        open(&backup),
    )
    .unwrap();
    lines.insert(
        "backup restore".into(),
        format!("name={name} files={} missing={}", done.files, done.missing),
    );
    let api = NodeApi::new(
        restored.0.to_string_lossy().into_owned(),
        Some(TEST_DEK.to_vec()),
    )
    .unwrap();
    for (k, v) in project_identity(&api, &restored.0, &name, "backup.") {
        assert!(lines.insert(k.clone(), v).is_none(), "duplicate key {k}");
    }
    lines
}

fn render(lines: &BTreeMap<String, String>) -> String {
    let mut s = format!("{MANIFEST_HEADER}\n");
    for (k, v) in lines {
        s.push_str(&format!("{k} = {v}\n"));
    }
    s
}

fn parse_manifest(text: &str) -> BTreeMap<String, String> {
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(MANIFEST_HEADER), "manifest layout");
    lines
        .map(|l| {
            let (k, v) = l.split_once(" = ").expect("`key = value`");
            (k.to_string(), v.to_string())
        })
        .collect()
}

// ─── The check every build runs ─────────────────────────────────────────

fn snapshots() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let mut found: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("release-"))
        })
        .collect();
    found.sort();
    found
}

#[test]
#[allow(clippy::print_stderr)] // which snapshots ran is the reading, printed on green too
fn every_release_fixture_opens_and_matches_its_manifest() {
    let found = snapshots();
    assert!(
        !found.is_empty(),
        "no release-* snapshot under {FIXTURES}: the check would pass on nothing"
    );

    // A fresh store of this build: the schema every migrated one must have.
    let fresh = Scratch::new("fresh");
    let fresh_schema =
        schema(&min_store::Store::open(fresh.0.join("messages.db"), Some(TEST_DEK)).unwrap());

    let mut checked = 0;
    for snapshot in &found {
        let label = snapshot.file_name().unwrap().to_string_lossy().into_owned();
        let copy = Scratch::new(&label);
        copy_tree(snapshot, &copy.0);

        let expected =
            parse_manifest(&std::fs::read_to_string(snapshot.join(MANIFEST_FILE)).unwrap());
        for kind in REQUIRED_KINDS {
            assert!(
                expected
                    .keys()
                    .any(|k| k.contains(&format!(".{kind}")) || k.starts_with(kind)),
                "{label}: manifest has no `{kind}` line"
            );
        }
        let actual = project_snapshot(&copy.0);
        let missing: Vec<_> = expected
            .iter()
            .filter(|(k, v)| actual.get(*k) != Some(v))
            .map(|(k, v)| format!("  want {k} = {v}\n   got {}", opt(&actual.get(k))))
            .collect();
        let extra: Vec<_> = actual
            .keys()
            .filter(|k| !expected.contains_key(*k))
            .map(|k| format!("  new {k} = {}", actual[k]))
            .collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "{label}: content differs from its manifest ({} of {} lines)\n{}\n{}",
            missing.len() + extra.len(),
            expected.len(),
            missing.join("\n"),
            extra.join("\n")
        );

        for name in DEVICES {
            let device = copy.0.join(name);
            // `Store::open` creates what is missing: a wrong path would
            // compare a fresh store with itself.
            assert!(
                db_path(&device, name).is_file(),
                "{label}/{name}: no database"
            );
            let store = open_store(&device, name);
            assert_eq!(
                schema_version(&store),
                min_store::LATEST_SCHEMA_VERSION,
                "{label}/{name}: not migrated to this build's schema"
            );
            let migrated = schema(&store);
            let only_migrated: Vec<_> = migrated
                .iter()
                .filter(|l| !fresh_schema.contains(l))
                .collect();
            let only_fresh: Vec<_> = fresh_schema
                .iter()
                .filter(|l| !migrated.contains(l))
                .collect();
            assert!(
                only_migrated.is_empty() && only_fresh.is_empty(),
                "{label}/{name}: migrated schema differs from a fresh store's \
                 ({} objects):\n only migrated: {only_migrated:#?}\n only fresh: {only_fresh:#?}",
                migrated.len()
            );
        }
        checked += 1;
    }
    assert_eq!(checked, found.len());
    eprintln!(
        "release fixtures checked: {checked} ({})",
        found
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

// ─── The generator, run on a release tag ────────────────────────────────

/// An identity made from a fixed phrase: the restore path writes the same
/// `.identity` and `.seed` an identity created on the phone gets, and the
/// phrase stays known to the check.
fn identity_from_entropy(config_dir: &Path, name: &str, entropy: &[u8; 32]) {
    let content = BackupContent {
        identity: IdentityInfo {
            name: name.to_string(),
            identity_hash_hex: String::new(),
            destination_hash_hex: String::new(),
            public_key_hex: String::new(),
            hybrid_identity_hex: String::new(),
            mnemonic: None,
        },
        name: name.to_string(),
        dek: TEST_DEK.to_vec(),
        entropy: entropy.to_vec(),
        db: Vec::new(),
    };
    min_ffi::backup_import_apply(config_dir.to_string_lossy().into_owned(), content, false)
        .unwrap();
}

/// Wait for the first event `pick` maps to `Some`, skipping the rest.
async fn wait_for<T>(
    api: &NodeApi,
    what: &str,
    mut pick: impl FnMut(&NodeEvent) -> Option<T>,
) -> T {
    for _ in 0..EVENT_BUDGET {
        match tokio::time::timeout(EVENT_TIMEOUT, api.recv_event()).await {
            Ok(Ok(Some(ev))) => {
                if let Some(hit) = pick(&ev) {
                    return hit;
                }
            }
            other => panic!("waiting for {what}: {other:?}"),
        }
    }
    panic!("waiting for {what}: event budget spent");
}

async fn received(api: &NodeApi, content: &str) -> f64 {
    wait_for(api, content, |ev| match ev {
        NodeEvent::LxmfReceived {
            content: c,
            timestamp_unix,
            ..
        } if c == content => Some(*timestamp_unix),
        _ => None,
    })
    .await
}

async fn send(api: &NodeApi, to: &str, text: &str) -> String {
    api.send_lxmf(
        None,
        to.to_string(),
        String::new(),
        text.to_string(),
        None,
        None,
        None,
        None,
        Vec::new(),
    )
    .await
    .unwrap()
}

/// The Android contact book's snapshot layout (`ContactStore.snapshot`).
fn contact_book(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![CONTACTS_SNAPSHOT_VERSION];
    out.extend_from_slice(&(entries.len() as i32).to_be_bytes());
    for (k, v) in entries {
        for text in [k, v] {
            out.extend_from_slice(&(text.len() as i32).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
    out
}

/// Writes a snapshot of the current build's data into `$MIN_RELEASE_FIXTURE_OUT`.
#[test]
#[ignore = "generator: run on a release tag, see the module docs"]
#[allow(clippy::print_stderr)] // where it wrote, or that it wrote nothing
fn generate_release_fixture() {
    let Some(out) = std::env::var_os(OUT_ENV).map(PathBuf::from) else {
        eprintln!("{OUT_ENV} unset: nothing written");
        return;
    };
    assert!(
        !out.exists(),
        "{} exists: a snapshot is written once, for a new release",
        out.display()
    );
    let work = Scratch::new("generate");
    let dirs: Vec<PathBuf> = DEVICES.iter().map(|n| work.0.join(n)).collect();
    for (dir, (name, entropy)) in dirs
        .iter()
        .zip(DEVICES.iter().zip([ALICE_ENTROPY, BOB_ENTROPY]))
    {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("config.toml"), CONFIG).unwrap();
        identity_from_entropy(dir, name, &entropy);
    }
    let api = |dir: &Path| -> Arc<NodeApi> {
        NodeApi::new(dir.to_string_lossy().into_owned(), Some(TEST_DEK.to_vec())).unwrap()
    };
    let (alice, bob) = (api(&dirs[0]), api(&dirs[1]));
    let a = alice.identity_load("alice".into()).unwrap();
    let b = bob.identity_load("bob".into()).unwrap();
    let (a_dest, b_dest) = (
        a.destination_hash_hex.clone(),
        b.destination_hash_hex.clone(),
    );

    // Contacts, both ways, by card, as in the app.
    let card = alice
        .intro_card_export("alice".into(), "alice".into())
        .unwrap();
    bob.intro_card_import("bob".into(), card).unwrap();
    let card = bob.intro_card_export("bob".into(), "bob".into()).unwrap();
    alice.intro_card_import("alice".into(), card).unwrap();

    // A file alice holds.
    let src = work.0.join("note.txt");
    std::fs::write(&src, FILE_BODY).unwrap();
    let r = rt();
    let file = r
        .block_on(alice.file_import_fd(
            "alice".into(),
            std::fs::File::open(&src).unwrap().into_raw_fd(),
            "note.txt".into(),
            "text/plain".into(),
            None,
            FILE_BODY.len() as u64,
        ))
        .unwrap();

    r.block_on(async {
        let addr = alice
            .start_listen("alice".into(), "127.0.0.1:0".into(), "delivery".into())
            .await
            .unwrap();
        bob.start_client("bob".into(), addr, "delivery".into())
            .await
            .unwrap();

        // The 1:1 chat: a message each way, an edit, a reaction, a delete.
        send(&bob, &a_dest, "hello alice").await;
        let first = received(&alice, "hello alice").await;
        send(&alice, &b_dest, "hello bob").await;
        received(&bob, "hello bob").await;

        bob.send_edit(
            "bob".into(),
            a_dest.clone(),
            first,
            "hello alice, edited".into(),
        )
        .await
        .unwrap();
        wait_for(&alice, "edit", |ev| {
            matches!(ev, NodeEvent::EditApplied { .. }).then_some(())
        })
        .await;

        alice
            .send_reaction(b_dest.clone(), first, "👍".into())
            .await
            .unwrap();
        wait_for(&bob, "reaction", |ev| {
            matches!(ev, NodeEvent::ReactionApplied { count: 1.., .. }).then_some(())
        })
        .await;

        send(&bob, &a_dest, "this one goes away").await;
        let gone = received(&alice, "this one goes away").await;
        bob.delete_message(
            "bob".into(),
            a_dest.clone(),
            ChatMessageRef::SentAt {
                lxmf_timestamp_f64: gone,
            },
            true,
        )
        .await
        .unwrap();
        wait_for(&alice, "delete", |ev| {
            matches!(ev, NodeEvent::DeleteApplied { count: 1.., .. }).then_some(())
        })
        .await;

        // The file, by reference.
        alice
            .send_file(
                None,
                b_dest.clone(),
                "a file".into(),
                None,
                None,
                None,
                file.file_id_hex.clone(),
            )
            .await
            .unwrap();
        received(&bob, "a file").await;

        // An MLS group of the two, with a message.
        alice
            .create_group("fixture group".into(), vec![b_dest.clone()])
            .await
            .unwrap();
        let gid = wait_for(&alice, "group", |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } => Some(group_id_hex.clone()),
            _ => None,
        })
        .await;
        // The card is not a pin: bob is asked, and says yes.
        let inviter = wait_for(&bob, "group invite", |ev| match ev {
            NodeEvent::GroupInviteOffered {
                sender_hex,
                group_id_hex,
                ..
            } if *group_id_hex == gid => Some(sender_hex.clone()),
            _ => None,
        })
        .await;
        bob.answer_group_invite(inviter, true).await.unwrap();
        wait_for(&bob, "joined group", |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } if *group_id_hex == gid => Some(()),
            _ => None,
        })
        .await;
        let sent = alice
            .send_group_message(None, gid.clone(), "hello group".into())
            .await
            .unwrap();
        wait_for(&alice, "group send", |ev| match ev {
            NodeEvent::SendReceipt { send_id, status } if *send_id == sent => {
                Some(format!("{status:?}"))
            }
            _ => None,
        })
        .await;
        wait_for(&bob, "group message", |ev| {
            matches!(ev, NodeEvent::GroupMessageReceived { .. }).then_some(())
        })
        .await;

        // A channel alice hosts, with a post.
        let channel = alice
            .channel_create(
                "alice".into(),
                "fixture channel".into(),
                "fictional".into(),
                false,
                true,
            )
            .await
            .unwrap();
        wait_for(&alice, "channel", |ev| match ev {
            NodeEvent::ChannelHosted { channel_hex } if *channel_hex == channel => Some(()),
            NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
            _ => None,
        })
        .await;
        alice
            .channel_publish("alice".into(), channel.clone(), "first post".into())
            .await
            .unwrap();
        wait_for(&alice, "post", |ev| match ev {
            NodeEvent::ChannelPostPublished { channel_hex, .. } if *channel_hex == channel => {
                Some(())
            }
            NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
            _ => None,
        })
        .await;

        bob.stop().await.unwrap();
        alice.stop().await.unwrap();
    });

    // With the network off: a roster group bob joins, a message waiting to
    // be sent, a draft, the contact book.
    let roster = alice
        .roster_create(
            "alice".into(),
            "fixture roster".into(),
            FfiRosterPolicy::Group,
        )
        .unwrap();
    r.block_on(bob.roster_accept("bob".into(), roster.invite_bytes))
        .unwrap();
    alice
        .queue_lxmf_offline(
            "alice".into(),
            None,
            b_dest.clone(),
            String::new(),
            "waiting for the network".into(),
            None,
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
    r.block_on(alice.draft_set(
        "alice".into(),
        DraftChatKind::Direct,
        b_dest.clone(),
        "a draft never sent".into(),
        None,
    ))
    .unwrap();
    let book = contact_book(&[
        ("contacts.list", &b_dest),
        (&format!("contact.{b_dest}.cached_name"), "bob"),
        (&format!("contact.{b_dest}.verified"), "true"),
    ]);
    r.block_on(alice.account_state_set("alice".into(), CONTACTS_KEY.into(), book))
        .unwrap();

    // Bob forwards for alice: one envelope in his propagation queue. The
    // envelope is fictional; the queue stores it opaque.
    open_store(&dirs[1], "bob")
        .propagation_store(
            &Sha256::digest(b"fixture envelope")[..min_store::TRANSIENT_ID_LEN_AT_MIGRATION_0026],
            &hex::decode(&a_dest).unwrap(),
            b"fixture envelope",
            min_store::now_ms(),
            None,
        )
        .unwrap();

    drop((alice, bob));
    let backup = work.0.join(BACKUP_FILE);
    let written = backup_export_fd(
        dirs[0].to_string_lossy().into_owned(),
        "alice".into(),
        TEST_DEK.to_vec(),
        TEST_BACKUP_PASSWORD.into(),
        std::fs::File::create(&backup).unwrap().into_raw_fd(),
        true,
    )
    .unwrap();
    assert_eq!(written.files, 1, "the backup carries alice's file");
    std::fs::remove_file(&src).unwrap();

    let lines = project_snapshot(&work.0);
    copy_tree(&work.0, &out);
    std::fs::write(out.join(MANIFEST_FILE), render(&lines)).unwrap();
    eprintln!("wrote {} lines to {}", lines.len(), out.display());
}
