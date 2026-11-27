// SPDX-License-Identifier: Apache-2.0
//! Shared helpers for the `min-node` integration tests.
//!
//! The module is pulled into each test binary via `mod common;`. It is precisely
//! `common/mod.rs`, not a free `common.rs`: integration tests are
//! separate binaries, and a top-level file in `tests/` would be built by cargo as
//! one more test target (empty, but with its own run).
//!
//! `dead_code` is silenced here deliberately and by construction, not "so that it
//! does not get in the way": the module is included whole in 33 binaries, each takes its own
//! part of it, and "not used IN THIS binary" is not a sign of dead code.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Directory for the DB of one scene node. The path is unique UNCONDITIONALLY.
///
/// `TEST-TMPDB-TAG-IS-ROLE-NOT-ARM`. Previously this function was copied into
/// each test file, and the path discriminator was the node's role (`"a"`/`"b"`) plus
/// `pid` and `now_ms`. Both arms of one scene live in ONE process and start
/// in parallel: their `pid` is shared, and `now_ms` coincides whenever the machine is
/// busy. The path coincided ⇒ one DB for both ⇒ the second arm fails on
/// `UNIQUE constraint failed: outbox.send_id` (`send_id` in the scenes is a
/// fixed literal). Measured on `propagation_upload_reject_e2e`:
/// 0 failures in 4 runs without a neighboring test binary, and 2 of 3 with it.
///
/// The remedy is not "add a tag per arm": that is again reasoning about whether the
/// values will coincide, and it relies on the cleverness of the next test's author.
/// Uniqueness is guaranteed here by construction:
///
/// * `SEQ` — a counter unique within the process; two arms of one scene
///   get different directories regardless of clocks and tags;
/// * `pid` — separates parallel test binaries;
/// * the test crate name (`CARGO_CRATE_NAME`) — separates scenes from each other and
///   keeps what the copies used to do with a hand-written prefix: the directory shows
///   whose it is. It is taken automatically and so cannot drift away from
///   the file name;
/// * `now_ms` — separates REPEATED runs: the system reuses `pid`, and
///   without the clock a new run could land in a directory left by an old one.
///
/// The last argument is still probabilistic, so it is not the only defense:
/// coincidence is checked explicitly and fails loudly. Silently entering a foreign
/// directory is worse than not starting.
/// TASK-592: the config of a node in a scene that meets its peers by
/// announce and asks them on their permanent addresses — the world before
/// cards. The library default is the app's: no personal announce and no
/// answer on the permanent address. Each scene on this helper is a debt: it
/// moves to cards (a pair secret on both ends) unless its subject is the
/// announce or the permanent address itself.
pub fn met_by_announce() -> min_node::config::Config {
    let mut c = min_node::config::Config::default();
    c.announce.personal = true;
    c.announce.answers_permanent = true;
    c
}

/// TASK-626: `a` and `b` meet as the app's people do — through contact
/// cards, not an announce. Call it before the nodes start, on the stores
/// they will run on.
///
/// Each takes the other's card through the product's own path
/// (`build_own_intro_card` → `bind_intro_card_of_another`): the peer's
/// verified identity and offline pre-key land in `known_destinations`.
/// Then both ends hold one settled pair secret, as after the pair's first
/// Link replaced the card's: with it the two seek each other on the
/// addresses of their pair. The same state `min_sim` seeds for a scene's
/// `known_peers`. The secret is derived from the two addresses — a test
/// fixture, not a secret.
///
/// The own pre-keys are read from the store's sidecar, so the stores must
/// be on disk ([`tmp_db`]): an in-memory store has no sidecar, and its
/// node would start on pre-keys other than the card's.
pub fn exchange_cards(
    a: (&min_store::Store, &min_identity::PrivateIdentity),
    b: (&min_store::Store, &min_identity::PrivateIdentity),
) {
    let now_ms = min_store::now_ms();
    let a_dest = lxmf_destination(&a.1.public());
    let b_dest = lxmf_destination(&b.1.public());
    let secret = meeting_secret(&a_dest.hash, &b_dest.hash);
    take_card(b.0, &b_dest.hash, a, &a_dest, &secret, now_ms);
    take_card(a.0, &a_dest.hash, b, &b_dest, &secret, now_ms);
    hold_meeting_secret(a.0, &a_dest.hash, &b_dest.hash);
    hold_meeting_secret(b.0, &b_dest.hash, &a_dest.hash);
}

/// One end of [`exchange_cards`] without the cards: `store` (whose own
/// address is `mine`) holds the settled pair secret with `theirs`, the one
/// the other end derives too. For a scene that already seeds the peer's
/// identity itself.
pub fn hold_meeting_secret(
    store: &min_store::Store,
    mine: &[u8; min_identity::ADDRESS_LEN],
    theirs: &[u8; min_identity::ADDRESS_LEN],
) {
    store
        .rendezvous_set(theirs, &meeting_secret(mine, theirs), min_store::now_ms())
        .expect("the pair secret is stored");
}

/// `holder` (whose own address is `holder_dest`) takes the card of `owner`.
fn take_card(
    holder: &min_store::Store,
    holder_dest: &[u8; min_identity::ADDRESS_LEN],
    owner: (&min_store::Store, &min_identity::PrivateIdentity),
    owner_dest: &min_identity::Destination,
    secret: &[u8; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN],
    now_ms: i64,
) {
    let now_secs = u64::try_from(now_ms / 1000).expect("clock after 1970");
    let spk = min_node::pq_bundle_session::load_own_prekeys(owner.0, now_secs)
        .expect("own pre-keys")
        .current();
    let card = min_node::pq_bundle_session::build_own_intro_card(
        owner.1, owner_dest, &spk, "card", secret,
    );
    let bound =
        min_node::pq_bundle_session::bind_intro_card_of_another(&card, holder, now_ms, holder_dest)
            .expect("the card is taken");
    assert_eq!(bound.dest_hash, owner_dest.hash, "the card names its owner");
}

/// The pair secret of a scene's card exchange: the same whichever end
/// names the other.
fn meeting_secret(
    a: &[u8; min_identity::ADDRESS_LEN],
    b: &[u8; min_identity::ADDRESS_LEN],
) -> [u8; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN] {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    let mut secret = [MEETING_SECRET_FILL; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN];
    for (i, byte) in low.iter().chain(high.iter()).enumerate() {
        if let Some(slot) = secret.get_mut(i) {
            *slot ^= byte;
        }
    }
    secret
}

/// Keeps the meeting secret apart from [`scene_pair_seed`], which is the
/// two addresses as they are.
const MEETING_SECRET_FILL: u8 = 0xA5;

fn lxmf_destination(public: &min_identity::PublicIdentity) -> min_identity::Destination {
    min_identity::Destination::single_input(public, "lxmf", &["delivery"])
        .expect("lxmf destination")
}

pub fn tmp_db(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // Sweep yesterday's leftovers — once per process, on entry, not on exit.
    // The point was chosen because it is the only one shared by all 39 test binaries;
    // there is no such point on exit, and there cannot be (see `TMP_LEFTOVER_TTL`).
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| {
        let cutoff = std::time::SystemTime::now() - TMP_LEFTOVER_TTL;
        sweep_stale_scene_dirs(&std::env::temp_dir(), cutoff);
    });
    let dir = std::env::temp_dir().join(format!(
        "min-{}-{tag}-{}-{}-{}",
        env!("CARGO_CRATE_NAME"),
        std::process::id(),
        min_store::now_ms(),
        SEQ.fetch_add(1, Ordering::Relaxed),
    ));
    assert!(
        !dir.exists(),
        "the test directory already exists: {} — the path is not unique, \
         two scene arms would share one DB",
        dir.display()
    );
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Ceiling on the wait for one stage of a scenario (`wait_for`).
///
/// `TEST-TIMEOUT-LITERALS-84`: this number stood as a bare literal
/// `Duration::from_secs(60)` **86 times in 14 files**, and from the code one could not see
/// that it is one and the same circuit breaker, nor what its margin is. The analysis
/// below existed in exactly one copy (`group_5node_scale.rs`); now it is
/// one for all scenes — together with the number itself.
///
/// **Where 60 s comes from.** The number is historical — chosen "with a margin" back when the
/// whole test cost ~4 s, and never revisited until 2026-08. It must not be
/// read as "a stage must finish within a minute": it is a guard against
/// hanging, not a budget. The real budget is the time of the whole test, and it is
/// measured:
///
/// | mode | wall time of the test |
/// |---|---|
/// | quiet machine | 2.7 s |
/// | 1 core + 6 competitors (7× oversubscription) | 34–46 s |
/// | the same + debug `opt-level` on crypto dependencies | 6.8 s |
///
/// The range of the starved arm: three different scenes by background load, medians
/// of 3–4 repeats each (`docs/e2e-convergence.md` §8.3, §8.4). The starved
/// arm is not reproduced between scenes; the quiet one is, down to 0.06 s.
/// The profile stanza lives in the root `Cargo.toml`; the measurement of why it is
/// targeted rather than `"*"` is there too.
///
/// **Do not change blindly.** If a test has started hitting this ceiling —
/// this is a convergence regression or CPU starvation (see
/// `docs/e2e-convergence.md`), and the cause must be fixed. Raising the ceiling
/// hides both the defect and the next regression — exactly the outcome for which the
/// task `E2E-DEBUG-CPU-CLIFF` was opened. Now such a raise is also
/// shared by all scenes at once — all the more reason not to do it blindly.
pub const E2E_STAGE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long we wait for the node loops to exit after `cancel()`.
///
/// `E2E-5NODE-UNBOUNDED-JOIN`: in `group_5node_scale` the final
/// `tokio::join!(ja, jb, jc, jd, je)` stood WITHOUT a ceiling. While the loops exit,
/// there is no difference. On the day one of them stops reacting to
/// `cancel()`, the test will not fail with a diagnosis but will hang until the
/// ceiling of the whole run
/// — the most interesting defect turns into "CI hung".
/// The other scenes have long waited for exit under `timeout`; here it is the same number.
pub const E2E_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Remove the scene's directories after a SUCCESSFUL run.
///
/// Nobody deleted the DB directories, and in `/tmp` the remnants of every
/// run piled up (several dozen of ~1 MB were found on this machine). This is not
/// only garbage: `/tmp` here is tmpfs, that is, the remnants occupy RAM
/// until reboot.
///
/// Called EXPLICITLY and only on the success path. There is deliberately no automatic
/// cleanup via `Drop` here: the directory of a failed scene is evidence (it holds the DB with the
/// state on which the test broke), and erasing it for the sake of tidiness would mean
/// trading debugging for neatness.
///
/// We delete narrowly and with a check: only a directory inside `temp_dir()`, only with
/// our prefix. Everything else is silently ignored — the cleanup has no right to
/// break a green test, but it also has no right to erase someone else's files.
pub fn discard_scene_dirs(db_paths: &[PathBuf]) {
    let tmp = std::env::temp_dir();
    for db in db_paths {
        let Some(dir) = db.parent() else { continue };
        let ours = dir.starts_with(&tmp)
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("min-"));
        if ours {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// How long the remnants live before the sweep. Exactly one day, and the number is not a round
/// "just in case" one.
///
/// `TEST-TMPDIR-LEFTOVERS`: the explicit cleanup above is called by **2 scenes out of 39**
/// (`grep -rn discard_scene_dirs crates/min-node/tests`), and mechanically spreading it to the
/// remaining 37 is impossible — some read the DB AFTER the nodes stop, so the call must
/// stand after the read, not after `join`. Hence the second half: whatever the explicit
/// cleanup did not take is taken by age.
///
/// A day, because cleanup BY AGE must not collide with the rule
/// "the directory of a failed scene is evidence". The evidence is read in the same session, not
/// a day later; at a measured yield of 524 MB per day (2132 directories in `/tmp`
/// on 2026-09-01, all with today's `now_ms` label in the name), the daily cutoff keeps
/// tmpfs within ~0.5 GB out of 16 GB instead of unbounded growth.
/// It also makes a subtlety about the directory mtime irrelevant: it is not updated
/// on writes into a file inside it, but no scene lives for a day.
pub const TMP_LEFTOVER_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Sweep the remnants of past runs in `root`: everything of ours that is older than
/// `older_than`. Returns the **number of entries removed** — not "whether it succeeded":
/// zero without a counter means "not visible", not "there was nothing to remove".
///
/// The cutoff is passed as an argument, not taken from the clock inside, so that the
/// sweeper has a scene: the test moves the boundary, not the system time.
///
/// Two halves, both load-bearing. **Prefix** — what is ours at all (`min-`; it is carried
/// by the scene directories of `min-node`, the files `min-store-sec9-*.db`, and
/// `min-ffi-*`). **Age** — what is already dead. Someone who knows only the prefix would erase a
/// live scene of a neighboring binary; someone who knows only the age would erase a foreign one.
/// `systemd-private-*`.
///
/// Errors are ignored silently and one at a time: the cleanup has no right to bring down
/// a green test, and an entry that a neighboring process is deleting at that moment is
/// a normal state, not a failure.
pub fn sweep_stale_scene_dirs(root: &std::path::Path, older_than: std::time::SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(|n| n.starts_with("min-")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified >= older_than {
            continue;
        }
        let path = entry.path();
        let gone = if meta.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if gone.is_ok() {
            removed += 1;
        }
    }
    removed
}

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: in these scenes the person says
/// "yes".
///
/// An invitation that nobody pinned: the node no longer accepts it silently; it
/// opens a question row and waits for the answer (`NodeEvent::GroupInviteOffered`).
/// The scenes below are about the wire and the group state, not about consent, so
/// their collector answers "yes" on the user's behalf. Consent itself is measured
/// separately, in `group_unpinned_invite_consent.rs`, and is not duplicated here.
///
/// Sits between the node's event channel and the scene: it passes events
/// through as they are, and answers the question on the way with "yes".
///
/// A shim, not an edit of every `wait_for`: the scene keeps reading the same
/// `Receiver` and knows nothing about the question. The node, however, needs the command
/// channel — the answer travels as an ordinary `AnswerGroupInvite` command, by the same path
/// by which the UI sends it.
pub fn events_answering_invites(
    mut from_node: tokio::sync::mpsc::Receiver<min_node::NodeEvent>,
    cmd_tx: tokio::sync::mpsc::Sender<min_node::NodeCommand>,
) -> tokio::sync::mpsc::Receiver<min_node::NodeEvent> {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    tokio::spawn(async move {
        while let Some(ev) = from_node.recv().await {
            if let min_node::NodeEvent::GroupInviteOffered { sender, .. } = &ev {
                let _ = cmd_tx
                    .send(min_node::NodeCommand::AnswerGroupInvite {
                        sender: *sender,
                        accept: true,
                    })
                    .await;
            }
            if tx.send(ev).await.is_err() {
                break;
            }
        }
    });
    rx
}

/// TASK-170 §8: the seed of a scene's pair from `from` to `to`, both LXMF
/// delivery addresses. Since step 6 a send reaches a peer only under a pair;
/// a scene about something else pairs its nodes up front, as after a
/// transfer and its ack, with a seed both sides derive from the two
/// addresses. Not secret: a test fixture.
pub fn scene_pair_seed(
    from: &[u8; min_identity::ADDRESS_LEN],
    to: &[u8; min_identity::ADDRESS_LEN],
) -> zeroize::Zeroizing<[u8; min_crypto::pair_envelope::PAIR_SEED_LEN]> {
    let mut seed = zeroize::Zeroizing::new([0u8; min_crypto::pair_envelope::PAIR_SEED_LEN]);
    seed[..16].copy_from_slice(&from[..16]);
    seed[16..].copy_from_slice(&to[..16]);
    seed
}

/// A registry holding an inbound scene pair ([`scene_pair_seed`]) from each
/// of `senders` to `me`, as after their transfers.
pub fn scene_inbound_pairs(
    me: &min_identity::PrivateIdentity,
    senders: &[[u8; min_identity::ADDRESS_LEN]],
) -> min_ratchet::pair_registry::PairRegistry {
    let mut pairs = min_ratchet::pair_registry::PairRegistry::default();
    for sender in senders {
        hold_scene_pair(&mut pairs, &me.public(), sender);
    }
    pairs
}

/// Adds to `pairs` the inbound scene pair from `sender` to `me`.
pub fn hold_scene_pair(
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    me: &min_identity::PublicIdentity,
    sender: &[u8; min_identity::ADDRESS_LEN],
) {
    pairs.accept_inbound(
        min_ratchet::pair_registry::InboundPair {
            sender: *sender,
            seed: scene_pair_seed(sender, &lxmf_delivery(me)),
            established_at: 0,
            expires_at: u64::MAX,
            trust: min_ratchet::pair_registry::SenderTrust::Contact,
            last_used: 0,
        },
        0,
    );
}

/// `plaintext` from `from` as a single packet to `recipient`'s delivery
/// address, sealed under their scene pair ([`scene_pair_seed`]).
pub fn seal_under_scene_pair(
    recipient: &min_identity::PublicIdentity,
    from: &[u8; min_identity::ADDRESS_LEN],
    plaintext: &[u8],
) -> min_packet::DataPacket {
    let to = lxmf_delivery(recipient);
    let token = min_crypto::pair_envelope::seal(
        recipient,
        &scene_pair_seed(from, &to),
        min_lxmf::opportunistic_body(plaintext),
    );
    min_packet::DataPacket::new(to, token, min_packet::CONTEXT_NONE)
}

/// The LXMF delivery address of `public`.
pub fn lxmf_delivery(public: &min_identity::PublicIdentity) -> [u8; min_identity::ADDRESS_LEN] {
    min_identity::Destination::single_input(public, "lxmf", &["delivery"])
        .expect("lxmf destination")
        .hash
}

/// `me`'s registry with a confirmed pair ([`scene_pair_seed`]) to every
/// destination in `path`, established now by the wall clock.
pub fn scene_pairs(
    me: &min_identity::PrivateIdentity,
    path: &min_path::PathTable,
) -> min_ratchet::pair_registry::PairRegistry {
    let my_dest = lxmf_delivery(&me.public());
    let now_secs = u64::try_from(min_store::now_ms() / 1000).expect("clock after 1970");
    let mut pairs = min_ratchet::pair_registry::PairRegistry::default();
    for (dest, _) in path.destinations() {
        let seed = scene_pair_seed(&my_dest, dest);
        pairs.start_outbound(
            *dest,
            min_ratchet::pair_registry::OutboundPair {
                seed: seed.clone(),
                established_at: now_secs,
                expires_at: u64::MAX,
                confirmed: false,
            },
        );
        assert!(
            pairs.confirm_outbound(dest, &min_crypto::pair_envelope::pair_ack(&seed)),
            "the ack names the pair just started"
        );
    }
    pairs
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: reduce broadcast frames to
/// MESSAGES.
///
/// Group meta over `min_packet::mtu::ORIGINATOR_WIRE_MAX` goes out split
/// (`min:group_meta_frag`), so "how many frames" stopped answering
/// "how many messages": one Welcome is 10–24 frames. The function
/// decrypts the frames with the recipient's key, glues the split parts together by
/// `(source_hash, blob_id)`, and yields one original signed wire per
/// message, in order of completion.
///
/// What it does NOT hide, and this is its main property: an incomplete split is not
/// yielded at all. For a test awaiting a message, the count will be zero, not
/// "almost one" — a lost fragment must turn red, because in production it buries
/// the message entirely.
///
/// Frames not decryptable with this key (addressed to another recipient)
/// are skipped silently — a scene is entitled to send to several. The frames are sealed by
/// the scene's pair from `sender` ([`scene_pairs`]).
pub fn group_meta_messages(
    frames: &[Vec<u8>],
    recipient: &min_identity::PrivateIdentity,
    sender: &min_identity::PublicIdentity,
) -> Vec<Vec<u8>> {
    use std::collections::{BTreeMap, HashMap};

    type FragKey = (
        [u8; min_identity::ADDRESS_LEN],
        [u8; min_lxmf::GROUP_META_FRAG_ID_LEN],
    );
    let mut bufs: HashMap<FragKey, (u16, BTreeMap<u16, Vec<u8>>)> = HashMap::new();
    let mut out: Vec<Vec<u8>> = Vec::new();
    let seed = scene_pair_seed(&lxmf_delivery(sender), &lxmf_delivery(&recipient.public()));
    let id = min_crypto::pair_envelope::pair_id(&seed);

    for frame in frames {
        let Ok(dp) = min_packet::DataPacket::from_bytes(frame) else {
            continue;
        };
        let Ok(opened) = min_crypto::pair_envelope::open(recipient, &dp.encrypted_token, |held| {
            (*held == id).then(|| seed.clone())
        }) else {
            continue;
        };
        let wire =
            min_lxmf::from_opportunistic(&lxmf_delivery(&recipient.public()), &opened.plaintext);
        let Ok(parsed) = min_lxmf::parse(&wire) else {
            continue;
        };
        let Some(frag) = parsed.group_meta_frag else {
            out.push(wire);
            continue;
        };
        let key: FragKey = (parsed.source_hash, frag.blob_id);
        let slot = bufs.entry(key).or_insert((frag.total, BTreeMap::new()));
        if slot.0 != frag.total {
            continue;
        }
        slot.1.insert(frag.index, frag.chunk.clone());
        // The last part of a split of three or more is parity, not data.
        // The rule is taken from the product, not recomputed here: the copies had already
        // diverged. This assembler does NOT repair a lost part by parity —
        // deliberately, otherwise a loss in the test would stop turning red.
        let n_data = min_node::group::session::data_parts(slot.0);
        if (0..n_data).all(|i| slot.1.contains_key(&(i as u16))) {
            let (_, chunks) = bufs.remove(&key).expect("just inserted");
            out.push(
                chunks
                    .into_iter()
                    .filter(|(index, _)| (*index as usize) < n_data)
                    .flat_map(|(_, chunk)| chunk)
                    .collect(),
            );
        }
    }
    out
}
