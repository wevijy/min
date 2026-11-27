// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A4 capstone: **sending itself fetches the missing PQ keys.**
//!
//! A3b carried the bundle over the wire, but only on an explicit command. Here we check
//! the thing the mechanism was built for: Alice knows Bob ONLY core-only (all that a slim
//! contact card gives after A5), sends him an ordinary 1-1 message, and the node itself runs
//! the chain `bundle fetch → check against address (S8c) → MLS-
//! handshake → delivery`, with no announce on the air.
//!
//! **Both nodes stay silent** (`announce.rate_cap_percent = 0`) — the model of the world
//! after slimming, not a test convenience: with a thick contact card Alice would learn Bob's
//! ML-DSA key from the air, and the test would prove the wrong path.
//!
//! Peers know each other core-only in both directions — and the fetch fires in both:
//! for Alice it is triggered by SENDING, for Bob by the incoming handshake. The second half
//! is not decoration: the signature is checked via `lxmf_source_hash`, which is derived from
//! the sender's full identity, and a core-only one cannot recompute it. Without the fetch,
//! Bob would get the message unverified, and SEC-5 would strip the body — an empty bubble
//! instead of a letter.
//!
//! One scene ([`run_lazy_pull_scene`]), four arms — the first three differ ONLY in the
//! state of Bob's intent mark, i.e. of the answering side: no mark / a fresh one / one older
//! than `PREKEY_WANTED_TTL_MS`. The middle arm is a control: without it, "a stale mark does
//! not pull part B" would be indistinguishable from "the gate passes nothing at all".
//! The fourth (`SIM-AB-SPLIT-NO-CONFIG-LEVER`) keeps the same "no mark" arm, but with
//! `pq_bundle_eager_prekey = true` — a lever for the A/B measurement that bypasses the gate
//! entirely instead of shifting its freshness window.
//!
//! Honest boundary: "wire" = mock-BLE pair (mpsc + fragmentation); the radio is 2
//! physical devices. Crypto, codecs and all node wiring are real.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::node::PREKEY_WANTED_TTL_MS;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// A node that sends no announces: cap = 0% of the band ⇒ `can_send` is always false.
fn silent_config() -> Config {
    // TASK-626, class "bare address": Alice knows Bob core-only and pulls his bundle from his
    // address.
    let mut c = common::met_by_announce();
    c.announce.rate_cap_percent = 0.0;
    c
}

/// The same, but with `SIM-AB-SPLIT-NO-CONFIG-LEVER`: part B is fetched regardless of
/// `prekey_wanted_is_set` — an arm of the A/B measurement, not a production default.
fn silent_config_eager_prekey() -> Config {
    let mut c = silent_config();
    c.ratchet.pq_bundle_eager_prekey = true;
    c
}

/// Record a peer the way the recipient of a slim contact card knows it: address and
/// core keys, no PQ material whatsoever.
fn seed_core_only(store: &Store, peer_pub: &PublicIdentity, dest_hash: [u8; 24]) {
    let core = PublicIdentity::from_bytes(&peer_pub.to_bytes()).unwrap();
    assert!(!core.is_pq_bound());
    store
        .known_dest_upsert(&KnownDest {
            dest_hash,
            identity_pub: core.stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
}

/// How long to wait at Bob for a [`NodeEvent::PqPrekeyBound`] event AFTER the letter
/// has already been delivered.
///
/// The gate decision is made before delivery, at the binding of part A, so by this moment
/// the part-B request has either gone out on the air or not, and the window covers only
/// the transfer of 5003 B over mock-BLE. The value is calibrated with the "fresh mark"
/// arm on the same scene: it passes the WHOLE scene (both parts fetched,
/// handshake, delivery) in ~2 s, so the event arrives before this window opens. The
/// absence of the event in the other arms is an observation, not
/// impatience.
const PREKEY_BOUND_GRACE: Duration = Duration::from_secs(15);

/// The observed outcomes of the scene — what the arms differ by. Everything that does NOT
/// depend on the arm (delivery, `verified`, binding of part A in both directions, part B
/// at the sender) is checked inside the scene itself: a mismatch there would mean a broken
/// mechanism as a whole, not an expired freshness window.
#[derive(Debug)]
struct SceneOutcome {
    /// Alice's part B reached Bob — exactly what the gate decides.
    bob_stored_alice_prekey: bool,
    /// Event about binding the pre-key at Bob. An observation in real time: the disk alone
    /// after the nodes stop would answer "not arrived yet" just the same as
    /// "not requested".
    bob_prekey_bound_event: bool,
    /// Whether Bob's intent mark is still alive at the end of the scene (by the same
    /// freshness window as the gate).
    bob_intent_alive: bool,
}

/// Run of the A4 scene "sending itself fetches the missing keys" with the given state
/// of the intent mark AT BOB — that is, at the one who in this scene
/// only answers.
///
/// `bob_intent_age_ms`:
/// - `None` — no mark at all: Bob never wrote to Alice;
/// - `Some(age)` — Bob once wrote to her, and `age` has passed since then.
///
/// `bob_eager` — `SIM-AB-SPLIT-NO-CONFIG-LEVER`: Bob runs with
/// `pq_bundle_eager_prekey = true`, i.e. must fetch part B regardless of
/// `bob_intent_age_ms`.
async fn run_lazy_pull_scene(
    tag: &str,
    bob_intent_age_ms: Option<i64>,
    bob_eager: bool,
) -> SceneOutcome {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_pub = alice.public();
    let bob_pub = bob.public();
    let alice_lxmf = Destination::single_input(&alice_pub, "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob_pub, "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    let (_bob_dk, bob_seed_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());

    let pair = mock_ble_pair();

    // --- node-B (recipient): knows Alice core-only ---
    let b_db = tmp_db(&format!("b-{tag}"));
    let store_b = Store::open(&b_db, None).unwrap();
    seed_core_only(&store_b, &alice_pub, alice_dest_hash);
    if let Some(age_ms) = bob_intent_age_ms {
        // Bob once wrote to Alice: `note_prekey_intent` left a mark stamped with the time of
        // THAT action and has not touched it since.
        store_b
            .prekey_wanted_mark(alice_dest_hash, min_store::now_ms() - age_ms)
            .unwrap();
    }
    let cancel_b = CancellationToken::new();
    // Bob's events are drained into an unbounded queue FROM THE START and read later.
    // Reading `evb_rx` directly at the right moment looks simpler, but while the scene waits
    // for events at Alice (up to 60 s), nobody reads Bob's queue: `PqPrekeyBound` is not a
    // reliable event, `emit` sends it with `try_send` and DROPS it on buffer overflow.
    // That would ruin exactly the control arm, the one that tells "TTL fired" from
    // "gate dead".
    let (evb_tx, mut evb_raw) = mpsc::channel::<NodeEvent>(256);
    let (evb_all_tx, mut evb_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let drain_b = tokio::spawn(async move {
        while let Some(ev) = evb_raw.recv().await {
            if evb_all_tx.send(ev).is_err() {
                break;
            }
        }
    });
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: if bob_eager {
            silent_config_eager_prekey()
        } else {
            silent_config()
        },
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (sender): knows Bob core-only ONLY ---
    let a_db = tmp_db(&format!("a-{tag}"));
    let store_a = Store::open(&a_db, None).unwrap();
    seed_core_only(&store_a, &bob_pub, bob_dest_hash);
    assert!(
        store_a.known_dest_prekey(bob_dest_hash).unwrap().is_none(),
        "starting state: Bob's offline pre-key is absent"
    );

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
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // A plain 1-1 send — no commands about the bundle. The node must do everything else
    // itself.
    let body = "ключей нет, а письмо дойдёт".as_bytes().to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "a4-lazy-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: body.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // Sender: the fetch MUST happen ON ITS OWN, before the session.
    let bound = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqBundleBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => panic!(
                    "the bundle pull for {} failed: {reason}",
                    hex::encode(dest_hash)
                ),
                Some(NodeEvent::SecureSessionEstablished { dest_hash, .. }) => panic!(
                    "the session with {} came up BEFORE the identity check — gate A4 did not fire",
                    hex::encode(dest_hash)
                ),
                Some(_) => continue,
                None => panic!("node-A events closed before PqBundleBound"),
            }
        }
    })
    .await
    .expect("the send itself must pull the recipient's PQ bundle");
    assert_eq!(bound, bob_dest_hash);

    // Recipient: the message arrived — so after the fetch the handshake came up on its own.
    // `verified` here is not cosmetic but the load-bearing check of the slice. The signature
    // is checked via `lxmf_source_hash`, derived from the sender's FULL identity; a core-only
    // one cannot recompute it, so without the fetch on Bob's side the message would arrive
    // unverified and SEC-5 would strip the body — exactly what was observed before the
    // answering-side gate (an empty bubble).
    //
    // Part B at Bob is caught RIGHT HERE: it may bind even before the letter, and the loop
    // below would otherwise swallow its event, and the "fresh mark" arm would read as
    // "not requested".
    let mut bob_prekey_bound_event = false;
    let received = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PqPrekeyBound { dest_hash }) => {
                    bob_prekey_bound_event |= dest_hash == alice_dest_hash;
                }
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) => break (source_hash, content, verified),
                Some(_) => continue,
                None => panic!("node-B events closed before LxmfReceived"),
            }
        }
    })
    .await
    .expect("Bob must receive the message after the automatic pull");
    assert_eq!(received.0, alice_dest_hash, "the sender is Alice");
    assert_eq!(received.1, body);
    assert!(
        received.2,
        "Alice's signature verified — so Bob pulled her bundle BEFORE \
         accepting the message (otherwise SEC-5 would cut the body)"
    );

    // The letter arrived ⇒ Bob's part-B gate has already run (it sits on the part-A binding,
    // so strictly earlier). Only the transfer itself remains to be awaited.
    if !bob_prekey_bound_event {
        bob_prekey_bound_event = tokio::time::timeout(PREKEY_BOUND_GRACE, async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::PqPrekeyBound { dest_hash })
                        if dest_hash == alice_dest_hash =>
                    {
                        break true
                    }
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await
        .unwrap_or(false);
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;
    drain_b.abort();

    // Second gate of the slice: the offline PQ path is supplied. Before A4 the static ML-KEM
    // pre-key arrived ONLY in a thick card; now the bundle carries it, and
    // `P3-C` (envelope to the propagation node) survives the slim announce.
    // PREKEY-ROTATION S2: the key Alice must hold is Bob's CURRENT slot as his
    // node persisted it — not a key derived from his identity seed.
    let bob_spk = min_ratchet::prekey_rotation::OfflinePrekeyStore::from_bytes(
        &Store::open(&b_db, None)
            .unwrap()
            .own_prekeys_load()
            .unwrap()
            .expect("Bob's node persisted its prekey slots"),
    )
    .unwrap()
    .current();
    assert_ne!(
        bob_spk.mlkem_ek, bob_seed_ek,
        "part B no longer carries the seed-derived key"
    );
    let reopened_a = Store::open(&a_db, None).unwrap();
    let row = reopened_a.known_dest_get(bob_dest_hash).unwrap().unwrap();
    assert!(row.is_pq_bound(), "Bob's identity verified and stored");
    assert_eq!(
        row.prekey,
        Some(min_store::known_dest::PeerPrekey {
            x25519_pub: bob_spk.x25519_pub,
            mlkem_ek: bob_spk.mlkem_ek.to_vec(),
            valid_until: bob_spk.valid_until,
        }),
        "Bob's offline pre-key is stored — input for the PQ envelope (P3-C)"
    );

    // Symmetry: the fetch worked on the answering side too, and nobody asked for it — the
    // trigger was the incoming handshake. The check survives a restart, so a second contact
    // will not cost a bundle.
    let reopened_b = Store::open(&b_db, None).unwrap();
    let row_b = reopened_b.known_dest_get(alice_dest_hash).unwrap().unwrap();
    assert!(
        row_b.is_pq_bound(),
        "Bob verified Alice's identity from her bundle, not from the card"
    );

    // Reverse direction: Alice is the sender, her intent is fresh, and she has part B
    // (`row.prekey == bob_spk` above). This too is a property of the scene, not of an arm:
    // if it broke, the difference between the arms would become meaningless.
    assert!(
        reopened_a
            .prekey_wanted_is_set(bob_dest_hash, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
            .unwrap(),
        "the send is a deliberate action: the intent toward the recipient must be recorded"
    );

    SceneOutcome {
        bob_stored_alice_prekey: row_b.prekey.is_some(),
        bob_prekey_bound_event,
        bob_intent_alive: reopened_b
            .prekey_wanted_is_set(alice_dest_hash, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
            .unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_send_to_core_only_peer_pulls_bundle_then_delivers() {
    // `BUNDLE-B-LAZY-PULL`: here the symmetry of the fetch ENDS — this is the slice's gate,
    // not a side effect. Bob needed the bundle exactly to check Alice's signature
    // (`lxmf_source_hash` is derived from the full identity); he did not plan to write to her,
    // and her offline pre-key would never be read
    // — the only consumer of `known_dest_prekey` is
    // `offline_target`, i.e. sealing the envelope by the SENDER.
    //
    // Before the slice, Bob paid 5003 B of part B for each such acquaintance. Here this is
    // zero, and the zero is observable: `is_pq_bound()` inside the scene stays true, i.e.
    // part A arrived, not "the fetch did not work at all".
    let out = run_lazy_pull_scene("no-intent", None, false).await;
    assert!(
        !out.bob_stored_alice_prekey,
        "the responder pulled the sender's offline pre-key — 5003 B for bytes \
         it will not read: the `prekey_wanted` gate did not fire"
    );
    assert!(!out.bob_prekey_bound_event);
    assert!(
        !out.bob_intent_alive,
        "Bob was only replying to an incoming message — he had no intent to write"
    );
}

/// **Control arm** for the freshness window: the same scene, with the mark just set.
/// Without it, "a stale mark does not pull part B" is indistinguishable from
/// "the gate is broken as a whole" — exactly how a "safe" fallback was once zeroed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_with_a_fresh_intent_pulls_part_b() {
    let out = run_lazy_pull_scene("fresh-intent", Some(0), false).await;
    assert!(
        out.bob_prekey_bound_event,
        "a fresh intent must skip part B — otherwise the measurement is of the broken \
         gate, not of the freshness window"
    );
    assert!(out.bob_stored_alice_prekey, "part B arrived and is stored");
    assert!(out.bob_intent_alive);
}

/// `PREKEY-WANTED-NEVER-EXPIRES`: Bob once wrote to Alice — and more than the freshness
/// window has passed since then. Answering her now, he fetches part A (the signature is
/// needed) and does NOT fetch part B: an intent a year old has stopped being an intent.
///
/// Before the TTL this mark stood forever, and 5003 B went out on EVERY new binding of the
/// bundle — and binding repeats on every identity change or re-verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_intent_older_than_the_ttl_no_longer_pulls_part_b() {
    let out = run_lazy_pull_scene("stale-intent", Some(PREKEY_WANTED_TTL_MS + 1), false).await;
    assert!(
        !out.bob_prekey_bound_event,
        "the expired intent still pulls part B — the freshness window was not applied"
    );
    assert!(!out.bob_stored_alice_prekey);
    assert!(
        !out.bob_intent_alive,
        "a mark older than the TTL must stop counting as an intent"
    );
}

/// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: the same "no-intent" arm (Bob never wrote to Alice),
/// but Bob runs with `pq_bundle_eager_prekey = true` — the lever must override
/// `prekey_wanted_is_set` entirely, not merely shift the freshness window. Without the lever,
/// this arm would coincide with
/// `secure_send_to_core_only_peer_pulls_bundle_then_delivers` (part B NOT fetched); the
/// difference between the two runs is the measurement of the lever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_with_eager_prekey_config_pulls_part_b_without_any_intent() {
    let out = run_lazy_pull_scene("eager-no-intent", None, true).await;
    assert!(
        out.bob_prekey_bound_event,
        "pq_bundle_eager_prekey must pull part B even without an intent mark"
    );
    assert!(out.bob_stored_alice_prekey, "part B arrived and is stored");
    assert!(
        !out.bob_intent_alive,
        "the lever must not create the intent mark itself — it bypasses the gate, it does not forge it"
    );
}
