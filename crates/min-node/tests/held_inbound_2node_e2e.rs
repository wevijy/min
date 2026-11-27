// SPDX-License-Identifier: Apache-2.0
//! `A5-OPPORTUNISTIC-HOLD-LIMITS`: **a held inbound message waits for the sender's
//! announce.**
//!
//! Intake holds a message when the sender cannot be verified — and with
//! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG` it holds even one from someone it does not know
//! AT ALL. But there is nothing to fetch a stranger's bundle from at that moment:
//! `pq_readiness` returns `Unknown` while there is neither an address nor a core key. An attempt
//! to fetch was exactly one — at the intake site — and for this case it is
//! certainly empty. An announce that arrived later started nothing, and the held message
//! lay until the process ended: a queue without an engine.
//!
//! One scene, two arms; they differ ONLY in when the
//! sender's node comes up:
//!
//! | arm | when Alice is on the air | what it proves |
//! |---|---|---|
//! | `sender_arrives_later` | AFTER the letter | the gap: letter held by a stranger |
//! | `sender_already_known` | BEFORE the letter | **control**: the scene can deliver at all |
//!
//! The second arm's outcome is not "the stand does not work".
//!
//! The control arm is mandatory: without it silence in the first arm would read the same
//! as both "there is no engine" and "the scene does not fit together".
//!
//! The letter onto the air is put there by the test ITSELF — as a third TCP client, without
//! a node. This way the order "letter before announce" is set, not begged from the
//! scheduler: Alice's node does not yet exist at that moment.
//!
//! Honest boundary: the wire is loopback-TCP; radio and BLE are two physical
//! devices. Crypto, codecs, bundle fetching and the whole node wiring are real.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// We send the announce often: the scene measures not the announce period, but whether
/// anything at all happens after it arrives.
fn fast_announce() -> Config {
    // TASK-626, class "announce": the subject is a held letter released by its sender's announce.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// How long we wait for delivery after the sender's announce is already on the air.
///
/// Within the window: intake of the announce, the engine tick (500 ms), the Link, the
/// bundle request and a ~7 KB Resource over loopback. The control arm goes through this same
/// chain and fits, so a timeout in the other arm is an observation, not impatience.
const DELIVERY_WINDOW: Duration = Duration::from_secs(45);

/// Alice's node: a client to Bob. It sends no letter of its own — its job is only
/// to hand out the bundle on request and to show the announce.
async fn spawn_alice(
    bob_addr: &str,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: min_identity::Destination,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), std::convert::Infallible>> {
    let client = connect_persistent(bob_addr, None)
        .await
        .expect("alice connect");
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config: fast_announce(),
        events_tx: None,
        shutdown: Some(cancel),
        commands: None,
    };
    let ta = MultiTransport::new(vec![Iface::Client(client)]);
    tokio::spawn(async move { node_loop(ta, ctx).await })
}

#[derive(Debug)]
struct SceneOutcome {
    /// Body of the letter that reached Bob's UI.
    delivered: Option<Vec<u8>>,
    /// Sender signature verified. Without this, "it arrived" would mean an empty
    /// bubble: SEC-5 strips the body from an unverified one.
    verified: bool,
}

/// `alice_first = true` — Alice's node is brought up BEFORE the letter (control);
/// `false` — the letter comes from someone Bob knows nothing about.
async fn run_hold_scene(tag: &str, alice_first: bool) -> SceneOutcome {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    // We build the letter IN ADVANCE, while Alice's key is still with the test: after this
    // it goes into her node, and there would be nothing to sign anything on her behalf with.
    let body = b"written before you knew me".to_vec();
    let raw = min_lxmf::build_with_fields(&alice, bob_dest, 1_700_000_000.0, &body, None, None);
    // TASK-170 §8: a single packet opens only under a pair. Bob holds one
    // from Alice, as after her transfer; knowing her card is a separate
    // question, and it is the one this scene asks.
    let letter = common::seal_under_scene_pair(&bob.public(), &alice_dest, &raw).to_bytes();
    let store_b = Store::open(tmp_db(&format!("b-{tag}")), None).unwrap();
    store_b
        .pair_secrets_save(&common::scene_inbound_pairs(&bob, &[alice_dest]).to_bytes())
        .expect("bob's pair sidecar");

    // --- Bob: a server, knows nothing about Alice ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let cancel_a = CancellationToken::new();
    let alice_db = tmp_db(&format!("a-{tag}"));

    // The third client is the test itself. It puts the letter on the air, so the order
    // "letter before announce" does not depend on the scheduler.
    let injector = connect_persistent(&bob_addr, None)
        .await
        .expect("injector connect");
    let injector = MultiTransport::new(vec![Iface::Client(injector)]);

    let ja = if alice_first {
        let j = spawn_alice(&bob_addr, alice_db, alice, alice_lxmf, cancel_a.clone()).await;
        // We wait until Alice's announce surely reaches Bob: the arm is precisely a control
        // in which the sender is KNOWN at the time of the letter.
        tokio::time::sleep(Duration::from_secs(3)).await;
        injector.broadcast(letter).await;
        j
    } else {
        // Bob receives the letter from someone he knows nothing about.
        tokio::time::sleep(Duration::from_secs(1)).await;
        injector.broadcast(letter).await;
        // A pause long enough for intake to hold the letter and (not) find
        // a reason to fetch the bundle. Only after this does the sender appear.
        tokio::time::sleep(Duration::from_secs(3)).await;
        spawn_alice(&bob_addr, alice_db, alice, alice_lxmf, cancel_a.clone()).await
    };

    let got = tokio::time::timeout(DELIVERY_WINDOW, async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) if source_hash == alice_dest => break (content, verified),
                Some(_) => continue,
                None => panic!("Bob's events closed before delivery"),
            }
        }
    })
    .await;

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), jb).await;

    match got {
        Ok((content, verified)) => SceneOutcome {
            delivered: Some(content),
            verified,
        },
        Err(_) => SceneOutcome {
            delivered: None,
            verified: false,
        },
    }
}

/// The very gap: the letter arrived before the author's announce. Before the engine
/// of the held letter it lay in RAM until the end of the process — the announce
/// arriving a second later started NOTHING.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_letter_held_from_a_stranger_is_delivered_once_his_card_arrives() {
    let out = run_hold_scene("later", false).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"written before you knew me"[..]),
        "the sender's card arrived, but the held letter was never decoded — \
         the held queue has no engine"
    );
    assert!(
        out.verified,
        "the body arrived unverified — so this is an empty bubble after SEC-5, \
         not a letter decoded after binding"
    );
}

/// **Control arm.** The same wire, the same letter, the same intake — but
/// the sender is known even before the letter, and the fetch starts right at intake.
/// Without it the silence of the first arm could not be told apart from "the scene does not
/// fit together at all".
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_same_letter_from_an_already_known_sender_arrives_without_the_driver() {
    let out = run_hold_scene("known", true).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"written before you knew me"[..]),
        "control failed: the scene does not deliver even a known sender — \
         the second arm measures nothing"
    );
    assert!(out.verified);
}
