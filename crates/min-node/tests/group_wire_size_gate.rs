#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-NO-SIZE-GATE`: group traffic **at a real length**.
//!
//! All other group tests send "hello mesh" — a short text that
//! fits into one packet's budget, so the size class was never
//! checked. Here the lengths are taken from a measurement, not assigned:
//!
//! | what                       | size                            |
//! |---------------------------|---------------------------------|
//! | app-msg wire              | `plaintext + ≈412` B            |
//! | `ORIGINATOR_WIRE_MAX`     | 475 B ⇒ text ceiling 63 B       |
//! | Welcome (2 members)       | 847 B, +≈230 B per member       |
//! | Commit (2 members)        | 743 B, +≈85 B per member        |
//!
//! `GROUP-WIRE-SIZE-GATE-STALE-432`: the header called "wire 432 B" for
//! "hello mesh" and contradicted its own `plaintext + 412` line
//! (10 characters give 422). Measured: **422**. None of the numbers checked
//! anything — a comment freezing a value is the very mechanism
//! by which `BLE-AUTH-HASH-PQ-MISMATCH` lived.
//!
//! It also turned out that "+412" is an approximation, not an identity: the outer
//! AES-CBC pads up to a 16-byte block, so the overhead floats within the
//! block. Hence what is pinned is not the difference but two observable facts —
//! [`short_group_text_is_422_bytes_on_the_wire`]: the exact size of "hello mesh"
//! and the **measured** ceiling of text that fits into one packet's budget.
//!
//! Two different outcomes that looked the same before the fix ("sent"):
//!
//! 1. **Over the MTU budget.** ⚠️ This arm's requirement is FLIPPED
//!    `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` (2026-09-02). Previously the packet
//!    went out whole and we only needed a **visible warn**: our transports
//!    cope (TCP: an HDLC frame of any length; BLE: its own fragmentation), and
//!    things were lost only on the RNS interface with a hard MTU of 500. Now such a packet
//!    does not go out whole at all — it is **cut** into `min:group_meta_frag`, and the
//!    requirement has changed: no oversized frame on the air, the warn
//!    `GROUP-WIRE-NO-SIZE-GATE` does not fire, and the log holds the segmentation. The former
//!    warn stays in place as a guard for the path along which the segmentation did NOT go.
//! 2. **Over the cap of the `min:mls_app_msg` field.** `encode_payload` silently cuts the
//!    field and returns a valid empty meta-LXMF; the recipient ignores it, and before the
//!    fix the sender got `Delivered`. Requirement: **`Failed`**.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::group::session::GroupRegistry;
use min_node::roles::Role;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Shared buffer into which the test's tracing-subscriber writes.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = LogSink;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn fast_announce_config() -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// A real long group message — one paragraph, the kind a person actually writes.
/// 300 B ⇒ wire ≈ 712 B at a budget of 475.
fn real_length_text() -> Vec<u8> {
    let s = "Ребята, встречаемся завтра в 19:00 у входа в парк со стороны \
             набережной. Возьмите фонари и пауэрбанки: связи там нет, будем \
             держаться на mesh. Если кто-то опаздывает, напишите в группу, \
             ждать будем не больше двадцати минут, потом идём к точке сбора."
        .as_bytes()
        .to_vec();
    assert!(
        s.len() > 250,
        "the scene text must have a real length, not 'hello mesh': {} B",
        s.len()
    );
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_message_at_real_length_is_segmented_and_over_cap_fails() {
    let logs = LogSink::default();
    let _ = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the segmentation reports
        // at `debug`, and the positive discriminator of step 3 is exactly that.
        // The absence of the former warn would by itself prove only
        // that nothing was sent.
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .try_init();

    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (Bob) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became
    // a question, and the scene needs someone to answer it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- node-A (Alice) ---
    let client = connect_persistent(&addr, None)
        .await
        .expect("alice connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became
    // a question, and the scene needs someone to answer it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Mutual discovery.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("alice events closed before bob-announce"),
            }
        }
    })
    .await
    .expect("alice → bob path");
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == alice_dest_hash => break,
                Some(_) => continue,
                None => panic!("bob events closed before alice-announce"),
            }
        }
    })
    .await
    .expect("bob learns alice");

    // 2. Group of Alice + Bob.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "size gate".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();
    let group_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("alice events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("alice GroupCreated");
    let bob_group_id = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("bob events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("bob GroupCreated");
    assert_eq!(group_id, bob_group_id, "byte-equal group_id");

    // 3. A message of real length: it arrives (TCP copes with the excess)…
    let plaintext = real_length_text();
    cmd_tx
        .send(NodeCommand::SendGroupMessage {
            send_id: "size-1".to_string(),
            group_id: group_id.clone(),
            plaintext: plaintext.clone(),
        })
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupMessageReceived { plaintext, .. }) => break plaintext,
                Some(_) => continue,
                None => panic!("bob events closed before GroupMessageReceived"),
            }
        }
    })
    .await
    .expect("bob GroupMessageReceived");
    assert_eq!(got, plaintext, "bob: byte-equal plaintext");

    // …and it now travels as SEGMENTS, not as one oversized frame.
    //
    // Three readings are read together, and none replaces the others:
    // * byte-for-byte delivery above — the positive control: the path was executed;
    // * the segmentation line — the same path executed exactly the segmentation;
    // * the silence of the warn about an opportunistic packet over the size budget —
    //   the packet did not go out whole.
    // The silence of the warn alone would be true for an unsent message too,
    // so it is third here, not the only one.
    let text = logs.text();
    assert!(
        text.contains("group meta sliced"),
        "the message of {} B was required to go out split; log:\n{}",
        plaintext.len(),
        text
    );
    assert!(
        !text.contains("opportunistic packet over the size budget"),
        "the oversize opportunistic packet still goes out whole; log:\n{}",
        text
    );
    assert!(
        !text.contains("will NOT assemble"),
        "some fragments did not go out — the message would arrive only by chance; log:\n{}",
        text
    );

    // 4. A message over the field cap: an honest Failed instead of Delivered.
    //    ct = plaintext + 146 B ⇒ 70 000 guaranteed above MAX_GROUP_MSG_BYTES.
    let huge = vec![b'x'; 70_000];
    cmd_tx
        .send(NodeCommand::SendGroupMessage {
            send_id: "size-2".to_string(),
            group_id: group_id.clone(),
            plaintext: huge,
        })
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt { send_id, status }) if send_id == "size-2" => {
                    break status
                }
                Some(_) => continue,
                None => panic!("alice events closed before SendReceipt"),
            }
        }
    })
    .await
    .expect("alice SendReceipt size-2");
    match status {
        min_node::SendStatus::Failed { reason } => {
            assert_eq!(
                reason,
                min_node::SendFailReason::TooLarge,
                "reason must name the cause"
            );
        }
        other => panic!(
            "a min:mls_app_msg beyond the cap is cut silently, \
             and the sender got {other:?} instead of Failed"
        ),
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}

/// `GROUP-WIRE-SIZE-GATE-STALE-432`: the exact size of a short group
/// message on the wire and the measured ceiling of text.
///
/// "Wire" here is exactly what the production gate measures (`ensure_relayable` in
/// `send_opportunistic`): signed LXMF → `min_crypto::pair_envelope::seal` →
/// `DataPacket::to_bytes()`. Measuring the LXMF bytes would be a different quantity —
/// 100 B less, and the comparison with the budget would become falsely reassuring.
#[test]
fn short_group_text_size_on_the_wire() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&alice, &[bob.public().hash()], &mut store, 1_000)
        .expect("create_group");
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    assert!(
        bob.public().is_pq_bound(),
        "the scene assumes an addressable peer — otherwise production would hold the send"
    );

    let wire_len = |text: &[u8], reg: &mut GroupRegistry| -> usize {
        let ct = reg
            .session_mut(&gid)
            .expect("session")
            .encrypt(&min_node::group::app::frame_live(1_700_000_000_000, text))
            .expect("encrypt");
        let signed = min_lxmf::build_mls_app_msg(&alice, dest.hash, 1_700_000_000.0, &gid, &ct);
        // TASK-170 §4: the v3 envelope under a pair is the carrier; TASK-348:
        // it carries the LXMF without the destination its packet names.
        let envelope = min_crypto::pair_envelope::seal(
            &bob.public(),
            &[0x5E; 32],
            min_lxmf::opportunistic_body(&signed),
        );
        min_packet::DataPacket::new(dest.hash, envelope, min_packet::CONTEXT_NONE)
            .to_bytes()
            .len()
    };

    assert_eq!(
        wire_len(b"hello mesh", &mut reg),
        415,
        "'hello mesh' on the wire — 415 B: 422 B before TASK-170, plus 9 B \
         of the live message header (`GROUP_APP_VER` ‖ `msg_ts_ms`), plus 8 B \
         of the pair hint in the v3 envelope, minus the 24 B destination of TASK-348"
    );

    // The ceiling is found by search, not by division: the outer cipher pads up to a
    // 16-byte block, so "budget minus overhead" would give a number that matches
    // no real length.
    let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut largest_fitting = 0usize;
    for n in 0..=200usize {
        if wire_len(&vec![b'x'; n], &mut reg) <= budget {
            largest_fitting = n;
        } else {
            break;
        }
    }
    assert_eq!(
        largest_fitting, 93,
        "the text ceiling in one packet has shifted (budget {budget} B; 69 B before \
         TASK-636; 46 B with the \
         destination inside, before TASK-348; 54 B before the v3 envelope, 63 B before \
         the live message header of TASK-170)"
    );
}

/// Measurement of a 6-member group (owner + 5). The former prose note here —
/// 1803 / 1143 B (2026-08-06), before the owner binding; now the number is pinned, not
/// retold.
///
/// C2 (`GROUP-ROLE-CERTS-V2`) put into GroupContext
/// `RequiredCapabilities` and an empty registry, and a third type in the leaf capabilities.
/// type. Measured 2026-09-21: **1915 / 1155 B**, exactly what the design table gives
/// for v2 at n = 6 (1915 and 1155). Gain over base: +28 B Welcome
/// (16 B constant plus 2 B per leaf) and +4 B Commit; the same gain at n = 3
/// is measured by the pin `OWNER_BURST_WIRE_B` in `welcome_owner_binding.rs` (+26 B on the
/// wire).
///
/// C4 removed `0xFF4E` from the leaf capabilities. Measured 2026-09-25: **1903 / 1151
/// B** — minus 2 B per leaf: 6 leaves in Welcome, 2 in Commit.
///
/// openmls 0.9 no longer lists the X-Wing ciphersuite in a leaf's default
/// capabilities (it sits behind the draft PQ feature), 2 B per leaf again:
/// 1891 / 1147 B. Restoring the 0.8 list in `leaf_capabilities` brings back
/// 1903 / 1151.
///
/// TASK-645, openmls 0.10: capabilities have no defaults, and
/// `leaf_capabilities` names our one ciphersuite instead of 0.9's default
/// list, so every leaf is shorter: 1867 / 1139 B.
const WELCOME_6_B: usize = 1867;
const COMMIT_6_B: usize = 1139;

/// A tool, not an arithmetic check: it pins the MEASURED headroom of Welcome and
/// Commit up to the field caps. While headroom exists, `GROUP-WIRE-NO-SIZE-GATE` for
/// meta traffic is a risk for large groups, not for today; when growth
/// eats the headroom, this test fails here rather than silently on the air.
#[test]
fn welcome_and_commit_headroom_is_measured() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();

    let members: Vec<PrivateIdentity> = (0..5).map(|_| PrivateIdentity::generate()).collect();
    let gid = alice_reg
        .create_group(
            &alice,
            &[members[0].public().hash()],
            &mut alice_store,
            1_000,
        )
        .expect("create_group");

    let mut welcome_len = 0usize;
    let mut commit_len = 0usize;
    for (i, m) in members.iter().enumerate() {
        let src = m.public().hash();
        if i > 0 {
            alice_reg
                .register_pending_invite(&alice, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let kp = reg
            .handle_kp_request(m, alice.public().hash(), 1_000)
            .expect("kp_req");
        let out = alice_reg
            .handle_kp_response(src, &kp, &mut alice_store)
            .expect("kp_resp")
            .expect("Some");
        welcome_len = out.welcome_bytes.len();
        commit_len = out.commit_bytes.len();
        reg.handle_welcome(m, &out.welcome_bytes, None, &mut store)
            .expect("join");
    }

    // 6-member group (owner + 5).
    println!("6-member group: Welcome {welcome_len} B, Commit {commit_len} B");
    assert_eq!(
        (welcome_len, commit_len),
        (WELCOME_6_B, COMMIT_6_B),
        "the measured sizes moved off the pin"
    );
    assert!(
        (welcome_len as u64) < min_lxmf::MAX_WELCOME_BYTES,
        "the Welcome of a 6-member group {welcome_len} B reached the cap {} — the field will \
         start being cut silently",
        min_lxmf::MAX_WELCOME_BYTES
    );
    assert!(
        (commit_len as u64) < min_lxmf::MAX_COMMIT_BYTES,
        "the Commit of a 6-member group {commit_len} B reached the cap {}",
        min_lxmf::MAX_COMMIT_BYTES
    );
    // Both are already over the MTU budget of one packet — that is why a warn is needed, not
    // silence: on the RNS interface with MTU 500 such a group would not assemble.
    assert!(
        welcome_len > min_packet::mtu::ENCRYPTED_MDU,
        "the Welcome {welcome_len} B suddenly fit into ENCRYPTED_MDU {} — recompute \
         the task's premise",
        min_packet::mtu::ENCRYPTED_MDU
    );
}

/// R6 (`GROUP-ROLE-CERTS-V2`): a role lives in the GroupContext
/// registry, so a full registry rides every registry commit and every
/// Welcome. Measured at the registry cap `MAX_ROLE_REGISTRY_ENTRIES` = 16
/// (two co-owners, fourteen admins) in a group of the root plus 17 members:
/// the largest registry commit the node builds, and the Welcome of the next
/// member against the same group with an empty registry.
///
/// Measured 2026-09-25: the full registry adds 1553 B to the Welcome
/// (6309 against 4756), the figure §7.2 derived for it on bare openmls.
/// openmls 0.9 dropped X-Wing from the default leaf capabilities, 2 B per
/// leaf: 3605 / 6271 / 4718, the registry still 1553 B of the Welcome.
/// openmls 0.10 (TASK-645): a leaf lists our one ciphersuite, not 0.9's
/// default list: 3601 / 6195 / 4642, the registry still 1553 B.
/// Pinned, not bounded: a moved number is a changed registry encoding, and
/// what it costs is read here before the pin is bumped.
#[test]
fn a_full_role_registry_rides_under_the_single_packet_caps() {
    let full = registry_scene(16);
    let empty = registry_scene(0);
    println!(
        "k=16: largest registry commit {} B, next Welcome {} B; k=0: next Welcome {} B",
        full.largest_registry_commit, full.next_welcome, empty.next_welcome
    );
    assert_eq!(
        (
            full.largest_registry_commit,
            full.next_welcome,
            empty.next_welcome
        ),
        (3601, 6195, 4642),
        "the measured sizes moved off the pin"
    );
    assert!(
        (full.largest_registry_commit as u64) < min_lxmf::MAX_COMMIT_BYTES,
        "a full registry commit reached the single-packet cap {}",
        min_lxmf::MAX_COMMIT_BYTES
    );
    assert!(
        (full.next_welcome as u64) < min_lxmf::MAX_WELCOME_BYTES,
        "a Welcome carrying a full registry reached the single-packet cap {}",
        min_lxmf::MAX_WELCOME_BYTES
    );
}

struct RegistrySizes {
    largest_registry_commit: usize,
    next_welcome: usize,
}

/// The root adds 17 members, appoints `appointed` of them (the first two
/// co-owners, the rest admins), then adds one more member.
fn registry_scene(appointed: usize) -> RegistrySizes {
    let alice = PrivateIdentity::generate();
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let members: Vec<PrivateIdentity> = (0..18).map(|_| PrivateIdentity::generate()).collect();
    let gid = reg
        .create_group(&alice, &[members[0].public().hash()], &mut store, 1_000)
        .expect("create_group");
    let add = |reg: &mut GroupRegistry, store: &mut min_store::Store, i: usize| {
        let dest = members[i].public().hash();
        if i > 0 {
            reg.register_pending_invite(&alice, &gid, dest, 2_000)
                .expect("pending invite");
        }
        let kp = GroupRegistry::new()
            .handle_kp_request(&members[i], alice.public().hash(), 1_000)
            .expect("kp_req");
        reg.handle_kp_response(dest, &kp, store)
            .expect("kp_resp")
            .expect("pending invite matched")
    };
    for i in 0..17 {
        add(&mut reg, &mut store, i);
    }
    let mut largest_registry_commit = 0;
    for (i, m) in members.iter().take(appointed).enumerate() {
        let role = if i < 2 { Role::Owner } else { Role::Admin };
        let out = reg
            .change_role(&gid, m.public().hash(), role, &mut store)
            .expect("the root may appoint")
            .expect("the role changed");
        largest_registry_commit = largest_registry_commit.max(out.commit_bytes.len());
    }
    let next_welcome = add(&mut reg, &mut store, 17).welcome_bytes.len();
    RegistrySizes {
        largest_registry_commit,
        next_welcome,
    }
}
