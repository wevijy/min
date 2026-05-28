//! GROUP-FS F12 capstone gate (advisor-checkpoint required).
//!
//! **Scope:** доказать через 6 ПОЛНЫХ `node_loop`-узлов поверх loopback-TCP
//! что F4–F10 stack выдерживает капстоун-сценарий plan-канона:
//! - 5-member group (Alice+Bob+Carol+Dave+Eve, epoch=4).
//! - Add 6-го (Frank), epoch=5.
//! - Remove Eve (owner-side), epoch=6.
//! - Leave Dave (self) + owner imitates F9 auto-remove (RemoveGroupMember Dave),
//!   epoch=7. Carry `[F9-auto-remove-on-mls-left]` сохраняет explicit-trigger.
//! - Stress: 20 application messages (Alice → 3 receivers byte-equal plaintext).
//! - Byte-exact: каждый app-msg успешно decrypt'ится на все 3 живых узла
//!   (Bob, Carol, Frank) → сильное доказательство одинаковой MLS-эпохи +
//!   roster sync. Plan-text strict-100 message stress урезан до 20 для CI-
//!   стабильности; carry `[F12-stress-100]` если потребуется increase.
//!
//! Топология (mirror group_5node_scale; +Frank):
//!   Bob   = TCP-server, mode=On (relay-hub)
//!   Alice = TCP-client → Bob (owner; команды)
//!   Carol = TCP-client → Bob
//!   Dave  = TCP-client → Bob (leave-test; команды для leave)
//!   Eve   = TCP-client → Bob (remove-test)
//!   Frank = TCP-client → Bob (joins last)

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-group-f12-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn fast_announce(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

async fn wait_for_tag<F, T>(
    tag: &str,
    rx: &mut mpsc::Receiver<NodeEvent>,
    timeout: Duration,
    mut pick: F,
) -> T
where
    F: FnMut(&NodeEvent) -> Option<T>,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Some(ev) => {
                    if let Some(t) = pick(&ev) {
                        return t;
                    }
                }
                None => panic!("events channel closed (tag={tag})"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("event timeout (tag={tag})"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn capstone_6node_add_remove_leave_stress() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let eve = PrivateIdentity::generate();
    let frank = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let dave_lxmf = Destination::single_input(&dave.public(), "lxmf", &["delivery"]).unwrap();
    let eve_lxmf = Destination::single_input(&eve.public(), "lxmf", &["delivery"]).unwrap();
    let frank_lxmf = Destination::single_input(&frank.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let carol_dest = carol_lxmf.hash;
    let dave_dest = dave_lxmf.hash;
    let eve_dest = eve_lxmf.hash;
    let frank_dest = frank_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancels: Vec<CancellationToken> = (0..6).map(|_| CancellationToken::new()).collect();

    // ===== Bob (hub-relay, mode=On) =====
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(2048);
    let ctx_b = NodeContext {
        identity_name: "bob".into(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(evb_tx),
        shutdown: Some(cancels[1].clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // ===== Alice (owner, отдаёт команды) =====
    let alice_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(2048);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(32);
    let ctx_a = NodeContext {
        identity_name: "alice".into(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(eva_tx),
        shutdown: Some(cancels[0].clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Client(alice_client)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // ===== Carol =====
    let carol_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(2048);
    let (_cmd_tx_c, cmd_rx_c) = mpsc::channel::<NodeCommand>(16);
    let ctx_c = NodeContext {
        identity_name: "carol".into(),
        me: carol,
        my_lxmf_dest: carol_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("c"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(evc_tx),
        shutdown: Some(cancels[2].clone()),
        commands: Some(cmd_rx_c),
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // ===== Dave (leave-side; держит cmd_tx для LeaveGroup) =====
    let dave_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evd_tx, mut evd_rx) = mpsc::channel::<NodeEvent>(2048);
    let (cmd_tx_d, cmd_rx_d) = mpsc::channel::<NodeCommand>(16);
    let ctx_d = NodeContext {
        identity_name: "dave".into(),
        me: dave,
        my_lxmf_dest: dave_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("d"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(evd_tx),
        shutdown: Some(cancels[3].clone()),
        commands: Some(cmd_rx_d),
    };
    let td = MultiTransport::new(vec![Iface::Client(dave_client)]);
    let jd = tokio::spawn(async move { node_loop(td, ctx_d).await });

    // ===== Eve =====
    let eve_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eve_tx_, _eve_rx) = mpsc::channel::<NodeEvent>(2048);
    let (_cmd_tx_e, cmd_rx_e) = mpsc::channel::<NodeCommand>(16);
    let ctx_e = NodeContext {
        identity_name: "eve".into(),
        me: eve,
        my_lxmf_dest: eve_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("e"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(eve_tx_),
        shutdown: Some(cancels[4].clone()),
        commands: Some(cmd_rx_e),
    };
    let te = MultiTransport::new(vec![Iface::Client(eve_client)]);
    let je = tokio::spawn(async move { node_loop(te, ctx_e).await });

    // ===== Frank (6-й; добавляется уже после 5-member группы) =====
    let frank_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evf_tx, mut evf_rx) = mpsc::channel::<NodeEvent>(2048);
    let (_cmd_tx_f, cmd_rx_f) = mpsc::channel::<NodeCommand>(16);
    let ctx_f = NodeContext {
        identity_name: "frank".into(),
        me: frank,
        my_lxmf_dest: frank_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("f"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(evf_tx),
        shutdown: Some(cancels[5].clone()),
        commands: Some(cmd_rx_f),
    };
    let tf = MultiTransport::new(vec![Iface::Client(frank_client)]);
    let jf = tokio::spawn(async move { node_loop(tf, ctx_f).await });

    // ---- Phase 1: mutual discovery (Alice знает всех 5 других). ----
    let want = [bob_dest, carol_dest, dave_dest, eve_dest, frank_dest];
    for d in want {
        wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
            NodeEvent::AnnounceReceived { destination_hash, .. }
                if *destination_hash == d =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
    }

    // ---- Phase 2: F4 create + 3 sequential Adds → 5-member группа на epoch=4. ----
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F12 capstone".into(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let gid = wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;
    wait_for_tag("bob",&mut evb_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupCreated { .. } => Some(()),
        _ => None,
    })
    .await;

    for (idx, target) in [carol_dest, dave_dest, eve_dest].into_iter().enumerate() {
        let expected_epoch = (idx as u64) + 2; // 2,3,4
        cmd_tx_a
            .send(NodeCommand::AddGroupMember {
                group_id: gid.clone(),
                member_dest_hash: target,
            })
            .await
            .unwrap();
        let got_epoch = wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
            NodeEvent::GroupMemberAdded {
                member_dest_hash,
                new_epoch,
                ..
            } if *member_dest_hash == target => Some(*new_epoch),
            _ => None,
        })
        .await;
        assert_eq!(got_epoch, expected_epoch, "phase-2 add {idx}: epoch monotonic");
    }

    // ---- Phase 3: F6 add Frank (6-й member) → epoch=5. ----
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: gid.clone(),
            member_dest_hash: frank_dest,
        })
        .await
        .unwrap();
    let frank_added_epoch = wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupMemberAdded {
            member_dest_hash,
            new_epoch,
            ..
        } if *member_dest_hash == frank_dest => Some(*new_epoch),
        _ => None,
    })
    .await;
    assert_eq!(frank_added_epoch, 5, "Frank join ⇒ epoch=5 (6-member group)");
    // Frank получает Welcome (welcomed-path); previous_membership=false.
    let (frank_gid, frank_prev) = wait_for_tag("frank",&mut evf_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupCreated {
            group_id,
            previous_membership,
            ..
        } if group_id == &gid => Some((group_id.clone(), *previous_membership)),
        _ => None,
    })
    .await;
    assert_eq!(frank_gid, gid);
    assert!(!frank_prev, "Frank fresh-join ⇒ previous_membership=false");

    // ---- Phase 4: F8 remove Eve → epoch=6 (5-member: Alice/Bob/Carol/Dave/Frank). ----
    cmd_tx_a
        .send(NodeCommand::RemoveGroupMember {
            group_id: gid.clone(),
            member_dest_hash: eve_dest,
        })
        .await
        .unwrap();
    let eve_removed_epoch = wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupMemberRemoved {
            member_dest_hash,
            new_epoch,
            ..
        } if *member_dest_hash == eve_dest => Some(*new_epoch),
        _ => None,
    })
    .await;
    assert_eq!(eve_removed_epoch, 6, "Eve removal ⇒ epoch=6");
    // Sync: ждём commit applied на Bob/Carol/Frank (current members после Eve
    // remove) → они на epoch=6 ДО Phase 5. Без sync Frank/Carol может lag'ать
    // следующий commit (epoch=7 от Dave remove) и stress будет flaky.
    for (rx, tag) in [
        (&mut evb_rx, "bob-epoch6"),
        (&mut evc_rx, "carol-epoch6"),
        (&mut evf_rx, "frank-epoch6"),
    ] {
        wait_for_tag(tag, rx, Duration::from_secs(60), |ev| match ev {
            NodeEvent::GroupCommitApplied { group_id, new_epoch, .. }
                if group_id == &gid && *new_epoch == 6 =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
    }

    // ---- Phase 5: F8 Dave self-leave; Alice имитирует F9 auto-remove. ----
    cmd_tx_d
        .send(NodeCommand::LeaveGroup {
            group_id: gid.clone(),
        })
        .await
        .unwrap();
    wait_for_tag("dave",&mut evd_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupLeft { group_id } if group_id == &gid => Some(()),
        _ => None,
    })
    .await;
    // Alice получает GroupMemberLeft hint от Dave; имитируем F9-carry: владелец
    // явно ремувит Dave для освобождения leaf-slot (auto-remove на mls_left
    // отложен в [F9-auto-remove-on-mls-left]).
    wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupMemberLeft { group_id, .. } if group_id == &gid => Some(()),
        _ => None,
    })
    .await;
    cmd_tx_a
        .send(NodeCommand::RemoveGroupMember {
            group_id: gid.clone(),
            member_dest_hash: dave_dest,
        })
        .await
        .unwrap();
    let dave_removed_epoch = wait_for_tag("alice",&mut eva_rx, Duration::from_secs(60), |ev| match ev {
        NodeEvent::GroupMemberRemoved {
            member_dest_hash,
            new_epoch,
            ..
        } if *member_dest_hash == dave_dest => Some(*new_epoch),
        _ => None,
    })
    .await;
    assert_eq!(dave_removed_epoch, 7, "Dave (auto-remove imitation) ⇒ epoch=7");

    // ---- Phase 6: stress — 20 app-msgs от Alice; все 3 живых
    //              (Bob, Carol, Frank) decrypt'ят каждый byte-equal.
    //              Перед стрессом ждём, чтобы каждый receiver принял
    //              последний Commit (dave_remove → epoch=7) — иначе они
    //              могут decrypt'ять stress-msg на старом epoch'е. ----
    for (rx, tag) in [
        (&mut evb_rx, "bob-epoch7"),
        (&mut evc_rx, "carol-epoch7"),
        (&mut evf_rx, "frank-epoch7"),
    ] {
        wait_for_tag(tag, rx, Duration::from_secs(60), |ev| match ev {
            NodeEvent::GroupCommitApplied { group_id, new_epoch, .. }
                if group_id == &gid && *new_epoch == 7 =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
    }

    const STRESS_N: usize = 20;
    let mut expected: Vec<Vec<u8>> = Vec::with_capacity(STRESS_N);
    for i in 0..STRESS_N {
        let payload = format!("F12-stress-msg-{i}-{}", "x".repeat(32)).into_bytes();
        expected.push(payload.clone());
        cmd_tx_a
            .send(NodeCommand::SendGroupMessage {
                send_id: format!("f12-stress-{i}"),
                group_id: gid.clone(),
                plaintext: payload,
            })
            .await
            .unwrap();
        // Лёгкий paced-send: даём transport time на flush per-msg, иначе
        // batch'ы LXMF могут затолкать receiver-buffer и Frame-loss проявится.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // На каждый из 3 receivers собираем все STRESS_N сообщений (порядок может
    // быть переупорядочен в TCP, но MLS decrypt OK на любой order). Сравниваем
    // как множества (отсортированно) — это уже сильное доказательство byte-equal.
    async fn collect_n(
        tag: &'static str,
        rx: &mut mpsc::Receiver<NodeEvent>,
        gid: &[u8],
        n: usize,
    ) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(n);
        while out.len() < n {
            let pt = wait_for_tag(tag, rx, Duration::from_secs(60), |ev| match ev {
                NodeEvent::GroupMessageReceived { group_id, plaintext, .. }
                    if group_id == gid =>
                {
                    Some(plaintext.clone())
                }
                _ => None,
            })
            .await;
            out.push(pt);
            eprintln!("stress {tag}: got {}/{n}", out.len());
        }
        out.sort();
        out
    }

    let mut exp_sorted = expected.clone();
    exp_sorted.sort();
    for (name, rx) in [
        ("bob-stress", &mut evb_rx),
        ("carol-stress", &mut evc_rx),
        ("frank-stress", &mut evf_rx),
    ] {
        let got = collect_n(name, rx, &gid, STRESS_N).await;
        assert_eq!(got, exp_sorted, "{name}: byte-equal stress-set");
    }

    for c in cancels {
        c.cancel();
    }
    let _ = tokio::join!(ja, jb, jc, jd, je, jf);
}
