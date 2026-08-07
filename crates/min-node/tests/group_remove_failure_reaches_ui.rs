//! `GROUP-ADMIN-REMOVE-NO-CRED-MAP`, вторая половина: отказ удаления обязан
//! доходить до UI, а не оседать в `warn!` на устройстве.
//!
//! Регистр-уровень (кого можно удалять и почему нет) уже покрыт
//! `group_admin_remove.rs`. Здесь проверяется ровно шов между регистром и
//! наружу: `handle_command` на `Err` из `remove_member` эмитит
//! `NodeEvent::GroupMemberRemoveFailed`.
//!
//! Тест **однонодовый и без пиров** намеренно: отказ рождается локально, до
//! любого fan-out'а, и втягивать в сцену второй `node_loop` значило бы мерить
//! не тот шов. Сцену держим редкой по той же причине — плотная соседним
//! трафиком чинила бы дефект за нас.
//!
//! Контрольная рука ЕСТЬ и она обязательна: без неё «пришло событие отказа»
//! не отличается от «узел отвергает вообще всё». Поэтому рядом проверяется,
//! что успешное создание группы по-прежнему даёт `GroupCreated`.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-group-remove-fail-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

async fn wait_for<F, T>(rx: &mut mpsc::Receiver<NodeEvent>, timeout: Duration, mut pick: F) -> T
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
                None => panic!("events channel closed"),
            }
        }
    })
    .await
    .expect("event timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusing_to_remove_a_stranger_reaches_the_ui_instead_of_the_log() {
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let db = tmp_db("a");

    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(db.clone(), None).unwrap(),
        seconds: 0,
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    // Слушающий сокет, к которому никто не подключается: эфир пуст намеренно —
    // отказ рождается локально, до любого fan-out'а. Совсем без интерфейсов
    // нельзя, `MultiTransport` требует хотя бы один (иначе recv-lockup).
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let join = tokio::spawn(async move {
        node_loop(MultiTransport::new(vec![Iface::Server(server)]), ctx).await
    });

    // Контрольная рука: узел вообще работает и умеет отвечать успехом.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "team".to_string(),
            initial_members: vec![],
        })
        .await
        .unwrap();
    let group_id = wait_for(&mut ev_rx, Duration::from_secs(30), |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;

    // Собственно проверка: удаляем того, кого никогда не приглашали. Регистр
    // обязан отказать, а отказ — доехать наружу.
    let stranger = [0x5au8; min_identity::ADDRESS_LEN];
    cmd_tx
        .send(NodeCommand::RemoveGroupMember {
            group_id: group_id.clone(),
            member_dest_hash: stranger,
        })
        .await
        .unwrap();

    let (failed_gid, failed_member, reason) =
        wait_for(&mut ev_rx, Duration::from_secs(30), |ev| match ev {
            NodeEvent::GroupMemberRemoveFailed {
                group_id,
                member_dest_hash,
                reason,
            } => Some((group_id.clone(), *member_dest_hash, reason.clone())),
            _ => None,
        })
        .await;

    assert_eq!(failed_gid, group_id, "отказ пришёл про другую группу");
    assert_eq!(failed_member, stranger, "отказ пришёл про другого члена");
    assert!(
        !reason.is_empty(),
        "причина пустая — UI нечего показать, а именно молчание мы и чиним"
    );

    cancel.cancel();
    let _ = join.await;
    std::fs::remove_dir_all(db.parent().unwrap()).ok();
}
