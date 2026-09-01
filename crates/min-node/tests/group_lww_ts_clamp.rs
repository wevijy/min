//! `ROLE-LWW-TS-ATTACKER-CHOSEN`: токен порядка LWW у `min:role_change` и
//! `min:member_block` — это `timestamp` **самого отправителя**, и до правки
//! верхней границы у него не было ни одной (`finite_or_zero` в `min-lxmf`
//! снимает только NaN/±Inf).
//!
//! Последствие: Admin ставит `ts = 1e18`, и никакое честное действие
//! владельца — у того ts настоящее время — больше не доминирует. Понижение
//! роли возвращает `Ok(None)` **без события**; блокировка адреса становится
//! вечной, а `is_blocked_anywhere` глушит `kp_req` от него во всех группах.
//!
//! Сцена идёт через настоящий приёмный путь (`handle_incoming_group_meta`),
//! а не через реестр напрямую: потолок стоит именно на входе, и реестровый
//! тест не заметил бы, если провязку однажды снимут.
//!
//! Обе руки красные без правки: владелец, действующий на 301-й секунде,
//! перебивает зажатый `now + MAX_TS_SKEW_SECS`, но не перебивает `1e18`.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::{GroupRegistry, MAX_TS_SKEW_SECS};
use min_node::handle_incoming_group_meta;
use min_node::roles::Role;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};

/// Виртуальная точка отсчёта сцены (Unix-мс). Часы узла — `virtual_paused`,
/// поэтому `now_f64` внутри обработчика равен ровно `WALL_EPOCH_MS / 1000`.
const WALL_EPOCH_MS: u64 = 1_700_000_000_000;
const NOW_SECS: f64 = (WALL_EPOCH_MS / 1000) as f64;
/// Момент честного действия владельца: заведомо ЗА потолком зажатия и
/// заведомо до `1e18`. Ровно тем и различает две ветки.
const OWNER_ACTS_AT: f64 = NOW_SECS + MAX_TS_SKEW_SECS + 1.0;
/// Значение, которое ставит атакующий: конечное (проходит `finite_or_zero`)
/// и недостижимое честными часами.
const ATTACKER_TS: f64 = 1e18;

struct NullTransport;

impl Transport for NullTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    table.seed(
        target_dest,
        PathEntry {
            public_identity: target_pub.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

/// Узел Alice: она владелец группы, Bob и Carol — приглашённые ею члены
/// (их пары лежат в `dest_hash_map`), Bob дополнительно повышен до Admin.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
    reg: GroupRegistry,
    store: min_store::Store,
    path: PathTable,
    gid: Vec<u8>,
}

fn make_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);

    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    let gid = reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
        .expect("create_group");
    for (who, who_reg, who_dest) in [
        (&bob, &mut bob_reg, bob_dest),
        (&carol, &mut carol_reg, carol_dest),
    ] {
        let kp = who_reg
            .handle_kp_request(who, alice_dest, 1_000)
            .expect("kp_req");
        reg.handle_kp_response(who_dest, &kp, &mut store)
            .expect("kp_resp")
            .expect("Some — приглашение было зарегистрировано");
    }

    // Alice (Owner) повышает Bob'а до Admin — обычным действием продукта.
    let promoted = reg
        .apply_role_change(
            &gid,
            &alice_dest,
            &alice_dest,
            &bob_dest,
            Role::Admin.to_u8(),
            1_000.0,
            &mut store,
        )
        .expect("owner вправе повысить member'а");
    assert_eq!(promoted, Some(Role::Admin));

    let mut path = PathTable::new();
    seed_path(&mut path, &bob.public(), bob_dest);
    seed_path(&mut path, &carol.public(), carol_dest);

    Scene {
        alice,
        bob,
        carol_dest,
        alice_dest,
        reg,
        store,
        path,
        gid,
    }
}

/// Прогоняет один verified meta-LXMF через настоящий приёмный обработчик.
async fn feed(scene: &mut Scene, wire: Vec<u8>, sender_pub: &PublicIdentity) {
    let parsed = min_lxmf::parse(&wire).expect("parse");
    min_lxmf::verify(&parsed, sender_pub, &wire).expect("verify");
    let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);
    let handled = handle_incoming_group_meta(
        min_node::Clock::virtual_paused(WALL_EPOCH_MS),
        &None,
        &mut scene.store,
        &scene.alice,
        &NullTransport,
        &scene.path,
        &mut scene.reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "group-meta обработчик обязан поглотить сообщение");
}

#[tokio::test(start_paused = true)]
async fn attacker_chosen_role_change_ts_is_clamped() {
    let mut scene = make_scene();
    let gid = scene.gid.clone();
    let bob_pub = scene.bob.public();

    // Bob (Admin) повышает Carol до Admin, поставив недостижимый ts.
    let wire = min_lxmf::build_role_change(
        &scene.bob,
        scene.alice_dest,
        ATTACKER_TS,
        &gid,
        &scene.carol_dest,
        Role::Admin.to_u8(),
    );
    feed(&mut scene, wire, &bob_pub).await;

    // Справка об исполнении: путь реально прошёл — роль в таблице изменилась.
    assert_eq!(
        scene.reg.role_of(&gid, &scene.carol_dest),
        Some(Role::Admin),
        "предпосылка сцены: admin-повышение применилось (иначе LWW не при чём)"
    );

    // Владелец понижает Carol обратно — настоящим (пусть и поздним) временем.
    let demoted = scene
        .reg
        .apply_role_change(
            &gid,
            &scene.alice_dest,
            &scene.alice_dest,
            &scene.carol_dest,
            Role::Member.to_u8(),
            OWNER_ACTS_AT,
            &mut scene.store,
        )
        .expect("owner вправе понижать admin'а");
    assert_eq!(
        demoted,
        Some(Role::Member),
        "понижение владельцем обязано доминировать: чужой ts зажат потолком"
    );
    assert_eq!(
        scene.reg.role_of(&gid, &scene.carol_dest),
        Some(Role::Member),
        "роль вернулась средствами продукта, без правки хранилища"
    );
}

#[tokio::test(start_paused = true)]
async fn attacker_chosen_member_block_ts_is_clamped() {
    let mut scene = make_scene();
    let gid = scene.gid.clone();
    let bob_pub = scene.bob.public();
    let victim = [0x77u8; ADDRESS_LEN];

    // Bob (Admin) блокирует адрес жертвы «навсегда».
    let wire = min_lxmf::build_member_block(
        &scene.bob,
        scene.alice_dest,
        ATTACKER_TS,
        &gid,
        &victim,
        /* blocked = */ true,
    );
    feed(&mut scene, wire, &bob_pub).await;

    assert!(
        scene.reg.is_blocked(&gid, &victim),
        "предпосылка сцены: блок применился (иначе LWW не при чём)"
    );
    assert!(
        scene.reg.is_blocked_anywhere(&victim),
        "именно эта половина глушит kp_req жертвы во ВСЕХ группах"
    );

    // Владелец снимает блок настоящим временем.
    let unblocked = scene
        .reg
        .apply_member_block(
            &gid,
            &scene.alice_dest,
            &scene.alice_dest,
            &victim,
            /* blocked = */ false,
            OWNER_ACTS_AT,
            &mut scene.store,
        )
        .expect("owner вправе снимать блок");
    assert_eq!(
        unblocked,
        Some(false),
        "unblock владельца обязан доминировать: чужой ts зажат потолком"
    );
    assert!(!scene.reg.is_blocked(&gid, &victim));
    assert!(!scene.reg.is_blocked_anywhere(&victim));
}

/// Положительный контроль к обеим рукам: честный ts (в пределах потолка)
/// зажатие не трогает — обычная LWW-семантика цела, и «зелёное» выше не
/// объясняется тем, что приёмный путь перестал принимать что-либо вовсе.
#[tokio::test(start_paused = true)]
async fn honest_ts_within_skew_still_wins_over_older() {
    let mut scene = make_scene();
    let gid = scene.gid.clone();
    let bob_pub = scene.bob.public();
    let honest_ts = NOW_SECS + MAX_TS_SKEW_SECS / 2.0;

    let wire = min_lxmf::build_role_change(
        &scene.bob,
        scene.alice_dest,
        honest_ts,
        &gid,
        &scene.carol_dest,
        Role::Admin.to_u8(),
    );
    feed(&mut scene, wire, &bob_pub).await;
    assert_eq!(
        scene.reg.role_of(&gid, &scene.carol_dest),
        Some(Role::Admin)
    );

    // Более старое действие владельца НЕ перебивает честный свежий ts.
    let stale = scene
        .reg
        .apply_role_change(
            &gid,
            &scene.alice_dest,
            &scene.alice_dest,
            &scene.carol_dest,
            Role::Member.to_u8(),
            honest_ts - 1.0,
            &mut scene.store,
        )
        .expect("authz проходит, решает LWW");
    assert_eq!(stale, None, "устаревшее действие остаётся no-op");
    assert_eq!(
        scene.reg.role_of(&gid, &scene.carol_dest),
        Some(Role::Admin)
    );
}
