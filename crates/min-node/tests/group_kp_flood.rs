// SPDX-License-Identifier: Apache-2.0
//! `KP-MINT-UNBOUNDED` на уровне узла: поток чужих `min:kp_req` не имеет
//! права растить память узла без предела, и легитимное приглашение под этим
//! потоком обязано доезжать.
//!
//! Вход в `handle_kp_request` фильтруется всего двумя условиями (`node.rs`:
//! «есть path» и «не заблокирован в наших группах»), поэтому источником
//! потока годится любой анонсировавшийся пир. Каждая выдача клала приватный
//! init-key в singleton-`Identity` и не убирала его никогда: замер на родителе
//! — 1996 Б на запрос, 200 запросов = 404 КБ, и это ровно линия без верха.
//!
//! Единица наблюдения здесь — счётчики реестра, а байтовый замер живёт в
//! `min-ratchet/tests/keypackage_cap.rs` (там он выражен через
//! `serialize_state`, существовавший и до фикса, и падает на родителе).

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;
use min_ratchet::MAX_PENDING_KEY_PACKAGES;

/// Разные адреса-источники для потока: `i`-й запрос приходит от `i`-го пира.
/// Достаточно различимости — содержимое адреса ни на что здесь не влияет.
fn distinct_source(i: usize) -> [u8; ADDRESS_LEN] {
    let mut out = [0u8; ADDRESS_LEN];
    out[..8].copy_from_slice(&(i as u64).to_be_bytes());
    out
}

/// Приглашающий создаёт группу, приглашённый отдаёт KeyPackage, приглашающий
/// возвращает Welcome. `spam_before_welcome` — сколько ЧУЖИХ `kp_req`
/// приглашённый обслуживает между выдачей своего KeyPackage'а и приходом
/// Welcome'а (ровно то окно, в котором его может вытеснить поток).
fn invite_under_flood(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
    spam_before_welcome: usize,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, 1_000)
        .expect("create_group");
    let kp = invitee_reg
        .handle_kp_request(invitee, inviter.public().hash(), 1_000)
        .expect("kp_req");
    // `KP-REQ-NO-RATE-LIMIT`: источники потока обязаны быть РАЗНЫМИ. Повтор от
    // одного источника с тех пор бесплатен (тот же KeyPackage возвращается,
    // ничего не чеканится), и «поток» из одного адреса перестал бы что-либо
    // мерить — см. `a_retry_storm_from_one_source_mints_once` ниже.
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: часть потока теперь получает
    // отказ (бюджет чеканок на окно), и это законный исход — считаем, а не
    // паникуем.
    for i in 0..spam_before_welcome {
        let _ = invitee_reg.handle_kp_request(invitee, distinct_source(i), 1_000);
    }
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn kp_request_flood_is_capped() {
    let me = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    assert_eq!(
        reg.pending_keypackage_count(),
        0,
        "identity создаётся лениво — до первого kp_req держать нечего"
    );

    let flood = MAX_PENDING_KEY_PACKAGES * 4;
    let mut minted = 0usize;
    let mut refused = 0usize;
    for i in 0..flood {
        match reg.handle_kp_request(&me, distinct_source(i), 1_000) {
            Ok(_) => minted += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!(minted + refused, flood, "все запросы дошли до тракта");

    assert_eq!(
        reg.pending_keypackage_count(),
        MAX_PENDING_KEY_PACKAGES,
        "поток обязан упереться в кап, а не в объём памяти"
    );
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: поток теперь упирается в
    // бюджет чеканок на окно РАНЬШЕ, чем в вытеснение. Прежде здесь стояло
    // `evicted == flood - cap` (192 вытеснения) — то есть кап держал память,
    // но платил за это чужими приватными init-key'ями, среди которых был и
    // тот, которым жертва расшифровывала бы свой Welcome. Теперь цену платит
    // 65-й источник в окне: ему отказано.
    assert_eq!(
        reg.evicted_keypackage_count(),
        0,
        "вытеснять чужой живой init-key больше нечем — бюджет не пускает"
    );
    assert_eq!(minted, MAX_PENDING_KEY_PACKAGES, "чеканок ровно на бюджет");
    assert_eq!(
        refused,
        flood - MAX_PENDING_KEY_PACKAGES,
        "остальным отказано — счётчик отказов и есть сигнал «запросов больше, \
         чем узел держит»"
    );
}

#[test]
fn a_retry_storm_from_one_source_mints_once() {
    // `KP-REQ-NO-RATE-LIMIT`. Записано это было про спамера, но механизм
    // оказался ШТАТНЫМ: `KP_REQ_RETRY_INTERVAL` = 5 с, приглашающий повторяет
    // kp_req пока не получит ответ, и один зависший инвайт даёт 12 запросов в
    // минуту. До правки этого хватало, чтобы за ~5 минут прокрутить весь пул
    // из 64 — своим же приглашением, без единого чужого пакета. Приватный
    // init-key выданного KeyPackage'а вытеснялся, приехавший Welcome не
    // декодировался, приглашение умирало молча.
    let inviter = PrivateIdentity::generate();
    let invitee = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    let src = inviter.public().hash();

    let first = reg.handle_kp_request(&invitee, src, 1_000).expect("kp_req");
    // Час ретраев раз в 5 секунд — сильно больше капа.
    for i in 1..=(MAX_PENDING_KEY_PACKAGES * 3) {
        let again = reg
            .handle_kp_request(&invitee, src, 1_000 + (i as i64) * 5_000)
            .expect("ретрай");
        assert_eq!(again, first, "повтор обязан вернуть ТОТ ЖЕ KeyPackage");
    }

    assert_eq!(
        reg.pending_keypackage_count(),
        1,
        "пул не имеет права расти от повторов одного источника"
    );
    assert_eq!(
        reg.evicted_keypackage_count(),
        0,
        "а вытеснять — тем более: вытеснять здесь нечего"
    );
}

#[test]
fn legitimate_invite_survives_flood_below_the_cap() {
    // Кап не имеет права ломать штатный сценарий: выдал KeyPackage → пришёл
    // Welcome → вступил. Проверяем при заполненной под завязку очереди
    // (на один запрос меньше капа — легитимная запись ещё жива).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES - 1,
    );
    assert_eq!(bob_reg.evicted_keypackage_count(), 0, "кап не достигнут");

    let joined = bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("под капом приглашение обязано доехать");
    assert_eq!(joined.group_id, gid);

    // И вступивший обязан читать — «член, который ничего не расшифровывает»
    // здесь был бы тем же молчаливым исходом, что в F4.
    let ct = alice_reg
        .session_mut(&gid)
        .expect("сессия Алисы")
        .encrypt(b"hello")
        .expect("encrypt");
    assert_eq!(
        bob_reg
            .session_mut(&gid)
            .expect("сессия Боба")
            .decrypt(&ct)
            .expect("decrypt"),
        b"hello"
    );
}

#[test]
fn flood_past_the_cap_costs_the_stranger_not_the_invite() {
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`. Прежде этот тест назывался
    // `flood_past_the_cap_kills_the_pending_invite` и фиксировал цену капа как
    // ПРИНЯТУЮ: распределённый поток вытеснял приватный init-key жертвы, её
    // Welcome не декодировался, приглашение умирало молча, а приглашающий уже
    // провернул epoch. Цена переехала: бюджет чеканок на окно отказывает
    // 65-му источнику, и вытеснять живое приглашение больше нечем.
    //
    // Источники здесь РАЗНЫЕ, и это существенно: повтор от одного источника
    // ничего не чеканит (`KP-REQ-NO-RATE-LIMIT`), так что мерилась ровно
    // распределённая форма. Per-source лимит её не снимал по построению:
    // каждый адрес под своим капом.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (_gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES,
    );
    assert_eq!(
        bob_reg.evicted_keypackage_count(),
        0,
        "поток обязан упереться в бюджет, а не в чужой init-key"
    );

    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("приглашение обязано пережить поток");
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn joining_returns_the_slot() {
    // Вступление обязано освобождать слот: иначе каждая группа, в которую
    // узел когда-либо вступал, съедала бы место у ЖИВЫХ приглашений, и
    // эффективная ёмкость капа падала бы с каждым join'ом.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        0,
    );
    assert_eq!(bob_reg.pending_keypackage_count(), 1);

    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("join");
    assert_eq!(bob_reg.group_count(), 1);
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        0,
        "потраченный init-key не имеет права занимать слот после вступления"
    );
    let _ = gid;
}
