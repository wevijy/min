// SPDX-License-Identifier: Apache-2.0
//! `MLS-WELCOME-RELAY-UNVERIFIED` — последняя непокрытая рука.
//!
//! `welcome_anchor_substitution_by_member.rs` закрыл дизайн-вопрос замером:
//! релей не может (и не должен) сверять содержимое Welcome'а, подмену ловит
//! получатель при join'е (сейчас — по owner binding). Непокрытым там
//! осталось ровно одно и названо прямо в его шапке: **повтор ВАЛИДНОГО
//! старого Welcome'а релеем после истечения дедуп-окна**
//! (`WELCOME_DEDUP_TTL_MS` = 5 мин, `group_session.rs:213`). Внутри окна
//! повтор дропается (`welcome_dedup_bounded.rs`) — за окном было
//! `UNCONFIRMED`, потому что зависело от того, потреблён ли KeyPackage
//! новичка, а этого никто не мерил.
//!
//! Сцена — тот же харнесс (owner Alice / рядовой участник-релей Bob /
//! новичок Carol), что и в анализе подмены владельца, но здесь Welcome
//! ПОДЛИННЫЙ (выпущен настоящим владельцем Alice): это не атака, а штатный
//! повтор релеем.
//!
//! Оба исхода читались заранее (см. `MLS-WELCOME-RELAY-UNVERIFIED`):
//! * Carol вступает второй раз ⇒ находка (реальный баг повторного join'а);
//! * Carol не вступает второй раз ⇒ строка закрывается замером, при
//!   условии что назван ТЕКСТ отказа, а не только факт невступления.
//!
//! Измеренный итог: **не вступает**, и отказ — не дедуп (тот за окном молчит
//! по построению) и не "уже состоим" (`join_welcome`'s rollback-protection,
//! `group_session.rs:2778`), а на шаг раньше — openmls отказывается
//! разобрать Welcome ВООБЩЕ (`WelcomeError::NoMatchingKeyPackage`, текст
//! "No matching key package was found in the key store."), потому что
//! KeyPackage новичка уже потрачен первым join'ом
//! (`Identity::forget_welcome_keypackages`, `min-ratchet/src/lib.rs:470`) и
//! вычищен из singleton'а ДО повторного
//! `try_clone()`. То есть свежесть здесь держится не окном дедупа (оно
//! бессильно после истечения по построению), а тем, что MLS
//! forward-secrecy делает init-key одноразовым независимо от времени —
//! окно дедупа лишь экономит эту работу внутри своих 5 минут.
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::{GroupRegistry, WELCOME_DEDUP_TTL_MS};
use min_node::handle_incoming_group_meta;
use min_node::Clock;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

mod common;

struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            MockTransport {
                broadcasts: log.clone(),
            },
            log,
        )
    }
}

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

/// Сцена: Alice — владелец, Bob — рядовой участник (в этой руке — честный
/// релей, ничего не подделывает), Carol — новичок с уже выпущенным Welcome.
/// Копия сцены из `welcome_anchor_substitution_by_member.rs` (интеграционные
/// тесты — отдельные бинари, общий код между ними — только `common/mod.rs`).
struct Scene {
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    gid: Vec<u8>,
    welcome_for_carol: Vec<u8>,
    carol_store: min_store::Store,
    carol_reg: GroupRegistry,
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
}

fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    // Bob вступает по-настоящему: он current member, а не посторонний —
    // именно поэтому он держит валидные байты Welcome'а Carol по построению
    // (`group_member_relay_owner_proxy.rs` демонстрирует их пересылку).
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(
            &bob,
            &out_b.welcome_bytes,
            Some(alice.public().hash()),
            &mut bob_store,
        )
        .unwrap();
    assert!(bob_reg.am_member_of(&gid), "Bob — участник группы");

    // Alice добавляет Carol → welcome_for_carol.
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. This file measures what a replayed copy
    // does after the dedup window — it needs a join to replay against, and
    // consent is measured in `group_unpinned_invite_consent.rs`.
    carol_reg.expect_welcome_owner(
        Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    assert_eq!(
        carol_reg.expected_welcome_owner_count(),
        1,
        "сцена QR: пин на Alice взведён, и вступление держат owner binding, \
         KeyPackage и он",
    );

    Scene {
        bob,
        carol,
        gid,
        welcome_for_carol: out_c.welcome_bytes,
        carol_store,
        carol_reg,
        carol_dest,
        alice_dest,
    }
}

/// Подать Carol один и тот же wire ещё раз, на заданном `clock`. Копия
/// `feed_carol` из `welcome_anchor_substitution_by_member.rs` с добавленным
/// параметром `Clock` — оригинал хардкодит `Clock::real()`, а этой руке
/// нужны виртуальные часы paused-рантайма, чтобы продвинуть время за
/// `WELCOME_DEDUP_TTL_MS` без реального 5-минутного сна.
async fn feed_carol(
    scene: &mut Scene,
    wire: &[u8],
    signer: &min_identity::PublicIdentity,
    clock: Clock,
) -> bool {
    let parsed = min_lxmf::parse(wire).expect("parse welcome");
    min_lxmf::verify(&parsed, signer, wire).expect("verify welcome");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    let (transport, _bc) = MockTransport::new();
    let (events_tx, _rx) = mpsc::channel(16);
    let path = min_path::PathTable::new();
    handle_incoming_group_meta(
        clock,
        &Some(min_node::EventSink::test(events_tx)),
        &mut scene.carol_store,
        &scene.carol,
        &transport,
        &path,
        &mut scene.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn relay_replays_valid_welcome_after_dedup_window_carol_does_not_rejoin() {
    let mut scene = build_scene();

    // Залповая релейная форма (`min:mls_welcome_relay`), тем же путём, что
    // и штатный форвардинг member'ом-релеем: Bob подписывает LXMF-конверт
    // (он — фактический отправитель байтов), Welcome внутри — от Alice, и
    // владельца называет owner binding в нём, а не поле конверта.
    let wire = min_lxmf::build_mls_welcome_relay(
        &scene.bob,
        scene.carol_dest,
        5.0,
        &scene.carol_dest,
        &scene.welcome_for_carol,
        &scene.gid,
        &[scene.carol_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let bob_pub = scene.bob.public();

    // Первая доставка: t0. Контроль — Carol обязана вступить, иначе ниже
    // «не вступила второй раз» неотличимо от «сцена не доезжает вообще».
    let clock = Clock::virtual_paused(1_000_000);
    let handled_first = feed_carol(&mut scene, &wire, &bob_pub, clock).await;
    assert!(handled_first, "первая доставка: relay arm сработал");
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "первая доставка: Carol вступает по подлинному Welcome (контроль)",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "первая доставка: владелец взят из owner binding = Alice",
    );

    // Продвигаем виртуальные часы ЗА дедуп-окно: `TTL + 1` — та самая
    // граница, названная в бэклоге. Внутри окна повтор дропается дедупом
    // (`welcome_dedup_bounded.rs`), здесь дедуп заведомо бессилен.
    tokio::time::advance(Duration::from_millis((WELCOME_DEDUP_TTL_MS + 1) as u64)).await;

    // Вторая доставка ТЕХ ЖЕ байт релеем — за окном дедупа.
    let handled_second = feed_carol(&mut scene, &wire, &bob_pub, clock).await;

    // ГЛАВНЫЙ ЗАМЕР: оба исхода читались заранее. Handled=true (арм
    // сработал, сообщение дошло до join-логики, а не отсеялось раньше) +
    // остаётся членом РОВНО той же группы, без отката/задвоения.
    assert!(
        handled_second,
        "вторая доставка: relay arm обязан сработать (не отсеяться дедупом — \
         окно истекло) — иначе замер ничего не проверяет",
    );
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "вторая доставка: Carol остаётся членом группы (не потеряла членство \
         из-за отвергнутого повторного join'а)",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "вторая доставка: владелец не изменился — состояние группы не откатилось",
    );

    // Справка об исполнении: ЧЕМ именно отказал повторный join, а не только
    // факт «не вступила». `handle_incoming_group_meta` глотает ошибку в
    // `warn!` (node.rs), поэтому текст читаем тем же приёмом, что и
    // `the_check_that_fires_is_named_owner_binding` — тем же входом на слой
    // ниже, напрямую через `handle_welcome` (дедупа там нет, он только в
    // node.rs, поэтому вызов воспроизводит и без адванса часов).
    let err = scene
        .carol_reg
        .handle_welcome(
            &scene.carol,
            &scene.welcome_for_carol,
            Some(scene.alice_dest),
            &mut scene.carol_store,
        )
        .expect_err("повторный join по тому же Welcome обязан быть отвергнут");
    let text = err.to_string();
    assert!(
        text.contains("key package") || text.contains("уже состоим"),
        "отказ обязан называть причину — потреблённый KeyPackage \
         (openmls `NoMatchingKeyPackage`) или membership rollback-protection \
         (\"уже состоим\"), а не что-то ещё; фактический текст: {text}",
    );
}
