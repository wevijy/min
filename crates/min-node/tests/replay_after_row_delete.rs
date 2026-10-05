// SPDX-License-Identifier: Apache-2.0
//! `DELIV-REPLAY-AFTER-ROW-DELETE`: доставленное сообщение НЕ приходит заново
//! после того, как строка `inbox` удалена.
//!
//! Почему тест устроен именно так. Единственным дедупом opportunistic-пути был
//! UNIQUE-индекс по `inbox.msg_hash` (миграция 0022), а ключ этого индекса
//! живёт ВНУТРИ строки. Пока строка на месте, повтор ловится ею — поэтому
//! сцена «подали пакет дважды» ничего не доказывает и прошла бы и до правки.
//! Доказывает только сцена «доставили → УДАЛИЛИ строку → подали тот же пакет»:
//! ключ дедупа исчез вместе со строкой, и пакет проходил заново.
//!
//! Удаляют строку три пути, и каждый проверяется отдельно:
//!   * TTL эфемерных     — `Store::purge_expired`   (`ephemeral.rs`)
//!   * удаление переписки — `Store::forget_contact` (`contact.rs`)
//!   * retention-кап      — `Store::inbox_gc`       (`inbox.rs`)
//!
//! Различающая сила теста показана контрфактом `counterfactual_*`: та же
//! сцена со свежим (пустым) `NonceTracker` воспроизводит СТАРОЕ поведение —
//! сообщение воскресает. Без этой руки «зелено» не отличить от «сцена не
//! исполнилась».

mod common;

use std::cell::RefCell;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::{build_self_announce, handle_incoming_data_paired};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::DataPacket;
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_store::Store;

fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Нода + отправитель с ПРОВЕРЯЕМЫМ ключом: сообщение обязано дойти до inbox,
/// иначе сцена меряет удержание непроверяемого источника, а не replay.
struct Scene {
    store: Store,
    node: PrivateIdentity,
    node_lxmf: Destination,
    alice: PrivateIdentity,
    alice_lxmf: Destination,
    table: PathTable,
    /// The node's inbound pair from Alice: a single packet opens only under
    /// one (TASK-170 §8).
    pairs: RefCell<PairRegistry>,
}

fn scene() -> Scene {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let pairs = RefCell::new(common::scene_inbound_pairs(&node, &[alice_lxmf.hash]));
    Scene {
        store,
        node,
        node_lxmf,
        alice,
        alice_lxmf,
        table,
        pairs,
    }
}

impl Scene {
    /// Пакет строится ОДИН раз и подаётся повторно теми же байтами — это и
    /// есть captured-replay. Пере-шифрование дало бы новый nonce и мерило бы
    /// не тот механизм.
    fn packet(&self, body: &[u8], ts: f64) -> DataPacket {
        let raw = min_lxmf::build_with_ttl(&self.alice, self.node_lxmf.hash, ts, body, None);
        common::seal_under_scene_pair(&self.node.public(), &self.alice_lxmf.hash, &raw)
    }

    fn deliver(&self, pkt: &DataPacket, tracker: &mut NonceTracker) {
        self.deliver_at(pkt, tracker, min_node::Clock::real());
    }

    fn deliver_at(&self, pkt: &DataPacket, tracker: &mut NonceTracker, clock: min_node::Clock) {
        let _ = handle_incoming_data_paired(
            clock,
            pkt,
            &self.node,
            &self.node_lxmf.hash,
            None,
            &self.table,
            Some(&self.store),
            true,
            &no_stamp_gate(),
            tracker,
            Some(&mut self.pairs.borrow_mut()),
        );
    }

    fn inbox_len(&self) -> usize {
        self.store.inbox_list(100).unwrap().len()
    }
}

/// Общее тело: доставить → убедиться, что строка есть → удалить её переданным
/// способом → подать ТОТ ЖЕ пакет → строка не воскресает.
fn assert_no_resurrection(delete: impl FnOnce(&mut Scene)) {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    sc.deliver(&pkt, &mut tracker);
    assert_eq!(sc.inbox_len(), 1, "заготовка: сообщение обязано дойти");

    delete(&mut sc);
    assert_eq!(sc.inbox_len(), 0, "заготовка: строка обязана быть удалена");

    sc.deliver(&pkt, &mut tracker);
    assert_eq!(
        sc.inbox_len(),
        0,
        "replay после удаления строки не должен воскрешать сообщение"
    );
}

fn expire_row(sc: &mut Scene) {
    let id = sc.store.inbox_list(100).unwrap()[0].id;
    sc.store.inbox_set_expires(id, Some(1)).unwrap();
    let purged = sc.store.purge_expired(2).unwrap();
    assert_eq!(purged, 1, "заготовка: purge_expired обязан снести строку");
}

#[test]
fn replay_after_ttl_purge_does_not_resurrect() {
    assert_no_resurrection(expire_row);
}

#[test]
fn replay_after_forget_contact_does_not_resurrect() {
    assert_no_resurrection(|sc| {
        let peer = sc.alice_lxmf.hash;
        sc.store.forget_contact(&peer).unwrap();
    });
}

#[test]
fn replay_after_inbox_gc_does_not_resurrect() {
    assert_no_resurrection(|sc| {
        assert_eq!(
            sc.store.inbox_gc(0).unwrap(),
            1,
            "заготовка: кап снёс строку"
        );
    });
}

/// КОНТРФАКТ. Тот же сценарий, но реплей подаётся в ПУСТОЙ tracker — ровно то
/// состояние, в котором путь жил до правки (трекера на нём не было вовсе).
/// Сообщение воскресает. Эта рука доказывает, что три теста выше зелены
/// благодаря механизму, а не потому, что сцена не исполнилась.
#[test]
fn counterfactual_tracker_without_memory_does_resurrect() {
    let mut sc = scene();
    let pkt = sc.packet(b"once delivered", 1700.0);

    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(sc.inbox_len(), 1);

    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0);

    // TASK-224: a fresh tracker alone no longer resurrects it — the pair's
    // record holds; with that record gone too, the old behaviour returns.
    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(sc.inbox_len(), 0, "pair_seen holds without the tracker");
    sc.store.pair_seen_purge_expired(u64::MAX).unwrap();

    // Свежий tracker = нет памяти о nonce = старое поведение.
    sc.deliver(&pkt, &mut NonceTracker::new());
    assert_eq!(
        sc.inbox_len(),
        1,
        "контрфакт: без памяти о nonce сообщение обязано воскреснуть — \
         иначе тесты выше ничего не различают"
    );
}

/// Защита от пере-блокировки: replay-кэш обязан резать ТОЛЬКО повтор тех же
/// байтов. Второе, другое сообщение от того же отправителя проходит.
#[test]
fn distinct_message_after_replay_still_delivered() {
    let sc = scene();
    let mut tracker = NonceTracker::new();
    let first = sc.packet(b"first", 1700.0);
    let second = sc.packet(b"second", 1701.0);

    sc.deliver(&first, &mut tracker);
    sc.deliver(&first, &mut tracker); // replay — режется
    sc.deliver(&second, &mut tracker);

    assert_eq!(sc.inbox_len(), 2, "разные сообщения обязаны дойти оба");
}

/// TASK-224: the nonce cache lives `NonceCache::DEFAULT_TTL_MS` (1 hour); a
/// replay past it used to pass again. The pair's own record of what it
/// opened (`pair_seen`) lives as long as the pair and holds it.
#[test]
fn replay_beyond_cache_ttl_does_not_resurrect() {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    let t0: u64 = 1_700_000_000_000;
    let ttl = min_node::nonce_cache::DEFAULT_TTL_MS as u64;

    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0));
    assert_eq!(sc.inbox_len(), 1);
    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0);

    // Внутри окна — режется.
    sc.deliver_at(
        &pkt,
        &mut tracker,
        min_node::Clock::virtual_paused(t0 + ttl / 2),
    );
    assert_eq!(sc.inbox_len(), 0, "внутри TTL replay обязан резаться");

    // Past the window the cache forgot it; the pair did not.
    sc.deliver_at(
        &pkt,
        &mut tracker,
        min_node::Clock::virtual_paused(t0 + ttl + 1_000),
    );
    assert_eq!(
        sc.inbox_len(),
        0,
        "past the cache TTL ({ttl} ms) the pair still refuses the copy"
    );
}

/// TASK-224: ВТОРАЯ ГРАНИЦА ТОГО ЖЕ ОКНА, held by `pair_seen` as well. Строка обещает `min(1 час, 10k вытесняющих
/// nonce'ов)` — границы ДВЕ. Выше замерена временная; здесь ёмкостная, и
/// именно она на нагруженном узле срабатывает раньше.
///
/// Почему через `NonceTracker::new()`, а не `NonceCache::new(3, …)`: юнит
/// `nonce_cache::tests::capacity_overflow_evicts_oldest` берёт ёмкость 3
/// руками — он доказывает МЕХАНИЗМ вытеснения, но про ёмкость прод-пути не
/// говорит ничего. Здесь кэш строит тот же конструктор, что зовёт `node_loop`.
///
/// Вытесняющие nonce'ы подаются прямо в tracker, а не пакетами: ключ кэша —
/// 32-байтовый HMAC-tag Token'а, и откуда он взялся, кэшу безразлично.
/// 10k настоящих доставок стоили бы 10k гибридных шифрований ради ровно того
/// же состояния.
#[test]
fn replay_beyond_cache_capacity_does_not_resurrect() {
    let mut sc = scene();
    let mut tracker = NonceTracker::new();
    let pkt = sc.packet(b"once delivered", 1700.0);

    let t0: u64 = 1_700_000_000_000;
    let cap = min_node::nonce_cache::DEFAULT_CAPACITY;

    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0));
    assert_eq!(sc.inbox_len(), 1, "заготовка: сообщение обязано дойти");
    expire_row(&mut sc);
    assert_eq!(sc.inbox_len(), 0, "заготовка: строка обязана быть удалена");

    // Пока nonce в кэше — режется. Часы почти не двигаем: мерим ЁМКОСТЬ, а
    // не TTL, и обе руки не должны мерить одно и то же.
    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0 + 1));
    assert_eq!(sc.inbox_len(), 0, "внутри ёмкости replay обязан резаться");

    // `cap` чужих nonce'ов вытесняют самый старый — а самый старый наш.
    for i in 0..cap {
        let mut other = [0u8; 32];
        other[..8].copy_from_slice(&(i as u64).to_be_bytes());
        assert!(
            !tracker.is_replay(&other, t0 as i64 + 2),
            "заготовка: вытесняющий nonce #{i} обязан быть новым"
        );
        tracker.record(other, t0 as i64 + 2);
    }
    assert_eq!(
        tracker.len(),
        cap,
        "заготовка: кэш обязан стоять РОВНО на ёмкости — иначе вытеснения не было"
    );

    // Past the capacity the cache forgot it; the pair did not.
    sc.deliver_at(&pkt, &mut tracker, min_node::Clock::virtual_paused(t0 + 3));
    assert_eq!(
        sc.inbox_len(),
        0,
        "after {cap} evicting nonces the pair still refuses the copy"
    );
}

/// ТРИПВАЙР НА ЦЕНУ — и единственная рука в файле, которая краснеет от смены
/// САМОГО ЧИСЛА.
///
/// Обе руки выше берут константы ПО ИМЕНИ и потому переживают смену их
/// значения: поменяй TTL или ёмкость — они пересчитают сцену под новое число
/// и останутся зелёными. Это правильно, они сторожат МЕХАНИЗМ. Но тогда
/// обещание «смена константы заставит назвать новую цену» не исполняет ни
/// одна из них.
///
/// Исполняет эта: слева константа, справа литерал. Цена растёт на КАЖДЫЙ
/// принятый пакет, поэтому «просто поднять» здесь нельзя — можно только
/// поднять и назвать вслух.
#[test]
fn replay_window_bounds_are_pinned_by_number() {
    assert_eq!(
        min_node::nonce_cache::DEFAULT_CAPACITY,
        10_000,
        "ёмкость replay-кэша изменилась: назови новую цену (записей в памяти \
         на каждый принятый пакет) в задаче `REPLAY-WINDOW-IS-CACHE-BOUNDED`"
    );
    assert_eq!(
        min_node::nonce_cache::DEFAULT_TTL_MS,
        60 * 60 * 1_000,
        "TTL replay-кэша изменился: назови новое окно в задаче \
         `REPLAY-WINDOW-IS-CACHE-BOUNDED`"
    );
}
