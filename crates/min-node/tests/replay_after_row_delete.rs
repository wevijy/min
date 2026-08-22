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

use min_crypto::encrypt as identity_encrypt;
use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::{build_self_announce, handle_incoming_data};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_path::PathTable;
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
}

fn scene() -> Scene {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf),
        alice.public(),
    );
    Scene {
        store,
        node,
        node_lxmf,
        alice,
        alice_lxmf,
        table,
    }
}

impl Scene {
    /// Пакет строится ОДИН раз и подаётся повторно теми же байтами — это и
    /// есть captured-replay. Пере-шифрование дало бы новый nonce и мерило бы
    /// не тот механизм.
    fn packet(&self, body: &[u8], ts: f64) -> DataPacket {
        let raw = min_lxmf::build_with_ttl(&self.alice, self.node_lxmf.hash, ts, body, None);
        let envelope = identity_encrypt(&self.node.public(), &raw);
        DataPacket::new(self.node_lxmf.hash, envelope, CONTEXT_NONE)
    }

    fn deliver(&self, pkt: &DataPacket, tracker: &mut NonceTracker) {
        self.deliver_at(pkt, tracker, min_node::Clock::real());
    }

    fn deliver_at(&self, pkt: &DataPacket, tracker: &mut NonceTracker, clock: min_node::Clock) {
        let _ = handle_incoming_data(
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

/// ГРАНИЦА МЕХАНИЗМА, названная числом, а не словом. Кэш nonce'ов живёт
/// `NonceCache::DEFAULT_TTL_MS` (1 час). Реплей, поданный ПОЗЖЕ, снова
/// проходит проверку — то есть правка закрывает не сценарий целиком, а окно.
///
/// Тест не «фиксирует баг как правильное поведение», он фиксирует ЦЕНУ: если
/// кто-то поменяет TTL, здесь станет видно. Растягивать TTL молча нельзя —
/// это память на каждый принятый пакет.
#[test]
fn replay_beyond_cache_ttl_resurrects_measured_boundary() {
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

    // За окном — проходит. Это и есть остаточная дыра, названная числом.
    sc.deliver_at(
        &pkt,
        &mut tracker,
        min_node::Clock::virtual_paused(t0 + ttl + 1_000),
    );
    assert_eq!(
        sc.inbox_len(),
        1,
        "за пределами TTL ({ttl} мс) механизм не действует — граница замерена,          а не предположена"
    );
}
