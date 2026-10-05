// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT` — прибор ДОСТИЖИМОСТИ: сколько из
//! `MAX_RESPONDER_LINKS` непрошеных сессий противник реально доводит до
//! `accept` через **боевой** путь узла — реестр, handshake, вытеснение.
//!
//! Отдельный вопрос от `link_markup_budget.rs`. Тот считает, во что обходится
//! состояние (619.5 КиБ на Link, 154.9 МиБ на 256); этот — **достижимо ли оно
//! вообще**. Замер стоимости строил 256 приёмников напрямую, минуя реестр;
//! здесь каждая сессия проходит `handle_incoming_link_request` (тот же вызов,
//! что `node.rs`) и `on_link_packet` (тот же, что приём Resource'а в тике), а
//! реестр сам вытесняет лишнее по `responder_victim`.
//!
//! # Пред-регистрация (оба исхода названы ДО прогона)
//!
//! · до `accept` доходит **ровно `MAX_RESPONDER_LINKS`** одновременных
//!   приёмников, и пик разметки растёт с их числом ⇒ произведение
//!   ДОСТИЖИМО через живой узел, посылка слайса подтверждена, лечение нужно;
//! · доходит **существенно меньше** (реестр душит раньше, вытеснение роняет
//!   спутников агрессивнее ожидаемого) ⇒ посылка слайса ослаблена, и прежде
//!   чем строить бюджет, надо пересмотреть, что именно он ловит.
//!
//! Это ЗАМЕР дефекта, а не приёмка лечения. Сегодня глобального бюджета нет,
//! поэтому рука утверждает СЕГОДНЯШНЕЕ (уязвимое) поведение: все 256 сессий
//! сосуществуют. Когда бюджет встанет, число упадёт — и рука покраснеет с
//! текстом «правится ЗАМЕР»: это и будет приёмка лечения, на отдельном дереве.

// Печать в stdout — назначение файла (замерный стенд).
#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity};
use min_node::events::LinkRole;
use min_node::handlers::handle_incoming_link_request;
use min_node::link_initiator::build_direct_link_request;
use min_node::link_state::{LinkRegistry, MAX_RESPONDER_LINKS};
use min_node::resource_budget::GlobalRxBudget;
use min_node::resource_session::{
    markup_bytes_for, ResourceLinkContext, MAX_INCOMING_BYTES, MAX_INCOMING_RESOURCES,
};
use min_node::Clock;
use min_packet::resource::{
    ResourceAdvertisement, MAPHASH_LEN, RESOURCE_ADV_CONTEXT, RESOURCE_HASH_LEN,
};
use min_resource::consts::SDU;
use min_transport::{Transport, TransportAddr};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct MockTransport {
    sent: Arc<Mutex<usize>>,
}

impl Transport for MockTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        *self.sent.lock().unwrap() += 1;
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

/// Объявление на `size` байт; `m` пуст — самая дешёвая для противника форма,
/// тела не будет. `tag` разводит resource-hash'и, иначе приёмник счёл бы их
/// одним Resource'ом.
fn advertisement(size: usize, tag0: u8, tag1: u8) -> ResourceAdvertisement {
    ResourceAdvertisement {
        t: size as u64,
        d: size as u64,
        n: size.div_ceil(SDU) as u64,
        h: {
            let mut v = vec![tag0; RESOURCE_HASH_LEN];
            v[1] = tag1;
            v
        },
        r: vec![tag0; MAPHASH_LEN],
        o: vec![tag0; RESOURCE_HASH_LEN],
        i: 1,
        l: 1,
        q: None,
        f: 0,
        m: Vec::new(),
    }
}

#[tokio::test]
async fn how_many_unsolicited_sessions_reach_accept_through_a_live_node() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let sent = Arc::new(Mutex::new(0usize));
    let transport = MockTransport { sent: sent.clone() };
    let mut registry = LinkRegistry::new();

    // Спутник реестра, которым владеет node_loop: карта Resource-контекстов по
    // link_id. При вытеснении node_loop роняет её запись
    // (`forget_link_satellites`) — воспроизводим это здесь, иначе прибор
    // померил бы состояние, которого у живого узла не бывает.
    let mut resource_links: HashMap<[u8; 16], ResourceLinkContext> = HashMap::new();

    const EXTRA: usize = 64;
    let flood = MAX_RESPONDER_LINKS + EXTRA;
    let mut evictions = 0u64;

    // Фаза 1 — handshake-флуд. Только поднимаем сессии; реестр вытесняет
    // лишнее сам. Ключ каждой живой сессии кладём рядом с её контекстом.
    let mut keys: HashMap<[u8; 16], [u8; 64]> = HashMap::new();
    for _ in 0..flood {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("LR адресован нам ⇒ сессия поднята");

        if let Some(ev) = outcome.evicted_link_id {
            resource_links.remove(&ev);
            keys.remove(&ev);
            evictions += 1;
        }

        let dk = registry
            .derived_key(&outcome.link_id)
            .expect("сессия только что зарегистрирована");
        keys.insert(outcome.link_id, *dk);
        resource_links.insert(
            outcome.link_id,
            ResourceLinkContext::new(dk, outcome.link_id, LinkRole::Responder),
        );
    }

    // Фаза 2 — на КАЖДОМ выжившем Link'е набить байтовый бюджет мелкими
    // объявлениями. Это форма нападения, максимизирующая РАЗМЕТКУ (много
    // частей), а не форма, максимизирующая объявленные тела. Каждое ADV идёт
    // тем же `on_link_packet`, что боевой приём.
    let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
    let mut accepted_total = 0u64;
    let mut refused_total = 0u64;
    let live_ids: Vec<[u8; 16]> = resource_links.keys().copied().collect();
    for (link_no, link_id) in live_ids.iter().enumerate() {
        let dk = keys[link_id];
        let rctx = resource_links.get_mut(link_id).expect("живой Link");
        for adv_no in 0..MAX_INCOMING_RESOURCES {
            let adv = advertisement(each, link_no as u8, adv_no as u8);
            let sealed =
                min_crypto::seal_link(&dk, link_id, LinkRole::Initiator.tx_dir(), 0, &adv.pack(0));
            let r = rctx.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            accepted_total += r.accepted;
            refused_total += r.refused_oversize + r.refused_sessions + r.refused_bytes;
        }
    }

    // Пик одновременных: живые приёмники по всем живым Link'ам.
    let live_links = resource_links.len();
    let live_receivers: usize = resource_links.values().map(|c| c.incoming_count()).sum();
    let declared: usize = resource_links
        .values()
        .map(|c| c.incoming_declared_bytes())
        .sum();
    let markup = markup_bytes_for(declared, SDU);

    println!("== достижимость произведения через живой узел ==");
    println!("MAX_RESPONDER_LINKS      : {MAX_RESPONDER_LINKS}");
    println!("LR-флуд                  : {flood} ({MAX_RESPONDER_LINKS} + {EXTRA})");
    println!("LP отправлено            : {}", *sent.lock().unwrap());
    println!("вытеснений               : {evictions}");
    println!("accept всего (счётчик)   : {accepted_total}");
    println!("отказов (все причины)    : {refused_total}");
    println!("живых Link'ов            : {live_links}");
    println!("живых приёмников         : {live_receivers}");
    println!(
        "объявлено байт           : {declared} ({:.2} МиБ)",
        declared as f64 / 1048576.0
    );
    println!(
        "разметка (формула)       : {markup} Б ({:.1} МиБ)",
        markup as f64 / 1048576.0
    );

    // Справка об исполнении: без неё ноль ниже неотличим от «прибор не
    // прогнал путь». На каждый LR обязан уйти LP.
    assert_eq!(
        *sent.lock().unwrap(),
        flood,
        "не на каждый LR ушёл LinkProof — handshake-путь исполнён не полностью"
    );
    // Реестр встаёт РОВНО в потолок и держит его под продолжающимся флудом.
    assert_eq!(
        registry.responder_len(),
        MAX_RESPONDER_LINKS,
        "реестр не зафиксировался на потолке"
    );

    // Главное число: столько непрошеных приёмников СОСУЩЕСТВУЕТ у живого узла.
    // Сегодня — все до одного (256 Link'ов × 144 приёмника), потому что
    // глобального бюджета нет; per-Link кап каждый из них пропускает.
    let expected = MAX_RESPONDER_LINKS * MAX_INCOMING_RESOURCES;
    assert_eq!(
        live_links, MAX_RESPONDER_LINKS,
        "живых Link'ов {live_links}, а не {MAX_RESPONDER_LINKS} — реестр не в потолке"
    );
    assert_eq!(
        live_receivers, expected,
        "сосуществует {live_receivers} приёмников из {expected} — если меньше, \
         посылка слайса ослаблена; если этот assert покраснел ПОСЛЕ постройки \
         бюджета — правится ЗАМЕР, это приёмка лечения"
    );
    // Разметка достижима и совпадает с независимым замером стоимости
    // (link_markup_budget: 154.9 МиБ), с точностью до нижней границы формулы.
    assert!(
        markup >= 140 * 1024 * 1024,
        "разметка {markup} Б < 140 МиБ — произведение через живой узел \
         недостижимо в ожидаемом объёме, посылка слайса под вопросом"
    );
    // Ни один приёмник не должен упереться в бюджет БАЙТ: каждый на своём
    // Link'е один и укладывается в MAX_INCOMING_BYTES. Отказы, если и есть, —
    // не по байтам (это подтверждает, что 256 сессий держатся именно числом
    // Link'ов, а не тем, что байтовый кап их срезал).
    assert!(
        declared <= live_links * MAX_INCOMING_BYTES,
        "объявленные байты превысили сумму per-Link бюджетов — сцена сломана"
    );
}

/// Кап держит произведение И не течёт при вытеснении.
///
/// Две руки, различающиеся ОДНИМ рычагом — возвращается ли бюджет на смерти
/// Link'а (то, что `node.rs` делает в `forget_link_satellites`). Это
/// исполняемая пред-регистрация самого опасного места слайса:
///
/// · **рука `with_release`** (боевая) — `level` бюджета отслеживает живую
///   карту: принято ≈ cap, и `level == Σ живых declared`;
/// · **рука `without_release`** (контрфакт) — бюджет НЕ возвращается на
///   вытеснение. `level` НЕ уходит выше капа (его держит `can_admit` ПЕРЕД
///   списанием), а **застревает НА капе**, пока живая карта пустеет: байты
///   вытесненных Link'ов остаются занятыми навсегда, и новые легитимные Link'и
///   голодают — их ADV отвергаются полным бюджетом. Ровно та утечка, что
///   превратила бы потолок в постоянный отказ ценой 256 пакетов по 94 Б.
///
/// Контрфакт обязан показать утечку — иначе рука `with_release` ничего не
/// доказывает (оба зелёных значили бы, что возврат ни на что не влияет).
/// ⚠️ Пред-регистрация была переписана замером: сначала ждал `level > cap`,
/// но `can_admit` гейтит до списания — `level` физически не превышает cap.
/// Утечка не в «поле выше капа», а в «поле застряло, карта голодает».
#[tokio::test]
async fn a_cap_holds_the_product_and_does_not_leak_when_the_registry_evicts() {
    // Кап заведомо ниже произведения (2 ГиБ) и ниже даже одного полного Link'а
    // × 8, чтобы вытеснение реально происходило под нагрузкой.
    const CAP: usize = 64 * 1024 * 1024;

    async fn run_arm(cap: usize, release_on_evict: bool) -> (usize, usize, u64) {
        let clock = Clock::real();
        let responder = PrivateIdentity::generate();
        let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
        let sent = Arc::new(Mutex::new(0usize));
        let transport = MockTransport { sent: sent.clone() };
        let mut registry = LinkRegistry::new();
        let mut resource_links: HashMap<[u8; 16], ResourceLinkContext> = HashMap::new();
        let mut keys: HashMap<[u8; 16], [u8; 64]> = HashMap::new();
        let mut budget = GlobalRxBudget::new(cap);

        let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
        let flood = MAX_RESPONDER_LINKS + 64;
        let mut refused_global = 0u64;

        for link_no in 0..flood {
            let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
            let outcome = handle_incoming_link_request(
                clock,
                &built.lr,
                &responder,
                &dest,
                None,
                &transport,
                from_addr(),
                &mut registry,
            )
            .await
            .expect("LR наш");

            if let Some(ev) = outcome.evicted_link_id {
                if let Some(victim) = resource_links.remove(&ev) {
                    // node.rs делает это в forget_link_satellites; контрфакт —
                    // «забыли вернуть».
                    if release_on_evict {
                        budget.release(victim.incoming_declared_bytes());
                    }
                    let _ = victim.incoming_count();
                }
                keys.remove(&ev);
            }

            let dk = registry.derived_key(&outcome.link_id).expect("ключ сессии");
            keys.insert(outcome.link_id, *dk);
            let mut rctx =
                ResourceLinkContext::new(dk.clone(), outcome.link_id, LinkRole::Responder);
            // Набить бюджет этого Link'а мелкими объявлениями через боевой
            // budgeted-путь: глобальный кап решает, сколько из них примут.
            for adv_no in 0..MAX_INCOMING_RESOURCES {
                let adv = advertisement(each, link_no as u8, adv_no as u8);
                let sealed = min_crypto::seal_link(
                    &dk,
                    &outcome.link_id,
                    LinkRole::Initiator.tx_dir(),
                    0,
                    &adv.pack(0),
                );
                let r =
                    rctx.on_link_packet_budgeted(RESOURCE_ADV_CONTEXT, &sealed, 0.0, &mut budget);
                refused_global += r.refused_global;
            }
            resource_links.insert(outcome.link_id, rctx);
        }

        let live_declared: usize = resource_links
            .values()
            .map(|c| c.incoming_declared_bytes())
            .sum();
        (budget.level(), live_declared, refused_global)
    }

    let (with_level, with_declared, with_refused) = run_arm(CAP, true).await;
    let (without_level, without_declared, _without_refused) = run_arm(CAP, false).await;

    println!("== кап держит и не течёт ==");
    println!("cap                          : {CAP}");
    println!("рука with_release  level     : {with_level}");
    println!("рука with_release  живьём    : {with_declared}");
    println!("рука with_release  отказов   : {with_refused}");
    println!("рука without_release level   : {without_level}");
    println!("рука without_release живьём  : {without_declared}");

    // Боевая рука: `level` бюджета НЕ выше капа (его держит `can_admit`) и
    // сошёлся с фактической суммой по карте — инкрементальное поле не
    // разошлось (тот же инвариант, что стережёт `reconcile` в node.rs).
    assert!(
        with_level <= CAP,
        "бюджет выше капа ({with_level} > {CAP}) — учёт сломан"
    );
    assert_eq!(
        with_level, with_declared,
        "level {with_level} разошёлся с картой {with_declared} — поле соврало"
    );
    // Кап реально срезал произведение: живьём принято на два порядка меньше
    // 2 ГиБ, и узел ПРОДОЛЖАЕТ обслуживать (живая нагрузка ≈ cap, не ноль).
    assert!(
        with_declared <= CAP,
        "живьём {with_declared} > cap {CAP}: кап не сработал"
    );
    assert!(
        with_declared >= CAP / 2,
        "с возвратом узел обязан держать живую нагрузку ≈ cap, а держит {with_declared}"
    );
    assert!(
        with_refused > 0,
        "ни одного отказа по глобальному бюджету — кап не включился"
    );

    // Контрфакт: `level` НЕ выше капа (can_admit), но ЗАСТРЯЛ на нём при
    // пустеющей карте — поле разошлось с картой ВВЕРХ. Это и есть утечка,
    // которую чинит release в forget_link_satellites.
    assert!(
        without_level > without_declared,
        "контрфакт не показал утечку: поле {without_level} = карта {without_declared}, \
         значит возврат ни на что не влияет и рука with_release ничего не доказывает"
    );
    // Следствие утечки — голод: новые легитимные Link'и почти ничего не
    // принимают, потому что бюджет застрял на байтах давно вытесненных.
    assert!(
        without_declared < with_declared,
        "без возврата живая нагрузка обязана быть МЕНЬШЕ ({without_declared} \
         не меньше {with_declared}) — узел голодает от застрявшего бюджета"
    );
}
