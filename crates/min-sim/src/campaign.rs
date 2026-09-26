// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S1: **многосидовая кампания** — развёртка сценария по seed'ам и
//! (опционально) по одному параметру, с медианой и разбросом.
//!
//! ## Зачем
//!
//! Полного детерминизма у прогона нет и не будет: крипто-слой узла тянет
//! `OsRng` (red-line, см. crate-доки, `SIM-DET-RNG`), поэтому повтор ТОГО ЖЕ
//! seed'а даёт разброс доставки в единицы процентов. Практическое следствие
//! было хуже, чем «числа шумят»: **любое сравнение «до/после» ничего не
//! доказывало** — эффект правки тонул в шуме одного прогона. Кампания даёт
//! точке кривой выборку и разброс, и только после этого дельта становится
//! утверждением.
//!
//! ## Контракт
//!
//! `campaign.json` версионируется [`CAMPAIGN_SCHEMA_VERSION`] — отдельно от
//! [`crate::trace::SCHEMA_VERSION`] (одиночный прогон) и
//! [`crate::scenario_file::SCENARIO_SCHEMA_VERSION`] (вход). Три контракта
//! меняются независимо; связывание их одной константой уже однажды стоило бы
//! правки всех сценариев (урок P0.1).
//!
//! Перцентили — nearest-rank, как в [`crate::LatencyStats`]: без
//! интерполяции, чтобы каждое напечатанное число было реально наблюдённым
//! прогоном, а не средним между двумя.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::trace::SummaryJson;

/// Версия схемы `campaign.json`.
///
/// - `1` — S1: точки развёртки × seed'ы, метрики плоскими ключами.
pub const CAMPAIGN_SCHEMA_VERSION: u32 = 1;

/// Сводка по одной метрике внутри точки развёртки.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Aggregate {
    /// Число прогонов в выборке.
    pub n: u64,
    /// Nearest-rank: при чётной выборке — нижний из двух центральных
    /// (без интерполяции, число реально наблюдалось в прогоне).
    pub median: f64,
    /// Нижний квартиль — вместе с `p75` даёт межквартильный разброс.
    pub p25: f64,
    pub p75: f64,
    pub min: f64,
    pub max: f64,
}

impl Aggregate {
    /// Агрегат выборки; `None` — пустая выборка.
    pub fn from_samples(samples: &[f64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let nearest_rank = |p: u64| -> f64 {
            let n = sorted.len() as u64;
            let rank = (p * n).div_ceil(100).max(1);
            sorted[(rank - 1) as usize]
        };
        Some(Self {
            n: sorted.len() as u64,
            median: nearest_rank(50),
            p25: nearest_rank(25),
            p75: nearest_rank(75),
            min: sorted[0],
            max: sorted[sorted.len() - 1],
        })
    }

    /// Разброс относительно медианы, %. Отвечает на главный вопрос кампании:
    /// «дельта, которую я вижу, больше собственного шума прогона?».
    pub fn spread_pct(&self) -> f64 {
        if self.median.abs() < f64::EPSILON {
            return 0.0;
        }
        (self.max - self.min) / self.median.abs() * 100.0
    }
}

/// Метрики одного прогона плоскими ключами (стабильный контракт
/// `campaign.json`). Плоская карта, а не типизированная структура, потому что
/// набор метрик расширяется чаще, чем меняется форма файла.
pub fn metrics_of(summary: &SummaryJson) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: f64| {
        m.insert(k.to_string(), v);
    };

    if let Some(e2e) = &summary.e2e {
        put("e2e.sent", e2e.sent as f64);
        put("e2e.delivered", e2e.delivered as f64);
        put("e2e.failed", e2e.failed as f64);
        // Молчаливые потери: ни доставки, ни признанного узлом отказа
        // (P0.3). Считается здесь, а не берётся из отчёта, потому что это
        // производная величина — но именно она интересна пользователю.
        put(
            "e2e.silent",
            e2e.sent
                .saturating_sub(e2e.delivered)
                .saturating_sub(e2e.failed) as f64,
        );
        // SIM-PROBE-NOT-A-RELIABILITY-SCENE: у зондов доставка 0.000 по
        // постановке, и в сводке она стояла в одной колонке с настоящей —
        // читалась как провал сети. Не отдаём числа вовсе: пустая клетка
        // честнее нуля, которому нечего означать. Взамен — явный
        // различитель, чтобы «нет числа» не спутали с «прогон не дал данных».
        if summary.delivery_is_metric {
            put("e2e.delivery_ratio", e2e.delivery_ratio);
        } else {
            put("e2e.delivery_not_a_metric", 1.0);
        }
        if let Some(l) = e2e.latency {
            put("e2e.p50_ms", l.p50_ms as f64);
            put("e2e.p95_ms", l.p95_ms as f64);
            put("e2e.max_ms", l.max_ms as f64);
        }
    }

    put("transport.delivered", summary.transport.delivered as f64);
    put("transport.lost", summary.transport.lost as f64);
    put(
        "transport.bytes_on_wire",
        summary.transport.bytes_on_wire as f64,
    );

    // `SIM-COVERAGE-MATRIX` дал классификатор передач по механизму
    // (plaintext-байт `context`), но в кампанию он не выводился — медиану по
    // «сколько ADV/RCL/ICL ушло» брать было нечем, и разбор `PKT-F20` держался
    // на одиночных прогонах. Ключи динамические: печатаем только те механизмы,
    // которые сцена реально исполняет, — пустая клетка остаётся отсутствием
    // ключа, а не нулём (ноль читался бы как «механизма не было»).
    //
    // Имя ключа берётся из serde-представления `PktCtx`, а не из своей
    // таблицы: у имён механизмов уже есть единственный источник (он же
    // пинится тестом ndjson-формы), и вторая таблица разошлась бы с ним молча.
    for (ctx, n) in &summary.transport.tx_by_ctx {
        if let Ok(serde_json::Value::String(name)) = serde_json::to_value(ctx) {
            put(&format!("ctx.{name}"), *n as f64);
        }
    }

    if let Some(md) = &summary.medium {
        put("medium.busy_mean", md.busy_fraction_mean);
        put("medium.busy_max", md.busy_fraction_max);
        put("medium.collision_rate", md.collision_rate);
        put("medium.collisions", md.collisions as f64);
        put("medium.queue_drops", md.queue_drops as f64);
        put("medium.airtime_ms", md.airtime_ms as f64);
        put("medium.deferral_ms", md.deferral_ms as f64);
        put("medium.tx_frames", md.tx_frames as f64);
        put(
            "medium.announce_share_pct",
            md.airtime_share_pct
                .get(&crate::trace::PktClass::Announce)
                .copied()
                .unwrap_or(0.0),
        );
        // `SIM-FIND-13-S4`: разбор эфира по классам и механизмам — медианой по
        // seed'ам, а не разбором одиночного `--trace packets`. Аргумент «две
        // трети радио плотной сцены суть 6.9-КБ связки ключей» держался ровно
        // на таком одиночном разборе: величина есть, различителя в кампании
        // нет, и «стало лучше» проверить было нечем.
        //
        // Ключи динамические по той же причине, что у `ctx.*`: отсутствие
        // ключа = механизм в эфир не выходил, ноль = выходил и не набрал
        // процента. Отсюда же и разные семантики соседних ключей, которые
        // легко перепутать, — они НЕ синонимы:
        //   `medium.announce_share_pct` — класс Announce, есть ВСЕГДА (0.0
        //       когда announce не было). Его читают гейт и `run_campaign`;
        //   `air.announce_pct`          — тот же класс, но ключа нет, если
        //       announce не выходил в эфир;
        //   `airctx.announce_pct`       — только ПЕРИОДИЧЕСКИЙ анонс; ответ на
        //       path-request лежит отдельно, в `airctx.path_response_pct`.
        for (class, pct) in &md.airtime_share_pct {
            if let Ok(serde_json::Value::String(name)) = serde_json::to_value(class) {
                put(&format!("air.{name}_pct"), *pct);
            }
        }
        for (ctx, pct) in &md.airtime_share_by_ctx_pct {
            if let Ok(serde_json::Value::String(name)) = serde_json::to_value(ctx) {
                put(&format!("airctx.{name}_pct"), *pct);
            }
        }
    }

    let sum = |f: fn(&min_node::MetricsSnapshot) -> u64| -> f64 {
        summary.node_metrics.iter().map(f).sum::<u64>() as f64
    };
    // `LINK-BUDGET-PRODUCT`: у пикового датчика агрегат по узлам — МАКСИМУМ,
    // а не сумма. Сумма пиков разных узлов не является ничьим пиком и растёт
    // просто от числа узлов в сцене, то есть отвечала бы на другой вопрос.
    let peak = |f: fn(&min_node::MetricsSnapshot) -> u64| -> f64 {
        summary.node_metrics.iter().map(f).max().unwrap_or(0) as f64
    };
    // `SIM-GATE-LOAD-SENSITIVITY`: различитель «потеряла сеть» ↔ «потерял
    // прибор». `e2e.delivered` считает харнес, сматчив маркер; `node.lxmf_rx`
    // считает САМ узел в `emit()` до `try_send`. Расхождение пары означает,
    // что событие доставки не доехало до харнеса — bounded events-полоса
    // (`EVENT_CHANNEL_CAP`) переполнилась и `try_send` его выбросил
    // (`node.events_dropped`). Без этой пары просевшая доставка читается как
    // «сеть не смогла», хотя сеть смогла, а сосчитать не смогли мы.
    put("node.lxmf_rx", sum(|s| s.rx));
    put("node.events_dropped", sum(|s| s.dropped));
    put("node.announce_rx", sum(|s| s.announce_rx));
    put(
        "node.announce_rx_rate_limited",
        sum(|s| s.announce_rx_rate_limited),
    );
    put("node.announce_tx_capped", sum(|s| s.announce_tx_capped));
    put(
        "node.announce_relay_fanout",
        sum(|s| s.announce_relay_fanout),
    );
    put("node.path_evictions", sum(|s| s.path_evictions));
    // `LINK-PQ-DELIVERY-LEGS`: what the upgrade on every leg costs a scene,
    // split by outcome. A slower first contact is either the upgrade's bytes
    // or its failures and their retries, and only this split tells which.
    put("pq.started", sum(|s| s.link_pq_upgrade_started));
    put("pq.ok", sum(|s| s.link_pq_upgrade_ok));
    put("pq.announce_resent", sum(|s| s.link_pq_announce_resent));
    put(
        "pq.announce_not_admitted",
        sum(|s| s.link_pq_announce_not_admitted),
    );
    put(
        "pq.failed_announce_unacked",
        sum(|s| s.link_pq_failed_announce_unacked),
    );
    put("pq.failed_timeout", sum(|s| s.link_pq_failed_timeout));
    put(
        "pq.failed_link_closed",
        sum(|s| s.link_pq_failed_link_closed),
    );
    put(
        "pq.failed_resource_rx",
        sum(|s| s.link_pq_failed_resource_rx),
    );
    put(
        "pq.failed_budget_anon",
        sum(|s| s.link_pq_failed_budget_anon),
    );
    put(
        "pq.failed_budget_peer",
        sum(|s| s.link_pq_failed_budget_peer),
    );
    put(
        "pq.failed_budget_known",
        sum(|s| s.link_pq_failed_budget_known),
    );
    put(
        "pq.failed_budget_anon_global",
        sum(|s| s.link_pq_failed_budget_anon_global),
    );
    put(
        "pq.failed_budget_known_global",
        sum(|s| s.link_pq_failed_budget_known_global),
    );
    put("pq.ticket_unknown", sum(|s| s.link_pq_ticket_unknown));
    put("pq.ticket_known", sum(|s| s.link_pq_ticket_known));
    put(
        "pq.classic_ratchet_drop",
        sum(|s| s.link_pq_classic_ratchet_drop),
    );
    // PKT-F7: пакеты, порождённые watchdog'ом Resource'а (пере-REQ приёмника +
    // повтор ADV отправителя). Счётчик в `MetricsSnapshot` был с S1b, но в
    // кампанию не выводился — а именно он отвечает на вопрос «сработал ли
    // механизм», отдельно от вопроса «помогло ли это доставке».
    put("node.resource_retransmits", sum(|s| s.resource_retransmits));
    // PKT-F1: сработал ли механизм починки одноразового proof'а, и сколько раз
    // стук нашёл живой TIME_WAIT-след. Стуки без эха = стучали в пустоту.
    put(
        "node.resource_proof_knocks",
        sum(|s| s.resource_proof_knocks),
    );
    put(
        "node.resource_proof_echoes",
        sum(|s| s.resource_proof_echoes),
    );
    // PKT-F20: разложение `RESOURCE_REQ` по причине. На проводе оба — контекст
    // 0x03, и `PktCtx::ResourceReq` их складывает; разделение отличает «дорого
    // из-за ретрансмитов» от «дорого из-за простоя целыми окнами».
    put(
        "node.res_req_timeout",
        sum(|s| s.resource_rx_timeout_requests),
    );
    put(
        "node.res_req_window",
        sum(|s| s.resource_rx_window_requests),
    );
    // PKT-F20: отказы приёма и убитые ими наши передачи. Resume нет, поэтому
    // каждый отказ = тело едет заново с нуля. Расхождение пары = RCL потерялся
    // (он «выстрелил и забыл»).
    put("node.res_rx_gave_up", sum(|s| s.resource_rx_gave_up));
    put("node.res_tx_rejected", sum(|s| s.resource_tx_rejected));
    // PKT-F20: разложение `ctx.resource_adv` без остатка — «начали передачу»
    // против «повторили объявление». ADV = 10 на одно сообщение читается
    // двояко, и различаются эти два случая разными дефектами.
    put("node.res_tx_started", sum(|s| s.resource_tx_started));
    put(
        "node.res_tx_readvertised",
        sum(|s| s.resource_tx_readvertised),
    );
    // SIM-FIND-13-S3: исходы подтяжки PQ-бандла. Раздельно по фазе смерти —
    // «Link не поднялся» и «бандл не доехал» лечатся разными механизмами, и
    // сумма их скрывала бы, какой из двух в сцене работает.
    put("node.pq_pull_started", sum(|s| s.pq_bundle_pull_started));
    put(
        "node.pq_pull_requested",
        sum(|s| s.pq_bundle_pull_requested),
    );
    put("node.pq_req_rx", sum(|s| s.pq_bundle_request_rx));
    put("node.pq_req_served", sum(|s| s.pq_bundle_request_served));
    put("node.pq_pull_bound", sum(|s| s.pq_bundle_pull_bound));
    put(
        "node.pq_pull_timeout_handshake",
        sum(|s| s.pq_bundle_pull_timeout_handshake),
    );
    put(
        "node.pq_pull_timeout_transfer",
        sum(|s| s.pq_bundle_pull_timeout_transfer),
    );
    put(
        "node.pq_parts_discarded",
        sum(|s| s.pq_bundle_parts_discarded),
    );
    put(
        "node.pq_parts_expected",
        sum(|s| s.pq_bundle_parts_expected),
    );
    // `BUNDLE-B-LAZY-PULL`: цена слайса в машинной форме. Офлайн-конверт не
    // собрался ИМЕННО из-за отсутствия пре-ключа адресата — отдельно от «ноды
    // нет» и «пути к ноде нет». Без разложения ноль здесь читался бы как
    // «такого не бывает», а не как «различить нечем».
    put(
        "node.offline_seal_no_prekey",
        sum(|s| s.offline_seal_no_prekey),
    );
    // `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY` (`f36d4f4`): остальные четыре
    // причины отказа офлайн-плеча. До этого коммита счётчик был ровно один, и
    // его ноль читался как «плечо не отказывало», хотя отказать оно могло
    // четырьмя другими способами.
    //
    // ⚠️ Разложение ИСКЛЮЧАЮЩЕЕ: `offline_target` — линейная цепочка `?`, она
    // считает ПЕРВУЮ блокирующую причину, а не все отсутствующие
    // пререквизиты. Следствие для чтения отчёта: до `no_prekey` сцена
    // дотягивается, только когда все ранние пререквизиты на месте — нода
    // настроена, слышна, хранит почту, адресат известен. Ноль в ПОЗДНЕЙ
    // клетке при ненулевой ранней означает «до неё не дошли», а не «этого не
    // бывает». Это работа разложения, а не его поломка.
    //
    // Сумма пяти НЕ обязана сходиться с `offline_wait_surfaced`: наружу
    // `WaitingForPeer` выдаёт только delivery-тик, а отказ на истечении
    // establish-TTL считается здесь и молчит там.
    //
    // ⚠️ ЗАМЕРЕНО при заведении (2026-08-24, 2 seed'а на сцену): на
    // `propagation_offline` и `meet_then_offline` — единственных двух сценах
    // с офлайн-плечом — все пять клеток НУЛИ. Значит в кампании это
    // **трипвайр, а не покрытие**, и выдавать его за покрытие нельзя;
    // доказательство работоспособности разложения — шесть рук в
    // `min-node/tests/offline_wait_user_surface.rs`, а не эти нули.
    //
    // Но нули тут ПРАВДИВЫЕ, и различитель для этого есть прямо в отчёте:
    // у обеих сцен `e2e.delivery_ratio = 1.000` и `offline_wait_surfaced = 0`,
    // то есть плечо собралось и отказывать было нечему. Если когда-нибудь
    // доставка просядет, а все пять останутся нулями — вот тогда это
    // сломанный прибор, а не отсутствие отказов.
    put("node.offline_seal_no_node", sum(|s| s.offline_seal_no_node));
    put(
        "node.offline_seal_node_unreachable",
        sum(|s| s.offline_seal_node_unreachable),
    );
    put(
        "node.offline_seal_node_declines",
        sum(|s| s.offline_seal_node_declines),
    );
    put(
        "node.offline_seal_recipient_unknown",
        sum(|s| s.offline_seal_recipient_unknown),
    );
    // `PREKEY-NO-USER-SURFACE`: сколько раз наружу ушло «письмо ждёт
    // адресата». Шире строки выше: та считает ОДНУ из пяти причин отказа
    // плеча, а на сцене без propagation-ноды стоит другая (`NoNode`) — и до
    // этого числа кампания её вообще не видела.
    put(
        "node.offline_wait_surfaced",
        sum(|s| s.offline_wait_surfaced),
    );
    // PKT-F16: окна ожидания LinkProof, истёкшие впустую. Отделяет «дальний
    // handshake отвалился по дедлайну» от «пакет потерялся» — снаружи оба
    // выглядят одинаково, а лечатся по-разному.
    put("node.lp_timeout", sum(|s| s.link_proof_timeout));
    // `QUEUE-1`: оппортунистические отправки, ПОТЕРЯННЫЕ (не придержанные).
    // Две причины разведены намеренно: переполнение очереди к живому пиру и
    // уничтожение очереди по потере пути лечатся по-разному, а суммой они
    // неотличимы. У этих потоков (kp_req, Welcome, первое app-сообщение
    // группы) повтора нет вообще, поэтому ноль здесь — это утверждение, и он
    // обязан быть измеренным, а не отсутствием прибора.
    put(
        "node.opp_dropped_overflow",
        sum(|s| s.opportunistic_dropped_overflow),
    );
    put(
        "node.opp_dropped_no_path",
        sum(|s| s.opportunistic_dropped_no_path),
    );
    // `DELIVERY-REDRIVE-POLICY`: re-drive очереди по announce'у пира,
    // разложенный по тому, было ли ACK-окно строки ещё открыто. Различает руки
    // политики именно вторая половина: узкая рука её не подтягивает. Ноль в
    // `ack_window` = руки на этой сцене неотличимы, и «дельты нет» тогда
    // означает «сравнивать было нечего», а не «широкий захват безвреден».
    put("node.redrive_backoff", sum(|s| s.delivery_redrive_backoff));
    put(
        "node.redrive_ack_window",
        sum(|s| s.delivery_redrive_ack_window),
    );
    // `QUEUE-2`: кадры, отброшенные самими транспортами на переполненных
    // очередях. Отвечает на «линк захлебнулся» отдельно от «соседей нет» —
    // без этого числа `sent == 0` в логах означало и то, и другое.
    put(
        "node.transport_dropped_frames",
        sum(|s| s.transport_dropped_frames),
    );
    // `QUEUE-3`: сообщения, вытесненные из быстрой RAM-очереди 1-1 по капу.
    // Счётчик жил в `Metrics`/`MetricsSnapshot` с самого слайса, но в кампанию
    // не выводился — то есть цена капа (задержка с миллисекунд до периода
    // `outbox_tick`) в отчётах не появлялась вообще. Ровно так же прятались
    // BLE-дропы до `QUEUE-2`: ноль-по-умолчанию неотличим от ноля-измеренного.
    put(
        "node.pending_secure_send_evicted",
        sum(|s| s.pending_secure_send_evicted),
    );
    // `LINK-COUNT-UNCAPPED`: непрошеные Link-сессии, вытесненные по капу.
    // Отвечает на «сцена упёрлась в потолок непрошеных сессий» отдельно от
    // «Link отвалился по молчанию»: снаружи оба выглядят как оборванный Link,
    // а лечатся разным — первое капом, второе таймаутами.
    put(
        "node.responder_links_evicted",
        sum(|s| s.responder_links_evicted),
    );
    // `RES-INCOMING-UNCAPPED`: три отказа входящего Resource'а, разложенные по
    // причине. Разложение обязательно, а не украшение: три потолка закрывают
    // РАЗНЫЕ нападения (объявленный размер / число сессий / бюджет байт), и
    // сложенные в одно число они не отвечают ни на один вопрос — ровно
    // ловушка 18. Разложенные — отвечают, какой из трёх сработал.
    //
    // Зачем в кампанию: сцена `prop_fanout_concurrency.toml` — единственная,
    // где потолок числа сессий может сработать на ЧЕСТНОЙ нагрузке, а не на
    // подложенной. Без этих трёх «доставка просела» неотличимо от «её срезал
    // наш собственный кап», и разбор уходит в сеть вместо разбора потолка.
    put(
        "node.resource_rx_refused_oversize",
        sum(|s| s.resource_rx_refused_oversize),
    );
    put(
        "node.resource_rx_refused_sessions",
        sum(|s| s.resource_rx_refused_sessions),
    );
    put(
        "node.resource_rx_refused_bytes",
        sum(|s| s.resource_rx_refused_bytes),
    );
    // `LINK-BUDGET-PRODUCT`: приёмная пара к трём отказам выше и два «толстых»
    // числа. Ноль отказов сам по себе не отличает «потолок не сработал» от
    // «до потолка никто не дошёл», а имея только байты тел, читатель померит
    // бюджет по телам и не заметит, что разметка съедена на два порядка
    // раньше (замер: 154.9 МиБ разметки против 2 ГиБ тел на 256 Link'ах).
    put("node.resource_rx_accepted", sum(|s| s.resource_rx_accepted));
    put(
        "node.resource_rx_markup_bytes_max",
        peak(|s| s.resource_rx_markup_bytes_max),
    );
    put(
        "node.resource_rx_declared_bytes_max",
        peak(|s| s.resource_rx_declared_bytes_max),
    );
    // `LINK-BUDGET-PRODUCT`: отказы глобального бюджета и страж честности
    // поля. `drift` агрегируем МАКСИМУМОМ (peak): любой узел с ненулевым
    // drift — сигнал бага, и сумма размыла бы его среди нулей соседей.
    put(
        "node.resource_rx_refused_global",
        sum(|s| s.resource_rx_refused_global),
    );
    put(
        "node.resource_rx_budget_drift",
        peak(|s| s.resource_rx_budget_drift),
    );
    // `COLD-START-STALL-UNDER-LOSS`: handshake'и, снятые по исчерпанию
    // ретрансмитов стадии, а не по 30-секундному TTL. Это и есть различитель
    // двух рук: с `handshake_fail_fast=false` счётчик обязан остаться нулём,
    // и без него «сессия не поднялась» в обеих руках выглядит одинаково.
    put("node.ratchet_hs_exhausted", sum(|s| s.ratchet_hs_exhausted));
    // `PROP-PEER-SYNC-INSTRUMENT`: исходы приёма конверта на нодах сцены.
    // Сумма по узлам читается однозначно, пока сцена устроена так, что каждый
    // приём делает известная роль: в `prop_peer_*` A принимает от S, B — от A.
    // Отказы по штампу и допуску (решение F2) у B — это тела пира: другого
    // загружающего у B в этих сценах нет. Для разбора одного прогона —
    // `node_metrics[i]` в `summary.json`.
    put("node.prop_ingest_stored", sum(|s| s.prop_ingest_stored));
    put(
        "node.prop_ingest_duplicate",
        sum(|s| s.prop_ingest_duplicate),
    );
    put(
        "node.prop_ingest_refused_stamp",
        sum(|s| s.prop_ingest_refused_stamp),
    );
    put(
        "node.prop_ingest_refused_admission",
        sum(|s| s.prop_ingest_refused_admission),
    );
    // `PROP-PEER-SYNC-DRIVER`: решения драйвера синка на стороне A. В сценах
    // `prop_peer_*` толкает только A (у B и C очередь пуста до первого тела),
    // поэтому сумма по узлам читается как «сколько сделала A» — до тех пор,
    // пока сцена такова. Разбор одного прогона — `node_metrics[i]`.
    put(
        "node.prop_peer_sync_started",
        sum(|s| s.prop_peer_sync_started),
    );
    put("node.prop_peer_no_path", sum(|s| s.prop_peer_no_path));
    put(
        "node.prop_peer_link_failed",
        sum(|s| s.prop_peer_link_failed),
    );
    put(
        "node.prop_peer_bodies_sent",
        sum(|s| s.prop_peer_bodies_sent),
    );
    put(
        "node.prop_peer_bodies_accepted",
        sum(|s| s.prop_peer_bodies_accepted),
    );
    put(
        "node.prop_peer_bodies_refused",
        sum(|s| s.prop_peer_bodies_refused),
    );
    put("node.prop_peer_throttled", sum(|s| s.prop_peer_throttled));
    // `PROP-OFFER-WIRE`: цена фазы оффера и её выигрыш. `offers_sent` —
    // пакеты, которые фаза добавила; `offer_ids` минус `offer_wanted` — тела,
    // которые она не повезла; `offer_empty` — раунды, оплаченные впустую.
    // `refused` и `timeout` на сценах `prop_peer_*` обязаны остаться нулями:
    // там все ноды говорят `/offer` и все пары взаимны, — ненулевое значит
    // дефект кода, а не свойство сети.
    put(
        "node.prop_peer_offers_sent",
        sum(|s| s.prop_peer_offers_sent),
    );
    put("node.prop_peer_offer_ids", sum(|s| s.prop_peer_offer_ids));
    put(
        "node.prop_peer_offer_wanted",
        sum(|s| s.prop_peer_offer_wanted),
    );
    put(
        "node.prop_peer_offer_empty",
        sum(|s| s.prop_peer_offer_empty),
    );
    put(
        "node.prop_peer_offer_refused",
        sum(|s| s.prop_peer_offer_refused),
    );
    put(
        "node.prop_peer_offer_timeout",
        sum(|s| s.prop_peer_offer_timeout),
    );
    put(
        "node.prop_peer_offers_served",
        sum(|s| s.prop_peer_offers_served),
    );
    put(
        "node.prop_peer_offers_denied",
        sum(|s| s.prop_peer_offers_denied),
    );

    // Средняя степень узла: для геометрических сценариев это и есть
    // плотность толпы — без неё точки развёртки по площади нечитаемы.
    if summary.nodes > 0 {
        put(
            "topology.mean_degree",
            2.0 * summary.edges.len() as f64 / summary.nodes as f64,
        );
    }
    m
}

/// Один прогон внутри точки развёртки.
#[derive(Debug, Clone, Serialize)]
pub struct SeedRun {
    pub seed: u64,
    pub metrics: BTreeMap<String, f64>,
}

/// Точка развёртки: значение sweep-параметра + все её прогоны и агрегаты.
#[derive(Debug, Clone, Serialize)]
pub struct CampaignPoint {
    /// Значение sweep-параметра как строка (`"20"`, `"0.05"`). `None` —
    /// кампания без развёртки, только по seed'ам.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub runs: Vec<SeedRun>,
    pub stats: BTreeMap<String, Aggregate>,
}

impl CampaignPoint {
    /// Собрать точку из прогонов: агрегируется каждая метрика, встреченная
    /// хотя бы в одном прогоне.
    pub fn from_runs(value: Option<String>, runs: Vec<SeedRun>) -> Self {
        let mut keys: Vec<String> = runs
            .iter()
            .flat_map(|r| r.metrics.keys().cloned())
            .collect();
        keys.sort();
        keys.dedup();
        let mut stats = BTreeMap::new();
        for key in keys {
            let samples: Vec<f64> = runs
                .iter()
                .filter_map(|r| r.metrics.get(&key))
                .copied()
                .collect();
            if let Some(agg) = Aggregate::from_samples(&samples) {
                stats.insert(key, agg);
            }
        }
        Self { value, runs, stats }
    }
}

/// Артефакт `campaign.json`.
#[derive(Debug, Clone, Serialize)]
pub struct CampaignJson {
    pub schema_version: u32,
    /// Имя сценария из TOML.
    pub scenario: String,
    /// Развёрнутый параметр (`nodes`, `medium.cw_min`, …); `None` — без
    /// развёртки.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sweep_key: Option<String>,
    /// Seed'ы, общие для всех точек, — сравнение точек идёт на одной выборке.
    pub seeds: Vec<u64>,
    /// Постоянные `--set`-переопределения кампании (для воспроизводимости).
    pub sets: Vec<(String, String)>,
    pub points: Vec<CampaignPoint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_of_empty_is_none() {
        assert!(Aggregate::from_samples(&[]).is_none());
    }

    #[test]
    fn aggregate_nearest_rank_matches_latency_convention() {
        let samples: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        let a = Aggregate::from_samples(&samples).unwrap();
        assert_eq!(a.n, 100);
        assert_eq!(a.median, 50.0);
        assert_eq!(a.p25, 25.0);
        assert_eq!(a.p75, 75.0);
        assert_eq!(a.min, 1.0);
        assert_eq!(a.max, 100.0);
    }

    #[test]
    fn aggregate_handles_unsorted_and_single() {
        let a = Aggregate::from_samples(&[0.9, 0.3, 0.6]).unwrap();
        assert_eq!(a.median, 0.6);
        assert_eq!(a.min, 0.3);
        assert_eq!(a.max, 0.9);
        let one = Aggregate::from_samples(&[0.42]).unwrap();
        assert_eq!(one.median, 0.42);
        assert_eq!(one.p25, 0.42);
        assert_eq!(one.spread_pct(), 0.0);
    }

    /// Ради этого числа кампания и заводилась: «шум прогона» должен быть
    /// напечатан рядом с медианой, иначе дельту не с чем сравнить.
    #[test]
    fn spread_pct_reports_noise_band() {
        let a = Aggregate::from_samples(&[0.90, 1.00, 0.95]).unwrap();
        assert!((a.spread_pct() - 10.526).abs() < 0.01, "{}", a.spread_pct());
        // Нулевая медиана не должна делить на ноль.
        let zeros = Aggregate::from_samples(&[0.0, 0.0]).unwrap();
        assert_eq!(zeros.spread_pct(), 0.0);
    }

    #[test]
    fn point_aggregates_every_metric_seen() {
        let runs = vec![
            SeedRun {
                seed: 1,
                metrics: [("a".to_string(), 1.0), ("b".to_string(), 10.0)]
                    .into_iter()
                    .collect(),
            },
            SeedRun {
                seed: 2,
                // `b` отсутствует — метрика всё равно агрегируется по тому,
                // что есть (прогон без [medium] не должен ронять кампанию).
                metrics: [("a".to_string(), 3.0)].into_iter().collect(),
            },
        ];
        let point = CampaignPoint::from_runs(Some("20".into()), runs);
        assert_eq!(point.stats["a"].n, 2);
        // Чётная выборка: nearest-rank отдаёт НИЖНИЙ из двух центральных —
        // напечатанное число всегда наблюдалось в каком-то прогоне.
        assert_eq!(point.stats["a"].median, 1.0);
        assert_eq!(point.stats["a"].max, 3.0);
        assert_eq!(point.stats["b"].n, 1);
    }

    #[test]
    fn metrics_of_extracts_e2e_and_silent_losses() {
        let summary = SummaryJson {
            schema_version: crate::trace::SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 4,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: crate::trace::TransportSummary {
                delivered: 10,
                lost: 2,
                bytes_on_wire: 100,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
            },
            e2e: Some(crate::WorkloadReport {
                sent: 100,
                delivered: 90,
                delivery_ratio: 0.9,
                latency: crate::LatencyStats::from_samples(&[10, 20, 30]),
                failed: 4,
            }),
            node_metrics: vec![],
            medium: None,
        };
        let m = metrics_of(&summary);
        assert_eq!(m["e2e.delivery_ratio"], 0.9);
        assert_eq!(m["e2e.silent"], 6.0, "100 - 90 - 4 = 6 молчаливых");
        assert_eq!(m["e2e.p95_ms"], 30.0);
        assert!(!m.contains_key("medium.busy_mean"), "без среды — нет ключа");
        assert_eq!(m["topology.mean_degree"], 0.0);
    }

    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: у зонда доставки в сводке нет
    /// вовсе, а вместо неё — явный различитель.
    ///
    /// Без различителя «нет ключа» неотличимо от «прогон не дал e2e-данных»,
    /// и следующий читатель решит, что сцена сломалась. Пустая клетка честнее
    /// нуля только вместе с объяснением, почему она пустая.
    #[test]
    fn probe_scene_reports_no_delivery_ratio_but_says_why() {
        let mut summary = probe_summary();
        summary.delivery_is_metric = false;
        let m = metrics_of(&summary);
        assert!(
            !m.contains_key("e2e.delivery_ratio"),
            "у зонда доставка 0.000 по постановке — числа быть не должно"
        );
        assert_eq!(m["e2e.delivery_not_a_metric"], 1.0);
        // Остальные метрики зонда осмысленны и обязаны остаться: ради них
        // сцена и существует.
        assert_eq!(m["e2e.silent"], 6.0);
        assert_eq!(m["e2e.p95_ms"], 30.0);
    }

    /// Контрфакт к предыдущему: та же сводка с поднятым флагом отдаёт
    /// доставку как обычно. Без этой руки тест выше проходил бы и в случае,
    /// если `delivery_ratio` перестал попадать в метрики вовсе.
    #[test]
    fn normal_scene_still_reports_delivery_ratio() {
        let m = metrics_of(&probe_summary());
        assert_eq!(m["e2e.delivery_ratio"], 0.9);
        assert!(!m.contains_key("e2e.delivery_not_a_metric"));
    }

    fn probe_summary() -> SummaryJson {
        SummaryJson {
            schema_version: crate::trace::SCHEMA_VERSION,
            name: "probe".into(),
            seed: 1,
            nodes: 4,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: crate::trace::TransportSummary {
                delivered: 10,
                lost: 2,
                bytes_on_wire: 100,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
            },
            e2e: Some(crate::WorkloadReport {
                sent: 100,
                delivered: 90,
                delivery_ratio: 0.9,
                latency: crate::LatencyStats::from_samples(&[10, 20, 30]),
                failed: 4,
            }),
            node_metrics: vec![],
            medium: None,
        }
    }
}
