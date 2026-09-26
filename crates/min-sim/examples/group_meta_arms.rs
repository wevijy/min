// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-RESOURCE-FANOUT-UNMEASURED`: сколько кадров стоит групповая
//! мета Resource'ом против нарезки — на сцене из ШЕСТИ, а не на одном грузе.
//!
//! # Вопрос
//!
//! `ROADMAP.md` v0.1 п.3 говорит: «Moving group metadata onto
//! Resource-over-Link costs roughly 14× the packets for a six-member group —
//! a calculation, never a measurement». Число «14×» пришло из снятой
//! `SIM-GROUP-SCENE` и не проверялось ни разу. Замер части 2
//! (`e622a90`) ему противоречит: на ОДНОМ грузе (signed-wire 3148 Б) Resource
//! дал 9 кадров против 16 у нарезки, то есть дешевле, а не дороже.
//!
//! # Прибор (существует БЕЗ правок в узле)
//!
//! * **Какая рука исполнилась.** У обеих рук свой лог в `node.rs`: Resource —
//!   `info!` «групповая мета ушла Resource'ом поверх поднятого Link'а»,
//!   нарезка — `debug!` «групповая мета нарезана» с полем `parts`. Оба
//!   снимаются подписчиком `tracing`, как в `welcome_relay_cost.rs`. Без них
//!   ноль по кадрам руки неотличим от «рука ни разу не исполнилась».
//! * **Сколько кадров ушло в эфир.** `SummaryJson.transport.tx_by_ctx` —
//!   передачи по механизмам, счёт ОДИН РАЗ НА ПЕРЕДАЧУ (широковещание = 1),
//!   то есть именно «пакетов», а не «доставок». Нарезка живёт в `Lxmf`
//!   (`CONTEXT_NONE`), Resource — в `resource_*`.
//! * **Веер.** Число мета-объектов, отправленных владельцем, считается
//!   отдельно (счётчик залпа + число вызовов каждой руки), поэтому
//!   утверждение «веер сокращается» проверяется, а не принимается на веру.
//!
//! # Пред-регистрация чтения (записана ДО первого прогона)
//!
//! `K` = кадров на ОДИН мета-объект у Resource-руки, `S` = то же у нарезки.
//! Отношение `Q = K / S`. Оценка `ROADMAP.md` утверждает `Q ≈ 14`.
//!
//! 1. **`Q >= 7`** (половина оценки и выше) ⇒ оценка «14×» по порядку
//!    величины ПОДТВЕРЖДЕНА: Resource действительно кратно дороже, число в
//!    `ROADMAP.md` можно оставить, уточнив множитель замером.
//! 2. **`Q <= 2`** ⇒ оценка «14×» ОПРОВЕРГНУТА: разница с 14 не в точности
//!    множителя, а в знаке утверждения. Число из `ROADMAP.md` подлежит
//!    снятию, и вместе с ним — довод «Resource слишком дорог».
//! 3. **`2 < Q < 7`** ⇒ оценка завышена, но направление верное: Resource
//!    дороже, просто не в 14 раз. Число заменяется измеренным.
//! 4. **Рука не исполнилась** (счётчик её лога = 0 на всех seed'ах) ⇒ на этой
//!    сцене отношение НЕ СУЩЕСТВУЕТ, и это не ноль: `Q` без знаменателя или
//!    без числителя не число. Исход честный и требует назвать, ЧЕГО не хватает
//!    сцене, чтобы рука исполнилась.
//!
//! Пороги 7 и 2 названы ДО прогона. Они не подбирались под результат: 7 — это
//! «оценка верна хотя бы вдвое», 2 — «Resource не дороже нарезки более чем
//! вдвое», между ними — полоса «дороже, но не как обещано».
//!
//! Отдельно пред-регистрируется проверка утверждения о веере: если число
//! мета-объектов у обеих рук одно и то же (`5` приглашённых × число
//! мета-объектов на приглашённого), то веер входит в `K` и `S` одинаковым
//! множителем и в `Q` сокращается. Если числа мета-объектов разойдутся —
//! утверждение строки бэклога неверно, и это надо сказать.
//!
//! # Замер 2026-09-03 (рамка: главное дерево на `4a0d758`, `min-node` и
//! `min-packet` не правились; три прогона, seed'ы 1..=5 в каждом)
//!
//! **Реализовалось чтение 2: оценка «14×» ОПРОВЕРГНУТА.** Не множителем —
//! знаком: Resource на этой сцене дешевле нарезки, а не дороже.
//!
//! | сцена | `K` (Resource) | `S` (нарезка) | `Q` объект | `Q` байт | `Q` консерв. |
//! |---|---|---|---|---|---|
//! | `mesh6-lan`, прогон 1 | 12.48 | 19.58 | 0.637 | 0.578 | 0.801 |
//! | `mesh6-lan`, прогоны 2 и 3 | 14.29 | 19.58 | 0.730 | 0.676 | 0.792 |
//! | `mesh6-ble`, прогон 2 | 16.64 | 19.72 | 0.844 | 0.779 | 0.906 |
//! | `mesh6-ble`, прогон 3 | 14.99 | 19.66 | 0.763 | 0.689 | 0.933 |
//!
//! Худшее из всех восьми чтений — **`Q = 0.933`**, то есть Resource не
//! дороже нарезки НИ В ОДНОМ. Оценка промахнулась в ~15–24 раза и в другую
//! сторону.
//!
//! «Консервативно» = те же кадры, делённые на ЗАВЕРШЁННЫЕ передачи
//! (`ResourceProof`), а не на заведённые: часть Resource'ов до proof'а не
//! доходит (175 из 190 на `lan`, 191 из 205 на `ble`), и делить на
//! заведённые значило бы записать руке R в актив недосланные кадры.
//!
//! **Механизм различия — два чанка, и оба печатает сам прогон:** нарезка
//! режет по `GROUP_META_FRAG_CHUNK_BYTES` = **208 Б**, Resource — по
//! `LINK_MDU` = **414 Б**. Вдвое: каждый фрагмент нарезки — самостоятельное
//! подписанное и зашифрованное LXMF-сообщение, и 167 Б его накладных
//! (`GROUP_META_FRAG_LXMF_OVERHEAD`, `node.rs:13688`) платятся НА КАЖДЫЙ
//! фрагмент, тогда как Resource платит их один раз на передачу. ARQ и
//! proof (`adv` + `req` + `prf` ≈ 4 кадра на передачу) этого выигрыша не
//! съедают.
//!
//! **Утверждение о веере проверено, а не принято на веру, и оно верно.**
//! Счётчик «пакетов залпа отправлено владельцем» равен **75 на всех четырёх
//! руках с приглашением** — и холодных, и тёплых (15 на seed = 3 залпа × 5
//! приглашённых; у `control-nogroup` приглашения нет, там 0). Веер один и тот
//! же в обеих руках. Причина структурная и видна в коде: выбор R-или-S стоит
//! ОДНИМ `if` ВНУТРИ `send_opportunistic` (`node.rs:14193-14207`), а тот
//! зовётся уже по одному разу на адресата. Множитель 5 стоит выше развилки,
//! то есть входит в `K` и в `S` одинаково и в `Q` сокращается.
//!
//! **Чего `Q` НЕ включает — цена поднятия 1-1 сессии.** Рука R по построению
//! требует Established-сессии (`established_link_id`), и на холодной сцене
//! она не исполняется ни разу. Цена разогрева снята контрольной рукой
//! (`control-nogroup`, всё кроме приглашения): `Ratchet` 135 + `Lrrtt` 25 +
//! `LinkRequest` 25 + `LinkProof` 25 = 210 кадров на 5 seed'ов = **8.4 кадра
//! на участника**, однократно. Разложенная на 7.6 мета-объекта, которые
//! приходятся на участника, она добавляет руке R 1.1 кадра на объект:
//! `Q` растёт с 0.730 до **0.786** (консервативно — до 0.853). Вывод не
//! меняется и на этом чтении.
//!
//! # Границы замера
//!
//! * **Сцена тёплая по построению.** `welcome_relay_mesh6` объявляет
//!   `workload = "none"`, 1-1 сессий в ней нет, и рука R недостижима. Это
//!   ноль СО СПРАВКОЙ ОБ ИСПОЛНЕНИИ, а не «не видно»: `R = 0` на всех 20
//!   прогонах холодных рук (`S-cold` и `ble-S-cold` × 5 seed'ов × 2 прогона)
//!   при **136 434 рассмотренных событиях узла**, причём на тех же прогонах
//!   рука S исполнилась 1073 раза. Счётчик «Resource `start_send` не завёлся»
//!   там тоже 0, то есть отказ не в коллизии, а в отсутствии сессии.
//!   Разогрев (пять 1-1 отправок владельца на 20..28-й секундах) —
//!   единственный рычаг, отделяющий руку R от руки S.
//! * **Адресная книга засеяна** (`known_peers`, все 30 пар) — это условие
//!   АТРИБУЦИИ, а не украшение: ответ на запрос PQ-бандла едет тем же
//!   Resource'ом. С засевом `PqBundleReq = 0` во всех руках, а контрольная
//!   рука даёт **0 resource-кадров**, то есть все `resource_*` в тёплой руке
//!   принадлежат мете. Вычитать не пришлось.
//! * **Обе руки меряются на ОДНОМ прогоне** тёплой сцены (там исполняются
//!   обе: R = 190, S = 120), а не на двух разных сценах.
//! * **Груз рук отличается на ~8%** (4334 Б против 4014 Б на объект), поэтому
//!   рядом с `Q` на объект всегда стоит `Q` на байт.
//! * `SIM-DET-RNG`: прогоны одного бинаря не совпадают, поэтому публикуется
//!   три прогона, а не один.
//!
//! # Как гонять
//!
//! ```text
//! cargo run -p min-sim --example group_meta_arms          # все пять рук
//! cargo run -p min-sim --example group_meta_arms -- warm  # только тёплые
//! ```

// Печать в stdout здесь — НАЗНАЧЕНИЕ файла (пример-замер), а не отладочный
// след. Правило «в библиотеке только tracing» (workspace-линт print_stdout)
// к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout)]

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use min_sim::trace::PktCtx;
use min_sim::{load_scenario_str, run_once, RunOnceArgs, TraceLevel};

const MESH6: &str = include_str!("../scenarios/welcome_relay_mesh6.toml");

/// Кампания: seed'ы 1..=5. Одна случайная сцена результатом не является.
const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

const C_EVENTS: usize = 0;
/// «групповая мета ушла Resource'ом поверх поднятого Link'а» (`info!`).
const C_RESOURCE_PUSH: usize = 1;
/// «групповая мета нарезана» (`debug!`), одна запись = один мета-объект.
const C_SEGMENTED: usize = 2;
/// Сумма поля `parts` по всем записям нарезки = кадров нарезки.
const C_SEG_PARTS: usize = 3;
/// «add-burst: один пакет залпа отправлен» — сколько мета-объектов вообще
/// пошло в веер.
const C_BURST_SENT: usize = 4;
/// «пакет за размерным бюджетом» — негабаритная мета, не вылеченная ни одной
/// рукой (обе отказались).
const C_OVER_BUDGET: usize = 5;
/// Нарезка отказалась: частей больше, чем вмещает индекс.
const C_SEG_REFUSED: usize = 6;
/// Фрагмент нарезки сам за бюджетом (лечение не состоялось).
const C_FRAG_OVER: usize = 7;
/// Resource: `start_send` не завёлся (коллизия), мета ушла нарезкой.
const C_RES_FAILED: usize = 8;
/// Сумма `bytes` по Resource-пушам — груз, который несла рука R.
const C_RES_BYTES: usize = 9;
/// Сумма `len` по нарезкам — груз, который несла рука S.
const C_SEG_BYTES: usize = 10;
const C_N: usize = 11;

const LABELS: [&str; C_N] = [
    "событий min_node рассмотрено",
    "рука R исполнилась: мета ушла Resource'ом",
    "рука S исполнилась: мета нарезана",
    "  из них кадров нарезки (сумма parts)",
    "пакетов залпа отправлено владельцем",
    "мета за бюджетом, не вылечена ни одной рукой",
    "нарезка отказалась (частей > индекса)",
    "фрагмент нарезки сам за бюджетом",
    "Resource start_send не завёлся",
    "  груз руки R, байт (сумма)",
    "  груз руки S, байт (сумма)",
];

static COUNTERS: [AtomicU64; C_N] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

fn bump(idx: usize) {
    COUNTERS[idx].fetch_add(1, Ordering::Relaxed);
}

fn add(idx: usize, v: u64) {
    COUNTERS[idx].fetch_add(v, Ordering::Relaxed);
}

fn reset_counters() {
    for c in &COUNTERS {
        c.store(0, Ordering::Relaxed);
    }
}

fn snapshot_counters() -> [u64; C_N] {
    let mut out = [0u64; C_N];
    for (i, c) in COUNTERS.iter().enumerate() {
        out[i] = c.load(Ordering::Relaxed);
    }
    out
}

/// Подписчик-счётчик: сообщение плюс поле `parts` (число кадров нарезки
/// известно только из него — по логу «нарезана» видно, что рука исполнилась,
/// но не на сколько частей).
struct ArmCounter;

#[derive(Default)]
struct Visited {
    message: String,
    parts: Option<u64>,
    /// `len` у нарезки, `bytes` у Resource-пуша — оба означают длину
    /// signed-wire, то есть один и тот же груз в разных руках.
    load: Option<u64>,
}

impl tracing::field::Visit for Visited {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "parts" => self.parts = Some(value),
            "len" | "bytes" => self.load = Some(value),
            _ => {}
        }
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        if value >= 0 {
            self.record_u64(field, value as u64);
        }
    }
}

impl tracing::Subscriber for ArmCounter {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("min_node")
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        bump(C_EVENTS);
        let mut v = Visited::default();
        event.record(&mut v);
        let m = v.message.as_str();
        if m.contains("групповая мета ушла Resource'ом") {
            bump(C_RESOURCE_PUSH);
            add(C_RES_BYTES, v.load.unwrap_or(0));
        } else if m.contains("групповая мета нарезана") {
            bump(C_SEGMENTED);
            add(C_SEG_PARTS, v.parts.unwrap_or(0));
            add(C_SEG_BYTES, v.load.unwrap_or(0));
        } else if m.contains("групповая мета не режется") {
            bump(C_SEG_REFUSED);
        } else if m.contains("ФРАГМЕНТ сам за бюджетом") {
            bump(C_FRAG_OVER);
        } else if m.contains("meta start_send failed") {
            bump(C_RES_FAILED);
        } else if m.contains("add-burst: один пакет залпа отправлен") {
            bump(C_BURST_SENT);
        } else if m.contains("opportunistic-пакет за размерным бюджетом") {
            bump(C_OVER_BUDGET);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Полный меш на быстром линке без общей среды: два изменённых предмета
/// (линк и `[medium]`), всё остальное — то же самое. Та же подмена, что в
/// `welcome_relay_cost.rs`, — рука `mesh6-lan` там даёт 25 вступлений из 25,
/// то есть механизм на ней исполняется целиком.
fn lan_variant() -> String {
    MESH6
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
}

/// Разогрев: владелец шлёт каждому приглашённому одно 1-1 сообщение ДО
/// приглашения.
///
/// Это и есть единственный рычаг руки R: `push_group_meta_via_resource`
/// спрашивает `RatchetRegistry::established_link_id`, то есть требует
/// **поднятой 1-1 MLS-сессии** с адресатом, а не просто Link'а. Сцена
/// `welcome_relay_mesh6` объявляет `workload = "none"`, поэтому 1-1 сессий в
/// ней нет ни одной и рука R недостижима по построению.
///
/// Времена: сообщения на 20..28-й секундах (announce'ы идут с 5-й, путь к
/// этому моменту сошёлся), приглашение остаётся на 60-й — разогрев обязан
/// закончиться раньше него.
fn warm_prelude() -> String {
    let mut out = String::new();
    for (i, member) in (1u32..=5).enumerate() {
        let at = 20_000 + (i as u64) * 2_000;
        let _ = write!(
            out,
            "\n[[schedule]]\nat_ms = {at}\naction = \"send\"\nnode = 0\npeer = {member}\npayload_bytes = 64\n"
        );
    }
    out
}

/// Все 30 направленных пар в `known_peers`: адресная книга засеяна ДО старта,
/// то есть подтяжек PQ-бандла в сцене нет вовсе (как в `meet_then_offline`).
///
/// Это не украшение сцены, а **условие атрибуции**. Ответ на запрос
/// PQ-бандла едет тем же Resource'ом, что и мета (`A3b`), поэтому на сцене с
/// подтяжками `resource_*`-кадры принадлежат двум механизмам сразу и
/// разделить их можно только вычитанием. С засеянной книгой вычитать нечего:
/// счётчик `PqBundleReq` обязан быть нулём, и это проверяется, а не
/// предполагается.
fn known_peers_all() -> String {
    let mut pairs: Vec<String> = Vec::new();
    for who in 0u32..6 {
        for peer in 0u32..6 {
            if who != peer {
                pairs.push(format!("[{who}, {peer}]"));
            }
        }
    }
    format!("known_peers = [{}]\n", pairs.join(", "))
}

/// Сцена без приглашения: тот же разогрев, тот же seed, но группы нет.
/// Контроль для атрибуции: всё, что она напечатала в `resource_*`, — НЕ
/// групповая мета. Ожидание — ноль, и ноль здесь читается вместе со
/// счётчиком рассмотренных событий узла.
fn strip_group_create(toml_text: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in toml_text.lines() {
        if line.trim() == "[[schedule]]" {
            skipping = false;
        }
        if line.trim() == "action = \"group_create\"" {
            skipping = true;
            // Убрать уже записанный заголовок блока.
            if let Some(pos) = out.rfind("[[schedule]]") {
                out.truncate(pos);
            }
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Собрать сцену: `mesh6-lan` + засеянная книга + (опционально) разогрев
/// 1-1 и (опционально) само приглашение.
///
/// Разогрев вставляется ПЕРЕД `[node_config]`, а не в конец файла: секция
/// `[node_config]` закрывается первым же `[[schedule]]` после неё, и
/// дописанный в хвост разогрев унёс бы `self_announce_interval_secs` вместе
/// с `known_peers`. Замечено по счётчику `Announce` — 35 против 1446 на пяти
/// seed'ах, то есть контроль мерил ДРУГУЮ сцену.
fn build_scene(warm: bool, with_group: bool, lan: bool) -> String {
    let base = if lan {
        lan_variant()
    } else {
        MESH6.to_string()
    };
    let mut body = base.replace(
        "[node_config]",
        &format!(
            "{}\n[node_config]\n{}",
            warm_prelude_if(warm),
            known_peers_all()
        ),
    );
    if !with_group {
        body = strip_group_create(&body);
    }
    body
}

fn warm_prelude_if(warm: bool) -> String {
    if warm {
        warm_prelude()
    } else {
        String::new()
    }
}

struct ArmRun {
    counters: [u64; C_N],
    tx_by_ctx: std::collections::BTreeMap<PktCtx, u64>,
}

fn run_scene(scenario_toml: &str, seed: u64) -> ArmRun {
    reset_counters();
    let mut loaded = load_scenario_str(scenario_toml).expect("сценарий парсится");
    loaded.scenario.seed = seed;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let summary = runtime.block_on(async {
        run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        })
        .await
        .expect("прогон")
        .summary
    });
    ArmRun {
        counters: snapshot_counters(),
        tx_by_ctx: summary.transport.tx_by_ctx,
    }
}

fn resource_frames(m: &std::collections::BTreeMap<PktCtx, u64>) -> u64 {
    [
        PktCtx::ResourceAdv,
        PktCtx::ResourcePart,
        PktCtx::ResourceReq,
        PktCtx::ResourceHmu,
        PktCtx::ResourceProof,
        PktCtx::ResourceIcl,
        PktCtx::ResourceRcl,
    ]
    .iter()
    .filter_map(|c| m.get(c))
    .sum()
}

fn main() {
    tracing::subscriber::set_global_default(ArmCounter).expect("подписчик ставится один раз");

    // Механизм различия — два разных чанка. Числа берёт компилятор из дерева,
    // а не автор из головы: смена ширины адреса или AEAD-сюиты пересчитает их
    // сама, и отчёт не превратится в ложь молча.
    println!(
        "чанк нарезки GROUP_META_FRAG_CHUNK_BYTES = {} Б; Resource SDU (LINK_MDU) = {} Б",
        min_node::GROUP_META_FRAG_CHUNK_BYTES,
        min_packet::mtu::LINK_MDU,
    );

    let only: Vec<String> = std::env::args().skip(1).collect();
    let cold = build_scene(false, true, true);
    let warm = build_scene(true, true, true);
    let control = build_scene(true, false, true);
    let ble_cold = build_scene(false, true, false);
    let ble_warm = build_scene(true, true, false);
    let arms: [(&str, &str); 5] = [
        ("S-cold", cold.as_str()),
        ("R-warm", warm.as_str()),
        ("control-nogroup", control.as_str()),
        ("ble-S-cold", ble_cold.as_str()),
        ("ble-R-warm", ble_warm.as_str()),
    ];

    for (arm_name, toml_text) in arms {
        if !only.is_empty() && !only.iter().any(|o| arm_name.contains(o.as_str())) {
            continue;
        }
        println!("\n=== рука {arm_name} ===");
        let mut total = [0u64; C_N];
        let mut ctx_total: std::collections::BTreeMap<PktCtx, u64> = Default::default();
        for seed in SEEDS {
            let run = run_scene(toml_text, seed);
            for (i, v) in run.counters.iter().enumerate() {
                total[i] += v;
            }
            for (k, v) in &run.tx_by_ctx {
                *ctx_total.entry(*k).or_insert(0) += v;
            }
            println!(
                "seed {seed}: R={} S={} (кадров нарезки {}), залп {}, \
                 resource-кадров {}, pq_bundle_req {}",
                run.counters[C_RESOURCE_PUSH],
                run.counters[C_SEGMENTED],
                run.counters[C_SEG_PARTS],
                run.counters[C_BURST_SENT],
                resource_frames(&run.tx_by_ctx),
                run.tx_by_ctx
                    .get(&PktCtx::PqBundleReq)
                    .copied()
                    .unwrap_or(0),
            );
        }
        println!("--- итог руки {arm_name} ({} seed'ов) ---", SEEDS.len());
        for (i, label) in LABELS.iter().enumerate() {
            println!("  {label}: {}", total[i]);
        }
        println!("  --- передач в эфир по механизмам (tx_by_ctx, сумма по seed'ам) ---");
        for (k, v) in &ctx_total {
            println!("    {k:?}: {v}");
        }

        // Справка об исполнении рядом с числом: подтяжек PQ-бандла обязано
        // быть 0, иначе `resource_*` принадлежит двум механизмам и число
        // ниже неверно.
        let pq = ctx_total.get(&PktCtx::PqBundleReq).copied().unwrap_or(0);
        let res = resource_frames(&ctx_total);
        let done = ctx_total.get(&PktCtx::ResourceProof).copied().unwrap_or(0);
        println!("  --- производные ---");
        println!("    подтяжек PQ-бандла (обязано быть 0): {pq}");
        let mut arm_r: Option<(f64, f64, f64)> = None;
        let mut arm_s: Option<(f64, f64)> = None;
        if total[C_RESOURCE_PUSH] > 0 {
            let k = res as f64 / total[C_RESOURCE_PUSH] as f64;
            let bytes = total[C_RES_BYTES] as f64 / total[C_RESOURCE_PUSH] as f64;
            println!("    рука R: {k:.3} кадров на мета-объект, груз {bytes:.0} Б");
            println!("    рука R: {:.4} кадра на 100 Б груза", 100.0 * k / bytes);
            // Не всякий заведённый Resource доходит до proof'а. Делить кадры
            // на ЗАВЕДЁННЫЕ передачи — занизить цену руки R, поэтому рядом
            // стоит консервативное чтение: те же кадры на ЗАВЕРШЁННЫЕ
            // передачи (`ResourceProof`). Вывод обязан держаться на обоих.
            println!(
                "    завершённых Resource-передач (ResourceProof): {done} из {} заведённых",
                total[C_RESOURCE_PUSH]
            );
            let k_done = if done > 0 {
                let kd = res as f64 / done as f64;
                println!("    рука R (консервативно): {kd:.3} кадров на ЗАВЕРШЁННУЮ передачу");
                kd
            } else {
                f64::NAN
            };
            arm_r = Some((k, bytes, k_done));
        }
        if total[C_SEGMENTED] > 0 {
            let s = total[C_SEG_PARTS] as f64 / total[C_SEGMENTED] as f64;
            let bytes = total[C_SEG_BYTES] as f64 / total[C_SEGMENTED] as f64;
            println!("    рука S: {s:.3} кадров на мета-объект, груз {bytes:.0} Б");
            println!("    рука S: {:.4} кадра на 100 Б груза", 100.0 * s / bytes);
            arm_s = Some((s, bytes));
        }

        // Отношение считается ВНУТРИ сцены: обе руки на одном прогоне, одних
        // seed'ах и одном веере — иначе сравнивались бы разные сцены.
        // Одна рука не исполнилась ⇒ исход 4 пред-регистрации, а не ноль.
        println!("  --- отношение Q на этой сцене ---");
        match (arm_r, arm_s) {
            (Some((kr, br, kd)), Some((ks, bs))) => {
                println!("    Q (кадров на объект) = {:.3}", kr / ks);
                println!("    Q (кадров на байт)   = {:.3}", (kr / br) / (ks / bs));
                if kd.is_finite() {
                    println!("    Q консервативно (объект) = {:.3}", kd / ks);
                    println!(
                        "    Q консервативно (байт)   = {:.3}",
                        (kd / br) / (ks / bs)
                    );
                }
                println!("    оценка ROADMAP.md    = 14.000");
            }
            _ => println!("    обе руки на одной сцене не исполнились — Q не существует"),
        }
    }
}
