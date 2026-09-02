//! `WELCOME-RELAY-COST`: базовое плечо цены сужения релеев Welcome.
//!
//! # Вопрос
//!
//! Леджер называет ценой сужение множества релеев Welcome с «любой участник
//! группы» до «владелец и админы», но цену не измеряет. Цена существует ровно
//! в той мере, в какой Welcome сегодня доезжает НЕ прямой копией владельца, а
//! копией уже вступившего участника: узкое множество отнимает такие доставки
//! и заменяет их ожиданием повтора (`F6 S3`, тик 60 с) либо неудачей.
//!
//! # Прибор (существует БЕЗ правок в узле)
//!
//! * **Кто доставил.** `accept_welcome` кладёт отправителя принятого
//!   Welcome'а первым элементом `NodeEvent::GroupCreated::members`
//!   (`vec![source_hash, my_lxmf_dest_hash(me)]`), а дедуп
//!   (`WELCOME_DEDUP_TTL_MS`) гарантирует, что засчитана ПЕРВАЯ доехавшая
//!   копия. Совпал с адресом владельца — доставил владелец; совпал с адресом
//!   участника — доставил релей.
//! * **Исполнялся ли механизм вообще.** Форвард участника логируется
//!   (`node.rs`, арм 4b), как и его отказы. Счётчики снимаются подписчиком
//!   `tracing` — без них ноль по доставкам-через-релей неотличим от «арм ни
//!   разу не исполнился».
//!
//! # Пред-регистрация чтения (записана ДО первого прогона)
//!
//! `R` = доля вступлений, чей принятый Welcome пришёл НЕ от владельца.
//! Знаменатель — фактически состоявшиеся вступления (до 5 на seed × 5
//! seed'ов = 25).
//!
//! 1. `forwarded == 0` во всех трёх сценах ⇒ симулятор форвардинг Welcome
//!    участником не исполняет, прибора нет, числа `R` не существует.
//! 2. `forwarded > 0` и `R >= 0.10` (≥ 3 из 25) ⇒ сужение отнимает
//!    выигравшую копию у заметной доли вступлений — аргумент пересмотреть
//!    дизайн.
//! 3. `forwarded > 0` и `R < 0.10` ⇒ на этих сценах сужение бесплатно.
//!    Мощность: `0 из 25` исключает истинное `R >= 0.114` на уровне 95%
//!    (0.886^25 = 0.048) и НЕ исключает `R` ниже ~11%.
//!
//! Порог 0.10 назван до прогона и произволен ровно настолько, насколько
//! произволен любой порог; он не подбирался под результат.
//!
//! Пред-регистрация писалась под ТРИ руки (`mesh6-lan`, `mesh6-ble`,
//! `line6-loss10`). Две руки цепочки (`line6-loss02`, `line6-loss00`)
//! добавлены ПОСЛЕ того, как `line6-loss10` дала ноль вступлений: при пустом
//! знаменателе `R` не существует, и рука не отвечает ни на один из
//! пред-регистрированных исходов. Правило чтения при этом не менялось —
//! порог 0.10 тот же; менялась только калибровка сцены до той, где механизм
//! вообще достижим. Рука без потерь (`line6-loss00`) заведена как контрфакт:
//! она отделяет «ноль из-за потерь» от «ноль из-за самой цепочки».
//!
//! # Замер 2026-09-02 (рамка: worktree на `b383226`, отдельный target-каталог)
//!
//! Пять рук, seed'ы 1..=5, знаменатель 25 = 5 приглашённых x 5 seed'ов.
//! Единственный рычаг цепочки — потери на хоп; топология, размер группы,
//! времена, интервал announce и отсутствие группового трафика закреплены.
//!
//! | рука | вступлений/25 | владелец | релей | R | форвардов | дедуп-дропов |
//! |---|---|---|---|---|---|---|
//! | `mesh6-lan` полный меш, tcp_lan, без `[medium]` | 25 | 25 | 0 | 0.000 | 120 | 125 |
//! | `mesh6-ble` полный меш, ble + `[medium] ble`    |  3 |  3 | 0 | 0.000 |   0 |   0 |
//! | `line6-loss10` цепочка, 10%/хоп                 |  0 |  0 | 0 |  н/д |   0 |   0 |
//! | `line6-loss02` цепочка, 2%/хоп, прогон 1        | 18 | 10 | 8 | **0.444** |  39 |  10 |
//! | `line6-loss02` то же, прогон 2                  | 19 | 10 | 9 | **0.474** |  45 |  20 |
//! | `line6-loss00` цепочка, без потерь              | 25 | 25 | 0 | 0.000 | 120 | 125 |
//!
//! **Цена сужения не нулевая, и это чтение 2 пред-регистрации.** На цепочке с
//! 2% потерь на хоп копией участника, а не владельца, доехали 8 вступлений
//! из 18 (прогон 1) и 9 из 19 (прогон 2) — `R = 0.444` и `0.474` при пороге
//! 0.10. Прогоны сложены как два независимых замера: 17 из 37,
//! `P(X >= 17 | n = 37, p = 0.10) = 2.2e-08`, нижняя 95%-граница
//! `R >= 0.318`.
//!
//! Два прогона ОДНОГО бинаря на ОДНИХ seed'ах дали разные числа (18 против
//! 19 вступлений) — сцена от прогона к прогону не детерминирована
//! (`SIM-DET-RNG`, о том же говорит шапка `tests/group_scene.rs`). Поэтому
//! величина `R` публикуется как пара прогонов, а не как одно число.
//!
//! Читать `R` надо как **верхнюю границу** потерь от сужения: у владельца
//! остаётся повтор `F6 S3` (тик 60 с), и часть этих вступлений он дожал бы
//! сам. Отделить дожатое от потерянного нечем, пока сужение не построено.
//!
//! **Где цена нулевая и почему.** Обе руки без потерь (`mesh6-lan`,
//! `line6-loss00`) дают `R = 0.000` при 120 исполненных форвардах и 125
//! отброшенных дедупом копиях: механизм работает, но прямая копия владельца
//! всегда выигрывает гонку. Там сужение — чистая экономия эфира (4.8 лишних
//! копии Welcome на вступление). Мощность: `0 из 25` исключает истинное
//! `R >= 0.114` на 95%, ниже ~11% не исключает. Биномиальная трактовка здесь
//! оптимистична и названа таковой: пять вступлений внутри одного seed'а
//! делят сцену и независимыми испытаниями не являются, поэтому настоящий
//! интервал шире посчитанного.
//!
//! **Рука `mesh6-ble` про цену не говорит НИЧЕГО, и это не ноль.** Вступили
//! 3 из 25, форвардов 0 при 75 отправленных владельцем пакетах залпа: залп
//! до участников не доезжает, поэтому релеить некому. При истинном `R`
//! величиной 0.444 увидеть `0 из 3` — событие вероятности 0.17, то есть рука
//! бессильна по построению. Её содержание другое: **на BLE-классе линка
//! доставка залпа обрушена** (25/25 на tcp_lan против 3/25 при смене двух
//! предметов — линка и `[medium]`). Чем именно обрушена — фрагментацией
//! (`MtuPolicy::Fragment`, `p_frag = 0.02`), эфиром или очередью — этим
//! замером НЕ разделено; прибор для разделения есть
//! (`--trace packets`, `medium.airtime_share_by_ctx_pct`).
//!
//! **Третья находка, механизм сужает себя сам.** Релеить может не «любой
//! участник», а только тот, кто САМ уже вступил: арм 4b гейтит форвард
//! `am_member_of`. Владелец же считает членом того, кому Welcome лишь
//! поставлен в очередь (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`), поэтому в
//! потерявшей сети залп приходит к узлам, которые ещё не члены, — счётчик
//! «форвард отменён: не наша группа» = 8 на `line6-loss02`, 3 на
//! `mesh6-ble`, 4 на `line6-loss10`. То есть множество релеев уже сегодня
//! заметно уже, чем «любой участник группы» из формулировки строки.
//!
//! **Чего этот замер НЕ измеряет.** Оси «доля админов» в симуляторе не
//! существует: расписание не умеет менять роль (`NodeCommand::ChangeGroupRole`
//! в `min-sim` не упоминается ни разу), а арм форварда на HEAD роль не
//! читает вовсе — 0 предикатов роли в строках `node.rs:1474..1575`. То есть
//! до правки узла развёртка по доле админов дала бы плоскую линию ПО
//! ПОСТРОЕНИЮ. Сравнение «до/после» снимается повтором этих же пяти рук на
//! коммите с сужением.
//!
//! # Как гонять
//!
//! ```text
//! cargo run -p min-sim --example welcome_relay_cost
//! ```

// Печать в stdout здесь — НАЗНАЧЕНИЕ файла (пример-замер), а не отладочный
// след. Правило «в библиотеке только tracing» (workspace-линт print_stdout)
// к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout)]

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use min_node::NodeEvent;
use min_sim::runner::node_config;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};

const MESH6: &str = include_str!("../scenarios/welcome_relay_mesh6.toml");
const LINE6: &str = include_str!("../scenarios/welcome_relay_line6.toml");

/// Владелец группы во всех сценах этого замера.
const OWNER: u32 = 0;
/// Кампания: seed'ы 1..=5. Одна случайная сцена результатом не является.
const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

const C_EVENTS: usize = 0;
const C_FORWARDED: usize = 1;
const C_NO_PATH: usize = 2;
const C_FOREIGN_GROUP: usize = 3;
const C_RELAY_NO_ANCHOR: usize = 4;
const C_DEDUP_DROP: usize = 5;
const C_BURST_SENT: usize = 6;
const C_JOIN_LOGGED: usize = 7;
const C_N: usize = 8;

const LABELS: [&str; C_N] = [
    "событий min_node рассмотрено",
    "форвардов релея отправлено",
    "форвард отменён: нет пути к новичку",
    "форвард отменён: не наша группа",
    "форвард отменён: нет owner-anchor",
    "Welcome отброшен дедупом (лишняя копия)",
    "пакетов залпа отправлено владельцем",
    "вступлений по Welcome (лог узла)",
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
];

fn bump(idx: usize) {
    COUNTERS[idx].fetch_add(1, Ordering::Relaxed);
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

/// Подписчик-счётчик: минимальный `Subscriber` без хранилища спанов.
///
/// `tracing_subscriber::registry` здесь не нужен и был бы дороже: спаны
/// сцены нам не интересны, интересны ровно семь сообщений узла.
struct ArmCounter;

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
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
        let mut msg = Message(String::new());
        event.record(&mut msg);
        let m = msg.0.as_str();
        // Порядок веток: подстроки не пересекаются, но «welcome_relay без
        // owner-anchor» и «Welcome без owner-anchor» различаются ровно
        // первым словом — их нельзя схлопывать.
        if m.contains("welcome_relay forwarded as mls_welcome") {
            bump(C_FORWARDED);
        } else if m.contains("welcome_relay forward — no path") {
            bump(C_NO_PATH);
        } else if m.contains("welcome_relay для НЕ-нашей группы") {
            bump(C_FOREIGN_GROUP);
        } else if m.contains("welcome_relay без owner-anchor") {
            bump(C_RELAY_NO_ANCHOR);
        } else if m.contains("Welcome dedup — already saw recently") {
            bump(C_DEDUP_DROP);
        } else if m.contains("add-burst: один пакет залпа отправлен") {
            bump(C_BURST_SENT);
        } else if m.contains("joined group via Welcome") {
            bump(C_JOIN_LOGGED);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Одно вступление: кто вступил, когда и от КОГО приехал принятый Welcome.
#[derive(Debug, Clone)]
struct Join {
    node: u32,
    at_ms: u64,
    via: Option<u32>,
}

struct ArmRun {
    joins: Vec<Join>,
    invite_failed: u32,
    counters: [u64; C_N],
}

/// Полный меш на быстром линке без общей среды: два изменённых предмета
/// (линк и `[medium]`), всё остальное — то же самое.
fn lan_variant() -> String {
    MESH6
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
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
    runtime.block_on(async {
        let config_fn = |id: NodeId| node_config(&loaded, id);
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("сцена стартует");
        let dests: Vec<Vec<u8>> = run.nodes.iter().map(|n| n.dest_hash.to_vec()).collect();

        let mut joins: Vec<Join> = Vec::new();
        let mut invite_failed = 0u32;
        let deadline = Duration::from_millis(loaded.scenario.duration_ms);
        let _ = tokio::time::timeout(deadline, async {
            while let Some((who, at, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::GroupCreated { ref members, .. } if who.0 != OWNER => {
                        let via = members
                            .first()
                            .and_then(|src| {
                                dests.iter().position(|d| d.as_slice() == src.as_slice())
                            })
                            .map(|i| i as u32);
                        joins.push(Join {
                            node: who.0,
                            at_ms: at,
                            via,
                        });
                    }
                    NodeEvent::GroupMemberInviteFailed { .. } => invite_failed += 1,
                    _ => {}
                }
            }
        })
        .await;

        ArmRun {
            joins,
            invite_failed,
            counters: snapshot_counters(),
        }
    })
}

/// Потери на хоп — единственный рычаг цепочки; всё остальное закреплено.
fn line_variant(loss_p: &str) -> String {
    LINE6.replace("loss_p = 0.10", &format!("loss_p = {loss_p}"))
}

fn main() {
    tracing::subscriber::set_global_default(ArmCounter).expect("подписчик ставится один раз");

    // Без аргумента гоняются все руки; аргумент — подстрока имени руки.
    let only: Vec<String> = std::env::args().skip(1).collect();

    let lan = lan_variant();
    let line02 = line_variant("0.02");
    let line00 = line_variant("0.0");
    let arms: [(&str, &str); 5] = [
        ("mesh6-lan", lan.as_str()),
        ("mesh6-ble", MESH6),
        ("line6-loss10", LINE6),
        ("line6-loss02", line02.as_str()),
        ("line6-loss00", line00.as_str()),
    ];

    for (arm_name, toml_text) in arms {
        if !only.is_empty() && !only.iter().any(|o| arm_name.contains(o.as_str())) {
            continue;
        }
        println!("\n=== рука {arm_name} ===");
        let mut total = [0u64; C_N];
        let mut joins_total = 0usize;
        let mut via_owner = 0usize;
        let mut via_member = 0usize;
        let mut via_unknown = 0usize;
        for seed in SEEDS {
            let run = run_scene(toml_text, seed);
            let owner_joins = run.joins.iter().filter(|j| j.via == Some(OWNER)).count();
            let member_joins = run
                .joins
                .iter()
                .filter(|j| matches!(j.via, Some(v) if v != OWNER))
                .count();
            let unknown = run.joins.iter().filter(|j| j.via.is_none()).count();
            joins_total += run.joins.len();
            via_owner += owner_joins;
            via_member += member_joins;
            via_unknown += unknown;
            for (i, v) in run.counters.iter().enumerate() {
                total[i] += v;
            }
            let detail: Vec<String> = run
                .joins
                .iter()
                .map(|j| {
                    let via = match j.via {
                        Some(v) if v == OWNER => "владелец".to_string(),
                        Some(v) => format!("узел {v}"),
                        None => "?".to_string(),
                    };
                    format!("{}<-{} @{}с", j.node, via, j.at_ms / 1000)
                })
                .collect();
            println!(
                "seed {seed}: вступили {}/5 (владелец {owner_joins}, релей {member_joins}, ? {unknown}), \
                 invite_failed {}, форвардов {}, дедуп-дропов {}, нет-пути {} | {}",
                run.joins.len(),
                run.invite_failed,
                run.counters[C_FORWARDED],
                run.counters[C_DEDUP_DROP],
                run.counters[C_NO_PATH],
                detail.join(", "),
            );
        }
        println!("--- итог руки {arm_name} (5 seed'ов) ---");
        println!(
            "вступлений {joins_total} из 25 возможных: владелец {via_owner}, релей-участник \
             {via_member}, неразрешённый источник {via_unknown}"
        );
        let r = if joins_total == 0 {
            f64::NAN
        } else {
            via_member as f64 / joins_total as f64
        };
        println!("R = доля вступлений через релей-участника = {r:.3}");
        for (i, label) in LABELS.iter().enumerate() {
            println!("  {label}: {}", total[i]);
        }
    }
}
