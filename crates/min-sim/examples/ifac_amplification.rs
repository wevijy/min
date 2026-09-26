// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — ЗАМЕР №3 (коэффициент
//! размножения по мешу). **Лечения здесь нет и быть не должно.**
//!
//! # Вопрос
//!
//! Замер №2 (`min-node/tests/ifac_foreign_frames_downstream.rs`, коммиты
//! `453ddd6`/`7d05f23`) показал: узел БЕЗ IFAC-сегмента разбирает ~7% кадров
//! соседа С сегментом и при `transport.mode = on` ретранслирует их дальше в
//! свою сеть **уже без обёртки**. Осталось неизмеренным ровно одно: сколько
//! передач порождает меш на ОДИН такой кадр. От этого числа зависит, дефект
//! это или пыль.
//!
//! # Прибор
//!
//! Сцена `min-sim` из `N` узлов, у ВСЕХ `transport.mode = On`. Кадры строятся
//! тем же путём, что в замере №2 (`IfacContext::new(Some("alpha"), Some("pw"),
//! 16)` → `apply_outbound` → `apply_inbound(None, …)` → `try_parse_packet`) и
//! впрыскиваются с ОТДЕЛЬНОГО узла-инжектора: узел `SimNet` без `node_loop`,
//! подключённый только к узлу 0. Это и есть «сосед с чужим сегментом».
//!
//! Три руки на каждой точке и каждом seed'е:
//! * `ctrl` — та же сцена без единого впрыска (фон стартовых визиток);
//! * `on`   — впрыск при `transport.mode = On`;
//! * `off`  — тот же впрыск при `transport.mode = Off`. Это **контрфакт**:
//!   он выключает подозреваемый механизм, и без него «передачи выросли» не
//!   приписано релею.
//!
//! Коэффициент = `(tx_on − tx_ctrl − K) / K`, где `K` — число впрыснутых
//! кадров, а вычитание `K` снимает сами передачи инжектора. `tx` — число
//! ПЕРЕДАЧ (`SimReport::tx_by_ctx`; считается один раз на широковещание, а не
//! на адресата).
//!
//! # Ловушка, названная до прогона
//!
//! Дедуп у каждого узла свой и relay-инвариантен, поэтому «в коде есть дедуп»
//! ничего не доказывает. Различает «дедуп работает» и «шторма нет»
//! **гистограмма хопов**: у затухающего флуда она обрывается на диаметре
//! сцены, у петлевой амплификации — ровное плато по всем уровням до
//! `MAX_HOPS = 128` (так был найден `SIM-FIND-13`: 394 оригинала LR давали
//! 530 163 ретрансляции).
//!
//! ⚠️ **На природном пуле гистограмма нечитаема по построению**: у чужого
//! кадра байт `hops` замаскирован, то есть равномерно случаен 0..255, и
//! разброс уровней есть у ВХОДА, а не следствие релея. Поэтому есть второй
//! пул — `anchored`: те же кадры, у которых счётчик хопов переписан в 0.
//! Тогда каждый уровень гистограммы — это глубина каскада, и плато читается.
//!
//! # Что замерено (2026-08-25, worktree на `8820459`, release)
//!
//! **Коэффициент растёт с числом transport-узлов линейно и упирается не в
//! меш, а в счётчик хопов.** Пять кампаний, **354 прогона**, 17 500
//! построенных кадров соседа, 47 338 впрысков (у каждой пары «точка × seed»
//! четыре впрыскивающих прогона: `on`/`off` × два пула). Ось развёртки в каждой кампании
//! ровно одна (`nodes`), остальное закреплено и напечатано в шапке прогона.
//!
//! Колонка `anchored` — кадр с полным бюджетом хопов (верхняя оценка);
//! `natural` — кадр ровно такой, каким его шлёт сосед (байт `hops`
//! замаскирован ⇒ половина гаснет на `relay.rs:602`, а у прошедших бюджет в
//! среднем 64 хопа).
//!
//! | сцена | N | natural | anchored |
//! |---|---|---|---|
//! | ring, loss 0, seeds 1-3, K=286 | 3 / 5 / 8 / 12 / 20 / 30 | 0.73 / 1.22 / 1.94 / 2.90 / 4.71 / 6.84 | **3 / 5 / 8 / 12 / 20 / 30** |
//! | mesh, loss 0, seeds 1-3, K=298 | 3 / 5 / 8 / 12 / 20 | 0.67 / 1.11 / 1.78 / 2.66 / 4.44 | **3 / 5 / 8 / 12 / 20** |
//! | line, loss 0, seeds 1-3, K=287 | 3 / 5 / 8 / 12 / 20 / 30 | 0.49 / 0.98 / 1.67 / 2.56 / 4.32 / 6.38 | **2 / 4 / 7 / 11 / 19 / 29** |
//! | ring, loss 0, seed 1, K=108 | 50 / 100 / 300 | 6.67 / 12.02 / 18.02 | **50 / 100 / 255** |
//! | ring, **loss 0.1**, seeds 1-5, K=263 | 20 | 2.49 [2.38..2.66] | **12.98 [12.27..13.09]** |
//!
//! Форма: `anchored = N` ровно (в `line` — `N − 1`: релей листа зовёт
//! `broadcast_except` с единственным соседом-источником, адресатов ноль, и
//! передачи не происходит). Насыщение найдено: при `N = 300` в кольце
//! диаметр 150 больше бюджета, и коэффициент встаёт на **255 = 2·MAX_HOPS − 1**
//! — то есть предел ставит счётчик хопов, а не размер меша.
//!
//! Ось seed'ов на канале без потерь **мертва по построению** (единственный
//! поток случайности `SimNet` — потери/дубли/reorder): три seed'а дают три
//! одинаковых до сотой прогона. Она оживает при `--loss 0.1`, и там разброс
//! ±3% при падении коэффициента 20.00 → 12.98.
//!
//! ## Дедуп держит — и это наблюдение, а не чтение кода
//!
//! Гистограмма `anchored` обрывается **на диаметре сцены**, а не на 128:
//! `line` даёт ровно `N` уровней с постоянным счётом 417 на каждом, `ring
//! N=20` — уровни 0..11, `ring N=30` — 0..16, `mesh` — 0..2 при любом `N`.
//! Плато по всем 128 уровням появляется ровно в одном месте — `ring N=300`
//! (уровни 0..128), где диаметр сам больше бюджета. Второе, независимое
//! наблюдение того же: сумма передач равна `N` **точно**, а не «около» —
//! узел, отрелеивший копию дважды, дал бы больше.
//!
//! ## Справка об исполнении
//!
//! * контрфакт `transport.mode = Off` дал `relay = 0` во **всех 118** чтениях
//!   (59 троек «точка × seed» × 2 пула) — рост передач приписан релею, а не
//!   впрыску как таковому;
//! * `tx_ctrl` по НЕ-announce срезу равен **0** во всех прогонах: весь
//!   не-announce эфир руки `on` порождён впрыском, вычитать нечего;
//! * каждый впрыск утверждает, что доехал: `assert_eq!(n, 1)` на возврате
//!   `broadcast` и `assert_eq!(injected, K)` на выходе руки;
//! * доля разбора воспроизведена независимо от замера №2: **7.15% / 7.45% /
//!   7.17% / 6.58% / 7.20%** против прежних 6.93% / 7.15% / 7.55%;
//! * доля кадров соседа, которые узел РЕЛЕИТ (`relayable / built`):
//!   70/4000 = 1.75%, 68/4000 = 1.70%, 71/4000 = 1.78% — против 1.54%,
//!   снятых замером №2 на настоящем сокете.
//!
//! ## Чего числа НЕ говорят
//!
//! Это счёт ПЕРЕДАЧ, а не эфирного времени: сцена идёт без
//! [`min_sim::MediumModel`], то есть без общей среды, очереди передатчика и
//! коллизий. Вопрос «во что это обходится в эфире» здесь не задан и на этих
//! числах не отвечается.
//!
//! # Запуск
//!
//! ```text
//! cargo run -p min-sim --release --example ifac_amplification -- \
//!     --topology ring --nodes 3,5,8,12,20 --seeds 1,2,3 --built 4000
//! ```
//!
//! Ось развёртки ровно одна (`--nodes`); топология, seed-набор и пул кадров
//! закреплены и печатаются в шапке прогона.

// Печать в stdout — НАЗНАЧЕНИЕ файла (замерный стенд), а не отладочный след.
// Правило «в библиотеке только tracing» (workspace-линт `print_stdout`) к нему
// не относится, поэтому снято адресно, а не глобально — тем же приёмом, что в
// `min-node/src/stamp.rs:186`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_packet::{AnnouncePacket, DataTarget};
use min_sim::trace::{PktClass, PktCtx, TraceEvent, TraceRecord};
use min_sim::{spawn_scenario, LinkModel, NodeId, Scenario, SpawnArgs, Topology, Workload};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::try_parse_packet;
use min_transport::{IncomingPacket, Transport};

/// Параметры чужого IFAC-сегмента — те же, что у замера №2, чтобы доля
/// разбора была сопоставима с уже снятыми 6.93% / 7.15% / 7.55%.
const IFAC_NETWORK: &str = "alpha";
const IFAC_PASSPHRASE: &str = "pw";
const IFAC_SIZE_BYTES: usize = 16;

/// `relay.rs:37` — гейт, на котором гаснет половина чужих кадров (байт `hops`
/// замаскирован ⇒ равномерен 0..255).
const MAX_HOPS: u8 = 128;

/// Виртуальное время до впрыска: узлы успевают подняться и обменяться
/// стартовыми визитками, поэтому впрыск не смешивается с загрузкой сцены.
const SETTLE_MS: u64 = 5_000;

/// Виртуальное окно после впрыска. Флуд отрабатывает за единицы секунд; окно
/// берётся с запасом, чтобы «коэффициент мал» не означало «прогон закончился
/// раньше меша».
const DRAIN_MS: u64 = 120_000;

// ------------------------------------------------------------------- пул

/// Кадр соседа С сегментом, уже прошедший `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf destination строится");
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw).into_owned()
}

/// Пул сырых байт тех кадров, которые узел БЕЗ сегмента разберёт как пакет.
/// Строится ОДИН раз на прогон и переиспользуется всеми точками и всеми
/// руками: сцена замера обязана быть одна.
fn parsable_foreign_frames(built: usize) -> Vec<Vec<u8>> {
    let theirs = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);
    let mut out = Vec::new();
    for _ in 0..built {
        let framed = wrapped_announce(&theirs);
        let raw = apply_inbound(None, framed).expect("без своего сегмента байты идут как есть");
        if try_parse_packet(&raw).is_some() {
            out.push(raw);
        }
    }
    out
}

/// Пул «с закреплённым хопом»: те кадры природного пула, что разобрались как
/// `Data` с адресацией на destination, со счётчиком хопов, переписанным в 0.
///
/// Зачем: у природного кадра `hops` равномерно случаен, поэтому уровни
/// гистограммы принадлежат ВХОДУ, а не каскаду. С закреплённым нулём каждый
/// уровень — глубина ретрансляции, и «плато до 128» становится читаемым.
/// Заодно это верхняя оценка коэффициента: бюджет хопов полный.
fn anchored_frames(raws: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for raw in raws {
        if let Some(IncomingPacket::Data(mut d)) = try_parse_packet(raw) {
            if matches!(d.target, DataTarget::Link(_)) {
                continue;
            }
            d.hops = 0;
            out.push(d.to_bytes());
        }
    }
    out
}

/// Состав пула — счётчик рассмотренного, без которого коэффициент не
/// раскладывается. Второе значение — сколько кадров вообще имеют шанс уйти
/// широковещанием: `Data target=Single` / `PathRequest` / `LinkRequest` с
/// `hops < MAX_HOPS` (announce гаснет на `verify`, `Data target=Link` без
/// проложенного пути дропается, `Proof`/`LinkProof` идут обратным путём).
fn classify_pool(raws: &[Vec<u8>]) -> (BTreeMap<&'static str, usize>, usize) {
    let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut relayable = 0usize;
    for raw in raws {
        let pkt = try_parse_packet(raw).expect("байты уже разбирались");
        let key = match pkt {
            IncomingPacket::Announce(_) => "Announce",
            IncomingPacket::PathRequest(p) => {
                if p.hops < MAX_HOPS {
                    relayable += 1;
                    "PathRequest        hops<MAX"
                } else {
                    "PathRequest        hops>=MAX"
                }
            }
            IncomingPacket::LinkRequest(p) => {
                if p.hops < MAX_HOPS {
                    relayable += 1;
                    "LinkRequest        hops<MAX"
                } else {
                    "LinkRequest        hops>=MAX"
                }
            }
            IncomingPacket::LinkProof(_) => "LinkProof",
            IncomingPacket::Proof(_) => "Proof",
            IncomingPacket::PreauthFragment(_) => "PreauthFragment",
            IncomingPacket::Data(d) => {
                let link = matches!(d.target, DataTarget::Link(_));
                let ok = d.hops < MAX_HOPS;
                if ok && !link {
                    relayable += 1;
                }
                match (link, ok) {
                    (true, true) => "Data target=Link   hops<MAX",
                    (true, false) => "Data target=Link   hops>=MAX",
                    (false, true) => "Data target=Single hops<MAX",
                    (false, false) => "Data target=Single hops>=MAX",
                }
            }
        };
        *m.entry(key).or_insert(0) += 1;
    }
    (m, relayable)
}

// -------------------------------------------------------------------- рука

struct ArmOutcome {
    /// Все передачи прогона (`SimReport::tx_by_ctx`, сумма).
    tx_total: u64,
    /// Из них НЕ-announce: у впрыснутого announce релея не бывает (гаснет на
    /// `verify`), поэтому этот срез отделяет размножение от фона визиток.
    tx_non_announce: u64,
    /// Гистограмма `hops → приёмов` по НЕ-announce классам.
    hops_hist: BTreeMap<u8, u64>,
    /// Сколько кадров впрыснуто этой рукой (0 у контроля).
    injected: usize,
    /// Из них НЕ-announce — вычитается из `tx_non_announce` вместе с фоном.
    injected_non_announce: usize,
}

fn is_announce_ctx(ctx: PktCtx) -> bool {
    matches!(ctx, PktCtx::Announce | PktCtx::PathResponse)
}

async fn run_arm(
    nodes: u32,
    topology: &Topology,
    seed: u64,
    frames: &[Vec<u8>],
    mode: TransportMode,
    inject: bool,
    loss_p: f64,
) -> anyhow::Result<ArmOutcome> {
    let link = LinkModel {
        // Ненулевая задержка: при нулевой весь каскад схлопывается в один
        // виртуальный миг, и зазор `SAME_HOPS_RELAY_GAP` (500 мс) перестаёт
        // различать уровни хопов — прибор терял бы ровно ту ось, ради которой
        // написан.
        latency_ms: 5,
        // `--loss 0`: ось seed'ов почти не двигается — сидированный поток
        // `SimNet` расходуется на потери/дубли/reorder, и на нуле потерь
        // первые два розыгрыша ничего не решают.
        // ⚠️ **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`: «три побайтово
        // одинаковых прогона» — снято, было ложью.** Замер 2026-08-31 на
        // loss-free сцене дал два разных `transport.bytes_on_wire` из девяти
        // прогонов (разброс 0.99%) — остаточная недетерминированность живёт в
        // `OsRng` крипто-пути и порядке итерации `HashMap` (`SIM-DET-RNG`), а
        // не в `SimNet`-RNG. Вывод ЭТОГО замера при этом устоял: эффекты ifac
        // (контрфакт `off` 3/5/8/12/20 против `on` 0.73/1.22/1.94) на два
        // порядка больше 1%-го дрожания — ложна была заявленная опора, а не
        // результат.
        // ⚠️ **`SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: «единственный
        // поток случайности» неполон** — тот же `StdRng` кормит и CSMA-backoff
        // модели среды (`net.rs`, `carrier_sense`), когда сцена её включает.
        loss: min_sim::LossModel::Uniform { p: loss_p },
        ..LinkModel::ideal()
    };
    let scenario = Scenario {
        seed,
        nodes,
        topology: topology.clone(),
        default_link: link,
        duration_ms: DRAIN_MS,
        workload: Workload::None,
        ..Default::default()
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &|_id| {
            let mut config = Config::default();
            config.transport.mode = mode;
            // Периодическая визитка не должна попасть в окно замера: её фон
            // иначе смешивается с впрыском. Стартовую визитку узел шлёт всё
            // равно, и она есть во ВСЕХ руках.
            config.announce.self_interval_secs = 86_400;
            config
        },
    })?;

    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);

    // Дать сцене подняться ДО впрыска.
    tokio::time::sleep(Duration::from_millis(SETTLE_MS)).await;

    let mut injected = 0usize;
    let mut injected_non_announce = 0usize;
    if inject {
        // Сосед с чужим сегментом: узел SimNet без `node_loop`, подключённый
        // только к узлу 0. Он ничего не принимает (узел 0 релеит
        // `broadcast_except(from)`), только шлёт.
        let (injector, iface) = run.net.add_node();
        run.net.connect(injector, NodeId(0), link);
        for raw in frames {
            let n = iface.broadcast(raw.clone()).await;
            assert_eq!(n, 1, "инжектор соединён ровно с узлом 0");
            injected += 1;
            if !matches!(try_parse_packet(raw), Some(IncomingPacket::Announce(_))) {
                injected_non_announce += 1;
            }
        }
    }

    run.run().await?;
    let report = run.shutdown().await;

    let mut hops_hist: BTreeMap<u8, u64> = BTreeMap::new();
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            class,
            hops: Some(h),
            ..
        } = rec.event
        {
            if class != PktClass::Announce {
                *hops_hist.entry(h).or_insert(0) += 1;
            }
        }
    }

    let tx_total: u64 = report.transport.tx_by_ctx.values().sum();
    let tx_non_announce: u64 = report
        .transport
        .tx_by_ctx
        .iter()
        .filter(|(ctx, _)| !is_announce_ctx(**ctx))
        .map(|(_, v)| *v)
        .sum();

    Ok(ArmOutcome {
        tx_total,
        tx_non_announce,
        hops_hist,
        injected,
        injected_non_announce,
    })
}

// -------------------------------------------------------------------- вывод

fn topology_of(name: &str) -> Topology {
    match name {
        "ring" => Topology::Ring,
        "mesh" | "full_mesh" => Topology::FullMesh,
        "line" => Topology::Line,
        "star" => Topology::Star { hub: NodeId(0) },
        other => panic!("неизвестная топология {other}: ring|mesh|line|star"),
    }
}

fn list_arg(args: &BTreeMap<String, String>, key: &str, default: &str) -> Vec<u64> {
    args.get(key)
        .map(String::as_str)
        .unwrap_or(default)
        .split(',')
        .map(|s| s.trim().parse::<u64>().expect("число"))
        .collect()
}

fn median(mut xs: Vec<f64>) -> (f64, f64, f64) {
    xs.sort_by(|a, b| a.partial_cmp(b).expect("не NaN"));
    (xs[xs.len() / 2], xs[0], xs[xs.len() - 1])
}

struct Point {
    per_frame: Vec<f64>,
    hist: BTreeMap<u8, u64>,
    off_relay: Vec<i64>,
}

#[allow(clippy::too_many_lines)]
fn campaign(
    runtime: &tokio::runtime::Runtime,
    label: &str,
    topology: &Topology,
    node_axis: &[u64],
    seeds: &[u64],
    frames: &[Vec<u8>],
    loss_p: f64,
) -> anyhow::Result<()> {
    println!(
        "\n######## пул: {label} · кадров K = {} · loss_p = {loss_p} ########",
        frames.len()
    );
    println!(
        "{:>6} {:>6} {:>9} {:>9} {:>9} {:>10} {:>10} {:>9} {:>10}",
        "nodes",
        "seed",
        "tx_ctrl",
        "tx_on",
        "tx_off",
        "relay_on",
        "relay_off",
        "на кадр",
        "tx_all_on"
    );
    let mut points: BTreeMap<u64, Point> = BTreeMap::new();
    for &n in node_axis {
        for &seed in seeds {
            let ctrl = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::On,
                false,
                loss_p,
            ))?;
            let on = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::On,
                true,
                loss_p,
            ))?;
            let off = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::Off,
                true,
                loss_p,
            ))?;

            // Считаем по НЕ-announce срезу: фон стартовых визиток и
            // впрыснутые announce'ы (которые релей всё равно не берёт) из
            // числителя уходят целиком, а не «примерно».
            let relay_on = on.tx_non_announce as i64
                - ctrl.tx_non_announce as i64
                - on.injected_non_announce as i64;
            let relay_off = off.tx_non_announce as i64
                - ctrl.tx_non_announce as i64
                - off.injected_non_announce as i64;
            let per_frame = relay_on as f64 / frames.len() as f64;
            println!(
                "{n:>6} {seed:>6} {:>9} {:>9} {:>9} {relay_on:>10} {relay_off:>10} \
                 {per_frame:>9.2} {:>10}",
                ctrl.tx_non_announce, on.tx_non_announce, off.tx_non_announce, on.tx_total
            );
            assert_eq!(on.injected, frames.len(), "рука on впрыснула не весь пул");
            assert_eq!(off.injected, frames.len(), "рука off впрыснула не весь пул");

            let p = points.entry(n).or_insert_with(|| Point {
                per_frame: Vec::new(),
                hist: BTreeMap::new(),
                off_relay: Vec::new(),
            });
            p.per_frame.push(per_frame);
            p.off_relay.push(relay_off);
            for (h, c) in &on.hops_hist {
                *p.hist.entry(*h).or_insert(0) += c;
            }
        }
    }

    println!("\n== свод {label}: коэффициент размножения на один впрыснутый кадр ==");
    println!(
        "{:>6} {:>10} {:>16} {:>14}",
        "nodes", "медиана", "разброс по seed", "контрфакт off"
    );
    for (n, p) in &points {
        let (med, lo, hi) = median(p.per_frame.clone());
        let off_max = p.off_relay.iter().copied().max().unwrap_or(0);
        println!(
            "{n:>6} {med:>10.2} {:>16} {:>14}",
            format!("{lo:.2}..{hi:.2}"),
            format!("max {off_max}")
        );
    }

    println!("\n== {label}: гистограмма хопов (не-announce приёмы, рука on) ==");
    for (n, p) in &points {
        let levels = p.hist.len();
        let min_h = p.hist.keys().min().copied().unwrap_or(0);
        let max_h = p.hist.keys().max().copied().unwrap_or(0);
        let total: u64 = p.hist.values().sum();
        println!("nodes={n}: уровней {levels}, hops {min_h}..{max_h}, приёмов {total}");
        for (h, c) in p.hist.iter().take(16) {
            println!("    hops={h:>3} : {c}");
        }
        if levels > 16 {
            println!("    … ещё {} уровней", levels - 16);
        }
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let key = raw[i].trim_start_matches("--").to_string();
        let value = raw.get(i + 1).cloned().unwrap_or_default();
        args.insert(key, value);
        i += 2;
    }

    let topo_name = args
        .get("topology")
        .cloned()
        .unwrap_or_else(|| "ring".to_string());
    let topology = topology_of(&topo_name);
    let node_axis = list_arg(&args, "nodes", "3,5,8,12,20");
    let seeds = list_arg(&args, "seeds", "1,2,3");
    let built = list_arg(&args, "built", "4000")[0] as usize;
    let loss_p: f64 = args
        .get("loss")
        .map(String::as_str)
        .unwrap_or("0")
        .parse()
        .expect("--loss — доля 0..1");

    let natural = parsable_foreign_frames(built);
    let (composition, relayable) = classify_pool(&natural);
    let anchored = anchored_frames(&natural);

    println!("== сцена замера ==");
    println!("топология              : {topo_name}");
    println!("ось развёртки          : nodes = {node_axis:?} (остальное закреплено)");
    println!("seed'ы                 : {seeds:?}");
    println!("потери канала (loss_p) : {loss_p}");
    println!(
        "прогонов               : {} (точек {} × seed'ов {} × рук 3 × пулов 2)",
        node_axis.len() * seeds.len() * 3 * 2,
        node_axis.len(),
        seeds.len()
    );
    println!("кадров соседа построено: {built}");
    println!(
        "из них разобралось (K) : {} ({:.2}%)",
        natural.len(),
        100.0 * natural.len() as f64 / built as f64
    );
    println!("из них релеябельных    : {relayable}");
    println!("пул anchored (hops:=0) : {}", anchored.len());
    assert!(
        !natural.is_empty(),
        "ноль разборов на {built} кадрах — прибор не исполнился"
    );
    assert!(
        !anchored.is_empty(),
        "пул anchored пуст — гистограмма читаться не будет"
    );
    println!("-- состав природного пула --");
    for (k, v) in &composition {
        println!("{v:>6}  {k}");
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?;

    campaign(
        &runtime,
        "natural (hops как у соседа)",
        &topology,
        &node_axis,
        &seeds,
        &natural,
        loss_p,
    )?;
    campaign(
        &runtime,
        "anchored (hops := 0)",
        &topology,
        &node_axis,
        &seeds,
        &anchored,
        loss_p,
    )?;

    println!("\nMARKER_AMP_DONE=1");
    Ok(())
}
