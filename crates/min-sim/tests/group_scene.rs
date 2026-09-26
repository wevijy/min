// SPDX-License-Identifier: Apache-2.0
//! `SIM-GROUP-SCENE`: группа в симуляторе — есть ли она вообще, и чего стоит.
//!
//! **Что было.** До 2026-08-23 симулятор не умел группы как класс, и в отчётах
//! это выглядело нулём по `kp_req` / `kp_resp` / `Welcome` — то есть
//! неотличимо от «проблемы нет». Причина оказалась не там, где её искали:
//! команды в узле были всегда (`CreateGroup`, `SendGroupMessage`), не хватало
//! ровно двух действий расписания. Они добавлены (`group_create`,
//! `group_send`), сцена — `scenarios/group_air_cost.toml`.
//!
//! **Прибор — события, а не классы пакетов.** Групповой трафик целиком едет
//! как LXMF, отдельного класса у него нет, поэтому «исполнился ли механизм»
//! спрашивается у `NodeEvent`: `GroupCreated` эмитится и создателем, и
//! **вступившим по Welcome'у** (`node.rs:666,804`), значит его счёт — это
//! «сколько узлов реально имеют группу».
//!
//! # Замер 2026-08-23, две руки по 5 seed'ов
//!
//! Четверо в полном меше, владелец 0 зовёт 1/2/3 на 40-й секунде, три
//! сообщения на 90/120/150-й. Ожидание при полном успехе: `created = 4`
//! (владелец + трое), `messages = 9` (три сообщения × трое).
//!
//! | рука | `created` | вступили | `messages` из 9 |
//! |---|---|---|---|
//! | `tcp_lan`, без `[medium]` | **4 / 4 / 4 / 4 / 4** | 3 из 3 всегда | **9 / 9 / 9 / 9 / 9** |
//! | `ble` + `[medium] ble`    | 3 / 4 / 3 / 4 / 3 | 2-3 из 3 | 3 / 6 / 3 / 6 / 4 |
//!
//! **Что этим доказано.** Механизм группы исправен: на линке без потерь он
//! даёт 100% на всех пяти seed'ах. Теряет носитель — на BLE-классе линка
//! доезжает **треть-две трети** групповых сообщений, а вступает не всякий
//! приглашённый. Это входное число для решения по
//! `GROUP-META-SIZE-CLASS-VISIBLE`: там цена альтернативы (Resource-over-Link,
//! «14× пакетов») считалась расчётом на сцене, которой не существовало.
//!
//! **Находка, видимая пользователю (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`).**
//! `members_added = 3` на **каждом** seed'е обеих рук — включая те, где
//! реально вступил один. Событие эмитится сразу после того, как владелец
//! добавил члена в СВОЁ дерево и поставил Welcome в очередь повторов
//! (`node.rs:1100-1131`), то есть означает «поставлено в очередь», а не
//! «человек в группе». В интерфейсе это читается как «участников: 4».

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");

/// Что сцена показала про группу.
#[derive(Default, Debug)]
struct GroupOutcome {
    /// Узлов, у которых группа реально появилась (создатель + вступившие).
    created: u32,
    /// Сколько раз владелец сказал «член добавлен» — см. шапку.
    members_added: u32,
    invite_failed: u32,
    messages_received: u32,
    /// (узел, виртуальное время приёма) — чтобы видеть, КТО не получил.
    received_by: Vec<(u32, u64)>,
    /// (узел, epoch) применённых Commit'ов.
    commits: Vec<(u32, u64)>,
}

/// Сцена на быстром линке без общей среды: линк и `[medium]` — ровно два
/// изменённых предмета, всё остальное то же самое.
fn lan_variant() -> String {
    SCENARIO
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
}

fn run_scene_on(seed: u64, scenario_toml: &str) -> GroupOutcome {
    let mut loaded = load_scenario_str(scenario_toml).expect("сценарий парсится");
    loaded.scenario.seed = seed;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
            c.announce.self_interval_secs = 5;
            c
        };
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("сцена стартует");

        let mut out = GroupOutcome::default();
        let deadline = Duration::from_millis(loaded.scenario.duration_ms);
        let _ = tokio::time::timeout(deadline, async {
            while let Some((who, at, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::GroupCreated { .. } => out.created += 1,
                    NodeEvent::GroupMemberAdded { .. } => out.members_added += 1,
                    NodeEvent::GroupMemberInviteFailed { .. } => out.invite_failed += 1,
                    NodeEvent::GroupCommitApplied { new_epoch, .. } => {
                        out.commits.push((who.0, new_epoch));
                    }
                    NodeEvent::GroupMessageReceived { .. } => {
                        out.messages_received += 1;
                        out.received_by.push((who.0, at));
                    }
                    _ => {}
                }
            }
        })
        .await;
        out
    })
}

/// Гейт механизма: на линке без потерь группа обязана сойтись целиком.
///
/// Числа здесь — не «типично», а **инвариант**: терять на `tcp_lan` нечему.
/// Если этот тест покраснеет, сломан сам групповой путь (kp-обмен, Welcome,
/// Commit или fan-out), и искать надо там, а не в носителе.
#[test]
fn on_a_lossless_link_the_whole_group_converges() {
    let lan = lan_variant();
    // Два seed'а, а не пять: сцена дорогая (четыре узла с MLS-знакомством на
    // 180 виртуальных секунд), а cargo гоняет тест-бинари параллельно — то
    // есть каждый лишний прогон здесь утяжеляет станок соседним гейтам,
    // которые нагрузочно-зависимы по замеру (`QUEUE_DROPS_CEILING`).
    // Инвариант «на линке без потерь сходится целиком» не требует выборки:
    // терять там нечему, и один контрпример уже опровергает.
    for seed in 1..=2 {
        let out = run_scene_on(seed, &lan);
        assert_eq!(
            out.created, 4,
            "seed {seed}: группа появилась не у всех четверых — {out:?}"
        );
        assert_eq!(
            out.members_added, 3,
            "seed {seed}: владелец поставил в очередь не три Welcome'а — {out:?}"
        );
        assert_eq!(out.invite_failed, 0, "seed {seed}: {out:?}");
        assert_eq!(
            out.messages_received, 9,
            "seed {seed}: доехало не 9 групповых сообщений из 9 — {out:?}"
        );
    }
}

/// Сколько раз сцена на BLE получает право показать хоть одно вступление.
///
/// `SIM-BLE-GROUP-SCENE-FAILS-UNDER-LOAD`: «ни один приглашённый не вступил»
/// на исправном механизме — не редкость, а исход одного прогона с частотой
/// около 5%, и от нагрузки машины он НЕ зависит. Замер 2026-09-13, seed 1,
/// прежнее одиночное утверждение: 14 красных из 280 прогонов без нагрузки и
/// 1 из 88 под 4-8-кратной переподпиской двух ядер.
///
/// Механизм — лотерея эфира, а не часы. Welcome едет нарезкой из 19-23
/// пакетов, каждый теряется по-фрагментно (`p_frag = 0.02`), и по логам 80
/// прогонов вступлением кончились 116 из 295 Welcome'ов, ушедших с
/// передатчика целиком. Очередь передатчика (32 кадра) срезает хвост залпа,
/// когда тот же пакет уходит всем членам разом, а до конца сцены помещается
/// ровно один тик повторов (120-я секунда). Контрфакты на одном бинаре: без
/// потерь эфира (`loss_p = 0`) — 0 красных из 120; без среза очереди
/// (`queue_depth = 4096`) — 3 из 60, то есть срез сдвигает `created` вниз, но
/// красного не делает; без обоих — 0 из 60 и `created = 4` в 57 прогонах.
///
/// Порядок `HashMap` и `OsRng` у каждого прогона свои (`SIM-DET-RNG`); если
/// прогоны при этом независимы, три пустых подряд на исправном механизме —
/// около 0.05³ ≈ 1.3·10⁻⁴, а сломанный путь Welcome краснеет при любом числе
/// попыток. Проба прекращается на первом вступлении: в ~95% случаев тест
/// стоит, как раньше, один прогон.
const BLE_JOIN_ATTEMPTS: usize = 3;

/// Сцена на BLE — **замер, а не гейт**: числа гуляют по seed'ам и по
/// прогонам (`SIM-DET-RNG`), поэтому утверждается только то, что механизмы
/// вообще исполняются. Величины — в шапке файла.
#[test]
fn on_ble_the_group_mechanisms_execute_at_all() {
    let mut outcomes = Vec::with_capacity(BLE_JOIN_ATTEMPTS);
    for _ in 0..BLE_JOIN_ATTEMPTS {
        let out = run_scene_on(1, SCENARIO);
        // `GROUP-MEMBERS-ADDED-ASSERT-IS-INVARIANT`: это НЕ показатель успеха
        // приглашения, и прежняя формулировка («владелец не досчитался
        // приглашённых») читалась ровно так — то есть обещала различать руки,
        // которых не различает. Замер: `members_added = 3` на КАЖДОМ seed'е
        // обеих рук, включая те, где реально вступил один. Причина названа в
        // шапке (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`): событие эмитится, когда
        // владелец добавил члена в своё дерево и поставил Welcome в очередь
        // повторов.
        //
        // Утверждение оставлено ровно как трипвайр этой семантики: если
        // однажды событие начнёт означать «человек в группе», на BLE оно
        // упадёт ниже трёх, и красный тест обязан читаться как «сменилось
        // значение события», а не «сеть стала терять». Инвариант, поэтому
        // проверяется в КАЖДОЙ попытке, а не только в последней.
        assert_eq!(
            out.members_added, 3,
            "число GroupMemberAdded ушло от инварианта «сколько Welcome'ов \
             поставлено в очередь». Если событие теперь означает фактическое \
             вступление — это смена семантики, и её надо провести через шапку \
             файла и через UI («участников: N»), а не молча: {out:?}"
        );
        let joined = out.created >= 2;
        outcomes.push(out);
        if joined {
            return;
        }
    }
    panic!(
        "группа не появилась ни у кого, кроме владельца, ни в одной из \
         {BLE_JOIN_ATTEMPTS} попыток (на исправном механизме ≈ 1.3·10⁻⁴, см. \
         `BLE_JOIN_ATTEMPTS`): {outcomes:?}"
    );
}
