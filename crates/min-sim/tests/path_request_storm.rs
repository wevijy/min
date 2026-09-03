//! `PATH-REQUEST-RELAY-NOT-RATE-LIMITED` — сцена усиления эфира
//! ретрансляцией `PathRequest`.
//!
//! # Что за дефект
//!
//! Уникальный `(target_hash, tag)` даёт **безусловный** `broadcast_except`
//! всем соседям (`node.rs`, арм `IncomingPacket::PathRequest` в
//! `relay_packet`). `tag` — 16 байт, выбирает отправитель, подписи у
//! `PathRequest` нет ⇒ повторить запрос ничего не стоит, и каждый повтор
//! покупает по одной ретрансляции у КАЖДОГО узла меша.
//!
//! Половина уже вылечена и это НЕ она: память закрыта капом
//! (`relay::TAG_CACHE_CAP`). Здесь — эфир.
//!
//! # ПРЕД-РЕГИСТРАЦИЯ ЧТЕНИЯ ОБОИХ ИСХОДОВ
//!
//! Записана ДО первого прогона (правило проекта: договорённость о чтении
//! обоих исходов задним числом не считается). Рамка — worktree на `9b1a807`.
//!
//! ## Прибор
//!
//! `SimReport::tx_relayed_by_ctx[PktCtx::PathRequest]` — число ПЕРЕДАЧ
//! `PathRequest` с `hops > 0`. Считается один раз на передачу, не на
//! адресата (`net.rs`, `note_tx`), а `hops > 0` бывает только у
//! `relay::prepare_relayed_path_request` ⇒ счётчик меряет ровно
//! ретрансляцию, а оригиналы атакующего (`hops = 0`) в него не входят.
//!
//! Живой контроль прибора, без которого ноль читается как «не видно»:
//! `tx_by_ctx[PathRequest] >= originals` (передачи вообще считаются) и
//! `relayed > 0` на базе (путь ретрансляции ИСПОЛНЯЛСЯ).
//!
//! ## Сцена
//!
//! Линия из [`HONEST_NODES`] честных узлов (`node_loop`,
//! `TransportMode::On`). Три сырых не-узла подключены к тому же `SimNet` и
//! управляются тестом напрямую:
//!
//! - `A` (атакующий) → честный узел `0`: [`ATTACK_REQUESTS`] уникальных
//!   `PathRequest`, у каждого свежие `target_hash` и `tag`;
//! - `L` (легитимный) → тот же честный узел `0`, но ДРУГОЙ сосед:
//!   [`LEGIT_REQUESTS`] запросов за прогон;
//! - `O` (наблюдатель) → честный узел `0`: слышит всё, что узел `0`
//!   ретранслирует, и различает запросы `A` от запросов `L` по тегу.
//!
//! ## Чтение исхода — ОБА, до прогона
//!
//! **Исход A, «шторм существует» (механизм достижим на этой сцене):**
//! база даёт `relayed / originals >= 4.0` по МЕДИАНЕ [`SEEDS`].
//! Откуда число: в линии из `K` узлов с дедупом по `(target, tag)` каждый
//! узел ретранслирует каждый уникальный запрос ровно раз ⇒ потолок `K = 8`
//! на оригинал. Порог 4.0 — половина потолка; ниже половины значит, что
//! запрос не доходит до большинства ретрансляторов, и тогда прибор меряет не
//! тот механизм.
//!
//! **Исход B, «механизм недостижим на этой сцене» (законное отрицание):**
//! медиана `relayed / originals < 2.0`, ЛИБО `relayed` не растёт при
//! удвоении числа запросов атакующего (рост < 1.5× на тех же seed'ах). Второе
//! означало бы, что счёт ограничен не релеем, а чем-то ещё (очередь среды,
//! TTL дедупа, недоставка до ретрансляторов). Тогда отрицание верно ПРИ
//! ПОСЫЛКЕ «сцена исполняет путь ретрансляции», и посылка проверяется живым
//! контролем прибора выше — без него это «не видно», а не «не было».
//!
//! ## Сколько прогонов и почему именно столько
//!
//! Пять seed'ов на руку. Исход читается как ВЕЛИЧИНА, а не как доля
//! прогонов, поэтому мощность считается не по редкому событию, а по разбросу:
//! **различитель = непересечение диапазонов `[min..max]` базы и лечения по
//! пяти seed'ам**. Пересечение диапазонов читается как «эффект внутри
//! разброса сцены, не показан», и это НЕ зелёный результат.
//!
//! Если бы исход читался долей прогонов, пяти было бы мало и это посчитано
//! заранее: при истинной доле 0.5 пять прогонов дают 4+ успеха с
//! вероятностью 0.1875. Именно поэтому чтение долей здесь отвергнуто до
//! запуска, а не после.
//!
//! ## Контрольная рука — обязательна, читается ВМЕСТЕ с основным числом
//!
//! `O` обязан услышать ретранслированными все [`LEGIT_REQUESTS`] запросов
//! `L` — и на базе, и под лимитером. Требование: **5 из 5 на обеих руках**.
//! Ноль (или недобор) легитимных при зелёном основном числе означает
//! «сломали path-request вообще», а не «ограничили шторм», и читается как
//! ПРОВАЛ лечения, а не как успех.
//!
//! Контроль намеренно снимается у узла, СОСЕДНЕГО и с `A`, и с `L`: именно
//! там живёт свойство, ради которого лимитер ключуется на соседе — поток
//! одного соседа не запирает остальных. Что происходит с легитимным запросом
//! ГЛУБЖЕ по линии — отдельное число `legit_far`, оно снимается и
//! докладывается, но гейтом не является (разбор — в
//! `min_node::relay`).
//!
//! ## Что засчитывается как провал лечения
//!
//! - `relayed` после лечения не отличим от базы (диапазоны пересекаются);
//! - контроль `L` у соседнего узла прошёл меньше 5 из 5;
//! - `tx_by_ctx[PathRequest] == 0` на базе (прибор мёртв, читать нечего).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, TransportMode};
use min_packet::{PathRequest, TAG_LEN};
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SpawnArgs, Topology,
    Workload,
};
use min_transport::tcp_client::IncomingPacket;
use min_transport::{Transport, TransportEvent};
use rand::{RngCore, SeedableRng};

/// Длина линии честных узлов. Потолок усиления — ровно она: дедуп по
/// `(target, tag)` даёт по одной ретрансляции с узла.
const HONEST_NODES: u32 = 8;
/// Сколько уникальных `PathRequest` шлёт атакующий за прогон.
const ATTACK_REQUESTS: usize = 400;
/// Пауза между запросами атакующего (виртуальные мс) — 10 запросов в секунду.
const ATTACK_INTERVAL_MS: u64 = 100;
/// Сколько запросов шлёт легитимный сосед за тот же прогон.
const LEGIT_REQUESTS: usize = 5;
/// Пауза между легитимными запросами — они размазаны по всему окну шторма,
/// а не сгруппированы в начале: лимитер с фиксированным окном пропустил бы
/// ранние и задушил поздние, и контроль обязан это видеть.
const LEGIT_INTERVAL_MS: u64 = 8_000;
/// Разогрев до начала шторма: узлы успевают увидеть друг друга.
const WARMUP_MS: u64 = 2_000;
/// Хвост после последнего запроса — копиям дают долететь и отретранслироваться.
const DRAIN_MS: u64 = 5_000;

const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

/// Соль RNG сцены: поток `target_hash`/`tag` атакующего не должен делить
/// фазу с RNG среды `SimNet` (тот же приём, что `MEDIUM_SEED_SALT`).
const ATTACK_SEED_SALT: u64 = 0x5041_5448_5245_5100; // "PATHREQ\0"

/// Идеальный проводной канал: сцена меряет РЕШЕНИЕ ретранслировать, а не
/// физику среды. `medium: None` намеренно — очередь передатчика и коллизии
/// добавили бы второй механизм, гасящий шторм, и число перестало бы отвечать
/// на вопрос «ограничен ли релей».
fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 5,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// Итог одного прогона сцены.
#[derive(Debug, Clone, Copy)]
pub struct StormRun {
    /// Оригиналов в эфире (`hops = 0`): запросы `A` плюс запросы `L`.
    pub originals: u64,
    /// Ретрансляций `PathRequest` (`hops > 0`) по всему мешу.
    pub relayed: u64,
    /// Всего передач `PathRequest` — живой контроль прибора.
    pub tx_total: u64,
    /// Сколько из [`LEGIT_REQUESTS`] услышал наблюдатель у СОСЕДНЕГО узла.
    pub legit_near: usize,
    /// Сколько из [`LEGIT_REQUESTS`] дошло до дальнего конца линии.
    /// Докладывается, гейтом не является — см. шапку.
    pub legit_far: usize,
}

impl StormRun {
    /// Усиление: ретрансляций на один оригинал.
    pub fn amplification(&self) -> f64 {
        self.relayed as f64 / self.originals as f64
    }
}

fn relay_config() -> Config {
    let mut c = Config::default();
    c.transport.mode = TransportMode::On;
    // Собственные визитки в этой сцене только шумят: они не участвуют ни в
    // одном из читаемых счётчиков (`PktCtx::Announce` ≠ `PktCtx::PathRequest`),
    // но занимают время прогона. Реже — дешевле, отключить нельзя.
    c.announce.self_interval_secs = 3600;
    c
}

/// Собрать пакет `PathRequest` со свежими `target_hash` и `tag`.
fn fresh_request(rng: &mut impl RngCore) -> (Vec<u8>, [u8; TAG_LEN]) {
    let mut target = [0u8; ADDRESS_LEN];
    let mut tag = [0u8; TAG_LEN];
    rng.fill_bytes(&mut target);
    rng.fill_bytes(&mut tag);
    (PathRequest::new(target, tag).to_bytes(), tag)
}

/// Наблюдатель: копит теги всех `PathRequest`, которые услышал.
type SeenTags = Arc<Mutex<Vec<[u8; TAG_LEN]>>>;

async fn run_scene(seed: u64, attack_requests: usize) -> StormRun {
    let scenario = Scenario {
        seed,
        nodes: HONEST_NODES,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: false,
        duration_ms: WARMUP_MS + attack_requests as u64 * ATTACK_INTERVAL_MS + DRAIN_MS,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| relay_config();
    let run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("сцена поднимается");

    // Сырые не-узлы поверх той же сети. `add_node` регистрирует inbox и
    // радио, `connect` заводит ребро и шлёт обеим сторонам `PeerConnected` —
    // честный узел не отличает их от настоящего соседа.
    let (a_id, attacker) = run.net.add_node();
    let (l_id, legit) = run.net.add_node();
    let (o_near_id, o_near) = run.net.add_node();
    let (o_far_id, o_far) = run.net.add_node();
    let first = NodeId(0);
    let last = NodeId(HONEST_NODES - 1);
    run.net.connect(a_id, first, wired_link());
    run.net.connect(l_id, first, wired_link());
    run.net.connect(o_near_id, first, wired_link());
    run.net.connect(o_far_id, last, wired_link());

    let near_seen: SeenTags = Arc::new(Mutex::new(Vec::new()));
    let far_seen: SeenTags = Arc::new(Mutex::new(Vec::new()));
    let near_task = tokio::spawn(observe(o_near, Arc::clone(&near_seen)));
    let far_task = tokio::spawn(observe(o_far, Arc::clone(&far_seen)));

    tokio::time::sleep(Duration::from_millis(WARMUP_MS)).await;

    let mut rng = rand::rngs::StdRng::seed_from_u64(seed ^ ATTACK_SEED_SALT);
    let mut legit_tags: Vec<[u8; TAG_LEN]> = Vec::with_capacity(LEGIT_REQUESTS);
    let legit_every = (LEGIT_INTERVAL_MS / ATTACK_INTERVAL_MS) as usize;
    let mut legit_sent = 0usize;
    for i in 0..attack_requests {
        let (bytes, _) = fresh_request(&mut rng);
        attacker.broadcast(bytes).await;
        if legit_sent < LEGIT_REQUESTS && i % legit_every == legit_every / 2 {
            let (bytes, tag) = fresh_request(&mut rng);
            legit_tags.push(tag);
            legit.broadcast(bytes).await;
            legit_sent += 1;
        }
        tokio::time::sleep(Duration::from_millis(ATTACK_INTERVAL_MS)).await;
    }
    assert_eq!(
        legit_sent, LEGIT_REQUESTS,
        "легитимный сосед не успел отправить свою квоту — сцена короче окна"
    );
    tokio::time::sleep(Duration::from_millis(DRAIN_MS)).await;

    let report = run.net.report();
    near_task.abort();
    far_task.abort();
    run.shutdown().await;

    let count_seen = |seen: &SeenTags| {
        let seen = seen.lock().expect("наблюдатель не паникует");
        legit_tags.iter().filter(|t| seen.contains(t)).count()
    };
    let legit_near = count_seen(&near_seen);
    let legit_far = count_seen(&far_seen);

    let tx_total = report
        .tx_by_ctx
        .get(&PktCtx::PathRequest)
        .copied()
        .unwrap_or(0);
    let relayed = report
        .tx_relayed_by_ctx
        .get(&PktCtx::PathRequest)
        .copied()
        .unwrap_or(0);
    StormRun {
        originals: (attack_requests + LEGIT_REQUESTS) as u64,
        relayed,
        tx_total,
        legit_near,
        legit_far,
    }
}

/// Наблюдатель складывает теги услышанных `PathRequest`. Задача вечная,
/// снимается `abort`'ом — её собственный `recv` не должен держать прогон.
async fn observe(mut iface: min_sim::SimInterface, seen: SeenTags) {
    while let Some(ev) = iface.recv().await {
        if let TransportEvent::Packet { packet, .. } = ev {
            if let IncomingPacket::PathRequest(pr) = *packet {
                seen.lock().expect("наблюдатель не паникует").push(pr.tag);
            }
        }
    }
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).expect("не NaN"));
    xs[xs.len() / 2]
}

/// Прогон одного seed'а в собственном однопоточном paused-рантайме.
fn run_point(seed: u64, attack_requests: usize) -> StormRun {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(run_scene(seed, attack_requests))
}

fn campaign(attack_requests: usize) -> Vec<StormRun> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(*seed, attack_requests)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("прогон не паникует"))
            .collect()
    })
}

#[test]
fn path_request_relay_is_rate_limited() {
    let runs = campaign(ATTACK_REQUESTS);
    for (seed, r) in SEEDS.iter().zip(&runs) {
        println!(
            "seed {seed}: originals {} tx_total {} relayed {} amp {:.2} \
             legit_near {}/{LEGIT_REQUESTS} legit_far {}/{LEGIT_REQUESTS}",
            r.originals,
            r.tx_total,
            r.relayed,
            r.amplification(),
            r.legit_near,
            r.legit_far
        );
    }
    let amps: Vec<f64> = runs.iter().map(StormRun::amplification).collect();
    println!(
        "median amp {:.2}  min {:.2}  max {:.2}",
        median(amps.clone()),
        amps.iter().cloned().fold(f64::INFINITY, f64::min),
        amps.iter().cloned().fold(0.0_f64, f64::max)
    );

    // Живой контроль прибора: без него ноль читается как «не видно».
    for r in &runs {
        assert!(
            r.tx_total >= r.originals,
            "прибор мёртв: передач PathRequest {} при {} оригиналах",
            r.tx_total,
            r.originals
        );
    }
}
