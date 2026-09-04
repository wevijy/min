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
//!
//! # РЕЗУЛЬТАТ (дописан после прогонов; пред-регистрация выше не правилась)
//!
//! Рамка всех четырёх рук: тот же worktree, профиль `release`, собственный
//! `CARGO_TARGET_DIR`, пять seed'ов `[1..5]`.
//!
//! | рука | оригиналов | ретрансляций | усиление | `legit_near` | `legit_far` |
//! |---|---|---|---|---|---|
//! | база, 10 Гц (до кода лечения, `f27317f`) | 405 | 3240 | **8.00** | 5/5 | 5/5 |
//! | база, 20 Гц — рычаг темпа | 805 | 6440 | 8.00 | 5/5 | 5/5 |
//! | **контрфакт** 10 Гц (лечение в дереве, порог = `INFINITY`) | 405 | 3240 | **8.00** | 5/5 | 5/5 |
//! | лечение, 10 Гц | 405 | **56** | **0.14** | 5/5 | 5/5 |
//! | лечение, 5 Гц (подпорог) | 205 | 1640 | 8.00 | 5/5 | 5/5 |
//!
//! **Сработал исход A**: медиана базы 8.00 при пороге чтения 4.0. Величина
//! линейна по темпу атакующего — удвоение числа запросов дало 3240 → 6440
//! (×1.99 при пороге чтения 1.5), то есть релей и был тем, что счёт
//! ограничивало. Вторая посылка исхода B тем самым опровергнута замером, а не
//! рассуждением.
//!
//! **Диапазоны не пересекаются**: база `[8.00..8.00]`, лечение
//! `[0.14..0.14]`, между ними множитель 58. ⚠️ Но разброс здесь **нулевой по
//! построению сцены**, а не потому, что измерение точное: линк идеальный,
//! `medium` выключен, топология не geo, и seed'ы разводят только генерацию
//! идентичностей и RNG среды — ни то, ни другое решения ретранслировать не
//! касается. Поэтому «непересечение диапазонов» здесь свидетельствует слабее,
//! чем на сцене с настоящим разбросом, и говорить о нём как о статистике
//! нельзя. Что действительно свидетельствует — **контрфакт**: та же строка
//! сцены, то же дерево, единственный подменённый рычаг (порог детектора), и
//! число возвращается к базовому байт-в-байт (3240). Гейт при этом краснеет —
//! то есть потолок 1.00 сторожит не пустоту, и это проверено, а не заявлено.
//!
//! **Обе контрольные руки зелёные на всех пяти seed'ах**, и `legit_far` тоже:
//! опасение «поток атакующего съест бюджет соседа глубже по цепочке»
//! не подтвердилось, и вот почему — узел 0 гасит поток на третьем запросе,
//! поэтому дальше по линии идут 2 запроса атакующего и 5 легитимных, что даёт
//! у узла 1 частоту 0.75 Гц. Детектор всплеска у него не включается вовсе.
//! Именно этим он и отличается от квоты: та бы вычла эти 7 из бюджета.
//!
//! **Что стоит подпороговая рука.** 8.00 на 5 Гц — это не дефект, а
//! измеренная ГРАНИЦА лечения: поток ниже порога проходит целиком, и цена
//! этого — до 8 ретрансляций в секунду с каждого соседа на узел. Такова же
//! цена у эталона. Граница названа числом, а не умолчанием, и у неё есть своя
//! рука (`sub_threshold_path_requests_are_not_limited`).

// Замерный прогон печатает числа человеку, который его читает: правило
// «в библиотеке только tracing» (workspace-линт `print_stdout`) к прибору
// не относится. Снято адресно, как в `prop_fanout_cap` и `clock_hazard`.
#![allow(clippy::print_stdout)]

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
/// Пауза между запросами атакующего (виртуальные мс) — 10 запросов в секунду,
/// выше порога `min_node::relay::PATH_REQUEST_BURST_FREQ_HZ` = 8.
const ATTACK_INTERVAL_MS: u64 = 100;
/// Подпороговая рука: 5 запросов в секунду. Максимум, которого достигает
/// скользящая частота при этом темпе, — 7.5 Гц (три отсчёта через 200 мс,
/// `n / span = 3 / 0.4`), то есть запас до порога есть и он не случайный.
const SUB_THRESHOLD_INTERVAL_MS: u64 = 200;
/// Запросов на подпороговой руке. Вдвое меньше: темп вдвое ниже, а окно
/// прогона держим тем же.
const SUB_THRESHOLD_REQUESTS: usize = 200;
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

async fn run_scene(seed: u64, attack_requests: usize, interval_ms: u64) -> StormRun {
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
        duration_ms: WARMUP_MS + attack_requests as u64 * interval_ms + DRAIN_MS,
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
    let legit_every = (LEGIT_INTERVAL_MS / interval_ms) as usize;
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
        tokio::time::sleep(Duration::from_millis(interval_ms)).await;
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
fn run_point(seed: u64, attack_requests: usize, interval_ms: u64) -> StormRun {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(run_scene(seed, attack_requests, interval_ms))
}

fn campaign(attack_requests: usize, interval_ms: u64) -> Vec<StormRun> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(*seed, attack_requests, interval_ms)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("прогон не паникует"))
            .collect()
    })
}

fn report(label: &str, runs: &[StormRun]) -> Vec<f64> {
    for (seed, r) in SEEDS.iter().zip(runs) {
        println!(
            "{label} seed {seed}: originals {} tx_total {} relayed {} amp {:.2} \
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
        "{label}: median amp {:.2}  min {:.2}  max {:.2}",
        median(amps.clone()),
        amps.iter().cloned().fold(f64::INFINITY, f64::min),
        amps.iter().cloned().fold(0.0_f64, f64::max)
    );
    amps
}

/// Живой контроль прибора: без него ноль читается как «не видно», а не как
/// «не было».
fn assert_instrument_alive(runs: &[StormRun]) {
    for r in runs {
        assert!(
            r.tx_total >= r.originals,
            "прибор мёртв: передач PathRequest {} при {} оригиналах",
            r.tx_total,
            r.originals
        );
    }
}

/// Потолок усиления под штормом. Замер лечения на этой точке — **0.14** на
/// всех пяти seed'ах (56 ретрансляций на 405 оригиналов); база до лечения —
/// **8.00** на всех пяти. Потолок 1.0 стоит между ними и означает буквально
/// «шторм не размножается»: ретрансляций меньше, чем оригиналов.
const AMPLIFICATION_CEILING_UNDER_STORM: f64 = 1.0;

/// Пол усиления на ПОДпороговом темпе. Тот же прибор, что и у потолка выше,
/// но читает противоположное: детектор всплеска обязан НЕ срабатывать на
/// трафике ниже своего порога.
///
/// Это не сторож значения константы (такой сторож следовал бы за ней и не
/// краснел бы никогда — `feedback_guardrail_watches_wrong_pair`), а сторож
/// ФОРМЫ механизма. Квота вида «N за окно» на этой руке покраснеет: она
/// режет и подпороговый поток тоже, а детектор всплеска — нет. Ровно этим
/// свойством легитимный трафик и защищён, и оно измеримо отдельно от
/// основного числа.
const AMPLIFICATION_FLOOR_SUB_THRESHOLD: f64 = 4.0;

#[test]
fn path_request_relay_is_rate_limited_under_storm() {
    let runs = campaign(ATTACK_REQUESTS, ATTACK_INTERVAL_MS);
    let amps = report("storm", &runs);
    assert_instrument_alive(&runs);

    let worst = amps.iter().cloned().fold(0.0_f64, f64::max);
    assert!(
        worst <= AMPLIFICATION_CEILING_UNDER_STORM,
        "усиление {worst:.2} ретрансляции на запрос при потолке \
         {AMPLIFICATION_CEILING_UNDER_STORM:.2} (замер до лечения 8.00, \
         после 0.14). Ищи путь ретрансляции PathRequest, обошедший \
         relay::PathRequestRelayLimiter, либо порог, поднятый выше темпа \
         сцены ({} запросов в секунду).",
        1000 / ATTACK_INTERVAL_MS
    );

    // Контрольная рука — читается ВМЕСТЕ с числом выше. Без неё зелёный
    // потолок не отличает «ограничили шторм» от «сломали path-request».
    for (seed, r) in SEEDS.iter().zip(&runs) {
        assert_eq!(
            r.legit_near, LEGIT_REQUESTS,
            "seed {seed}: легитимный сосед того же узла получил \
             {}/{LEGIT_REQUESTS} ретрансляций — поток одного соседа запер \
             остальных, то есть лимитер ключуется не на соседе",
            r.legit_near
        );
        assert_eq!(
            r.legit_far, LEGIT_REQUESTS,
            "seed {seed}: до дальнего конца линии дошло \
             {}/{LEGIT_REQUESTS} легитимных запросов",
            r.legit_far
        );
    }
}

/// Подпороговый темп: детектор не срабатывает, ретрансляция идёт как прежде.
///
/// Это ГРАНИЦА лечения, названная числом, а не умолчанием: поток ниже
/// [`min_node::relay::PATH_REQUEST_BURST_FREQ_HZ`] проходит целиком, и цена
/// этого — до порога ретрансляций в секунду с каждого соседа. Такова же цена
/// у эталона (`RNS Interface.should_ingress_limit_pr`), и наличие границы
/// здесь записано замером, а не обещанием, что её нет.
#[test]
fn sub_threshold_path_requests_are_not_limited() {
    let runs = campaign(SUB_THRESHOLD_REQUESTS, SUB_THRESHOLD_INTERVAL_MS);
    let amps = report("sub-threshold", &runs);
    assert_instrument_alive(&runs);

    let worst = amps.iter().cloned().fold(f64::INFINITY, f64::min);
    assert!(
        worst >= AMPLIFICATION_FLOOR_SUB_THRESHOLD,
        "усиление {worst:.2} на подпороговом темпе ({} запросов в секунду) \
         при поле {AMPLIFICATION_FLOOR_SUB_THRESHOLD:.2}. Механизм из \
         детектора всплеска превратился в квоту — она режет и штатный трафик, \
         а именно этого лечение обязано не делать.",
        1000 / SUB_THRESHOLD_INTERVAL_MS
    );
    for r in &runs {
        assert_eq!(r.legit_near, LEGIT_REQUESTS);
        assert_eq!(r.legit_far, LEGIT_REQUESTS);
    }
}
