//! `SIM-LONG-BODY-SCENE`: длинное 1-1 тело едет secure-Resource'ом по эфиру.
//!
//! Чего не хватало. `PKT-F12-mtu-policy` перевёл тело сверх
//! `SECURE_BODY_LXMF_MAX` с честного отказа на Resource поверх того же
//! secure-Link'а. Корректность была доказана двумя 2-узловыми e2e, а цена на
//! эфире — ничем: замер `SIM-COVERAGE-MATRIX` показал, что у всех 27 сцен
//! `payload_bytes` = 64 либо 128, то есть **порога 440 не достигала ни одна**.
//!
//! Замеры сцены (BLE, `p_frag` = 0.02, одиночная отправка, 5 seed'ов, медианы)
//! — до и после `PKT-F20`:
//!
//! | тело | байт эфира до | после | ×тело до | ×тело после | стартов до | после |
//! |------|---------------|-------|----------|-------------|------------|-------|
//! | 32 КБ | 122 374 | 78 108 | ×3.7 | ×2.4 | 3 | 2 |
//! | 64 КБ | 218 352 | 152 117 | ×3.3 | ×2.3 | — | 2 |
//! | 128 КБ | **805 390** | **324 170** | ×6.1 | ×2.5 | **9** | 2 |
//!
//! Разбросы на 128 КБ — [658828..994246] против [185696..335065]: **не
//! пересекаются**, то есть это доказательство, а не направление.
//!
//! **Плотная каденция даёт ложный потолок.** На дефолтном `period_ms` = 15 с
//! доставка падает не из-за предела тела, а из-за переполнения очереди: одна
//! передача не успевает закончиться до следующей отправки. Одиночной отправкой
//! все размеры вплоть до 128 КБ доходят с ratio = 1.000. Разделять эти два
//! вопроса обязательно, иначе «длинное тело не работает» будет сказано про
//! нагрузку, а не про размер.
//!
//! **Пересчёт 2026-08-07: канал стал вдвое быстрее, сцену пришлось подтянуть.**
//! Записанные числа (32 КБ → 0.750, 64 КБ → 0.417) больше не воспроизводятся —
//! вся кривая сдвинулась ровно на одну ступень по размеру:
//!
//! | тело | доставка ДО (2026-07) | доставка ПОСЛЕ (3 прогона) |
//! |------|----------------------|----------------------------|
//! | 32 КБ | 0.750 (9/12) | **1.000 (12/12) — перегруза нет** |
//! | 48 КБ | — | 0.833..0.917 (10..11/12) — пограничная |
//! | 64 КБ | 0.417 (5/12) | **0.667..0.750 (8..9/12)** |
//! | 96 КБ | — | 0.417..0.500 (5..6/12) |
//!
//! Причина — не один коммит, а сумма правок дня; замер частотой падения
//! `dense_cadence` (5 прогонов на точку): база `abbd553` **0/10**, уже на
//! `0e83b1c` (адаптивный RTT вернулся на retry-путь, интервал повтора
//! 6.05 → 1.0 с) **3/5**, дальше плато 2..3/5, и на `52314c6` (`A5-PULL`,
//! первый контакт больше не ждёт тик опроса) **5/5** — детерминированно.
//! Поэтому плотная рука переведена на **64 КБ**: это тот же запас, что сцена
//! имела на 32 КБ до правок (9/12), а не подгонка ассерта под факт.
//! Если запас снова исчезнет — предохранитель в `dense_cadence_…` скажет об
//! этом, и правильный ответ снова «подтянуть сцену», а не «ослабить порог».

use min_node::sender::SECURE_BODY_LXMF_MAX;
use min_sim::{load_scenario_str, run_once, LoadedScenario, PktCtx, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/long_body.toml");

struct Outcome {
    sent: u64,
    delivered: u64,
    ratio: f64,
    tx: std::collections::BTreeMap<PktCtx, u64>,
    /// Сумма `pq_bundle_pull_started` по узлам: сцена обязана держать её в нуле.
    bundle_pulls: u64,
    /// `PKT-F20`: сколько РАЗ тело поехало новым Resource'ом.
    tx_started: u64,
    /// Байты на проводе — цена доставки этого тела.
    bytes_on_wire: u64,
    /// `PKT-F6c`: медиана e2e-задержки, **виртуальные** мс сцены. От профиля
    /// сборки не зависит (paused-clock), поэтому пригодна как порог.
    p50_ms: u64,
}

fn run_scene_with(mutate: impl FnOnce(&mut LoadedScenario)) -> Outcome {
    let mut loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    mutate(&mut loaded);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        }))
        .expect("прогон");
    let e2e = out.summary.e2e.expect("workload задан ⇒ e2e-отчёт есть");
    Outcome {
        sent: e2e.sent,
        delivered: e2e.delivered,
        ratio: e2e.delivery_ratio,
        tx: out.summary.transport.tx_by_ctx.clone(),
        bundle_pulls: out
            .summary
            .node_metrics
            .iter()
            .map(|m| m.pq_bundle_pull_started)
            .sum(),
        tx_started: out
            .summary
            .node_metrics
            .iter()
            .map(|m| m.resource_tx_started)
            .sum(),
        bytes_on_wire: out.summary.transport.bytes_on_wire,
        p50_ms: e2e.latency.as_ref().map(|l| l.p50_ms).unwrap_or(u64::MAX),
    }
}

fn count(o: &Outcome, ctx: PktCtx) -> u64 {
    o.tx.get(&ctx).copied().unwrap_or(0)
}

/// Гейт на саму постановку: тело сцены обязано быть ЗА порогом, иначе она
/// молча перестаёт проверять Resource-путь и превращается в ещё одну сцену
/// про короткое сообщение. Сверяется с настоящей константой `min-node`, а не
/// с числом 440 — поднимут порог, и тест скажет об этом, а не соврёт.
#[test]
fn scene_body_is_over_the_single_packet_gate() {
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    let payload = match loaded.scenario.workload {
        min_sim::Workload::Uniform { payload_bytes, .. } => payload_bytes,
        other => panic!("сцена рассчитана на uniform-workload, а не {other:?}"),
    };
    assert!(
        payload > SECURE_BODY_LXMF_MAX,
        "payload_bytes = {payload} не превышает SECURE_BODY_LXMF_MAX = {SECURE_BODY_LXMF_MAX}: \
         тело уедет одним пакетом, и сцена перестанет исполнять secure-Resource"
    );
}

/// Второй гейт постановки: подтяжка PQ-бандла едет тем же Resource'ом, и её
/// части легли бы в те же счётчики, что части тела. Тогда «secure-Resource
/// исполняется» стало бы непроверяемым — непонятно, чьи это части.
#[test]
fn scene_has_no_bundle_pull_to_pollute_resource_counters() {
    let o = run_scene_with(|_| {});
    assert_eq!(
        o.bundle_pulls, 0,
        "в сцене случилась подтяжка бандла ({} шт.) — значит known_peers перестал \
         засеваться, и Resource-счётчики больше не относятся к телу",
        o.bundle_pulls
    );
}

/// Главное утверждение: длинное тело действительно едет Resource'ом ПО ЭФИРУ,
/// а не single-packet'ом и не отказом. До этой сцены путь был покрыт только
/// 2-узловыми e2e без модели среды.
#[test]
fn long_body_travels_by_secure_resource_over_the_air() {
    let o = run_scene_with(|_| {});
    assert_eq!(o.ratio, 1.0, "доставлено {}/{}", o.delivered, o.sent);
    let (adv, part, prf) = (
        count(&o, PktCtx::ResourceAdv),
        count(&o, PktCtx::ResourcePart),
        count(&o, PktCtx::ResourceProof),
    );
    assert!(
        adv > 0 && part > 0 && prf > 0,
        "secure-Resource не исполнился: ADV={adv} part={part} PRF={prf}. \
         Тело уехало каким-то другим путём (single-packet? отказ?)"
    );
    // По одной передаче на сообщение — иначе счётчики говорят о перезапусках,
    // а не о теле. Верхняя граница щедрая: ретрансмит ADV законен.
    assert!(
        adv >= o.sent,
        "ADV ({adv}) меньше числа отправок ({}) — часть сообщений уехала не \
         Resource'ом",
        o.sent
    );
}

/// Крупное тело: 32 КБ одиночной отправкой. Здесь же впервые исполняется
/// `resource_hmu` (0x04) — карта хешей исчерпывается только на такой передаче,
/// и во всех 27 прежних сценах эта клетка была пустой.
#[test]
fn single_large_body_arrives_and_exercises_hashmap_update() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 32 * 1024;
            // Больше окна прогона ⇒ ровно одна отправка. Без этого сцена мерит
            // переполнение очереди, а не размер тела (см. шапку).
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.sent, 1, "ожидалась ровно одна отправка, было {}", o.sent);
    assert_eq!(
        o.ratio, 1.0,
        "32 КБ одиночной отправкой не дошли: {}/{}",
        o.delivered, o.sent
    );
    assert!(
        count(&o, PktCtx::ResourceHmu) > 0,
        "HMU не исполнился даже на 32 КБ — либо карта хешей перестала \
         исчерпываться, либо передача пошла другим путём. tx = {:?}",
        o.tx
    );
}

/// `PKT-F20`: одна отправка — одна передача, а не девять.
///
/// Пока гейта не было, delivery-тик (раз в 10 с) перешифровывал тело и
/// стартовал **новый** Resource поверх идущего, не сняв прежний. На 128 КБ,
/// которые едут ~87 с, это давало девять параллельных копий одного тела:
/// `res_tx_started` = 9, `resource_adv` = 11, части в эфире ×4.4 к телу.
///
/// Порог 3 (а не 1) — намеренно. Гейт держит только ДВИЖУЩУЮСЯ передачу;
/// вставшую на нуле повтор обязан обгонять, и один-два таких обгона на сцене с
/// потерями законны. Девять — уже не обгон, а шторм.
#[test]
fn one_send_is_one_transfer_not_a_storm_of_restarts() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 128 * 1024;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(
        o.sent, 1,
        "сцена должна отправить ровно раз, было {}",
        o.sent
    );
    assert!(
        o.tx_started <= 3,
        "тело поехало заново {} раз на ОДНУ отправку — гейт delivery-тика \
         перестал держать идущую передачу. ADV в эфире: {:?}",
        o.tx_started,
        count(&o, PktCtx::ResourceAdv)
    );
}

/// `PKT-F6c`: **быстрый повтор части — рычаг, а не украшение.**
///
/// История, из-за которой нужен именно guard. Адаптивный part-таймаут
/// (`part_rtx_timeout_for_rtt` = `max(2·RTT, MIN_PART_RTX_TIMEOUT)`) один раз
/// уже был написан и НЕ исполнялся: LRRTT слался только с ветки PQ-Link'а, у
/// которой нет production-входа, поэтому RTT линка был неизвестен всегда и
/// Resource всюду брал консервативные 6 с. Механизм вернулся на путь
/// (`PKT-F6b`/`0e83b1c`), и сторожить надо именно достижимость: снять её
/// снова можно молча, а видно это будет только по задержке.
///
/// **Замер, 5 seed'ов × 3 руки, 128 КБ одиночной отправкой** (медиана
/// [min..max]) — HEAD · клампа поднята до 6.0 · адаптивный путь выключен:
///
/// | рука | p50, мс | доставка |
/// |------|---------|----------|
/// | HEAD | **26 191** [24 126..46 072] | 1.000 на всех пяти |
/// | клампа 6.0 | 151 121 [0..175 438] | **0.000 на одном seed'е** |
/// | адаптивный выкл | 158 129 [0..188 094] | **0.000 на одном seed'е** |
///
/// Две медленные руки совпали, и это не открытие, а арифметика: пока
/// `2·RTT < 6 с`, `max(2·RTT, 6.0)` и есть `PART_RTX_TIMEOUT`, то есть на
/// этих сценах «значение клампы» и «достижимость адаптивного пути» — ОДИН
/// рычаг, а не два. Различить их можно было бы только при RTT > 3 с.
///
/// Порог 90 с взят между руками (вдвое выше худшего HEAD-seed'а 46 с и
/// вдвое ниже медленных 151 с), а не от желаемого.
#[test]
fn dense_body_needs_fast_part_rtx() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 128 * 1024;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.delivered, 1, "тело обязано доехать целиком");
    assert!(
        o.p50_ms <= 90_000,
        "128 КБ ехали {} мс (порог 90 000). Замер трёх рук: с быстрым повтором \
         24..46 с, без него 151..188 с и одна недоставка из пяти seed'ов. \
         Ищи, не отвалился ли LRRTT с классического establish'а — тогда RTT \
         линка снова неизвестен и Resource берёт консервативные 6 с \
         (`part_rtx_timeout_for_rtt(None)`).",
        o.p50_ms
    );
}

/// `PKT-F20` — цена в байтах, а не в счётчиках.
///
/// Замер до правки (5 seed'ов, медианы): 32 КБ → 122 КБ, 64 КБ → 218 КБ,
/// 128 КБ → **805 КБ** при теле 131 072 Б, то есть ×6.1. После — 324 КБ,
/// интервалы [658828..994246] и [185696..335065] **не пересекаются**.
///
/// Потолок в тесте взят от ЗАМЕРА (×4 при измеренных ×2.5), а не от желаемого
/// ×1.1: остаток объясняется установлением сессии, announce'ами сцены и
/// законными ретрансмитами при `p_frag` = 0.02. Тест сторожит возврат шторма,
/// а не притворяется, что накладных больше нет.
#[test]
fn a_long_body_costs_single_digit_multiples_of_itself_not_sevenfold() {
    const BODY: u64 = 128 * 1024;
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = BODY as usize;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.ratio, 1.0, "доставлено {}/{}", o.delivered, o.sent);
    assert!(
        o.bytes_on_wire < BODY * 4,
        "тело {BODY} Б стоило {} Б эфира (×{:.1}) — цена вернулась к уровню \
         до PKT-F20. Стартов передачи: {}",
        o.bytes_on_wire,
        o.bytes_on_wire as f64 / BODY as f64,
        o.tx_started
    );
}

/// Отдельным тестом — то, обо что легко споткнуться при чтении цифр: на
/// дефолтной каденции (раз в 15 с) крупное тело НЕ доезжает, и это про
/// нагрузку, а не про размер. Контраст с тестом выше: там тело ВДВОЕ больше
/// (128 КБ), но отправляется один раз, и доходит целиком; здесь тело меньше,
/// а доходит не всё. Значит ограничивает частота, а не размер.
///
/// Размер плотной руки — 64 КБ (было 32 КБ до 2026-08-07): на 32 КБ сцена
/// перестала быть перегруженной, см. таблицу в шапке модуля.
#[test]
fn dense_cadence_is_what_breaks_large_bodies_not_their_size() {
    let dense = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform { payload_bytes, .. } = &mut loaded.scenario.workload {
            *payload_bytes = 64 * 1024;
        }
    });
    assert!(
        dense.ratio < 1.0,
        "плотная каденция доставила всё ({}/{}) — либо канал стал быстрее, либо \
         сцена перестала быть перегруженной, и контраст с одиночной отправкой \
         больше ничего не показывает",
        dense.delivered,
        dense.sent
    );
    // И это НЕ честный отказ: пользователь о потере не узнаёт.
    assert!(
        dense.delivered < dense.sent,
        "внутренняя несогласованность отчёта: delivered {} ≥ sent {}",
        dense.delivered,
        dense.sent
    );
}
