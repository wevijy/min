//! `SIM-LONG-BODY-SCENE`: длинное 1-1 тело едет secure-Resource'ом по эфиру.
//!
//! Чего не хватало. `PKT-F12-mtu-policy` перевёл тело сверх
//! `SECURE_BODY_LXMF_MAX` с честного отказа на Resource поверх того же
//! secure-Link'а. Корректность была доказана двумя 2-узловыми e2e, а цена на
//! эфире — ничем: замер `SIM-COVERAGE-MATRIX` показал, что у всех 27 сцен
//! `payload_bytes` = 64 либо 128, то есть **порога 440 не достигала ни одна**.
//!
//! Замеры сцены (BLE, `p_frag` = 0.02, одиночная отправка, seed 9):
//!
//! | тело | p50 | частей | REQ | HMU | RCL | ADV |
//! |------|-----|--------|-----|-----|-----|-----|
//! | 4 КБ | 9.1 с | 18 | 5 | 0 | 0 | 1 |
//! | 16 КБ | 9.5 с | 43 | 8 | 0 | 0 | 1 |
//! | 32 КБ | 10.1 с | 85 | 31 | 1 | 1 | 2 |
//! | 64 КБ | 37.3 с | 389 | 104 | 4 | 3 | 4 |
//! | 128 КБ | 86.5 с | 1340 | 323 | 13 | 8 | 10 |
//!
//! **Плотная каденция даёт ложный потолок.** На дефолтном `period_ms` = 15 с
//! доставка при 32 КБ падает до 0.750, а при 64 КБ — до 0.417. Это не предел
//! тела, а переполнение очереди: p50 одной передачи 33 с при отправке раз в
//! 15 с. Одиночной отправкой все размеры вплоть до 128 КБ доходят с
//! ratio = 1.000. Разделять эти два вопроса обязательно, иначе «длинное тело не
//! работает» будет сказано про нагрузку, а не про размер.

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

/// Отдельным тестом — то, обо что легко споткнуться при чтении цифр: на
/// дефолтной каденции (раз в 15 с) крупное тело НЕ доезжает, и это про
/// нагрузку, а не про размер. Тест фиксирует именно контраст с тестом выше:
/// один и тот же размер, разная частота — разный исход.
#[test]
fn dense_cadence_is_what_breaks_large_bodies_not_their_size() {
    let dense = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform { payload_bytes, .. } = &mut loaded.scenario.workload {
            *payload_bytes = 32 * 1024;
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
