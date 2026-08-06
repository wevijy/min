//! `PKT-F3` ЗАМЕР: во что обходится замороженный потолок окна приёмника.
//!
//! Не «тесты зелёные», а числа на ОДНОЙ сцене: сколько раундов окна и
//! сколько part-передач стоит сборка ресурса заданного размера, с
//! тирингом потолка и без него. Контрфакт-рука — та же сцена, тот же код,
//! но приёмнику не подают часы (`on_part`/`take_request` вместо
//! `*_at`), поэтому раунд не тарифицируется и потолок остаётся стартовым
//! [`WINDOW_MAX_SLOW`] — ровно поведение до правки.
//!
//! Сцена — модель линка, а не мок: REQ стоит `latency`, каждый part стоит
//! `len/rate` секунд. Скорость раунда, которую меряет приёмник, поэтому
//! равна пропускной способности сцены, а не выдуманному числу.

use min_packet::resource::{unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement};
use min_resource::consts::{
    PART_RTX_TIMEOUT, RATE_FAST, RATE_VERY_SLOW, SDU, WINDOW_MAX_FAST, WINDOW_MAX_SLOW,
    WINDOW_MAX_VERY_SLOW,
};
use min_resource::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError};

/// Пропускная способность сцены сильно выше [`RATE_FAST`] (6250 Б/с).
const RATE_LINK_FAST: f64 = 50_000.0;
/// ...и ниже [`RATE_VERY_SLOW`] (250 Б/с) — сцена «очень медленный линк».
const RATE_LINK_VERY_SLOW: f64 = 120.0;
/// Задержка доставки REQ до отправителя, с.
const LATENCY: f64 = 0.01;

/// Итог одной передачи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transfer {
    /// Раундов окна = сколько раз приёмник просил очередную порцию.
    rounds: usize,
    /// Part-передач = сколько part'ов реально проехало по линку.
    parts_sent: usize,
    /// Потолок окна на момент сборки.
    window_max: usize,
}

/// Прогнать полную сборку ресурса из `target_parts` частей.
/// `adaptive` — подавать ли приёмнику часы (рука «после» / «до»).
fn transfer(target_parts: usize, rate: f64, adaptive: bool) -> Transfer {
    let payload: Vec<u8> = {
        // stream = prefix_random(4) + payload ⇒ подбираем длину под part'ы.
        let len = target_parts * SDU - 4;
        let mut s: u32 = 0x9E3779B9;
        (0..len)
            .map(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            })
            .collect()
    };

    // collision-guard: детерминированный подбор resource_random.
    let (mut sender, adv) = (0u8..32)
        .find_map(|seed| {
            match ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                SDU,
                None,
                |b| b.to_vec(),
            ) {
                Ok(pair) => Some(pair),
                Err(SenderError::MapHashCollision) => None,
                Err(e) => panic!("sender::new: {e:?}"),
            }
        })
        .expect("collision-free resource_random");

    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let mut rx = ResourceReceiver::accept(&wire, SDU).expect("accept");
    assert_eq!(
        rx.parts().1,
        target_parts,
        "сцена обязана дать ровно {target_parts} part'ов"
    );

    let mut now = 0.0f64;
    let (mut rounds, mut parts_sent) = (0usize, 0usize);
    for _ in 0..100_000 {
        now += LATENCY; // REQ едет до отправителя
        let req_bytes = if adaptive {
            rx.take_request_at(now)
        } else {
            rx.take_request()
        };
        let Some(req_bytes) = req_bytes else { break };
        rounds += 1;
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");
        let act = sender.on_request(&req);
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        let mut ready = false;
        for p in &act.parts {
            now += p.len() as f64 / rate; // part занимает эфир
            parts_sent += 1;
            let outcome = if adaptive {
                rx.on_part_at(p, now)
            } else {
                rx.on_part(p)
            };
            if outcome == PartOutcome::ReadyToAssemble {
                ready = true;
            }
        }
        if ready {
            let window_max = rx.window().1;
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "передача обязана быть byte-exact");
                    return Transfer {
                        rounds,
                        parts_sent,
                        window_max,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }
    }
    panic!("передача не сошлась: rounds={rounds} parts={parts_sent}");
}

/// `PKT-F3`, посылка бэклога: «бандл = 17 частей, раунды упираются ровно
/// в это окно». **Опровергнуто замером.**
///
/// На 17 частях потолок не связывает вообще: окно растёт на +1 за раунд
/// (4,5,6,7) и ресурс кончается раньше, чем упирается в 10. Обе руки дают
/// одно и то же число раундов. Узкое место коротких ресурсов — РАМПА
/// окна, а не её потолок; PQ-бандл первого контакта подъёмом потолка не
/// ускоряется ни на один раунд.
#[test]
fn seventeen_parts_never_touch_the_ceiling() {
    let before = transfer(17, RATE_LINK_FAST, false);
    let after = transfer(17, RATE_LINK_FAST, true);

    assert_eq!(before.rounds, 4, "17 частей = 4 раунда (окно 4,5,6,2)");
    assert_eq!(
        (after.rounds, after.parts_sent),
        (before.rounds, before.parts_sent),
        "на 17 частях тиринг обязан быть НУЛЕВОЙ дельтой: {before:?} vs {after:?}"
    );
    assert_eq!(before.parts_sent, 17, "лишних передач нет ни в одной руке");
}

/// `PKT-F3`: где потолок действительно связывает. Рампа 4,5,…,10
/// исчерпывает 49 частей за 7 раундов; всё сверх этого едет по 10 за
/// раунд, и вот тут заморозка потолка стоит раундов.
#[test]
fn the_ceiling_binds_only_past_fifty_parts() {
    let before = transfer(400, RATE_LINK_FAST, false);
    let after = transfer(400, RATE_LINK_FAST, true);

    assert_eq!(before.window_max, WINDOW_MAX_SLOW, "рука «до»: потолок 10");
    assert_eq!(
        after.window_max, WINDOW_MAX_FAST,
        "рука «после»: потолок 75"
    );
    assert!(
        after.rounds < before.rounds,
        "подъём потолка обязан сократить раунды: {before:?} vs {after:?}"
    );
    // Числа сцены — отчёт цитирует их.
    assert_eq!((before.rounds, before.parts_sent), (45, 400));
    assert_eq!((after.rounds, after.parts_sent), (27, 400));
}

/// `PKT-F3`, вторая половина приёмки: предохранитель не снят.
///
/// На очень медленном линке потолок обязан ОПУСКАТЬСЯ до
/// [`WINDOW_MAX_VERY_SLOW`] (4), а не только расти. Иначе правка была бы
/// односторонней: «окно всегда больше» — это не адаптация.
#[test]
fn a_very_slow_link_lowers_the_ceiling_instead() {
    let after = transfer(400, RATE_LINK_VERY_SLOW, true);
    assert_eq!(
        after.window_max, WINDOW_MAX_VERY_SLOW,
        "медленный линк обязан опустить потолок, а не поднять"
    );
    // Опускание — не запись в поле: окно физически не уходит выше потолка.
    let before = transfer(400, RATE_LINK_VERY_SLOW, false);
    assert!(
        after.rounds > before.rounds,
        "опущенный потолок обязан СТОИТЬ раундов (иначе он ни на что не влияет): \
         {before:?} vs {after:?}"
    );
    assert_eq!((before.rounds, after.rounds), (45, 103));
}

/// `PKT-F17` G5, и одновременно предохранитель к `PKT-F3`: поднятый
/// потолок обязан УМЕТЬ вернуться вниз, когда линк начал терять.
///
/// Сцена: быстрый линк доводит потолок до [`WINDOW_MAX_FAST`], после чего
/// связь пропадает совсем. Каждый `tick` без прогресса — одна потеря.
/// Без ветки сжатия приёмник продолжал бы просить по 75 part'ов на раунд
/// в линк, который уже не отвечает.
#[test]
fn a_raised_ceiling_comes_back_down_under_loss() {
    // Доводим приёмник до быстрого тира на настоящей передаче.
    let target = 400;
    let payload: Vec<u8> = {
        let len = target * SDU - 4;
        let mut s: u32 = 0x9E3779B9;
        (0..len)
            .map(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            })
            .collect()
    };
    let (mut sender, adv) = (0u8..32)
        .find_map(|seed| {
            ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                SDU,
                None,
                |b| b.to_vec(),
            )
            .ok()
        })
        .expect("collision-free resource_random");
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let mut rx = ResourceReceiver::accept(&wire, SDU).expect("accept");

    let mut now = 0.0f64;
    // Крутим ровно до подъёма потолка, потом обрываем связь.
    while rx.window().1 != WINDOW_MAX_FAST {
        now += LATENCY;
        let Some(req) = rx.take_request_at(now) else {
            panic!("передача кончилась раньше подъёма потолка")
        };
        let act = sender.on_request(&unpack_resource_req(&req).expect("REQ"));
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        for p in &act.parts {
            now += p.len() as f64 / RATE_LINK_FAST;
            rx.on_part_at(p, now);
        }
        assert!(now < 1e6, "потолок так и не поднялся");
    }
    let (window_at_peak, ceiling_at_peak) = rx.window();
    assert_eq!(ceiling_at_peak, WINDOW_MAX_FAST);

    // Связь оборвалась: тикаем окнами тишины, ничего не доставляя.
    let mut shrinks = 0;
    for _ in 0..10 {
        now += PART_RTX_TIMEOUT + 0.5;
        if rx.tick(now) == RxTick::Failed {
            break;
        }
        shrinks += 1;
    }
    let (window_after, ceiling_after) = rx.window();
    assert!(shrinks >= 5, "нужно хотя бы несколько окон тишины");
    assert!(
        ceiling_after < ceiling_at_peak,
        "потолок обязан опускаться при потерях: {ceiling_at_peak} -> {ceiling_after}"
    );
    assert!(
        window_after < window_at_peak,
        "окно обязано сжиматься при потерях: {window_at_peak} -> {window_after}"
    );
    // Двойной шаг потолка (`Resource.py:617-620`): на каждый сработавший
    // шаг окна потолок делает ДВА, пока люфт шире WINDOW_FLEXIBILITY.
    assert_eq!(
        ceiling_at_peak - ceiling_after,
        2 * (window_at_peak - window_after),
        "потолок обязан идти вниз вдвое быстрее окна"
    );
    // Замер: 75 -> 69 и 8 -> 5. Сжатие упирается в `window_min` (RNS гейтит
    // всю ветку по `window > window_min`), поэтому из 10 окон тишины
    // сработали 3 — остальные уже ничего не двигали.
    assert_eq!((window_at_peak, ceiling_at_peak), (8, WINDOW_MAX_FAST));
    assert_eq!((window_after, ceiling_after), (5, 69));
}

// Сцены различают тиры своей скоростью, а не подстройкой порогов: быстрая
// сцена заведомо выше `RATE_FAST`, медленная — ниже `RATE_VERY_SLOW`.
// Компайл-тайм, чтобы сцена не съехала в «объясняющую сама себя».
const _: () = assert!(RATE_LINK_FAST > RATE_FAST * 4.0);
const _: () = assert!(RATE_LINK_VERY_SLOW < RATE_VERY_SLOW);
