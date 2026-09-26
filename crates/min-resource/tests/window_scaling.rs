// SPDX-License-Identifier: Apache-2.0
//! ЗАМЕР: во что обходится нетарифицированный раунд окна приёмника.
//!
//! Не «тесты зелёные», а числа на ОДНОЙ сцене: сколько раундов окна и
//! сколько part-передач стоит сборка ресурса заданного размера, с
//! тирингом потолка и без него.
//!
//! Два замера, две контрфакт-руки, и рука каждый раз выключает РОВНО один
//! рычаг:
//!   * `PKT-F3` (сцена без потерь, [`transfer`]) — приёмнику не подают часы
//!     вообще (`on_part`/`take_request` вместо `*_at`), поэтому ни один
//!     раунд не тарифицируется и потолок остаётся стартовым
//!     [`WINDOW_MAX_SLOW`];
//!   * `RES-TICK-UNPRICED-ROUND` (сцена с потерями, [`lossy_transfer`]) —
//!     часы подают везде, КРОМЕ пере-запроса по part-таймауту: его REQ
//!     пере-выдаётся бесчасовым `take_request`, чем дословно
//!     воспроизводится прежний `tick`.
//!
//! Сцена — модель линка, а не мок: REQ стоит `latency`, каждый part стоит
//! `len/rate` секунд. Скорость раунда, которую меряет приёмник, поэтому
//! равна пропускной способности сцены, а не выдуманному числу.

use min_packet::resource::{unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement};
use min_resource::consts::{
    FAST_RATE_THRESHOLD, PART_RTX_TIMEOUT, RATE_FAST, RATE_VERY_SLOW, SDU,
    VERY_SLOW_RATE_THRESHOLD, WINDOW_MAX_FAST, WINDOW_MAX_SLOW, WINDOW_MAX_VERY_SLOW, WINDOW_MIN,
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

/// Детерминированная сцена: несжимаемая нагрузка ровно на `target_parts`
/// частей плюс готовая пара отправитель/приёмник.
///
/// Нагрузка возвращается, потому что приёмка каждой сцены — byte-exact
/// сверка собранного ресурса с ней, а не «assemble не упал».
fn scene(target_parts: usize) -> (Vec<u8>, ResourceSender, ResourceReceiver) {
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
    let (sender, adv) = (0u8..32)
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
    let rx = ResourceReceiver::accept(&wire, SDU).expect("accept");
    assert_eq!(
        rx.parts().1,
        target_parts,
        "сцена обязана дать ровно {target_parts} part'ов"
    );
    (payload, sender, rx)
}

/// Прогнать полную сборку ресурса из `target_parts` частей.
/// `adaptive` — подавать ли приёмнику часы (рука «после» / «до»).
fn transfer(target_parts: usize, rate: f64, adaptive: bool) -> Transfer {
    let (payload, mut sender, mut rx) = scene(target_parts);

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
    let (_payload, mut sender, mut rx) = scene(400);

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

// ───────────── RES-TICK-UNPRICED-ROUND: сцена с потерями ──────────────
//
// `tick` выдавал пере-запрос по part-таймауту бесчасовым `take_request`,
// хотя `now` уже лежал у него в параметре. Цена, как показалось из кода, —
// «один нетарифицированный раунд после каждого таймаута». Замер ниже
// показал, что цена другая и больше: на теряющем линке штатный путь
// `on_part → NeedRequest` не срабатывает ВООБЩЕ (потерянная часть держит
// `outstanding_parts > 0`), раунд закрывает только пере-запрос, — и
// нетарифицированными оказывались не «лишние» раунды, а все.

/// Каждая третья передача теряется. Плохой, но реальный mesh-линк; здесь
/// на нём видно, во что восстановленный тиринг превращается в эфире.
const DROP_ONE_IN_THREE: usize = 3;
/// Каждая четвёртая. Порог сцены: стартовое окно — [`WINDOW`] = 4 части,
/// поэтому при этой доле КАЖДЫЙ полный раунд теряет часть и закрывается
/// только по таймауту. Не «подобранное» число, а то, при котором механизм
/// либо работает, либо мёртв целиком.
const DROP_ONE_IN_FOUR: usize = 4;
/// Каждая девятая. Потерь уже мало, часть раундов доезжает целиком, и
/// тиринг добирается до порога даже без часов в `tick` — сцена, где правка
/// меняет только МОМЕНТ срабатывания предохранителя.
const DROP_ONE_IN_NINE: usize = 9;
/// «Потерь нет» — контрольная рука сцены: `usize::MAX` не делит ни один
/// достижимый номер передачи.
const DROP_NONE: usize = usize::MAX;

/// Запас поверх part-таймаута: дедлайн `tick`'а обязан истечь заведомо.
const TICK_SLACK: f64 = 0.5;
/// Потолок, после которого сцена считает передачу зависшей. Сцене хватает
/// ДВУХ окон: первое истёкшее видит прогресс закончившегося раунда и лишь
/// перевзводит дедлайн, пере-запрос выдаёт второе (и пины `silence_windows`
/// ниже — ровно 2 на таймаутный раунд). Значение здесь — заведомый запас,
/// а не число, от которого зависит замер: сцена никогда его не касается.
const MAX_SILENCE_WINDOWS: usize = 4;

/// Размер сцены с потерями: весь hashmap обязан уместиться в
/// advertisement (`HASHMAP_MAX_LEN` = 74 хеша). Иначе появятся HMU-раунды,
/// а на них контрольная рука ниже перестаёт быть точной — бесчасовая
/// пере-выдача REQ упёрлась бы в уже поднятый `waiting_for_hmu`.
const LOSSY_PARTS: usize = 60;

/// Итог одной передачи по теряющему линку.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LossyTransfer {
    /// Всего REQ, выданных приёмником (штатных + по part-таймауту).
    rounds: usize,
    /// Из них выдано `tick`'ом по part-таймауту — те самые раунды, цену
    /// которых правка возвращает в тарификацию.
    timeout_rounds: usize,
    /// Part-передач в эфир, включая потерянные: эфир платится за обе.
    parts_sent: usize,
    /// Окон тишины (`PART_RTX_TIMEOUT` каждое), оплаченных сценой. Самая
    /// дорогая статья: одно окно — 6.5 с молчащего эфира.
    silence_windows: usize,
    /// Потолок окна на момент сборки.
    window_max: usize,
    /// `(fast_rate_rounds, very_slow_rate_rounds)` на момент сборки —
    /// сколько раундов реально ТАРИФИЦИРОВАНО. Различитель: потолок на
    /// теряющем линке дёргает ещё и сжатие по потере, поэтому по одному
    /// `window_max` нельзя сказать, был раунд оплачен или пропущен.
    rate_rounds: (usize, usize),
}

/// Полная сборка по линку, который теряет каждую `drop_every`-ю передачу.
///
/// `priced_tick` — рука «после»: `tick` отдаёт REQ с часами, как сейчас.
/// `false` — контрольная рука: тот же самый REQ пере-выдаётся бесчасовым
/// [`ResourceReceiver::take_request`], что дословно возвращает прежний
/// `tick` (он звал именно его, и больше `tick` ничем не отличался).
/// Байтовое равенство обеих выдач проверяется на месте — руки обязаны
/// отличаться ТОЛЬКО часами.
fn lossy_transfer(rate: f64, drop_every: usize, priced_tick: bool) -> LossyTransfer {
    let (payload, mut sender, mut rx) = scene(LOSSY_PARTS);

    let mut now = 0.0f64;
    let (mut rounds, mut timeout_rounds) = (0usize, 0usize);
    let (mut parts_sent, mut silence_windows) = (0usize, 0usize);

    // Часы стартуют В МОМЕНТ выдачи REQ, и только потом REQ едет: `req_sent`
    // у RNS — когда приёмник отдал запрос, а не когда его получил
    // отправитель, поэтому измеренный раунд обязан включать полёт REQ.
    // Оба пути сцены (штатный и таймаутный) держат этот порядок, иначе
    // таймаутный раунд мерился бы интервалом на `LATENCY` длиннее штатного —
    // ровно по той величине, которую сравнивают пороги тиров.
    let mut pending = rx.take_request_at(now);
    now += LATENCY;

    for _ in 0..100_000 {
        let Some(req) = pending.take() else { break };
        rounds += 1;
        let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
        assert!(
            act.hmu.is_none(),
            "сцена обязана умещать hashmap в advertisement: на HMU-раунде \
             контрольная рука перестаёт быть точной"
        );

        let (mut ready, mut need_request) = (false, false);
        for p in &act.parts {
            now += p.len() as f64 / rate; // part занимает эфир — и потерянный тоже
            parts_sent += 1;
            // Потеря детерминирована сквозным номером передачи (= `parts_sent`,
            // потерянные и пере-переданные считаются наравне). Сквозной счёт, а
            // не «номер части»: одна и та же часть тогда не теряется дважды
            // подряд и сцена не упирается в `MAX_RETRIES`.
            if parts_sent % drop_every == 0 {
                continue; // потеряна в эфире
            }
            match rx.on_part_at(p, now) {
                PartOutcome::ReadyToAssemble => ready = true,
                PartOutcome::NeedRequest => need_request = true,
                _ => {}
            }
        }

        if ready {
            let window_max = rx.window().1;
            let rate_rounds = rx.rate_rounds();
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "передача обязана быть byte-exact");
                    return LossyTransfer {
                        rounds,
                        timeout_rounds,
                        parts_sent,
                        silence_windows,
                        window_max,
                        rate_rounds,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }

        if need_request {
            pending = rx.take_request_at(now);
            now += LATENCY;
            continue;
        }

        // Раунд не закрылся: часть потеряна, `outstanding_parts` не дошёл до
        // нуля, и штатный путь `on_part → NeedRequest` молчит. Единственный,
        // кто выдаст следующий REQ, — part-таймаут.
        for _ in 0..MAX_SILENCE_WINDOWS {
            now += PART_RTX_TIMEOUT + TICK_SLACK;
            silence_windows += 1;
            match rx.tick(now) {
                RxTick::Idle => continue,
                RxTick::Failed => panic!("сцена не обязана проваливаться: {rounds} раундов"),
                RxTick::Request(priced) => {
                    timeout_rounds += 1;
                    let out = if priced_tick {
                        priced
                    } else {
                        let unpriced = rx
                            .take_request()
                            .expect("бесчасовая пере-выдача обязана дать тот же REQ");
                        assert_eq!(
                            unpriced, priced,
                            "руки обязаны отличаться ТОЛЬКО часами, а не содержимым REQ"
                        );
                        unpriced
                    };
                    pending = Some(out);
                    now += LATENCY;
                    break;
                }
            }
        }
        assert!(
            pending.is_some(),
            "part-таймаут не выдал пере-запрос за {MAX_SILENCE_WINDOWS} окон тишины"
        );
    }
    panic!("передача не сошлась: rounds={rounds} parts={parts_sent}");
}

/// `RES-TICK-UNPRICED-ROUND`, контрольная рука: где part-таймаутов НЕТ,
/// правка обязана быть нулевой дельтой.
///
/// Сцена без потерь закрывает каждый раунд штатным `on_part → NeedRequest`,
/// `tick` не вызывается ни разу — и обе руки обязаны совпасть целиком, до
/// последней передачи и до счётчиков тарификации. Иначе замеры ниже мерили
/// бы не часы в `tick`, а саму сцену.
///
/// Что этот тест **НЕ** проверяет: `priced_tick` читается только внутри
/// ветки `RxTick::Request`, а сюда она недостижима, так что обе руки — одно
/// и то же исполнение и `before == after` не упало бы ни при какой правке
/// `tick`. Содержание теста — два гейта выше него: `timeout_rounds == 0` и
/// `silence_windows == 0` доказывают, что сцена в tick-путь не заходит.
/// Считать это покрытием разницы «с часами / без» нельзя.
#[test]
fn without_losses_the_clocked_tick_changes_nothing() {
    let before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_NONE, false);
    let after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_NONE, true);

    assert_eq!(before.timeout_rounds, 0, "без потерь part-таймаутов нет");
    assert_eq!(before.silence_windows, 0, "и окон тишины тоже");
    assert_eq!(before, after, "нулевая дельта: {before:?} vs {after:?}");
    assert_eq!(
        (before.rounds, before.parts_sent),
        (15, LOSSY_PARTS),
        "сцена без потерь: 60 частей за 15 раундов, лишних передач нет"
    );
}

/// `RES-TICK-UNPRICED-ROUND`, суть находки — и **опровержение её
/// собственной посылки**.
///
/// Из кода следовало «один нетарифицированный раунд после каждого
/// таймаута». Замер: при потере каждой четвёртой передачи КАЖДЫЙ полный
/// раунд теряет часть (стартовое окно — 4 части), закрывает раунд только
/// пере-запрос по таймауту, и рука «до» тарифицирует **ноль** раундов из
/// 39. Не «недосчёт», а полностью мёртвый механизм: обе тировые ветки
/// (`WINDOW_MAX_FAST` и `WINDOW_MAX_VERY_SLOW`) на теряющем линке не
/// исполнялись никогда, а потолок молол вниз одним лишь сжатием по потере —
/// до `window_min` (2) на обеих скоростях.
///
/// Честная вторая половина: тиринг **восстановлен, но здесь ничего не
/// покупает** — раунды и передачи в обеих руках совпадают до штуки. На
/// такой доле потерь окно ограничено потерями, а не потолком.
#[test]
fn a_quarter_of_losses_left_the_tiering_dead() {
    let fast_before = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_FOUR, false);
    let fast_after = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_FOUR, true);
    let slow_before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_FOUR, false);
    let slow_after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_FOUR, true);

    // Сцена обязана состоять из таймаутных раундов — иначе мерить нечего.
    assert_eq!(
        (fast_before.rounds, fast_before.timeout_rounds),
        (39, 20),
        "20 из 39 раундов закрывает пере-запрос по таймауту"
    );

    // Различитель: сколько раундов реально оплачено.
    assert_eq!(
        (fast_before.rate_rounds, slow_before.rate_rounds),
        ((0, 0), (0, 0)),
        "рука «до»: тарифицировано НОЛЬ раундов — тиринг мёртв на обеих скоростях"
    );
    assert_eq!(
        fast_after.rate_rounds,
        (FAST_RATE_THRESHOLD, 0),
        "рука «после»: быстрый тир добирает свою норму раундов"
    );
    assert_eq!(
        slow_after.rate_rounds,
        (0, VERY_SLOW_RATE_THRESHOLD),
        "и медленный — свою"
    );

    // Следствие для потолка: 2 (одно сжатие по потере) против настоящего тира.
    assert_eq!(
        (fast_before.window_max, fast_after.window_max),
        (WINDOW_MIN, 45)
    );
    assert_eq!(
        (slow_before.window_max, slow_after.window_max),
        (WINDOW_MIN, WINDOW_MIN),
        "на медленном тир опускает потолок туда же, куда его уже смолол лосс"
    );

    // Но эфир на этой сцене НЕ дешевеет: пин отрицательного результата.
    //
    // И этот пин отвечает ровно за свою посылку. Потеря здесь задана долей
    // передач (`parts_sent % drop_every`) и от размера окна НЕ зависит,
    // поэтому «цена одинакова» означает «на сцене с независимыми от окна
    // потерями», а вовсе не «поднять потолок под лоссом бесплатно». Настоящий
    // риск — лосс, растущий с числом частей в полёте (затор, коллизии эфира),
    // — этой сценой не моделируется и ею не опровергается.
    //
    // Окна тишины у быстрого и медленного линка расходятся на одно, и это
    // НЕ про тиринг: внутри каждой скорости руки «до» и «после» совпадают.
    // Причина — `RES-RETRY-NO-BACKOFF`: шаг драйвера в сцене фиксирован
    // (`PART_RTX_TIMEOUT + TICK_SLACK`, слэк 0.5 с), а окно каждой следующей
    // безответной попытки длиннее предыдущей на `PER_RETRY_DELAY` (те же
    // 0.5 с), поэтому со второго подряд retry одного шага уже не хватает.
    // До отката шаг покрывал окно всегда, и обе скорости давали 39.
    for (link, before, after, silence) in [
        ("быстрый", fast_before, fast_after, 40usize),
        ("медленный", slow_before, slow_after, 39usize),
    ] {
        for arm in [before, after] {
            assert_eq!(
                (arm.rounds, arm.parts_sent, arm.silence_windows),
                (39, 81, silence),
                "цена сцены ({link}) одинакова в обеих руках: {arm:?}"
            );
        }
    }
}

/// `RES-TICK-UNPRICED-ROUND`, где восстановленный тиринг **платит**: тот же
/// быстрый линк, но потерь треть.
///
/// Здесь окно успевает вырасти настолько, что потолок начинает связывать, и
/// поднятый потолок сокращает не раунды (их поровну), а сам эфир: девять
/// передач и шесть окон тишины. Окно тишины — [`PART_RTX_TIMEOUT`]
/// + запас сцены, то есть ≈39 с молчания на одну сборку в 60 частей.
///
/// ⚠️ Числа окон тишины пере-сняты с `RES-RETRY-NO-BACKOFF` (74→76, 59→70):
/// окно retry теперь растёт на `PER_RETRY_DELAY` за попытку, и шаг драйвера
/// в сцене иногда покрывает его за два прохода вместо одного. Направление
/// находки не изменилось — восстановленный тир по-прежнему СНИМАЕТ окна.
#[test]
fn a_lossy_fast_link_turns_the_restored_tier_into_air() {
    let before = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_THREE, false);
    let after = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_THREE, true);

    assert_eq!(
        before.rate_rounds,
        (0, 0),
        "рука «до» опять не платит ни разу"
    );
    assert_eq!(after.rate_rounds, (FAST_RATE_THRESHOLD, 0));

    assert_eq!(
        (before.parts_sent, after.parts_sent),
        (115, 106),
        "передач в эфир: 115 -> 106"
    );
    assert_eq!(
        (before.silence_windows, after.silence_windows),
        (76, 70),
        "окон part-таймаута: 76 -> 70"
    );
    assert_eq!(
        (before.rounds, after.rounds),
        (58, 58),
        "раунды при этом поровну — экономия идёт передачами, а не REQ'ами"
    );
    assert_eq!((before.window_max, after.window_max), (WINDOW_MIN, 37));
}

/// `RES-TICK-UNPRICED-ROUND`, обратная сторона и **валидный отрицательный
/// результат**: на очень медленном линке правка не ускоряет, а СТОИТ.
///
/// Потерь здесь мало (каждая девятая), часть раундов доезжает целиком, и
/// порог [`VERY_SLOW_RATE_THRESHOLD`] рука «до» добирает даже без часов в
/// `tick` — счётчики тарификации у обеих рук одинаковы. Правка меняет
/// только МОМЕНТ: с часами предохранитель срабатывает раньше, окно
/// прижимается к [`WINDOW_MAX_VERY_SLOW`] на большей части передачи, и
/// сборка стоит **+11 раундов при тех же +2 передачах**.
///
/// Это не регресс и не выигрыш: сцена моделирует эфир, но не затор, ради
/// которого предохранитель существует, поэтому вознаграждать его ей нечем.
/// Выигрыш правки живёт на быстром линке (тест выше); здесь пинится её
/// цена, чтобы следующий читатель не «починил» её обратно.
#[test]
fn a_lossy_slow_link_pays_for_the_fuse_in_rounds() {
    let before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_NINE, false);
    let after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_NINE, true);

    assert_eq!(
        (before.rate_rounds, after.rate_rounds),
        ((0, VERY_SLOW_RATE_THRESHOLD), (0, VERY_SLOW_RATE_THRESHOLD)),
        "порог добирают обе руки — различается только момент"
    );
    assert_eq!((before.rounds, after.rounds), (19, 30), "раунды: 19 -> 30");
    assert_eq!(
        (before.parts_sent, after.parts_sent),
        (68, 70),
        "передач почти столько же: 68 -> 70"
    );
    assert_eq!(
        (before.silence_windows, after.silence_windows),
        (14, 14),
        "окон тишины поровну — лишние раунды идут не из таймаутов"
    );
}

// Сцены различают тиры своей скоростью, а не подстройкой порогов: быстрая
// сцена заведомо выше `RATE_FAST`, медленная — ниже `RATE_VERY_SLOW`.
// Компайл-тайм, чтобы сцена не съехала в «объясняющую сама себя».
const _: () = assert!(RATE_LINK_FAST > RATE_FAST * 4.0);
const _: () = assert!(RATE_LINK_VERY_SLOW < RATE_VERY_SLOW);
