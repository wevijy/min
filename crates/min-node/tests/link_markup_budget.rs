// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT` — замер ДО кода: во что обходится РАЗМЕТКА Link'а,
//! если противник шлёт одни объявления и ни единого байта тела.
//!
//! Строка бэклога держит два числа и требует проверить их замером, а не
//! арифметикой. Второе — «≈574 КБ на Link до единого байта тела, ×256 ≈
//! 143 МиБ ценой ≈2048 объявлений» — выведено из размеров типов
//! (`Option<Vec<u8>>` 24 Б + `Option<[u8;4]>` 5 Б на часть), то есть является
//! **предсказанием**, а не показанием прибора. Здесь оно снимается.
//!
//! # Пред-регистрация (оба исхода названы ДО прогона)
//!
//! · разметка **≥ 400 КБ** на Link ⇒ порядок величины в бэклоге верен,
//!   дешёвая половина нападения — действительно разметка, и лечение обязано
//!   видеть её **до** выделения буферов;
//! · разметка **< 100 КБ** ⇒ число бэклога неверно на порядок, приоритет
//!   между двумя половинами (2 ГиБ тел против разметки) переворачивается, и
//!   конструкция лечения пересматривается;
//! · **между 100 и 400 КБ** ⇒ число бэклога правится замером, класс остаётся.
//!
//! # Что этот прибор меряет и чего НЕ меряет
//!
//! Меряет: реально выделенные кучей байты на приёмниках, которые Link держит
//! живыми, — тот же `ResourceReceiver::accept(&adv, SDU)`, который зовёт
//! `resource_session.rs:275`, и те же живые приёмники, по которым считается
//! `incoming_declared_bytes()`.
//!
//! НЕ меряет: накладные расходы самой карты `incoming` в `ResourceSession`
//! (десятки байт на запись) и стоимость разбора пакета. Оба на два порядка
//! ниже измеряемого и в другую сторону вывод не двигают; названы, чтобы ноль
//! по ним не читался как «их нет».

// Печать в stdout — НАЗНАЧЕНИЕ файла (замерный стенд), а не отладочный след.
#![allow(clippy::print_stdout)]
// `unsafe` здесь — обязательная форма `GlobalAlloc`, иначе аллокатор не
// подключить, а без него замер выродился бы в арифметику по `size_of` —
// ровно то, что этот файл и проверяет. Снято на весь файл, а не на сайт:
// сайтов четыре и все они одна и та же реализация одного трейта.
// Утверждение `discovery.rs:100` про «единственный `unsafe` в БОЕВОМ коде
// workspace'а» этим не задевается — здесь тест.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use min_node::resource_session::{MAX_INCOMING_BYTES, MAX_INCOMING_RESOURCES};
use min_packet::resource::{ResourceAdvertisement, MAPHASH_LEN, RESOURCE_HASH_LEN};
use min_resource::consts::{MAX_TRANSFER_SIZE, SDU};
use min_resource::receiver::ResourceReceiver;

/// Считающий аллокатор: прибор меряет ВЫДЕЛЕННЫЕ байты, а не размеры типов.
///
/// Разница принципиальна: арифметика по `size_of` не видит ни округления
/// аллокатора, ни второго вектора, ни того, что `vec![None; n]` выделяет
/// сразу, а не по мере прихода частей. Ровно эту разницу и проверяем.
struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        FREED.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Байты, которые сейчас удерживаются (выделено минус освобождено).
fn held() -> usize {
    ALLOCATED.load(Ordering::Relaxed) - FREED.load(Ordering::Relaxed)
}

/// Объявление на `size` байт. `m` пуст намеренно: это САМЫЙ ДЕШЁВЫЙ для
/// противника вид объявления, а мы оцениваем цену нападения, а не типичный
/// трафик.
fn advertisement(size: usize, tag: u8) -> ResourceAdvertisement {
    ResourceAdvertisement {
        t: size as u64,
        d: size as u64,
        n: size.div_ceil(SDU) as u64,
        h: vec![tag; RESOURCE_HASH_LEN],
        r: vec![tag; MAPHASH_LEN],
        o: vec![tag; RESOURCE_HASH_LEN],
        i: 1,
        l: 1,
        q: None,
        f: 0,
        m: Vec::new(),
    }
}

/// Одна рука: набить бюджет Link'а объявлениями по `each` байт и снять,
/// сколько кучи это удержало.
struct Arm {
    receivers: usize,
    declared: usize,
    parts: usize,
    held_bytes: usize,
}

fn fill_budget(each: usize) -> Arm {
    // Объявления строятся ДО снимка: их собственная аллокация к разметке
    // приёмников не относится.
    let mut advs = Vec::new();
    let mut declared = 0usize;
    while declared + each <= MAX_INCOMING_BYTES && advs.len() < MAX_INCOMING_RESOURCES {
        advs.push(advertisement(each, advs.len() as u8));
        declared += each;
    }

    let before = held();
    let mut live: Vec<ResourceReceiver> = Vec::with_capacity(advs.len());
    for adv in &advs {
        live.push(ResourceReceiver::accept(adv, SDU).expect("объявление в пределах капов"));
    }
    let after = held();

    let parts: usize = live.iter().map(|r| r.parts().1).sum();
    let arm = Arm {
        receivers: live.len(),
        declared: live.iter().map(|r| r.declared_size()).sum(),
        parts,
        held_bytes: after - before,
    };
    drop(live);
    arm
}

fn report(name: &str, a: &Arm) {
    println!("\n-- {name} --");
    println!("приёмников живо        : {}", a.receivers);
    println!(
        "объявлено байт         : {} ({:.2} МиБ)",
        a.declared,
        a.declared as f64 / 1048576.0
    );
    println!("частей объявлено       : {}", a.parts);
    println!(
        "удержано кучи          : {} Б ({:.1} КиБ)",
        a.held_bytes,
        a.held_bytes as f64 / 1024.0
    );
    println!(
        "на часть               : {:.1} Б",
        a.held_bytes as f64 / a.parts.max(1) as f64
    );
    println!(
        "× MAX_RESPONDER_LINKS  : {:.1} МиБ",
        a.held_bytes as f64 * min_node::link_state::MAX_RESPONDER_LINKS as f64 / 1048576.0
    );
}

#[test]
fn markup_alone_costs_this_much_per_link() {
    // Положительный контроль: прибор жив и видит выделение. Без него ноль
    // ниже был бы неотличим от «счётчик не подключился».
    let probe_before = held();
    let probe: Vec<u8> = vec![7u8; 1_000_000];
    let probe_delta = held() - probe_before;
    assert!(
        probe_delta >= 1_000_000,
        "ПРИБОР СЛОМАН: миллион байт дал прирост {probe_delta} — \
         счётчик аллокаций не видит выделений, и любое число ниже бессмысленно"
    );
    drop(probe);

    println!("== разметка Link'а по одним объявлениям ==");
    println!("SDU                    : {SDU}");
    println!("MAX_INCOMING_BYTES     : {MAX_INCOMING_BYTES}");
    println!("MAX_INCOMING_RESOURCES : {MAX_INCOMING_RESOURCES}");
    println!("MAX_TRANSFER_SIZE      : {MAX_TRANSFER_SIZE}");
    println!("контроль аллокатора    : {probe_delta} Б на запрошенный 1 000 000");

    // Рука A — крупные передачи: приёмников мало, частей много.
    let a = fill_budget(MAX_TRANSFER_SIZE);
    report("рука A: объявления по MAX_TRANSFER_SIZE", &a);

    // Рука B — мелкие: приёмников столько, сколько пускает потолок ЧИСЛА.
    // Различитель: если разметка зависит от числа приёмников, а не от суммы
    // объявленных байт, руки разойдутся.
    let b = fill_budget(MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES);
    report("рука B: объявления по бюджет/потолок-числа", &b);

    println!("\n=== вердикт пред-регистрации ===");
    let worst = a.held_bytes.max(b.held_bytes);
    println!(
        "худшая рука            : {worst} Б ({:.1} КиБ)",
        worst as f64 / 1024.0
    );
    println!(
        "прогноз бэклога        : ≈574 КиБ (20262 части × 29 Б) — расхождение {:+.1}%",
        100.0 * (worst as f64 / (574.0 * 1024.0) - 1.0)
    );

    // Рука C — ПРОИЗВЕДЕНИЕ, снятое прибором, а не умножением. Ровно этого
    // требует строка бэклога: «проверить замером, а не арифметикой». Разница
    // не косметическая — умножение молча считает, что 256-й Link стоит
    // столько же, сколько первый.
    let links = min_node::link_state::MAX_RESPONDER_LINKS;
    let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
    let mut advs = Vec::new();
    let mut declared_one = 0usize;
    while declared_one + each <= MAX_INCOMING_BYTES && advs.len() < MAX_INCOMING_RESOURCES {
        advs.push(advertisement(each, advs.len() as u8));
        declared_one += each;
    }
    let before = held();
    let mut park: Vec<Vec<ResourceReceiver>> = Vec::with_capacity(links);
    for _ in 0..links {
        let mut one = Vec::with_capacity(advs.len());
        for adv in &advs {
            one.push(ResourceReceiver::accept(adv, SDU).expect("в пределах капов"));
        }
        park.push(one);
    }
    let product = held() - before;
    let live_links = park.len();
    let live_receivers: usize = park.iter().map(Vec::len).sum();
    let live_parts: usize = park
        .iter()
        .flat_map(|v| v.iter())
        .map(|r| r.parts().1)
        .sum();
    drop(park);

    println!("\n-- рука C: произведение, снятое прибором --");
    println!("Link'ов набито         : {live_links} из {links}");
    println!("приёмников живо        : {live_receivers}");
    println!("частей объявлено       : {live_parts}");
    println!(
        "удержано кучи          : {product} Б ({:.1} МиБ)",
        product as f64 / 1048576.0
    );
    println!(
        "умножение обещало      : {:.1} МиБ — расхождение {:+.2}%",
        b.held_bytes as f64 * links as f64 / 1048576.0,
        100.0 * (product as f64 / (b.held_bytes as f64 * links as f64) - 1.0)
    );
    println!(
        "тела, если их прислать : {:.2} ГиБ",
        (live_links * MAX_INCOMING_BYTES) as f64 / 1073741824.0
    );
    assert_eq!(
        live_links, links,
        "СПРАВКА ОБ ИСПОЛНЕНИИ: набито {live_links} Link'ов из {links} — \
         произведение снято не на той сцене"
    );

    // `markup_bytes_for` — формула, которой будет пользоваться бюджет. Здесь
    // она проверяется НЕ против себя (она и выведена из `size_of`), а против
    // аллокатора. Проверка не круговая ровно поэтому.
    //
    // Опасное направление названо: формула, ЗАНИЖАЮЩАЯ разметку, заставит
    // бюджет считать нападение дешевле, чем оно есть, и пропустить лишнее.
    // Завышение безопасно — оно лишь консервативнее.
    println!("\n-- формула против аллокатора --");
    for (name, arm, each) in [
        ("рука A", &a, MAX_TRANSFER_SIZE),
        ("рука B", &b, MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES),
    ] {
        let predicted = min_node::resource_session::markup_bytes_for(arm.declared, SDU);
        let ratio = predicted as f64 / arm.held_bytes as f64;
        println!(
            "{name} (по {each} Б): формула {predicted} Б против замера {} Б — {:.1}%",
            arm.held_bytes,
            100.0 * ratio
        );
        assert!(
            (0.85..=1.15).contains(&ratio),
            "формула разошлась с аллокатором на {:.1}% — она перестала описывать \
             механизм, и бюджет поверх неё считал бы не то",
            100.0 * (ratio - 1.0)
        );
    }

    // Пред-регистрация, плечо «≥ 400 КБ». Это ЗАМЕР дефекта, а не приёмка
    // лечения: рука обязана краснеть, когда разметку начнёт видеть глобальный
    // бюджет. Покраснела — правится ЗАМЕР и вводится приёмочная граница, а не
    // ослабляется порог.
    assert!(
        worst >= 400 * 1024,
        "разметка на Link {worst} Б — меньше 400 КиБ, то есть сработало второе \
         плечо пред-регистрации: число бэклога неверно на порядок и приоритет \
         между двумя половинами нападения переворачивается"
    );
    assert!(
        a.parts > 0 && b.parts > 0,
        "СПРАВКА ОБ ИСПОЛНЕНИИ: рука не объявила ни одной части ({} и {}) — \
         бюджет не набивался, и число выше ни о чём",
        a.parts,
        b.parts
    );
}
