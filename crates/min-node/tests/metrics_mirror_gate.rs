// SPDX-License-Identifier: Apache-2.0
//! `METRICS-MIRROR-HAS-NO-GATE`: `Metrics` и `MetricsSnapshot` зеркалят друг
//! друга вручную, а `snapshot()` перечисляет поля по одному без `..Default`.
//!
//! Компилятор держал ровно одну сторону: поле, добавленное только в
//! `MetricsSnapshot`, не собирается (литерал обязан заполнить все поля), а
//! поле, добавленное только в `Metrics`, собиралось **молча** и наружу не
//! выходило — прибор слеп без единой красной руки.
//!
//! Вторую сторону теперь держат два разных прибора:
//! - `const _: () = assert!(size_of::<Metrics>() == size_of::<MetricsSnapshot>())`
//!   в самом `metrics.rs` — компиляционный, ловит расхождение ЧИСЛА;
//! - эта рука — читает текст файла и сверяет **имена** трёх множеств, чего
//!   размер не видит (поле можно добавить в оба типа и присвоить из чужого
//!   источника: счёт сойдётся, а значение будет чужим).
//!
//! Ноль здесь читается как «прибор сломался», а не «расхождений нет»: каждое
//! множество проверяется на непустоту и на согласие с независимым счётом.

use std::collections::BTreeSet;

const METRICS_RS: &str = include_str!("../src/node/metrics.rs");

/// Имена `pub`-полей структуры `header` в исходнике.
fn struct_field_names(src: &str, header: &str) -> BTreeSet<String> {
    let after = src
        .split_once(header)
        .unwrap_or_else(|| panic!("в metrics.rs не найдено объявление `{header}`"))
        .1;
    let body = after
        .split_once("\n}\n")
        .expect("не найден конец объявления структуры")
        .0;
    body.lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|rest| rest.split_once(':'))
        .map(|(name, _)| name.trim().to_string())
        .collect()
}

/// Пары `(поле снимка, поле-источник)` из литерала в `Metrics::snapshot`.
/// Пробелы снимаются целиком: rustfmt разрывает длинные присваивания на три
/// строки, и построчный разбор занизил бы счёт — ровно тот отказ, который
/// «ложное занижение вместо ложного нуля».
fn snapshot_assignments(src: &str) -> Vec<(String, String)> {
    let after = src
        .split_once("pub fn snapshot(&self) -> MetricsSnapshot {")
        .expect("не найдено тело `Metrics::snapshot`")
        .1;
    let body = after
        .split_once("\n    }\n")
        .expect("не найден конец `Metrics::snapshot`")
        .0;
    let dense: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    dense
        .split(',')
        .filter_map(|item| {
            let item = item.rsplit('{').next().unwrap_or(item);
            let (lhs, rhs) = item.split_once(':')?;
            let source = rhs
                .strip_prefix("self.")?
                .strip_suffix(".load(Ordering::Relaxed)")?;
            Some((lhs.to_string(), source.to_string()))
        })
        .collect()
}

#[test]
fn metrics_and_snapshot_mirror_each_other_field_for_field() {
    let metrics = struct_field_names(METRICS_RS, "pub struct Metrics {");
    let snapshot = struct_field_names(METRICS_RS, "pub struct MetricsSnapshot {");
    let assignments = snapshot_assignments(METRICS_RS);

    // Справка об исполнении: прибор что-то РАЗОБРАЛ. Пустое множество здесь
    // означало бы «шаблон не знает формы», а не «полей нет».
    assert!(
        metrics.len() > 50,
        "разобрано лишь {} полей Metrics — шаблон не знает формы объявления",
        metrics.len()
    );
    assert_eq!(
        assignments.len(),
        snapshot.len(),
        "присваиваний в snapshot() {} при {} полях MetricsSnapshot",
        assignments.len(),
        snapshot.len()
    );

    let only_in_metrics: Vec<_> = metrics.difference(&snapshot).cloned().collect();
    let only_in_snapshot: Vec<_> = snapshot.difference(&metrics).cloned().collect();
    assert!(
        only_in_metrics.is_empty(),
        "поля есть в Metrics и нет в MetricsSnapshot — наружу они не выйдут: {only_in_metrics:?}"
    );
    assert!(
        only_in_snapshot.is_empty(),
        "поля есть в MetricsSnapshot и нет в Metrics: {only_in_snapshot:?}"
    );

    // Источник каждого присваивания — одноимённое поле, а не соседнее.
    let mismatched: Vec<_> = assignments
        .iter()
        .filter(|(field, source)| field != source)
        .cloned()
        .collect();
    assert!(
        mismatched.is_empty(),
        "поле снимка читает ЧУЖОЙ счётчик: {mismatched:?}"
    );

    // И ни один счётчик не прочитан дважды (второе поле осталось бы без
    // своего источника, а счёт при этом сошёлся бы).
    let distinct: BTreeSet<_> = assignments.iter().map(|(f, _)| f.clone()).collect();
    assert_eq!(
        distinct.len(),
        assignments.len(),
        "в snapshot() есть повторяющееся имя поля"
    );
    assert_eq!(
        distinct, snapshot,
        "множество присвоенных полей ≠ полям MetricsSnapshot"
    );
}
