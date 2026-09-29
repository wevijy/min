// SPDX-License-Identifier: Apache-2.0
//! S3: геометрия — позиции узлов + радиус связи → граф с деривированными
//! линками. Латентность от дистанции НЕ деривируется (на этих масштабах
//! доминирует технология канала, не расстояние) — база берётся из
//! профильного [`LinkModel`], дистанция масштабирует только потери.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::link::{LinkModel, LossModel};
use crate::net::NodeId;

/// Соль RNG раскладки: поток случайности геометрии независим от
/// SimNet-RNG (потери) и workload-RNG (выбор пар) при общем `Scenario::seed`.
const LAYOUT_SEED_SALT: u64 = 0x5349_4d4c_4159_4f55; // "SIMLAYOU"

/// Позиция узла на плоскости, метры.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Position {
    pub x_m: f64,
    pub y_m: f64,
}

impl Position {
    pub fn distance_m(&self, other: &Position) -> f64 {
        ((self.x_m - other.x_m).powi(2) + (self.y_m - other.y_m).powi(2)).sqrt()
    }
}

/// SIM-2 P2 S3: генератор позиций — «толпа» задаётся плотностью, а не
/// списком координат.
///
/// Зачем: `full_mesh` (все слышат всех) — это плотная толпа в помещении,
/// верхняя граница конкуренции за эфир. Но самый тяжёлый для announce режим
/// другой — **разрежённая** толпа, где узлы НЕ слышат друг друга напрямую и
/// включается релей-флуд (в `line_conv_L5` расслоение копий по хопам вышло
/// 57/43/29/15). Руками такие сцены не выкладываются: нужен параметр
/// плотности и повтор по seed'ам.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Layout {
    /// Равномерно по кругу радиуса `radius_m` (площадь, а не радиус,
    /// распределена равномерно — иначе центр получается плотнее краёв).
    /// Плотность задаётся отношением `radius_m` к `max_range_m` профиля.
    UniformDisc { radius_m: f64 },
    /// Квадратная решётка с шагом `spacing_m` — детерминированная сцена без
    /// разброса по seed'ам: полезна как контроль к случайной раскладке.
    Grid { spacing_m: f64 },
}

/// Ошибка генератора раскладки.
#[derive(Debug, thiserror::Error)]
pub enum LayoutError {
    #[error("{param} должен быть > 0 (задано {value})")]
    NonPositive { param: &'static str, value: f64 },
}

/// Позиции `count` узлов по раскладке. `seed` — `Scenario::seed`, поэтому
/// многосидовая кампания перебирает и геометрию толпы: одна случайная сцена
/// результатом не является.
pub fn layout_positions(
    layout: Layout,
    count: u32,
    seed: u64,
) -> Result<Vec<Position>, LayoutError> {
    match layout {
        Layout::UniformDisc { radius_m } => {
            if radius_m <= 0.0 {
                return Err(LayoutError::NonPositive {
                    param: "radius_m",
                    value: radius_m,
                });
            }
            let mut rng = StdRng::seed_from_u64(seed ^ LAYOUT_SEED_SALT);
            Ok((0..count)
                .map(|_| {
                    // r = R·√u даёт равномерность по ПЛОЩАДИ.
                    let r = radius_m * rng.random::<f64>().sqrt();
                    let theta = rng.random::<f64>() * std::f64::consts::TAU;
                    Position {
                        x_m: r * theta.cos(),
                        y_m: r * theta.sin(),
                    }
                })
                .collect())
        }
        Layout::Grid { spacing_m } => {
            if spacing_m <= 0.0 {
                return Err(LayoutError::NonPositive {
                    param: "spacing_m",
                    value: spacing_m,
                });
            }
            let side = (count as f64).sqrt().ceil().max(1.0) as u32;
            let offset = (side.saturating_sub(1)) as f64 * spacing_m / 2.0;
            Ok((0..count)
                .map(|i| Position {
                    x_m: (i % side) as f64 * spacing_m - offset,
                    y_m: (i / side) as f64 * spacing_m - offset,
                })
                .collect())
        }
    }
}

/// Радио-профиль: базовый канал + модель роста потерь с дистанцией:
/// `p(d) = loss_floor + (loss_ceil − loss_floor) · (d / max_range_m)^loss_exp`.
/// За `max_range_m` ребра нет. Для [`LossModel::PerFragment`]-базы (BLE)
/// деривированное `p(d)` подставляется как `p_frag`.
#[derive(Debug, Clone, Copy)]
pub struct RadioProfile {
    pub base: LinkModel,
    pub max_range_m: f64,
    /// Потери при `d → 0`.
    pub loss_floor: f64,
    /// Потери на границе радиуса.
    pub loss_ceil: f64,
    /// Показатель кривой (2.0 — квадратичный рост, типичная отправная точка).
    pub loss_exp: f64,
}

/// Аргументы [`derive_link`] (RORO).
#[derive(Debug, Clone, Copy)]
pub struct DeriveLink<'a> {
    pub profile: &'a RadioProfile,
    pub distance_m: f64,
}

/// Канал для пары узлов на дистанции `distance_m`; `None` — вне радиуса.
pub fn derive_link(args: DeriveLink<'_>) -> Option<LinkModel> {
    let DeriveLink {
        profile,
        distance_m,
    } = args;
    if distance_m > profile.max_range_m || profile.max_range_m <= 0.0 {
        return None;
    }
    let ratio = (distance_m / profile.max_range_m).clamp(0.0, 1.0);
    let p = profile.loss_floor
        + (profile.loss_ceil - profile.loss_floor) * ratio.powf(profile.loss_exp);
    let p = p.clamp(0.0, 1.0);
    let mut link = profile.base;
    link.loss = match link.loss {
        LossModel::Uniform { .. } => LossModel::Uniform { p },
        LossModel::PerFragment { frag_payload, .. } => LossModel::PerFragment {
            frag_payload,
            p_frag: p,
        },
    };
    Some(link)
}

/// Полный граф видимости по позициям: ребро для каждой пары в радиусе,
/// линк деривирован от дистанции. Результат готов для
/// `Topology::Graph { edges }` + `link_overrides`.
pub fn topology_from_positions(
    positions: &[Position],
    profile: &RadioProfile,
) -> Vec<(NodeId, NodeId, LinkModel)> {
    let mut edges = Vec::new();
    for a in 0..positions.len() {
        for b in (a + 1)..positions.len() {
            let distance_m = positions[a].distance_m(&positions[b]);
            if let Some(link) = derive_link(DeriveLink {
                profile,
                distance_m,
            }) {
                edges.push((NodeId(a as u32), NodeId(b as u32), link));
            }
        }
    }
    edges
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> RadioProfile {
        RadioProfile {
            base: LinkModel::preset_wifi_adhoc(),
            max_range_m: 100.0,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        }
    }

    /// Сцена гейта `relay_storm_gate`: `ble_sparse` при `radius_m = 60`,
    /// `max_range_m = 30`, 30 узлов.
    fn sparse_profile() -> RadioProfile {
        RadioProfile {
            base: LinkModel::preset_ble(),
            max_range_m: 30.0,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        }
    }

    /// Средняя степень узла на раскладке этого seed'а — через ТОТ ЖЕ код,
    /// которым сцену строит загрузчик, а не через перереализацию.
    fn mean_degree(seed: u64) -> f64 {
        const NODES: u32 = 30;
        let positions = layout_positions(Layout::UniformDisc { radius_m: 60.0 }, NODES, seed)
            .expect("раскладка");
        let edges = topology_from_positions(&positions, &sparse_profile()).len();
        2.0 * edges as f64 / f64::from(NODES)
    }

    /// `SIM-LOW-SEED-SPARSITY-IS-MISATTRIBUTED`: механизма, делающего МАЛЫЕ
    /// seed'ы систематически разреженнее, в коде нет — и его не должно
    /// появиться незаметно.
    ///
    /// Факт разрежённости окна `[1..19]` верен (см. `relay_storm_gate.rs`),
    /// **атрибуция была ложной**: раскладка сидируется одним
    /// `seed ^ LAYOUT_SEED_SALT`, без `seed + index` и без `seed % k`, так
    /// что зависимости плотности от величины seed'а взяться неоткуда.
    /// Практическое следствие, ради которого рука и стоит: **«брать seed'ы
    /// повыше» не лечит ничего** — лечит либо больше seed'ов, либо
    /// фиксированный разбросанный список.
    ///
    /// Рука сторожит корреляцию, а не среднее: появись `seed + index`,
    /// коэффициент уедет, и она покраснеет.
    #[test]
    fn layout_density_does_not_track_the_seed() {
        /// Сколько seed'ов берём. Мощность: при `|r| = 0.1` и n = 400
        /// нулевая гипотеза отвергается уверенно, а прогон остаётся
        /// миллисекундным.
        const SEEDS: u64 = 400;
        /// Потолок |корреляции|. Замер 2026-08-23 на 2000 seed'ах дал 0.019.
        const CORR_CEIL: f64 = 0.15;

        let degrees: Vec<f64> = (1..=SEEDS).map(mean_degree).collect();
        let seeds: Vec<f64> = (1..=SEEDS).map(|s| s as f64).collect();
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        let (ms, md) = (mean(&seeds), mean(&degrees));
        let cov: f64 = seeds
            .iter()
            .zip(&degrees)
            .map(|(s, d)| (s - ms) * (d - md))
            .sum();
        let var = |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>();
        let corr = cov / (var(&seeds, ms) * var(&degrees, md)).sqrt();

        // Справка об исполнении: выборка не вырождена. На постоянной степени
        // корреляция была бы NaN, а не нулём, и assert ниже прошёл бы мимо.
        let spread = degrees.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
            - degrees.iter().cloned().fold(f64::INFINITY, f64::min);
        assert!(
            spread > 1.0,
            "степень узла почти не гуляет по seed'ам (размах {spread:.3}) — \
             раскладка перестала зависеть от seed'а, и корреляция ниже \
             сторожит пустоту"
        );
        assert!(
            corr.abs() < CORR_CEIL,
            "плотность раскладки следует за номером seed'а (r = {corr:.3}): \
             появился механизм вроде `seed + index`. «Первые seed'ы \
             разреженнее» — свойство ОДНОГО окна, а не популяции; лечить \
             числом seed'ов, а не сдвигом начала"
        );
    }

    /// Валидация прибора выше не по кругу: он обязан воспроизвести числа,
    /// уже записанные в дереве (`relay_storm_gate.rs`, замер 2026-08-23).
    /// Без этой руки корреляционный тест мог бы считать что угодно.
    #[test]
    fn mean_degree_reproduces_the_recorded_sparse_window() {
        let window: Vec<f64> = (1..=19).map(mean_degree).collect();
        let mean = window.iter().sum::<f64>() / window.len() as f64;
        let max = window.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let min = window.iter().cloned().fold(f64::INFINITY, f64::min);
        // Записанные значения: mean 5.295, max 6.13, min 4.13.
        assert!(
            (mean - 5.295).abs() < 0.01,
            "seeds 1-19: средняя степень {mean:.4} против записанных 5.295 — \
             прибор считает НЕ ту сцену, что записанный замер"
        );
        assert!((max - 6.13).abs() < 0.01, "max {max:.4} против 6.13");
        assert!((min - 4.13).abs() < 0.01, "min {min:.4} против 4.13");
    }

    #[test]
    fn out_of_range_is_none() {
        let p = profile();
        assert!(derive_link(DeriveLink {
            profile: &p,
            distance_m: 100.1
        })
        .is_none());
        assert!(derive_link(DeriveLink {
            profile: &p,
            distance_m: 100.0
        })
        .is_some());
    }

    #[test]
    fn loss_grows_quadratically_with_distance() {
        let p = profile();
        let near = derive_link(DeriveLink {
            profile: &p,
            distance_m: 0.0,
        })
        .unwrap();
        let half = derive_link(DeriveLink {
            profile: &p,
            distance_m: 50.0,
        })
        .unwrap();
        let edge = derive_link(DeriveLink {
            profile: &p,
            distance_m: 100.0,
        })
        .unwrap();
        // Wi-Fi-база = PerFragment (SIM-FIND-3): дистанция масштабирует
        // деривированное `p_frag`; при мелком (1-фрагментном) пакете
        // p_frag ≡ packet_loss_p, поэтому кривая проверяется так же.
        let p_of = |l: &LinkModel| match l.loss {
            LossModel::Uniform { p } => p,
            LossModel::PerFragment { p_frag, .. } => p_frag,
        };
        assert!((p_of(&near) - 0.01).abs() < 1e-9);
        // 0.01 + 0.49·0.25 = 0.1325
        assert!((p_of(&half) - 0.1325).abs() < 1e-9);
        assert!((p_of(&edge) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn per_fragment_base_scales_p_frag() {
        let mut p = profile();
        p.base = LinkModel::preset_ble();
        let link = derive_link(DeriveLink {
            profile: &p,
            distance_m: 100.0,
        })
        .unwrap();
        match link.loss {
            LossModel::PerFragment { p_frag, .. } => assert!((p_frag - 0.5).abs() < 1e-9),
            _ => panic!("BLE-база должна остаться PerFragment"),
        }
    }

    #[test]
    fn uniform_disc_stays_in_radius_and_is_seed_reproducible() {
        let a = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 7).unwrap();
        assert_eq!(a.len(), 200);
        let center = Position { x_m: 0.0, y_m: 0.0 };
        assert!(a.iter().all(|p| p.distance_m(&center) <= 50.0 + 1e-9));
        let b = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 7).unwrap();
        assert_eq!(a, b, "тот же seed — та же сцена");
        let c = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 8).unwrap();
        assert_ne!(a, c, "другой seed — другая сцена");
    }

    /// Равномерность по площади, а не по радиусу: во внешнем кольце
    /// (r > R/√2) обязана оказаться примерно половина узлов. Наивное
    /// `r = R·u` дало бы ~30% и незаметно сгустило бы толпу в центре.
    #[test]
    fn uniform_disc_is_area_uniform_not_radius_uniform() {
        let n = 4_000;
        let points = layout_positions(Layout::UniformDisc { radius_m: 100.0 }, n, 42).unwrap();
        let center = Position { x_m: 0.0, y_m: 0.0 };
        let outer = points
            .iter()
            .filter(|p| p.distance_m(&center) > 100.0 / std::f64::consts::SQRT_2)
            .count();
        let share = outer as f64 / n as f64;
        assert!((share - 0.5).abs() < 0.05, "внешнее кольцо: {share:.3}");
    }

    #[test]
    fn grid_is_deterministic_and_spaced() {
        let g = layout_positions(Layout::Grid { spacing_m: 10.0 }, 4, 1).unwrap();
        let g2 = layout_positions(Layout::Grid { spacing_m: 10.0 }, 4, 999).unwrap();
        assert_eq!(g, g2, "решётка не зависит от seed'а — это контроль");
        // 2×2 с шагом 10, центрировано: (-5,-5) (5,-5) (-5,5) (5,5).
        assert_eq!(
            g[0],
            Position {
                x_m: -5.0,
                y_m: -5.0
            }
        );
        assert_eq!(g[3], Position { x_m: 5.0, y_m: 5.0 });
    }

    #[test]
    fn layout_rejects_nonpositive_scale() {
        assert!(layout_positions(Layout::UniformDisc { radius_m: 0.0 }, 5, 1).is_err());
        assert!(layout_positions(Layout::Grid { spacing_m: -1.0 }, 5, 1).is_err());
    }

    /// Смысл генератора: одним параметром (радиус при фиксированной
    /// дальности) переключаться между плотной толпой и разрежённой, где
    /// включается релей-флуд.
    #[test]
    fn radius_controls_density_of_the_crowd() {
        let profile = |range: f64| RadioProfile {
            base: LinkModel::preset_ble(),
            max_range_m: range,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        };
        let degree = |radius: f64| {
            let ps = layout_positions(Layout::UniformDisc { radius_m: radius }, 40, 5).unwrap();
            2.0 * topology_from_positions(&ps, &profile(30.0)).len() as f64 / ps.len() as f64
        };
        let dense = degree(10.0);
        let sparse = degree(120.0);
        assert!(
            dense > 30.0,
            "радиус 10 м при дальности 30 м = все слышат всех, degree={dense}"
        );
        assert!(
            sparse < dense / 2.0,
            "разрежённая сцена: degree={sparse} против {dense}"
        );
    }

    /// P2 S3/S4: сколько метров «слышимости» остаётся у пакета в
    /// зависимости от числа фрагментов. Считается по той же кривой
    /// `p(d)`, что и у линков сцены, поэтому это не риторика, а следствие
    /// модели: потеря ЛЮБОГО фрагмента убивает пакет целиком, значит
    /// эффективный радиус падает с ростом размера.
    ///
    /// Практический смысл (`SIM-FIND-11`): у тогдашнего PQ-announce
    /// (7008 Б = 39 фрагментов BLE) радиус, на котором он доходит хотя бы в
    /// половине случаев, — единицы метров, тогда как у однофрагментного пакета
    /// это почти вся дальность радио. На этом ломалась разрежённая сцена
    /// (`ble_sparse.toml`). ANNOUNCE-A5 увёл PQ-материал с broadcast-пути
    /// (визитка = 187 Б = 2 фрагмента); тест остаётся модельным пином самой
    /// зависимости — она никуда не делась и вернётся при любом раздуве.
    #[test]
    fn announce_effective_radius_collapses_with_fragment_count() {
        let profile = RadioProfile {
            base: LinkModel::preset_ble(),
            max_range_m: 30.0,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        };
        // Дистанция, на которой пакет доходит ровно в половине случаев.
        let half_range_m = |bytes: usize| -> f64 {
            let mut lo = 0.0;
            let mut hi = profile.max_range_m;
            for _ in 0..40 {
                let mid = (lo + hi) / 2.0;
                let link = derive_link(DeriveLink {
                    profile: &profile,
                    distance_m: mid,
                })
                .expect("в радиусе");
                if link.loss.packet_loss_p(bytes) < 0.5 {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        let slim = half_range_m(167); // один BLE-фрагмент
        let pq = half_range_m(5_428); // PQ-announce, 31 фрагмент
        assert!(
            slim > 25.0,
            "однофрагментный пакет обязан жить почти на всей дальности, а не {slim:.1} м"
        );
        assert!(
            pq < 8.0,
            "31-фрагментный announce должен схлопывать радиус до единиц метров, получено {pq:.1} м"
        );
        assert!(
            slim / pq > 4.0,
            "во сколько раз слим-announce дальнобойнее: {:.1}×",
            slim / pq
        );
    }

    #[test]
    fn triangle_with_far_vertex_drops_edge() {
        // A(0,0) — B(60,0) — C(120,0): AB и BC в радиусе 100, AC (120) — нет.
        let positions = [
            Position { x_m: 0.0, y_m: 0.0 },
            Position {
                x_m: 60.0,
                y_m: 0.0,
            },
            Position {
                x_m: 120.0,
                y_m: 0.0,
            },
        ];
        let edges = topology_from_positions(&positions, &profile());
        let pairs: Vec<(u32, u32)> = edges.iter().map(|(a, b, _)| (a.0, b.0)).collect();
        assert_eq!(
            pairs,
            vec![(0, 1), (1, 2)],
            "AC вне радиуса — только цепочка"
        );
    }
}
