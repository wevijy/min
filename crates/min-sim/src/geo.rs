//! S3: геометрия — позиции узлов + радиус связи → граф с деривированными
//! линками. Латентность от дистанции НЕ деривируется (на этих масштабах
//! доминирует технология канала, не расстояние) — база берётся из
//! профильного [`LinkModel`], дистанция масштабирует только потери.

use crate::link::{LinkModel, LossModel};
use crate::net::NodeId;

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
