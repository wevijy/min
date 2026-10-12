// SPDX-License-Identifier: Apache-2.0
//! S3: geometry — node positions + link radius → a graph with derived
//! links. Latency from distance is NOT derived (at these scales the channel
//! technology dominates, not distance) — the base is taken from the
//! profile [`LinkModel`]; distance only scales the losses.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::link::{LinkModel, LossModel};
use crate::net::NodeId;

/// RNG salt of the layout: the randomness stream of the geometry is independent of
/// the SimNet RNG (losses) and the workload RNG (pair choice) for a shared `Scenario::seed`.
const LAYOUT_SEED_SALT: u64 = 0x5349_4d4c_4159_4f55; // "SIMLAYOU"

/// Position of a node on the plane, in metres.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Position {
    /// X coordinate, metres.
    pub x_m: f64,
    /// Y coordinate, metres.
    pub y_m: f64,
}

impl Position {
    /// Euclidean distance to `other`, metres.
    pub fn distance_m(&self, other: &Position) -> f64 {
        ((self.x_m - other.x_m).powi(2) + (self.y_m - other.y_m).powi(2)).sqrt()
    }
}

/// SIM-2 P2 S3: position generator — a "crowd" is set by density, not by a
/// list of coordinates.
///
/// Why: `full_mesh` (everyone hears everyone) is a dense crowd in a room, the
/// upper bound of contention for airtime. But the mode most demanding for announce is
/// another one — a **sparse** crowd, where nodes do NOT hear each other directly and
/// relay flooding kicks in (in `line_conv_L5` the spread of copies by hops came out as
/// 57/43/29/15). Such scenes are not laid out by hand: a density parameter and
/// repetition over seeds are needed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Layout {
    /// Uniform over a circle of radius `radius_m` (area, not radius, is
    /// distributed uniformly — otherwise the centre comes out denser than the edges).
    /// Density is set by the ratio of `radius_m` to the profile's `max_range_m`.
    UniformDisc { radius_m: f64 },
    /// Square lattice with step `spacing_m` — a deterministic scene without
    /// spread over seeds: useful as a control for the random layout.
    Grid { spacing_m: f64 },
}

/// Error of the layout generator.
#[derive(Debug, thiserror::Error)]
pub enum LayoutError {
    #[error("{param} must be > 0 (set to {value})")]
    NonPositive { param: &'static str, value: f64 },
}

/// Positions of `count` nodes per layout. `seed` is `Scenario::seed`, so
/// a multi-seed campaign also varies the crowd geometry: one random scene
/// is not a result.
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
                    // r = R·√u gives uniformity over AREA.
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

/// Radio profile: base channel + model of loss growth with distance:
/// `p(d) = loss_floor + (loss_ceil − loss_floor) · (d / max_range_m)^loss_exp`.
/// Beyond `max_range_m` there is no edge. For the [`LossModel::PerFragment`] base (BLE)
/// the derived `p(d)` is substituted as `p_frag`.
#[derive(Debug, Clone, Copy)]
pub struct RadioProfile {
    /// Channel every derived link starts from; only its loss is replaced.
    pub base: LinkModel,
    /// Link radius, metres: no edge beyond it, and `loss_ceil` at it.
    pub max_range_m: f64,
    /// Loss at `d → 0`.
    pub loss_floor: f64,
    /// Loss at the radius boundary.
    pub loss_ceil: f64,
    /// Curve exponent (2.0 — quadratic growth, a typical starting point).
    pub loss_exp: f64,
}

/// Arguments of [`derive_link`] (RORO).
#[derive(Debug, Clone, Copy)]
pub struct DeriveLink<'a> {
    /// Radio profile the link is derived from.
    pub profile: &'a RadioProfile,
    /// Distance between the two nodes, metres.
    pub distance_m: f64,
}

/// Channel for a pair of nodes at distance `distance_m`; `None` — outside the radius.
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

/// Full visibility graph by positions: an edge for each pair within the radius,
/// link derived from distance. The result is ready for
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

    /// Scene of the gate `relay_storm_gate`: `ble_sparse` at `radius_m = 60`,
    /// `max_range_m = 30`, 30 nodes.
    fn sparse_profile() -> RadioProfile {
        RadioProfile {
            base: LinkModel::preset_ble(),
            max_range_m: 30.0,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        }
    }

    /// Average node degree on this seed's layout — through THE SAME code
    /// that the loader uses to build the scene, not through a re-implementation.
    fn mean_degree(seed: u64) -> f64 {
        const NODES: u32 = 30;
        let positions =
            layout_positions(Layout::UniformDisc { radius_m: 60.0 }, NODES, seed).expect("layout");
        let edges = topology_from_positions(&positions, &sparse_profile()).len();
        2.0 * edges as f64 / f64::from(NODES)
    }

    /// `SIM-LOW-SEED-SPARSITY-IS-MISATTRIBUTED`: no code mechanism makes SMALL seeds
    /// systematically sparser, and none may be introduced unnoticed.
    ///
    ///
    /// The fact of sparsity in the window `[1..19]` is correct (see `relay_storm_gate.rs`),
    /// **the attribution was wrong**: the layout is seeded by a single
    /// `seed ^ LAYOUT_SEED_SALT`, without `seed + index` and without `seed % k`, so
    /// density cannot depend on the magnitude of the seed in any way.
    /// The practical consequence this check exists for: **"taking higher seeds" fixes nothing** —
    /// the cure is either more seeds
    /// or a fixed, spread-out list.
    ///
    /// The check guards the correlation, not the average: if `seed + index` appeared,
    /// the coefficient would drift and it would turn red.
    #[test]
    fn layout_density_does_not_track_the_seed() {
        /// How many seeds we take. Power: at `|r| = 0.1` and n = 400
        /// the null hypothesis is rejected confidently, while the run stays
        /// millisecond-scale.
        const SEEDS: u64 = 400;
        /// Ceiling of |correlation|. Measurement 2026-08-23 on 2000 seeds gave 0.019.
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

        // Execution proof: the sample is not degenerate. On a constant degree
        // the correlation would be NaN rather than zero, and the assert below would pass it by.
        let spread = degrees.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
            - degrees.iter().cloned().fold(f64::INFINITY, f64::min);
        assert!(
            spread > 1.0,
            "node degree barely varies across seeds (spread {spread:.3}) — \
             the layout stopped depending on the seed, and the correlation below \
             guards nothing"
        );
        assert!(
            corr.abs() < CORR_CEIL,
            "layout density follows the seed number (r = {corr:.3}): \
             a mechanism like `seed + index` has appeared. «The first seeds \
             are sparser» — a property of ONE window, not of the population; treat it \
             by the number of seeds, not by shifting the start"
        );
    }

    /// This instrument's validation is not circular: it must reproduce the numbers
    /// already recorded in the tree (`relay_storm_gate.rs`, measurement 2026-08-23).
    /// Without this arm the correlation test could count anything.
    #[test]
    fn mean_degree_reproduces_the_recorded_sparse_window() {
        let window: Vec<f64> = (1..=19).map(mean_degree).collect();
        let mean = window.iter().sum::<f64>() / window.len() as f64;
        let max = window.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let min = window.iter().cloned().fold(f64::INFINITY, f64::min);
        // Recorded values: mean 5.295, max 6.13, min 4.13.
        assert!(
            (mean - 5.295).abs() < 0.01,
            "seeds 1-19: mean degree {mean:.4} vs recorded 5.295 — \
             the instrument computes NOT the scene that the recorded measurement did"
        );
        assert!((max - 6.13).abs() < 0.01, "max {max:.4} vs 6.13");
        assert!((min - 4.13).abs() < 0.01, "min {min:.4} vs 4.13");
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
        // The Wi-Fi base = PerFragment (SIM-FIND-3): distance scales the
        // derived `p_frag`; for a small (1-fragment) packet
        // p_frag ≡ packet_loss_p, so the curve is checked the same way.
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
            _ => panic!("the BLE base must remain PerFragment"),
        }
    }

    #[test]
    fn uniform_disc_stays_in_radius_and_is_seed_reproducible() {
        let a = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 7).unwrap();
        assert_eq!(a.len(), 200);
        let center = Position { x_m: 0.0, y_m: 0.0 };
        assert!(a.iter().all(|p| p.distance_m(&center) <= 50.0 + 1e-9));
        let b = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 7).unwrap();
        assert_eq!(a, b, "same seed — same scene");
        let c = layout_positions(Layout::UniformDisc { radius_m: 50.0 }, 200, 8).unwrap();
        assert_ne!(a, c, "different seed — different scene");
    }

    /// Uniformity over area, not over radius: the outer ring
    /// (r > R/√2) must contain about half of the nodes. A naive
    /// `r = R·u` would give ~30% and would silently densify the crowd in the centre.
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
        assert!((share - 0.5).abs() < 0.05, "outer ring: {share:.3}");
    }

    #[test]
    fn grid_is_deterministic_and_spaced() {
        let g = layout_positions(Layout::Grid { spacing_m: 10.0 }, 4, 1).unwrap();
        let g2 = layout_positions(Layout::Grid { spacing_m: 10.0 }, 4, 999).unwrap();
        assert_eq!(
            g, g2,
            "the grid does not depend on the seed — this is the control"
        );
        // 2×2 with step 10, centred: (-5,-5) (5,-5) (-5,5) (5,5).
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

    /// The purpose of the generator: with a single parameter (radius at a fixed
    /// range) to switch between a dense crowd and a sparse one, where
    /// relay flooding kicks in.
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
            "radius 10 m at range 30 m = everyone hears everyone, degree={dense}"
        );
        assert!(
            sparse < dense / 2.0,
            "sparse scene: degree={sparse} vs {dense}"
        );
    }

    /// P2 S3/S4: how many metres of "audibility" a packet keeps depending on
    /// the number of fragments. Computed by the same curve
    /// `p(d)` as the scene's links, so this is not rhetoric but a consequence of the
    /// model: the loss of ANY fragment kills the whole packet, so the effective
    /// radius falls as the size grows.
    ///
    /// Practical meaning (`SIM-FIND-11`): the then PQ announce
    /// (7008 B = 39 BLE fragments) has a radius at which it reaches at least half
    /// of the cases only a few metres, whereas a single-fragment packet covers
    /// almost the whole radio range. That is what broke the sparse scene
    /// (`ble_sparse.toml`). ANNOUNCE-A5 moved PQ material off the broadcast path
    /// (card = 187 B = 2 fragments); the test remains a model pin of the dependency
    /// itself — it did not go away and will return with any inflation.
    #[test]
    fn announce_effective_radius_collapses_with_fragment_count() {
        let profile = RadioProfile {
            base: LinkModel::preset_ble(),
            max_range_m: 30.0,
            loss_floor: 0.01,
            loss_ceil: 0.5,
            loss_exp: 2.0,
        };
        // Distance at which the packet arrives in exactly half of the cases.
        let half_range_m = |bytes: usize| -> f64 {
            let mut lo = 0.0;
            let mut hi = profile.max_range_m;
            for _ in 0..40 {
                let mid = (lo + hi) / 2.0;
                let link = derive_link(DeriveLink {
                    profile: &profile,
                    distance_m: mid,
                })
                .expect("within the radius");
                if link.loss.packet_loss_p(bytes) < 0.5 {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        let slim = half_range_m(167); // one BLE fragment
        let pq = half_range_m(5_428); // PQ announce, 31 fragments
        assert!(
            slim > 25.0,
            "a single-fragment packet must live over almost the whole range, not {slim:.1} m"
        );
        assert!(
            pq < 8.0,
            "a 31-fragment announce must collapse the radius to a few metres, got {pq:.1} m"
        );
        assert!(
            slim / pq > 4.0,
            "how many times longer-range the slim announce is: {:.1}×",
            slim / pq
        );
    }

    #[test]
    fn triangle_with_far_vertex_drops_edge() {
        // A(0,0) — B(60,0) — C(120,0): AB and BC within radius 100, AC (120) — not.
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
            "AC outside the radius — only a chain"
        );
    }
}
