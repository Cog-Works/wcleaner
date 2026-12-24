//! Paint-only release of files that have verifiably moved: their dots drift up
//! and away. No application state, routes, confirmation or hit geometry depend
//! on this effect.
use super::{
    ReceiptTile, Sector,
    face::{self, Dot, noise},
};
use crate::precision::{Pattern, PatternMode};
use zgx::{compose::prelude::*, scene::Rect};

/// The dots leave the ring, so they need room above and to the right of it.
const ABOVE: f32 = 380.;
const BESIDE: f32 = 660.;

/// Where the dust is painted, relative to the ring's own box.
pub(super) fn field(diameter: f32) -> Rect {
    Rect::new(0., -ABOVE, diameter + BESIDE, diameter + ABOVE)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Particle {
    dot: Dot,
    depart: f32,
    life: f32,
    across: f32,
    up: f32,
    color: u32,
}

impl Particle {
    fn new(dot: Dot, order: f32, color: u32) -> Self {
        let a = noise(dot.x, dot.y, 1.);
        let b = noise(dot.x, dot.y, 2.);
        Self {
            dot,
            depart: 0.42 * order + 0.06 * a,
            life: 0.36 + 0.155 * b,
            across: a,
            up: b,
            color,
        }
    }

    /// Position from the center of the ring, radius and opacity.
    fn sample(self, phase: f32) -> Option<(f32, f32, f32, f32)> {
        let Dot { x, y, r, .. } = self.dot;
        let p = ((phase - self.depart) / self.life).max(0.);
        if p >= 1. {
            return None;
        }
        if p == 0. {
            return Some((x, y, r, 1.));
        }
        let go = p.powf(1.55);
        let (a, b) = (self.across, self.up);
        Some((
            x + go * (250. + 330. * a) + (y * 0.021 + p * 4.2 + b * 1.8).sin() * 30. * p,
            y - go * (90. + 230. * b) + (x * 0.019 + p * 3.6 + a * 1.6).cos() * 26. * p,
            r * (1. - 0.45 * p),
            1. - p.powi(3),
        ))
    }
}

/// Drawn in [`field`] coordinates.
pub(super) fn fragments(diameter: f32, particles: &[Particle], phase: f32) -> Canvas {
    let mut out = Canvas::new();
    let field = field(diameter);
    let center = diameter * 0.5;
    for particle in particles {
        if let Some((x, y, r, alpha)) = particle.sample(phase) {
            let alpha = (alpha * 255.).round() as u32;
            if alpha > 0 {
                face::put(
                    &mut out,
                    center + x - field.x,
                    center + y - field.y,
                    r,
                    rgba((particle.color << 8) | alpha),
                );
            }
        }
    }
    out
}

pub(super) struct Scene {
    /// Files that stayed, exactly as they were drawn before.
    pub settled: Canvas,
    pub particles: Vec<Particle>,
}

impl Scene {
    pub fn new(
        diameter: f32,
        sectors: &[Sector],
        kinds: &[usize],
        tiles: &[ReceiptTile],
        pattern: Pattern,
        allow_motion: bool,
    ) -> Self {
        let role = |sector: &Sector| tiles.get(sector.index).copied().unwrap_or_default();
        let kind = |sector: &Sector| kinds.get(sector.index).copied().unwrap_or(0);
        let dots = face::dots(diameter, sectors, pattern);
        let solid = pattern.mode == PatternMode::Off;
        let settled = face::ring(diameter, sectors, &dots, solid, |sector, rim| {
            match role(sector) {
                ReceiptTile::Removed => None,
                ReceiptTile::Unchanged => Some((face::ink(kind(sector), sector.index, rim), true)),
                ReceiptTile::Inactive => Some((face::idle_color(), false)),
            }
        });
        let mut particles = Vec::new();
        if allow_motion {
            // The front passes over moved arcs only, so files that stayed
            // never use up time.
            let mut total = 0.;
            let begins = sectors
                .iter()
                .map(|sector| {
                    let at = total;
                    if role(sector) == ReceiptTile::Removed {
                        total += sector.end - sector.start;
                    }
                    at
                })
                .collect::<Vec<_>>();
            for dot in dots {
                let sector = &sectors[dot.sector];
                if role(sector) == ReceiptTile::Removed {
                    let along = begins[dot.sector] + dot.along * (sector.end - sector.start);
                    let color = face::ink(kind(sector), sector.index, dot.rim);
                    particles.push(Particle::new(dot, along / total, color));
                }
            }
        }
        Self { settled, particles }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODES: [PatternMode; 4] = [
        PatternMode::Bayer8,
        PatternMode::Bayer4,
        PatternMode::Stipple,
        PatternMode::Off,
    ];

    fn pattern(mode: PatternMode) -> Pattern {
        Pattern {
            mode,
            intensity: 72,
            glass: false,
        }
    }

    #[test]
    fn files_that_stayed_never_change_and_only_moved_files_turn_to_dust() {
        let sectors = super::super::sectors(&[75, 0, 50, 25, 40], &[]);
        let kinds = [0, 0, 1, 2, 3];
        let roles = [
            ReceiptTile::Inactive,
            ReceiptTile::Removed, // No visible or measurable file.
            ReceiptTile::Removed,
            ReceiptTile::Unchanged,
            ReceiptTile::Inactive,
        ];
        for mode in MODES {
            let pattern = pattern(mode);
            let moving = Scene::new(448., &sectors, &kinds, &roles, pattern, true);
            let quiet = Scene::new(448., &sectors, &kinds, &roles, pattern, false);
            assert_eq!(moving.settled, quiet.settled);
            assert!(quiet.particles.is_empty());
            assert!(!moving.settled.commands().is_empty());
            assert!(!moving.particles.is_empty());
            let moved = &sectors[1];
            assert_eq!(moved.index, 2);
            for particle in &moving.particles {
                assert_eq!(particle.dot.sector, 1);
                assert!(
                    [true, false]
                        .map(|rim| face::ink(1, 2, rim))
                        .contains(&particle.color)
                );
            }
        }
    }

    #[test]
    fn dust_starts_as_the_ring_and_leaves_nothing_behind() {
        let sectors = super::super::sectors(&[393, 271, 113, 92], &[]);
        let roles = [ReceiptTile::Removed; 4];
        let pattern = pattern(PatternMode::Bayer8);
        let dust = Scene::new(448., &sectors, &[0; 4], &roles, pattern, true);
        let dots = face::dots(448., &sectors, pattern);
        assert_eq!(dust.particles.len(), dots.len());
        assert!(dust.settled.commands().is_empty());
        for (particle, dot) in dust.particles.iter().zip(&dots) {
            assert_eq!(particle.sample(0.), Some((dot.x, dot.y, dot.r, 1.)));
            assert_eq!(particle.sample(1.), None);
        }
        let field = field(448.);
        for step in 0..=20 {
            for (x, y, r, _) in dust
                .particles
                .iter()
                .filter_map(|p| p.sample(step as f32 / 20.))
            {
                assert!(224. + x + r <= field.x + field.width);
                assert!(224. + y - r >= field.y);
            }
        }
        let left = |phase| fragments(448., &dust.particles, phase).commands().len();
        assert!(left(0.7) > 100 && left(0.7) < left(0.3));
        assert_eq!(left(1.), 0);
    }

    #[test]
    fn dense_and_large_rings_stay_bounded_and_deterministic() {
        let sectors = super::super::sectors(&[1; 200], &[]);
        let roles = [ReceiptTile::Removed; 200];
        for diameter in [180., 448., 656., 1200.] {
            for mode in MODES {
                let pattern = pattern(mode);
                let scene = || Scene::new(diameter, &sectors, &[0; 200], &roles, pattern, true);
                let dust = scene();
                assert!(dust.particles.len() <= 7_500, "{}", dust.particles.len());
                assert_eq!(dust.particles, scene().particles);
            }
        }
        let pattern = pattern(PatternMode::Bayer8);
        let absent = [ReceiptTile::Inactive; 200];
        let none = Scene::new(448., &sectors, &[0; 200], &absent, pattern, true);
        assert!(none.particles.is_empty());
    }
}
