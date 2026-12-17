//! Paint-only release of verified moved tiles. No application state, routes,
//! confirmation, or hit geometry depend on this effect.
use super::{
    ReceiptTile, Sector,
    face::{self, Block, Ink},
    finish::smooth,
};
use crate::precision::Pattern;
use std::f32::consts::FRAC_PI_2;
use zgx::{compose::prelude::*, scene::Rect};

// A handful of cached masks for the crumble front, plus a fixed budget
// shared across all moved sectors (not per file or per refresh).
const WAVES: usize = 16;
const PARTICLES: usize = 768;
const GRAINS_PER_TILE: usize = 3;

fn release(wave: usize) -> f32 {
    0.014 + (wave as f32 + 0.5) / WAVES as f32 * 0.48
}

pub(super) fn opacity(wave: usize, phase: f32) -> f32 {
    1. - smooth((phase - release(wave)) / 0.16)
}

/// Immutable colored masks occupy just the damaged part of the ring. The
/// scene compositor fades these cached surfaces without rebuilding arc paths.
#[derive(Default)]
pub(super) struct Wave {
    tracks: Vec<(Ink, Vec<Block>)>,
}

impl Wave {
    fn add(&mut self, ink: Ink, blocks: &[Block]) {
        if !blocks.is_empty() {
            self.tracks.push((ink, blocks.to_vec()));
        }
    }

    pub(super) fn snapshot(self, diameter: f32) -> (Rect, Canvas) {
        let center = diameter * 0.5;
        let scale = diameter / 448.;
        let (mut x0, mut y0, mut x1, mut y1) = (diameter, diameter, 0_f32, 0_f32);
        for (ink, blocks) in &self.tracks {
            let pad = ink.width * scale * 0.5 + 2.;
            let mut include = |angle: f32| {
                let (sin, cos) = angle.sin_cos();
                let x = center + ink.radius * scale * cos;
                let y = center + ink.radius * scale * sin;
                x0 = x0.min(x - pad);
                y0 = y0.min(y - pad);
                x1 = x1.max(x + pad);
                y1 = y1.max(y + pad);
            };
            for &Block { angle, sweep } in blocks {
                include(angle);
                include(angle + sweep);
                for k in -1..=3 {
                    let axis = k as f32 * FRAC_PI_2;
                    if axis > angle && axis < angle + sweep {
                        include(axis);
                    }
                }
            }
        }
        let x = x0.floor().max(0.);
        let y = y0.floor().max(0.);
        let bounds = Rect::new(
            x,
            y,
            x1.ceil().min(diameter) - x,
            y1.ceil().min(diameter) - y,
        );
        let mut canvas = Canvas::new();
        let local_center = Point::new(center - x, center - y);
        for (ink, blocks) in self.tracks {
            ink.stroke(&mut canvas, local_center, scale, &blocks);
        }
        (bounds, canvas)
    }
}

// Stable, geometry-only jitter: receipts and paths are not random seeds.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u32
    }
    fn unit(&mut self) -> f32 {
        (self.next() >> 8) as f32 / ((1u32 << 24) as f32)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Particle {
    /// An angular window wholly inside a verified moved slice.
    start: f32,
    end: f32,
    angle: f32,
    radius: f32,
    depart: f32,
    life: f32,
    outward: f32,
    tangential: f32,
    side: f32,
    rgb: u32,
    peak: f32,
}

impl Particle {
    fn from_tile(
        random: &mut Random,
        sector: &Sector,
        ink: Ink,
        block: Block,
        wave: usize,
    ) -> Option<Self> {
        let radius = ink.radius + ink.width * 0.66 * (random.unit() - 0.5);
        // Keep even the largest flecks inside narrow arcs, without piling
        // oversize grains onto the border of an untouched slice.
        let room = (sector.end - sector.start) * radius;
        let side = (1.65 + 2.65 * random.unit()).min((room - 2.5) * 0.64);
        if side < 0.8 {
            return None;
        }
        Some(Self {
            start: sector.start - FRAC_PI_2,
            end: sector.end - FRAC_PI_2,
            angle: block.angle + block.sweep * (0.13 + 0.74 * random.unit()),
            radius,
            depart: release(wave) + 0.015 + 0.07 * random.unit(),
            life: 0.31 + 0.115 * random.unit(),
            // Spend a fraction of the remaining radial runway. Clamping
            // equal throws at the rim would form a conspicuous solid line.
            outward: (220. - radius) * (0.48 + 0.52 * random.unit()),
            tangential: 18. + 54. * random.unit(),
            side,
            rgb: ink.color,
            peak: (114. + 0.55 * ink.alpha as f32) * (0.74 + 0.26 * random.unit()),
        })
    }

    fn sample(self, phase: f32) -> Option<(Rect, u32)> {
        let age = (phase - self.depart) / self.life;
        if age <= 0. || age >= 1. {
            return None;
        }
        // Release radially, then let the clockwise current catch each
        // fragment. Slow down and thin out as it reaches open space.
        let distance = age * (1.65 - 0.65 * age);
        let side = self.side * (1. - 0.52 * age);
        let radius = self.radius + self.outward * distance;
        // Half diagonal + AA padding. The initial radius and side are the
        // tightest bounds throughout the path (grains shrink as they fly).
        let inset = (self.side * 0.71 + 1.2) / self.radius;
        let lo = self.start + inset;
        let hi = self.end - inset;
        let start = self.angle.clamp(lo, hi);
        let drift = (self.tangential / self.radius).min((hi - start) * 0.9);
        let theta = start + drift * smooth(age);
        let (sin, cos) = theta.sin_cos();
        let alpha = (self.peak * smooth(age / 0.13) * (1. - smooth((age - 0.31) / 0.69))) as u32;
        (alpha > 0).then(|| {
            (
                Rect::new(
                    224. + radius * cos - side * 0.5,
                    224. + radius * sin - side * 0.5,
                    side,
                    side,
                ),
                (self.rgb << 8) | alpha,
            )
        })
    }
}

pub(super) fn fragments(diameter: f32, particles: &[Particle], phase: f32) -> Canvas {
    let mut out = Canvas::new();
    for (rect, color) in particles.iter().filter_map(|p| p.sample(phase)) {
        let scale = diameter / 448.;
        out.fill(
            Path::rectangle(Rect::new(
                rect.x * scale,
                rect.y * scale,
                rect.width * scale,
                rect.height * scale,
            )),
            rgba(color),
        );
    }
    out
}

pub(super) struct Scene {
    pub settled: Canvas,
    pub waves: Vec<(usize, Wave)>,
    pub particles: Vec<Particle>,
}

impl Scene {
    pub fn new(
        diameter: f32,
        sectors: &[Sector],
        tiles: &[ReceiptTile],
        pattern: Pattern,
        allow_motion: bool,
    ) -> Self {
        let role = |index| tiles.get(index).copied().unwrap_or(ReceiptTile::Inactive);
        let mut scene = Self {
            settled: Canvas::new(),
            waves: Vec::new(),
            particles: Vec::new(),
        };
        let mut waves: [Wave; WAVES] = std::array::from_fn(|_| Wave::default());
        let mut ordinal = vec![0.; tiles.len()];
        let mut total = 0.;
        if allow_motion {
            for slice in sectors
                .iter()
                .filter(|s| role(s.index) == ReceiptTile::Removed && face::drawable(s, diameter))
            {
                ordinal[slice.index] = total;
                total += slice.end - slice.start;
            }
        }
        let center = Point::new(diameter * 0.5, diameter * 0.5);
        let mut random = Random(0x56b8_c3d5_3941_eac7);
        let mut seen = 0usize;
        face::for_each_track(
            diameter,
            sectors,
            pattern,
            |index| role(index) != ReceiptTile::Inactive,
            |sector, ink, blocks| {
                if role(sector.index) != ReceiptTile::Removed {
                    ink.stroke(&mut scene.settled, center, diameter / 448., blocks);
                } else if total > 0. {
                    let mut split: [Vec<Block>; WAVES] = std::array::from_fn(|_| Vec::new());
                    for &block in blocks {
                        let midpoint = block.angle + 0.5 * block.sweep;
                        // Sweep only over moved arcs. Gray spans and surviving
                        // selected colors never consume effect time or pixels.
                        let along = midpoint + FRAC_PI_2 - sector.start + ordinal[sector.index];
                        // Slightly interleave neighbours so tiles crumble at
                        // the front rather than disappearing in rigid wedges.
                        let front = along / total * WAVES as f32;
                        let wave = ((front + 1.6 * (random.unit() - 0.5)) as usize).min(WAVES - 1);
                        split[wave].push(block);

                        if ink.width < 4. || block.sweep * ink.radius < 1. || ink.alpha < 32 {
                            continue;
                        }
                        // Reservoir sample, so dense charts don't always
                        // concentrate limited particles in their first arcs.
                        for _ in 0..GRAINS_PER_TILE {
                            let Some(particle) =
                                Particle::from_tile(&mut random, sector, ink, block, wave)
                            else {
                                continue;
                            };
                            seen += 1;
                            if seen <= PARTICLES {
                                scene.particles.push(particle);
                            } else {
                                let slot = random.next() as usize % seen;
                                if slot < PARTICLES {
                                    scene.particles[slot] = particle;
                                }
                            }
                        }
                    }
                    for (wave, blocks) in waves.iter_mut().zip(split) {
                        wave.add(ink, &blocks);
                    }
                }
            },
        );
        scene.waves = waves
            .into_iter()
            .enumerate()
            .filter(|(_, wave)| !wave.tracks.is_empty())
            .collect();
        scene
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precision::PatternMode;

    #[test]
    fn kept_tracks_are_identical_to_the_source_and_only_moved_ink_is_released() {
        let sizes = [75, 0, 50, 25, 40];
        let sectors = super::super::sectors(&sizes);
        let roles = [
            ReceiptTile::Inactive,
            ReceiptTile::Removed, // No visible or measurable file.
            ReceiptTile::Removed,
            ReceiptTile::Unchanged,
            ReceiptTile::Inactive,
        ];
        for mode in [
            PatternMode::Bayer8,
            PatternMode::Bayer4,
            PatternMode::Stipple,
            PatternMode::Off,
        ] {
            let pattern = Pattern {
                mode,
                intensity: 72,
            };
            let animated = Scene::new(448., &sectors, &roles, pattern, true);
            let quiet = Scene::new(448., &sectors, &roles, pattern, false);
            assert_eq!(animated.settled, quiet.settled);
            assert!(quiet.waves.is_empty() && quiet.particles.is_empty());
            let original = face::tracks(448., &sectors, &[false, false, true, true], pattern);
            assert!(
                animated
                    .settled
                    .commands()
                    .iter()
                    .all(|cmd| original.commands().contains(cmd))
            );
            assert!(animated.settled.commands().len() < original.commands().len());
            for (wave, tracks) in animated.waves {
                let (bounds, canvas) = tracks.snapshot(448.);
                assert!(bounds.width > 0. && bounds.height > 0.);
                assert!(!canvas.commands().is_empty());
                assert!(opacity(wave, 0.) == 1. && opacity(wave, 1.) == 0.);
            }
            assert!(!animated.particles.is_empty());
            for particle in animated.particles {
                assert_eq!(particle.rgb, face::sector_color(2, true));
                for j in 0..=30 {
                    let phase = j as f32 / 30.;
                    if let Some((r, _)) = particle.sample(phase) {
                        for x in [r.x, r.x + r.width] {
                            for y in [r.y, r.y + r.height] {
                                let (x, y) = (x - 224., y - 224.);
                                let angle = y.atan2(x);
                                assert!((particle.start..particle.end).contains(&angle));
                                assert!((126. ..224.).contains(&x.hypot(y)));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn release_has_a_visible_head_and_tail_without_dust_on_retained_sectors() {
        let sectors = super::super::sectors(&[393, 271, 113, 92]);
        let roles = [
            ReceiptTile::Removed,
            ReceiptTile::Inactive,
            ReceiptTile::Removed,
            ReceiptTile::Unchanged,
        ];
        let pattern = Pattern {
            mode: PatternMode::Bayer8,
            intensity: 72,
        };
        let dust = Scene::new(448., &sectors, &roles, pattern, true);
        assert_eq!(dust.particles.len(), PARTICLES);
        assert!(opacity(0, 0.25) == 0. && opacity(WAVES - 1, 0.25) == 1.);
        assert!(dust.particles.iter().all(|p| p.depart + p.life < 1.));
        let visible = |phase| {
            dust.particles
                .iter()
                .filter_map(|p| p.sample(phase))
                .filter(|(r, color)| r.width > 1. && color & 255 >= 48)
                .count()
        };
        assert!(visible(0.20) > 70);
        assert!(visible(0.50) > 250);
        assert!(
            visible(0.75) > 35,
            "the visible trail should outlive the last crumbling tile"
        );
        assert_eq!(visible(1.), 0);
    }

    #[test]
    fn dense_release_is_bounded_deterministic_and_never_emits_idle_dust() {
        let sectors = super::super::sectors(&[1; 200]);
        let roles = [ReceiptTile::Removed; 200];
        let pattern = Pattern {
            mode: PatternMode::Bayer8,
            intensity: 72,
        };
        let dust = Scene::new(448., &sectors, &roles, pattern, true);
        assert!(dust.waves.len() <= WAVES);
        assert_eq!(dust.particles.len(), PARTICLES);
        let again = Scene::new(448., &sectors, &roles, pattern, true);
        assert_eq!(dust.particles, again.particles);
        assert!(fragments(448., &dust.particles, 0.).commands().is_empty());
        assert!(fragments(448., &dust.particles, 1.).commands().is_empty());
        let peak = fragments(448., &dust.particles, 0.5).commands().len();
        assert!((300..=PARTICLES).contains(&peak));
        let only_missing = Scene::new(448., &sectors, &[ReceiptTile::Inactive; 200], pattern, true);
        assert!(only_missing.waves.is_empty() && only_missing.particles.is_empty());
        // The moved slice is <0.5 physical-size logical pixel, and there is
        // another unremoved positive-weight slice. Nothing is scattered.
        let tiny = Scene::new(
            448.,
            &super::super::sectors(&[1, u64::MAX]),
            &[ReceiptTile::Removed, ReceiptTile::Unchanged],
            pattern,
            true,
        );
        assert!(tiny.waves.is_empty() && tiny.particles.is_empty());
    }
}
