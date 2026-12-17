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

const WAVES: usize = 10;
const PARTICLES: usize = 256;

fn release(wave: usize) -> f32 {
    0.035 + (wave as f32 + 0.5) / WAVES as f32 * 0.52
}

pub(super) fn opacity(wave: usize, phase: f32) -> f32 {
    1. - smooth((phase - release(wave)) / 0.15)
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
    fn sample(self, phase: f32) -> Option<(Rect, u32)> {
        let age = (phase - self.depart) / self.life;
        if age <= 0. || age >= 1. {
            return None;
        }
        let distance = age * (2. - age);
        let side = self.side * (1. - 0.45 * age);
        // Drift outward and clockwise. The angular inset includes a
        // particle's half diagonal and AA padding so nearby untouched
        // tracks never gain dust. All particles remain outside the hub.
        let radius = (self.radius + self.outward * distance).min(220.);
        let inset = (side * 0.71 + 2.) / radius;
        let lo = self.start + inset;
        let hi = self.end - inset;
        if lo >= hi {
            return None;
        }
        let theta = (self.angle + self.tangential * distance / radius).clamp(lo, hi);
        let (sin, cos) = theta.sin_cos();
        let alpha = (self.peak * smooth(age / 0.12) * (1. - smooth((age - 0.2) / 0.8))) as u32;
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
                        let wave = ((along / total * WAVES as f32) as usize).min(WAVES - 1);
                        split[wave].push(block);

                        if ink.width < 4. || block.sweep * ink.radius < 1. || ink.alpha < 32 {
                            continue;
                        }
                        // Reservoir sample, so dense charts don't always
                        // concentrate limited particles in their first arcs.
                        seen += 1;
                        let slot = if seen <= PARTICLES {
                            seen - 1
                        } else {
                            random.next() as usize % seen
                        };
                        if slot >= PARTICLES {
                            continue;
                        }
                        let particle = Particle {
                            start: sector.start - FRAC_PI_2,
                            end: sector.end - FRAC_PI_2,
                            angle: midpoint + block.sweep * 0.42 * (random.unit() - 0.5),
                            radius: ink.radius + ink.width * 0.52 * (random.unit() - 0.5),
                            depart: release(wave) + 0.018 + 0.055 * random.unit(),
                            life: 0.22 + 0.16 * random.unit(),
                            outward: 14. + 22. * random.unit(),
                            tangential: 10. + 22. * random.unit(),
                            side: 0.9 + 2.0 * random.unit(),
                            rgb: ink.color,
                            peak: ink.alpha as f32 * (0.45 + 0.45 * random.unit()),
                        };
                        if slot == scene.particles.len() {
                            scene.particles.push(particle);
                        } else {
                            scene.particles[slot] = particle;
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
        assert!((30..=PARTICLES).contains(&peak));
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
