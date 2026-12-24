//! The Sunrise halftone behind the window. It is drawn here from a few
//! numbers instead of shipping a picture, with the same rules as the website
//! artwork in `design/sunrise.py`: a straight grid of dots whose size follows
//! the glow around one large circle.
use super::{Colors, Viewport, colors};
use std::sync::Arc;
use zgx::{compose::prelude::*, image::ImageData};

/// Distance between dots, in points.
const DOT: f32 = 4.;
/// Resizing reuses a picture until the window outgrows it by this much.
const STEP: f32 = 256.;
const RADIUS: f32 = 896.;
const GLOW: f32 = 150.;
/// How much of the sun shows above the bottom edge of the window.
const HEIGHT: f32 = 256.;
/// The design is drawn for this width; wider windows get a larger sun.
const WIDTH: f32 = 2560.;
const LEVELS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Inks {
    base: [f32; 3],
    middle: [f32; 3],
    outer: [f32; 3],
    horizon: [f32; 3],
    grid: f32,
}

fn channels(value: u32) -> [f32; 3] {
    [16, 8, 0].map(|shift| ((value >> shift) & 0xff) as f32)
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    std::array::from_fn(|i| a[i] + (b[i] - a[i]) * t)
}

fn inks(c: Colors) -> Inks {
    let orange = matches!(c.accent, 0xff8054 | 0xb83f14);
    let accent = channels(c.accent);
    let base = channels(c.canvas);
    if c.is_light() {
        Inks {
            base,
            middle: if orange {
                channels(0xff8450)
            } else {
                mix(accent, [255.; 3], 0.35)
            },
            outer: if orange {
                channels(0xffb48c)
            } else {
                mix(accent, [255.; 3], 0.6)
            },
            horizon: if orange {
                channels(0xff8450)
            } else {
                mix(accent, [255.; 3], 0.35)
            },
            grid: 0.20,
        }
    } else {
        Inks {
            base,
            middle: if orange {
                channels(0xf2662c)
            } else {
                mix(accent, [0.; 3], 0.18)
            },
            outer: if orange {
                channels(0xb8390c)
            } else {
                mix(accent, [0.; 3], 0.5)
            },
            horizon: if orange {
                channels(0xffa26e)
            } else {
                mix(accent, [255.; 3], 0.18)
            },
            grid: 0.16,
        }
    }
}

fn smoothstep(start: f32, end: f32, value: f32) -> f32 {
    let t = ((value - start) / (end - start)).clamp(0., 1.);
    t * t * (3. - 2. * t)
}

/// Coverage of every pixel in one dot cell, for a range of tones. The dot
/// grows from the middle of the cell, exactly as in the website artwork.
fn screens(side: usize) -> Vec<Vec<f32>> {
    const SAMPLES: usize = 4;
    let n = side * SAMPLES;
    let spot = |i: usize| ((i as f32 + 0.5) / n as f32 * std::f32::consts::TAU).cos();
    let mut order: Vec<(f32, usize)> = (0..n * n).map(|i| (spot(i % n) + spot(i / n), i)).collect();
    order.sort_by(|a, b| a.0.total_cmp(&b.0));
    (0..=LEVELS)
        .map(|level| {
            let mut coverage = vec![0.; side * side];
            for &(_, i) in &order[..n * n * level / LEVELS] {
                let (x, y) = (i % n / SAMPLES, i / n / SAMPLES);
                coverage[y * side + x] += 1. / (SAMPLES * SAMPLES) as f32;
            }
            coverage
        })
        .collect()
}

/// Tone of the glow, and its color, at a point measured from the top of the sun.
fn glow(x: f32, y: f32, size: f32, ink: &Inks) -> (f32, [f32; 3]) {
    let radius = RADIUS * size;
    let reach = GLOW * size;
    let distance = x.hypot(y - radius) - radius;
    let tone = if distance >= 0. {
        (-distance / reach).exp() * 0.93
    } else {
        (distance / (38. * size)).exp() * 0.6
    };
    let tone = tone * (1. - 0.55 * smoothstep(320. * size, 832. * size, x.abs()));
    let color = mix(
        mix(
            ink.horizon,
            ink.middle,
            ((distance + 6.) / (190. * size)).clamp(0., 1.),
        ),
        ink.outer,
        (distance / (reach * 2.2)).clamp(0., 1.),
    );
    (tone, color)
}

/// `width` and `height` are whole physical pixels of an opaque picture whose
/// bottom edge meets the bottom of the window.
fn draw(width: usize, height: usize, scale: f32, ink: &Inks) -> Vec<u8> {
    let side = (DOT * scale).round().max(2.) as usize;
    let tiles = screens(side);
    let size = (width as f32 / scale / WIDTH).max(1.);
    let faint = &tiles[LEVELS / 10];
    let grid = channels(0x8a90a8);
    let mut pixels = vec![255; width * height * 4];
    let half = side as f32 / 2.;
    for top in (0..height).step_by(side) {
        let y = (top as f32 + half - height as f32) / scale + HEIGHT * size;
        for left in (0..width).step_by(side) {
            let x = (left as f32 + half - width as f32 / 2.) / scale;
            let (tone, color) = glow(x, y, size, ink);
            let tile = &tiles[(tone * LEVELS as f32).round() as usize];
            for row in 0..side.min(height - top) {
                let start = ((top + row) * width + left) * 4;
                for column in 0..side.min(width - left) {
                    let at = row * side + column;
                    let below = mix(ink.base, grid, faint[at] * ink.grid);
                    let value = mix(below, color, tile[at]);
                    let pixel = &mut pixels[start + column * 4..][..3];
                    for (out, value) in pixel.iter_mut().zip(value) {
                        *out = value.round() as u8;
                    }
                }
            }
        }
    }
    pixels
}

fn picture(width: f32, height: f32, scale: f32, c: Colors) -> Option<Arc<ImageData>> {
    let (w, h) = ((width * scale).round(), (height * scale).round());
    // Twice an 8K display. A bogus measurement must not allocate gigabytes.
    if !(1. ..=16_384.).contains(&w) || !(1. ..=16_384.).contains(&h) {
        return None;
    }
    let pixels = draw(w as usize, h as usize, scale, &inks(c));
    ImageData::new(w as u32, h as u32, pixels)
        .ok()
        .map(Arc::new)
}

/// Decoration only: no input, no name, and nothing at all in high contrast.
pub(super) fn sunrise(viewport: &Viewport, scale: zgx::reactive::Signal<f32>) -> View {
    let size = viewport.0.clone();
    let c = colors();
    let layer = div()
        .absolute()
        .left(0.)
        .top(0.)
        .w_full()
        .h_full()
        .overflow_hidden()
        .pointer_events(false)
        .accessible_hidden()
        .bg(rgb(c.canvas));
    if c.contrast() {
        return layer;
    }
    let measured = size.clone();
    layer.child(switch(
        move || {
            let (w, h) = measured.get();
            let steps = |value: f32| (value / STEP).ceil() as u32;
            (steps(w), steps(h), scale.get().to_bits())
        },
        move |(across, down, scale), _| {
            let scale = f32::from_bits(scale).clamp(0.5, 8.);
            let (w, h) = (across as f32 * STEP, down as f32 * STEP);
            let Some(data) = picture(w, h, scale, c) else {
                return div().hidden();
            };
            let size = size.clone();
            // Center the sun and keep it at the bottom while the window moves
            // between two picture sizes. Whole pixels keep the dots crisp.
            image("", data)
                .absolute()
                .left(0.)
                .top(0.)
                .size(w, h)
                .object_fit(ObjectFit::Fill)
                .reactive_style(move || {
                    let (width, height) = size.get();
                    let snap = |v: f32| (v * scale).round() / scale;
                    Styles::new().translate(snap((width - w) / 2.), snap(height - h))
                })
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precision::palette;
    use wcleaner_core::settings::{AccentColor, Theme};

    #[test]
    fn dots_cover_exactly_the_tone_they_stand_for() {
        for side in [4, 5, 8] {
            let tiles = screens(side);
            for (level, tile) in tiles.iter().enumerate() {
                let mean = tile.iter().sum::<f32>() / (side * side) as f32;
                assert!((mean - level as f32 / LEVELS as f32).abs() < 0.01);
            }
        }
    }

    #[test]
    fn the_horizon_is_bright_and_the_top_of_the_window_stays_quiet() {
        let ink = inks(palette(Theme::Dark, AccentColor::Orange));
        let (width, height) = (1536, 1024);
        let pixels = draw(width, height, 1., &ink);
        assert_eq!(pixels.len(), width * height * 4);
        assert!(pixels.chunks(4).all(|p| p[3] == 255));
        let red = |rows: std::ops::Range<usize>| {
            let count = rows.len() * 400;
            rows.flat_map(|y| (568..968).map(move |x| (y * width + x) * 4))
                .map(|at| u32::from(pixels[at]))
                .sum::<u32>()
                / count as u32
        };
        let horizon = height - HEIGHT as usize;
        assert!(red(horizon - 24..horizon) > 170);
        assert!(red(0..96) < 40, "titlebar text needs a quiet background");
    }

    #[test]
    fn unusable_measurements_draw_nothing() {
        let c = palette(Theme::Light, AccentColor::Teal);
        assert!(picture(0., 900., 1., c).is_none());
        assert!(picture(f32::NAN, 900., 1., c).is_none());
        assert!(picture(1e9, 900., 1., c).is_none());
        assert!(picture(256., 256., 1.25, c).is_some());
    }
}
