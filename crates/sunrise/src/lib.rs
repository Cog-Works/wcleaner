//! The Sunrise halftone that WCleaner and its setup are drawn on: a straight
//! grid of dots whose size follows the glow around one large circle. It is
//! drawn from a few numbers instead of shipping a picture, with the same rules
//! as the website artwork in `design/sunrise.py`.

/// Distance between dots, in points.
const DOT: f32 = 4.;
const RADIUS: f32 = 896.;
const GLOW: f32 = 150.;
/// How much of the sun shows above the bottom edge of the window.
pub const HEIGHT: f32 = 256.;
/// The design is drawn for this width; wider windows get a larger sun.
const WIDTH: f32 = 2560.;
const LEVELS: usize = 64;
/// The size of the sun in a window of this width.
pub fn size_for(width: f32) -> f32 {
    (width / WIDTH).max(1.)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Inks {
    pub base: [f32; 3],
    pub middle: [f32; 3],
    pub outer: [f32; 3],
    pub horizon: [f32; 3],
    pub grid: f32,
}

pub fn channels(value: u32) -> [f32; 3] {
    [16, 8, 0].map(|shift| ((value >> shift) & 0xff) as f32)
}

pub fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    std::array::from_fn(|i| a[i] + (b[i] - a[i]) * t)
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
/// bottom edge is `below` points under the bottom of the window.
pub fn draw(width: usize, height: usize, below: f32, scale: f32, ink: &Inks) -> Vec<u8> {
    let side = (DOT * scale).round().max(2.) as usize;
    let tiles = screens(side);
    let size = size_for(width as f32 / scale);
    let faint = &tiles[LEVELS / 10];
    let grid = channels(0x8a90a8);
    let mut pixels = vec![255; width * height * 4];
    let half = side as f32 / 2.;
    for top in (0..height).step_by(side) {
        let y = (top as f32 + half - height as f32) / scale + HEIGHT * size + below;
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let ink = Inks {
            base: channels(0x101115),
            middle: channels(0xf2662c),
            outer: channels(0xb8390c),
            horizon: channels(0xffa26e),
            grid: 0.16,
        };
        let (width, height) = (1536, 1024);
        let pixels = draw(width, height, 0., 1., &ink);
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
}
