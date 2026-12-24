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
/// How far from the edge of the sun a dot can still be seen, in points. Beyond
/// it the glow rounds to nothing.
const OUTSIDE: f32 = GLOW * 4.8;
const INSIDE: f32 = 38. * 4.4;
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

/// The nearest channel value. `round` is a call into the C library here.
fn byte(value: f32) -> u8 {
    (value + 0.5) as u8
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

/// Everything a picture depends on. It is small enough to keep in place of the
/// picture, which can then be drawn again whenever its pixels are needed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Picture {
    /// Whole physical pixels.
    pub width: u32,
    pub height: u32,
    /// How far the bottom edge is under the bottom of the window, in points.
    pub below: f32,
    /// Physical pixels in a point.
    pub scale: f32,
    pub inks: Inks,
}

impl Picture {
    const BYTES: usize = 17 * 4;

    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let Inks {
            base,
            middle,
            outer,
            horizon,
            grid,
        } = self.inks;
        let words = [self.width, self.height]
            .into_iter()
            .chain([self.below, self.scale].map(f32::to_bits))
            .chain(
                [base, middle, outer, horizon]
                    .concat()
                    .into_iter()
                    .map(f32::to_bits),
            )
            .chain([grid.to_bits()]);
        let mut bytes = [0; Self::BYTES];
        for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *out = word.to_le_bytes();
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::BYTES] = bytes.try_into().ok()?;
        let word = |at: usize| u32::from_le_bytes(std::array::from_fn(|i| bytes[at * 4 + i]));
        let number = |at: usize| f32::from_bits(word(at));
        let ink = |at: usize| std::array::from_fn(|i| number(at + i));
        Some(Self {
            width: word(0),
            height: word(1),
            below: number(2),
            scale: number(3),
            inks: Inks {
                base: ink(4),
                middle: ink(7),
                outer: ink(10),
                horizon: ink(13),
                grid: number(16),
            },
        })
    }

    /// Opaque RGBA pixels.
    pub fn draw(&self) -> Vec<u8> {
        let (width, height) = (self.width as usize, self.height as usize);
        draw(width, height, self.below, self.scale, &self.inks)
    }
}

/// `width` and `height` are whole physical pixels of an opaque picture whose
/// bottom edge is `below` points under the bottom of the window.
pub fn draw(width: usize, height: usize, below: f32, scale: f32, ink: &Inks) -> Vec<u8> {
    let side = (DOT * scale).round().max(2.) as usize;
    let tiles = screens(side);
    let size = size_for(width as f32 / scale);
    let grid = channels(0x8a90a8);
    // The faint grid is the same in every cell, so it is drawn once and copied.
    // Most of the picture is nothing else.
    let faint: Vec<[f32; 3]> = tiles[LEVELS / 10]
        .iter()
        .map(|coverage| mix(ink.base, grid, coverage * ink.grid))
        .collect();
    let line = width * 4;
    let mut pixels = Vec::with_capacity(line * height);
    for at in 0..(side * width).min(width * height) {
        let color = faint[at / width * side + at % width % side];
        pixels.extend(color.map(byte));
        pixels.push(255);
    }
    while pixels.len() < line * height {
        // The first copy is one whole row of cells, so every one lines up.
        let more = pixels.len().min(line * height - pixels.len());
        pixels.extend_from_within(..more);
    }
    let half = side as f32 / 2.;
    let radius = RADIUS * size;
    let (inner, outer) = (radius - INSIDE * size, radius + OUTSIDE * size);
    let lit = inner * inner..=outer * outer;
    for top in (0..height).step_by(side) {
        let y = (top as f32 + half - height as f32) / scale + HEIGHT * size + below;
        for left in (0..width).step_by(side) {
            let x = (left as f32 + half - width as f32 / 2.) / scale;
            if !lit.contains(&(x * x + (y - radius) * (y - radius))) {
                continue;
            }
            let (tone, color) = glow(x, y, size, ink);
            let level = (tone * LEVELS as f32).round() as usize;
            if level == 0 {
                continue;
            }
            let columns = side.min(width - left);
            for row in 0..side.min(height - top) {
                let start = ((top + row) * width + left) * 4;
                let cells = row * side..row * side + columns;
                for ((pixel, coverage), below) in pixels[start..start + columns * 4]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&tiles[level][cells.clone()])
                    .zip(&faint[cells])
                {
                    if *coverage > 0. {
                        let value = mix(*below, color, *coverage);
                        pixel[..3].copy_from_slice(&value.map(byte));
                    }
                }
            }
        }
    }
    pixels
}

/// The side of one pixel of [`frost`], in points.
pub const GRAIN: f32 = 8.;

/// What frosted glass shows of the same picture: the picture blurred by
/// `sigma` points. A blur turns the dots into their tone, so it can be drawn
/// small and without them, once, instead of blurring the window on every frame.
/// `width` and `height` are in points. Returns the pixels and their size.
pub fn frost(width: f32, height: f32, below: f32, sigma: f32, ink: &Inks) -> (Vec<u8>, u32, u32) {
    let columns = (width / GRAIN).ceil().max(1.) as usize;
    let rows = (height / GRAIN).ceil().max(1.) as usize;
    let size = size_for(width);
    let grid = channels(0x8a90a8);
    let coverage = (LEVELS / 10) as f32 / LEVELS as f32;
    let ground = mix(ink.base, grid, coverage * ink.grid);
    let mut tones = Vec::with_capacity(columns * rows);
    for row in 0..rows {
        let y = (row as f32 + 0.5) * GRAIN - height + HEIGHT * size + below;
        for column in 0..columns {
            let x = (column as f32 + 0.5) * GRAIN - width / 2.;
            let (tone, color) = glow(x, y, size, ink);
            tones.push(mix(ground, color, tone));
        }
    }
    let sigma = (sigma / GRAIN).max(0.1);
    let reach = (sigma * 3.).ceil() as isize;
    let weights: Vec<f32> = (-reach..=reach)
        .map(|at| (-((at * at) as f32) / (2. * sigma * sigma)).exp())
        .collect();
    let total: f32 = weights.iter().sum();
    // Across, then down: `next` is the distance between neighbors.
    for (next, length) in [(1, columns), (columns, rows)] {
        let source = tones.clone();
        for (at, out) in tones.iter_mut().enumerate() {
            let place = (at / next % length) as isize;
            let first = at - place as usize * next;
            let mut sum = [0.; 3];
            for (weight, step) in weights.iter().zip(-reach..) {
                let near = (place + step).clamp(0, length as isize - 1) as usize;
                let color = source[first + near * next];
                for (sum, value) in sum.iter_mut().zip(color) {
                    *sum += value * weight;
                }
            }
            *out = sum.map(|sum| sum / total);
        }
    }
    let pixels = tones
        .iter()
        .flat_map(|color| {
            let [r, g, b] = color.map(byte);
            [r, g, b, 255]
        })
        .collect();
    (pixels, columns as u32, rows as u32)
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

    const INK: Inks = Inks {
        base: [16., 17., 21.],
        middle: [242., 102., 44.],
        outer: [184., 57., 12.],
        horizon: [255., 162., 110.],
        grid: 0.16,
    };

    /// The rule for every pixel on its own, without anything left out.
    fn pixel(x: usize, y: usize, picture: &Picture, tiles: &[Vec<f32>]) -> [u8; 4] {
        let (scale, ink) = (picture.scale, &picture.inks);
        let side = (DOT * scale).round().max(2.) as usize;
        let size = size_for(picture.width as f32 / scale);
        let middle = |at: usize| (at / side * side) as f32 + side as f32 / 2.;
        let (tone, color) = glow(
            (middle(x) - picture.width as f32 / 2.) / scale,
            (middle(y) - picture.height as f32) / scale + HEIGHT * size + picture.below,
            size,
            ink,
        );
        let at = y % side * side + x % side;
        let faint = tiles[LEVELS / 10][at] * ink.grid;
        let ground = mix(ink.base, channels(0x8a90a8), faint);
        let level = (tone * LEVELS as f32).round() as usize;
        let [r, g, b] = mix(ground, color, tiles[level][at]).map(|value| value.round() as u8);
        [r, g, b, 255]
    }

    #[test]
    fn leaving_out_what_cannot_be_seen_changes_no_pixel() {
        for (width, height, below, scale) in [
            (1536, 1536, 512., 1.),
            (961, 1283, 256., 1.25),
            (3840, 1001, 0., 1.),
        ] {
            let picture = Picture {
                width,
                height,
                below,
                scale,
                inks: INK,
            };
            let pixels = picture.draw();
            assert_eq!(pixels.len(), (width * height * 4) as usize);
            let tiles = screens((DOT * scale).round() as usize);
            for at in (0..(width * height) as usize).step_by(7) {
                let (x, y) = (at % width as usize, at / width as usize);
                assert_eq!(
                    pixels[at * 4..][..4],
                    pixel(x, y, &picture, &tiles),
                    "{x},{y}"
                );
            }
        }
    }

    #[test]
    fn a_picture_survives_being_kept_as_bytes() {
        let picture = Picture {
            width: 2304,
            height: 1920,
            below: 256.,
            scale: 1.5,
            inks: INK,
        };
        let bytes = picture.to_bytes();
        assert_eq!(Picture::from_bytes(&bytes), Some(picture));
        assert_eq!(Picture::from_bytes(&bytes[1..]), None);
    }

    #[test]
    fn frost_is_the_blurred_picture() {
        let (width, height, below) = (1536., 1280., 256.);
        let sharp = draw(width as usize, height as usize, below, 1., &INK);
        let (soft, columns, rows) = frost(width, height, below, 28., &INK);
        assert_eq!(soft.len(), (columns * rows * 4) as usize);
        // A plain blur of the real picture, at points all over it.
        for (x, y) in [
            (768, 780),
            (300, 700),
            (1200, 1000),
            (768, 200),
            (768, 1000),
        ] {
            let (mut sum, mut total) = ([0.; 3], 0.);
            for dy in -84_i32..=84 {
                for dx in -84_i32..=84 {
                    let weight = (-((dx * dx + dy * dy) as f32) / (2. * 28. * 28.)).exp();
                    let at = ((y + dy) as usize * width as usize + (x + dx) as usize) * 4;
                    total += weight;
                    for (sum, value) in sum.iter_mut().zip(&sharp[at..at + 3]) {
                        *sum += f32::from(*value) * weight;
                    }
                }
            }
            let at = (y as f32 / GRAIN) as usize * columns as usize + (x as f32 / GRAIN) as usize;
            for (sum, value) in sum.iter().zip(&soft[at * 4..][..3]) {
                assert!((sum / total - f32::from(*value)).abs() < 5., "{x},{y}");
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
