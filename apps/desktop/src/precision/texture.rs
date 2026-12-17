//! Retained, bounded RGBA textures. No webview, idle rendering loop or shader
//! compiler is needed. One immutable image is shared across matching surfaces.
use std::{cell::RefCell, sync::Arc};

use super::{APPEARANCE, LIGHT, colors};
use zgx::{compose::prelude::*, image::ImageData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PatternMode {
    Bayer8,
    Bayer4,
    Stipple,
    Off,
}

impl PatternMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bayer8 => "Bayer 8×8",
            Self::Bayer4 => "Bayer 4×4",
            Self::Stipple => "Stipple",
            Self::Off => "Off",
        }
    }

    pub(super) fn next(self) -> Self {
        match self {
            Self::Bayer8 => Self::Bayer4,
            Self::Bayer4 => Self::Stipple,
            Self::Stipple => Self::Off,
            Self::Off => Self::Bayer8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pattern {
    pub mode: PatternMode,
    pub intensity: u8,
}

impl Pattern {
    pub const INITIAL: Self = Self {
        mode: PatternMode::Bayer8,
        intensity: 72,
    };
}

impl Default for Pattern {
    fn default() -> Self {
        Self::INITIAL
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Canvas,
    Hero,
    Rail,
    Wash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    field: Field,
    pattern: Pattern,
    light: bool,
    ink: u32,
}

// Limit retained CPU copies to one ambient field and a handful of small
// accent surfaces. Scrolling a 100,000-row list never grows the cache.
type TextureCache = Vec<(Key, Arc<ImageData>)>;
thread_local! {
    static CACHE: RefCell<TextureCache> = const { RefCell::new(Vec::new()) };
}

#[rustfmt::skip]
const BAYER8: [u8; 64] = [
     0,48,12,60, 3,51,15,63,
    32,16,44,28,35,19,47,31,
     8,56, 4,52,11,59, 7,55,
    40,24,36,20,43,27,39,23,
     2,50,14,62, 1,49,13,61,
    34,18,46,30,33,17,45,29,
    10,58, 6,54, 9,57, 5,53,
    42,26,38,22,41,25,37,21,
];
const BAYER4: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

pub(crate) fn threshold(mode: PatternMode, x: usize, y: usize) -> f32 {
    match mode {
        PatternMode::Bayer8 => f32::from(BAYER8[(y % 8) * 8 + x % 8]) / 64.,
        PatternMode::Bayer4 => f32::from(BAYER4[(y % 4) * 4 + x % 4]) / 16.,
        PatternMode::Stipple => {
            let mut n = (x as u32).wrapping_mul(0x7feb_352d) ^ (y as u32).wrapping_mul(0x846c_a68b);
            n = (n ^ (n >> 16)).wrapping_mul(0x045d_9f3b);
            (n & 0xffff) as f32 / 65536.
        }
        PatternMode::Off => 1.,
    }
}

fn texture(key: Key) -> Arc<ImageData> {
    let (width, height, step) = match key.field {
        Field::Canvas => (1200, 852, 4),
        Field::Hero => (320, 256, 2),
        Field::Rail => (216, 32, 2),
        Field::Wash => (560, 96, 2),
    };
    let mut pixels = vec![0u8; width * height * 4];
    let strength = f32::from(key.pattern.intensity.min(100)) / 100.;
    for y in (0..height).step_by(step) {
        for x in (0..width).step_by(step) {
            let (u, v) = (x as f32 / width as f32, y as f32 / height as f32);
            let (field, ink, alpha) = match key.field {
                Field::Canvas => {
                    let blue = (1. - (u - 0.82).hypot(v - 0.12) * 1.45).max(0.);
                    let green = (1. - (u - 0.15).hypot(v - 0.85) * 1.70).max(0.);
                    let tint = if green > blue { 0x10b981 } else { key.ink };
                    (0.55 * blue + 0.35 * green, tint, 26.)
                }
                Field::Hero => {
                    let d = ((u - 0.85).powi(2) * 1.4 + (v - 0.15).powi(2) * 2.2).sqrt();
                    ((1. - d).max(0.) * 0.78, key.ink, 46.)
                }
                Field::Wash => (
                    (1. - u * 1.15).max(0.) * (0.45 + 0.35 * (1. - v)),
                    key.ink,
                    42.,
                ),
                Field::Rail => (0.39, key.ink, 92.),
            };
            if field * strength <= threshold(key.pattern.mode, x / step, y / step) {
                continue;
            }
            let rgba = [
                (ink >> 16) as u8,
                (ink >> 8) as u8,
                ink as u8,
                (alpha * strength * if key.light { 0.65 } else { 1. }) as u8,
            ];
            for dy in 0..step {
                for dx in 0..step {
                    let i = 4 * ((y + dy) * width + x + dx);
                    pixels[i..i + 4].copy_from_slice(&rgba);
                }
            }
        }
    }
    Arc::new(
        ImageData::new(width as u32, height as u32, pixels).expect("bounded texture dimensions"),
    )
}

fn layer(field: Field, ink: u32) -> View {
    let (c, pattern) = APPEARANCE.get();
    if c.contrast() || pattern.mode == PatternMode::Off || pattern.intensity == 0 {
        return div().hidden().accessible_hidden();
    }
    let key = Key {
        field,
        ink,
        pattern,
        light: c == LIGHT,
    };
    let data = CACHE.with_borrow_mut(|cache| {
        if let Some((_, image)) = cache.iter().find(|(k, _)| *k == key) {
            return image.clone();
        }
        cache.retain(|(k, _)| k.pattern == pattern && k.light == key.light);
        if cache.len() >= 8 {
            cache.remove(0);
        }
        let data = texture(key);
        cache.push((key, data.clone()));
        data
    });
    image("", data)
        .absolute()
        .left(0.)
        .top(0.)
        .w_full()
        .h_full()
        .object_fit(ObjectFit::Fill)
        .pointer_events(false)
        .accessible_hidden()
}

pub(crate) fn dither(color: u32) -> View {
    layer(Field::Wash, color)
}
pub(super) fn ambient() -> View {
    layer(Field::Canvas, colors().accent)
}
pub(super) fn rail() -> View {
    layer(Field::Rail, colors().accent)
}
pub(crate) fn hero(color: u32) -> View {
    layer(Field::Hero, color)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns_cycle_and_bayer_matrices_cover_their_full_range() {
        use PatternMode::*;
        assert_eq!(Bayer8.next().next().next().next(), Bayer8);
        for (mode, n) in [(Bayer4, 4), (Bayer8, 8)] {
            let mut bins = std::collections::BTreeSet::new();
            for y in 0..n {
                for x in 0..n {
                    bins.insert((threshold(mode, x, y) * (n * n) as f32) as usize);
                    assert_eq!(threshold(mode, x, y), threshold(mode, x + n, y + n));
                }
            }
            assert_eq!(bins.len(), n * n);
        }
        assert_eq!(threshold(Off, 10, 22), 1.);
    }
}
