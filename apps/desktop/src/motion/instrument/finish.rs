//! The Pen reader and brushed spindle, sampled once into native straight-alpha
//! textures. Only the angle changes at frame rate, not these pixels.
use std::sync::{Arc, OnceLock};
use zgx::image::ImageData;

pub(super) fn smooth(x: f32) -> f32 {
    let x = x.clamp(0., 1.);
    x * x * (3. - 2. * x)
}

fn texture(side: u32, pixel: impl Fn(f32, f32) -> [u8; 4]) -> Arc<ImageData> {
    let mut pixels = Vec::with_capacity((side * side * 4) as usize);
    for y in 0..side {
        for x in 0..side {
            pixels.extend_from_slice(&pixel(x as f32 + 0.5, y as f32 + 0.5));
        }
    }
    Arc::new(ImageData::new(side, side, pixels).expect("bounded instrument texture"))
}

pub(super) fn reader() -> Arc<ImageData> {
    static LIGHT: OnceLock<Arc<ImageData>> = OnceLock::new();
    LIGHT
        .get_or_init(|| {
            texture(448, |x, y| {
                let (x, y) = (x / 448. - 0.5, y / 448. - 0.5);
                let radius = x.hypot(y);
                if !(0.28..0.45).contains(&radius) {
                    return [0; 4];
                }
                let ring = smooth((radius - 0.28) / 0.02) * (1. - smooth((radius - 0.435) / 0.015));
                let ca = ((x * 0.95f32.cos() - y * 0.95f32.sin()) / radius).clamp(0., 1.);
                let alpha = ring * (0.27 * ca.powi(38) + 0.13 * ca.powi(400));
                [255, 237, 219, (255. * alpha).round() as u8]
            })
        })
        .clone()
}

fn grain(x: f32, y: f32) -> f32 {
    fn hash(x: f32, y: f32) -> f32 {
        let h = (x * 127.1 + y * 311.7).sin() * 43_758.547;
        h - h.floor()
    }
    let (ix, iy) = (x.floor(), y.floor());
    let t = smooth(x - ix);
    let sample = |row| hash(ix, row) * (1. - t) + hash(ix + 1., row) * t;
    let v = smooth(y - iy);
    sample(iy) * (1. - v) + sample(iy + 1.) * v
}

pub(super) fn spindle() -> Arc<ImageData> {
    static HUB: OnceLock<Arc<ImageData>> = OnceLock::new();
    HUB.get_or_init(|| {
        texture(246, |x, y| {
            let r = (x - 123.).hypot(y - 123.);
            let alpha = (255. * (123.5 - r).clamp(0., 1.)).round() as u8;
            if alpha == 0 {
                return [0; 4];
            }
            if r > 122. {
                return [57, 59, 68, alpha];
            }
            let across = 1. - y / 246.;
            let streak = grain(x / 140., y * 1.3) * 0.6 + grain(x / 38., y * 3.1) * 0.4;
            let band = (-((across - 0.78) * 3.2).powi(2)).exp();
            let far = (-((across - 1.33) * 4.).powi(2)).exp() * 0.35;
            let lift = 255.
                * ((streak - 0.5) * 0.14 * 0.11
                    + (band + far) * 0.28 * 0.085 * (0.75 + 0.5 * streak));
            let channel = |base: f32| (base * (0.82 + 0.1 * across) + lift).round() as u8;
            [channel(29.), channel(30.), channel(37.), alpha]
        })
    })
    .clone()
}
