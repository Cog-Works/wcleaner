//! The scan light, sampled once into a native straight-alpha texture. Only the
//! angle changes at frame rate, not these pixels.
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
