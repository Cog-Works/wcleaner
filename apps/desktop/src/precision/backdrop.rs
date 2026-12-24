//! The Sunrise halftone behind the window, in the colors of the theme.
use super::{Colors, Viewport, colors};
use std::sync::Arc;
use wcleaner_sunrise::{HEIGHT, Inks, channels, draw, mix, size_for};
use zgx::{compose::prelude::*, image::ImageData, reactive::Signal};

/// Resizing reuses a picture until the window outgrows it by this much.
const STEP: f32 = 256.;
/// Where the top of the sun is on Home, in points from the top of the window:
/// behind the lower half of the search panel, which is made of glass.
const RISEN: f32 = 372.;
/// No window is so tall that the sun has to climb further.
const CLIMB: f32 = 1024.;

/// How far the sun climbs when Home opens.
fn climb(width: f32, height: f32) -> f32 {
    // Home starts lower in a wider window, see `launcher::home`.
    let top = RISEN * crate::scaled_font(1.) + 0.045 * width;
    (height - HEIGHT * size_for(width) - top).clamp(0., CLIMB)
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

fn picture(width: f32, height: f32, below: f32, scale: f32, c: Colors) -> Option<Arc<ImageData>> {
    let height = height + below;
    let (w, h) = ((width * scale).round(), (height * scale).round());
    // Twice an 8K display. A bogus measurement must not allocate gigabytes.
    if !(1. ..=16_384.).contains(&w) || !(1. ..=16_384.).contains(&h) {
        return None;
    }
    let pixels = draw(w as usize, h as usize, below, scale, &inks(c));
    ImageData::new(w as u32, h as u32, pixels)
        .ok()
        .map(Arc::new)
}

/// Decoration only: no input, no name, and nothing at all in high contrast.
/// `risen` is 1 on Home and 0 behind a tool.
pub(super) fn sunrise(viewport: &Viewport, scale: Signal<f32>, risen: Signal<f32>) -> View {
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
            // Enough of the sun's face to climb without baring the window.
            let below = (climb(w, h) / STEP).ceil() * STEP;
            let Some(data) = picture(w, h, below, scale, c) else {
                return div().hidden();
            };
            let (size, risen) = (size.clone(), risen.clone());
            // Center the sun and keep it at the bottom while the window moves
            // between two picture sizes. Whole pixels keep the dots crisp.
            image("", data)
                .absolute()
                .left(0.)
                .top(0.)
                .size(w, h + below)
                .object_fit(ObjectFit::Fill)
                .reactive_style(move || {
                    let (width, height) = size.get();
                    let snap = |v: f32| (v * scale).round() / scale;
                    let up = (climb(width, height) * risen.get()).min(below);
                    Styles::new().translate(snap((width - w) / 2.), snap(height - h - up))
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
    fn the_horizon_is_bright_and_the_top_of_the_window_stays_quiet() {
        let ink = inks(palette(Theme::Dark, AccentColor::Orange));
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

    #[test]
    fn the_sun_climbs_behind_home_where_there_is_room() {
        let horizon = |w, h| h - HEIGHT * size_for(w) - climb(w, h);
        for (w, h) in [(1440., 900.), (1920., 1080.), (2560., 1440.)] {
            assert!(climb(w, h) > 100., "{w}x{h}");
            assert!((400.0..500.).contains(&horizon(w, h)), "{w}x{h}");
        }
        assert_eq!(climb(760., 560.), 0., "it never goes down for Home");
        assert_eq!(climb(1440., f32::MAX), CLIMB);
    }

    #[test]
    fn unusable_measurements_draw_nothing() {
        let c = palette(Theme::Light, AccentColor::Teal);
        assert!(picture(0., 900., 0., 1., c).is_none());
        assert!(picture(f32::NAN, 900., 0., 1., c).is_none());
        assert!(picture(1e9, 900., 0., 1., c).is_none());
        assert!(picture(256., 256., 0., 1.25, c).is_some());
    }
}
