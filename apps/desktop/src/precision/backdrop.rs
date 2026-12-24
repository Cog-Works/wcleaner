//! The Sunrise halftone behind the window, in the colors of the theme.
use super::{Colors, Viewport, colors};
use std::{cell::RefCell, sync::Arc};
use wcleaner_sunrise::{HEIGHT, Inks, Picture, channels, mix, size_for};
use zgx::{
    compose::prelude::*,
    image::{Decoding, ImageData},
    reactive::Signal,
    scene::Rect,
    theme::Themes,
};

/// Resizing reuses a picture until the window outgrows it by this much.
const STEP: f32 = 256.;
/// Where the top of the sun is on Home, in points from the top of the window:
/// behind the lower half of the search panel, which is made of glass.
const RISEN: f32 = 372.;
/// No window is so tall that the sun has to climb further.
const CLIMB: f32 = 1024.;
/// The blur of the frosted glass, in points.
const FROST: f32 = 28.;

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

/// The part of the sky that is drawn for a window, in points. Whole steps, so
/// that resizing doesn't draw a new one all the time.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Extent {
    width: f32,
    height: f32,
    /// Enough of the sun's face to climb without baring the window.
    below: f32,
}

impl Extent {
    fn covering((width, height): (f32, f32)) -> Self {
        let steps = |value: f32| (value / STEP).ceil() * STEP;
        let (width, height) = (steps(width), steps(height));
        Self {
            width,
            height,
            below: steps(climb(width, height)),
        }
    }

    /// Where it goes in the window: the sun stays in the middle and at the
    /// bottom while the window moves between two sizes.
    fn place(self, (width, height): (f32, f32), scale: f32, risen: f32) -> (f32, f32) {
        // Whole pixels keep the dots crisp.
        let snap = |v: f32| (v * scale).round() / scale;
        let up = (climb(width, height) * risen).min(self.below);
        (
            snap((width - self.width) / 2.),
            snap(height - self.height - up),
        )
    }
}

/// The window lets go of the pixels once the graphics card has them, and asks
/// for them again if it has to.
fn picture(extent: Extent, scale: f32, c: Colors) -> Option<Arc<ImageData>> {
    let (w, h) = (
        (extent.width * scale).round(),
        ((extent.height + extent.below) * scale).round(),
    );
    // Twice an 8K display. A bogus measurement must not allocate gigabytes.
    if !(1. ..=16_384.).contains(&w) || !(1. ..=16_384.).contains(&h) {
        return None;
    }
    let picture = Picture {
        width: w as u32,
        height: h as u32,
        below: extent.below,
        scale,
        inks: inks(c),
    };
    let kept = ImageData::kept(
        picture.width,
        picture.height,
        Arc::from(picture.to_bytes()),
        |bytes| {
            Picture::from_bytes(bytes)
                .map(|picture| picture.draw().into())
                .ok_or_else(|| "not a sunrise".into())
        },
    )
    .ok()?;
    // Never a frame without the sun.
    kept.set_decoding(Decoding::Sync);
    Some(Arc::new(kept))
}

fn blurred(extent: Extent, c: Colors) -> Option<Arc<ImageData>> {
    let height = extent.height + extent.below;
    if !(1. ..=16_384.).contains(&extent.width) || !(1. ..=16_384.).contains(&height) {
        return None;
    }
    let (pixels, width, height) =
        wcleaner_sunrise::frost(extent.width, height, extent.below, FROST, &inks(c));
    ImageData::new(width, height, pixels).ok().map(Arc::new)
}

/// What is behind everything in the window, for the glass in front of it.
pub(super) struct Sky {
    window: Signal<(f32, f32)>,
    scale: Signal<f32>,
    /// 1 on Home and 0 behind a tool.
    risen: Signal<f32>,
    /// Every pane shows a part of the same picture.
    frost: RefCell<Option<(Extent, Colors, Arc<ImageData>)>>,
}

impl Sky {
    pub(super) fn new(viewport: &Viewport, scale: Signal<f32>, risen: Signal<f32>) -> Self {
        Self {
            window: viewport.0.clone(),
            scale,
            risen,
            frost: RefCell::default(),
        }
    }

    fn frost(&self, extent: Extent, c: Colors) -> Option<Arc<ImageData>> {
        let mut last = self.frost.borrow_mut();
        if let Some((drawn, colors, data)) = &*last
            && (*drawn, *colors) == (extent, c)
        {
            return Some(data.clone());
        }
        let data = blurred(extent, c)?;
        *last = Some((extent, c, data.clone()));
        Some(data)
    }
}

/// Decoration only: no input, no name, and nothing at all in high contrast.
pub(super) fn sunrise(sky: &Sky) -> View {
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
    let (window, scale, risen) = (sky.window.clone(), sky.scale.clone(), sky.risen.clone());
    let measured = window.clone();
    layer.child(switch(
        move || (Extent::covering(measured.get()), scale.get()),
        move |(extent, scale), _| {
            let scale = scale.clamp(0.5, 8.);
            let Some(data) = picture(extent, scale, c) else {
                return div().hidden();
            };
            let (window, risen) = (window.clone(), risen.clone());
            image("", data)
                .absolute()
                .left(0.)
                .top(0.)
                .size(extent.width, extent.height + extent.below)
                .object_fit(ObjectFit::Fill)
                .reactive_style(move || {
                    let (x, y) = extent.place(window.get(), scale, risen.get());
                    Styles::new().translate(x, y)
                })
        },
    ))
}

/// Frosted glass behind a panel's content: the blurred sky under a tint. The
/// sky is all there ever is behind a panel, and it is known in advance, so
/// nothing in the window has to be blurred again when a panel's content changes.
pub(super) fn glass(radius: f32, c: Colors) -> View {
    let pane = div()
        .absolute()
        .top(0.)
        .left(0.)
        .w_full()
        .h_full()
        .rounded(radius)
        .overflow_hidden()
        .pointer_events(false)
        .accessible_hidden();
    component(move |cx| {
        let Some(sky) = cx.try_service::<Sky>() else {
            return pane.bg(c.plate(true));
        };
        let place = cx.state(Rect::default());
        let runtime = cx.runtime();
        let system = Themes::of(&runtime);
        let moved = place.clone();
        let window = sky.window.clone();
        pane.bg(rgb(c.panel))
            .on_mount(move |node| {
                if let Some(bounds) = node.observe_bounds() {
                    node.retain(runtime.effect(move || {
                        moved.set(bounds.get());
                    }));
                }
            })
            .child(switch(
                move || {
                    let clear = !system.system_preferences().reduced_transparency;
                    clear.then(|| Extent::covering(window.get()))
                },
                move |extent, _| {
                    let Some((extent, data)) =
                        extent.and_then(|extent| Some((extent, sky.frost(extent, c)?)))
                    else {
                        return div().hidden();
                    };
                    let (sky, place) = (sky.clone(), place.clone());
                    div()
                        .absolute()
                        .top(0.)
                        .left(0.)
                        .w_full()
                        .h_full()
                        .child(
                            image("", data)
                                .absolute()
                                .left(0.)
                                .top(0.)
                                .size(extent.width, extent.height + extent.below)
                                .object_fit(ObjectFit::Fill)
                                .reactive_style(move || {
                                    let scale = sky.scale.get().clamp(0.5, 8.);
                                    let (x, y) =
                                        extent.place(sky.window.get(), scale, sky.risen.get());
                                    let pane = place.get();
                                    Styles::new().translate(x - pane.x, y - pane.y)
                                }),
                        )
                        .child(
                            div()
                                .absolute()
                                .top(0.)
                                .left(0.)
                                .w_full()
                                .h_full()
                                .bg(c.plate(true)),
                        )
                },
            ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precision::palette;
    use wcleaner_core::settings::{AccentColor, Theme};

    #[test]
    fn the_horizon_is_bright_and_the_top_of_the_window_stays_quiet() {
        let (width, height) = (1536, 1024);
        let extent = Extent {
            width: width as f32,
            height: height as f32,
            below: 0.,
        };
        let dark = palette(Theme::Dark, AccentColor::Orange);
        let sky = picture(extent, 1., dark).unwrap();
        assert!(sky.bytes() < 100, "it must not hold on to its pixels");
        let pixels = sky.pixels_now();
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
        let extent = |width, height| Extent {
            width,
            height,
            below: 0.,
        };
        for bad in [
            extent(0., 900.),
            extent(f32::NAN, 900.),
            extent(1e9, 900.),
            Extent::covering((0., 0.)),
        ] {
            assert!(picture(bad, 1., c).is_none());
            assert!(blurred(bad, c).is_none());
        }
        assert!(picture(extent(256., 256.), 1.25, c).is_some());
        assert!(blurred(extent(256., 256.), c).is_some());
    }

    #[test]
    fn the_sky_always_covers_the_window() {
        for window in [(640., 480.), (1441., 901.), (2560., 1440.), (5120., 1440.)] {
            let extent = Extent::covering(window);
            for scale in [1., 1.25, 1.5, 2.] {
                for risen in [0., 0.4, 1.] {
                    let (x, y) = extent.place(window, scale, risen);
                    assert!(x <= 0.5 && y <= 0.5, "{window:?}");
                    assert!(x + extent.width >= window.0 - 0.5);
                    assert!(y + extent.height + extent.below >= window.1 - 0.5);
                }
            }
        }
    }
}
