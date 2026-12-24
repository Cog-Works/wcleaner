//! A native, retained chart. The optional callback only requests the same row
//! selection as the list; this module has no cleanup/approval dependencies.
mod dust;
mod face;
mod finish;
pub(crate) use face::kind_color;

use super::{Driver, DustTicket, Motion, dust_phase};
use crate::{
    precision::{PatternMode, colors, icon, pattern, space},
    scaled_font,
};
use std::{f32::consts::TAU, rc::Rc};
use zgx::{
    compose::prelude::*,
    input::{EventPhase, InputEvent, PointerButton},
    reactive::Signal,
    scene::Rect,
};

#[derive(Clone, Debug)]
struct Sector {
    index: usize,
    bytes: u64,
    start: f32,
    end: f32,
}

/// Files of one kind sit next to each other, in inventory order.
fn sectors(sizes: &[u64], kinds: &[usize]) -> Vec<Sector> {
    let sum = sizes.iter().map(|&b| u128::from(b)).sum::<u128>();
    let mut total = 0u128;
    let angle = |n: u128| ((n as f64 / sum as f64) * std::f64::consts::TAU) as f32;
    let mut files = sizes
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, b)| b != 0)
        .collect::<Vec<_>>();
    files.sort_by_key(|&(index, _)| kinds.get(index).copied().unwrap_or(0));
    files
        .into_iter()
        .map(|(index, bytes)| {
            let start = angle(total);
            total += u128::from(bytes);
            Sector {
                index,
                bytes,
                start,
                end: angle(total),
            }
        })
        .collect()
}

fn selected_bytes(sectors: &[Sector], mask: &[bool]) -> u128 {
    sectors
        .iter()
        .filter(|s| mask.get(s.index) == Some(&true))
        .map(|s| u128::from(s.bytes))
        .sum()
}

fn amount(bytes: u128) -> (String, &'static str) {
    let mut value = bytes as f64;
    let mut unit = "B";
    for current in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB"] {
        if value < 1024. {
            break;
        }
        unit = current;
        value /= 1024.;
    }
    if unit == "B" {
        (format!("{value:.0}"), unit)
    } else {
        (format!("{value:.1}"), unit)
    }
}

// Hit-test in the unanimated reference coordinate system. Very small
// slices remain selectable via their keyboard-accessible rows only.
fn hit(sectors: &[Sector], rect: Rect, x: f32, y: f32) -> Option<usize> {
    if rect.width <= 0. || rect.height <= 0. {
        return None;
    }
    let x = (x - rect.x) * 448. / rect.width - 224.;
    let y = (y - rect.y) * 448. / rect.height - 224.;
    let ring = face::radius(448.);
    if !(ring * face::INNER..=ring).contains(&x.hypot(y)) {
        return None;
    }
    let angle = x.atan2(-y).rem_euclid(TAU);
    let index = sectors.partition_point(|sector| sector.end <= angle);
    let sector = sectors.get(index)?;
    ((sector.end - sector.start) * ring * 0.8 * rect.width / 448. >= space::RELATED)
        .then_some(index)
}

fn listen(
    area: View,
    sectors: Rc<Vec<Sector>>,
    hover: Signal<Option<usize>>,
    toggle: Rc<dyn Fn(usize)>,
) -> View {
    let cursor = hover.clone();
    area.reactive_style(move || {
        Styles::new().cursor(if cursor.get().is_some() {
            Cursor::Pointer
        } else {
            Cursor::Default
        })
    })
    .on_mount(move |node| {
        let view = node.clone();
        let mut pressed = None;
        node.on_event(move |event| {
            if event.phase != EventPhase::Target {
                return;
            }
            let at = |x, y| {
                view.window_bounds()
                    .and_then(|rect| hit(&sectors, rect, x, y))
            };
            match event.event {
                InputEvent::PointerMove { x, y } => {
                    hover.set(at(x, y));
                }
                InputEvent::PointerDown {
                    x,
                    y,
                    button: PointerButton::Primary,
                } => pressed = at(x, y),
                InputEvent::PointerUp {
                    x,
                    y,
                    button: PointerButton::Primary,
                } => {
                    if let Some(index) = pressed.take()
                        && Some(index) == at(x, y)
                    {
                        toggle(sectors[index].index);
                    }
                }
                InputEvent::PointerCancel | InputEvent::PointerLeave => {
                    pressed = None;
                    hover.set(None);
                }
                _ => {}
            }
        });
    })
}

fn layer(view: View, diameter: f32) -> View {
    view.absolute()
        .top(0.)
        .left(0.)
        .size(diameter, diameter)
        .pointer_events(false)
        .accessible_hidden()
}

fn reading(
    diameter: f32,
    bytes: Signal<u128>,
    label: String,
    done: bool,
    driver: Option<&Driver>,
    cx: &mut Context,
) -> View {
    let c = colors();
    let s = diameter / 448.;
    // Scale the illustration's glyphs together, containing them in the hub
    // even at 200% text. The adjacent list retains full-size accessible text.
    let font = |size: f32| scaled_font(f64::from(size * s)).min(size * s * 1.14);
    let value = bytes.clone();
    let units = bytes.clone();
    let mut figure = row()
        .items_center()
        .gap(space::TIGHT)
        .child(
            text_signal(move || amount(value.get()).0)
                .font_family(tok::FONT_SANS)
                .font_weight(600)
                .letter_spacing(-2.8 * s)
                .text_size(font(60.))
                .text_color(rgb(c.primary)),
        )
        .child(
            text_signal(move || amount(units.get()).1.to_owned())
                .font_weight(500)
                .text_size(font(18.))
                .translate(0., space::GROUP * s)
                .text_color(rgb(c.secondary)),
        );
    if let Some(driver) = driver {
        let phase = driver.transition(cx, 280, false, move || Some(bytes.get()));
        figure = figure.reactive_style(move || {
            let t = phase.get();
            Styles::new()
                .translate(0., space::TIGHT * (1. - t))
                .opacity(0.5 + 0.5 * t)
        });
    }
    let hub = 246. * s;
    column()
        .size(hub, hub)
        .shrink_0()
        .relative()
        .items_center()
        .justify_center()
        .gap(space::TIGHT)
        .pointer_events(false)
        .child(figure)
        .child(
            text(label)
                .font_weight(500)
                .text_size(font(15.))
                .text_color(rgb(if done { c.safe } else { c.secondary })),
        )
}

// Hunter's reader turns once over nine seconds, then rests. On the ring the
// light only appears while the actual running flag is set. Neither the number
// nor success state is ever inferred from animation time.
fn reader(diameter: f32, scan_only: bool) -> View {
    component(move |cx| {
        let light = layer(
            image("", finish::reader()).object_fit(ObjectFit::Fill),
            diameter,
        );
        let light = if scan_only { light.opacity(0.) } else { light };
        let Some(motion) = cx.try_service::<Motion>() else {
            return light;
        };
        let Some(driver) = motion.driver.clone() else {
            return light;
        };
        let (scanning, quiet) = (motion.scan_running.clone(), driver.quiet.clone());
        let phase = cx.state(0.);
        let angle = phase.clone();
        let runtime = cx.runtime();
        light
            .reactive_style(move || {
                let shown = !scan_only || (scanning.get() && !quiet.get());
                Styles::new()
                    .rotate(TAU * angle.get())
                    .opacity(if shown { 1. } else { 0. })
            })
            .on_mount(move |node| {
                let visible = node.observe_visibility();
                let shown = node.observe_shown();
                let entry = motion.entered.get();
                let mut task = None;
                let mut scanned = false;
                node.retain(runtime.effect(move || {
                    drop(task.take());
                    let active = scan_only && motion.scan_running.get();
                    scanned |= active;
                    if driver.quiet.get()
                        || visible.as_ref().is_some_and(|v| !v.get())
                        || shown.as_ref().is_some_and(|s| !s.get())
                    {
                        return;
                    }
                    if scan_only && !active {
                        return;
                    }
                    let start = if active { zgx::clock::now() } else { entry };
                    if !active && (scanned || zgx::clock::since(start).as_secs_f32() >= 9.) {
                        return;
                    }
                    let clock = driver.clock.clone();
                    let phase = phase.clone();
                    let offset = phase.with_untracked(|t| *t);
                    task = Some(driver.runner.spawn(Box::pin(async move {
                        loop {
                            let next = clock.next();
                            let frame = if active {
                                next.await
                            } else {
                                next.max_rate(30.).await
                            };
                            let elapsed = frame.time.saturating_duration_since(start).as_secs_f32();
                            if active {
                                phase.set((offset + elapsed / 1.7).fract());
                            } else {
                                phase.set(finish::smooth(elapsed / (9. * 0.95)));
                                if elapsed >= 9. * 0.95 {
                                    break;
                                }
                            }
                        }
                    })));
                }));
            })
    })
}

pub(crate) fn reticle(diameter: f32, identity: u64) -> View {
    let c = colors();
    component(move |cx| {
        let mut target = div()
            .size(diameter, diameter)
            .relative()
            .shrink_0()
            .pointer_events(false)
            .accessible_hidden()
            .items_center()
            .justify_center()
            .child(layer(
                canvas(move |(w, h)| face::target(w.min(h), c)),
                diameter,
            ))
            .child(if c.contrast() {
                div().hidden()
            } else {
                reader(diameter, false)
            })
            .child(icon(
                "crosshair",
                if c.contrast() { c.primary } else { c.accent },
                48. * diameter / 400.,
            ));
        if let Some(motion) = cx.try_service::<Motion>() {
            motion.focus_target.identity.set(identity);
            let phase = motion.focus_target.progress.clone();
            target = target.reactive_style(move || {
                let t = phase.get();
                Styles::new().scale(0.9 + 0.1 * t).opacity(0.35 + 0.65 * t)
            });
        }
        target
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReceiptTile {
    /// Not eligible for a release, and never colored as selected.
    #[default]
    Inactive,
    /// Originally selected; preserve its paint when no move is proven.
    Unchanged,
    /// Matched, verified recovery evidence for this exact index.
    Removed,
}

pub(crate) fn receipt_platter(
    diameter: f32,
    sizes: Rc<Vec<u64>>,
    kinds: Rc<Vec<usize>>,
    tiles: Rc<Vec<ReceiptTile>>,
    bytes: u64,
    (label, all_clear): (&str, bool),
    ticket: DustTicket,
) -> View {
    let c = colors();
    let mut surface = pattern();
    if c.contrast() {
        surface.mode = PatternMode::Off;
    }
    let chart = dust::Scene::new(
        diameter,
        &sectors(&sizes, &kinds),
        &kinds,
        &tiles,
        surface,
        !c.contrast() && ticket.may_animate(),
    );
    let label = label.to_owned();
    component(move |cx| {
        let (phase, ready) = dust_phase(cx, ticket, !chart.particles.is_empty());
        let mut area = div()
            .id("receipt-platter")
            .size(diameter, diameter)
            .relative()
            .shrink_0()
            .items_center()
            .justify_center()
            .on_mount(ready)
            .child(layer(canvas(move |_| chart.settled.clone()), diameter));
        if !chart.particles.is_empty() {
            let field = dust::field(diameter);
            area = area.child(
                canvas(move |_| dust::fragments(diameter, &chart.particles, phase.get()))
                    .id("receipt-dust")
                    .absolute()
                    .left(field.x)
                    .top(field.y)
                    .size(field.width, field.height)
                    .pointer_events(false)
                    .accessible_hidden(),
            );
        }
        // Counts, labels, hub finish and primary actions never animate.
        let verified_bytes = cx.state(u128::from(bytes));
        area.child(reading(
            diameter,
            verified_bytes,
            label,
            all_clear,
            None,
            cx,
        ))
    })
}

pub(crate) fn platter(
    diameter: f32,
    sizes: Vec<u64>,
    kinds: Vec<usize>,
    selected: Signal<Vec<bool>>,
    label: &str,
    toggle: Option<Rc<dyn Fn(usize)>>,
) -> View {
    let c = colors();
    let mut surface = pattern();
    if c.contrast() {
        surface.mode = PatternMode::Off;
    }
    let label = label.to_owned();
    let geometry = Rc::new(sectors(&sizes, &kinds));
    // Nothing to clean is an empty gray ring, not a blank space. It isn't a
    // sector, so it has no size and can't be selected.
    let outline = [Sector {
        index: usize::MAX,
        bytes: 0,
        start: 0.,
        end: TAU,
    }];
    let drawn = if geometry.is_empty() {
        Rc::new(outline.to_vec())
    } else {
        geometry.clone()
    };
    let solid = surface.mode == PatternMode::Off;
    let dots = if solid {
        Vec::new()
    } else {
        face::dots(diameter, &drawn, surface)
    };
    component(move |cx| {
        let bytes = cx.state(0u128);
        let changed = bytes.clone();
        let segments = geometry.clone();
        let mask = selected.clone();
        cx.retain(cx.runtime().effect(move || {
            changed.set(mask.with(|values| selected_bytes(&segments, values)));
        }));
        let tracks = drawn;
        let mut area = div()
            .size(diameter, diameter)
            .relative()
            .shrink_0()
            .items_center()
            .justify_center()
            .child(layer(
                canvas(move |_| {
                    selected.with(|values| {
                        face::ring(diameter, &tracks, &dots, solid, |sector, rim| {
                            let on = values.get(sector.index) == Some(&true);
                            let kind = kinds.get(sector.index).copied().unwrap_or(0);
                            let color = if on {
                                face::ink(kind, sector.index, rim)
                            } else {
                                face::idle_color()
                            };
                            Some((color, on))
                        })
                    })
                }),
                diameter,
            ));
        let interactive = toggle.is_some();
        if let Some(toggle) = toggle {
            let hover = cx.state(None::<usize>);
            let active = hover.clone();
            let slices = geometry.clone();
            area = area.child(layer(
                canvas(move |(w, h)| {
                    face::highlight(w.min(h), active.get().and_then(|i| slices.get(i)))
                }),
                diameter,
            ));
            area = listen(area, geometry.clone(), hover, toggle);
        }
        if interactive && !c.contrast() {
            area = area.child(reader(diameter, true));
        }
        let motion = cx.try_service::<Motion>();
        area.child(reading(
            diameter,
            bytes,
            label,
            false,
            motion.as_ref().and_then(|motion| motion.driver.as_ref()),
            cx,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::precision::Pattern;
    #[test]
    fn zero_sparse_and_large_counts_use_real_bytes_and_original_indices() {
        assert!(sectors(&[0, 0], &[]).is_empty());
        let slices = sectors(&[0, u64::MAX, 0, u64::MAX], &[]);
        assert_eq!(slices.len(), 2);
        assert_eq!(
            selected_bytes(&slices, &[false, true]),
            u128::from(u64::MAX)
        );
        assert_eq!(
            selected_bytes(&slices, &[false, true, false, true]),
            2 * u128::from(u64::MAX)
        );
        assert_eq!(amount(1023), ("1023".into(), "B"));
        assert_eq!(amount(1024 * 1536), ("1.5".into(), "MiB"));
        let bounds = Rect::new(100., 100., 224., 224.);
        assert_eq!(slices[hit(&slices, bounds, 292., 212.).unwrap()].index, 1);
        assert_eq!(slices[hit(&slices, bounds, 132., 212.).unwrap()].index, 3);
        assert_eq!(hit(&slices, bounds, 212., 212.), None);
        assert_eq!(hit(&slices, bounds, 100., 100.), None);
        assert_eq!(hit(&slices, Rect::new(0., 0., 0., 0.), 0., 0.), None);
        assert_eq!(hit(&sectors(&[1, 10000], &[]), bounds, 212., 132.), None);
    }

    #[test]
    fn kinds_are_grouped_without_losing_the_file_they_belong_to() {
        let slices = sectors(&[5, 6, 7, 8], &[1, 0, 1, 0]);
        let order = slices.iter().map(|s| (s.index, s.bytes));
        assert!(order.eq([(1, 6), (3, 8), (0, 5), (2, 7)]));
        assert!(slices.windows(2).all(|pair| pair[0].end == pair[1].start));
    }

    #[test]
    fn drawings_cover_empty_and_dense_data_without_fake_segments() {
        let mut values = vec![0; 5000];
        values.iter_mut().step_by(25).for_each(|v| *v = 29);
        let slices = sectors(&values, &[]);
        assert_eq!(slices.len(), 200);
        assert!(face::dots(448., &[], pattern()).is_empty());
        for mode in [
            PatternMode::Bayer8,
            PatternMode::Bayer4,
            PatternMode::Stipple,
            PatternMode::Off,
        ] {
            let surface = Pattern {
                mode,
                intensity: 100,
                glass: false,
            };
            let dots = face::dots(448., &slices, surface);
            assert!((1_000..=7_500).contains(&dots.len()), "{}", dots.len());
            for solid in [false, true] {
                let ring = face::ring(448., &slices, &dots, solid, |sector, rim| {
                    Some((face::ink(0, sector.index, rim), true))
                });
                let expected = if solid { slices.len() } else { dots.len() };
                assert_eq!(ring.commands().len(), expected);
            }
        }
        assert!(std::sync::Arc::ptr_eq(&finish::reader(), &finish::reader()));
    }

    #[test]
    fn every_kind_is_visible_on_the_panel_in_both_themes() {
        use wcleaner_core::settings::{AccentColor, Theme};
        for theme in [Theme::Dark, Theme::Light] {
            crate::precision::configure(theme, Pattern::default(), AccentColor::Orange);
            let panel = colors().panel;
            for kind in 0..4 {
                let ratio = crate::precision::contrast_ratio(face::kind_color(kind), panel);
                assert!(ratio >= 3.0, "{theme:?} {kind}: {ratio}");
            }
        }
        crate::precision::configure(Theme::Dark, Pattern::default(), AccentColor::Orange);
    }
}
