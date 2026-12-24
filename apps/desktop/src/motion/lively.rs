//! What each icon does when the pointer reaches its button. The movement plays
//! once and ends where it began, so an icon at rest is always the plain one.
use super::{TaskToken, ease, live};
use std::f32::consts::{PI, TAU};
use zgx::{
    compose::{NodeHandle, prelude::*},
    reactive::Signal,
};

const PLAY_MS: f32 = 640.;

/// Elements of an icon that move together, counted from 0 in the order they
/// are drawn. Elements that no part names stay where they are.
pub(crate) struct Part {
    pub elements: &'static [usize],
    /// The style at a moment from 0 to 1. Offsets are in icon units, 24 to an
    /// icon's width, so pass its scale.
    pub at: fn(f32, f32) -> Styles,
}

/// Every element of an icon.
const ALL: &[usize] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

/// Out and back.
fn bump(t: f32) -> f32 {
    (t * PI).sin()
}
/// The same, `late` a moment, for parts that follow each other.
fn after(t: f32, late: f32) -> f32 {
    bump(((t - late) / (1. - late)).clamp(0., 1.))
}
/// Left and right, and less each time.
fn sway(t: f32) -> f32 {
    (t * 3. * PI).sin() * (1. - t)
}
fn still() -> Styles {
    Styles::new()
}
fn shift(x: f32, y: f32, scale: f32) -> Styles {
    still().translate(x * scale, y * scale)
}
fn turn(turns: f32, t: f32) -> Styles {
    // A whole or a half turn of a symmetric icon ends where it started.
    still().rotate(if t >= 1. { 0. } else { turns * TAU * ease(t) })
}
fn tile(t: f32, late: f32, x: f32, y: f32) -> Styles {
    still()
        .transform_origin(x / 24., y / 24.)
        .scale(1. - 0.45 * after(t, late))
}

macro_rules! parts {
    ($($elements:expr => $at:expr),+ $(,)?) => {
        &[$(Part { elements: $elements, at: $at }),+]
    };
}

pub(crate) fn parts(name: &str) -> &'static [Part] {
    match name {
        // The lid opens.
        "trash-2" => parts!(&[0, 2] => |t, s| {
            shift(0.6 * bump(t), -2. * bump(t), s)
                .transform_origin(0.86, 0.25)
                .rotate(0.38 * bump(t))
        }),
        // The meridian goes around.
        "globe" => {
            parts!(&[1] => |t, _| still().scale_xy((TAU * ease(t)).cos().abs().max(0.04), 1.))
        }
        "puzzle" => parts!(ALL => |t, _| still().rotate(0.3 * sway(t)).scale(1. + 0.08 * bump(t))),
        // The loose block lifts off and drops back into place.
        "blocks" => parts!(&[1] => |t, s| shift(1.6 * bump(t), -1.6 * bump(t), s)),
        // Takes aim.
        "crosshair" => parts!(
            &[0] => |t, _| still().scale(1. - 0.16 * bump(t)),
            &[1, 2, 3, 4] => |t, _| turn(0.25, t),
        ),
        "layout-grid" => parts!(
            &[0] => |t, _| tile(t, 0., 6.5, 6.5),
            &[1] => |t, _| tile(t, 0.12, 17.5, 6.5),
            &[2] => |t, _| tile(t, 0.24, 17.5, 17.5),
            &[3] => |t, _| tile(t, 0.36, 6.5, 17.5),
        ),
        // Flickers like a spark.
        "zap" => parts!(ALL => |t, _| {
            still()
                .scale(1. + 0.2 * bump(t))
                .opacity(1. - 0.55 * (t * 3. * PI).sin().powi(2) * (1. - t))
        }),
        // Tightens a bolt.
        "wrench" => parts!(ALL => |t, _| {
            still().transform_origin(0.74, 0.26).rotate(0.42 * sway(t))
        }),
        // The line passes over the frame.
        "scan-line" => parts!(&[4] => |t, s| shift(0., 5. * (t * TAU).sin(), s)),
        "archive-restore" => parts!(
            &[0] => |t, s| shift(0., -1.4 * bump(t), s),
            &[3, 4] => |t, s| shift(0., -2.6 * after(t, 0.15), s),
        ),
        // Time runs backwards.
        "history" => parts!(&[0, 1] => |t, _| turn(-1., t)),
        "settings" => parts!(ALL => |t, _| turn(0.5, t)),
        "house" => parts!(ALL => |t, s| shift(0., -2.4 * bump(t), s)),
        "circle-question-mark" | "circle-help" | "help-circle" => parts!(
            &[1, 2] => |t, _| still().rotate(0.34 * sway(t)),
        ),
        "refresh-cw" => parts!(ALL => |t, _| turn(1., t)),
        "rotate-ccw" | "undo-2" => parts!(ALL => |t, _| turn(-1., t)),
        "search" | "scan-search" => parts!(ALL => |t, s| {
            shift(1.8 * (t * TAU).sin(), -1.8 * bump(t), s)
        }),
        "chevron-left" => parts!(ALL => |t, s| shift(-3. * bump(t), 0., s)),
        "chevron-right" => parts!(ALL => |t, s| shift(3. * bump(t), 0., s)),
        "chevron-up" | "arrow-up" => parts!(ALL => |t, s| shift(0., -3. * bump(t), s)),
        "chevron-down" | "arrow-down" => parts!(ALL => |t, s| shift(0., 3. * bump(t), s)),
        "arrow-up-right" => parts!(ALL => |t, s| shift(2. * bump(t), -2. * bump(t), s)),
        "download" => parts!(&[1, 2] => |t, s| shift(0., 2.6 * bump(t), s)),
        "x" => parts!(ALL => |t, _| turn(0.25, t)),
        "shield" | "shield-alert" => parts!(ALL => |t, _| still().rotate(0.16 * sway(t))),
        _ => parts!(ALL => |t, _| still().scale(1. + 0.14 * bump(t))),
    }
}

/// How far the movement of an icon is, and what to do when the icon mounts.
/// `None` without a window clock: nothing moves then.
pub(crate) fn playing() -> Option<(Signal<f32>, impl FnOnce(NodeHandle) + 'static)> {
    let live = live()?;
    let phase = live.runtime.signal(0.);
    let output = phase.clone();
    let mount = move |node: NodeHandle| {
        let icon = node.clone();
        // The button above it has to be there first.
        node.after_layout(move || {
            let Some(hovers) = icon.scene().and_then(|scene| {
                let scene = scene.borrow();
                let buttons = live.buttons.borrow();
                scene
                    .contains(icon.node())
                    .then(|| {
                        scene
                            .ancestors(icon.node())
                            .find_map(|id| buttons.get(&id).cloned())
                    })
                    .flatten()
            }) else {
                return;
            };
            let quiet = live.driver.quiet.clone();
            let mut seen = hovers.with_untracked(|count| *count);
            let mut task: Option<TaskToken> = None;
            let driver = live.driver.clone();
            icon.retain(live.runtime.clone().effect(move || {
                let count = hovers.get();
                let fresh = std::mem::replace(&mut seen, count) != count;
                if quiet.get() {
                    drop(task.take());
                    output.set(0.);
                    return;
                }
                // Coming back while it still moves doesn't start it over.
                if !fresh || output.with_untracked(|phase| *phase > 0.) {
                    return;
                }
                let start = zgx::clock::now();
                let (clock, output) = (driver.clock.clone(), output.clone());
                task = Some(driver.runner.spawn(Box::pin(async move {
                    loop {
                        let now = clock.next().await.time;
                        let t =
                            now.saturating_duration_since(start).as_secs_f32() * 1000. / PLAY_MS;
                        if t >= 1. {
                            output.set(0.);
                            break;
                        }
                        output.set(t);
                    }
                })));
            }));
        });
    };
    Some((phase, mount))
}

/// Lets the icons in a button know when the pointer arrives. Returns what to
/// call for that.
pub(super) fn button(view: View, live: &std::rc::Rc<super::Live>) -> (View, impl Fn() + 'static) {
    let hovers = live.runtime.signal(0_u32);
    let (count, owner) = (hovers.clone(), live.clone());
    let view = view.on_mount(move |node| {
        owner.buttons.borrow_mut().insert(node.node(), hovers);
        node.retain(Registered(std::rc::Rc::downgrade(&owner), node.node()));
    });
    (view, move || {
        count.set(count.with_untracked(|count| count.wrapping_add(1)));
    })
}

struct Registered(std::rc::Weak<super::Live>, zgx::scene::NodeId);
impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(live) = self.0.upgrade() {
            live.buttons.borrow_mut().remove(&self.1);
        }
    }
}
