//! Bounded, display-paced motion for Sweep. The clock drives paint and
//! panel geometry, never the route selector or virtualized inventory.
//! Accept, cancel, focus and hit targets don't wait for a transition.
mod instrument;
pub(crate) use instrument::{ReceiptTile, platter, receipt_platter, reticle, sector_color};

use crate::precision::Shell;
use std::{cell::Cell, rc::Rc, time::Instant};
use wcleaner_core::settings::Theme;
use zgx::{
    compose::{NodeHandle, TaskRunner, TaskToken, prelude::*},
    frame::FrameClock,
    reactive::Signal,
    theme::Themes,
};

// Solve x(u) before evaluating y(u): the design specifies CSS
// cubic-bezier(.2,.8,.22,1), not a polynomial in wall time.
fn ease(t: f32) -> f32 {
    if !(0.0..1.0).contains(&t) || t == 0. {
        return t.clamp(0., 1.);
    }
    let (mut lo, mut hi) = (0., 1.);
    for _ in 0..16 {
        let u = (lo + hi) * 0.5;
        if u * (0.6 + u * (-0.54 + u * 0.94)) < t {
            lo = u;
        } else {
            hi = u;
        }
    }
    let u = (lo + hi) * 0.5;
    u * (2.4 + u * (-1.8 + 0.4 * u))
}

#[derive(Clone)]
struct Driver {
    clock: Rc<FrameClock>,
    runner: Rc<TaskRunner>,
    quiet: Signal<bool>,
}

impl Driver {
    fn from(cx: &Context, quiet: Signal<bool>) -> Option<Self> {
        Some(Self {
            clock: cx.try_service()?,
            runner: cx.try_service()?,
            quiet,
        })
    }

    fn play(&self, duration_ms: u32, progress: &Signal<f32>) -> TaskToken {
        let start = zgx::clock::now();
        let clock = self.clock.clone();
        let progress = progress.clone();
        progress.set(0.);
        self.runner.spawn(Box::pin(async move {
            loop {
                let now = clock.next().await.time;
                let t =
                    now.saturating_duration_since(start).as_secs_f32() * 1000. / duration_ms as f32;
                progress.set(ease(t));
                if t >= 1. {
                    break;
                }
            }
        }))
    }

    // The key is deliberately NOT the revision of the surrounding switch.
    // Search, refresh, filtering and selection changes routinely remount it.
    fn transition<K: PartialEq + 'static>(
        &self,
        cx: &mut Context,
        duration_ms: u32,
        on_mount: bool,
        mut key: impl FnMut() -> Option<K> + 'static,
    ) -> Signal<f32> {
        let progress = cx.state(1.);
        let output = progress.clone();
        let driver = self.clone();
        let mut task = None;
        let mut previous = None;
        let mut first = true;
        cx.retain(cx.runtime().effect(move || {
            let current = key();
            let launch = current.is_some() && current != previous && (!first || on_mount);
            first = false;
            if driver.quiet.get() || current.is_none() || launch {
                // Dropping the task cancels its outstanding frame request.
                drop(task.take());
                if launch && !driver.quiet.with_untracked(|q| *q) {
                    task = Some(driver.play(duration_ms, &output));
                } else {
                    output.set(1.);
                }
            }
            previous = current;
        }));
        progress
    }
}

/// Geometry shared by the navigation rail and Help drawer. A reversal
/// starts at the last displayed fraction, not at either endpoint.
#[derive(Clone)]
pub(crate) struct Reveal {
    pub fraction: Signal<f32>,
    pub present: Signal<bool>,
}

impl Reveal {
    pub fn new(cx: &mut Context, open: Signal<bool>) -> Self {
        let driver = cx.try_service::<Motion>().and_then(|m| m.driver.clone());
        Self::bind(cx, driver, open)
    }

    fn bind(cx: &mut Context, driver: Option<Driver>, open: Signal<bool>) -> Self {
        let initial = open.with_untracked(|v| *v);
        let fraction = cx.state(if initial { 1.0_f32 } else { 0. });
        let present = cx.state(initial);
        let value = fraction.clone();
        let shown = present.clone();
        let mut task: Option<TaskToken> = None;
        cx.retain(cx.runtime().effect(move || {
            let opening = open.get();
            let to = if opening { 1. } else { 0. };
            let from = value.with_untracked(|v| *v);
            drop(task.take());
            let Some(driver) = driver.as_ref().filter(|d| !d.quiet.get() && from != to) else {
                value.set(to);
                shown.set(opening);
                return;
            };
            let start = zgx::clock::now();
            let duration = (240. * (to - from).abs()).max(64.);
            if opening {
                shown.set(true);
            }
            let clock = driver.clock.clone();
            let value = value.clone();
            let shown = shown.clone();
            task = Some(driver.runner.spawn(Box::pin(async move {
                loop {
                    let t = clock
                        .next()
                        .await
                        .time
                        .saturating_duration_since(start)
                        .as_secs_f32()
                        * 1000.
                        / duration;
                    if t >= 1. {
                        value.set(to);
                        shown.set(opening);
                        break;
                    }
                    value.set(from + (to - from) * ease(t));
                }
            })));
        }));
        Self { fraction, present }
    }
}

/// A clipped or sliding-off subtree must not leave ghost hit targets or
/// tabbable controls behind. Inertness does not dim the outgoing artwork.
pub(crate) fn gated_input(
    view: View,
    ready: impl FnMut() -> bool + 'static,
    return_to_parent: bool,
) -> View {
    component(move |cx| {
        let runtime = cx.runtime();
        view.on_mount(move |node| {
            let watched = node.clone();
            let mut ready = ready;
            let mut previous = None;
            node.retain(runtime.effect(move || {
                let enabled = ready();
                if previous.replace(enabled) == Some(enabled) {
                    return;
                }
                if enabled {
                    if let Some(scene) = watched.scene() {
                        scene.borrow_mut().set_inert(watched.node(), false);
                    }
                } else {
                    if return_to_parent && let Some(ui) = watched.ui() {
                        let parent = {
                            let scene = ui.scene.borrow();
                            ui.input.focused().and_then(|focus| {
                                scene
                                    .is_within(focus, watched.node())
                                    .then(|| scene.parent(watched.node()))
                                    .flatten()
                            })
                        };
                        if parent.is_some() {
                            ui.input.focus_in_place(&ui.scene, parent);
                        }
                    }
                    watched.leave();
                }
            }));
        })
    })
}

struct Panel {
    identity: Signal<u64>,
    progress: Signal<f32>,
}

impl Panel {
    fn new(cx: &mut Context, driver: Option<&Driver>, duration_ms: u32) -> Self {
        let identity = cx.state(0);
        let key = identity.clone();
        let progress = match driver {
            Some(driver) => driver.transition(cx, duration_ms, true, move || {
                let id = key.get();
                (id != 0).then_some(id)
            }),
            None => cx.state(1.),
        };
        Self { identity, progress }
    }
}

pub(crate) struct Motion {
    pub route: Signal<f32>,
    driver: Option<Driver>,
    scan_running: Signal<bool>,
    entered: Rc<Cell<Instant>>,
    inspector: Panel,
    focus_target: Panel,
    review: Panel,
    help_open: Signal<bool>,
}

impl Motion {
    pub fn new(
        cx: &mut Context,
        shell: &Shell,
        setting: Signal<bool>,
        scan_running: Signal<bool>,
    ) -> Self {
        Self::bind(
            cx,
            shell.module.clone(),
            shell.theme.clone(),
            shell.help_open.clone(),
            setting,
            scan_running,
        )
    }

    fn bind<K: Clone + PartialEq + 'static>(
        cx: &mut Context,
        module: Signal<K>,
        theme: Signal<Theme>,
        open: Signal<bool>,
        setting: Signal<bool>,
        scan_running: Signal<bool>,
    ) -> Self {
        let system = Themes::of(&cx.runtime());
        let quiet = cx.state(true);
        let target = quiet.clone();
        cx.retain(cx.runtime().effect(move || {
            let prefs = system.system_preferences();
            target.set(
                prefs.reduced_motion
                    || prefs.increased_contrast
                    || setting.get()
                    || theme.get() == Theme::HighContrast,
            );
        }));
        let driver = Driver::from(cx, quiet);
        let entered = Rc::new(Cell::new(zgx::clock::now()));
        let route = match &driver {
            Some(driver) => {
                let start = entered.clone();
                let mut last = None;
                driver.transition(cx, 440, false, move || {
                    let id = module.get();
                    if last.as_ref() != Some(&id) {
                        start.set(zgx::clock::now());
                        last = Some(id.clone());
                    }
                    Some(id)
                })
            }
            None => cx.state(1.),
        };
        Self {
            route,
            entered,
            scan_running,
            inspector: Panel::new(cx, driver.as_ref(), 300),
            focus_target: Panel::new(cx, driver.as_ref(), 460),
            review: Panel::new(cx, driver.as_ref(), 340),
            help_open: open,
            driver,
        }
    }
}

const DUST_MS: u32 = 2640;

/// Presentation-only permission for one just-delivered journal receipt. A
/// chart can be remounted by a refresh or resize without resetting its clock.
#[derive(Clone)]
pub(crate) struct DustTicket(Rc<DustLifetime>);

struct DustLifetime {
    issued: Instant,
    start: Cell<Option<Instant>>,
    settled: Cell<bool>,
}

impl DustTicket {
    pub(crate) fn new(animate: bool) -> Self {
        Self(Rc::new(DustLifetime {
            issued: zgx::clock::now(),
            start: Cell::new(None),
            settled: Cell::new(!animate),
        }))
    }

    pub(crate) fn may_animate(&self) -> bool {
        !self.0.settled.get()
    }

    fn settle(&self) {
        self.0.settled.set(true);
    }

    fn running_since(&self, now: Instant) -> Option<Instant> {
        if !self.may_animate() {
            return None;
        }
        if let Some(start) = self.0.start.get() {
            return Some(start);
        }
        // Offscreen delivery cannot start a surprise animation much later.
        if now.saturating_duration_since(self.0.issued).as_millis() > 420 {
            self.settle();
            return None;
        }
        self.0.start.set(Some(now));
        Some(now)
    }
}

fn dust_elapsed(start: Instant, now: Instant) -> f32 {
    (now.saturating_duration_since(start).as_secs_f32() * 1000. / DUST_MS as f32).clamp(0., 1.)
}

/// Only the artwork subscribes to this signal. Layout, count, approval and
/// focus need not wait for the decorative effect or poll frame time.
fn dust_phase(
    cx: &mut Context,
    ticket: DustTicket,
    has_tiles: bool,
) -> (Signal<f32>, impl FnOnce(NodeHandle) + 'static) {
    let progress = cx.state(1.);
    let output = progress.clone();
    let runtime = cx.runtime();
    let motion = cx.try_service::<Motion>();
    let start = move |node: NodeHandle| {
        let Some(motion) = motion else {
            ticket.settle();
            return;
        };
        let Some(driver) = motion.driver.clone().filter(|_| has_tiles) else {
            ticket.settle();
            return;
        };
        if !ticket.may_animate() {
            return;
        }
        let (Some(visible), Some(shown)) = (node.observe_visibility(), node.observe_shown()) else {
            ticket.settle();
            return;
        };
        let mounted = node.clone();
        node.after_layout(move || {
            // A measured instrument can mount its final diameter during the
            // first layout notification, before visibility for that new node
            // has been published. Never consume the ticket on provisional bounds.
            let ready = mounted.clone();
            mounted.after_layout(move || {
                if !ready.is_mounted() {
                    return;
                }
                let mut task = None;
                ready.retain(runtime.effect(move || {
                    if !ticket.may_animate()
                        || driver.quiet.get()
                        || motion.help_open.get()
                        || !shown.get()
                        || !visible.get()
                    {
                        ticket.settle();
                        output.set(1.);
                        drop(task.take());
                        return;
                    }
                    if task.is_some() {
                        return;
                    }
                    let now = zgx::clock::now();
                    let Some(start) = ticket.running_since(now) else {
                        return;
                    };
                    let initial = dust_elapsed(start, now);
                    output.set(initial);
                    if initial >= 1. {
                        ticket.settle();
                        return;
                    }
                    let output = output.clone();
                    let ticket = ticket.clone();
                    let clock = driver.clock.clone();
                    task = Some(driver.runner.spawn(Box::pin(async move {
                        while ticket.may_animate() {
                            let frame = clock.next().max_rate(60.).await;
                            let phase = dust_elapsed(start, frame.time);
                            output.set(phase);
                            if phase >= 1. {
                                ticket.settle();
                            }
                        }
                    })));
                }));
            });
        });
    };
    (progress, start)
}

pub(crate) fn fade(progress: f32) -> Styles {
    Styles::new().opacity(0.66 + 0.34 * progress)
}

/// Lift the page title into place, never its neighbours' hit targets.
/// Component refinement applies to the heading node itself, adding no box.
pub(crate) fn route_label(label: View) -> View {
    component(move |cx| {
        let Some(motion) = cx.try_service::<Motion>() else {
            return label;
        };
        let progress = motion.route.clone();
        component(move |_| label).reactive_style(move || {
            Styles::new().translate(0., crate::precision::space::GROUP * (1. - progress.get()))
        })
    })
}

fn paint(panel: View, progress: Signal<f32>) -> View {
    component(move |_| panel).reactive_style(move || fade(progress.get()))
}

fn keyed_panel(panel: View, key: u64, select: fn(&Motion) -> &Panel) -> View {
    component(move |cx| {
        let Some(motion) = cx.try_service::<Motion>() else {
            return panel;
        };
        let state = select(&motion);
        state.identity.set(key);
        if key == 0 {
            panel
        } else {
            paint(panel, state.progress.clone())
        }
    })
}

pub(crate) fn inspector(panel: View, key: u64) -> View {
    keyed_panel(panel, key, |m| &m.inspector)
}

pub(crate) fn review(panel: View, key: u64) -> View {
    keyed_panel(panel, key, |m| &m.review)
}

pub(crate) fn dialog(panel: View) -> View {
    component(move |cx| {
        let Some(m) = cx.try_service::<Motion>() else {
            return panel;
        };
        match &m.driver {
            Some(driver) => paint(panel, driver.transition(cx, 340, true, || Some(()))),
            None => panel,
        }
    })
}

#[cfg(test)]
mod tests;
