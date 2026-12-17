//! Bounded, display-paced motion for Sweep. The clock is subscribed only by
//! paint properties, never the route selector or virtualized inventory.
//! Accept, cancel, focus and hit targets don't wait for a transition.
mod instrument;
pub(crate) use instrument::{platter, reclaimed_platter, reticle, sector_color};

use crate::precision::Shell;
use std::{cell::Cell, rc::Rc, time::Instant};
use wcleaner_core::settings::Theme;
use zgx::{
    compose::{TaskRunner, TaskToken, prelude::*},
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
    help: Signal<f32>,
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
        let (route, help) = match &driver {
            Some(driver) => {
                let start = entered.clone();
                let mut last = None;
                let route = driver.transition(cx, 320, false, move || {
                    let id = module.get();
                    if last.as_ref() != Some(&id) {
                        start.set(zgx::clock::now());
                        last = Some(id.clone());
                    }
                    Some(id)
                });
                let help = driver.transition(cx, 360, true, move || open.get().then_some(()));
                (route, help)
            }
            None => (cx.state(1.), cx.state(1.)),
        };
        Self {
            route,
            entered,
            scan_running,
            inspector: Panel::new(cx, driver.as_ref(), 220),
            focus_target: Panel::new(cx, driver.as_ref(), 360),
            review: Panel::new(cx, driver.as_ref(), 250),
            help,
            driver,
        }
    }
}

pub(crate) fn fade(progress: f32) -> Styles {
    Styles::new().opacity(0.76 + 0.24 * progress)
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

pub(crate) fn drawer(panel: View) -> View {
    component(move |cx| match cx.try_service::<Motion>() {
        Some(m) => paint(panel, m.help.clone()),
        None => panel,
    })
}

pub(crate) fn dialog(panel: View) -> View {
    component(move |cx| {
        let Some(m) = cx.try_service::<Motion>() else {
            return panel;
        };
        match &m.driver {
            Some(driver) => paint(panel, driver.transition(cx, 250, true, || Some(()))),
            None => panel,
        }
    })
}

#[cfg(test)]
mod tests;
