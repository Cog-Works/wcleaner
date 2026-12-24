//! Bounded, display-paced motion for Sweep. The clock drives paint and
//! panel geometry, never the route selector or virtualized inventory.
//! Accept, cancel, focus and hit targets don't wait for a transition.
mod instrument;
pub(crate) mod lively;
pub(crate) use instrument::{ReceiptTile, kind_color, platter, receipt_platter, reticle};

use crate::precision::Shell;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
    time::Instant,
};
use wcleaner_core::settings::Theme;
use zgx::{
    compose::{NodeHandle, TaskRunner, TaskToken, prelude::*},
    frame::FrameClock,
    reactive::Signal,
    scene::Color,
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
        Self::bind(cx, driver, open, 240.)
    }

    /// The same, but not in a hurry.
    pub fn slow(cx: &mut Context, open: Signal<bool>) -> Self {
        let driver = cx.try_service::<Motion>().and_then(|m| m.driver.clone());
        Self::bind(cx, driver, open, 760.)
    }

    fn bind(
        cx: &mut Context,
        driver: Option<Driver>,
        open: Signal<bool>,
        duration_ms: f32,
    ) -> Self {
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
            let duration = (duration_ms * (to - from).abs()).max(64.);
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
    /// Which side the next page comes from: -1, 0 or 1.
    toward: Rc<Cell<f32>>,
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
        let toward = Rc::new(Cell::new(0.));
        let (side, module) = (toward.clone(), shell.module.clone());
        let mut last = None;
        // Before the page's own transition starts, which is bound below.
        cx.retain(cx.runtime().effect(move || {
            let place = crate::precision::place(&module.get());
            let from = last.replace(place).flatten();
            side.set(match (from, place) {
                (Some(from), Some(to)) => (to as f32 - from as f32).clamp(-1., 1.),
                _ => 0.,
            });
        }));
        let motion = Self::bind(
            cx,
            shell.module.clone(),
            shell.theme.clone(),
            shell.help_open.clone(),
            setting,
            scan_running,
        );
        if let Some(driver) = motion.driver.clone() {
            LIVE.set(Some(Rc::new(Live {
                driver,
                runtime: cx.runtime(),
                slides: RefCell::default(),
                buttons: RefCell::default(),
            })));
            cx.retain(LiveGuard);
        }
        Self { toward, ..motion }
    }

    /// The page fades in from the side its tab is on.
    pub(crate) fn page(&self) -> impl FnMut() -> Styles + 'static {
        let (progress, toward) = (self.route.clone(), self.toward.clone());
        move || {
            let t = progress.get();
            Styles::new()
                .opacity(t)
                .translate(crate::precision::space::PAGE * toward.get() * (1. - t), 0.)
        }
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
            toward: Rc::default(),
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

const DUST_MS: u32 = 3600;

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

/// Animations that belong to a control instead of a page. A choice usually
/// remounts the control that made it, so a position has to outlive its view to
/// be able to move. Without a window clock every one of these is a plain,
/// instant change.
struct Live {
    driver: Driver,
    runtime: zgx::reactive::Runtime,
    slides: RefCell<HashMap<String, Rc<Slide>>>,
    /// Counts how often the pointer came to each button on screen.
    buttons: RefCell<HashMap<zgx::scene::NodeId, Signal<u32>>>,
}

thread_local! {
    static LIVE: RefCell<Option<Rc<Live>>> = const { RefCell::new(None) };
}

struct LiveGuard;
impl Drop for LiveGuard {
    fn drop(&mut self) {
        LIVE.with(|live| live.borrow_mut().take());
    }
}

fn live() -> Option<Rc<Live>> {
    LIVE.with(|live| live.borrow().clone())
}

impl Live {
    fn slide(&self, name: &str) -> Rc<Slide> {
        self.slides
            .borrow_mut()
            .entry(name.to_owned())
            .or_insert_with(|| Rc::new(Slide::new(self)))
            .clone()
    }
}

/// The group a goal belongs to, and where it is.
type Goal = (u64, [f32; 4]);

/// Up to four numbers on their way to a goal. A new goal starts from what is
/// on screen, so changing your mind halfway never jumps.
struct Slide {
    at: Signal<[f32; 4]>,
    goal: Rc<Cell<Option<Goal>>>,
    task: Rc<RefCell<Option<TaskToken>>>,
    _quiet: zgx::reactive::Effect,
}

impl Slide {
    fn new(live: &Live) -> Self {
        let at = live.runtime.signal([0.; 4]);
        let goal = Rc::<Cell<Option<Goal>>>::default();
        let task = Rc::<RefCell<Option<TaskToken>>>::default();
        let quiet = live.driver.quiet.clone();
        let (end, last, running) = (at.clone(), goal.clone(), task.clone());
        // Reducing motion ends what is moving now, not only what comes next.
        let watch = live.runtime.effect(move || {
            if quiet.get()
                && running.borrow_mut().take().is_some()
                && let Some((_, goal)) = last.get()
            {
                end.set(goal);
            }
        });
        Self {
            at,
            goal,
            task,
            _quiet: watch,
        }
    }

    /// Goals in another `group` have nothing to do with the last one.
    fn go(&self, driver: &Driver, group: u64, to: [f32; 4], duration_ms: f32) {
        let last = self.goal.replace(Some((group, to)));
        if last == Some((group, to)) {
            return;
        }
        drop(self.task.borrow_mut().take());
        if last.is_none_or(|(from, _)| from != group) || driver.quiet.with_untracked(|q| *q) {
            self.at.set(to);
            return;
        }
        let from = self.at.with_untracked(|at| *at);
        let start = zgx::clock::now();
        let (clock, at) = (driver.clock.clone(), self.at.clone());
        let task = driver.runner.spawn(Box::pin(async move {
            loop {
                let now = clock.next().await.time;
                let t = now.saturating_duration_since(start).as_secs_f32() * 1000. / duration_ms;
                if t >= 1. {
                    at.set(to);
                    break;
                }
                let t = ease(t);
                at.set(std::array::from_fn(|i| from[i] + (to[i] - from[i]) * t));
            }
        }));
        *self.task.borrow_mut() = Some(task);
    }
}

/// The highlight of a set of choices. It is one view behind them all, which
/// moves to the current choice.
#[derive(Clone)]
pub(crate) struct Glide {
    live: Option<(Rc<Live>, Rc<Slide>)>,
    group: u64,
    host: Rc<Cell<Option<zgx::scene::NodeId>>>,
}

/// `group` tells sets with the same name apart, such as the tools of another
/// section: the highlight doesn't travel between those.
pub(crate) fn glide(name: &str, group: u64) -> Glide {
    Glide {
        live: live().map(|live| {
            let slide = live.slide(name);
            (live, slide)
        }),
        group,
        host: Rc::default(),
    }
}

impl Glide {
    /// What a choice paints itself with: nothing while the highlight does it.
    pub(crate) fn rest(&self, selected: bool, fill: Color) -> Color {
        if selected && self.live.is_none() {
            fill
        } else {
            rgba(0)
        }
    }

    /// The view that holds the choices, with the highlight behind them. Call
    /// this before adding the choices.
    pub(crate) fn host(&self, view: View, fill: Color, radius: f32) -> View {
        let Some((_, slide)) = &self.live else {
            return view;
        };
        let host = self.host.clone();
        let at = slide.at.clone();
        view.relative()
            .on_mount(move |node| host.set(Some(node.node())))
            .child(
                div()
                    .absolute()
                    .top(0.)
                    .left(0.)
                    .rounded(radius)
                    .bg(fill)
                    .pointer_events(false)
                    .accessible_hidden()
                    .reactive_style(move || {
                        let [x, y, width, height] = at.get();
                        Styles::new()
                            .w(width)
                            .h(height)
                            .translate(x, y)
                            .opacity(if width > 0. { 1. } else { 0. })
                    }),
            )
    }

    /// A row of a list that the pointer and the arrow keys walk together.
    pub(crate) fn light(
        &self,
        view: View,
        mut current: impl FnMut() -> bool + 'static,
        fill: Color,
    ) -> View {
        if self.live.is_some() {
            self.follow(press(view), current)
        } else {
            view.reactive_style(move || Styles::new().bg(if current() { fill } else { rgba(0) }))
        }
    }

    /// One choice. While `current` holds, the highlight is drawn behind it.
    pub(crate) fn follow(&self, view: View, mut current: impl FnMut() -> bool + 'static) -> View {
        let Some((live, slide)) = self.live.clone() else {
            return view;
        };
        let (host, group) = (self.host.clone(), self.group);
        view.on_mount(move |node| {
            let watched = node.clone();
            node.after_layout(move || {
                let Some(bounds) = watched.observe_bounds() else {
                    return;
                };
                let choice = watched.clone();
                watched.retain(live.runtime.clone().effect(move || {
                    let own = bounds.get();
                    if !current() || own.width <= 0. {
                        return;
                    }
                    let (Some(scene), Some(host)) = (choice.scene(), host.get()) else {
                        return;
                    };
                    let outer = {
                        let scene = scene.borrow();
                        if !scene.contains(host) {
                            return;
                        }
                        scene.bounds(host)
                    };
                    let to = [own.x - outer.x, own.y - outer.y, own.width, own.height];
                    slide.go(&live.driver, group, to, 260.);
                }));
            });
        })
    }
}

/// A part that sits at `x`, and slides there when it was somewhere else the
/// last time a view of this name was drawn, such as the knob of a switch.
pub(crate) fn travel(name: &str, x: f32, view: View) -> View {
    let Some(live) = live() else {
        return view.translate(x, 0.);
    };
    let slide = live.slide(name);
    slide.go(&live.driver, 0, [x, 0., 0., 0.], 200.);
    let at = slide.at.clone();
    view.reactive_style(move || Styles::new().translate(at.get()[0], 0.))
}

/// What a hover paints over a button, and the button's corner radius.
pub(crate) type Glow = (Color, f32);

/// A button that gives a little under the pointer. A `glow` fades in behind
/// its label instead of appearing at once. Call this before adding the label;
/// it owns the view's reactive style and its resting color is `rest`.
pub(crate) fn touch(view: View, rest: Color, glow: Glow) -> View {
    let Some(live) = live() else {
        return view.bg(rest).hover(move |s| s.bg(glow.0));
    };
    let (view, at) = pressable(view, &live);
    // The framework's own hover fill would cover the slow one.
    view.relative()
        .bg(rest)
        .hover(move |s| s.bg(rest))
        .active(move |s| s.bg(rest))
        .child(
            div()
                .absolute()
                .top(0.)
                .left(0.)
                .w_full()
                .h_full()
                .rounded(glow.1)
                .bg(glow.0)
                .pointer_events(false)
                .accessible_hidden()
                .reactive_style(move || Styles::new().opacity(at.get()[0])),
        )
}

/// The same without a glow, for buttons that have a hover color of their own.
pub(crate) fn press(view: View) -> View {
    match live() {
        Some(live) => pressable(view, &live).0,
        None => view,
    }
}

/// Returns how far the pointer is over the button and how far it is pressed.
fn pressable(view: View, live: &Rc<Live>) -> (View, Signal<[f32; 4]>) {
    use zgx::input::{InputEvent, PointerButton};
    let slide = Slide::new(live);
    // The first goal is always reached at once, so give it the resting state.
    slide.go(&live.driver, 0, [0.; 4], 0.);
    let (at, output) = (slide.at.clone(), slide.at.clone());
    let hovered = Cell::new(false);
    let (view, arrived) = lively::button(view, live);
    let live = live.clone();
    let view = view
        .on_event(move |cx| {
            let (over, down, duration) = match &cx.event {
                InputEvent::PointerDown {
                    button: PointerButton::Primary,
                    ..
                } => (true, true, 70.),
                InputEvent::PointerEnter => (true, false, 120.),
                InputEvent::PointerUp { .. } => (hovered.get(), false, 200.),
                InputEvent::PointerLeave | InputEvent::PointerCancel => (false, false, 200.),
                _ => return,
            };
            if over && !hovered.replace(over) {
                arrived();
            }
            hovered.set(over);
            let goal = [f32::from(u8::from(over)), f32::from(u8::from(down)), 0., 0.];
            slide.go(&live.driver, 0, goal, duration);
        })
        .reactive_style(move || Styles::new().scale(1. - 0.035 * at.get()[1]));
    (view, output)
}

/// Something new comes up from `rise` points below. This owns the view's
/// reactive style.
pub(crate) fn appear(view: View, rise: f32) -> View {
    arrive(view, 220., move |t| {
        Styles::new().opacity(t).translate(0., rise * (1. - t))
    })
}

/// A mark that somebody just set.
pub(crate) fn pop(view: View) -> View {
    arrive(view, 180., |t| Styles::new().scale(0.6 + 0.4 * t))
}

fn arrive(view: View, duration_ms: f32, style: impl Fn(f32) -> Styles + 'static) -> View {
    let Some(live) = live().filter(|live| !live.driver.quiet.with_untracked(|q| *q)) else {
        return view;
    };
    let slide = Slide::new(&live);
    slide.go(&live.driver, 0, [0.; 4], 0.);
    let at = slide.at.clone();
    view.on_mount(move |node| {
        slide.go(&live.driver, 0, [1.; 4], duration_ms);
        node.retain(slide);
    })
    .reactive_style(move || style(at.get()[0]))
}

#[cfg(test)]
mod tests;
