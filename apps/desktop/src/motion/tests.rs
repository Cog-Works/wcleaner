//! Pure ZGX fixture: no shell, discovery, filesystem, elevation or cleanup.
use super::*;
use std::{cell::RefCell, time::Duration};
use zgx::{
    clock::VirtualClock,
    frame::Frame,
    input::{InputEvent, PointerButton},
    task::LocalExecutor,
    theme::SystemPreferences,
    widgets::Ui,
};

#[test]
fn sweep_easing_matches_css_time_and_settles_exactly() {
    assert_eq!(ease(0.), 0.);
    assert_eq!(ease(1.), 1.);
    assert_eq!(ease(2.), 1.);
    assert!((ease(0.2825) - 0.8).abs() < 0.0001);
    let mut last = 0.;
    for i in 1..=1000 {
        let current = ease(i as f32 / 1000.);
        assert!(current >= last && current <= 1.);
        last = current;
    }
}

struct Rig {
    ui: Ui,
    clock: VirtualClock,
    frames: FrameClock,
    executor: Rc<RefCell<LocalExecutor>>,
}

impl Rig {
    fn new() -> Self {
        Self {
            ui: Ui::new(448., 448.),
            clock: VirtualClock::new(),
            frames: FrameClock::new(),
            executor: Rc::new(RefCell::new(LocalExecutor::new())),
        }
    }
    fn mount(&mut self, view: View) -> zgx::compose::ViewHandle {
        let tree = self.ui.mount(provide(
            TaskRunner::from_executor(self.executor.clone()),
            provide(self.frames.clone(), view),
        ));
        self.settle();
        tree
    }
    fn settle(&self) {
        for _ in 0..3 {
            self.ui.prepare_frame();
            self.ui.scene.borrow_mut().flush();
            self.executor.borrow_mut().tick();
        }
    }
    fn at(&self, ms: u64) {
        self.clock.advance(Duration::from_millis(ms), || {});
        self.frames.deliver(Frame {
            index: ms,
            time: self.clock.now(),
            interval: Duration::from_secs_f64(1. / 60.),
        });
        self.settle();
    }
}

#[test]
fn real_frame_requests_stop_on_reduction_completion_and_unmount() {
    let mut rig = Rig::new();
    let route = rig.ui.signal(0u8);
    let setting = rig.ui.signal(false);
    let theme = rig.ui.signal(Theme::Dark);
    let open = rig.ui.signal(false);
    let value = Rc::new(Cell::new(-1.));
    let tree = rig.mount(component({
        let (route, setting, theme, open, value) = (
            route.clone(),
            setting.clone(),
            theme.clone(),
            open.clone(),
            value.clone(),
        );
        move |cx| {
            let motion = Motion::bind(cx, route, theme, open, setting, cx.state(false));
            let phase = motion.route.clone();
            cx.retain(cx.runtime().effect(move || value.set(phase.get())));
            provide(
                motion,
                drawer(
                    row()
                        .child(route_label(text("Test").id("page-title")).size(160., 32.))
                        .child(button().id("target").size(72., 32.)),
                ),
            )
        }
    }));
    assert_eq!(value.get(), 1.);
    assert!(!rig.frames.wants_frame());
    let id = tree.find("page-title").unwrap();
    let original = rig.ui.scene.borrow().bounds(id);
    let target = tree.find("target").unwrap();
    let target_bounds = rig.ui.scene.borrow().bounds(target);
    route.set(1);
    rig.settle();
    assert_eq!(value.get(), 0.);
    assert!(rig.frames.wants_frame());
    rig.at(80);
    assert!((0.5..1.).contains(&value.get()));
    let during = rig.ui.scene.borrow().bounds(id);
    assert!(during.y > original.y && during.y < original.y + crate::precision::space::GROUP);
    assert_eq!(during.width, original.width);
    assert_eq!(rig.ui.scene.borrow().bounds(target), target_bounds);
    route.set(2);
    rig.settle();
    assert_eq!(value.get(), 0.);
    rig.at(400);
    assert_eq!(rig.ui.scene.borrow().bounds(id), original);
    assert_eq!(value.get(), 1.);
    assert!(!rig.frames.wants_frame());
    open.set(true);
    rig.settle();
    assert!(rig.frames.wants_frame());
    setting.set(true);
    rig.settle();
    assert!(!rig.frames.wants_frame());
    route.set(3);
    rig.settle();
    setting.set(false);
    rig.settle();
    assert_eq!(value.get(), 1.);
    assert!(!rig.frames.wants_frame(), "no replay on reenabling motion");
    theme.set(Theme::HighContrast);
    route.set(4);
    rig.settle();
    assert!(!rig.frames.wants_frame());
    theme.set(Theme::Dark);
    rig.settle();
    let system = Themes::of(&rig.ui.runtime);
    system.set_system_preferences(SystemPreferences {
        reduced_motion: true,
        ..Default::default()
    });
    route.set(5);
    rig.settle();
    assert!(!rig.frames.wants_frame());
    system.set_system_preferences(SystemPreferences::default());
    rig.settle();
    route.set(6);
    rig.settle();
    assert!(rig.frames.wants_frame());
    tree.unmount();
    rig.settle();
    assert!(!rig.frames.wants_frame());
}

#[test]
fn dial_only_changes_selection_and_never_ticks_hidden_or_idle() {
    let mut rig = Rig::new();
    let busy = rig.ui.signal(false);
    let mask = rig.ui.signal(vec![true, false, true]);
    let clicked = Rc::new(RefCell::new(Vec::new()));
    let tree = rig.mount(component({
        let (busy, mask, clicked) = (busy.clone(), mask.clone(), clicked.clone());
        move |cx| {
            let motion = Motion::bind(
                cx,
                cx.state(0u8),
                cx.state(Theme::Dark),
                cx.state(false),
                cx.state(false),
                busy,
            );
            provide(
                motion,
                platter(
                    448.,
                    vec![1024, 0, 1024],
                    mask,
                    "Selected",
                    Some(Rc::new(move |i| clicked.borrow_mut().push(i))),
                )
                .id("dial"),
            )
        }
    }));
    assert!(rig.frames.wants_frame());
    let dial = tree.find("dial").unwrap();
    let rect = rig.ui.scene.borrow().bounds(dial);
    let gesture = |ui: &mut Ui, from: f32, to: f32| {
        let button = PointerButton::Primary;
        let y = rect.y + 224.;
        ui.dispatch(InputEvent::PointerDown {
            x: rect.x + from,
            y,
            button,
        });
        ui.dispatch(InputEvent::PointerUp {
            x: rect.x + to,
            y,
            button,
        });
    };
    gesture(&mut rig.ui, 224., 224.);
    gesture(&mut rig.ui, 384., 64.);
    assert!(clicked.borrow().is_empty());
    gesture(&mut rig.ui, 64., 64.);
    assert_eq!(&*clicked.borrow(), &[2]);
    assert_eq!(
        mask.get(),
        vec![true, false, true],
        "callback owns the selection"
    );
    rig.ui.set_presented(false);
    rig.settle();
    assert!(!rig.frames.wants_frame());
    rig.ui.set_presented(true);
    rig.settle();
    rig.at(9000);
    assert!(!rig.frames.wants_frame());
    mask.set(vec![false, false, true]);
    rig.settle();
    assert!(rig.frames.wants_frame());
    rig.at(9250);
    assert!(!rig.frames.wants_frame());
    assert_eq!(rig.ui.scene.borrow().bounds(dial), rect);
    busy.set(true);
    rig.settle();
    rig.at(12500);
    assert!(rig.frames.wants_frame());
    busy.set(false);
    rig.settle();
    assert!(!rig.frames.wants_frame());
    busy.set(true);
    rig.settle();
    tree.unmount();
    rig.settle();
    assert!(!rig.frames.wants_frame());
}

#[test]
fn remounting_the_same_target_does_not_restart_a_pulse() {
    let mut rig = Rig::new();
    let revision = rig.ui.signal((7u64, 0));
    let tree = rig.mount(component({
        let revision = revision.clone();
        move |cx| {
            let motion = Motion::bind(
                cx,
                cx.state(0u8),
                cx.state(Theme::Dark),
                cx.state(false),
                cx.state(false),
                cx.state(false),
            );
            let content = switch(
                move || revision.get(),
                move |(key, _), _| {
                    column()
                        .child(inspector(div().size(20., 20.), key))
                        .child(review(div().size(20., 20.), key))
                },
            );
            provide(motion, content)
        }
    }));
    assert!(rig.frames.wants_frame());
    rig.at(125);
    revision.set((7, 1));
    rig.settle();
    rig.at(265);
    assert!(
        !rig.frames.wants_frame(),
        "would still be playing if a remount restarted the clock"
    );
    revision.set((8, 2));
    rig.settle();
    assert!(rig.frames.wants_frame());
    revision.set((0, 3));
    rig.settle();
    assert!(!rig.frames.wants_frame());
    revision.set((8, 4));
    rig.settle();
    assert!(
        rig.frames.wants_frame(),
        "reopening a closed panel is a new entrance"
    );
    tree.unmount();
    rig.settle();
    assert!(!rig.frames.wants_frame());
}

#[test]
fn receipt_fade_ends_without_scheduling_a_reader() {
    let mut rig = Rig::new();
    let tree = rig.mount(component(move |cx| {
        let motion = Motion::bind(
            cx,
            cx.state(0u8),
            cx.state(Theme::Dark),
            cx.state(false),
            cx.state(false),
            cx.state(true),
        );
        provide(
            motion,
            reclaimed_platter(448., vec![10, 15, 20], 45, "Processed"),
        )
    }));
    assert!(rig.frames.wants_frame());
    rig.at(450);
    assert!(rig.frames.wants_frame());
    rig.at(910);
    assert!(
        !rig.frames.wants_frame(),
        "receipt must settle even if more work is running"
    );
    tree.unmount();
}
