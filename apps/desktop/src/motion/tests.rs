//! Pure ZGX fixture: no shell, discovery, filesystem, elevation or cleanup.
use super::*;
use std::{cell::RefCell, time::Duration};
use zgx::{
    clock::VirtualClock,
    frame::Frame,
    input::{InputEvent, Key, Modifiers, PointerButton},
    scene::Rect,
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
        Self::at_size(448., 448.)
    }
    fn at_size(width: f32, height: f32) -> Self {
        Self {
            ui: Ui::new(width, height),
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
            let motion = Motion::bind(cx, route, theme, open.clone(), setting, cx.state(false));
            let _help = Reveal::bind(cx, motion.driver.clone(), open);
            let phase = motion.route.clone();
            cx.retain(cx.runtime().effect(move || value.set(phase.get())));
            provide(
                motion,
                row()
                    .child(route_label(text("Test").id("page-title")).size(160., 32.))
                    .child(button().id("target").size(72., 32.)),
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
    rig.at(560);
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
    rig.at(9350);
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
    rig.at(370);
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
fn receipt_dust_ends_without_scheduling_a_reader() {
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
            receipt_platter(
                448.,
                Rc::new(vec![10, 15, 20]),
                Rc::new(vec![
                    ReceiptTile::Removed,
                    ReceiptTile::Unchanged,
                    ReceiptTile::Inactive,
                ]),
                10,
                "Moved",
                false,
                DustTicket::new(true),
            ),
        )
    }));
    assert!(rig.frames.wants_frame());
    rig.at(450);
    assert!(rig.frames.wants_frame());
    rig.at(1800);
    assert!(
        rig.frames.wants_frame(),
        "the dust trail must still be visible"
    );
    rig.at(u64::from(DUST_MS) + 10);
    assert!(
        !rig.frames.wants_frame(),
        "receipt must settle even if inventory refresh is still running"
    );
    tree.unmount();
}

#[test]
fn dust_uses_one_clock_across_remounts_and_never_replays_after_reduction() {
    use zgx::compose::switch;

    let mut rig = Rig::new();
    let key = rig.ui.signal(0_u8);
    let quiet = rig.ui.signal(false);
    let progress = Rc::new(Cell::new(-1.));
    let output = progress.clone();
    let reframe = key.clone();
    let reduce = quiet.clone();
    rig.mount(component(move |cx| {
        let motion = Motion::bind(
            cx,
            cx.state(0u8),
            cx.state(Theme::Dark),
            cx.state(false),
            reduce,
            cx.state(false),
        );
        let ticket = DustTicket::new(true);
        provide(
            motion,
            switch(
                move || reframe.get(),
                move |_, _| {
                    let ticket = ticket.clone();
                    let output = output.clone();
                    component(move |cx| {
                        let (p, mount) = dust_phase(cx, ticket, true);
                        cx.retain(cx.runtime().effect(move || output.set(p.get())));
                        div().size(448., 448.).on_mount(mount)
                    })
                },
            ),
        )
    }));
    assert_eq!(progress.get(), 0.);
    assert!(rig.frames.wants_frame());
    rig.at(u64::from(DUST_MS) / 3);
    let before = progress.get();
    assert!(before > 0.3 && before < 0.4);
    key.set(1);
    rig.settle();
    assert_eq!(
        progress.get(),
        before,
        "a layout/refresh remount cannot replay dust"
    );
    rig.at(u64::from(DUST_MS) * 2 / 3);
    assert!(progress.get() > before);
    quiet.set(true);
    rig.settle();
    assert_eq!(progress.get(), 1.);
    assert!(!rig.frames.wants_frame());
    quiet.set(false);
    key.set(2);
    rig.settle();
    assert_eq!(progress.get(), 1.);
    assert!(!rig.frames.wants_frame());
}

#[test]
fn dust_never_starts_later_for_receipt_first_mounted_below_the_fold() {
    use zgx::compose::switch;
    let mut rig = Rig::new();
    let reveal = rig.ui.signal(false);
    let show = reveal.clone();
    let phase_seen = Rc::new(Cell::new(-1.));
    let output = phase_seen.clone();
    rig.mount(component(move |cx| {
        let motion = Motion::bind(
            cx,
            cx.state(0u8),
            cx.state(Theme::Light),
            cx.state(false),
            cx.state(false),
            cx.state(false),
        );
        let ticket = DustTicket::new(true);
        let top = cx.state(0.);
        provide(
            motion,
            scroll(top).size(448., 448.).child(switch(
                move || show.get(),
                move |is_visible, _| {
                    let ticket = ticket.clone();
                    let output = output.clone();
                    component(move |cx| {
                        let (phase, mount) = dust_phase(cx, ticket, true);
                        cx.retain(cx.runtime().effect(move || output.set(phase.get())));
                        let dial = div().size(448., 448.).shrink_0().on_mount(mount);
                        if is_visible {
                            dial
                        } else {
                            column()
                                .shrink_0()
                                .child(div().h(550.).shrink_0())
                                .child(dial)
                        }
                    })
                },
            )),
        )
    }));
    assert_eq!(phase_seen.get(), 1.);
    assert!(!rig.frames.wants_frame());
    reveal.set(true);
    rig.settle();
    assert_eq!(phase_seen.get(), 1.);
    assert!(!rig.frames.wants_frame());
}

#[test]
fn reduced_motion_and_high_contrast_skip_even_the_first_frame_of_dust() {
    for (setting, theme, prefs) in [
        (true, Theme::Dark, SystemPreferences::default()),
        (false, Theme::HighContrast, SystemPreferences::default()),
        (
            false,
            Theme::Dark,
            SystemPreferences {
                reduced_motion: true,
                ..Default::default()
            },
        ),
        (
            false,
            Theme::Dark,
            SystemPreferences {
                increased_contrast: true,
                ..Default::default()
            },
        ),
    ] {
        let mut rig = Rig::new();
        Themes::of(&rig.ui.runtime).set_system_preferences(prefs);
        let seen = Rc::new(Cell::new(-1.));
        let output = seen.clone();
        rig.mount(component(move |cx| {
            let motion = Motion::bind(
                cx,
                cx.state(()),
                cx.state(theme),
                cx.state(false),
                cx.state(setting),
                cx.state(false),
            );
            provide(
                motion,
                component(move |cx| {
                    let (p, mount) = dust_phase(cx, DustTicket::new(true), true);
                    cx.retain(cx.runtime().effect(move || output.set(p.get())));
                    div().size(300., 300.).on_mount(mount)
                }),
            )
        }));
        assert_eq!(seen.get(), 1.);
        assert!(!rig.frames.wants_frame());
    }
}

#[test]
fn hiding_the_window_settles_running_dust_without_resuming_on_restore() {
    let mut rig = Rig::new();
    let output = Rc::new(Cell::new(-1.));
    let capture = output.clone();
    rig.mount(component(move |cx| {
        let motion = Motion::bind(
            cx,
            cx.state(()),
            cx.state(Theme::Dark),
            cx.state(false),
            cx.state(false),
            cx.state(false),
        );
        provide(
            motion,
            component(move |cx| {
                let (phase, mount) = dust_phase(cx, DustTicket::new(true), true);
                cx.retain(cx.runtime().effect(move || capture.set(phase.get())));
                div().size(230., 230.).on_mount(mount)
            }),
        )
    }));
    assert!(rig.frames.wants_frame());
    rig.at(320);
    assert!(output.get() < 1.);
    rig.ui.set_presented(false);
    rig.settle();
    assert_eq!(output.get(), 1.);
    assert!(!rig.frames.wants_frame());
    rig.ui.set_presented(true);
    rig.settle();
    assert_eq!(output.get(), 1.);
    assert!(!rig.frames.wants_frame());
}

#[test]
fn measured_platter_starts_after_its_first_post_layout_swap() {
    let mut rig = Rig::new();
    let delivered = rig.ui.signal(false);
    let show = delivered.clone();
    let tree = rig.mount(component(move |cx| {
        let motion = Motion::bind(
            cx,
            cx.state(()),
            cx.state(Theme::Dark),
            cx.state(false),
            cx.state(false),
            cx.state(false),
        );
        let content = zgx::compose::switch(
            move || show.get(),
            move |delivered, _| {
                if !delivered {
                    return div().h(40.);
                }
                let ticket = DustTicket::new(true);
                crate::precision_modules::instrument(448., move |diameter| {
                    receipt_platter(
                        diameter,
                        Rc::new(vec![24, 32]),
                        Rc::new(vec![ReceiptTile::Removed, ReceiptTile::Unchanged]),
                        24,
                        "Moved",
                        false,
                        ticket.clone(),
                    )
                })
            },
        );
        provide(
            motion,
            scroll(cx.state(0.))
                .size(448., 448.)
                .child(column().w_full().shrink_0().p(24.).child(content)),
        )
    }));
    assert!(!rig.frames.wants_frame(), "pending job does not animate");
    delivered.set(true);
    rig.settle();
    let rect = rig
        .ui
        .scene
        .borrow()
        .bounds(tree.find("receipt-platter").unwrap());
    assert!(rect.width < 448. && rect.width > 100.);
    assert!(
        rig.frames.wants_frame(),
        "the provisional mount must not consume fresh dust"
    );
    rig.at(450);
    assert!(rig.frames.wants_frame());
    rig.at(u64::from(DUST_MS) + 20);
    assert!(!rig.frames.wants_frame());
}

fn panel_shell(rig: &mut Rig) -> (zgx::compose::ViewHandle, Signal<bool>, Signal<Theme>) {
    use crate::{DesktopData, DesktopModule, precision};
    let route = DesktopModule::Programs;
    let shell = Shell {
        module: rig.ui.signal(route.clone()),
        query: rig.ui.signal(String::new()),
        data: rig.ui.signal(DesktopData::empty()),
        language: "en".into(),
        hidden_modules: Rc::default(),
        theme: rig.ui.signal(Theme::Dark),
        accent: rig.ui.signal(wcleaner_core::settings::AccentColor::Orange),
        help_open: rig.ui.signal(false),
        pattern: rig.ui.signal(precision::Pattern::default()),
        search: precision::ViewRef::default(),
        inventory_view: rig
            .ui
            .signal(wcleaner_core::inventory_view::InventoryViewState::default()),
        synthetic: true,
        elevated: Some(false),
    };
    let open = shell.help_open.clone();
    let theme = shell.theme.clone();
    let quiet = rig.ui.signal(false);
    let tree = rig.mount(component(move |cx| {
        precision::configure(shell.theme.get(), shell.pattern.get(), shell.accent.get());
        let motion = Motion::new(cx, &shell, quiet.clone(), cx.state(false));
        let help = crate::help_content::help_panel(
            crate::module_help_ids(&route),
            &route,
            shell.help_open.clone(),
            cx.state(0.),
            "en",
        );
        let workspace = component(move |cx| {
            precision::work_area(
                cx,
                &route,
                div().id("fixture-programs").w_full().h_full(),
                &[],
                None,
            )
        })
        .grow()
        .min_h(0.);
        provide(
            motion,
            precision::precision_shell(shell, div(), workspace, help),
        )
    }));
    (tree, open, theme)
}

fn rect(rig: &Rig, tree: &zgx::compose::ViewHandle, id: &str) -> Rect {
    let node = tree.find(id).unwrap_or_else(|| panic!("missing {id}"));
    let scene = rig.ui.scene.borrow();
    scene.window_rect(node, scene.bounds(node))
}

fn click(rig: &mut Rig, tree: &zgx::compose::ViewHandle, id: &str) {
    let r = rect(rig, tree, id);
    let (x, y) = (r.x + r.width / 2., r.y + r.height / 2.);
    click_at(rig, x, y);
}

fn click_at(rig: &mut Rig, x: f32, y: f32) {
    let button = PointerButton::Primary;
    rig.ui.dispatch(InputEvent::PointerDown { x, y, button });
    rig.ui.dispatch(InputEvent::PointerUp { x, y, button });
    rig.settle();
}

fn key(rig: &mut Rig, key: Key) {
    rig.ui.dispatch(InputEvent::KeyDown {
        key: key.clone(),
        modifiers: Modifiers::default(),
        repeat: false,
    });
    rig.ui.dispatch(InputEvent::KeyUp {
        key,
        modifiers: Modifiers::default(),
    });
    rig.settle();
}

fn near(a: f32, b: f32) {
    assert!((a - b).abs() <= 1., "{a} did not meet {b}");
}

#[test]
fn toolbar_rail_reverses_in_place_without_a_gap_or_squashed_contents() {
    for (width, expected) in [(720., 64.), (1100., 208.), (1440., 236.), (3440., 236.)] {
        let mut rig = Rig::at_size(width, 800.);
        let (tree, _, _) = panel_shell(&mut rig);
        let nav = tree.find("nav-programs").unwrap();
        let toggle = tree.find("toggle-rail").unwrap();
        let bounds = |rig: &Rig| rect(rig, &tree, "precision-rail-slot");
        let meets = |rig: &Rig| {
            let slot = bounds(rig);
            let rail = rect(rig, &tree, "precision-rail");
            let programs = rect(rig, &tree, "fixture-programs");
            near(rail.width, expected);
            near(rail.x + rail.width, slot.x + slot.width);
            near(programs.x, slot.x + slot.width);
            near(programs.x + programs.width, width);
        };
        near(bounds(&rig).width, expected);
        assert!(rig.ui.input.focus(&rig.ui.scene, Some(toggle)));
        key(&mut rig, Key::Enter);
        near(bounds(&rig).width, expected);
        rig.at(64);
        let middle = bounds(&rig).width;
        assert!(middle > 0. && middle < expected);
        meets(&rig);
        assert!(rig.ui.scene.borrow().inert_around(nav).is_some());
        assert_eq!(rig.ui.input.focused(), Some(toggle));
        click(&mut rig, &tree, "toggle-rail");
        near(bounds(&rig).width, middle);
        rig.at(112);
        assert!(bounds(&rig).width > middle);
        meets(&rig);
        rig.at(365);
        near(bounds(&rig).width, expected);
        assert!(rig.ui.scene.borrow().inert_around(nav).is_none());
        click(&mut rig, &tree, "toggle-rail");
        rig.at(665);
        near(bounds(&rig).width, 0.);
        meets(&rig);
        assert!(!rig.frames.wants_frame());
    }
}

#[test]
fn help_f1_escape_and_backdrop_slide_and_restore_focus_while_rail_also_moves() {
    let mut rig = Rig::at_size(1440., 900.);
    let (tree, open, _) = panel_shell(&mut rig);
    let toggle = tree.find("toggle-help").unwrap();
    let face = |rig: &Rig| rect(rig, &tree, "help-drawer");
    assert!(rig.ui.input.focus_scope().is_none());
    click(&mut rig, &tree, "toggle-rail");
    assert!(rig.ui.input.focus(&rig.ui.scene, Some(toggle)));
    click(&mut rig, &tree, "toggle-help");
    assert!(open.get());
    assert!(rig.ui.input.focus_scope().is_some());
    near(face(&rig).x, 1440.);
    rig.at(72);
    let x = face(&rig).x;
    assert!(x > 892. && x < 1440., "{x}");
    assert!((0. ..236.).contains(&rect(&rig, &tree, "precision-rail-slot").width));
    key(&mut rig, Key::Escape);
    assert!(!open.get());
    near(face(&rig).x, x);
    rig.at(100);
    let exiting = face(&rig).x;
    assert!(exiting > x && exiting < 1440., "{exiting}");
    key(&mut rig, Key::Function(1));
    assert!(open.get(), "F1 reverses Help while it owns modal focus");
    near(face(&rig).x, exiting);
    rig.at(410);
    assert!(open.get());
    near(face(&rig).x, 892.);
    near(rect(&rig, &tree, "precision-rail-slot").width, 0.);
    click_at(&mut rig, 100., 460.);
    assert!(!open.get());
    assert!(
        rig.ui.input.focus_scope().is_some(),
        "the fading drawer still shields the workspace"
    );
    near(face(&rig).x, 892.);
    rig.at(480);
    assert!(face(&rig).x > 892. && face(&rig).x < 1440.);
    rig.at(780);
    assert!(rig.ui.input.focus_scope().is_none());
    assert_eq!(rig.ui.input.focused(), Some(toggle));
    assert!(!rig.frames.wants_frame());
}

#[test]
fn both_left_and_right_panels_finish_immediately_in_quiet_modes() {
    let mut rig = Rig::at_size(520., 600.);
    let (tree, open, theme) = panel_shell(&mut rig);
    let sys = Themes::of(&rig.ui.runtime);
    sys.set_system_preferences(SystemPreferences {
        reduced_motion: true,
        ..Default::default()
    });
    rig.settle();
    click(&mut rig, &tree, "toggle-rail");
    near(rect(&rig, &tree, "precision-rail-slot").width, 0.);
    click(&mut rig, &tree, "toggle-help");
    assert!(open.get());
    near(rect(&rig, &tree, "help-drawer").x, 0.);
    assert!(!rig.frames.wants_frame());
    key(&mut rig, Key::Escape);
    assert!(!open.get());
    assert!(rig.ui.input.focus_scope().is_none());
    sys.set_system_preferences(SystemPreferences::default());
    theme.set(Theme::HighContrast);
    rig.settle();
    click(&mut rig, &tree, "toggle-rail");
    near(rect(&rig, &tree, "precision-rail-slot").width, 64.);
    click(&mut rig, &tree, "toggle-help");
    assert!(open.get());
    assert!(!rig.frames.wants_frame());
}
