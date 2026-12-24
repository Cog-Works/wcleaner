//! The Sunrise window: a halftone backdrop, tabs in the title bar, one
//! floating panel per tool and a floating action bar. Search is mounted outside
//! the content switch so filtering 10,000 virtual rows cannot replace the
//! editor or lose IME focus.
use super::{
    Pattern, Viewport, backdrop, bottom_edge, colors, configure, control, heading, icon, launcher,
    palette, phrase, space,
};
use crate::{DesktopData, DesktopModule, scaled_font};
use std::{cell::RefCell, rc::Rc, sync::Arc};
use wcleaner_core::{
    resources::tr,
    settings::{AccentColor, Theme},
};
use zgx::{
    compose::{prelude::*, switch_keeping_focus},
    container_query::Query,
    reactive::Signal,
    scene::{BoxShadow, Transform},
    semantics::Role,
};

pub(crate) type ViewRef = Rc<RefCell<Option<zgx::compose::NodeHandle>>>;

#[derive(Clone)]
pub(crate) struct Shell {
    pub module: Signal<DesktopModule>,
    pub query: Signal<String>,
    pub home_query: Signal<String>,
    pub status: Signal<String>,
    pub advisories: Rc<Vec<String>>,
    pub data: Signal<DesktopData>,
    pub language: Rc<str>,
    pub hidden_modules: Rc<Vec<String>>,
    /// Already resolved, including any system appearance preferences.
    pub theme: Signal<Theme>,
    pub accent: Signal<AccentColor>,
    pub help_open: Signal<bool>,
    pub actions_open: Signal<bool>,
    pub pattern: Signal<Pattern>,
    pub search: ViewRef,
    pub home_search: ViewRef,
    pub inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,
    pub focused_program: Signal<Option<String>>,
    pub synthetic: bool,
    pub elevated: Option<bool>,
}

impl Shell {
    pub(super) fn appearance(&self) -> (Theme, Pattern, AccentColor) {
        (self.theme.get(), self.pattern.get(), self.accent.get())
    }

    /// Synthetic data only ever shows Programs.
    pub(super) fn route(&self) -> DesktopModule {
        if self.synthetic {
            DesktopModule::Programs
        } else {
            self.module.get()
        }
    }

    pub(super) fn shows(&self, item: &Item) -> bool {
        if self.synthetic {
            return item.0 == DesktopModule::Programs;
        }
        !self.hidden_modules.iter().any(|hidden| hidden == item.1)
    }

    pub(super) fn open(&self, module: DesktopModule) {
        self.help_open.set(false);
        self.module.set(module);
    }

    #[cfg(test)]
    pub(crate) fn sample(ui: &zgx::widgets::Ui, module: DesktopModule, synthetic: bool) -> Self {
        Self {
            module: ui.signal(module),
            query: ui.signal(String::new()),
            home_query: ui.signal(String::new()),
            status: ui.signal(String::new()),
            advisories: Rc::default(),
            data: ui.signal(DesktopData::empty()),
            language: "en".into(),
            hidden_modules: Rc::default(),
            theme: ui.signal(Theme::Dark),
            accent: ui.signal(AccentColor::Orange),
            help_open: ui.signal(false),
            actions_open: ui.signal(false),
            pattern: ui.signal(Pattern::default()),
            search: ViewRef::default(),
            home_search: ViewRef::default(),
            inventory_view: ui.signal(Default::default()),
            focused_program: ui.signal(None),
            synthetic,
            elevated: Some(false),
        }
    }
}

const COMPACT_WIDTH: f32 = 980.;
fn compact() -> Query {
    Query::new().max_w(COMPACT_WIDTH.max(scaled_font(820.)))
}
fn tight() -> Query {
    Query::new().max_w(760_f32.max(scaled_font(640.)))
}

fn wordmark() -> View {
    let logo = SvgData::new(include_bytes!("sweep.svg").to_vec()).expect("bundled Sweep mark");
    row()
        .shrink_0()
        .items_center()
        .gap(space::RELATED)
        .child(
            svg("", Arc::new(logo))
                .size(28., 28.)
                .shrink_0()
                .accessible_hidden()
                .pointer_events(false),
        )
        .child(
            text("WCleaner")
                // Branding, unlike the surrounding interface, retains its face.
                .font_family(FontFamily::from(crate::UI_SANS))
                .font_weight(600)
                .text_size(scaled_font(17.))
                .text_color(rgb(colors().primary))
                .letter_spacing(-0.5)
                .truncate()
                .min_w(0.)
                .when_container(compact(), |s| s.hidden()),
        )
}

fn search_box(shell: &Shell, module: &DesktopModule) -> View {
    let c = colors();
    let focus = shell.search.clone();
    let lang = &shell.language;
    let name = active_label(lang, module);
    let prompt = if lang.starts_with("de") {
        format!("{name} durchsuchen")
    } else {
        format!("Search {}", name.to_lowercase())
    };
    row()
        .grow()
        .flex_basis(0.)
        .min_w(scaled_font(88.))
        .items_center()
        .relative()
        .child(
            text_input(tr(lang, "action.search"), shell.query.clone())
                .id("precision-search")
                .shortcut("Ctrl+F")
                .on_mount(move |handle| *focus.borrow_mut() = Some(handle))
                .placeholder(prompt)
                .text_wrap(false)
                .placeholder_color(rgb(c.muted))
                .w_full()
                .min_w(0.)
                .h(scaled_font(26.).max(36.))
                .rounded(8.)
                .text_color(rgb(c.primary))
                .text_size(scaled_font(14.))
                .pl(space::GUTTER)
                .pr(space::RELATED)
                .py(space::TIGHT)
                .bg(rgba(0))
                .border(1.)
                .border_color(if c.contrast() { rgb(c.border) } else { rgba(0) })
                .focus(move |s| s.border_color(rgb(c.accent))),
        )
        .child(icon("search", c.muted, 16.).absolute().left(space::GROUP))
}

/// A quiet button whose label may be hidden, but is always named.
pub(super) fn ghost(label: &str) -> View {
    let c = colors();
    button()
        .accessible_label(label)
        .h(36.)
        .min_w(36.)
        .px(space::RELATED)
        .flex_row()
        .items_center()
        .justify_center()
        .gap(space::RELATED)
        .shrink_0()
        .bg(rgba(0))
        .rounded(8.)
        .border(0.)
        .hover(move |s| s.bg(rgb(c.hover)))
        .active(move |s| s.bg(rgb(c.selected)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .disabled_style(|s| s.opacity(0.58))
}

pub(crate) fn active_label(language: &str, module: &DesktopModule) -> String {
    if *module == DesktopModule::Home {
        return phrase(language, "Home", "Start").to_owned();
    }
    let id = SECTIONS
        .iter()
        .flat_map(|group| group.2)
        .find(|item| &item.0 == module)
        .map_or("settings", |item| item.1);
    module_label(language, id)
}

fn section_of(module: &DesktopModule) -> Option<usize> {
    if *module == DesktopModule::Settings {
        return Some(SECTIONS.len() - 1);
    }
    SECTIONS
        .iter()
        .position(|section| section.2.iter().any(|item| &item.0 == module))
}

/// The dark or light plate shared by the tabs, the panel and the action bar.
pub(super) fn plate(radius: f32) -> View {
    let c = colors();
    let plate = row()
        .bg(rgb(c.panel))
        .border(1.)
        .border_color(rgb(c.border))
        .rounded(radius);
    if c.contrast() {
        return plate;
    }
    plate.shadow(BoxShadow {
        color: rgba(if c.is_light() { 0x3a240f26 } else { 0x0000008c }),
        offset: Transform { x: 0., y: 12. },
        blur_radius: 18.,
        spread: 0.,
    })
}

fn tabs(shell: &Shell, active: &DesktopModule) -> View {
    let c = colors();
    let lang = &shell.language;
    let current = section_of(active);
    let tab = |id: &str, label: &str, glyph: &str, selected: bool| {
        ghost(label)
            .id(format!("tab-{id}"))
            .h(scaled_font(24.).max(32.))
            .px(space::GROUP)
            .role(Role::Tab)
            .selected_when(move || selected)
            .bg(if selected { rgb(c.selected) } else { rgba(0) })
            .child(
                icon(glyph, if selected { c.primary } else { c.secondary }, 16.)
                    .hidden()
                    .when_container(tight(), |s| s.flex()),
            )
            .child(
                text(label.to_owned())
                    .text_size(scaled_font(13.))
                    .font_weight(500)
                    .text_color(rgb(if selected { c.primary } else { c.secondary }))
                    .when_container(tight(), |s| s.hidden()),
            )
    };
    let home = shell.clone();
    let mut bar = plate(11.)
        .id("precision-tabs")
        .role(Role::TabList)
        .accessible_label(phrase(lang, "Sections", "Bereiche"))
        .shrink_0()
        .items_center()
        .gap(space::TIGHT)
        .p(3.)
        .child(
            tab(
                "home",
                phrase(lang, "Home", "Start"),
                "house",
                *active == DesktopModule::Home,
            )
            .disabled(shell.synthetic)
            .on_click(move || home.open(DesktopModule::Home)),
        );
    for (index, (en, de, items)) in SECTIONS.iter().enumerate() {
        let first = items.iter().find(|item| shell.shows(item));
        // Settings can't be hidden, so its section always has somewhere to go.
        let target = match first {
            Some(item) => item.0.clone(),
            None if index == SECTIONS.len() - 1 && !shell.synthetic => DesktopModule::Settings,
            None => continue,
        };
        let shell = shell.clone();
        let selected = current == Some(index);
        bar = bar.child(
            tab(items[0].1, phrase(lang, en, de), items[0].4, selected).on_click(move || {
                if !selected {
                    shell.open(target.clone());
                }
            }),
        );
    }
    bar
}

fn title_bar(shell: &Shell, cancel: View) -> View {
    let watch = shell.clone();
    let mark = switch_keeping_focus(
        move || watch.appearance(),
        |(theme, pattern, accent), _| {
            configure(theme, pattern, accent);
            wordmark()
        },
    );
    let watch = shell.clone();
    let nav = shell.clone();
    let middle = switch_keeping_focus(
        move || (watch.appearance(), watch.route()),
        move |((theme, pattern, accent), route), _| {
            configure(theme, pattern, accent);
            tabs(&nav, &route)
        },
    );
    let watch = shell.clone();
    let end = shell.clone();
    let tools = switch_keeping_focus(
        move || (watch.appearance(), watch.route()),
        move |((theme, pattern, accent), route), _| {
            configure(theme, pattern, accent);
            let c = colors();
            let lang = &end.language;
            let settings = end.clone();
            let help = end.help_open.clone();
            let selected = route == DesktopModule::Settings;
            row()
                .shrink_0()
                .items_center()
                .gap(space::TIGHT)
                .child(
                    ghost(&tr(lang, "nav.settings"))
                        .id("nav-settings")
                        .selected_when(move || selected)
                        .disabled(end.synthetic)
                        .child(icon(
                            "settings",
                            if selected { c.primary } else { c.secondary },
                            17.,
                        ))
                        .on_click(move || settings.open(DesktopModule::Settings))
                        .tooltip(tr(lang, "nav.settings")),
                )
                .child(
                    ghost(phrase(lang, "Help & shortcuts", "Hilfe & Tastenkürzel"))
                        .id("toggle-help")
                        .shortcut("F1")
                        .child(icon("circle-question-mark", c.secondary, 17.))
                        .on_click(move || {
                            help.set(!help.get());
                        }),
                )
        },
    );
    row()
        .id("precision-header")
        .window_drag()
        .w_full()
        .h(space::CAPTION_HEIGHT)
        .shrink_0()
        .items_center()
        .gap(space::RELATED)
        .pl(space::PAGE)
        .pr(space::CAPTION_BUTTONS)
        .when_container(compact(), |s| s.pl(space::PANEL))
        .child(
            // As wide as the tools and the caption buttons, so that the tabs
            // are in the middle of the window whenever there is room.
            row()
                .grow()
                .flex_basis(space::CAPTION_BUTTONS)
                .min_w(0.)
                .items_center()
                .child(mark),
        )
        .child(middle)
        .child(
            row()
                .grow()
                .flex_basis(0.)
                .items_center()
                .justify_end()
                .gap(space::RELATED)
                .child(cancel)
                .child(tools),
        )
}

/// Back, the current tool, its search and the other tools of its section.
fn panel_header(shell: &Shell) -> View {
    let watch = shell.clone();
    let start = shell.clone();
    let lead = switch_keeping_focus(
        move || (watch.appearance(), watch.route()),
        move |((theme, pattern, accent), route), _| {
            configure(theme, pattern, accent);
            let c = colors();
            let back = start.clone();
            let label = phrase(&start.language, "Back to Home", "Zurück zum Start");
            row()
                .shrink_0()
                .items_center()
                .gap(space::GROUP)
                .child(
                    ghost(label)
                        .id("panel-back")
                        .size(32., 32.)
                        .min_w(32.)
                        .p(0.)
                        .bg(rgb(c.elevated))
                        .disabled(start.synthetic)
                        .child(icon("chevron-left", c.secondary, 17.))
                        .on_click(move || back.open(DesktopModule::Home))
                        .tooltip(label),
                )
                .child(crate::motion::route_label(
                    heading(active_label(&start.language, &route), 19.)
                        .id("panel-title")
                        .heading(1)
                        .shrink_0(),
                ))
                .child(
                    div()
                        .w(1.)
                        .h(20.)
                        .shrink_0()
                        .bg(rgb(c.border))
                        .accessible_hidden(),
                )
        },
    );
    let watch = shell.clone();
    let search = shell.clone();
    let filter = switch_keeping_focus(
        move || (watch.appearance(), watch.route()),
        move |((theme, pattern, accent), route), _| {
            configure(theme, pattern, accent);
            search_box(&search, &route)
        },
    );
    let watch = shell.clone();
    let nav = shell.clone();
    let siblings = switch_keeping_focus(
        move || {
            (
                watch.appearance(),
                watch.route(),
                watch.data.get(),
                watch.inventory_view.get(),
            )
        },
        move |((theme, pattern, accent), route, data, view), _| {
            configure(theme, pattern, accent);
            siblings(&nav, &route, &data, &view)
        },
    );
    let paint = shell.clone();
    row()
        .id("panel-header")
        .w_full()
        .min_h(scaled_font(44.).max(60.))
        .shrink_0()
        .items_center()
        .gap(space::GROUP)
        .px(space::PANEL)
        .when_container(tight(), |s| s.gap(space::RELATED).px(space::GROUP))
        .border_edges(bottom_edge())
        .reactive_style(move || {
            let (theme, _, accent) = paint.appearance();
            Styles::new().border_color(rgb(palette(theme, accent).border))
        })
        .child(lead)
        .child(filter)
        .child(siblings)
}

fn siblings(
    shell: &Shell,
    active: &DesktopModule,
    data: &DesktopData,
    view: &wcleaner_core::inventory_view::InventoryViewState,
) -> View {
    let c = colors();
    let mut group = row().shrink_0().items_center().gap(space::TIGHT);
    let Some(section) = section_of(active) else {
        return group;
    };
    for item in SECTIONS[section].2 {
        if !shell.shows(item) {
            continue;
        }
        let selected = &item.0 == active;
        let ink = if selected { c.primary } else { c.secondary };
        let mut label = module_label(&shell.language, item.1);
        if let Some(count) = module_count(&item.0, data, view) {
            label = format!("{label}  {count}");
        }
        let shell = shell.clone();
        group = group.child(
            ghost(&tr(&shell.language, item.2))
                .id(format!("nav-{}", item.1))
                .selected_when(move || selected)
                .bg(if selected { rgb(c.selected) } else { rgba(0) })
                .h(32.)
                .child(icon(item.4, ink, 15.))
                .child(
                    text(label)
                        .text_size(scaled_font(13.))
                        .font_weight(500)
                        .text_color(rgb(ink))
                        .when_container(compact(), |s| s.hidden()),
                )
                .on_click(move || shell.open(item.0.clone())),
        );
    }
    group
}

pub(super) fn key_cap(label: &str, ink: u32) -> View {
    text(label.to_owned())
        .text_size(scaled_font(11.))
        .font_weight(500)
        .text_color(rgb(ink))
        .px(5.)
        .line_height(scaled_font(18.))
        .rounded(4.)
        .border(1.)
        .border_color(rgb(ink))
        .opacity(0.8)
        .shrink_0()
        .pointer_events(false)
        .accessible_hidden()
}

/// A button for the action bar, with its shortcut drawn as key caps.
pub(crate) fn bar_button(label: &str, keys: &[&str], accent: bool) -> View {
    let c = colors();
    let ink = if accent { c.on_accent() } else { c.primary };
    let mut face = if accent {
        control(label, true)
    } else {
        ghost(label)
    }
    .min_h(scaled_font(26.).max(36.))
    .px(space::GROUP)
    .shrink_0()
    .child(
        text(label.to_owned())
            .text_size(scaled_font(13.))
            .font_weight(600)
            .text_color(rgb(ink)),
    );
    for key in keys {
        face = face.child(
            key_cap(key, if accent { ink } else { c.muted })
                .when_container(compact(), |s| s.hidden()),
        );
    }
    face
}

/// Where the current step is explained and continued. `summary` is a status,
/// never a claim about work that has not been verified.
pub(crate) fn action_bar(
    summary: String,
    actions: Signal<bool>,
    language: &str,
    buttons: Vec<View>,
) -> View {
    let c = colors();
    let mut bar = plate(14.)
        .id("precision-actions")
        .role(Role::Toolbar)
        .max_w(scaled_font(780.).max(780.))
        .w_full()
        .min_h(scaled_font(40.).max(54.))
        .items_center()
        .gap(space::RELATED)
        .pl(space::PANEL)
        .pr(space::RELATED)
        .py(space::RELATED)
        .child(
            text(summary)
                .id("action-summary")
                .role(Role::Status)
                .text_size(scaled_font(13.))
                .text_color(rgb(c.secondary))
                .grow()
                .flex_basis(0.)
                .min_w(0.)
                .truncate(),
        );
    let mut buttons = buttons.into_iter();
    let last = buttons.next_back();
    for item in buttons {
        bar = bar.child(item);
    }
    bar = bar.child(
        bar_button(
            phrase(language, "Actions", "Aktionen"),
            &["Ctrl", "K"],
            false,
        )
        .id("open-actions")
        .shortcut("Ctrl+K")
        .on_click(move || {
            actions.set(true);
        }),
    );
    if let Some(last) = last {
        bar = bar.child(last);
    }
    bar
}

pub(super) fn module_count(
    module: &DesktopModule,
    data: &DesktopData,
    view_state: &wcleaner_core::inventory_view::InventoryViewState,
) -> Option<usize> {
    Some(match module {
        DesktopModule::Programs => data
            .entries
            .iter()
            .filter(|entry| {
                (view_state.include_hidden || !entry.hidden)
                    && (view_state.include_system || !entry.system_component)
            })
            .count(),
        DesktopModule::WindowsApps => data.windows_apps.len(),
        DesktopModule::JunkFiles => data.junk_inventory.rows.len(),
        DesktopModule::BrowserExtensions => data.browser_inventory.extensions.len(),
        DesktopModule::TraceLogs => data.trace_logs.len(),
        _ => return None,
    })
}

/// Module, settings id, accessible name, visible name and icon.
pub(super) struct Item(
    pub DesktopModule,
    pub &'static str,
    pub &'static str,
    pub &'static str,
    pub &'static str,
);
pub(super) type Section = (&'static str, &'static str, &'static [Item]);

pub(super) const SECTIONS: [Section; 4] = [
    (
        "Cleanup",
        "Bereinigung",
        &[
            Item(
                DesktopModule::JunkFiles,
                "junk-files",
                "nav.junk-files",
                "Junk Files",
                "trash-2",
            ),
            Item(
                DesktopModule::BrowserCleaner,
                "browser-cleaner",
                "nav.browser-cleaner",
                "Browser Cleaner",
                "globe",
            ),
            Item(
                DesktopModule::BrowserExtensions,
                "browser-extensions",
                "nav.browser-extensions",
                "Extensions",
                "puzzle",
            ),
        ],
    ),
    (
        "Uninstall",
        "Deinstallieren",
        &[
            Item(
                DesktopModule::Programs,
                "programs",
                "nav.programs",
                "Programs",
                "blocks",
            ),
            Item(
                DesktopModule::Hunter,
                "hunter",
                "nav.hunter",
                "Hunter Mode",
                "crosshair",
            ),
            Item(
                DesktopModule::WindowsApps,
                "windows-apps",
                "nav.windows-apps",
                "Windows Apps",
                "layout-grid",
            ),
        ],
    ),
    (
        "System",
        "System",
        &[
            Item(
                DesktopModule::Autoruns,
                "autoruns",
                "nav.autoruns",
                "Autoruns",
                "zap",
            ),
            Item(
                DesktopModule::Tools,
                "windows-tools",
                "nav.windows-tools",
                "Windows Tools",
                "wrench",
            ),
            Item(
                DesktopModule::TraceLogs,
                "trace-logs",
                "nav.trace-logs",
                "Trace Logs",
                "scan-line",
            ),
        ],
    ),
    (
        "Safety",
        "Schutz",
        &[
            Item(
                DesktopModule::Backups,
                "backups",
                "nav.backups",
                "Backup Manager",
                "archive-restore",
            ),
            Item(
                DesktopModule::OperationHistory,
                "history",
                "nav.operation-history",
                "Operation History",
                "history",
            ),
        ],
    ),
];

pub(crate) fn module_name(route: &DesktopModule, language: &str) -> String {
    SECTIONS
        .iter()
        .flat_map(|section| section.2)
        .find(|item| item.0 == *route)
        .map_or_else(
            || module_label(language, "settings"),
            |item| module_label(language, item.1),
        )
}

pub(crate) fn module_label(language: &str, id: &str) -> String {
    if id == "settings" {
        return tr(language, "nav.settings");
    }
    let item = SECTIONS
        .iter()
        .flat_map(|section| section.2)
        .find(|item| item.1 == id);
    item.map_or_else(
        || id.to_owned(),
        |item| phrase(language, item.3, &tr(language, item.2)).to_owned(),
    )
}

/// Keep notices and prose at reading width. Multi-pane workspaces distribute
/// the entire client area among the list, inspector and action surfaces.
pub(crate) fn work_area(
    cx: &Context,
    module: &DesktopModule,
    page: View,
    advisories: &[String],
    status: Option<&str>,
) -> View {
    let limit = 1920_f32.max(scaled_font(1920.));
    let reading_column = || {
        column()
            .w_full()
            .min_w(0.)
            .max_w(limit)
            .align_self(zgx::scene::Align::Center)
    };
    let mut area = column().w_full().h_full().min_w(0.).min_h(0.);
    if !advisories.is_empty() || status.is_some() {
        let c = colors();
        // Allow large type and multiple diagnostics to wrap without pushing
        // the module's own scrolling and controls out of the window.
        let mut notices = scroll(cx.state(0.))
            .id("precision-feedback")
            .w_full()
            .min_w(0.)
            .max_h_percent(35.)
            .shrink_0()
            .scrollbar(true)
            .scrollbar_style(super::rail())
            .bg(rgb(c.elevated));
        for message in advisories.iter().map(String::as_str).chain(status) {
            notices = notices.child(
                column()
                    .w_full()
                    .shrink_0()
                    .container()
                    .border_edges(bottom_edge())
                    .border_color(rgb(c.border))
                    .child(
                        reading_column()
                            .px(space::GUTTER)
                            .py(space::RELATED)
                            .when_container(Query::new().max_w(scaled_font(824.)), |s| {
                                s.px(space::PANEL)
                            })
                            .child(
                                text(message.to_owned())
                                    .role(zgx::semantics::Role::Status)
                                    .text_color(rgb(c.primary))
                                    .text_wrap(true)
                                    .w_full()
                                    .text_size(scaled_font(12.)),
                            ),
                    ),
            );
        }
        area = area.child(notices);
    }
    let body = match module {
        DesktopModule::Programs | DesktopModule::JunkFiles => column().w_full().min_w(0.),
        _ => reading_column(),
    };
    area.child(
        body.grow()
            .flex_basis(0.)
            .min_h(0.)
            .overflow_hidden()
            .child(page),
    )
}

pub(crate) fn precision_shell(
    shell: Shell,
    refresh: View,
    content: View,
    bar: View,
    help: View,
) -> View {
    component(move |cx| {
        let viewport = Viewport(cx.state((0_f32, 0_f32)));
        let scale = cx.state(1_f32);
        let paint = shell.clone();
        let sky_size = Viewport(viewport.0.clone());
        let sky_scale = scale.clone();
        let sky = switch(
            move || (paint.theme.get(), paint.accent.get()),
            move |(theme, accent), _| {
                configure(theme, Pattern::default(), accent);
                backdrop::sunrise(&sky_size, sky_scale.clone())
            },
        );

        let paint = shell.clone();
        let panel = column()
            .id("precision-panel")
            .w_full()
            .grow()
            .flex_basis(0.)
            .min_h(0.)
            .container()
            .overflow_hidden()
            .rounded(16.)
            .border(1.)
            .reactive_style(move || {
                let (theme, _, accent) = paint.appearance();
                let c = palette(theme, accent);
                Styles::new()
                    .bg(rgb(c.panel))
                    .border_color(rgb(c.border))
                    .shadow(BoxShadow {
                        color: rgba(match () {
                            () if c.contrast() => 0,
                            () if c.is_light() => 0x3a240f30,
                            () => 0x000000a6,
                        }),
                        offset: Transform { x: 0., y: 16. },
                        blur_radius: 26.,
                        spread: 0.,
                    })
            })
            .child(panel_header(&shell))
            .child(content.w_full());
        let route = shell.clone();
        let shown = shell.clone();
        let workspace = column()
            .id("precision-workspace")
            .w_full()
            .h_full()
            .min_h(0.)
            .items_center()
            .gap(space::GROUP)
            .px_percent(7.)
            .pt(space::TIGHT)
            .pb(space::PANEL)
            .when_container(Query::new().max_w(1240.), |s| s.px(space::PAGE))
            .when_container(compact(), |s| {
                s.px(space::RELATED).gap(space::RELATED).pb(space::RELATED)
            })
            .child(panel)
            .child(bar)
            // The tool behind Home keeps its scroll position and search box,
            // but nothing in it can be seen or reached.
            .reactive_style(move || {
                let home = shown.route() == DesktopModule::Home;
                Styles::new().opacity(if home { 0. } else { 1. })
            });
        let workspace = crate::motion::gated_input(
            workspace,
            move || route.route() != DesktopModule::Home,
            false,
        );

        let watch = shell.clone();
        let start = shell.clone();
        let home = switch(
            move || (watch.route() == DesktopModule::Home).then(|| watch.appearance()),
            move |shown, _| match shown {
                Some((theme, pattern, accent)) => {
                    configure(theme, pattern, accent);
                    launcher::home(&start)
                }
                None => div().hidden(),
            },
        );

        let measured = viewport.0.clone();
        let runtime = cx.runtime();
        let paint = shell.clone();
        let window = column()
            .on_mount(move |node| {
                if let Some(size) = node.observe_size() {
                    let watched = node.clone();
                    node.retain(runtime.effect(move || {
                        measured.set(size.get());
                        // Moving to another display changes both together.
                        if let Some(scene) = watched.scene() {
                            let current = scene.borrow().pixel_scale();
                            if scale.with_untracked(|scale| *scale != current) {
                                scale.set(current);
                            }
                        }
                    }));
                }
            })
            .w_full()
            .h_full()
            .container()
            .relative()
            .min_w(0.)
            .min_h(0.)
            .overflow_hidden()
            .font_family(zgx::theme::tok::FONT_SANS)
            .reactive_style(move || {
                let (theme, _, accent) = paint.appearance();
                let c = palette(theme, accent);
                Styles::new().bg(rgb(c.canvas)).text_color(rgb(c.primary))
            })
            .child(sky)
            .child(title_bar(&shell, refresh))
            .child(
                column()
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .min_h(0.)
                    .relative()
                    .child(workspace)
                    .child(home)
                    // A modal already mounts a zero-size out-of-flow owner.
                    // Styling it absolute here would remove the actual drawer
                    // from the portal's right-edge width calculation.
                    .child(help),
            );
        provide(viewport, window)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zgx::widgets::Ui;

    #[test]
    fn existing_interface_font_choices_restyle_the_mounted_shell_and_search() {
        use wcleaner_core::settings::{UiFontFamily, UiSettings};
        use zgx::scene::{NodeId, NodeKind, Scene};

        fn painted_query(scene: &Scene, id: NodeId) -> Option<NodeId> {
            if matches!(scene.kind(id), NodeKind::Text { text, .. } if text.as_ref() == "Werkzeug 安装")
            {
                return Some(id);
            }
            scene
                .children(id)
                .iter()
                .find_map(|id| painted_query(scene, *id))
        }

        let mut ui = Ui::new(1440., 900.);
        crate::register_font_themes(ui.theme());
        let theme = ui.signal(Theme::Light);
        let accent = AccentColor::Orange;
        let query = ui.signal("Werkzeug 安装".to_owned());
        let themes = ui.theme().clone();
        let apply = |appearance, family| {
            if theme.with_untracked(|current| *current != appearance) {
                theme.set(appearance);
            }
            themes
                .set(&crate::zgx_font_theme_name(appearance, family, accent))
                .unwrap();
        };
        apply(Theme::Light, UiSettings::default().font_family);
        let shell = Shell {
            query: query.clone(),
            language: "de".into(),
            theme: theme.clone(),
            ..Shell::sample(&ui, DesktopModule::Programs, true)
        };
        let content = column()
            .child(super::super::heading("Installierte Programme", 32.).id("sample-heading"))
            .child(text("Programme durchsuchen").id("sample-body"))
            .child(
                super::super::mono(r"C:\Programme\Werkzeug", 12., colors().secondary)
                    .id("sample-path"),
            );
        let mounted = ui.mount(precision_shell(
            shell,
            div(),
            content,
            div(),
            div().hidden(),
        ));
        let mut last_search = mounted.find("precision-search").unwrap();
        let mut last_appearance = Theme::Light;
        assert!(ui.input.focus(&ui.scene, Some(last_search)));
        for (appearance, family, expected) in [
            (
                Theme::Light,
                UiSettings::default().font_family,
                FontFamily::from("Geist"),
            ),
            (
                Theme::Light,
                UiFontFamily::SegoeUi,
                FontFamily::from("Segoe UI"),
            ),
            (
                Theme::HighContrast,
                UiFontFamily::Georgia,
                FontFamily::from("Georgia"),
            ),
            (
                Theme::Dark,
                UiFontFamily::Consolas,
                FontFamily::from("Consolas"),
            ),
            (Theme::Light, UiFontFamily::Serif, FontFamily::Serif),
            (Theme::Light, UiFontFamily::Monospace, FontFamily::Monospace),
            (
                Theme::Light,
                UiFontFamily::System,
                FontFamily::from("Geist"),
            ),
        ] {
            apply(appearance, family);
            for _ in 0..4 {
                ui.prepare_frame();
                ui.scene.borrow_mut().flush();
            }
            let search = mounted.find("precision-search").unwrap();
            let scene = ui.scene.borrow();
            for id in ["sample-heading", "sample-body"] {
                assert_eq!(
                    scene.font(mounted.find(id).unwrap()).family,
                    expected,
                    "{id}"
                );
            }
            assert_eq!(
                scene.font(painted_query(&scene, search).unwrap()).family,
                expected,
                "search input font",
            );
            assert_eq!(
                scene.font(mounted.find("sample-path").unwrap()).family,
                FontFamily::from("Geist Mono"),
            );
            drop(scene);
            if appearance == last_appearance {
                // A font-only change should not replace the focused editor.
                assert_eq!(search, last_search);
                assert_eq!(ui.input.focused(), Some(search));
            } else {
                // Colour changes separately rebuild the toolbar.
                let _ = ui.input.focus(&ui.scene, Some(search));
            }
            last_search = search;
            last_appearance = appearance;
            assert_eq!(query.get(), "Werkzeug 安装");
        }
    }

    #[test]
    fn feedback_fills_the_pane_and_only_reading_pages_are_width_limited() {
        for (width, height, module) in [
            (3440., 1440., DesktopModule::JunkFiles),
            (3440., 1440., DesktopModule::Programs),
            (3440., 1440., DesktopModule::Settings),
            (1440., 900., DesktopModule::Programs),
            (640., 480., DesktopModule::JunkFiles),
        ] {
            let prose = module == DesktopModule::Settings;
            let mut ui = Ui::new(width, height);
            let shell = Shell::sample(&ui, module.clone(), false);
            let visible = ui.signal(true);
            let show = visible.clone();
            let route = switch_keeping_focus(
                move || show.get(),
                move |show, cx| {
                    work_area(
                        cx,
                        &module,
                        div().id("test-module").w_full().h_full(),
                        &[],
                        show.then_some("Cleanup stopped. Check Operation History."),
                    )
                },
            )
            .grow()
            .flex_basis(0.)
            .min_h(0.)
            .min_w(0.);
            let tree = ui.mount(precision_shell(shell, div(), route, div(), div().hidden()));
            let settle = || {
                for _ in 0..4 {
                    ui.prepare_frame();
                    ui.scene.borrow_mut().flush();
                }
            };
            let rect = |name: &str| ui.scene.borrow().bounds(tree.find(name).unwrap());
            settle();
            let panel = rect("precision-panel");
            let header = rect("panel-header");
            let strip = rect("precision-feedback");
            let body = rect("test-module");
            // Inside the panel's one point border.
            assert!((strip.x - panel.x - 1.).abs() < 0.1);
            assert!((strip.width - panel.width + 2.).abs() < 0.1);
            assert!(panel.x > 0. && panel.x + panel.width < width);
            assert_eq!(strip.y, header.y + header.height);
            assert!(strip.height > 0. && body.height > 0.);
            assert_eq!(body.y, strip.y + strip.height);
            assert_eq!(
                body.width,
                if prose {
                    strip.width.min(1920.)
                } else {
                    strip.width
                }
            );
            assert_eq!(body.x, strip.x + (strip.width - body.width) / 2.);

            visible.set(false);
            settle();
            assert!(tree.find("precision-feedback").is_none());
            let clear = rect("test-module");
            assert_eq!((clear.x, clear.width), (body.x, body.width));
            assert_eq!(clear.y, strip.y);
        }
    }

    #[test]
    fn sidebar_program_count_matches_the_default_visible_list() {
        let entry = |id: &str, hidden: bool, system: bool| {
            Arc::new(wcleaner_core::InstallEntry {
                stable_id: id.into(),
                display_name: id.into(),
                version: None,
                publisher: None,
                install_location: None,
                uninstall_command: None,
                quiet_uninstall_command: None,
                registry_key: None,
                product_id: None,
                owner_sid: None,
                registry_view: None,
                account_scope: wcleaner_core::AccountScope::CurrentUser,
                kind: wcleaner_core::InstallKind::Unknown,
                size_bytes: None,
                system_component: system,
                hidden,
            })
        };
        let mut data = DesktopData::empty();
        data.entries = Rc::new(vec![
            entry("visible", false, false),
            entry("hidden", true, false),
            entry("system", false, true),
        ]);
        assert_eq!(
            module_count(
                &DesktopModule::Programs,
                &data,
                &wcleaner_core::inventory_view::InventoryViewState::default(),
            ),
            Some(1)
        );
        let show_hidden = wcleaner_core::inventory_view::InventoryViewState {
            include_hidden: true,
            include_system: true,
            ..Default::default()
        };
        assert_eq!(
            module_count(&DesktopModule::Programs, &data, &show_hidden),
            Some(3)
        );
    }
}
