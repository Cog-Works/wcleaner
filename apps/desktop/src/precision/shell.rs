//! Native, responsive shell. Search is mounted outside the content switch so
//! filtering 10,000 virtual rows cannot replace the editor or lose IME focus.
use super::{
    Pattern, PatternMode, bottom_edge, caption, colors, configure, control, icon, mono, palette,
    phrase, rule, space, texture,
};
use crate::{DesktopData, DesktopModule, resolve_live_theme, scaled_font};
use std::{cell::RefCell, rc::Rc};
use wcleaner_core::{resources::tr, settings::Theme};
use zgx::{
    compose::{prelude::*, switch_keeping_focus},
    container_query::Query,
    reactive::Signal,
    scene::Insets,
};

pub(crate) type ViewRef = Rc<RefCell<Option<zgx::compose::NodeHandle>>>;

#[derive(Clone)]
pub(crate) struct Shell {
    pub module: Signal<DesktopModule>,
    pub query: Signal<String>,
    pub data: Signal<DesktopData>,
    pub language: Rc<str>,
    pub hidden_modules: Rc<Vec<String>>,
    pub theme: Signal<Theme>,
    pub system_dark: Signal<bool>,
    pub help_open: Signal<bool>,
    pub pattern: Signal<Pattern>,
    pub search: ViewRef,
    pub synthetic: bool,
    pub elevated: Option<bool>,
}

impl Shell {
    fn appearance(&self) -> (Theme, Pattern) {
        (
            resolve_live_theme(self.theme.get(), self.system_dark.get()),
            self.pattern.get(),
        )
    }
}

fn compact() -> Query {
    Query::new().max_w(980.)
}
fn medium() -> Query {
    Query::new().max_w(1200.)
}
fn tight() -> Query {
    Query::new().max_w(scaled_font(720.))
}

fn wordmark(shell: &Shell) -> View {
    let c = colors();
    let lang = &shell.language;
    let (mode, ink, tint) = if shell.synthetic {
        (
            phrase(lang, "FIXTURE · READ ONLY", "TEST · SCHREIBGESCHÜTZT"),
            c.caution,
            c.caution_soft,
        )
    } else {
        match shell.elevated {
            Some(false) => (
                phrase(lang, "OFFLINE · UNELEVATED", "OFFLINE · BENUTZERMODUS"),
                c.safe,
                c.safe_soft,
            ),
            Some(true) => (
                phrase(lang, "OFFLINE · ELEVATED", "OFFLINE · ADMINISTRATOR"),
                c.caution,
                c.caution_soft,
            ),
            None => ("OFFLINE", c.secondary, c.surface),
        }
    };
    row()
        .gap(space::RELATED)
        .items_center()
        .shrink_0()
        .child(
            div()
                .size(24., 24.)
                .items_center()
                .justify_center()
                .rounded(6.)
                .bg_gradient(
                    std::f32::consts::FRAC_PI_4,
                    [
                        GradientStop {
                            offset: 0.,
                            color: rgb(0x3b82f6),
                        },
                        GradientStop {
                            offset: 1.,
                            color: rgb(0x1d4ed8),
                        },
                    ],
                )
                .child(icon("wcleaner", 0xffffff, 14.)),
        )
        .child(
            text("WCleaner")
                .font_weight(650)
                .text_size(scaled_font(14.))
                .text_color(rgb(c.primary))
                .letter_spacing(-0.2)
                .when_container(tight(), |s| s.hidden()),
        )
        .child(
            row()
                .px(space::RELATED)
                .min_h(scaled_font(20.))
                .gap(space::TIGHT)
                .items_center()
                .rounded(4.)
                .bg(rgb(tint))
                .when_container(compact(), |s| s.hidden())
                .child(div().size(6., 6.).rounded(3.).bg(rgb(ink)))
                .child(mono(mode, 10., ink).letter_spacing(0.35)),
        )
}

fn search_box(shell: &Shell) -> View {
    let c = colors();
    let focus = shell.search.clone();
    let label = tr(&shell.language, "action.search");
    let placeholder = if scaled_font(12.) > 14. {
        phrase(&shell.language, "Search…", "Suchen…")
    } else {
        phrase(
            &shell.language,
            "Filter programs, publishers, or tools…",
            "Programme, Hersteller oder Tools filtern…",
        )
    };
    row()
        .max_w(448.)
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .items_center()
        .relative()
        .child(
            text_input(label, shell.query.clone())
                .id("precision-search")
                .shortcut("Ctrl+K")
                .on_mount(move |handle| *focus.borrow_mut() = Some(handle))
                .placeholder(placeholder)
                .text_wrap(false)
                .placeholder_color(rgb(c.secondary))
                .w_full()
                .min_w(0.)
                .h(scaled_font(32.).max(32.))
                .rounded(6.)
                .text_color(rgb(c.primary))
                .text_size(scaled_font(12.))
                .pl(space::LARGE)
                .pr(space::LARGE + space::LARGE)
                .py(space::TIGHT)
                .when_container(compact(), |s| s.pr(space::RELATED))
                .bg(rgb(c.surface))
                .border(1.)
                .border_color(rgb(c.border))
                .focus(move |s| s.border_color(rgb(c.accent))),
        )
        .child(icon("search", c.muted, 14.).absolute().left(space::GROUP))
        .child(
            mono("Ctrl+K", 10., c.muted)
                .absolute()
                .right(space::RELATED)
                .bg(rgb(c.elevated))
                .border(1.)
                .border_color(rgb(c.border))
                .rounded(4.)
                .px(space::TIGHT)
                .line_height(scaled_font(18.))
                .pointer_events(false)
                .accessible_hidden()
                .when_container(compact(), |s| s.hidden()),
        )
}

fn header_actions(shell: &Shell) -> View {
    let c = colors();
    let pattern = shell.pattern.clone();
    let theme = shell.theme.clone();
    let help = shell.help_open.clone();
    let (current_theme, current_pattern) = shell.appearance();
    let (theme_icon, next_theme) = match current_theme {
        Theme::Light => ("sun", Theme::HighContrast),
        Theme::HighContrast => ("contrast", Theme::Dark),
        Theme::Dark | Theme::System => ("moon", Theme::Light),
    };
    let pattern_title = phrase(&shell.language, "Cycle dither pattern", "Raster wechseln");
    let mode_label = if c.contrast() {
        PatternMode::Off.label()
    } else {
        current_pattern.mode.label()
    };
    let theme_title = phrase(&shell.language, "Cycle theme", "Darstellung wechseln");
    let shortcuts = phrase(&shell.language, "Help & shortcuts", "Hilfe & Tastenkürzel");
    row()
        .gap(space::RELATED)
        .items_center()
        .shrink_0()
        .child(
            control(pattern_title, false)
                .px(space::RELATED)
                .disabled(c.contrast())
                .when_container(tight(), |s| s.hidden())
                .child(icon("grid-3x3", c.accent, 14.))
                .child(mono(mode_label, 11., c.primary).when_container(compact(), |s| s.hidden()))
                .on_click(move || {
                    pattern.update(|p| p.mode = p.mode.next());
                }),
        )
        .child(
            control(theme_title, false)
                .w(32.)
                .px(space::TIGHT)
                .child(icon(theme_icon, c.primary, 14.))
                .on_click(move || {
                    theme.set(next_theme);
                }),
        )
        .child(
            control(shortcuts, true)
                .shortcut("F1")
                .when_container(compact(), |s| s.px(space::RELATED))
                .when_container(tight(), |s| s.hidden())
                .child(icon("sparkles", c.on_accent(), 14.))
                .child(
                    text(shortcuts)
                        .text_size(scaled_font(12.))
                        .when_container(compact(), |s| s.hidden()),
                )
                .on_click(move || {
                    help.set(!help.get());
                }),
        )
}

fn header(shell: &Shell, refresh: View) -> View {
    let paint = shell.clone();
    let brand = shell.clone();
    let search = shell.clone();
    let actions = shell.clone();
    let appearance = shell.clone();
    let watch = move || appearance.appearance();
    row()
        .id("precision-header")
        .w_full()
        .min_h(scaled_font(48.).max(48.))
        .shrink_0()
        .items_center()
        .justify_between()
        .px(space::GROUP)
        .gap(space::PANEL)
        .border_edges(bottom_edge())
        .reactive_style(move || {
            let c = palette(paint.appearance().0);
            Styles::new().bg(rgb(c.sidebar)).border_color(rgb(c.border))
        })
        .child(switch(watch.clone(), move |(theme, pattern), _| {
            configure(theme, pattern);
            wordmark(&brand)
        }))
        .child(switch_keeping_focus(
            watch.clone(),
            move |(theme, pattern), _| {
                configure(theme, pattern);
                search_box(&search)
            },
        ))
        .child(
            row()
                .items_center()
                .gap(space::RELATED)
                .shrink_0()
                .child(refresh)
                .child(switch_keeping_focus(watch, move |(theme, pattern), _| {
                    configure(theme, pattern);
                    header_actions(&actions)
                })),
        )
}

fn module_count(module: &DesktopModule, data: &DesktopData) -> Option<usize> {
    Some(match module {
        DesktopModule::Programs => data.entries.len(),
        DesktopModule::Hunter => data.hunter_windows.len(),
        DesktopModule::WindowsApps => data.windows_apps.len(),
        DesktopModule::JunkFiles => data.junk_inventory.rows.len(),
        DesktopModule::BrowserExtensions => data.browser_inventory.extensions.len(),
        DesktopModule::Autoruns => {
            data.autoruns.len() + data.services.len() + data.scheduled_tasks.len()
        }
        DesktopModule::TraceLogs => data.trace_logs.len(),
        DesktopModule::Backups => data.backup_rows.len(),
        DesktopModule::OperationHistory => data.operation_history.len(),
        _ => return None,
    })
}

struct Item(
    DesktopModule,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);
type Section = (&'static str, &'static str, &'static [Item]);

const SECTIONS: [Section; 4] = [
    (
        "Uninstall",
        "Deinstallieren",
        &[
            Item(
                DesktopModule::Programs,
                "programs",
                "nav.programs",
                "Programs",
                "package",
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
                "activity",
            ),
        ],
    ),
    (
        "Safety & Audit",
        "Schutz & Verlauf",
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

fn nav_item(shell: &Shell, item: &Item, active: &DesktopModule, data: &DesktopData) -> View {
    let c = colors();
    let selected = active == &item.0;
    let module = item.0.clone();
    let label = module_label(&shell.language, item.1);
    let foreground = if selected { c.primary } else { c.secondary };
    let next = shell.module.clone();
    let help = shell.help_open.clone();
    let mut button = button()
        .id(format!("nav-{}", item.1))
        .accessible_label(tr(&shell.language, item.2))
        .selected_when(move || selected)
        .disabled(shell.synthetic && module != DesktopModule::Programs)
        .relative()
        .w_full()
        .shrink_0()
        .min_h(scaled_font(32.).max(32.))
        .rounded(6.)
        .px(space::RELATED)
        .py(space::TIGHT)
        .border(0.)
        .flex_row()
        .items_center()
        .justify_start()
        .gap(space::RELATED)
        .when_container(compact(), |s| s.justify_center().px(space::TIGHT))
        .bg(if selected { rgb(c.active) } else { rgba(0) })
        .hover(move |s| s.bg(rgb(if selected { c.active } else { c.hover })))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .on_click(move || {
            help.set(false);
            next.set(module.clone());
        });
    if selected {
        button = button.child(texture::rail()).child(
            div()
                .absolute()
                .left(0.)
                .top(space::TIGHT)
                .bottom(space::TIGHT)
                .w(3.)
                .rounded(2.)
                .bg(rgb(c.accent))
                .pointer_events(false)
                .accessible_hidden(),
        );
    }
    button = button.child(icon(item.4, foreground, 14.)).child(
        text(label)
            .text_size(scaled_font(12.))
            .font_weight(if selected { 550 } else { 400 })
            .text_color(rgb(foreground))
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .truncate()
            .when_container(compact(), |s| s.hidden()),
    );
    if let Some(count) = module_count(&item.0, data) {
        button = button.child(
            mono(count.to_string(), 10., c.muted)
                .min_w(20.)
                .text_align(TextAlign::Center)
                .line_height(scaled_font(20.))
                .rounded(4.)
                .px(space::TIGHT)
                .shrink_0()
                .bg(rgb(c.surface))
                .border(1.)
                .border_color(rgb(c.border))
                .when_container(compact(), |s| s.hidden()),
        );
    }
    button
}

fn sidebar(shell: &Shell, active: DesktopModule, data: DesktopData, offset: Signal<f32>) -> View {
    let c = colors();
    let mut groups = column()
        .w_full()
        .gap(space::SECTION)
        .p(space::GROUP)
        .pt(space::PANEL);
    for (en, de, items) in SECTIONS {
        let mut group = column().w_full();
        let mut visible = false;
        for item in items {
            if shell.hidden_modules.iter().any(|hidden| hidden == item.1) {
                continue;
            }
            if !visible {
                group = group.child(
                    caption(phrase(&shell.language, en, de))
                        .px(space::RELATED)
                        .mb(space::RELATED)
                        .when_container(compact(), |s| s.hidden()),
                );
                visible = true;
            }
            group = group.child(nav_item(shell, item, &active, &data));
        }
        if visible {
            groups = groups.child(group);
        }
    }
    let help = shell.help_open.clone();
    let settings = Item(
        DesktopModule::Settings,
        "settings",
        "nav.settings",
        "Settings",
        "settings",
    );
    let help_label = tr(&shell.language, "action.help");
    let foot = column()
        .w_full()
        .shrink_0()
        .gap(space::RELATED)
        .p(space::GROUP)
        .child(
            row()
                .items_center()
                .gap(space::RELATED)
                .px(space::RELATED)
                .py(space::RELATED)
                .rounded(6.)
                .border(1.)
                .border_color(rgb(c.border))
                .bg(rgb(c.surface))
                .when_container(compact(), |s| s.hidden())
                .child(
                    column()
                        .grow()
                        .min_w(0.)
                        .flex_basis(0.)
                        .child(
                            text(phrase(
                                &shell.language,
                                "Operation journal",
                                "Vorgangsprotokoll",
                            ))
                            .text_color(rgb(c.primary))
                            .text_size(scaled_font(11.))
                            .font_weight(500)
                            .truncate(),
                        )
                        .child(
                            mono(
                                phrase(
                                    &shell.language,
                                    "SQLite · Local only",
                                    "SQLite · Nur lokal",
                                ),
                                10.,
                                c.muted,
                            )
                            .truncate(),
                        ),
                )
                .child(icon("shield-check", c.safe, 14.)),
        )
        .child(
            row()
                .gap(space::TIGHT)
                .items_center()
                .w_full()
                .when_container(compact(), |s| s.flex_col())
                .child(
                    nav_item(shell, &settings, &active, &data)
                        .w_auto()
                        .grow()
                        .min_w(0.)
                        .when_container(compact(), |s| s.w_full()),
                )
                .child(
                    button()
                        .accessible_label(help_label.clone())
                        .shortcut("F1")
                        .size(32., 32.)
                        .border(0.)
                        .rounded(6.)
                        .bg(rgba(0))
                        .p(space::TIGHT)
                        .items_center()
                        .justify_center()
                        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                        .hover(move |s| s.bg(rgb(c.hover)))
                        .child(icon("help-circle", c.secondary, 14.))
                        .on_click(move || {
                            help.set(!help.get());
                        }),
                ),
        );
    column()
        .id("precision-rail")
        .w(240.)
        .h_full()
        .shrink_0()
        .bg(rgb(c.sidebar))
        .when_container(medium(), |s| s.w(208.))
        .when_container(compact(), |s| s.w(64.))
        .border_edges(Insets {
            right: 1.,
            ..Default::default()
        })
        .border_color(rgb(c.border))
        .child(
            scroll(offset)
                .w_full()
                .grow()
                .flex_basis(0.)
                .min_h(0.)
                .scrollbar(true)
                .child(groups),
        )
        .child(rule())
        .child(foot)
}

pub(crate) fn precision_shell(shell: Shell, refresh: View, content: View) -> View {
    let paint = shell.clone();
    let rail = shell.clone();
    let canvas = shell.clone();
    let nav = component(move |cx| {
        let offset = cx.state(0.);
        switch_keeping_focus(
            move || (rail.appearance(), rail.module.get(), rail.data.get()),
            move |((theme, pattern), active, data), _| {
                configure(theme, pattern);
                sidebar(&shell, active, data, offset.clone())
            },
        )
    });
    column()
        .w_full()
        .h_full()
        .container()
        .min_w(0.)
        .min_h(0.)
        .overflow_hidden()
        .font_family(FontFamily::from("Inter"))
        .reactive_style({
            let surface = paint.clone();
            move || {
                let c = palette(surface.appearance().0);
                Styles::new().bg(rgb(c.canvas)).text_color(rgb(c.primary))
            }
        })
        .child(header(&paint, refresh))
        .child(
            row()
                .w_full()
                .grow()
                .flex_basis(0.)
                .min_h(0.)
                .overflow_hidden()
                .child(nav)
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .min_w(0.)
                        .h_full()
                        .overflow_hidden()
                        .relative()
                        .child(switch(
                            move || canvas.appearance(),
                            move |(theme, pattern), _| {
                                configure(theme, pattern);
                                texture::ambient()
                            },
                        ))
                        .child(content),
                ),
        )
}
