//! Native, responsive shell. Search is mounted outside the content switch so
//! filtering 10,000 virtual rows cannot replace the editor or lose IME focus.
use super::{Pattern, bottom_edge, caption, colors, configure, icon, palette, phrase, rule, space};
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
    /// Already resolved, including any system appearance preferences.
    pub theme: Signal<Theme>,
    pub accent: Signal<AccentColor>,
    pub help_open: Signal<bool>,
    pub pattern: Signal<Pattern>,
    pub search: ViewRef,
    pub inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,
    pub synthetic: bool,
    pub elevated: Option<bool>,
}

impl Shell {
    fn appearance(&self) -> (Theme, Pattern, AccentColor) {
        (self.theme.get(), self.pattern.get(), self.accent.get())
    }
}

fn compact() -> Query {
    Query::new().max_w(compact_limit())
}
const MEDIUM_WIDTH: f32 = 1152.;
fn medium() -> Query {
    Query::new().max_w(MEDIUM_WIDTH)
}
fn compact_limit() -> f32 {
    980_f32.max(scaled_font(820.))
}
fn rail_width(viewport_width: f32) -> f32 {
    if viewport_width <= 0. {
        236. // Before the root reports its first layout.
    } else if viewport_width <= compact_limit() {
        64.
    } else if viewport_width <= MEDIUM_WIDTH {
        208.
    } else {
        236.
    }
}
fn tight() -> Query {
    Query::new().max_w(760_f32.max(scaled_font(640.)))
}

fn wordmark() -> View {
    let logo = SvgData::new(include_bytes!("sweep.svg").to_vec()).expect("bundled Sweep mark");
    row()
        .h(76.)
        .w_full()
        .window_drag()
        .shrink_0()
        .items_center()
        .gap(space::RELATED)
        .pl(space::PAGE)
        .when_container(compact(), |s| s.pl(0.).justify_center())
        .child(
            svg("", Arc::new(logo))
                .size(40., 40.)
                .shrink_0()
                .accessible_hidden()
                .pointer_events(false),
        )
        .child(
            text("WCleaner")
                // Branding, unlike the surrounding interface, retains its face.
                .font_family(FontFamily::from(crate::UI_SANS))
                .font_weight(700)
                .text_size(scaled_font(23.))
                .text_color(rgb(colors().primary))
                .letter_spacing(-0.85)
                .truncate()
                .min_w(0.)
                .when_container(compact(), |s| s.hidden()),
        )
}

fn search_box(shell: &Shell) -> View {
    let c = colors();
    let focus = shell.search.clone();
    let label = tr(&shell.language, "action.search");
    let prompt = if scaled_font(13.) > 16. {
        phrase(&shell.language, "Search", "Suchen")
    } else {
        phrase(&shell.language, "Search WCleaner", "WCleaner durchsuchen")
    };
    row()
        .max_w(328.)
        .grow()
        .flex_basis(328.)
        .min_w(0.)
        .items_center()
        .relative()
        .child(
            text_input(label, shell.query.clone())
                .id("precision-search")
                .shortcut("Ctrl+K")
                .on_mount(move |handle| *focus.borrow_mut() = Some(handle))
                .placeholder(prompt)
                .text_wrap(false)
                .placeholder_color(rgb(c.muted))
                .w_full()
                .min_w(0.)
                .h(scaled_font(26.).max(36.))
                .rounded(8.)
                .text_color(rgb(c.primary))
                .text_size(scaled_font(13.))
                .pl(space::GUTTER)
                .pr(space::LARGE * 2.)
                .py(space::TIGHT)
                .when_container(compact(), |s| s.pr(space::RELATED))
                .bg(rgb(c.surface))
                .border(1.)
                .border_color(rgb(c.border))
                .focus(move |s| s.border_color(rgb(c.accent))),
        )
        .child(icon("search", c.muted, 16.).absolute().left(space::GROUP))
        .child(
            text("Ctrl K")
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(c.secondary))
                .absolute()
                .right(space::RELATED)
                .bg(rgb(c.elevated))
                .rounded(6.)
                .px(space::RELATED)
                .line_height(scaled_font(26.))
                .pointer_events(false)
                .accessible_hidden()
                .when_container(compact(), |s| s.hidden()),
        )
}

fn separator() -> View {
    div()
        .w(1.)
        .h(20.)
        .bg(rgb(colors().border))
        .shrink_0()
        .accessible_hidden()
}

fn toolbar_action(label: &str) -> View {
    let c = colors();
    button()
        .accessible_label(label)
        .h(36.)
        .min_w(32.)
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
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
}

fn breadcrumb(shell: &Shell, active: &DesktopModule, navigation_open: Signal<bool>) -> View {
    let c = colors();
    let lang = &shell.language;
    let name = phrase(lang, "Toggle navigation", "Navigation umschalten");
    let show_nav = navigation_open.clone();
    let mut crumbs = row()
        .items_center()
        .gap(space::PANEL)
        .min_w(0.)
        .when_container(compact(), |s| s.gap(space::TIGHT))
        .child(
            toolbar_action(name)
                .id("toggle-rail")
                .pressed_when(move || show_nav.get())
                .child(icon("panel-left", c.secondary, 18.))
                .on_click(move || {
                    navigation_open.update(|open| *open = !*open);
                }),
        )
        .child(separator().when_container(compact(), |s| s.hidden()));
    let group = SECTIONS
        .iter()
        .find_map(|(en, de, items)| {
            items
                .iter()
                .any(|item| &item.0 == active)
                .then(|| phrase(lang, en, de))
        })
        .unwrap_or("WCleaner");
    crumbs = crumbs
        .child(
            text(group)
                .text_size(scaled_font(14.))
                .font_weight(500)
                .text_color(rgb(c.muted))
                .truncate()
                .when_container(medium(), |s| s.hidden()),
        )
        .child(icon("chevron-right", c.muted, 14.).when_container(medium(), |s| s.hidden()));
    crumbs.child(
        text(active_label(lang, active))
            .font_weight(500)
            .text_size(scaled_font(14.))
            .text_color(rgb(c.primary))
            .min_w(0.)
            .truncate()
            .when_container(tight(), |s| s.hidden()),
    )
}

pub(crate) fn active_label(language: &str, module: &DesktopModule) -> String {
    let id = SECTIONS
        .iter()
        .flat_map(|group| group.2)
        .find(|item| &item.0 == module)
        .map_or("settings", |item| item.1);
    module_label(language, id)
}

fn header(shell: &Shell, cancel: View, navigation_open: Signal<bool>) -> View {
    let paint = shell.clone();
    let active = shell.clone();
    let crumbs = shell.clone();
    let search = shell.clone();
    let help = shell.help_open.clone();
    let lang = shell.language.clone();
    let appearance = shell.clone();
    let watch = move || appearance.appearance();
    row()
        .id("precision-header")
        .window_drag()
        .w_full()
        .h(space::CAPTION_HEIGHT)
        .shrink_0()
        .items_center()
        .pl(space::PAGE)
        .pr(space::CAPTION_BUTTONS)
        .gap(space::PANEL)
        .when_container(compact(), |s| s.pl(space::RELATED).gap(space::RELATED))
        .border_edges(bottom_edge())
        .reactive_style(move || {
            let (theme, _, accent) = paint.appearance();
            let c = palette(theme, accent);
            Styles::new().bg(rgb(c.canvas)).border_color(rgb(c.border))
        })
        .child(switch_keeping_focus(
            move || (active.appearance(), active.module.get()),
            move |((theme, pattern, accent), route), _| {
                configure(theme, pattern, accent);
                breadcrumb(&crumbs, &route, navigation_open.clone())
            },
        ))
        .child(div().grow().flex_basis(0.).min_w(0.))
        .child(cancel)
        .child(switch_keeping_focus(
            watch.clone(),
            move |(theme, pattern, accent), _| {
                configure(theme, pattern, accent);
                search_box(&search)
            },
        ))
        .child(switch_keeping_focus(
            watch,
            move |(theme, pattern, accent), _| {
                configure(theme, pattern, accent);
                let c = colors();
                let help = help.clone();
                row()
                    .shrink_0()
                    .items_center()
                    .gap(space::PANEL)
                    .child(
                        toolbar_action(phrase(&lang, "Help & shortcuts", "Hilfe & Tastenkürzel"))
                            .id("toggle-help")
                            .shortcut("F1")
                            .child(icon("circle-question-mark", c.primary, 18.))
                            .child(
                                text(phrase(&lang, "Help", "Hilfe"))
                                    .font_weight(500)
                                    .text_size(scaled_font(14.))
                                    .text_color(rgb(c.primary))
                                    .when_container(compact(), |s| s.hidden()),
                            )
                            .on_click(move || {
                                help.set(!help.get());
                            }),
                    )
                    .child(separator())
            },
        ))
}

fn module_count(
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

fn nav_item(
    shell: &Shell,
    item: &Item,
    active: &DesktopModule,
    data: &DesktopData,
    view_state: &wcleaner_core::inventory_view::InventoryViewState,
) -> View {
    let c = colors();
    let selected = active == &item.0;
    let module = item.0.clone();
    let label = module_label(&shell.language, item.1);
    let foreground = if selected && !c.contrast() {
        c.accent
    } else if selected {
        c.primary
    } else {
        c.secondary
    };
    let next = shell.module.clone();
    let help = shell.help_open.clone();
    let mut destination = button()
        .id(format!("nav-{}", item.1))
        .accessible_label(tr(&shell.language, item.2))
        .selected_when(move || selected)
        .disabled(shell.synthetic && module != DesktopModule::Programs)
        .w_full()
        .shrink_0()
        .min_h(scaled_font(32.).max(40.))
        .rounded(9.)
        .px(space::GROUP)
        .py(space::TIGHT)
        .border(0.)
        .flex_row()
        .items_center()
        .justify_start()
        .gap(space::GROUP)
        .when_container(compact(), |s| s.justify_center().px(space::TIGHT))
        .bg(if selected { rgb(c.active) } else { rgba(0) })
        .hover(move |s| s.bg(rgb(if selected { c.active } else { c.hover })))
        .active(move |s| s.bg(rgb(if selected { c.active } else { c.selected })))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .on_click(move || {
            help.set(false);
            next.set(module.clone());
        })
        .child(icon(item.4, foreground, 18.))
        .child(
            text(label)
                .text_size(scaled_font(14.))
                .font_weight(if selected { 600 } else { 500 })
                .text_color(rgb(foreground))
                .grow()
                .flex_basis(0.)
                .min_w(0.)
                .truncate()
                .when_container(compact(), |s| s.hidden()),
        );
    if let Some(count) = module_count(&item.0, data, view_state) {
        destination = destination.child(
            text(count.to_string())
                .text_size(scaled_font(12.))
                .font_weight(500)
                .text_color(rgb(if selected { foreground } else { c.muted }))
                .shrink_0()
                .when_container(compact(), |s| s.hidden()),
        );
    }
    row()
        .min_h(42.)
        .w_full()
        .items_center()
        .shrink_0()
        .child(destination)
}

fn local_status(shell: &Shell) -> View {
    let c = colors();
    let lang = &shell.language;
    // A design placeholder is not evidence of successful journal verification.
    let (label, state, tint) = if shell.synthetic {
        (
            phrase(lang, "Fixture", "Testdaten"),
            phrase(lang, "Read only", "Schreibgeschützt"),
            c.caution,
        )
    } else {
        let mode = match shell.elevated {
            Some(false) => phrase(lang, "Offline  ·  Unelevated", "Offline  ·  Benutzermodus"),
            Some(true) => phrase(lang, "Offline  ·  Elevated", "Offline  ·  Administrator"),
            None => "Offline",
        };
        (
            phrase(lang, "Local journal", "Lokales Protokoll"),
            mode,
            if shell.elevated == Some(true) {
                c.caution
            } else {
                c.safe
            },
        )
    };
    row()
        .w_full()
        .min_h(44.)
        .gap(space::GROUP)
        .items_center()
        .px(space::GROUP)
        .when_container(compact(), |s| s.hidden())
        .child(icon(
            if tint == c.caution {
                "shield-alert"
            } else {
                "shield"
            },
            tint,
            21.,
        ))
        .child(
            column()
                .grow()
                .min_w(0.)
                .gap(space::TIGHT)
                .child(
                    text(label)
                        .font_weight(500)
                        .text_size(scaled_font(13.))
                        .text_color(rgb(c.primary))
                        .truncate(),
                )
                .child(
                    text(state)
                        .text_size(scaled_font(12.))
                        .text_color(rgb(c.muted))
                        .truncate(),
                ),
        )
}

fn sidebar(
    shell: &Shell,
    active: DesktopModule,
    data: DesktopData,
    offset: Signal<f32>,
    view_state: wcleaner_core::inventory_view::InventoryViewState,
) -> View {
    let c = colors();
    let mut groups = column()
        .w_full()
        .items_center()
        .gap(space::PANEL)
        .px(space::GROUP)
        .pt(space::RELATED)
        .pb(space::GROUP)
        .when_container(compact(), |s| s.px(space::RELATED));
    for (en, de, items) in SECTIONS {
        let mut group = column().w_full().max_w(208.);
        let mut visible = false;
        for item in items {
            if shell.hidden_modules.iter().any(|hidden| hidden == item.1) {
                continue;
            }
            if !visible {
                group = group.child(
                    caption(phrase(&shell.language, en, de))
                        .px(space::GROUP)
                        .line_height(scaled_font(28.))
                        .truncate()
                        .when_container(compact(), |s| s.hidden()),
                );
                visible = true;
            }
            group = group.child(nav_item(shell, item, &active, &data, &view_state));
        }
        if visible {
            groups = groups.child(group);
        }
    }
    let settings = Item(
        DesktopModule::Settings,
        "settings",
        "nav.settings",
        "Settings",
        "settings",
    );
    let foot = column()
        .w_full()
        .shrink_0()
        .items_center()
        .px(space::GROUP)
        .pt(space::RELATED)
        .pb(space::SECTION)
        .when_container(compact(), |s| s.p(space::RELATED))
        .child(
            column()
                .w_full()
                .max_w(208.)
                .gap(space::GROUP)
                .child(nav_item(shell, &settings, &active, &data, &view_state))
                .child(rule().when_container(compact(), |s| s.hidden()))
                .child(local_status(shell)),
        );
    column()
        .id("precision-rail")
        .w_full()
        .h_full()
        .shrink_0()
        .bg(rgb(c.sidebar))
        .border_edges(Insets {
            right: 1.,
            ..Default::default()
        })
        .border_color(rgb(c.border))
        .child(wordmark())
        .child(
            scroll(offset)
                .w_full()
                .grow()
                .flex_basis(0.)
                .min_h(0.)
                .scrollbar_style(super::rail())
                .child(groups),
        )
        .child(foot)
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

pub(crate) fn precision_shell(shell: Shell, refresh: View, content: View, help: View) -> View {
    component(move |cx| {
        let offset = cx.state(0.);
        let navigation_open = cx.state(true);
        let reveal = crate::motion::Reveal::new(cx, navigation_open.clone());
        let viewport = cx.state((0_f32, 0_f32));
        let full = viewport.clone();
        let clipped = viewport.clone();
        let paint = shell.clone();
        let rail = shell.clone();
        let rail_shell = shell.clone();
        let nav = switch_keeping_focus(
            move || {
                (
                    rail.appearance(),
                    rail.module.get(),
                    rail.data.get(),
                    rail.inventory_view.get(),
                )
            },
            move |((theme, pattern, accent), active, data, view_state), _| {
                configure(theme, pattern, accent);
                sidebar(&rail_shell, active, data, offset.clone(), view_state)
            },
        );
        let phase = reveal.fraction.clone();
        let slide = reveal.fraction.clone();
        let ready = navigation_open.clone();
        let nav = row()
            .id("precision-rail-slot")
            .h_full()
            .min_w(0.)
            .shrink_0()
            .overflow_hidden()
            .reactive_style(move || Styles::new().w(rail_width(clipped.get().0) * phase.get()))
            .child(crate::motion::gated_input(
                column()
                    .h_full()
                    .shrink_0()
                    .reactive_style(move || {
                        let width = rail_width(full.get().0);
                        Styles::new()
                            .w(width)
                            .translate(width * (slide.get() - 1.), 0.)
                    })
                    .child(nav),
                move || ready.get() && reveal.fraction.get() == 1.,
                false,
            ));
        let measured = viewport.clone();
        let runtime = cx.runtime();
        let window = row()
            .on_mount(move |node| {
                if let Some(size) = node.observe_size() {
                    node.retain(runtime.effect(move || {
                        measured.set(size.get());
                    }));
                }
            })
            .w_full()
            .h_full()
            .container()
            .min_w(0.)
            .min_h(0.)
            .overflow_hidden()
            .font_family(zgx::theme::tok::FONT_SANS)
            .reactive_style(move || {
                let (theme, _, accent) = paint.appearance();
                let c = palette(theme, accent);
                Styles::new().bg(rgb(c.canvas)).text_color(rgb(c.primary))
            })
            .child(nav)
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .min_w(0.)
                    .h_full()
                    .overflow_hidden()
                    .child(header(&shell, refresh, navigation_open))
                    .child(content.w_full())
                    // A modal already mounts a zero-size out-of-flow owner.
                    // Styling it absolute here would remove the actual drawer
                    // from the portal's right-edge width calculation.
                    .child(help),
            );
        provide(super::Viewport(viewport), window)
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
            module: ui.signal(DesktopModule::Programs),
            query: query.clone(),
            data: ui.signal(DesktopData::empty()),
            language: "de".into(),
            hidden_modules: Rc::default(),
            theme: theme.clone(),
            accent: ui.signal(accent),
            help_open: ui.signal(false),
            pattern: ui.signal(Pattern::default()),
            search: ViewRef::default(),
            inventory_view: ui.signal(wcleaner_core::inventory_view::InventoryViewState::default()),
            synthetic: true,
            elevated: None,
        };
        let content = column()
            .child(super::super::heading("Installierte Programme", 32.).id("sample-heading"))
            .child(text("Programme durchsuchen").id("sample-body"))
            .child(
                super::super::mono(r"C:\Programme\Werkzeug", 12., colors().secondary)
                    .id("sample-path"),
            );
        let mounted = ui.mount(precision_shell(shell, div(), content, div().hidden()));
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
            let shell = Shell {
                module: ui.signal(module.clone()),
                query: ui.signal(String::new()),
                data: ui.signal(DesktopData::empty()),
                language: "en".into(),
                hidden_modules: Rc::default(),
                theme: ui.signal(Theme::Dark),
                accent: ui.signal(AccentColor::Orange),
                help_open: ui.signal(false),
                pattern: ui.signal(Pattern::default()),
                search: ViewRef::default(),
                inventory_view: ui
                    .signal(wcleaner_core::inventory_view::InventoryViewState::default()),
                synthetic: false,
                elevated: Some(false),
            };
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
            let tree = ui.mount(precision_shell(shell, div(), route, div().hidden()));
            let settle = || {
                for _ in 0..4 {
                    ui.prepare_frame();
                    ui.scene.borrow_mut().flush();
                }
            };
            let rect = |name: &str| ui.scene.borrow().bounds(tree.find(name).unwrap());
            settle();
            let rail = rect("precision-rail");
            let header = rect("precision-header");
            let strip = rect("precision-feedback");
            let body = rect("test-module");
            assert_eq!(strip.x, rail.x + rail.width);
            assert_eq!(strip.x + strip.width, width);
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
