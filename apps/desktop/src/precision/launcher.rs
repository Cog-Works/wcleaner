//! Home and the Actions menu. Both are one search field over a short list that
//! the arrow keys walk and Enter opens. Nothing here can start a removal: an
//! entry opens a tool, focuses a row or opens a review.
use super::{
    Viewport, bottom_edge, colors, configure, heading, icon, phrase,
    shell::{Item, SECTIONS, Shell, ViewRef, key_cap, module_count, module_label, plate},
    space,
};
use crate::{DesktopData, DesktopModule, scaled_font};
use std::{cell::RefCell, rc::Rc};
use zgx::{
    compose::{NodeHandle, prelude::*, switch_keeping_focus},
    container_query::Query,
    input::{EventPhase, InputEvent, Key},
    reactive::Signal,
    semantics::Role,
};

/// More matches than this are better found by typing another letter.
const MATCHES: usize = 6;

#[derive(Clone)]
pub(crate) struct Action {
    pub group: &'static str,
    pub icon: &'static str,
    pub label: String,
    pub detail: String,
    pub keys: &'static [&'static str],
    pub run: Rc<dyn Fn()>,
}

impl Action {
    pub(crate) fn new(
        icon: &'static str,
        label: impl Into<String>,
        run: impl Fn() + 'static,
    ) -> Self {
        Self {
            group: "",
            icon,
            label: label.into(),
            detail: String::new(),
            keys: &[],
            run: Rc::new(run),
        }
    }
    pub(crate) fn keys(mut self, keys: &'static [&'static str]) -> Self {
        self.keys = keys;
        self
    }
    fn group(mut self, group: &'static str) -> Self {
        self.group = group;
        self
    }
    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
}

/// Every word has to appear, in any order.
fn matches(text: &str, query: &str) -> bool {
    let text = text.to_lowercase();
    query
        .to_lowercase()
        .split_whitespace()
        .all(|word| text.contains(word))
}

/// The entries on screen, shared by the list that draws them and the search
/// field that owns the keyboard.
#[derive(Clone)]
struct Choice {
    rows: Rc<RefCell<Vec<Action>>>,
    at: Signal<usize>,
    name: &'static str,
}

impl Choice {
    fn new(cx: &mut Context, name: &'static str) -> Self {
        Self {
            rows: Rc::default(),
            at: cx.state(0),
            name,
        }
    }

    fn show(&self, rows: Vec<Action>) {
        *self.rows.borrow_mut() = rows;
    }

    fn run(&self, index: usize) {
        // Running an entry replaces this list, so don't hold the borrow.
        let action = self.rows.borrow().get(index).cloned();
        if let Some(action) = action {
            (action.run)();
        }
    }

    /// Returns whether the key belonged to the list.
    fn key(&self, event: &InputEvent) -> bool {
        let InputEvent::KeyDown {
            key,
            modifiers,
            repeat,
        } = event
        else {
            return false;
        };
        if modifiers.control || modifiers.alt || modifiers.meta {
            return false;
        }
        let count = self.rows.borrow().len();
        let at = self.at.with_untracked(|at| *at);
        match key {
            Key::ArrowDown if count > 0 => {
                self.at.set((at + 1) % count);
            }
            Key::ArrowUp if count > 0 => {
                self.at.set((at + count - 1) % count);
            }
            Key::Enter if !repeat => self.run(at),
            _ => return false,
        }
        true
    }

    fn row(&self, index: usize, action: &Action, glide: &crate::motion::Glide) -> View {
        let c = colors();
        let choice = self.clone();
        let hover = self.clone();
        let at = self.at.clone();
        let current = self.at.clone();
        let mut line = button()
            .id(format!("launch-{index}"))
            .accessible_label(if action.detail.is_empty() {
                action.label.clone()
            } else {
                format!("{} · {}", action.label, action.detail)
            })
            .role(Role::ListBoxOption)
            .selected_when(move || current.get() == index)
            .w_full()
            .shrink_0()
            .min_h(scaled_font(26.).max(40.))
            .px(space::GROUP)
            .flex_row()
            .items_center()
            .justify_start()
            .gap(space::GROUP)
            .rounded(9.)
            .border(0.)
            .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
            .bg(rgba(0))
            .hover(|s| s.bg(rgba(0)))
            .active(|s| s.bg(rgba(0)))
            .on_event(move |cx| {
                if matches!(cx.event, InputEvent::PointerMove { .. })
                    && hover.at.with_untracked(|at| *at != index)
                {
                    hover.at.set(index);
                }
            })
            .on_click(move || choice.run(index))
            .child(icon(action.icon, c.accent, 17.))
            .child(
                text(action.label.clone())
                    .text_size(scaled_font(14.))
                    .font_weight(500)
                    .text_color(rgb(c.primary))
                    .min_w(0.)
                    .truncate(),
            )
            .child(div().grow());
        if !action.detail.is_empty() {
            line = line.child(
                text(action.detail.clone())
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.secondary))
                    .min_w(0.)
                    .truncate(),
            );
        }
        for key in action.keys {
            line = line.child(key_cap(key, c.muted));
        }
        glide.light(line, move || at.get() == index, c.fill(c.selected))
    }

    fn list(&self, language: &str) -> View {
        let c = colors();
        let rows = self.rows.borrow();
        let mut list = column()
            .w_full()
            .shrink_0()
            .p(space::RELATED)
            .role(Role::ListBox);
        let glide = crate::motion::glide(self.name, 1);
        if rows.is_empty() {
            return list.child(
                text(phrase(
                    language,
                    "Nothing matches. Try another name.",
                    "Keine Treffer. Versuchen Sie einen anderen Namen.",
                ))
                .role(Role::Status)
                .p(space::GROUP)
                .text_size(scaled_font(14.))
                .text_color(rgb(c.secondary))
                .text_wrap(true),
            );
        }
        list = glide.host(list, c.fill(c.selected), 9.);
        let mut group = "";
        for (index, action) in rows.iter().enumerate() {
            if action.group != group {
                group = action.group;
                list = list.child(group_title(group).px(space::GROUP).pt(space::RELATED));
            }
            list = list.child(self.row(index, action, &glide));
        }
        list
    }
}

fn group_title(label: &str) -> View {
    text(label.to_owned())
        .text_size(scaled_font(12.))
        .font_weight(500)
        .text_color(rgb(colors().secondary))
        .line_height(scaled_font(26.))
        .shrink_0()
}

fn field(
    id: &str,
    label: &str,
    prompt: &str,
    query: Signal<String>,
    slot: Option<ViewRef>,
) -> View {
    let c = colors();
    row()
        .w_full()
        .shrink_0()
        .items_center()
        .gap(space::GROUP)
        .px(space::SECTION)
        .min_h(scaled_font(44.).max(60.))
        .border_edges(bottom_edge())
        .border_color(rgb(c.border))
        .child(icon("search", c.secondary, 19.))
        .child(
            text_input(label.to_owned(), query)
                .id(id.to_owned())
                .on_mount(move |node: NodeHandle| {
                    if let Some(slot) = slot {
                        *slot.borrow_mut() = Some(node.clone());
                    }
                    let ready = node.clone();
                    node.after_layout(move || {
                        ready.focus();
                    });
                })
                .placeholder(prompt.to_owned())
                .placeholder_color(rgb(c.muted))
                .text_wrap(false)
                .grow()
                .min_w(0.)
                .h(scaled_font(26.).max(36.))
                .p(0.)
                .bg(rgba(0))
                .border(0.)
                // The caret marks it: this is the only field on the page.
                .focus(|s| s.outline(0., rgba(0)).border(0.))
                .text_color(rgb(c.primary))
                .text_size(scaled_font(16.)),
        )
}

fn tool(shell: &Shell, item: &Item, group: &'static str, data: &DesktopData) -> Action {
    let view = shell.inventory_view.with_untracked(Clone::clone);
    let detail = if item.0 == DesktopModule::JunkFiles {
        match data.junk_inventory.eligible_bytes {
            0 => String::new(),
            bytes => crate::precision_modules::size(bytes),
        }
    } else {
        module_count(&item.0, data, &view)
            .filter(|count| *count > 0)
            .map_or_else(String::new, |count| count.to_string())
    };
    let open = shell.clone();
    let module = item.0.clone();
    Action::new(item.4, module_label(&shell.language, item.1), move || {
        open.query.set(String::new());
        open.open(module.clone());
    })
    .group(group)
    .detail(detail)
}

/// One column per section, Settings last.
fn tools(shell: &Shell, data: &DesktopData) -> Vec<Vec<Action>> {
    let mut columns = Vec::new();
    for (index, (en, de, items)) in SECTIONS.iter().enumerate() {
        let group = phrase(&shell.language, en, de);
        let mut column = items
            .iter()
            .filter(|item| shell.shows(item))
            .map(|item| tool(shell, item, group, data))
            .collect::<Vec<_>>();
        if index == SECTIONS.len() - 1 {
            let settings = Item(
                DesktopModule::Settings,
                "settings",
                "nav.settings",
                "Settings",
                "settings",
            );
            column.push(tool(shell, &settings, group, data));
        }
        if !column.is_empty() {
            columns.push(column);
        }
    }
    columns
}

/// Tools first, then installed programs, then junk files from the last scan.
fn results(shell: &Shell, data: &DesktopData, query: &str) -> Vec<Action> {
    let lang = &shell.language;
    let group = phrase(lang, "Tools", "Werkzeuge");
    let mut found = tools(shell, data)
        .into_iter()
        .flatten()
        .filter(|action| matches(&format!("{} {}", action.label, action.group), query))
        .map(|action| action.group(group))
        .collect::<Vec<_>>();
    let visible = |module: DesktopModule| {
        SECTIONS
            .iter()
            .flat_map(|section| section.2)
            .any(|item| item.0 == module && shell.shows(item))
    };
    if visible(DesktopModule::Programs) {
        let view = shell.inventory_view.with_untracked(Clone::clone);
        found.extend(
            data.entries
                .iter()
                .filter(|entry| {
                    (view.include_hidden || !entry.hidden)
                        && (view.include_system || !entry.system_component)
                        && matches(
                            &format!(
                                "{} {}",
                                entry.display_name,
                                entry.publisher.as_deref().unwrap_or_default()
                            ),
                            query,
                        )
                })
                .take(MATCHES)
                .map(|entry| {
                    let shell = shell.clone();
                    let target = entry.clone();
                    Action::new("app-window", entry.display_name.clone(), move || {
                        shell.focused_program.set(Some(target.stable_id.clone()));
                        shell.query.set(target.display_name.clone());
                        shell.open(DesktopModule::Programs);
                    })
                    .group(phrase(lang, "Programs", "Programme"))
                    .detail(
                        entry
                            .size_bytes
                            .map_or_else(String::new, crate::precision_modules::size),
                    )
                }),
        );
    }
    if visible(DesktopModule::JunkFiles) {
        found.extend(
            data.junk_inventory
                .rows
                .iter()
                .filter_map(|file| {
                    let name = file.path.rsplit(['/', '\\']).next()?;
                    matches(name, query).then_some((name, file.reclaimable_bytes))
                })
                .take(MATCHES)
                .map(|(name, bytes)| {
                    let shell = shell.clone();
                    let target = name.to_owned();
                    Action::new("file-text", name, move || {
                        shell.query.set(target.clone());
                        shell.open(DesktopModule::JunkFiles);
                    })
                    .group(phrase(lang, "Junk files", "Junk-Dateien"))
                    .detail(crate::precision_modules::size(bytes))
                }),
        );
    }
    found
}

fn grid(choice: &Choice, columns: Vec<Vec<Action>>) -> View {
    let mut index = 0;
    let c = colors();
    let glide = crate::motion::glide(choice.name, 0);
    let grid = row()
        .w_full()
        .shrink_0()
        .items_start()
        .gap(space::RELATED)
        .p(space::GROUP)
        .when_container(Query::new().max_w(scaled_font(790.)), |s| s.flex_wrap());
    let mut grid = glide.host(grid, c.fill(c.selected), 9.);
    for tools in &columns {
        let mut column = column()
            .grow()
            .flex_basis(0.)
            .min_w(scaled_font(176.))
            // Two columns of two, so a size doesn't cut off its tool's name.
            .when_container(Query::new().max_w(scaled_font(790.)), |s| {
                s.min_w(scaled_font(240.))
            })
            .child(group_title(tools[0].group).px(space::GROUP));
        for action in tools {
            column = column.child(choice.row(index, action, &glide));
            index += 1;
        }
        grid = grid.child(column);
    }
    choice.show(columns.into_iter().flatten().collect());
    grid
}

/// `hour` is on this PC's clock.
fn greeting(language: &str, hour: u64, name: Option<&str>) -> String {
    let hello = match hour {
        5..=11 => phrase(language, "Good morning", "Guten Morgen"),
        12..=17 => phrase(language, "Good afternoon", "Guten Tag"),
        _ => phrase(language, "Good evening", "Guten Abend"),
    };
    name.map_or_else(|| hello.to_owned(), |name| format!("{hello}, {name}"))
}

/// Only what somebody has to know before they start: an interrupted update, or
/// that everything runs as administrator. Usually there is nothing to say.
fn notices(shell: &Shell) -> View {
    let c = colors();
    let mut lines = column()
        .max_w_percent(100.)
        .items_center()
        .gap(space::TIGHT);
    let elevated = (shell.elevated == Some(true)).then(|| {
        phrase(
            &shell.language,
            "Running as administrator",
            "Läuft als Administrator",
        )
    });
    for message in shell.advisories.iter().map(String::as_str).chain(elevated) {
        lines = lines.child(
            text(message.to_owned())
                .role(Role::Status)
                .text_align(TextAlign::Center)
                .text_size(scaled_font(12.))
                .text_color(rgb(c.caution))
                .text_wrap(true)
                .min_w(0.),
        );
    }
    lines
}

pub(super) fn home(shell: &Shell) -> View {
    let shell = shell.clone();
    component(move |cx| {
        let lang = shell.language.clone();
        let (hello, person) = (lang.clone(), shell.person.clone());
        let hour = crate::precision_modules::hour();
        let query = shell.home_query.clone();
        let choice = Choice::new(cx, "home");
        let keys = choice.clone();
        let list = choice.clone();
        let look = shell.appearance();
        let watch = shell.clone();
        let source = shell.clone();
        let mut last = String::new();
        let entries = switch_keeping_focus(
            move || {
                (
                    watch.home_query.get().trim().to_owned(),
                    watch.data.get(),
                    watch.inventory_view.get(),
                )
            },
            move |(query, data, _), _| {
                configure(look.0, look.1, look.2);
                if query != last {
                    list.at.set(0);
                    last.clone_from(&query);
                }
                if query.is_empty() {
                    grid(&list, tools(&source, &data))
                } else {
                    list.show(results(&source, &data, &query));
                    list.list(&source.language)
                }
            },
        );
        let search = field(
            "home-search",
            phrase(&lang, "Search WCleaner", "WCleaner durchsuchen"),
            phrase(
                &lang,
                "Search tools, programs and files",
                "Werkzeuge, Programme und Dateien suchen",
            ),
            query,
            Some(shell.home_search.clone()),
        );
        let card = plate(16.)
            .id("home-launcher")
            .flex_col()
            .w_full()
            .max_w(scaled_font(1000.).max(1000.))
            .shrink_0()
            .overflow_hidden()
            .on_event(move |cx| {
                if cx.phase != EventPhase::Bubble && keys.key(&cx.event) {
                    cx.prevent_default();
                    cx.stop_propagation();
                }
            })
            .child(search)
            .child(entries);
        scroll(cx.state(0.))
            .id("precision-home")
            .absolute()
            .top(0.)
            .left(0.)
            .w_full()
            .h_full()
            .scrollbar_style(super::rail())
            .child(
                column()
                    .w_full()
                    .shrink_0()
                    .items_center()
                    .gap(space::PAGE)
                    .px_percent(7.)
                    .pt_percent(4.5)
                    .pb(space::LARGE)
                    .child(
                        column()
                            .max_w_percent(100.)
                            .items_center()
                            .gap(space::TIGHT)
                            .child(
                                text_signal(move || {
                                    greeting(&hello, hour, person.get().as_deref())
                                })
                                .text_size(scaled_font(15.))
                                .font_weight(500)
                                .text_color(rgb(colors().secondary)),
                            )
                            .child(
                                heading(
                                    phrase(
                                        &lang,
                                        "What do you want to clean up?",
                                        "Was möchten Sie aufräumen?",
                                    ),
                                    40.,
                                )
                                .heading(1)
                                .text_align(TextAlign::Center)
                                .text_wrap(true),
                            ),
                    )
                    .child(card)
                    .child(notices(&shell)),
            )
    })
}

/// The Actions menu for the current page. `actions` is a snapshot from when it
/// opened; each entry checks the live state again before it does anything.
pub(crate) fn palette(language: &str, open: Signal<bool>, actions: Vec<Action>) -> View {
    let language: Rc<str> = language.into();
    component(move |cx| {
        let c = colors();
        let query = cx.state(String::new());
        let choice = Choice::new(cx, "actions");
        let keys = choice.clone();
        let list = choice.clone();
        let close = open.clone();
        let actions = actions
            .into_iter()
            .map(|action| {
                let close = close.clone();
                let run = action.run.clone();
                Action {
                    run: Rc::new(move || {
                        close.set(false);
                        run();
                    }),
                    ..action
                }
            })
            .collect::<Vec<_>>();
        let watch = query.clone();
        let lang = language.clone();
        let entries = switch(
            move || watch.get(),
            move |query, _| {
                list.at.set(0);
                list.show(
                    actions
                        .iter()
                        .filter(|action| matches(&action.label, &query))
                        .cloned()
                        .collect(),
                );
                list.list(&lang)
            },
        );
        let label = phrase(&language, "Actions", "Aktionen");
        let shown = cx.state(true);
        let height = cx
            .try_service::<Viewport>()
            .map_or(620., |view| view.0.with_untracked(|size| size.1) * 0.7)
            .clamp(280., 620.);
        let menu = modal(label, shown)
            .id("actions-menu")
            .autofocus(false)
            .on_dismiss(move || {
                open.set(false);
            })
            .w(scaled_font(560.).max(560.))
            .max_w_percent(94.)
            .max_h(height)
            .p(0.)
            .gap(0.)
            .rounded(14.)
            .overflow_hidden()
            .bg(rgb(c.panel))
            .border(1.)
            .border_color(rgb(c.strong))
            .on_event(move |cx| {
                if cx.phase != EventPhase::Bubble && keys.key(&cx.event) {
                    cx.prevent_default();
                    cx.stop_propagation();
                }
            })
            .child(field(
                "actions-search",
                label,
                phrase(&language, "Search actions", "Aktionen suchen"),
                query,
                None,
            ))
            .child(
                scroll(cx.state(0.))
                    .w_full()
                    .min_h(0.)
                    .scrollbar(true)
                    .scrollbar_style(super::rail())
                    .child(entries),
            );
        crate::motion::appear(menu, space::GROUP)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use zgx::{input::Modifiers, widgets::Ui};

    fn settle(ui: &Ui) {
        for _ in 0..4 {
            ui.prepare_frame();
            ui.scene.borrow_mut().flush();
        }
    }

    fn press(ui: &mut Ui, key: Key, repeat: bool) {
        ui.dispatch(InputEvent::KeyDown {
            key,
            repeat,
            modifiers: Modifiers::default(),
        });
        settle(ui);
    }

    #[test]
    fn every_word_must_match() {
        assert!(matches("Fixture Program 00012", "program 12"));
        assert!(!matches("Fixture Program 00012", "program 13"));
        assert!(matches("Anything", "  "));
    }

    #[test]
    fn home_greets_by_the_clock_and_by_name_once_it_is_known() {
        assert_eq!(greeting("en", 4, None), "Good evening");
        assert_eq!(greeting("en", 5, Some("Ada")), "Good morning, Ada");
        assert_eq!(greeting("en", 12, Some("Ada")), "Good afternoon, Ada");
        assert_eq!(greeting("de", 18, Some("Ada")), "Guten Abend, Ada");
    }

    #[test]
    fn home_opens_the_highlighted_tool_from_the_keyboard() {
        let mut ui = Ui::new(1440., 900.);
        let shell = Shell::sample(&ui, DesktopModule::Home, false);
        let module = shell.module.clone();
        let query = shell.home_query.clone();
        let view = shell.clone();
        let tree = ui.mount(component(move |_| home(&view)));
        settle(&ui);
        assert_eq!(ui.input.focused(), tree.find("home-search"));
        query.set("junk".into());
        settle(&ui);
        press(&mut ui, Key::Enter, true);
        assert_eq!(
            module.get(),
            DesktopModule::Home,
            "a held key opens nothing"
        );
        press(&mut ui, Key::Enter, false);
        assert_eq!(module.get(), DesktopModule::JunkFiles);
        // The search on Home never becomes a hidden filter on the page.
        assert_eq!(shell.query.get(), "");
    }

    #[test]
    fn hidden_tools_are_not_offered() {
        let ui = Ui::new(1440., 900.);
        let mut shell = Shell::sample(&ui, DesktopModule::Home, false);
        shell.hidden_modules = Rc::new(vec!["hunter".into(), "programs".into()]);
        let found = results(&shell, &DesktopData::empty(), "uninstall");
        let names = found.iter().map(|a| a.label.as_str()).collect::<Vec<_>>();
        assert_eq!(names, ["Windows Apps"]);
    }

    #[test]
    fn the_actions_menu_closes_before_it_runs_an_action() {
        let mut ui = Ui::new(1440., 900.);
        let open = ui.signal(true);
        let ran = Rc::new(Cell::new(0));
        let count = ran.clone();
        let state = open.clone();
        let check = open.clone();
        let _tree = ui.mount(component(move |_| {
            palette(
                "en",
                state,
                vec![
                    Action::new("zap", "First", || panic!("not highlighted")),
                    Action::new("zap", "Second", move || {
                        assert!(!check.get());
                        count.set(count.get() + 1);
                    }),
                ],
            )
        }));
        settle(&ui);
        press(&mut ui, Key::ArrowDown, false);
        press(&mut ui, Key::Enter, false);
        assert_eq!(ran.get(), 1);
        assert!(!open.get());
    }
}
