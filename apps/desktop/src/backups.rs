//! Native ZGX archive workbench. Selection is inspection only. Rollback
//! still requires the same verified row, two explicit clicks and the shared
//! operation-scoped restore workers.
use std::{cell::RefCell, rc::Rc};

use wcleaner_core::resources::{tr, trf};
use zgx::{
    compose::{NodeHandle, prelude::*},
    container_query::Query,
    input::{EventPhase, InputEvent, Key},
    platform::PlatformService,
    reactive::Signal,
    semantics::Live,
    text_layout::TextAlign,
};

use super::{
    BackupRow, DesktopExec, DesktopModule, execute_backup_operation_rollback,
    execute_backup_restore,
    navigation::{glyph, rail_icon},
    scaled_font, spawn_autoruns_operation,
    workbench::Ink,
};

const LIMIT: usize = 200;
type NodeSlot = Rc<RefCell<Option<NodeHandle>>>;
const SEARCH: &str = "M15 8a6.5 6.5 0 1 1-13 0a6.5 6.5 0 1 1 13 0 M13 13l5 5";
const FILE: &str = "M5 2h6l4 4v12H5z M11 2v5h4";
const REGISTRY: &str = "M3 3h5v5H3z M12 3h5v5h-5z M3 12h5v5H3z M12 12h5v5h-5z";

pub(super) struct Page {
    pub rows: Rc<Vec<BackupRow>>,
    pub query: Signal<String>,
    pub search: NodeSlot,
    pub exec: Option<Rc<DesktopExec>>,
    pub armed: Signal<Option<String>>,
    pub language: Rc<str>,
    pub status: String,
    pub ink: Ink,
    pub busy: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Identity {
    kind: &'static str,
    id: String,
    operation: String,
    source: String,
}

impl From<&BackupRow> for Identity {
    fn from(row: &BackupRow) -> Self {
        Self {
            kind: row.kind,
            id: row.backup_id.clone(),
            operation: row.operation_id.clone(),
            source: row.source.clone(),
        }
    }
}

impl Identity {
    fn matches(&self, row: &BackupRow) -> bool {
        self.kind == row.kind
            && self.id == row.backup_id
            && self.operation == row.operation_id
            && self.source == row.source
    }
}

fn filter(rows: &[BackupRow], query: &str) -> Vec<usize> {
    let query = query.to_lowercase();
    rows.iter()
        .enumerate()
        .filter(|(_, r)| {
            query.is_empty()
                || r.backup_id.to_lowercase().contains(&query)
                || r.operation_id.to_lowercase().contains(&query)
                || r.source.to_lowercase().contains(&query)
        })
        .map(|(i, _)| i)
        .collect()
}

fn find_selected(rows: &[BackupRow], visible: &[usize], identity: &Identity) -> Option<usize> {
    let mut matching = visible
        .iter()
        .copied()
        .filter(|&i| identity.matches(&rows[i]));
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

fn kind_text(row: &BackupRow, l: &str) -> String {
    tr(
        l,
        if row.kind == "registry" {
            "workbench.registry"
        } else {
            "backups.file"
        },
    )
}

fn row_icon(row: &BackupRow) -> &'static str {
    if row.kind == "registry" {
        REGISTRY
    } else {
        FILE
    }
}

fn verification(backup: &BackupRow, ink: Ink, l: &str) -> (String, u32) {
    match backup.verification.as_str() {
        "verified" => (tr(l, "backups.verified"), ink.accent),
        "deferred" => (tr(l, "backups.unverified"), ink.muted),
        _ => (tr(l, "backups.invalid"), ink.caution),
    }
}

fn can_arm(backup: &BackupRow, operation: bool) -> bool {
    backup.verification == "verified" && (!operation || backup.operation_id != "unknown")
}

#[derive(Clone)]
struct Inspection {
    selected: Signal<Option<Identity>>,
    list_offset: Signal<f32>,
    detail_offset: Signal<f32>,
    close_focus: Rc<RefCell<Option<Identity>>>,
}

impl Inspection {
    fn close(&self, armed: &Signal<Option<String>>) {
        armed.set(None);
        *self.close_focus.borrow_mut() = self.selected.with_untracked(Clone::clone);
        self.selected.set(None);
    }

    fn inspect(&self, backup: &BackupRow, armed: &Signal<Option<String>>) {
        armed.set(None);
        self.detail_offset.set(0.);
        self.selected.set(Some(Identity::from(backup)));
    }
}

fn focus_after_layout(handle: NodeHandle) {
    let control = handle.clone();
    handle.after_layout(move || {
        if control.is_mounted() {
            control.focus_with(false);
        }
    });
}

// Use the native viewport's measured range rather than allowing an opaque
// second scroll offset or stealing keys from the archive search/editor.
#[derive(Clone)]
struct Viewport {
    offset: Signal<f32>,
    node: NodeSlot,
}

impl Viewport {
    fn new(offset: Signal<f32>) -> Self {
        Self {
            offset,
            node: Default::default(),
        }
    }

    fn view(&self, body: View) -> View {
        let node = self.node.clone();
        scroll(self.offset.clone())
            .w_full()
            .grow()
            .flex_basis(0.)
            .min_h(0.)
            .scrollbar(true)
            .on_mount(move |handle| *node.borrow_mut() = Some(handle))
            .child(body)
    }

    fn on_key(&self, event: &InputEvent) -> bool {
        let InputEvent::KeyDown { key, modifiers, .. } = event else {
            return false;
        };
        if modifiers.shift || modifiers.meta || modifiers.alt {
            return false;
        }
        let target = self.node.borrow();
        let Some((current, range)) = target.as_ref().and_then(NodeHandle::scroll_extent) else {
            return false;
        };
        let step = scaled_font(140.).clamp(100., 320.);
        let next = match key {
            Key::PageUp => current - step,
            Key::PageDown => current + step,
            Key::Home => 0.,
            Key::End => range,
            _ => return false,
        }
        .clamp(0., range);
        self.offset.set(next);
        true
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Activation {
    Stale,
    Arm,
    Confirm,
}

fn restore_activation(
    displayed_confirm: bool,
    live_key: Option<&str>,
    target_key: &str,
) -> Activation {
    match (displayed_confirm, live_key == Some(target_key)) {
        (false, false) => Activation::Arm,
        (true, true) => Activation::Confirm,
        _ => Activation::Stale,
    }
}

fn status_panel(
    page: &Page,
    open: Signal<bool>,
    offset: Signal<f32>,
    copy_state: Signal<String>,
    platform: Option<Rc<PlatformService>>,
) -> View {
    let ink = page.ink;
    let title = tr(&page.language, "backups.status");
    let status = page.status.clone();
    let viewport = Viewport::new(offset);
    let keyboard = viewport.clone();
    let dismiss = open.clone();
    let escape = open.clone();
    let status_for_copy = status.clone();
    let report = copy_state.clone();
    let copied = tr(&page.language, "backups.copied");
    let failed = tr(&page.language, "backups.copy-failed");
    let copy = ink
        .action(tr(&page.language, "backups.copy-status"))
        .id("backup-copy-status")
        .disabled(platform.is_none())
        .on_click(move || {
            let success = platform
                .as_ref()
                .is_some_and(|platform| platform.0.set_clipboard_text(status_for_copy.clone()));
            report.set(if success {
                copied.clone()
            } else {
                failed.clone()
            });
        });
    modal(title.clone(), open)
        .id("backup-status-dialog")
        .w(750.)
        .max_w_percent(94.)
        .h(380.)
        .max_h_percent(88.)
        .p(17.)
        .gap(10.)
        .rounded(9.)
        .border(1.)
        .border_color(rgb(ink.edge))
        .bg(rgb(ink.card))
        .text_color(rgb(ink.fg))
        .autofocus(true)
        .on_event(move |cx| {
            if cx.phase == EventPhase::Bubble {
                return;
            }
            let dismissed = matches!(
                cx.event,
                InputEvent::KeyDown {
                    key: Key::Escape,
                    ..
                }
            );
            if dismissed {
                escape.set(false);
            }
            if dismissed || keyboard.on_key(&cx.event) {
                cx.prevent_default();
                cx.stop_propagation();
            }
        })
        .child(ink.title(title).text_wrap(true))
        .child(ink.line())
        .child(
            viewport.view(
                text(status)
                    .id("backup-full-status")
                    .w_full()
                    .min_w(0.)
                    .pr(14.)
                    .text_size(scaled_font(13.))
                    .text_wrap(true)
                    .selectable(true),
            ),
        )
        .child(ink.line())
        .child(
            row()
                .w_full()
                .flex_wrap()
                .items_center()
                .gap(8.)
                .child(
                    text_signal(move || copy_state.get())
                        .grow()
                        .flex_basis(0.)
                        .min_w(0.)
                        .text_size(scaled_font(12.))
                        .text_wrap(true)
                        .live(Live::Polite),
                )
                .child(copy)
                .child(
                    ink.action(tr(&page.language, "backups.dismiss-status"))
                        .id("backup-dismiss-status")
                        .on_click(move || {
                            dismiss.set(false);
                        })
                        .on_mount(focus_after_layout),
                ),
        )
}

pub(super) fn page(page: Page) -> View {
    component(move |cx| {
        let page = Rc::new(page);
        let ink = page.ink;
        let language = &page.language;
        let state = Inspection {
            selected: cx.state(None),
            list_offset: cx.state(0.),
            detail_offset: cx.state(0.),
            close_focus: Default::default(),
        };
        let rows = page.rows.clone();
        let query = page.query.clone();
        let mut past = query.with_untracked(Clone::clone);
        let projected = cx.state(Rc::new(filter(&rows, &past)));
        let update = projected.clone();
        let reset = state.clone();
        let armed = page.armed.clone();
        cx.retain(cx.runtime().effect_now(move || {
            let next = query.get();
            if next != past {
                past = next;
                armed.set(None);
                *reset.close_focus.borrow_mut() = None;
                reset.selected.set(None);
                reset.list_offset.set(0.);
                update.set(Rc::new(filter(&rows, &past)));
            }
        }));
        let count = projected.clone();
        let row_count = page.rows.len();
        let l = page.language.clone();
        let search_name = tr(language, "backups.search");
        let search_placeholder = tr(language, "backups.search-placeholder");
        let search = page.search.clone();
        let refresh = page.exec.clone();
        let close = state.clone();
        let close_armed = page.armed.clone();
        let rows_for_switch = projected.clone();
        let selected_for_switch = state.selected.clone();
        let armed_for_switch = page.armed.clone();
        let page_for_switch = page.clone();
        let title = row()
            .w_full()
            .items_center()
            .gap(12.)
            .child(
                div()
                    .size(scaled_font(37.).min(52.), scaled_font(37.).min(52.))
                    .shrink_0()
                    .rounded(8.)
                    .border(1.)
                    .border_color(rgb(ink.edge))
                    .bg(rgb(ink.selected))
                    .text_color(rgb(ink.accent))
                    .items_center()
                    .justify_center()
                    .accessible_hidden()
                    .child(rail_icon(&DesktopModule::Backups)),
            )
            .child(
                column()
                    .grow()
                    .min_w(0.)
                    .flex_basis(0.)
                    .gap(3.)
                    .child(ink.title(tr(language, "nav.backups")).text_wrap(true))
                    .child(ink.hint(tr(language, "backups.subtitle"))),
            )
            .child(
                ink.action(tr(language, "backups.refresh"))
                    .disabled(page.exec.is_none() || page.busy)
                    .on_click(move || {
                        if let Some(exec) = &refresh {
                            exec.refresh_inventory();
                        }
                    }),
            );
        let toolbar = row()
            .w_full()
            .gap(12.)
            .items_center()
            .px(13.)
            .py(8.)
            .child(
                row()
                    .items_center()
                    .gap(7.)
                    .h(scaled_font(34.))
                    .max_w(458.)
                    .grow()
                    .flex_basis(0.)
                    .min_w(0.)
                    .px(8.)
                    .rounded(6.)
                    .border(1.)
                    .border_color(rgb(ink.edge))
                    .bg(rgb(ink.tray))
                    .text_color(rgb(ink.muted))
                    .child(glyph(SEARCH))
                    .child(
                        text_input(search_name, page.query.clone())
                            .id("backup-search")
                            .placeholder(search_placeholder)
                            .placeholder_color(rgb(ink.muted))
                            .text_color(rgb(ink.fg))
                            .text_size(scaled_font(13.))
                            .h_full()
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .p(0.)
                            .border(0.)
                            .bg(rgba(0))
                            .focus(move |s| s.outline(2., rgb(ink.accent)).outline_offset(-1.))
                            .select_on_focus(true)
                            .on_mount(move |h| *search.borrow_mut() = Some(h)),
                    ),
            )
            .child(
                text_signal(move || {
                    trf(
                        &l,
                        "backups.shown",
                        &[
                            &count.with(|v| v.len().min(LIMIT).to_string()),
                            &row_count.to_string(),
                        ],
                    )
                })
                .text_size(scaled_font(12.))
                .text_color(rgb(ink.muted))
                .text_wrap(true)
                .min_w(0.),
            );
        let status_open = cx.state(false);
        let status_offset = cx.state(0.);
        let copy_state = cx.state(String::new());
        let opened = status_open.clone();
        let mut heading = column().w_full().gap(5.).shrink_0().child(title);
        if !page.status.is_empty() {
            let show = status_open.clone();
            let scroll = status_offset.clone();
            let reset_copy = copy_state.clone();
            let disarm = page.armed.clone();
            heading = heading.child(
                row()
                    .w_full()
                    .items_center()
                    .gap(9.)
                    .child(
                        ink.hint(&page.status)
                            .max_w(820.)
                            .min_w(0.)
                            .grow()
                            .flex_basis(0.)
                            .truncate()
                            .accessible_label(page.status.clone()),
                    )
                    .child(
                        ink.action(tr(language, "backups.status"))
                            .id("backup-show-status")
                            .on_click(move || {
                                disarm.set(None);
                                scroll.set(0.);
                                reset_copy.set(String::new());
                                show.set(true);
                            }),
                    ),
            );
        }
        column()
            .w_full()
            .h_full()
            .items_center()
            .bg(rgb(ink.paper))
            .text_color(rgb(ink.fg))
            .takes_unfocused_keys()
            .on_event(move |cx| {
                if cx.phase != EventPhase::Bubble
                    && matches!(
                        cx.event,
                        InputEvent::KeyDown {
                            key: Key::Escape,
                            ..
                        }
                    )
                    && !opened.with_untracked(|open| *open)
                    && close.selected.with_untracked(Option::is_some)
                {
                    close.close(&close_armed);
                    cx.prevent_default();
                    cx.stop_propagation();
                }
            })
            .child(
                column()
                    .w_full()
                    .max_w(1320.)
                    .h_full()
                    .p(18.)
                    .gap(12.)
                    .child(heading)
                    .child(
                        column()
                            .w_full()
                            .grow()
                            .flex_basis(0.)
                            .min_h(0.)
                            .rounded(9.)
                            .border(1.)
                            .border_color(rgb(ink.edge))
                            .bg(rgb(ink.paper))
                            .overflow_hidden()
                            .child(toolbar)
                            .child(ink.line())
                            .child(
                                switch(
                                    move || {
                                        (
                                            rows_for_switch.get(),
                                            selected_for_switch.get(),
                                            armed_for_switch.get(),
                                        )
                                    },
                                    move |(indices, selected, arm), _| {
                                        page_for_switch.body(indices, selected, arm, state.clone())
                                    },
                                )
                                .grow()
                                .flex_basis(0.)
                                .min_h(0.)
                                .w_full(),
                            ),
                    ),
            )
            .child(if page.status.is_empty() {
                div()
            } else {
                status_panel(
                    &page,
                    status_open,
                    status_offset,
                    copy_state,
                    cx.try_service::<PlatformService>(),
                )
            })
    })
}

impl Page {
    fn body(
        &self,
        matches: Rc<Vec<usize>>,
        selection: Option<Identity>,
        armed: Option<String>,
        state: Inspection,
    ) -> View {
        if matches.is_empty() {
            return self.empty();
        }
        let visible = &matches[..matches.len().min(LIMIT)];
        let selected = selection
            .as_ref()
            .and_then(|key| find_selected(&self.rows, visible, key));
        let max_split = Query::new().max_w(scaled_font(910.).max(780.));
        let returned = state.close_focus.borrow_mut().take();
        let list = self.list(matches, selected, returned, state.clone());
        let mut shell = row().container().w_full().h_full().overflow_hidden();
        if let Some(i) = selected {
            shell = shell
                .child(list.when_container(max_split, |s| s.hidden()))
                .child(self.details(&self.rows[i], armed.as_deref(), state))
        } else {
            shell = shell.child(list);
        }
        shell
    }

    fn empty(&self) -> View {
        let ink = self.ink;
        let l = &self.language;
        let filtered = !self.rows.is_empty();
        let (title, hint) = if filtered {
            ("backups.no-results", "backups.no-results-hint")
        } else if self.busy {
            ("backups.loading", "backups.loading-hint")
        } else {
            ("backups.empty", "backups.empty-hint")
        };
        let mut message = column()
            .w_full()
            .max_w(480.)
            .p(26.)
            .gap(11.)
            .items_center()
            .child(
                div()
                    .size(56., 56.)
                    .rounded(13.)
                    .border(1.)
                    .border_color(rgb(ink.edge))
                    .bg(rgb(ink.card))
                    .text_color(rgb(ink.accent))
                    .justify_center()
                    .items_center()
                    .accessible_hidden()
                    .child(rail_icon(&DesktopModule::Backups).size(24., 24.)),
            )
            .child(
                ink.title(tr(l, title))
                    .text_wrap(true)
                    .text_align(TextAlign::Center),
            )
            .child(ink.hint(tr(l, hint)).text_align(TextAlign::Center));
        if filtered {
            let query = self.query.clone();
            let search = self.search.clone();
            message =
                message.child(ink.action(tr(l, "backups.clear-search")).on_click(move || {
                    query.set(String::new());
                    if let Some(handle) = search.borrow().as_ref() {
                        handle.focus_with(false);
                    }
                }));
        }
        column()
            .w_full()
            .h_full()
            .items_center()
            .justify_center()
            .overflow_hidden()
            .child(message)
    }

    fn list(
        &self,
        indices: Rc<Vec<usize>>,
        selected: Option<usize>,
        returned: Option<Identity>,
        state: Inspection,
    ) -> View {
        let ink = self.ink;
        let language = self.language.clone();
        let armed = self.armed.clone();
        let rows = self.rows.clone();
        let count = indices.len().min(LIMIT);
        let list_offset = state.list_offset.clone();
        column()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .child(
                row()
                    .w_full()
                    .px(16.)
                    .py(9.)
                    .items_center()
                    .gap(10.)
                    .bg(rgb(ink.tray))
                    .child(
                        ink.hint(tr(&language, "backups.source"))
                            .grow()
                            .min_w(0.)
                            .flex_basis(0.),
                    )
                    .child(ink.hint(tr(&language, "backups.verification-heading"))),
            )
            .child(ink.line())
            .child(
                virtual_list(
                    list_offset,
                    scaled_font(53.),
                    3,
                    move || count,
                    move |i| i,
                    move |idx, _, _| {
                        let i = indices[idx.with_untracked(|n| *n)];
                        let backup = &rows[i];
                        let (verified, tone) = verification(backup, ink, &language);
                        let kind = kind_text(backup, &language);
                        let active = selected == Some(i);
                        let for_click = backup.clone();
                        let state = state.clone();
                        let armed = armed.clone();
                        let border = if active || ink.contrast {
                            ink.edge
                        } else {
                            ink.paper
                        };
                        let mut control = button()
                            .id(format!("backup-row-{i}"))
                            .w_full()
                            .h_full()
                            .min_w(0.)
                            .px(11.)
                            .py(5.)
                            .gap(10.)
                            .items_center()
                            .justify_start()
                            .rounded(6.)
                            .border(1.)
                            .border_color(rgb(border))
                            .bg(rgb(if active { ink.selected } else { ink.paper }))
                            .text_color(rgb(ink.fg))
                            .hover(move |s| s.bg(rgb(ink.selected)))
                            .focus(move |s| s.outline(2., rgb(ink.accent)).outline_offset(-2.))
                            .selected_when(move || active)
                            .accessible_label(trf(
                                &language,
                                "backups.inspect",
                                &[&backup.source, &kind, &verified],
                            ))
                            .child(
                                glyph(row_icon(backup))
                                    .text_color(rgb(ink.accent))
                                    .accessible_hidden(),
                            )
                            .child(
                                column()
                                    .grow()
                                    .flex_basis(0.)
                                    .min_w(0.)
                                    .gap(2.)
                                    .child(
                                        text(backup.source.clone())
                                            .w_full()
                                            .min_w(0.)
                                            .text_size(scaled_font(13.))
                                            .font_weight(600)
                                            .truncate(),
                                    )
                                    .child(
                                        ink.hint(format!("{}  ·  {}", kind, backup.backup_id))
                                            .w_full()
                                            .truncate(),
                                    ),
                            )
                            .child(ink.hint(verified).text_color(rgb(tone)).max_w_percent(30.))
                            .on_click(move || state.inspect(&for_click, &armed));
                        if returned.as_ref().is_some_and(|old| old.matches(backup)) {
                            control = control.on_mount(focus_after_layout);
                        }
                        column()
                            .w_full()
                            .h_full()
                            .px(5.)
                            .pt(2.)
                            .child(control.grow().flex_basis(0.).min_h(0.))
                            .child(ink.line())
                    },
                )
                .w_full()
                .grow()
                .flex_basis(0.)
                .min_h(0.)
                .keyboard_navigation(true)
                .id("backup-list"),
            )
    }

    fn details(&self, backup: &BackupRow, armed: Option<&str>, state: Inspection) -> View {
        let ink = self.ink;
        let l = &self.language;
        let (verified, tone) = verification(backup, ink, l);
        let close = state.clone();
        let close_armed = self.armed.clone();
        let mut fields = column()
            .w_full()
            .gap(13.)
            .p(15.)
            .child(detail(ink, tr(l, "backups.source"), backup.source.clone()))
            .child(detail(ink, tr(l, "backups.id"), backup.backup_id.clone()))
            .child(detail(
                ink,
                tr(l, "backups.operation-id"),
                backup.operation_id.clone(),
            ))
            .child(detail(
                ink,
                tr(l, "backups.contents"),
                backup.detail.clone(),
            ))
            .child(ink.line())
            .child(ink.hint(tr(l, "backups.rollback-note")));
        if backup.verification != "verified" {
            fields = fields.child(
                ink.hint(tr(l, "backups.restore-unavailable"))
                    .text_color(rgb(tone)),
            );
        }
        fields = fields.child(
            row()
                .w_full()
                .gap(8.)
                .flex_wrap()
                .child(self.restore(backup, armed, false, state.selected.clone()))
                .child(self.restore(backup, armed, true, state.selected.clone())),
        );
        let viewport = Viewport::new(state.detail_offset);
        let keyboard = viewport.clone();
        column()
            .id("backup-inspector")
            .on_event(move |cx| {
                if cx.phase != EventPhase::Bubble && keyboard.on_key(&cx.event) {
                    cx.prevent_default();
                    cx.stop_propagation();
                }
            })
            .w(410.)
            .max_w_percent(47.)
            .shrink_0()
            .h_full()
            .bg(rgb(ink.card))
            .border(1.)
            .border_color(rgb(ink.edge))
            .when_container(Query::new().max_w(scaled_font(910.).max(780.)), |s| {
                s.w_full().max_w_percent(100.)
            })
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.)
                    .p(12.)
                    .child(
                        glyph(row_icon(backup))
                            .text_color(rgb(ink.accent))
                            .accessible_hidden(),
                    )
                    .child(
                        column()
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .gap(3.)
                            .child(ink.title(kind_text(backup, l)).text_wrap(true))
                            .child(ink.hint(verified).text_color(rgb(tone))),
                    )
                    .child(
                        ink.action(tr(l, "workbench.close-details"))
                            .id("backup-close")
                            .on_click(move || close.close(&close_armed))
                            .on_mount(focus_after_layout),
                    ),
            )
            .child(ink.line())
            .child(viewport.view(fields.pr(23.)))
    }

    fn restore(
        &self,
        row: &BackupRow,
        armed: Option<&str>,
        operation: bool,
        selected: Signal<Option<Identity>>,
    ) -> View {
        let (key, label, confirm, progress_id, progress_key) = if operation {
            (
                format!("operation:{}", row.operation_id),
                "action.restore-operation",
                "action.confirm-operation-restore",
                row.operation_id.as_str(),
                "backup.restoring-operation",
            )
        } else {
            (
                row.backup_id.clone(),
                "action.restore-item",
                "action.confirm-item-restore",
                row.backup_id.as_str(),
                "history.restoring",
            )
        };
        let armed_now = armed == Some(key.as_str());
        let label = tr(&self.language, if armed_now { confirm } else { label });
        let mut button = if armed_now {
            self.ink.primary(label)
        } else {
            self.ink.action(label)
        };
        let allowed = self.exec.is_some() && !self.busy && can_arm(row, operation);
        button = button.disabled(!allowed);
        if let Some(exec) = self.exec.clone().filter(|_| allowed) {
            let arm = self.armed.clone();
            let sender = row.clone();
            let progress = trf(&self.language, progress_key, &[progress_id]);
            button = button.on_click(move || {
                // Never consume a stale click while a worker is running.
                if exec.running.with_untracked(|running| *running)
                    || !selected
                        .with_untracked(|id| id.as_ref().is_some_and(|id| id.matches(&sender)))
                    || !can_arm(&sender, operation)
                {
                    return;
                }
                match arm.with_untracked(|a| restore_activation(armed_now, a.as_deref(), &key)) {
                    Activation::Stale => return,
                    Activation::Arm => {
                        arm.set(Some(key.clone()));
                        return;
                    }
                    Activation::Confirm => {
                        arm.set(None);
                    }
                }
                let sender = sender.clone();
                spawn_autoruns_operation(&exec, progress.clone(), move || {
                    if operation {
                        execute_backup_operation_rollback(sender)
                    } else {
                        execute_backup_restore(sender)
                    }
                });
            });
        }
        button
    }
}

fn detail(ink: Ink, label: String, value: String) -> View {
    column()
        .w_full()
        .min_w(0.)
        .gap(4.)
        .child(ink.hint(label))
        .child(
            text(value)
                .text_color(rgb(ink.fg))
                .text_size(scaled_font(13.))
                .w_full()
                .min_w(0.)
                .text_wrap(true)
                .selectable(true),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock(kind: &'static str, verification: &str, op: &str) -> BackupRow {
        BackupRow {
            kind,
            backup_id: "artifact-x".into(),
            operation_id: op.into(),
            source: r"C:\fixture\Blender".into(),
            detail: "2 entries".into(),
            verification: verification.into(),
            created_epoch_seconds: 1,
        }
    }

    #[test]
    fn filtering_retains_original_case_insensitive_id_operation_and_path_fields() {
        let rows = vec![
            mock("file", "deferred", "wc-A"),
            mock("registry", "verified", "wc-B"),
        ];
        assert_eq!(filter(&rows, "ARTIFACT-x"), vec![0, 1]);
        assert_eq!(filter(&rows, "WC-b"), vec![1]);
        assert_eq!(filter(&rows, "BLENDER"), vec![0, 1]);
        assert!(filter(&rows, "nonexistent").is_empty());
        assert!(filter(&rows, "verified").is_empty());
    }

    #[test]
    fn selection_preserves_backup_kind_and_refuses_hidden_or_ambiguous_rows() {
        let file = mock("file", "deferred", "wc-A");
        let key = Identity::from(&file);
        let rows = vec![file.clone(), mock("registry", "verified", "wc-A"), file];
        assert_eq!(find_selected(&rows, &[0, 1], &key), Some(0));
        assert_eq!(find_selected(&rows, &[1], &key), None);
        assert_eq!(find_selected(&rows, &[0, 1, 2], &key), None);
    }

    #[test]
    fn stale_restore_and_confirm_controls_cannot_act() {
        let k = "artifact-x";
        assert_eq!(restore_activation(false, None, k), Activation::Arm);
        assert_eq!(
            restore_activation(false, Some("previous"), k),
            Activation::Arm
        );
        assert_eq!(restore_activation(false, Some(k), k), Activation::Stale);
        assert_eq!(restore_activation(true, None, k), Activation::Stale);
        assert_eq!(
            restore_activation(true, Some("previous"), k),
            Activation::Stale
        );
        assert_eq!(restore_activation(true, Some(k), k), Activation::Confirm);
    }

    #[test]
    fn restore_controls_do_not_enable_deferred_corrupt_or_unbound_operations() {
        for v in ["deferred", "corrupt catalog entry"] {
            let r = mock("file", v, "wc-A");
            assert!(!can_arm(&r, false));
            assert!(!can_arm(&r, true));
        }
        let r = mock("file", "verified", "unknown");
        assert!(can_arm(&r, false));
        assert!(!can_arm(&r, true));
        assert!(can_arm(&mock("file", "verified", "wc-A"), true));
    }
}
